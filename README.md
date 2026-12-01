# nft-blockd

`nft-blockd` is a hardened Linux Unix-socket daemon for managing nftables IPv4/IPv6 blocklist sets directly over Netlink via `libnftnl` and `libmnl` — without shelling out to `nft`.

## Features

- **Small size**: Resident size about 5 MiB.
- **Direct Netlink / `libnftnl` backend**: Performs atomic `nftnl::Batch` transactions directly against the Linux kernel without spawning subprocesses.
- **Peer credential authentication (`SO_PEERCRED`)**: Restricts client connections by Unix UID (`--allow-uid`, required).
- **Set access allowlist (`--allowed-sets`) & `LIST` toggle (`--allow-list`)**: Requires an explicit allowlist of `FAMILY/TABLE/SET` targets enforced on `ADD`, `DEL`, and `LIST`, and supports disabling kernel IP-set enumeration completely via `--allow-list=false` / `allow_list = false`.
- **Bounded kernel IP retention (`--max-timeout-secs`, `--require-timeout`)**: Optionally caps maximum element timeouts and enforces finite kernel timeouts (`flags timeout` + explicit element timeout or finite kernel set-level `timeout`, also enforced automatically when `--privacy-logging` is active).
- **TOML configuration (`--config`)**: Supports Figment-powered TOML configuration files ([nft-blockd.toml](nft-blockd.toml)) with CLI overrides, strict unknown-field rejection, and JSON Schema IDE hover docs via [.taplo.toml](.taplo.toml) and [tombi.toml](tombi.toml).
- **Journald log rate limiting & privacy logging**: Per-callsite burst/window rate limiting (`--log-rate-limit-interval-secs`, `--log-rate-limit-burst`) prevents log flooding and reports suppressed event counts, and `--privacy-logging` redacts IPv4/IPv6 addresses from all log and `journald` output.
- **Per-set batching & deduplication**: Coalesces concurrent batched `ADD` requests over a configurable window (`--batch-window-ms`) and flushes early at `--max-batch-size`, splitting kernel commits into bounded chunks (`--kernel-chunk-size`).
- **Atomic timeout refresh**: Refreshes timeouts for existing elements atomically using `NFT_MSG_DESTROYSETELEM` + `NFT_MSG_NEWSETELEM` on Linux ≥ 6.3, with automatic fallback to `DELSETELEM` + `NEWSETELEM` on older kernels.
- **Streaming `LIST`**: Streams arbitrarily large sets over the socket in bounded memory without buffering the entire set in RAM.
- **NDJSON wire protocol with multi-IP operations**: Newline-delimited JSON over a Unix domain socket supporting single- and multi-IP `add` / `del` requests on one line, streaming `list` responses, pipelining with strict in-order replies, bounded line length (1 MiB), bounded in-flight queues (`--max-in-flight`), and connection caps (`--max-connections`).
- **Graceful shutdown & systemd `sd_notify`**: Sends `READY=1` and live throttled `STATUS=` updates (concurrent connections, accepted/denied socket connections, added IPv4/IPv6 counts, and error lines), heartbeats `WATCHDOG=1` when `WatchdogSec=` is configured, and on `SIGTERM` / `SIGINT` sends `STOPPING=1`, stops accepting new connections, flushes all queued batches to the kernel, and cleans up the socket file.

## Requirements

- Linux kernel with `nf_tables` support (kernel ≥ 6.3 recommended for `NFT_MSG_DESTROYSETELEM`)
- `libnftnl` (≥ 1.3.0) and `libmnl` development libraries
- `CAP_NET_ADMIN` capability at runtime
- Rust nightly toolchain (see [rust-toolchain.toml](rust-toolchain.toml))

On Debian/Ubuntu:

```bash
sudo apt install libnftnl-dev libmnl-dev pkg-config
```

## Building & Installing

```bash
cargo build --release
sudo install -m 0755 target/release/nft-blockd /usr/local/sbin/nft-blockd
```

## Example nftables Setup

`nft-blockd` only operates on sets that already exist in the kernel and validates IP family compatibility (`ipv4_addr` vs `ipv6_addr`) and `flags timeout` before mutating a set.

```nft
table inet filter {
    set blocklist_v4 {
        type ipv4_addr
        flags timeout
        timeout 1h
    }

    set blocklist_v6 {
        type ipv6_addr
        flags timeout
        timeout 1h
    }

    chain input {
        type filter hook input priority 0; policy accept;
        ip saddr @blocklist_v4 drop
        ip6 saddr @blocklist_v6 drop
    }
}
```

### Connection Tracking & Active Connections

If your ruleset accepts `ct state established,related` **before** checking `@blocklist_v4` / `@blocklist_v6`, adding an IP to the set will block *new* connections but will **not** terminate already-established flows. There are two ways to handle active connections, with different performance trade-offs:

1. **Check the blocklist *before* `ct state established,related accept`** (or in a `prerouting` chain at `priority raw` / `-300`):
   - Immediately drops packets belonging to already-established connections as soon as the IP is added — no conntrack table dump needed.
   - Single-IP sets (`type ipv4_addr` / `ipv6_addr` without `flags interval`) use a kernel `rhashtable` (**O(1)** lookup regardless of set size, not a linear scan).
   - **Performance trade-off**: Because the lookup runs on every packet of established flows, very large sets (hundreds of thousands to millions of entries that exceed CPU L3 cache) add roughly one DRAM cache miss per packet. For typical server traffic rates this is negligible, though at multi-Gbps / millions-of-pps workloads it can be measurable. Placing the drop rule in `priority raw` (`-300`) also avoids conntrack lookup/allocation overhead for traffic from already-blocked IPs.
2. **Keep `ct state established,related accept` *before* the blocklist and purge matching conntrack entries on ban**:
   - Established packets never touch the blocklist set, keeping the fast path completely free of blocklist cache misses.
   - When banning an IP, delete its tracked flows via `conntrack -D -s <ip>` / `conntrack -D -d <ip>` or directly over Netlink (`NETLINK_NETFILTER` / `NFNL_SUBSYS_CTNETLINK`: dump via `IPCTNL_MSG_CT_GET` with `NLM_F_DUMP`, filter matching `CTA_TUPLE_ORIG`/`CTA_TUPLE_REPLY` entries in userspace, and send `IPCTNL_MSG_CT_DELETE` with the exact `CTA_TUPLE_ORIG` and `CTA_ID`).
   - **Note on mid-stream packets**: Once a conntrack entry is deleted, subsequent packets of an existing TCP connection are classified as `ct state invalid` (when `net.netfilter.nf_conntrack_tcp_loose = 0`) or `ct state new` (when `= 1`), so make sure your ruleset drops `ct state invalid` as well as `@blocklist_*` on `new` connections. Note also that dumping a very large conntrack table on every ban has its own CPU cost if bans occur frequently.

## Configuration & CLI Reference

```text
nft-blockd [OPTIONS]
```

Configuration can be supplied via a TOML file (`--config <PATH>`), CLI flags, or both (CLI flags override TOML values, which override built-in defaults). Both `allow_uid` (`--allow-uid`) and `allowed_sets` (`--allowed-sets`) are **required** and must be non-empty, or `nft-blockd` exits with an error.

A fully commented template is provided in [nft-blockd.toml](nft-blockd.toml), with editor hover documentation and validation configured via [.taplo.toml](.taplo.toml) (Taplo / Neovim) and [tombi.toml](tombi.toml) (Tombi / Zed) pointing to [schema/config.schema.json](schema/config.schema.json) (regenerate with `cargo run --bin gen_schema`).

| Option | TOML Key | Default | Description |
| --- | --- | --- | --- |
| `-c`, `--config <PATH>` | *(CLI only)* | *(none)* | Path to a TOML configuration file. |
| `--socket <PATH>` | `socket` | `/run/nft-blockd/nft-blockd.sock` | Unix domain socket path to listen on. |
| `--socket-mode <OCTAL>` | `socket_mode` | `0660` (`0o660`) | Octal file mode applied to the socket after binding (max `07777`; accepts octal integer `0o660` or string `"0660"` in TOML). |
| `--allow-uid <UID>` | `allow_uid` | ***(required)*** | Allowed client UIDs checked via `SO_PEERCRED`. Repeatable or comma-separated (e.g. `--allow-uid 0,1000`). |
| `--allowed-sets <FAMILY/TABLE/SET>` | `allowed_sets` | ***(required)*** | Allowed nftables sets permitted for `ADD`, `DEL`, and `LIST` (alias: `--allow-set`). Repeatable or comma-separated (e.g. `--allowed-sets inet/filter/blocklist_v4,inet/filter/blocklist_v6`). |
| `--allow-list[=BOOL]` | `allow_list` | `true` | Allow `LIST` enumeration on sets in `allowed_sets`. Set `false` to completely disable kernel IP-set enumeration. |
| `--batch-window-ms <MS>` | `batch_window_ms` | `2000` | Coalescing window in milliseconds for batched `ADD` requests (`0` disables waiting). |
| `--batch-by-default[=BOOL]` | `batch_by_default` | `false` | Default batching behavior when an `ADD` command omits `batch`. |
| `--max-batch-size <N>` | `max_batch_size` | `100000` | Maximum unique IPs buffered per set before forcing an early batch flush (min `1`). |
| `--kernel-chunk-size <N>` | `kernel_chunk_size` | `4096` | Maximum elements submitted per atomic `nftnl` kernel batch (`1..=65536`). |
| `--default-timeout-secs <SECS>` | `default_timeout_secs` | *(kernel set default)* | Default timeout in seconds when `ADD` omits `timeout`. |
| `--max-timeout-secs <SECS>` | `max_timeout_secs` | *(none)* | Optional upper bound in seconds on `ADD` timeouts (min `1`). Rejects larger explicit timeouts and sets without a finite kernel default timeout within this cap. |
| `--require-timeout[=BOOL]` | `require_timeout` | `false` | Require every `ADD` to result in a finite kernel timeout (`flags timeout` + non-zero element or set default timeout). Enforced automatically when `privacy_logging` or `max_timeout_secs` is set. |
| `--max-in-flight <N>` | `max_in_flight` | `8192` | Maximum pipelined in-flight commands per client connection (`1..=1048576`). |
| `--max-connections <N>` | `max_connections` | `256` | Maximum concurrent client connections (`1..=65536`). |
| `--log-rate-limit-interval-secs <SECS>` | `log_rate_limit_interval_secs` | `10` | Per-callsite log rate-limiting window in seconds (`0` disables rate limiting). |
| `--log-rate-limit-burst <N>` | `log_rate_limit_burst` | `20` | Maximum log events per callsite within each rate-limiting window (`0` disables rate limiting). |
| `--privacy-logging[=BOOL]` | `privacy_logging` | `false` | Redact IPv4 and IPv6 addresses so they are never written to logs or `journald`. |

Logging verbosity is controlled via `RUST_LOG` (default: `info`), using `tracing-subscriber`'s `EnvFilter` syntax (e.g. `RUST_LOG=nft_blockd=debug`).

## Wire Protocol (NDJSON)

The daemon speaks **NDJSON** (Newline-Delimited JSON, UTF-8) over the Unix domain stream socket. Each request and each response is a single compact JSON object terminated by `\n` (max 1 MiB per request line). Unknown fields in requests are rejected, and clients may pipeline multiple requests on one connection with strict in-order responses.

Supported address families: `"inet"`, `"ip"` (or `"ipv4"`), `"ip6"` (or `"ipv6"`).

### Commands

#### `add`

Add one or multiple IP addresses to an existing set in a single line (duplicate IPs in the same request are deduplicated while preserving order):

```json
{"cmd":"add","family":"inet","table":"filter","set":"blocklist_v4","ips":["203.0.113.10","203.0.113.11"],"timeout":600,"batch":true}
```

- `ips` *(array of strings)* or `ip` *(single string)*: Target IPv4/IPv6 address(es). Specify either `ips` (non-empty array) or `ip`, not both.
- `timeout` *(optional integer, seconds)*: Omit or set `null` to use `--default-timeout-secs` (or the kernel set default). Set `0` to clear the CLI default timeout override and use the kernel set default. Non-zero timeouts require `flags timeout` on the target set.
- `batch` *(optional boolean)*: Enables or disables batch coalescing for this request. Defaults to `--batch-by-default`.

Response (1 line):

```json
{"ok":true,"cmd":"add","added":["203.0.113.10"],"existed":["203.0.113.11"]}
```

`added` contains newly inserted IPs; `existed` contains IPs already present in the set (whose timeouts were refreshed atomically when a timeout was specified).

#### `del`

Delete one or multiple IP addresses from an existing set in a single line. Any pending batched `add` for the same set containing a target IP is flushed first to preserve causal ordering:

```json
{"cmd":"del","family":"inet","table":"filter","set":"blocklist_v4","ips":["203.0.113.10","203.0.113.99"]}
```

- `ips` *(array of strings)* or `ip` *(single string)*: Target IPv4/IPv6 address(es). Specify either `ips` (non-empty array) or `ip`, not both.

Response (1 line):

```json
{"ok":true,"cmd":"del","deleted":["203.0.113.10"],"not_found":["203.0.113.99"]}
```

If the target table or set itself does not exist, a `404` `not_found` error object is returned instead.

#### `list`

Stream all IPv4/IPv6 elements currently in a set:

```json
{"cmd":"list","family":"inet","table":"filter","set":"blocklist_v4"}
```

Response (0 or more element lines followed by 1 summary line):

```json
{"type":"elem","ip":"203.0.113.10","timeout":3600,"expires":3582}
{"type":"elem","ip":"198.51.100.7","timeout":600,"expires":412}
{"ok":true,"cmd":"list","count":2}
```

`timeout` and `expires` (in seconds) are omitted when not present on the kernel element. If an error occurs (for example, the set does not exist), an error object (`"ok":false`) is emitted and terminates the response.

#### `quit`

```json
{"cmd":"quit"}
```

Response (1 line, after which the server closes the connection):

```json
{"ok":true,"cmd":"quit"}
```

### Error Responses

All errors are returned as a single NDJSON object with `"ok":false`:

```json
{"ok":false,"code":403,"error":"forbidden","message":"modification of set 'inet/filter/other' is not allowed"}
```

| `code` | `error` | Meaning |
| --- | --- | --- |
| `400` | `bad_request` | Malformed JSON, unknown field, invalid IP/family/parameter, empty `ips`, line too long, IP version mismatch, `timeout` used on a set without `flags timeout`, or timeout violating `max_timeout_secs` / finite-retention policy. |
| `403` | `forbidden` | `add`, `del`, or `list` targeted a set not permitted by `--allowed-sets`, or `list` was disabled via `--allow-list=false`. |
| `404` | `not_found` | Target table or set does not exist in the kernel. |
| `500` | `kernel_error` | Netlink / kernel operation failed. |
| `500` | `internal_error` | Unexpected internal daemon error or shutdown cancellation. |

### Quick Example with `socat`

```bash
socat - UNIX-CONNECT:/run/nft-blockd/nft-blockd.sock <<'EOF'
{"cmd":"add","family":"inet","table":"filter","set":"blocklist_v4","ips":["203.0.113.42","203.0.113.43"],"timeout":600}
{"cmd":"list","family":"inet","table":"filter","set":"blocklist_v4"}
{"cmd":"del","family":"inet","table":"filter","set":"blocklist_v4","ips":["203.0.113.42","203.0.113.43"]}
{"cmd":"quit"}
EOF
```

## Systemd Deployment

A hardened unit file is provided in [nft-blockd.service](nft-blockd.service). It uses `Type=notify` (`NotifyAccess=main`, `WatchdogSec=30s`) for exact startup readiness and watchdog supervision, runs under `DynamicUser=yes` with only `CAP_NET_ADMIN` granted via ambient capabilities (no `setcap` required on the binary), and locks down filesystem, namespaces, address families (`AF_UNIX AF_NETLINK`), and syscalls.

```bash
sudo install -d -m 0755 /etc/nft-blockd
sudo install -m 0644 nft-blockd.toml /etc/nft-blockd/nft-blockd.toml
# Edit /etc/nft-blockd/nft-blockd.toml to configure allow_uid and allowed_sets
sudo cp nft-blockd.service /etc/systemd/system/nft-blockd.service
sudo systemctl daemon-reload
sudo systemctl enable --now nft-blockd.service
```

## Architecture

1. **Unix Socket Server ([src/server.rs](src/server.rs))**: Accepts connections under a concurrency semaphore, authenticates peer UIDs via `SO_PEERCRED`, parses bounded lines, enforces `--allowed-sets` on mutations, and maintains a pipelined writer task per client.
2. **Batch Coordinator ([src/batcher.rs](src/batcher.rs))**: Runs on the Tokio runtime, coalesces and deduplicates batched `ADD`s per `SetId`, enforces causal ordering when immediate `ADD`s or `DEL`s touch a queued IP, and flushes on deadline expiry, size threshold, or shutdown.
3. **Netlink Worker ([src/nft/mod.rs](src/nft/mod.rs), [src/nft/nlmsg.rs](src/nft/nlmsg.rs))**: Dedicated OS thread (`nft-netlink`) owning the `!Send` `mnl::Socket`, executing `GETSET` inspection, `GETSETELEM` probing/dumping, and chunked atomic `nftnl::Batch` commits.

## License

Licensed under `AGPL-3.0-only`.
