# AGENTS.md

Guidance for coding agents working in `nft-blockd-rs`.

## Overview

`nft-blockd` is a hardened Linux Unix-socket daemon (Rust 2024 edition, nightly toolchain via `rust-toolchain.toml`) that manages nftables IPv4/IPv6 blocklist sets directly over Netlink (`libnftnl` >= 1.3.0 and `libmnl`), without shelling out to `nft`.

- **Default binary:** `nft-blockd` (`src/main.rs`, `default-run = "nft-blockd"`)
- **Schema generator binary:** `gen_schema` (`src/bin/gen_schema.rs`)
- **Library root:** `src/lib.rs`

## Module Map

- `src/config.rs` — Figment (`0.10`) TOML + CLI config merging (`--config`), `#[serde(deny_unknown_fields)]`, mandatory `allow_uid` and `allowed_sets`, `SocketMode` / `AllowedUid` newtypes, and `generate_config_schema_json()`.
- `src/log_limit.rs` — Per-callsite fixed-window `tracing_subscriber::layer::Filter` rate limiter preventing `journald` spam (`SUPPRESSED_TARGET` bypasses limiting; `flush_suppressed()` runs on shutdown).
- `src/server.rs` — Tokio Unix socket server (`SO_PEERCRED` auth, bounded 1 MiB NDJSON reader, pipelined writer, connection cap).
- `src/protocol.rs` — NDJSON wire protocol parser and response formatters (`add`, `del`, `list`, `quit`).
- `src/batcher.rs` — Per-set batch coalescing, deduplication, causal flush ordering, and Netlink worker orchestration.
- `src/nft/mod.rs`, `src/nft/nlmsg.rs` — Dedicated OS thread (`nft-netlink`) owning the `!Send` `mnl::Socket`, `nftnl::Batch` transactions, `SetId`, and Netlink FFI helpers.
- `src/error.rs` — `DaemonError` and NDJSON wire error serialization.
- `src/privacy.rs` — IP-redacting `tracing_subscriber::fmt::MakeWriter` wrapper (`--privacy-logging` / `privacy_logging`).
- `src/systemd.rs` — Zero-`unsafe` systemd `sd_notify(3)` readiness, live metrics `STATUS=` reporting (`DaemonStats`), stopping, and watchdog client (`$NOTIFY_SOCKET`, `$WATCHDOG_USEC`, `$WATCHDOG_PID`).

## Safety & Lint Invariants

Enforced via `Cargo.toml` and crate-level `#![deny(...)]` in `src/lib.rs`, `src/main.rs`, and `src/bin/gen_schema.rs`:

- `unsafe_code = "deny"` — Only use narrowly scoped `#[allow(unsafe_code)]` with `// SAFETY:` comments inside `src/nft/` FFI code. Never add `unsafe` outside Netlink FFI.
- `clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic`, `clippy::indexing_slicing` are **denied** in production code. In tests, prefer `#[expect(clippy::expect_used, reason = "...")]` over `#[allow(...)]`.
- `await_holding_lock = "deny"`, `exit = "deny"`, `mem_forget = "deny"`, `unused_must_use = "deny"`.
- Error messages start lowercase with no trailing punctuation.
- Follow `rustfmt.toml` (`edition = "2024"`, `max_width = 100`, `group_imports = "StdExternalCrate"`, `imports_granularity = "Crate"`).

## Configuration & JSON Schema Workflow

- **Never hand-edit `schema/config.schema.json`.** It is generated from `RawConfig` in `src/config.rs` using `schemars` (JSON Schema Draft-07 via `SchemaSettings::draft07()`).
- Whenever adding, renaming, or changing a config option:
  1. Update `Cli`, `RawConfig` (with `///` doc comments), and `AppConfig::try_from` in `src/config.rs`.
  2. Keep `#[serde(deny_unknown_fields)]` on `RawConfig` and `Option<T>` + `#[serde(skip_serializing_if = "Option::is_none")]` on `Cli` so omitted CLI flags do not clobber TOML values.
  3. For custom schema types, set `inline_schema() -> true` and ensure array element types (e.g., `AllowedUid`, `SetId`) carry their own `description` so Taplo LSP hover works on array keys.
  4. Regenerate the schema: `cargo run --bin gen_schema`.
  5. Update `nft-blockd.toml` (commented template) and `README.md`.
- Editor schema mappings must stay in sync for both TOML LSPs:
  - `.taplo.toml` — Taplo (Neovim / VS Code)
  - `tombi.toml` — Tombi (Zed)
- Unit test `config::tests::sample_toml_and_schema_are_valid_and_in_sync` verifies that `nft-blockd.toml` parses cleanly and `schema/config.schema.json` matches `generate_config_schema_json()` verbatim.

## Verification Commands

Run as standalone commands after edits:

```bash
cargo fmt
cargo clippy --workspace --all-targets --message-format=short
cargo test
taplo check nft-blockd.toml tombi.toml
```

- All unit tests run without root or `CAP_NET_ADMIN`.
- System build deps: `libnftnl-dev` (>= 1.3.0), `libmnl-dev`, `pkg-config`.
- Dependency licenses must satisfy `deny.toml`.
