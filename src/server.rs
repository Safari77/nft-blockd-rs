use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::Path,
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, BufWriter},
    net::{UnixListener, UnixStream},
    sync::{Semaphore, mpsc, oneshot, watch},
    task::JoinSet,
};
use tracing::{debug, error, info, warn};

use crate::{
    batcher::{BatcherHandle, PendingAdd},
    config::AppConfig,
    error::DaemonError,
    nft::{AddOutcome, DelSummary, nlmsg::ListedElem},
    protocol::{
        Command, format_add_response, format_del_response, format_list_end, format_listed_elem,
        format_quit_response, parse_command,
    },
    systemd::DaemonStats,
};

const MAX_LINE_BYTES: usize = 1_048_576;
const LINE_BUF_SHRINK_THRESHOLD: usize = 64 * 1024;
const WRITER_BUF_CAPACITY: usize = 64 * 1024;
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

enum PendingResponse {
    Immediate(String),
    Add(PendingAdd),
    Del(oneshot::Receiver<Result<DelSummary, DaemonError>>),
    List(mpsc::Receiver<Result<Vec<ListedElem>, DaemonError>>),
    Bye,
}

pub fn bind_unix_socket(path: &Path, mode: u32) -> io::Result<UnixListener> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("refusing to remove non-socket path '{}'", path.display()),
                ));
            }
            fs::remove_file(path)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(listener)
}

pub async fn run_server(
    listener: UnixListener,
    config: Arc<AppConfig>,
    batcher: BatcherHandle,
    stats: Arc<DaemonStats>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let conn_sem = Arc::new(Semaphore::new(config.max_connections));
    let conn_shutdown_template = shutdown_rx.clone();
    let mut conn_tasks = JoinSet::new();

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _addr)) => {
                        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                            stats.record_connection_denied();
                            warn!("max concurrent connections reached; rejecting client");
                            drop(stream);
                            continue;
                        };

                        // Enforce SO_PEERCRED UID allowlist immediately.
                        let cred = match stream.peer_cred() {
                            Ok(c) => c,
                            Err(e) => {
                                stats.record_connection_denied();
                                warn!(error = %e, "failed to read SO_PEERCRED; dropping client");
                                drop(permit);
                                continue;
                            }
                        };

                        let uid = cred.uid();
                        let pid = cred.pid();
                        if !config.allowed_uids.contains(&uid) {
                            stats.record_connection_denied();
                            warn!(uid, pid = ?pid, "unauthorized UID rejected by SO_PEERCRED");
                            drop(permit);
                            continue;
                        }

                        debug!(uid, pid = ?pid, "accepted authorized client");
                        let conn_guard = stats.connection_accepted();
                        let cfg = Arc::clone(&config);
                        let b = batcher.clone();
                        let conn_stats = Arc::clone(&stats);
                        let conn_shutdown = conn_shutdown_template.clone();
                        conn_tasks.spawn(async move {
                            handle_connection(stream, uid, cfg, b, conn_stats, conn_shutdown).await;
                            drop(conn_guard);
                            drop(permit);
                        });
                    }
                    Err(e) => {
                        error!(error = %e, "unix socket accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
            Some(join_res) = conn_tasks.join_next(), if !conn_tasks.is_empty() => {
                if let Err(e) = join_res
                    && e.is_panic()
                {
                    error!(error = %e, "client connection task panicked");
                }
            }
            () = wait_for_shutdown(&mut shutdown_rx) => {
                info!("stop signal received; no longer accepting connections");
                break;
            }
        }
    }

    if !conn_tasks.is_empty() {
        info!(active_tasks = conn_tasks.len(), "draining active client connections");
        let drain = async {
            while let Some(join_res) = conn_tasks.join_next().await {
                if let Err(e) = join_res
                    && e.is_panic()
                {
                    error!(error = %e, "client connection task panicked during shutdown");
                }
            }
        };
        if tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, drain).await.is_err() {
            warn!(
                remaining = conn_tasks.len(),
                "timed out waiting for client connections to drain; aborting remaining tasks"
            );
            conn_tasks.abort_all();
            while conn_tasks.join_next().await.is_some() {}
        }
    }
}

async fn handle_connection(
    stream: UnixStream,
    uid: u32,
    config: Arc<AppConfig>,
    batcher: BatcherHandle,
    stats: Arc<DaemonStats>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let (read_half, write_half) = stream.into_split();
    let (resp_tx, resp_rx) = mpsc::channel::<PendingResponse>(config.max_in_flight);

    let writer_task =
        tokio::spawn(run_connection_writer(write_half, uid, resp_rx, Arc::clone(&stats)));

    let mut reader = BufReader::new(read_half);
    let mut line_buf = Vec::with_capacity(256);

    loop {
        if line_buf.capacity() > LINE_BUF_SHRINK_THRESHOLD {
            line_buf = Vec::with_capacity(256);
        } else {
            line_buf.clear();
        }

        let read_res = tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown_rx) => {
                debug!(uid, "closing client connection on daemon shutdown");
                break;
            }
            res = read_bounded_line(&mut reader, &mut line_buf, MAX_LINE_BYTES) => res,
        };

        match read_res {
            Ok(LineRead::Eof) => break,
            Ok(LineRead::TooLong) => {
                let err_line = wire_error_line(
                    &DaemonError::BadRequest("line exceeds maximum length".to_owned()),
                    &stats,
                );
                if resp_tx.send(PendingResponse::Immediate(err_line)).await.is_err() {
                    break;
                }
            }
            Ok(LineRead::Line) => {
                let Ok(decoded) = std::str::from_utf8(&line_buf) else {
                    let err_line = wire_error_line(
                        &DaemonError::BadRequest("invalid UTF-8 input".to_owned()),
                        &stats,
                    );
                    if resp_tx.send(PendingResponse::Immediate(err_line)).await.is_err() {
                        break;
                    }
                    continue;
                };

                let line = decoded.trim();
                if line.is_empty() {
                    continue;
                }

                let cmd = match parse_command(
                    line,
                    config.default_timeout,
                    config.max_timeout,
                    config.batch_by_default,
                ) {
                    Ok(c) => c,
                    Err(e) => {
                        let err_line = wire_error_line(&e, &stats);
                        if resp_tx.send(PendingResponse::Immediate(err_line)).await.is_err() {
                            break;
                        }
                        continue;
                    }
                };

                if !dispatch_command(cmd, uid, &config, &batcher, &stats, &resp_tx).await {
                    break;
                }
            }
            Err(e) => {
                debug!(uid, error = %e, "client read error");
                break;
            }
        }
    }

    drop(resp_tx);
    let _ = writer_task.await;
    debug!(uid, "client disconnected");
}

async fn run_connection_writer(
    write_half: tokio::net::unix::OwnedWriteHalf,
    uid: u32,
    mut resp_rx: mpsc::Receiver<PendingResponse>,
    stats: Arc<DaemonStats>,
) {
    let mut writer = BufWriter::with_capacity(WRITER_BUF_CAPACITY, write_half);

    while let Some(item) = resp_rx.recv().await {
        let write_res: io::Result<bool> = match item {
            PendingResponse::Immediate(line) => {
                writer.write_all(line.as_bytes()).await.map(|()| true)
            }
            PendingResponse::Add(pending_add) => {
                let line = resolve_add_response(pending_add, &stats).await;
                writer.write_all(line.as_bytes()).await.map(|()| true)
            }
            PendingResponse::Del(rx) => {
                let line = match rx.await {
                    Ok(Ok(summary)) => format_del_response(&summary.deleted, &summary.not_found),
                    Ok(Err(e)) => wire_error_line(&e, &stats),
                    Err(_) => wire_error_line(
                        &DaemonError::Internal("request cancelled".to_owned()),
                        &stats,
                    ),
                };
                writer.write_all(line.as_bytes()).await.map(|()| true)
            }
            PendingResponse::List(mut chunk_rx) => {
                write_list_stream(&mut writer, &mut chunk_rx, &stats).await.map(|()| true)
            }
            PendingResponse::Bye => {
                writer.write_all(format_quit_response().as_bytes()).await.map(|()| false)
            }
        };

        match write_res {
            Ok(keep_going) => {
                // Flush whenever no more responses are immediately ready (preserves throughput when pipelined).
                if resp_rx.is_empty()
                    && let Err(e) = writer.flush().await
                {
                    debug!(uid, error = %e, "client write flush failed");
                    break;
                }
                if !keep_going {
                    let _ = writer.flush().await;
                    break;
                }
            }
            Err(e) => {
                debug!(uid, error = %e, "client write failed");
                break;
            }
        }
    }

    let _ = writer.flush().await;
}

async fn resolve_add_response(pending: PendingAdd, stats: &DaemonStats) -> String {
    match pending {
        PendingAdd::Immediate(rx) => match rx.await {
            Ok(Ok(summary)) => format_add_response(&summary.added, &summary.existed),
            Ok(Err(e)) => wire_error_line(&e, stats),
            Err(_) => {
                wire_error_line(&DaemonError::Internal("request cancelled".to_owned()), stats)
            }
        },
        PendingAdd::Batched(rxs) => {
            let mut added = Vec::new();
            let mut existed = Vec::new();
            for (ip, rx) in rxs {
                match rx.await {
                    Ok(Ok(AddOutcome::Added)) => added.push(ip),
                    Ok(Ok(AddOutcome::Existed)) => existed.push(ip),
                    Ok(Err(e)) => return wire_error_line(&e, stats),
                    Err(_) => {
                        return wire_error_line(
                            &DaemonError::Internal("request cancelled".to_owned()),
                            stats,
                        );
                    }
                }
            }
            format_add_response(&added, &existed)
        }
    }
}

/// Returns `true` to keep reading commands from the client, or `false` to close the connection.
async fn dispatch_command(
    cmd: Command,
    uid: u32,
    config: &AppConfig,
    batcher: &BatcherHandle,
    stats: &DaemonStats,
    resp_tx: &mpsc::Sender<PendingResponse>,
) -> bool {
    match cmd {
        Command::Add { set_id, ips, timeout, batch } => {
            if !config.is_set_allowed(&set_id) {
                warn!(uid, set = %set_id, "ADD rejected by allowed_sets policy");
                let err_line = wire_error_line(
                    &DaemonError::Forbidden(format!(
                        "modification of set '{set_id}' is not allowed"
                    )),
                    stats,
                );
                return resp_tx.send(PendingResponse::Immediate(err_line)).await.is_ok();
            }
            let pending = match batcher.enqueue_add(set_id, ips, timeout, batch).await {
                Ok(p) => PendingResponse::Add(p),
                Err(e) => PendingResponse::Immediate(wire_error_line(&e, stats)),
            };
            resp_tx.send(pending).await.is_ok()
        }
        Command::Del { set_id, ips } => {
            if !config.is_set_allowed(&set_id) {
                warn!(uid, set = %set_id, "DEL rejected by allowed_sets policy");
                let err_line = wire_error_line(
                    &DaemonError::Forbidden(format!(
                        "modification of set '{set_id}' is not allowed"
                    )),
                    stats,
                );
                return resp_tx.send(PendingResponse::Immediate(err_line)).await.is_ok();
            }
            let pending = match batcher.enqueue_del(set_id, ips).await {
                Ok(rx) => PendingResponse::Del(rx),
                Err(e) => PendingResponse::Immediate(wire_error_line(&e, stats)),
            };
            resp_tx.send(pending).await.is_ok()
        }
        Command::List { set_id } => {
            if !config.allow_list {
                warn!(uid, set = %set_id, "LIST rejected by allow_list policy");
                let err_line = wire_error_line(
                    &DaemonError::Forbidden("LIST command is disabled by server policy".to_owned()),
                    stats,
                );
                return resp_tx.send(PendingResponse::Immediate(err_line)).await.is_ok();
            }
            if !config.is_set_allowed(&set_id) {
                warn!(uid, set = %set_id, "LIST rejected by allowed_sets policy");
                let err_line = wire_error_line(
                    &DaemonError::Forbidden(format!("listing set '{set_id}' is not allowed")),
                    stats,
                );
                return resp_tx.send(PendingResponse::Immediate(err_line)).await.is_ok();
            }
            let pending = match batcher.enqueue_list(set_id).await {
                Ok(rx) => PendingResponse::List(rx),
                Err(e) => PendingResponse::Immediate(wire_error_line(&e, stats)),
            };
            resp_tx.send(pending).await.is_ok()
        }
        Command::Quit => {
            let _ = resp_tx.send(PendingResponse::Bye).await;
            false
        }
    }
}

async fn write_list_stream(
    writer: &mut BufWriter<tokio::net::unix::OwnedWriteHalf>,
    chunk_rx: &mut mpsc::Receiver<Result<Vec<ListedElem>, DaemonError>>,
    stats: &DaemonStats,
) -> io::Result<()> {
    let mut total: u64 = 0;

    while let Some(item) = chunk_rx.recv().await {
        match item {
            Ok(elems) => {
                for elem in elems {
                    let line = format_listed_elem(&elem);
                    writer.write_all(line.as_bytes()).await?;
                    total = total.saturating_add(1);
                }
            }
            Err(e) => {
                writer.write_all(wire_error_line(&e, stats).as_bytes()).await?;
                return Ok(());
            }
        }
    }

    let end_line = format_list_end(total);
    writer.write_all(end_line.as_bytes()).await?;
    Ok(())
}

fn wire_error_line(err: &DaemonError, stats: &DaemonStats) -> String {
    stats.record_error_line();
    err.to_wire_line()
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

enum LineRead {
    Line,
    Eof,
    TooLong,
}

/// Reads a `\n`-delimited line while capping memory at `max_bytes` (never panics or OOMs).
async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<LineRead> {
    let mut overflowed = false;

    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if overflowed {
                return Ok(LineRead::TooLong);
            }
            if out.is_empty() {
                return Ok(LineRead::Eof);
            }
            return Ok(LineRead::Line);
        }

        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if !overflowed {
                let chunk = available.get(..pos).unwrap_or(&[]);
                if out.len().saturating_add(chunk.len()) > max_bytes {
                    overflowed = true;
                } else {
                    out.extend_from_slice(chunk);
                }
            }
            let consume_len = pos.saturating_add(1);
            reader.consume(consume_len);
            return Ok(if overflowed { LineRead::TooLong } else { LineRead::Line });
        }

        if !overflowed {
            if out.len().saturating_add(available.len()) > max_bytes {
                overflowed = true;
                out.clear();
            } else {
                out.extend_from_slice(available);
            }
        }
        let len = available.len();
        reader.consume(len);
    }
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "unit tests assert test setup invariants")]
mod tests {
    use std::{
        collections::HashSet,
        path::PathBuf,
        str::FromStr,
        sync::atomic::{AtomicU64, Ordering},
        time::Duration,
    };

    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    use super::*;
    use crate::{
        batcher::{BatcherSystem, NetlinkBackend},
        config::SocketMode,
        log_limit::LogRateLimitConfig,
        nft::{
            AddSummary, TimeoutPolicy,
            nlmsg::{ElemSpec, IpKind, KernelSetInfo, SetId},
        },
        systemd::StatsSnapshot,
    };

    struct StubBackend;

    impl NetlinkBackend for StubBackend {
        fn inspect_set(
            &mut self,
            _id: &SetId,
            _expected_ip_kind: Option<IpKind>,
        ) -> Result<KernelSetInfo, DaemonError> {
            Ok(KernelSetInfo {
                key_kind: Some(IpKind::V4),
                has_timeout: true,
                default_timeout_ms: Some(3_600_000),
            })
        }

        fn add_immediate_many_with_policy(
            &mut self,
            _id: &SetId,
            ips: &[std::net::IpAddr],
            _timeout: Option<Duration>,
            _policy: TimeoutPolicy,
        ) -> Result<AddSummary, DaemonError> {
            Ok(AddSummary { added: ips.to_vec(), existed: Vec::new() })
        }

        fn add_batch_validated(
            &mut self,
            _id: &SetId,
            entries: &[ElemSpec],
        ) -> Result<std::collections::HashMap<std::net::IpAddr, AddOutcome>, DaemonError> {
            Ok(entries.iter().map(|e| (e.ip, AddOutcome::Added)).collect())
        }

        fn delete_ips(
            &mut self,
            _id: &SetId,
            ips: &[std::net::IpAddr],
        ) -> Result<DelSummary, DaemonError> {
            Ok(DelSummary { deleted: ips.to_vec(), not_found: Vec::new() })
        }

        fn list_set<F>(&mut self, _id: &SetId, _on_chunk: F) -> Result<(), DaemonError>
        where
            F: FnMut(Vec<ListedElem>) -> Result<bool, DaemonError>,
        {
            Ok(())
        }
    }

    fn make_test_config(sock_path: PathBuf, uid: u32, allow_list: bool) -> Arc<AppConfig> {
        Arc::new(AppConfig {
            socket: sock_path,
            socket_mode: SocketMode::DEFAULT,
            allowed_uids: HashSet::from([uid]),
            allowed_sets: HashSet::from([
                SetId::from_str("inet/filter/block4").expect("valid SetId")
            ]),
            allow_list,
            batch_window: Duration::from_millis(100),
            batch_by_default: false,
            max_batch_size: 100,
            kernel_chunk_size: 100,
            default_timeout: None,
            max_timeout: None,
            require_timeout: false,
            max_in_flight: 16,
            max_connections: 1,
            log_rate_limit: LogRateLimitConfig::default(),
            privacy_logging: false,
        })
    }

    fn test_socket_path(label: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir()
            .join(format!("nft-blockd-server-{label}-{}-{id}.sock", std::process::id()))
    }

    #[tokio::test]
    async fn tracks_active_accepted_denied_connections_and_error_lines() {
        let sock_path = test_socket_path("stats");
        let listener = bind_unix_socket(&sock_path, 0o600).expect("bind test unix socket");
        let current_uid = listener
            .local_addr()
            .ok()
            .and_then(|_| fs::metadata(&sock_path).ok())
            .map(|m| std::os::unix::fs::MetadataExt::uid(&m))
            .expect("read socket owner uid");

        let config = make_test_config(sock_path.clone(), current_uid, true);

        let stats = DaemonStats::new();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_task = tokio::spawn(run_server(
            listener,
            Arc::clone(&config),
            BatcherHandle::closed_for_test(),
            Arc::clone(&stats),
            shutdown_rx,
        ));

        // 1. Authorized connection is accepted.
        let client1 = UnixStream::connect(&sock_path).await.expect("connect client1");
        let (r1, mut w1) = client1.into_split();
        let mut r1 = BufReader::new(r1);

        // Send a malformed JSON line and a forbidden ADD line -> 2 error lines.
        w1.write_all(b"not-json\n").await.expect("write bad json");
        w1.write_all(
            br#"{"cmd":"add","family":"inet","table":"filter","set":"forbidden","ip":"192.0.2.1"}"#,
        )
        .await
        .expect("write forbidden add");
        w1.write_all(b"\n").await.expect("write newline");

        let mut line = String::new();
        r1.read_line(&mut line).await.expect("read first error");
        assert!(line.contains("\"ok\":false"), "expected error JSON: {line}");
        line.clear();
        r1.read_line(&mut line).await.expect("read second error");
        assert!(line.contains("\"error\":\"forbidden\""), "expected forbidden JSON: {line}");

        // 2. Second concurrent connection exceeds max_connections=1 -> denied.
        let _client2 = UnixStream::connect(&sock_path).await.expect("connect client2");
        tokio::time::timeout(Duration::from_secs(1), async {
            while stats.snapshot().denied_connections < 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("denied connection should be recorded");

        assert_eq!(
            stats.snapshot(),
            StatsSnapshot {
                active_connections: 1,
                accepted_connections: 1,
                denied_connections: 1,
                added_ipv4: 0,
                added_ipv6: 0,
                error_lines: 2,
            }
        );

        // 3. Cleanly quit client1 and verify active_connections returns to 0.
        w1.write_all(b"{\"cmd\":\"quit\"}\n").await.expect("write quit");
        line.clear();
        r1.read_line(&mut line).await.expect("read quit ack");
        assert!(line.contains("\"cmd\":\"quit\""));
        drop(w1);
        drop(r1);

        tokio::time::timeout(Duration::from_secs(1), async {
            while stats.snapshot().active_connections > 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("active_connections should return to 0");

        let _ = shutdown_tx.send(true);
        let _ = server_task.await;
        let _ = fs::remove_file(&sock_path);
    }

    #[tokio::test]
    async fn list_enforces_allowed_sets_and_allow_list_toggle() {
        // Case 1: allow_list = true -> unlisted set returns 403 forbidden, allowed set succeeds.
        let sock_allowed = test_socket_path("list-allowed");
        let listener = bind_unix_socket(&sock_allowed, 0o600).expect("bind unix socket");
        let uid =
            std::os::unix::fs::MetadataExt::uid(&fs::metadata(&sock_allowed).expect("stat socket"));
        let config = make_test_config(sock_allowed.clone(), uid, true);
        let stats = DaemonStats::new();
        let batcher_sys = BatcherSystem::spawn_with_backend(
            Duration::from_millis(50),
            100,
            TimeoutPolicy::default(),
            Arc::clone(&stats),
            || Ok(StubBackend),
        )
        .expect("spawn stub batcher");

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_task = tokio::spawn(run_server(
            listener,
            config,
            batcher_sys.handle.clone(),
            stats,
            shutdown_rx,
        ));

        let client = UnixStream::connect(&sock_allowed).await.expect("connect");
        let (r, mut w) = client.into_split();
        let mut r = BufReader::new(r);

        w.write_all(
            b"{\"cmd\":\"list\",\"family\":\"inet\",\"table\":\"filter\",\"set\":\"unlisted\"}\n",
        )
        .await
        .expect("write unlisted list");
        let mut line = String::new();
        r.read_line(&mut line).await.expect("read unlisted reply");
        assert!(
            line.contains("\"code\":403") && line.contains("\"error\":\"forbidden\""),
            "unlisted LIST must return 403 forbidden, got: {line}"
        );

        w.write_all(
            b"{\"cmd\":\"list\",\"family\":\"inet\",\"table\":\"filter\",\"set\":\"block4\"}\n",
        )
        .await
        .expect("write allowed list");
        line.clear();
        r.read_line(&mut line).await.expect("read allowed list reply");
        assert!(
            line.contains("\"ok\":true") && line.contains("\"cmd\":\"list\""),
            "allowed LIST must succeed, got: {line}"
        );

        let _ = shutdown_tx.send(true);
        let _ = server_task.await;
        batcher_sys.shutdown().await;
        let _ = fs::remove_file(&sock_allowed);

        // Case 2: allow_list = false -> even an allowed set returns 403 forbidden.
        let sock_disabled = test_socket_path("list-disabled");
        let listener = bind_unix_socket(&sock_disabled, 0o600).expect("bind unix socket");
        let config = make_test_config(sock_disabled.clone(), uid, false);
        let stats = DaemonStats::new();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_task = tokio::spawn(run_server(
            listener,
            config,
            BatcherHandle::closed_for_test(),
            stats,
            shutdown_rx,
        ));

        let client = UnixStream::connect(&sock_disabled).await.expect("connect");
        let (r, mut w) = client.into_split();
        let mut r = BufReader::new(r);

        w.write_all(
            b"{\"cmd\":\"list\",\"family\":\"inet\",\"table\":\"filter\",\"set\":\"block4\"}\n",
        )
        .await
        .expect("write disabled list");
        line.clear();
        r.read_line(&mut line).await.expect("read disabled reply");
        assert!(
            line.contains("\"code\":403") && line.contains("\"error\":\"forbidden\""),
            "LIST with allow_list=false must return 403 forbidden, got: {line}"
        );

        let _ = shutdown_tx.send(true);
        let _ = server_task.await;
        let _ = fs::remove_file(&sock_disabled);
    }

    #[tokio::test]
    async fn shutdown_completes_promptly_with_persistent_idle_client() {
        let sock_path = test_socket_path("shutdown-idle");
        let listener = bind_unix_socket(&sock_path, 0o600).expect("bind test unix socket");
        let uid =
            std::os::unix::fs::MetadataExt::uid(&fs::metadata(&sock_path).expect("stat socket"));
        let config = make_test_config(sock_path.clone(), uid, true);
        let stats = DaemonStats::new();
        let batcher_sys = BatcherSystem::spawn_with_backend(
            Duration::from_millis(50),
            100,
            TimeoutPolicy::default(),
            Arc::clone(&stats),
            || Ok(StubBackend),
        )
        .expect("spawn stub batcher");

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_task = tokio::spawn(run_server(
            listener,
            config,
            batcher_sys.handle.clone(),
            Arc::clone(&stats),
            shutdown_rx,
        ));

        // Keep a persistent idle client connected without sending quit or closing its socket.
        let _persistent_client = UnixStream::connect(&sock_path).await.expect("connect client");
        tokio::time::timeout(Duration::from_secs(1), async {
            while stats.snapshot().active_connections < 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("persistent client should be accepted");

        // Trigger daemon shutdown and verify both run_server and batcher_sys.shutdown complete
        // well within 1 second despite the open idle client connection.
        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), async {
            server_task.await.expect("server task should join cleanly");
            batcher_sys.shutdown().await;
        })
        .await
        .expect("server and batcher must shut down without hanging on idle client");

        assert_eq!(stats.snapshot().active_connections, 0);
        let _ = fs::remove_file(&sock_path);
    }
}
