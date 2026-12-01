//! Zero-`unsafe` systemd `sd_notify(3)` readiness, status, stopping, metrics, and watchdog client.

#[cfg(target_os = "linux")]
use std::{
    ffi::OsStr,
    os::{
        linux::net::SocketAddrExt,
        unix::{
            ffi::OsStrExt,
            net::{SocketAddr, UnixDatagram},
        },
    },
};
use std::{
    fmt::Write as _,
    future::Future,
    io,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{Notify, watch},
    time::{Instant, MissedTickBehavior},
};
use tracing::warn;

/// Minimum watchdog heartbeat interval to avoid busy-looping on tiny timeouts.
const MIN_WATCHDOG_INTERVAL: Duration = Duration::from_millis(1);

/// Default minimum interval between consecutive `STATUS=` updates sent to systemd.
pub const DEFAULT_STATUS_UPDATE_INTERVAL: Duration = Duration::from_secs(1);

/// Point-in-time snapshot of live daemon statistics shown in systemd's `STATUS=` line.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StatsSnapshot {
    /// Current number of active concurrent client connections.
    pub active_connections: usize,
    /// Total number of authorized client connections accepted on the Unix socket.
    pub accepted_connections: u64,
    /// Total number of client connections rejected (UID auth, peercred error, or connection cap).
    pub denied_connections: u64,
    /// Total number of IPv4 addresses newly added to nftables sets.
    pub added_ipv4: u64,
    /// Total number of IPv6 addresses newly added to nftables sets.
    pub added_ipv6: u64,
    /// Total number of NDJSON error response lines emitted to clients.
    pub error_lines: u64,
}

impl StatsSnapshot {
    /// Formats a single-line systemd `STATUS=` message combining `prefix` with live statistics.
    #[must_use]
    pub fn format_status(&self, prefix: &str) -> String {
        format!(
            "{prefix} | conns: {} (accepted: {}, denied: {}) | added: {} v4, {} v6 | errors: {}",
            self.active_connections,
            self.accepted_connections,
            self.denied_connections,
            self.added_ipv4,
            self.added_ipv6,
            self.error_lines,
        )
    }
}

/// Thread-safe live runtime counters for systemd `STATUS=` reporting.
#[derive(Debug, Default)]
pub struct DaemonStats {
    active_connections: AtomicUsize,
    accepted_connections: AtomicU64,
    denied_connections: AtomicU64,
    added_ipv4: AtomicU64,
    added_ipv6: AtomicU64,
    error_lines: AtomicU64,
    changed: Notify,
}

impl DaemonStats {
    /// Creates a zero-initialized shared stats tracker.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Records an accepted client connection and returns a RAII guard that decrements the
    /// concurrent connection counter when dropped.
    #[must_use]
    pub fn connection_accepted(self: &Arc<Self>) -> ConnectionGuard {
        self.accepted_connections.fetch_add(1, Ordering::Relaxed);
        self.active_connections.fetch_add(1, Ordering::Relaxed);
        self.changed.notify_one();
        ConnectionGuard { stats: Arc::clone(self) }
    }

    /// Records a denied socket connection (connection cap, `SO_PEERCRED` error, or rejected UID).
    pub fn record_connection_denied(&self) {
        self.denied_connections.fetch_add(1, Ordering::Relaxed);
        self.changed.notify_one();
    }

    /// Records newly added IPv4 and IPv6 addresses in a single batched atomic update.
    pub fn record_added_ips(&self, ips: impl IntoIterator<Item = IpAddr>) {
        let mut v4: u64 = 0;
        let mut v6: u64 = 0;
        for ip in ips {
            match ip {
                IpAddr::V4(_) => v4 = v4.saturating_add(1),
                IpAddr::V6(_) => v6 = v6.saturating_add(1),
            }
        }
        if v4 > 0 {
            self.added_ipv4.fetch_add(v4, Ordering::Relaxed);
        }
        if v6 > 0 {
            self.added_ipv6.fetch_add(v6, Ordering::Relaxed);
        }
        if v4 > 0 || v6 > 0 {
            self.changed.notify_one();
        }
    }

    /// Records a single NDJSON error response line sent to a client.
    pub fn record_error_line(&self) {
        self.error_lines.fetch_add(1, Ordering::Relaxed);
        self.changed.notify_one();
    }

    /// Returns a point-in-time snapshot of all counters.
    #[must_use]
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            active_connections: self.active_connections.load(Ordering::Relaxed),
            accepted_connections: self.accepted_connections.load(Ordering::Relaxed),
            denied_connections: self.denied_connections.load(Ordering::Relaxed),
            added_ipv4: self.added_ipv4.load(Ordering::Relaxed),
            added_ipv6: self.added_ipv6.load(Ordering::Relaxed),
            error_lines: self.error_lines.load(Ordering::Relaxed),
        }
    }

    async fn notified(&self) {
        self.changed.notified().await;
    }
}

/// RAII guard tracking an active concurrent client connection.
#[derive(Debug)]
pub struct ConnectionGuard {
    stats: Arc<DaemonStats>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.stats.active_connections.fetch_sub(1, Ordering::Relaxed);
        self.stats.changed.notify_one();
    }
}

/// Client for sending datagrams to systemd's `$NOTIFY_SOCKET`.
///
/// When `$NOTIFY_SOCKET` is unset or empty, all notification methods succeed as no-ops and return
/// `Ok(false)`.
#[derive(Debug, Clone)]
pub struct Notifier {
    #[cfg(target_os = "linux")]
    target: Option<SocketAddr>,
}

impl Notifier {
    /// Returns a disabled no-op notifier.
    #[must_use]
    pub const fn disabled() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self { target: None }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self {}
        }
    }

    /// Reads `$NOTIFY_SOCKET` once from the process environment.
    ///
    /// Call this early during single-threaded startup before spawning worker threads.
    /// Returns a disabled no-op notifier when `$NOTIFY_SOCKET` is unset or empty.
    ///
    /// # Errors
    ///
    /// Returns an error if `$NOTIFY_SOCKET` is set to an unsupported address family or invalid
    /// Unix socket address.
    pub fn from_env() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            match std::env::var_os("NOTIFY_SOCKET") {
                None => Ok(Self::disabled()),
                Some(raw) if raw.is_empty() => Ok(Self::disabled()),
                Some(raw) => Self::from_socket_addr_bytes(raw.as_encoded_bytes()),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(Self::disabled())
        }
    }

    /// Constructs a notifier from raw `$NOTIFY_SOCKET` bytes (`/...` filesystem path or `@...`
    /// Linux abstract namespace socket).
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] for empty or degenerate addresses (`""`, `"/"`,
    /// `"@"`), [`io::ErrorKind::Unsupported`] for unsupported address families (such as relative
    /// paths or `vsock:`), or any OS socket address construction error.
    #[cfg(target_os = "linux")]
    pub fn from_socket_addr_bytes(bytes: &[u8]) -> io::Result<Self> {
        let addr = match bytes.first() {
            Some(b'/') => {
                if bytes.len() < 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "NOTIFY_SOCKET path must not be root",
                    ));
                }
                SocketAddr::from_pathname(OsStr::from_bytes(bytes))?
            }
            Some(b'@') => {
                let name = bytes.get(1..).unwrap_or_default();
                if name.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "NOTIFY_SOCKET abstract name must not be empty",
                    ));
                }
                SocketAddr::from_abstract_name(name)?
            }
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "NOTIFY_SOCKET must not be empty",
                ));
            }
            Some(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "unsupported NOTIFY_SOCKET address family (expected '/' or '@')",
                ));
            }
        };
        Ok(Self { target: Some(addr) })
    }

    /// Returns `true` if a notification socket is configured.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.target.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    /// Sends a raw newline-separated `KEY=VALUE` state payload to `$NOTIFY_SOCKET`.
    ///
    /// Returns `Ok(false)` when no notification socket is configured and `Ok(true)` when the
    /// datagram was sent.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if `state` is empty, [`io::ErrorKind::WriteZero`]
    /// on a short datagram write, or any underlying socket I/O error.
    pub fn notify(&self, state: &str) -> io::Result<bool> {
        if state.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "notification state must not be empty",
            ));
        }

        #[cfg(target_os = "linux")]
        {
            let Some(ref target) = self.target else {
                return Ok(false);
            };
            let sock = UnixDatagram::unbound()?;
            let payload = state.as_bytes();
            let written = sock.send_to_addr(payload, target)?;
            if written != payload.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short datagram write to NOTIFY_SOCKET",
                ));
            }
            Ok(true)
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = state;
            Ok(false)
        }
    }

    /// Signals that startup finished and the daemon is ready to serve (`READY=1`).
    ///
    /// # Errors
    ///
    /// Returns any socket error encountered while sending the notification.
    pub fn ready(&self) -> io::Result<bool> {
        self.notify("READY=1")
    }

    /// Signals readiness together with a single-line human-readable status message.
    ///
    /// # Errors
    ///
    /// Returns any socket error encountered while sending the notification.
    pub fn ready_with_status(&self, status: &str) -> io::Result<bool> {
        let mut payload = String::with_capacity("READY=1\nSTATUS=".len() + status.len());
        payload.push_str("READY=1\nSTATUS=");
        push_sanitized_status(&mut payload, status);
        self.notify(&payload)
    }

    /// Updates the single-line human-readable status shown in `systemctl status`.
    ///
    /// # Errors
    ///
    /// Returns any socket error encountered while sending the notification.
    pub fn status(&self, status: &str) -> io::Result<bool> {
        let mut payload = String::with_capacity("STATUS=".len() + status.len());
        payload.push_str("STATUS=");
        push_sanitized_status(&mut payload, status);
        self.notify(&payload)
    }

    /// Reports a fatal startup or runtime failure (`STATUS=...` and optional `ERRNO=...`).
    ///
    /// # Errors
    ///
    /// Returns any socket error encountered while sending the notification.
    pub fn error_status(&self, status: &str, errno: Option<i32>) -> io::Result<bool> {
        let mut payload = String::with_capacity("STATUS=".len() + status.len() + 20);
        payload.push_str("STATUS=");
        push_sanitized_status(&mut payload, status);
        if let Some(code) = errno
            && code > 0
        {
            let _ = write!(payload, "\nERRNO={code}");
        }
        self.notify(&payload)
    }

    /// Signals that graceful shutdown has started (`STOPPING=1`).
    ///
    /// # Errors
    ///
    /// Returns any socket error encountered while sending the notification.
    pub fn stopping(&self) -> io::Result<bool> {
        self.notify("STOPPING=1")
    }

    /// Signals that graceful shutdown has started together with a status message.
    ///
    /// # Errors
    ///
    /// Returns any socket error encountered while sending the notification.
    pub fn stopping_with_status(&self, status: &str) -> io::Result<bool> {
        let mut payload = String::with_capacity("STOPPING=1\nSTATUS=".len() + status.len());
        payload.push_str("STOPPING=1\nSTATUS=");
        push_sanitized_status(&mut payload, status);
        self.notify(&payload)
    }

    /// Sends a watchdog keep-alive ping (`WATCHDOG=1`).
    ///
    /// # Errors
    ///
    /// Returns any socket error encountered while sending the notification.
    pub fn watchdog(&self) -> io::Result<bool> {
        self.notify("WATCHDOG=1")
    }

    /// Immediately triggers systemd's configured watchdog failure action (`WATCHDOG=trigger`).
    ///
    /// # Errors
    ///
    /// Returns any socket error encountered while sending the notification.
    pub fn watchdog_trigger(&self) -> io::Result<bool> {
        self.notify("WATCHDOG=trigger")
    }

    /// Requests a timeout extension for the current service state (`EXTEND_TIMEOUT_USEC=...`).
    ///
    /// # Errors
    ///
    /// Returns any socket error encountered while sending the notification.
    pub fn extend_timeout(&self, extra: Duration) -> io::Result<bool> {
        let usec = u64::try_from(extra.as_micros()).unwrap_or(u64::MAX);
        self.notify(&format!("EXTEND_TIMEOUT_USEC={usec}"))
    }
}

/// Reads `$WATCHDOG_USEC` (and validates optional `$WATCHDOG_PID`) once from the environment.
///
/// Returns `Some(timeout)` when the systemd watchdog is enabled for the current process.
#[must_use]
pub fn watchdog_timeout_from_env() -> Option<Duration> {
    let usec = std::env::var("WATCHDOG_USEC").ok();
    let pid = std::env::var("WATCHDOG_PID").ok();
    parse_watchdog_timeout(usec.as_deref(), pid.as_deref(), std::process::id())
}

/// Computes the watchdog ping interval (`timeout / 2`, clamped to at least 1 ms).
#[must_use]
pub fn watchdog_heartbeat_interval(timeout: Duration) -> Duration {
    (timeout / 2).max(MIN_WATCHDOG_INTERVAL)
}

/// Spawns a background Tokio task that sends throttled `STATUS=` updates whenever [`DaemonStats`]
/// counters change, exiting cleanly when `shutdown_rx` fires.
pub fn spawn_status_task(
    notifier: Notifier,
    stats: Arc<DaemonStats>,
    prefix: String,
    initial_sent: StatsSnapshot,
    min_interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last_sent = initial_sent;

        loop {
            let current = stats.snapshot();
            if current != last_sent {
                if let Err(err) = notifier.status(&current.format_status(&prefix)) {
                    warn!(error = %err, "failed to send systemd STATUS notification");
                }
                last_sent = current;

                if !min_interval.is_zero() {
                    tokio::select! {
                        () = tokio::time::sleep(min_interval) => {}
                        res = shutdown_rx.changed() => {
                            if res.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                    }
                }
                continue;
            }

            tokio::select! {
                () = stats.notified() => {}
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    })
}

/// Spawns a background Tokio task that sends `WATCHDOG=1` at half the configured watchdog timeout
/// until `shutdown_rx` signals shutdown.
pub fn spawn_watchdog_task(
    notifier: Notifier,
    timeout: Duration,
    shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    spawn_watchdog_task_with_liveness(notifier, timeout, shutdown_rx, || async { true })
}

/// Spawns a background Tokio task that runs `liveness_check` on each watchdog tick and sends
/// `WATCHDOG=1` only when the probe succeeds within half the tick period, ensuring a wedged
/// worker thread is not masked from systemd's watchdog.
pub fn spawn_watchdog_task_with_liveness<F, Fut>(
    notifier: Notifier,
    timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
    mut liveness_check: F,
) -> tokio::task::JoinHandle<()>
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = bool> + Send,
{
    let period = watchdog_heartbeat_interval(timeout);
    let probe_budget = (period / 2).max(MIN_WATCHDOG_INTERVAL);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval_at(Instant::now() + period, period);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let healthy = tokio::select! {
                        biased;
                        () = wait_for_shutdown(&mut shutdown_rx) => {
                            break;
                        }
                        probe_res = tokio::time::timeout(probe_budget, liveness_check()) => {
                            matches!(probe_res, Ok(true))
                        }
                    };

                    if healthy {
                        if let Err(err) = notifier.watchdog() {
                            warn!(error = %err, "failed to send systemd WATCHDOG=1 notification");
                        }
                    } else {
                        warn!(
                            probe_budget_ms = u64::try_from(probe_budget.as_millis()).unwrap_or(u64::MAX),
                            "worker liveness probe failed or timed out; withholding WATCHDOG=1"
                        );
                    }
                }
                () = wait_for_shutdown(&mut shutdown_rx) => {
                    break;
                }
            }
        }
    })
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

fn parse_watchdog_timeout(
    usec_raw: Option<&str>,
    pid_raw: Option<&str>,
    current_pid: u32,
) -> Option<Duration> {
    let usec: u64 = usec_raw?.parse().ok()?;
    if usec == 0 {
        return None;
    }
    if let Some(pid_str) = pid_raw {
        let pid: u32 = pid_str.parse().ok()?;
        if pid != current_pid {
            return None;
        }
    }
    Some(Duration::from_micros(usec))
}

fn push_sanitized_status(out: &mut String, status: &str) {
    for ch in status.chars() {
        if matches!(ch, '\r' | '\n' | '\0') {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[expect(clippy::expect_used, reason = "unit tests assert test setup invariants")]
mod tests {
    use std::{
        fs,
        net::{Ipv4Addr, Ipv6Addr},
        os::{
            linux::net::SocketAddrExt,
            unix::net::{SocketAddr, UnixDatagram},
        },
        path::{Path, PathBuf},
        sync::atomic::{AtomicU64, Ordering},
        time::Duration,
    };

    use super::*;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("nft-blockd-{prefix}-{}-{id}", std::process::id()));
            fs::create_dir_all(&path).expect("create test temp directory");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn recv_str(sock: &UnixDatagram) -> String {
        let mut buf = [0u8; 512];
        let n = sock.recv(&mut buf).expect("receive datagram from notify socket");
        let bytes = buf.get(..n).expect("recv length must be within buffer bounds");
        String::from_utf8(bytes.to_vec()).expect("notify payload must be valid UTF-8")
    }

    #[test]
    fn sends_lifecycle_notifications_to_filesystem_unix_socket() {
        let dir = TempDir::new("notify-fs");
        let sock_path = dir.path().join("notify.sock");
        let server = UnixDatagram::bind(&sock_path).expect("bind filesystem notify socket");
        server.set_read_timeout(Some(Duration::from_secs(1))).expect("set socket read timeout");

        let notifier = Notifier::from_socket_addr_bytes(sock_path.as_os_str().as_encoded_bytes())
            .expect("construct notifier from filesystem path");
        assert!(notifier.is_enabled());

        assert!(notifier.ready().expect("send READY=1"));
        assert_eq!(recv_str(&server), "READY=1");

        assert!(
            notifier
                .ready_with_status("Listening on /run/nft-blockd.sock\nINJECTED=1\r\n")
                .expect("send READY=1 with status")
        );
        assert_eq!(
            recv_str(&server),
            "READY=1\nSTATUS=Listening on /run/nft-blockd.sock INJECTED=1  "
        );

        assert!(notifier.status("Active\nline").expect("send STATUS"));
        assert_eq!(recv_str(&server), "STATUS=Active line");

        assert!(notifier.watchdog().expect("send WATCHDOG=1"));
        assert_eq!(recv_str(&server), "WATCHDOG=1");

        assert!(notifier.watchdog_trigger().expect("send WATCHDOG=trigger"));
        assert_eq!(recv_str(&server), "WATCHDOG=trigger");

        assert!(notifier.extend_timeout(Duration::from_secs(5)).expect("send EXTEND_TIMEOUT_USEC"));
        assert_eq!(recv_str(&server), "EXTEND_TIMEOUT_USEC=5000000");

        assert!(
            notifier
                .error_status("failed to bind\nsocket", Some(13))
                .expect("send error status with errno")
        );
        assert_eq!(recv_str(&server), "STATUS=failed to bind socket\nERRNO=13");

        assert!(
            notifier.error_status("invalid config", None).expect("send error status without errno")
        );
        assert_eq!(recv_str(&server), "STATUS=invalid config");

        assert!(notifier.stopping().expect("send STOPPING=1"));
        assert_eq!(recv_str(&server), "STOPPING=1");

        assert!(
            notifier
                .stopping_with_status("Flushing pending batches")
                .expect("send STOPPING=1 with status")
        );
        assert_eq!(recv_str(&server), "STOPPING=1\nSTATUS=Flushing pending batches");
    }

    #[test]
    fn sends_notifications_to_linux_abstract_socket() {
        let abstract_name = format!("nft-blockd-notify-test-{}", std::process::id());
        let addr = SocketAddr::from_abstract_name(abstract_name.as_bytes())
            .expect("build abstract socket addr");
        let server = UnixDatagram::bind_addr(&addr).expect("bind abstract notify socket");
        server.set_read_timeout(Some(Duration::from_secs(1))).expect("set socket read timeout");

        let env_value = format!("@{abstract_name}");
        let notifier = Notifier::from_socket_addr_bytes(env_value.as_bytes())
            .expect("construct notifier from abstract socket name");
        assert!(notifier.is_enabled());

        assert!(notifier.ready().expect("send READY=1 to abstract socket"));
        assert_eq!(recv_str(&server), "READY=1");

        assert!(notifier.stopping().expect("send STOPPING=1 to abstract socket"));
        assert_eq!(recv_str(&server), "STOPPING=1");
    }

    #[test]
    fn disabled_notifier_is_noop() {
        let notifier = Notifier::disabled();
        assert!(!notifier.is_enabled());
        assert!(!notifier.ready().expect("noop ready"));
        assert!(!notifier.ready_with_status("ok").expect("noop ready_with_status"));
        assert!(!notifier.status("ok").expect("noop status"));
        assert!(!notifier.error_status("err", Some(1)).expect("noop error_status"));
        assert!(!notifier.watchdog().expect("noop watchdog"));
        assert!(!notifier.watchdog_trigger().expect("noop watchdog_trigger"));
        assert!(!notifier.extend_timeout(Duration::from_secs(1)).expect("noop extend_timeout"));
        assert!(!notifier.stopping().expect("noop stopping"));
        assert!(!notifier.stopping_with_status("bye").expect("noop stopping_with_status"));
    }

    #[test]
    fn rejects_invalid_socket_addresses_and_empty_state() {
        let err = Notifier::from_socket_addr_bytes(b"vsock:2:1234")
            .expect_err("vsock scheme must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);

        let err = Notifier::from_socket_addr_bytes(b"relative/notify.sock")
            .expect_err("relative path must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);

        let err = Notifier::from_socket_addr_bytes(b"").expect_err("empty address must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let err = Notifier::from_socket_addr_bytes(b"/").expect_err("root path must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let err =
            Notifier::from_socket_addr_bytes(b"@").expect_err("empty abstract name must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let err = Notifier::disabled().notify("").expect_err("empty state must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn parses_watchdog_env_values_and_pid_checks() {
        assert_eq!(
            parse_watchdog_timeout(Some("30000000"), None, 1234),
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            parse_watchdog_timeout(Some("1000000"), Some("1234"), 1234),
            Some(Duration::from_secs(1))
        );
        assert_eq!(parse_watchdog_timeout(Some("1000000"), Some("9999"), 1234), None);
        assert_eq!(parse_watchdog_timeout(Some("1000000"), Some("not-a-pid"), 1234), None);
        assert_eq!(parse_watchdog_timeout(Some("0"), None, 1234), None);
        assert_eq!(parse_watchdog_timeout(Some("invalid"), None, 1234), None);
        assert_eq!(parse_watchdog_timeout(None, None, 1234), None);

        assert_eq!(watchdog_heartbeat_interval(Duration::from_secs(30)), Duration::from_secs(15));
        assert_eq!(
            watchdog_heartbeat_interval(Duration::from_micros(500)),
            Duration::from_millis(1)
        );
    }

    #[test]
    fn daemon_stats_tracks_counters_and_formats_status() {
        let stats = DaemonStats::new();
        let g1 = stats.connection_accepted();
        let g2 = stats.connection_accepted();
        stats.record_connection_denied();
        stats.record_added_ips([
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ]);
        stats.record_error_line();
        stats.record_error_line();

        assert_eq!(
            stats.snapshot(),
            StatsSnapshot {
                active_connections: 2,
                accepted_connections: 2,
                denied_connections: 1,
                added_ipv4: 2,
                added_ipv6: 1,
                error_lines: 2,
            }
        );
        assert_eq!(
            stats.snapshot().format_status("Listening on /run/nft-blockd/nft-blockd.sock"),
            "Listening on /run/nft-blockd/nft-blockd.sock | conns: 2 (accepted: 2, denied: 1) | added: 2 v4, 1 v6 | errors: 2"
        );

        drop(g1);
        assert_eq!(stats.snapshot().active_connections, 1);
        assert_eq!(stats.snapshot().accepted_connections, 2);

        drop(g2);
        assert_eq!(stats.snapshot().active_connections, 0);
    }

    #[tokio::test]
    async fn status_task_emits_throttled_updates_and_stops_on_shutdown() {
        let dir = TempDir::new("notify-status");
        let sock_path = dir.path().join("notify.sock");
        let server = UnixDatagram::bind(&sock_path).expect("bind status test socket");
        server.set_read_timeout(Some(Duration::from_secs(1))).expect("set socket read timeout");

        let notifier = Notifier::from_socket_addr_bytes(sock_path.as_os_str().as_encoded_bytes())
            .expect("construct notifier");
        let stats = DaemonStats::new();
        let initial = stats.snapshot();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let handle = spawn_status_task(
            notifier,
            Arc::clone(&stats),
            "Listening on /tmp/test.sock".to_owned(),
            initial,
            Duration::from_millis(20),
            shutdown_rx,
        );

        let guard = stats.connection_accepted();
        stats.record_connection_denied();
        stats.record_added_ips([
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
        ]);
        stats.record_error_line();

        let (server, msg1) = tokio::task::spawn_blocking(move || {
            let msg = recv_str(&server);
            (server, msg)
        })
        .await
        .expect("blocking recv join");
        assert!(msg1.starts_with("STATUS=Listening on /tmp/test.sock | "), "got: {msg1}");

        drop(guard);

        // Drain until we observe the settled post-disconnect counts.
        let final_msg = tokio::task::spawn_blocking(move || {
            let expected = "STATUS=Listening on /tmp/test.sock | conns: 0 (accepted: 1, denied: 1) | added: 1 v4, 1 v6 | errors: 1";
            if msg1 == expected {
                return msg1;
            }
            for _ in 0..4 {
                let next = recv_str(&server);
                if next == expected {
                    return next;
                }
            }
            String::new()
        })
        .await
        .expect("blocking recv join");
        assert_eq!(
            final_msg,
            "STATUS=Listening on /tmp/test.sock | conns: 0 (accepted: 1, denied: 1) | added: 1 v4, 1 v6 | errors: 1"
        );

        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("status task should exit promptly")
            .expect("status task should not panic");
    }

    #[tokio::test]
    async fn watchdog_task_sends_heartbeats_and_stops_on_shutdown() {
        let dir = TempDir::new("notify-wd");
        let sock_path = dir.path().join("notify.sock");
        let server = UnixDatagram::bind(&sock_path).expect("bind watchdog test socket");
        server.set_read_timeout(Some(Duration::from_secs(1))).expect("set socket read timeout");

        let notifier = Notifier::from_socket_addr_bytes(sock_path.as_os_str().as_encoded_bytes())
            .expect("construct notifier");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let handle = spawn_watchdog_task(notifier, Duration::from_millis(40), shutdown_rx);

        let msg = tokio::task::spawn_blocking(move || recv_str(&server))
            .await
            .expect("blocking recv join");
        assert_eq!(msg, "WATCHDOG=1");

        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("watchdog task should exit promptly")
            .expect("watchdog task should not panic");
    }

    #[tokio::test]
    async fn watchdog_task_withholds_heartbeat_when_liveness_probe_fails() {
        let dir = TempDir::new("notify-wd-unhealthy");
        let sock_path = dir.path().join("notify.sock");
        let server = UnixDatagram::bind(&sock_path).expect("bind watchdog test socket");
        server.set_read_timeout(Some(Duration::from_millis(120))).expect("set socket read timeout");

        let notifier = Notifier::from_socket_addr_bytes(sock_path.as_os_str().as_encoded_bytes())
            .expect("construct notifier");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let handle = spawn_watchdog_task_with_liveness(
            notifier,
            Duration::from_millis(40),
            shutdown_rx,
            || async { false },
        );

        let recv_res = tokio::task::spawn_blocking(move || {
            let mut buf = [0u8; 64];
            server.recv(&mut buf)
        })
        .await
        .expect("blocking recv join");
        assert!(
            recv_res.is_err(),
            "WATCHDOG=1 must not be emitted when worker liveness probe fails"
        );

        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("watchdog task should exit promptly")
            .expect("watchdog task should not panic");
    }
}
