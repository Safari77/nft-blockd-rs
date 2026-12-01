//! Privacy-preserving log writer that redacts IPv4 and IPv6 addresses before output.

use std::{
    borrow::Cow,
    io::{self, Write},
    net::{IpAddr, Ipv6Addr, SocketAddrV4},
    panic::PanicHookInfo,
};

use tracing_subscriber::fmt::MakeWriter;

/// Replacement token emitted in place of IP addresses when `--privacy-logging` is enabled.
pub const REDACTED_IP: &str = "[REDACTED_IP]";

/// A `tracing_subscriber` [`MakeWriter`] wrapper that optionally redacts IPv4 and IPv6 addresses
/// from all formatted log lines before they are written to stdout / `journald`.
#[derive(Debug, Clone)]
pub struct PrivacyMakeWriter<M> {
    inner: M,
    enabled: bool,
}

impl PrivacyMakeWriter<fn() -> io::Stdout> {
    /// Creates a privacy-aware writer backed by [`std::io::stdout`].
    #[must_use]
    pub const fn stdout(enabled: bool) -> Self {
        Self { inner: io::stdout, enabled }
    }
}

impl<M> PrivacyMakeWriter<M> {
    /// Wraps an arbitrary [`MakeWriter`] with optional IP address redaction.
    #[must_use]
    pub const fn new(inner: M, enabled: bool) -> Self {
        Self { inner, enabled }
    }
}

impl<'a, M> MakeWriter<'a> for PrivacyMakeWriter<M>
where
    M: MakeWriter<'a>,
{
    type Writer = PrivacyWriter<M::Writer>;

    fn make_writer(&'a self) -> Self::Writer {
        PrivacyWriter { inner: self.inner.make_writer(), enabled: self.enabled, buf: Vec::new() }
    }
}

/// Per-event writer produced by [`PrivacyMakeWriter`].
pub struct PrivacyWriter<W: Write> {
    inner: W,
    enabled: bool,
    buf: Vec<u8>,
}

impl<W: Write> PrivacyWriter<W> {
    fn write_redacted_bytes(&mut self, data: &[u8]) -> io::Result<()> {
        let text = String::from_utf8_lossy(data);
        let redacted = redact_ips(&text);
        self.inner.write_all(redacted.as_bytes())
    }

    fn flush_buffered(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let pending = std::mem::take(&mut self.buf);
        self.write_redacted_bytes(&pending)
    }
}

impl<W: Write> Write for PrivacyWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if !self.enabled {
            return self.inner.write(data);
        }

        if data.is_empty() {
            return Ok(0);
        }

        // Fast path: `tracing_subscriber::fmt` typically writes one complete `\n`-terminated
        // event buffer per call.
        if self.buf.is_empty() && data.ends_with(b"\n") {
            self.write_redacted_bytes(data)?;
            return Ok(data.len());
        }

        self.buf.extend_from_slice(data);

        if let Some(last_nl) = self.buf.iter().rposition(|&b| b == b'\n') {
            let split_at = last_nl.saturating_add(1);
            let remainder = self.buf.split_off(split_at);
            let complete = std::mem::replace(&mut self.buf, remainder);
            self.write_redacted_bytes(&complete)?;
        }

        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.enabled {
            self.flush_buffered()?;
        }
        self.inner.flush()
    }
}

impl<W: Write> Drop for PrivacyWriter<W> {
    fn drop(&mut self) {
        if self.enabled && !self.buf.is_empty() {
            let _ = self.flush_buffered();
        }
    }
}

/// Installs a global panic hook that redacts IPv4 and IPv6 addresses from panic payloads and
/// locations before writing to stderr.
pub fn install_redacting_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let msg = format_redacted_panic(info);
        let mut stderr = io::stderr().lock();
        let _ = writeln!(stderr, "{msg}");
    }));
}

fn format_redacted_panic(info: &PanicHookInfo<'_>) -> String {
    let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
        *s
    } else if let Some(s) = info.payload().downcast_ref::<String>() {
        s.as_str()
    } else {
        "Box<dyn Any>"
    };
    let current = std::thread::current();
    let thread_name = current.name().unwrap_or("<unnamed>");
    format_redacted_panic_parts(
        thread_name,
        info.location().map(|loc| (loc.file(), loc.line(), loc.column())),
        payload,
    )
}

fn format_redacted_panic_parts(
    thread_name: &str,
    location: Option<(&str, u32, u32)>,
    payload: &str,
) -> String {
    let raw = match location {
        Some((file, line, col)) => {
            format!("thread '{thread_name}' panicked at {file}:{line}:{col}: {payload}")
        }
        None => format!("thread '{thread_name}' panicked: {payload}"),
    };
    redact_ips(&raw).into_owned()
}

/// Redacts all IPv4 and IPv6 addresses (including CIDR prefixes, IPv4 `ip:port`, and IPv6
/// `%zone` identifiers) found in `input`, preserving ANSI escape codes and log timestamps.
#[must_use]
pub fn redact_ips(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    let mut last_copied = 0usize;
    let mut out: Option<String> = None;

    while let Some(&b) = bytes.get(pos) {
        // Pass ANSI CSI escape sequences (`\x1b[...<final>`) through untouched so colors do not
        // merge with adjacent IP address tokens.
        if b == 0x1B && bytes.get(pos.saturating_add(1)) == Some(&b'[') {
            pos = pos.saturating_add(2);
            while let Some(&c) = bytes.get(pos) {
                pos = pos.saturating_add(1);
                if (0x40..=0x7E).contains(&c) {
                    break;
                }
            }
            continue;
        }

        if is_token_byte(b) {
            let start = pos;
            while bytes.get(pos).is_some_and(|&c| is_token_byte(c)) {
                pos = pos.saturating_add(1);
            }
            let Some(token) = input.get(start..pos) else {
                break;
            };
            if let Some(redacted) = redact_token(token) {
                if let Some(max_prefix) = redacted.cidr_max_prefix
                    && let Some(cidr_len) = match_cidr_suffix(bytes, pos, max_prefix)
                {
                    pos = pos.saturating_add(cidr_len);
                }
                let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                if let Some(prefix) = input.get(last_copied..start) {
                    buf.push_str(prefix);
                }
                buf.push_str(&redacted.replacement);
                last_copied = pos;
            }
            continue;
        }

        pos = pos.saturating_add(1);
    }

    match out {
        None => Cow::Borrowed(input),
        Some(mut buf) => {
            if let Some(tail) = input.get(last_copied..) {
                buf.push_str(tail);
            }
            Cow::Owned(buf)
        }
    }
}

const fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'%')
}

#[derive(Clone, Copy)]
enum CoreMatch {
    V4,
    V6,
    V4Port(u16),
}

struct TokenRedaction {
    replacement: String,
    cidr_max_prefix: Option<u8>,
}

fn format_redaction(label: &str, matched: CoreMatch, suffix: &str) -> TokenRedaction {
    match matched {
        CoreMatch::V4 => TokenRedaction {
            replacement: format!("{label}{REDACTED_IP}{suffix}"),
            cidr_max_prefix: suffix.is_empty().then_some(32),
        },
        CoreMatch::V6 => TokenRedaction {
            replacement: format!("{label}{REDACTED_IP}{suffix}"),
            cidr_max_prefix: suffix.is_empty().then_some(128),
        },
        CoreMatch::V4Port(port) => TokenRedaction {
            replacement: format!("{label}{REDACTED_IP}:{port}{suffix}"),
            cidr_max_prefix: None,
        },
    }
}

fn match_cidr_suffix(bytes: &[u8], pos: usize, max_prefix: u8) -> Option<usize> {
    if bytes.get(pos) != Some(&b'/') {
        return None;
    }
    let digits_start = pos.saturating_add(1);
    let mut digits_end = digits_start;
    while bytes.get(digits_end).is_some_and(u8::is_ascii_digit) {
        digits_end = digits_end.saturating_add(1);
        if digits_end.saturating_sub(digits_start) > 3 {
            return None;
        }
    }
    if digits_end == digits_start {
        return None;
    }

    // Reject path continuations like `/24/foo`, `/24abc`, `/24.html`, or `/24:80`.
    if let Some(&next) = bytes.get(digits_end) {
        if next.is_ascii_alphanumeric() || matches!(next, b'/' | b':' | b'%') {
            return None;
        }
        if next == b'.'
            && bytes.get(digits_end.saturating_add(1)).is_some_and(u8::is_ascii_alphanumeric)
        {
            return None;
        }
    }

    let digits = bytes.get(digits_start..digits_end)?;
    let prefix_str = std::str::from_utf8(digits).ok()?;
    let prefix: u8 = prefix_str.parse().ok()?;
    (prefix <= max_prefix).then_some(digits_end.saturating_sub(pos))
}

fn split_trailing_punct(token: &str) -> (&str, &str) {
    let bytes = token.as_bytes();
    let mut end = bytes.len();

    while end > 0 {
        let Some(&last) = bytes.get(end.saturating_sub(1)) else {
            break;
        };
        if last == b'.' {
            end = end.saturating_sub(1);
        } else if last == b':' {
            // Preserve valid IPv6 `::` suffixes (e.g. `2001:db8::`, `::`), while stripping single
            // trailing colons or runs of 3+ colons.
            let prev = end.checked_sub(2).and_then(|i| bytes.get(i).copied());
            let prev2 = end.checked_sub(3).and_then(|i| bytes.get(i).copied());
            if prev != Some(b':') || prev2 == Some(b':') {
                end = end.saturating_sub(1);
            } else {
                break;
            }
        } else {
            break;
        }
    }

    token.split_at(end)
}

fn redact_token(token: &str) -> Option<TokenRedaction> {
    let (core, suffix) = split_trailing_punct(token);
    if let Some(matched) = redact_core(core) {
        return Some(format_redaction("", matched, suffix));
    }

    // Handle `192.0.2.1::` where trailing `::` was preserved for IPv6 but the prefix is IPv4.
    if let Some(stripped) = core.strip_suffix("::")
        && let Some(matched) = redact_core(stripped)
    {
        let full_suffix = token.get(stripped.len()..).unwrap_or(suffix);
        return Some(format_redaction("", matched, full_suffix));
    }

    // Handle single- and multi-colon prefixes (e.g. `src:192.0.2.1`, `a:b:192.0.2.1`,
    // `addr:2001:db8::1`) while avoiding false matches on Rust module paths (`foo::bar`).
    for (idx, b) in core.bytes().enumerate() {
        if b != b':' {
            continue;
        }
        let prefix = core.get(..idx).unwrap_or("");
        let rest = core.get(idx.saturating_add(1)..).unwrap_or("");
        if prefix.is_empty() || rest.is_empty() {
            continue;
        }
        if rest.starts_with(':') && !rest.starts_with("::") {
            continue;
        }
        if let Some(matched) = redact_core(rest) {
            let label = core.get(..idx.saturating_add(1)).unwrap_or("");
            return Some(format_redaction(label, matched, suffix));
        }
    }

    None
}

fn redact_core(core: &str) -> Option<CoreMatch> {
    if core.is_empty() {
        return None;
    }

    if let Ok(ip) = core.parse::<IpAddr>() {
        return Some(match ip {
            IpAddr::V4(_) => CoreMatch::V4,
            IpAddr::V6(_) => CoreMatch::V6,
        });
    }

    if let Some((ip_part, zone)) = core.split_once('%')
        && !zone.is_empty()
        && ip_part.parse::<Ipv6Addr>().is_ok()
    {
        return Some(CoreMatch::V6);
    }

    if let Ok(sock) = core.parse::<SocketAddrV4>() {
        return Some(CoreMatch::V4Port(sock.port()));
    }

    None
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "unit tests assert test setup invariants")]
mod tests {
    use std::sync::{Arc, Mutex, PoisonError};

    use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

    use super::*;

    #[derive(Clone, Default)]
    struct SharedBuf {
        bytes: Arc<Mutex<Vec<u8>>>,
    }

    impl SharedBuf {
        fn contents(&self) -> String {
            let guard = self.bytes.lock().unwrap_or_else(PoisonError::into_inner);
            String::from_utf8(guard.clone()).expect("captured log output must be UTF-8")
        }
    }

    struct SharedBufWriter {
        bytes: Arc<Mutex<Vec<u8>>>,
    }

    impl Write for SharedBufWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut guard = self.bytes.lock().unwrap_or_else(PoisonError::into_inner);
            guard.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for SharedBuf {
        type Writer = SharedBufWriter;

        fn make_writer(&'a self) -> Self::Writer {
            SharedBufWriter { bytes: Arc::clone(&self.bytes) }
        }
    }

    #[test]
    fn redacts_ipv4_ipv6_cidr_ports_zones_and_ansi_wrapped_ips() {
        assert_eq!(
            redact_ips("bad request: IP '192.0.2.1' does not match set key type Ipv6"),
            "bad request: IP '[REDACTED_IP]' does not match set key type Ipv6"
        );
        assert_eq!(
            redact_ips("bad request: IP '2001:db8::1' does not match set key type Ipv4"),
            "bad request: IP '[REDACTED_IP]' does not match set key type Ipv4"
        );
        assert_eq!(
            redact_ips("client 203.0.113.42:54321 and [2001:db8::9]:443"),
            "client [REDACTED_IP]:54321 and [[REDACTED_IP]]:443"
        );
        assert_eq!(
            redact_ips("subnets 198.51.100.0/24 and 2001:db8::/32 and fe80::1%eth0"),
            "subnets [REDACTED_IP] and [REDACTED_IP] and [REDACTED_IP]"
        );
        assert_eq!(
            redact_ips("mapped ::ffff:192.0.2.10 loopback ::1 any :: trail 2001:db8::"),
            "mapped [REDACTED_IP] loopback [REDACTED_IP] any [REDACTED_IP] trail [REDACTED_IP]"
        );
        assert_eq!(
            redact_ips("\x1b[33m192.0.2.77\x1b[0m src:2001:db8::cafe."),
            "\x1b[33m[REDACTED_IP]\x1b[0m src:[REDACTED_IP]."
        );
    }

    #[test]
    fn redacts_compound_forms_urls_paths_multi_colon_and_repeated_punct() {
        assert_eq!(redact_ips("ip-192.0.2.1"), "ip-[REDACTED_IP]");
        assert_eq!(redact_ips("192.0.2.1-192.0.2.2"), "[REDACTED_IP]-[REDACTED_IP]");
        assert_eq!(redact_ips("ip_192.0.2.1"), "ip_[REDACTED_IP]");
        assert_eq!(redact_ips("http://192.0.2.1/foo"), "http://[REDACTED_IP]/foo");
        assert_eq!(redact_ips("http://192.0.2.1/24/foo"), "http://[REDACTED_IP]/24/foo");
        assert_eq!(redact_ips("/192.0.2.1"), "/[REDACTED_IP]");
        assert_eq!(redact_ips("/2001:db8::1"), "/[REDACTED_IP]");
        assert_eq!(redact_ips("inet/filter/192.0.2.1"), "inet/filter/[REDACTED_IP]");
        assert_eq!(redact_ips("fe80::1%eth0/64"), "[REDACTED_IP]");
        assert_eq!(redact_ips("198.51.100.0/24."), "[REDACTED_IP].");
        assert_eq!(redact_ips("a:b:192.0.2.1"), "a:b:[REDACTED_IP]");
        assert_eq!(redact_ips("src:ip:2001:db8::1"), "src:ip:[REDACTED_IP]");
        // Note: `a:b:2001:db8::1` is itself a syntactically valid IPv6 address (`000a:000b:...`).
        assert_eq!(redact_ips("a:b:2001:db8::1"), "[REDACTED_IP]");
        assert_eq!(redact_ips("192.0.2.1.."), "[REDACTED_IP]..");
        assert_eq!(redact_ips("2001:db8::1..."), "[REDACTED_IP]...");
        assert_eq!(redact_ips("2001:db8::.."), "[REDACTED_IP]..");
    }

    #[test]
    fn redacts_ips_in_panic_messages() {
        let rendered = format_redacted_panic_parts(
            "nft-netlink",
            Some(("src/nft/mod.rs", 42, 9)),
            "unexpected state for 192.0.2.99 and 2001:db8::1",
        );
        assert!(!rendered.contains("192.0.2.99"), "IPv4 leaked into panic: {rendered}");
        assert!(!rendered.contains("2001:db8::1"), "IPv6 leaked into panic: {rendered}");
        assert!(rendered.contains("src/nft/mod.rs:42:9"));
        assert!(rendered.contains(REDACTED_IP));
    }

    #[test]
    fn preserves_timestamps_targets_paths_and_non_ip_numbers() {
        let line = "2026-11-30T21:36:05.123456Z  INFO nft_blockd::batcher: listening socket=/run/nft-blockd/nft-blockd.sock version=0.1.0 count=42\n";
        let redacted = redact_ips(line);
        assert!(matches!(redacted, Cow::Borrowed(_)));
        assert_eq!(redacted, line);
    }

    #[test]
    fn privacy_writer_redacts_chunked_writes_and_tracing_events() {
        let buf = SharedBuf::default();
        let make = PrivacyMakeWriter::new(buf.clone(), true);

        // Chunked write splits an IPv4 address across two write() calls.
        {
            let mut w = make.make_writer();
            w.write_all(b"rejected 192.0.").expect("write first half");
            w.write_all(b"2.55 today\n").expect("write second half");
        }
        assert_eq!(buf.contents(), "rejected [REDACTED_IP] today\n");

        // End-to-end tracing subscriber check with privacy enabled.
        let trace_buf = SharedBuf::default();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(PrivacyMakeWriter::new(trace_buf.clone(), true)),
        );
        let _guard = subscriber.set_default();
        tracing::warn!(
            error = "bad request: IP '203.0.113.9' and '2001:db8::42' rejected",
            "immediate add failed"
        );
        let rendered = trace_buf.contents();
        assert!(!rendered.contains("203.0.113.9"), "IPv4 leaked into log: {rendered}");
        assert!(!rendered.contains("2001:db8::42"), "IPv6 leaked into log: {rendered}");
        assert!(rendered.contains(REDACTED_IP), "expected redaction marker: {rendered}");
        assert!(rendered.contains("immediate add failed"));
    }

    #[test]
    fn disabled_privacy_writer_passes_ips_through_unchanged() {
        let trace_buf = SharedBuf::default();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(PrivacyMakeWriter::new(trace_buf.clone(), false)),
        );
        let _guard = subscriber.set_default();
        tracing::warn!(error = "IP '192.0.2.88'", "unredacted test");
        let rendered = trace_buf.contents();
        assert!(rendered.contains("192.0.2.88"), "expected raw IP when disabled: {rendered}");
    }
}
