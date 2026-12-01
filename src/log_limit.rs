//! Per-callsite log rate limiting to prevent `journald` log flooding.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use tracing::{Event, Metadata, Subscriber, callsite::Identifier, subscriber::Interest};
use tracing_subscriber::layer::{Context, Filter};

/// Tracing target used for rate-limit suppression summaries.
///
/// Events emitted with this target always bypass the rate limiter so
/// suppression summaries are never dropped or recursively rate-limited.
pub const SUPPRESSED_TARGET: &str = "nft_blockd::log_ratelimit";

/// Default rate-limiting window in seconds (matches `systemd-journald` style).
pub const DEFAULT_LOG_RATE_LIMIT_INTERVAL_SECS: u64 = 10;

/// Default maximum events permitted per callsite within each window.
pub const DEFAULT_LOG_RATE_LIMIT_BURST: u32 = 20;

/// Hard upper bound on tracked callsites to keep memory strictly bounded.
const MAX_TRACKED_CALLSITES: usize = 1024;

/// Configuration for per-callsite log rate limiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogRateLimitConfig {
    /// Fixed window duration over which `burst` events are allowed per callsite.
    /// A zero duration disables rate limiting.
    pub interval: Duration,
    /// Maximum number of log events emitted per callsite in one `interval`.
    /// A zero value disables rate limiting.
    pub burst: u32,
}

impl LogRateLimitConfig {
    /// Returns `true` when both `interval` and `burst` are non-zero.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        self.burst > 0 && !self.interval.is_zero()
    }
}

impl Default for LogRateLimitConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(DEFAULT_LOG_RATE_LIMIT_INTERVAL_SECS),
            burst: DEFAULT_LOG_RATE_LIMIT_BURST,
        }
    }
}

#[derive(Debug)]
struct CallsiteWindow {
    meta: &'static Metadata<'static>,
    window_start: Instant,
    emitted: u32,
    suppressed: u64,
}

impl CallsiteWindow {
    fn new(meta: &'static Metadata<'static>, now: Instant) -> Self {
        Self { meta, window_start: now, emitted: 1, suppressed: 0 }
    }
}

#[derive(Debug, Default)]
struct LimiterState {
    callsites: HashMap<Identifier, CallsiteWindow>,
    overflow: Option<CallsiteWindow>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Decision {
    allow: bool,
    flushed_suppressed: u64,
}

/// A `tracing_subscriber` [`Filter`] that enforces per-callsite fixed-window
/// burst rate limiting and reports suppressed event counts on window rollover
/// and shutdown.
#[derive(Debug, Clone)]
pub struct LogRateLimiter {
    config: LogRateLimitConfig,
    state: Arc<Mutex<LimiterState>>,
}

impl LogRateLimiter {
    /// Creates a new log rate limiter with the given window and burst limits.
    #[must_use]
    pub fn new(config: LogRateLimitConfig) -> Self {
        Self { config, state: Arc::new(Mutex::new(LimiterState::default())) }
    }

    /// Emits summary warnings for any callsites that still have unreported
    /// suppressed events (typically called during graceful daemon shutdown).
    pub fn flush_suppressed(&self) {
        if !self.config.is_enabled() {
            return;
        }

        let pending = self.drain_suppressed();
        for (meta, suppressed) in pending {
            emit_suppressed_notice(meta, suppressed);
        }
    }

    fn drain_suppressed(&self) -> Vec<(&'static Metadata<'static>, u64)> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut pending = Vec::new();

        for entry in state.callsites.values_mut() {
            if entry.suppressed > 0 {
                pending.push((entry.meta, entry.suppressed));
                entry.suppressed = 0;
            }
        }
        if let Some(overflow) = state.overflow.as_mut()
            && overflow.suppressed > 0
        {
            pending.push((overflow.meta, overflow.suppressed));
            overflow.suppressed = 0;
        }

        pending
    }

    fn allow_event(&self, meta: &'static Metadata<'static>) -> bool {
        if !self.config.is_enabled() || meta.target() == SUPPRESSED_TARGET {
            return true;
        }

        let decision = self.check_at(meta, Instant::now());
        if decision.flushed_suppressed > 0 {
            emit_suppressed_notice(meta, decision.flushed_suppressed);
        }
        decision.allow
    }

    fn check_at(&self, meta: &'static Metadata<'static>, now: Instant) -> Decision {
        if !self.config.is_enabled() || meta.target() == SUPPRESSED_TARGET {
            return Decision { allow: true, flushed_suppressed: 0 };
        }

        let id = meta.callsite();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);

        if let Some(entry) = state.callsites.get_mut(&id) {
            return evaluate_window(entry, self.config, now);
        }

        if state.callsites.len() < MAX_TRACKED_CALLSITES {
            state.callsites.insert(id, CallsiteWindow::new(meta, now));
            return Decision { allow: true, flushed_suppressed: 0 };
        }

        match state.overflow.as_mut() {
            Some(entry) => evaluate_window(entry, self.config, now),
            None => {
                state.overflow = Some(CallsiteWindow::new(meta, now));
                Decision { allow: true, flushed_suppressed: 0 }
            }
        }
    }
}

fn evaluate_window(
    entry: &mut CallsiteWindow,
    config: LogRateLimitConfig,
    now: Instant,
) -> Decision {
    if now.saturating_duration_since(entry.window_start) >= config.interval {
        let flushed = entry.suppressed;
        entry.window_start = now;
        entry.emitted = 1;
        entry.suppressed = 0;
        return Decision { allow: true, flushed_suppressed: flushed };
    }

    if entry.emitted < config.burst {
        entry.emitted = entry.emitted.saturating_add(1);
        Decision { allow: true, flushed_suppressed: 0 }
    } else {
        entry.suppressed = entry.suppressed.saturating_add(1);
        Decision { allow: false, flushed_suppressed: 0 }
    }
}

fn emit_suppressed_notice(meta: &'static Metadata<'static>, suppressed: u64) {
    tracing::warn!(
        target: SUPPRESSED_TARGET,
        suppressed,
        source_target = meta.target(),
        source_file = meta.file().unwrap_or("<unknown>"),
        source_line = meta.line().unwrap_or(0),
        "suppressed repeated log messages"
    );
}

impl<S> Filter<S> for LogRateLimiter
where
    S: Subscriber,
{
    fn enabled(&self, _meta: &Metadata<'_>, _cx: &Context<'_, S>) -> bool {
        true
    }

    fn callsite_enabled(&self, meta: &'static Metadata<'static>) -> Interest {
        if !self.config.is_enabled() || meta.target() == SUPPRESSED_TARGET {
            Interest::always()
        } else {
            Interest::sometimes()
        }
    }

    fn event_enabled(&self, event: &Event<'_>, _cx: &Context<'_, S>) -> bool {
        self.allow_event(event.metadata())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tracing::{Level, Subscriber};
    use tracing_subscriber::{
        EnvFilter, Layer,
        filter::FilterExt,
        layer::{Context, SubscriberExt},
    };

    use super::*;

    struct CountingLayer {
        events: Arc<AtomicUsize>,
    }

    impl<S: Subscriber> Layer<S> for CountingLayer {
        fn on_event(&self, _event: &Event<'_>, _ctx: Context<'_, S>) {
            self.events.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn static_meta_a() -> &'static Metadata<'static> {
        static CALLSITE: tracing::callsite::DefaultCallsite =
            tracing::callsite::DefaultCallsite::new(&META);
        static META: Metadata<'static> = Metadata::new(
            "test_event_a",
            "nft_blockd::test_a",
            Level::WARN,
            Some("test.rs"),
            Some(10),
            Some("nft_blockd::test_a"),
            tracing::field::FieldSet::new(&[], Identifier(&CALLSITE)),
            tracing::metadata::Kind::EVENT,
        );
        &META
    }

    fn static_meta_b() -> &'static Metadata<'static> {
        static CALLSITE: tracing::callsite::DefaultCallsite =
            tracing::callsite::DefaultCallsite::new(&META);
        static META: Metadata<'static> = Metadata::new(
            "test_event_b",
            "nft_blockd::test_b",
            Level::WARN,
            Some("test.rs"),
            Some(20),
            Some("nft_blockd::test_b"),
            tracing::field::FieldSet::new(&[], Identifier(&CALLSITE)),
            tracing::metadata::Kind::EVENT,
        );
        &META
    }

    fn static_meta_suppressed() -> &'static Metadata<'static> {
        static CALLSITE: tracing::callsite::DefaultCallsite =
            tracing::callsite::DefaultCallsite::new(&META);
        static META: Metadata<'static> = Metadata::new(
            "suppressed_notice",
            SUPPRESSED_TARGET,
            Level::WARN,
            Some("log_limit.rs"),
            Some(1),
            Some(SUPPRESSED_TARGET),
            tracing::field::FieldSet::new(&[], Identifier(&CALLSITE)),
            tracing::metadata::Kind::EVENT,
        );
        &META
    }

    #[test]
    fn allows_burst_suppresses_excess_and_reports_on_window_rollover() {
        let limiter =
            LogRateLimiter::new(LogRateLimitConfig { interval: Duration::from_secs(10), burst: 3 });
        let meta = static_meta_a();
        let t0 = Instant::now();

        // First 3 events within burst are allowed.
        for offset_ms in [0, 100, 200] {
            let d = limiter.check_at(meta, t0 + Duration::from_millis(offset_ms));
            assert_eq!(d, Decision { allow: true, flushed_suppressed: 0 });
        }

        // Next 5 events within the same window are suppressed.
        for offset_ms in [300, 400, 500, 600, 700] {
            let d = limiter.check_at(meta, t0 + Duration::from_millis(offset_ms));
            assert_eq!(d, Decision { allow: false, flushed_suppressed: 0 });
        }

        // After the interval elapses, the next event is allowed and flushes the suppressed count.
        let d = limiter.check_at(meta, t0 + Duration::from_secs(10));
        assert_eq!(d, Decision { allow: true, flushed_suppressed: 5 });

        // Subsequent events within the new window do not re-report suppressed count.
        let d2 = limiter.check_at(meta, t0 + Duration::from_secs(11));
        assert_eq!(d2, Decision { allow: true, flushed_suppressed: 0 });
    }

    #[test]
    fn separate_callsites_have_independent_budgets() {
        let limiter =
            LogRateLimiter::new(LogRateLimitConfig { interval: Duration::from_secs(10), burst: 1 });
        let t0 = Instant::now();

        assert!(limiter.check_at(static_meta_a(), t0).allow);
        assert!(!limiter.check_at(static_meta_a(), t0).allow);

        // Exhausting callsite A must not block callsite B.
        assert!(limiter.check_at(static_meta_b(), t0).allow);
    }

    #[test]
    fn disabled_config_allows_all_events() {
        let zero_burst =
            LogRateLimiter::new(LogRateLimitConfig { interval: Duration::from_secs(10), burst: 0 });
        let zero_interval =
            LogRateLimiter::new(LogRateLimitConfig { interval: Duration::ZERO, burst: 5 });
        let meta = static_meta_a();
        let t0 = Instant::now();

        for _ in 0..50 {
            assert!(zero_burst.check_at(meta, t0).allow);
            assert!(zero_interval.check_at(meta, t0).allow);
        }
    }

    #[test]
    fn suppressed_target_always_bypasses_limiter() {
        let limiter =
            LogRateLimiter::new(LogRateLimitConfig { interval: Duration::from_secs(60), burst: 1 });
        let meta = static_meta_suppressed();
        let t0 = Instant::now();

        for _ in 0..10 {
            assert!(limiter.check_at(meta, t0).allow);
        }
    }

    #[test]
    fn drain_suppressed_returns_and_resets_counts() {
        let limiter =
            LogRateLimiter::new(LogRateLimitConfig { interval: Duration::from_secs(60), burst: 1 });
        let meta = static_meta_a();
        let t0 = Instant::now();

        assert!(limiter.check_at(meta, t0).allow);
        assert!(!limiter.check_at(meta, t0).allow);
        assert!(!limiter.check_at(meta, t0).allow);

        let drained = limiter.drain_suppressed();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained.first().map(|&(_, count)| count), Some(2));

        // Second drain is empty.
        assert!(limiter.drain_suppressed().is_empty());
    }

    #[test]
    fn tracing_subscriber_filter_caps_event_flood() {
        let counter = Arc::new(AtomicUsize::new(0));
        let limiter =
            LogRateLimiter::new(LogRateLimitConfig { interval: Duration::from_secs(60), burst: 4 });
        let filter = EnvFilter::new("info").and(limiter.clone());
        let subscriber = tracing_subscriber::registry()
            .with(CountingLayer { events: Arc::clone(&counter) }.with_filter(filter));

        tracing::subscriber::with_default(subscriber, || {
            for i in 0..50_u32 {
                tracing::warn!(attempt = i, "simulated spam warning");
            }
            assert_eq!(counter.load(Ordering::Relaxed), 4);

            // Flushing suppressed counts emits one summary event through the same subscriber.
            limiter.flush_suppressed();
            assert_eq!(counter.load(Ordering::Relaxed), 5);
        });
    }
}
