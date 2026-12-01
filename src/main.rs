#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::{fs, process::ExitCode, sync::Arc, time::Duration};

use clap::Parser;
use nft_blockd::{
    batcher::BatcherSystem,
    config::{AppConfig, Cli},
    log_limit::LogRateLimiter,
    privacy::{PrivacyMakeWriter, install_redacting_panic_hook, redact_ips},
    server::{bind_unix_socket, run_server},
    systemd::{
        DEFAULT_STATUS_UPDATE_INTERVAL, DaemonStats, Notifier, spawn_status_task,
        spawn_watchdog_task_with_liveness, watchdog_timeout_from_env,
    },
};
use tokio::sync::watch;
use tracing::{error, info, warn};
use tracing_subscriber::{
    EnvFilter, Layer, filter::FilterExt, layer::SubscriberExt, util::SubscriberInitExt,
};

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return if e.use_stderr() { ExitCode::FAILURE } else { ExitCode::SUCCESS };
        }
    };

    // Read systemd notification environment once during early single-threaded startup.
    let (notifier, notify_init_err) = match Notifier::from_env() {
        Ok(n) => (n, None),
        Err(err) => (Notifier::disabled(), Some(err)),
    };
    let watchdog_timeout = watchdog_timeout_from_env();

    let config = match AppConfig::from_cli(&cli) {
        Ok(cfg) => Arc::new(cfg),
        Err(err) => {
            let msg = if cli.privacy_logging == Some(true) {
                redact_ips(&format!("invalid configuration: {err}")).into_owned()
            } else {
                format!("invalid configuration: {err}")
            };
            eprintln!("error: {msg}");
            let _ = notifier.error_status(&msg, None);
            return ExitCode::FAILURE;
        }
    };

    if config.privacy_logging {
        install_redacting_panic_hook();
    }

    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let rate_limiter = LogRateLimiter::new(config.log_rate_limit);
    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_writer(PrivacyMakeWriter::stdout(config.privacy_logging))
        .with_filter(env_filter.and(rate_limiter.clone()));

    if let Err(e) = tracing_subscriber::registry().with(fmt_layer).try_init() {
        let msg =
            maybe_redact(config.privacy_logging, &format!("failed to initialize tracing: {e}"));
        eprintln!("{msg}");
        let _ = notifier.error_status(&msg, None);
        return ExitCode::FAILURE;
    }

    if let Some(err) = notify_init_err {
        warn!(error = %err, "invalid NOTIFY_SOCKET; disabling systemd notifications");
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            error!(error = %e, "failed to create tokio runtime");
            let msg = maybe_redact(
                config.privacy_logging,
                &format!("failed to create tokio runtime: {e}"),
            );
            let _ = notifier.error_status(&msg, e.raw_os_error());
            return ExitCode::FAILURE;
        }
    };

    let code = runtime.block_on(async_main(config, &rate_limiter, notifier, watchdog_timeout));
    rate_limiter.flush_suppressed();
    code
}

async fn async_main(
    config: Arc<AppConfig>,
    rate_limiter: &LogRateLimiter,
    notifier: Notifier,
    watchdog_timeout: Option<Duration>,
) -> ExitCode {
    let stats = DaemonStats::new();
    let batcher_sys = match BatcherSystem::spawn(
        config.batch_window,
        config.max_batch_size,
        config.kernel_chunk_size,
        config.timeout_policy(),
        Arc::clone(&stats),
    ) {
        Ok(sys) => sys,
        Err(e) => {
            error!(
                error = %e,
                "failed to initialize netfilter netlink worker (ensure CAP_NET_ADMIN is granted)"
            );
            let msg = maybe_redact(
                config.privacy_logging,
                &format!("failed to initialize netfilter netlink worker: {e}"),
            );
            let _ = notifier.error_status(&msg, e.raw_os_error());
            return ExitCode::FAILURE;
        }
    };

    let listener = match bind_unix_socket(&config.socket, config.socket_mode.as_u32()) {
        Ok(l) => l,
        Err(e) => {
            error!(path = %config.socket.display(), error = %e, "failed to bind unix socket");
            let msg = maybe_redact(
                config.privacy_logging,
                &format!("failed to bind unix socket {}: {e}", config.socket.display()),
            );
            let _ = notifier.error_status(&msg, e.raw_os_error());
            batcher_sys.shutdown().await;
            return ExitCode::FAILURE;
        }
    };

    let allowed_sets_log: Vec<String> =
        config.allowed_sets.iter().map(ToString::to_string).collect();

    info!(
        socket = %config.socket.display(),
        socket_mode = %config.socket_mode,
        allowed_uids = ?config.allowed_uids,
        allowed_sets = ?allowed_sets_log,
        allow_list = config.allow_list,
        batch_window_ms = u64::try_from(config.batch_window.as_millis()).unwrap_or(u64::MAX),
        max_batch_size = config.max_batch_size,
        kernel_chunk_size = config.kernel_chunk_size,
        default_timeout_secs = config.default_timeout.map(|d| d.as_secs()),
        max_timeout_secs = config.max_timeout.map(|d| d.as_secs()),
        require_timeout = config.require_timeout,
        log_rate_limit_interval_secs = config.log_rate_limit.interval.as_secs(),
        log_rate_limit_burst = config.log_rate_limit.burst,
        privacy_logging = config.privacy_logging,
        systemd_notify = notifier.is_enabled(),
        watchdog_ms = watchdog_timeout
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
        "nft-blockd listening"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let signal_task = tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    let status_prefix = format!("Listening on {}", config.socket.display());
    let initial_snapshot = stats.snapshot();
    if let Err(err) = notifier.ready_with_status(&initial_snapshot.format_status(&status_prefix)) {
        warn!(error = %err, "failed to send systemd READY=1 notification");
    }

    let status_task = notifier.is_enabled().then(|| {
        spawn_status_task(
            notifier.clone(),
            Arc::clone(&stats),
            status_prefix,
            initial_snapshot,
            DEFAULT_STATUS_UPDATE_INTERVAL,
            shutdown_rx.clone(),
        )
    });

    let watchdog_task = if notifier.is_enabled() {
        watchdog_timeout.map(|timeout| {
            let probe_handle = batcher_sys.handle.clone();
            spawn_watchdog_task_with_liveness(
                notifier.clone(),
                timeout,
                shutdown_rx.clone(),
                move || {
                    let handle = probe_handle.clone();
                    async move { handle.check_liveness().await.is_ok() }
                },
            )
        })
    } else {
        None
    };

    run_server(
        listener,
        Arc::clone(&config),
        batcher_sys.handle.clone(),
        Arc::clone(&stats),
        shutdown_rx,
    )
    .await;

    let stopping_status = stats.snapshot().format_status("Stopping (flushing batches)");
    if let Err(err) = notifier.stopping_with_status(&stopping_status) {
        warn!(error = %err, "failed to send systemd STOPPING=1 notification");
    }

    signal_task.abort();
    if let Some(handle) = status_task {
        let _ = handle.await;
    }
    if let Some(handle) = watchdog_task {
        let _ = handle.await;
    }
    batcher_sys.shutdown().await;

    if let Err(e) = fs::remove_file(&config.socket) {
        warn!(path = %config.socket.display(), error = %e, "failed to remove socket file on exit");
    }

    rate_limiter.flush_suppressed();
    info!("nft-blockd exited cleanly");
    ExitCode::SUCCESS
}

fn maybe_redact(privacy_logging: bool, msg: &str) -> String {
    if privacy_logging { redact_ips(msg).into_owned() } else { msg.to_owned() }
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();

    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(e) => {
                warn!(error = %e, "failed to install SIGTERM handler; falling back to SIGINT only");
                let _ = ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = ctrl_c.await;
    }
}
