//! Production server lifecycle: structured `tracing-subscriber` logging (`pretty`/`json`),
//! `SIGTERM`/`SIGINT` graceful shutdown with immediate KEK zeroization and separate-deadline
//! audit/alert draining, and HTTP/TLS serving driven by [`ServerConfig`].

use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use neotales_notification_sinks::{AlertEvent, Severity};
use tracing_subscriber::EnvFilter;

use crate::app::{BuiltApp, app_with_handles};
use crate::audit::flush_audit_bounded;
use crate::auth::{DEFAULT_DATABASE, Settings, StartupError};
use crate::config::{LoggingSettings, ServerConfig};
use crate::tls::{load_rustls_server_config, serve_tls_with_shutdown};

/// Bounded deadline for flushing the secondary `vaelx-audit` pipeline during shutdown.
pub const SHUTDOWN_AUDIT_FLUSH_DEADLINE: Duration = Duration::from_secs(5);

/// Bounded deadline for dispatching the final shutdown notification during shutdown.
pub const SHUTDOWN_ALERT_DRAIN_DEADLINE: Duration = Duration::from_secs(2);

/// Initialize structured `tracing` logging (`pretty` or `json`) according to [`LoggingSettings`].
///
/// Idempotent: if a global subscriber is already installed (e.g. in tests), this is a no-op.
pub fn init_logging(cfg: &LoggingSettings) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(cfg.level.as_str()));

    if cfg.format == "json" {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .with_current_span(true)
            .with_span_list(false)
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .compact()
            .try_init();
    }
}

/// Resolves on `Ctrl-C` (`SIGINT`) or Unix `SIGTERM`.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

/// Execute the ordered graceful-shutdown lifecycle contract:
/// 1. Immediately lock & zeroize the in-memory server KEK (`VaultServerState::lock_on_shutdown`).
/// 2. Flush `AuditPipeline` under its own bounded deadline (`audit_deadline`).
/// 3. Dispatch the shutdown alert event under a separate bounded deadline (`alert_deadline`)
///    so a stalled webhook sink can never block KEK zeroization or audit flushing.
pub async fn run_graceful_shutdown(
    built: &BuiltApp,
    audit_deadline: Duration,
    alert_deadline: Duration,
) {
    let was_unlocked = built.vault_state.lock_on_shutdown().await;
    tracing::info!(
        was_unlocked,
        "graceful shutdown: server KEK locked and zeroized"
    );

    flush_audit_bounded(&built.audit_pipeline, audit_deadline).await;

    let event = AlertEvent::new(
        Severity::Info,
        "system.shutdown",
        "Vaelguard server shutting down",
        if was_unlocked {
            "Server received shutdown signal; active server KEK was locked and zeroized."
        } else {
            "Server received shutdown signal while already locked."
        },
    )
    .with_source("vaelguard-server");
    let _ = tokio::time::timeout(alert_deadline, built.alert_handle.dispatch_now(&event)).await;
}

/// Boot and serve `vaelguard-server` using a validated [`ServerConfig`] and explicit `shutdown`
/// trigger, supporting both loopback/configured HTTP and native `rustls` TLS.
///
/// # Errors
/// Returns [`StartupError`] when config validation, TLS loading, DB boot, or listener bind fails.
pub async fn serve_with_config<F>(cfg: ServerConfig, shutdown: F) -> Result<(), StartupError>
where
    F: Future<Output = ()> + Send + 'static,
{
    cfg.validate()
        .map_err(|_| StartupError::Key("invalid server configuration"))?;
    init_logging(&cfg.logging);

    let listen_addr = cfg
        .parsed_listen_addr()
        .map_err(|_| StartupError::Key("invalid listen_addr"))?;

    let tls_config = if cfg.tls.enabled {
        let cert_path = cfg
            .tls
            .cert_path
            .as_deref()
            .ok_or(StartupError::Key("missing tls.cert_path"))?;
        let key_path = cfg
            .tls
            .key_path
            .as_deref()
            .ok_or(StartupError::Key("missing tls.key_path"))?;
        Some(
            load_rustls_server_config(cert_path, key_path)
                .map_err(|_| StartupError::Key("invalid TLS certificate or private key"))?,
        )
    } else {
        None
    };

    let tls_enabled = cfg.tls.enabled;
    let mut settings = Settings::new(DEFAULT_DATABASE).with_server_config(cfg);
    if tls_enabled {
        settings = settings.with_cookie_secure(true);
    }

    let built = app_with_handles(settings).await?;
    let (autolock_tx, autolock_rx) = tokio::sync::watch::channel(false);
    let reaper_handle =
        crate::jit_service::spawn_reaper(built.vault_state.clone(), autolock_rx.clone());
    let autolock_handle = built.vault_state.clone().spawn_auto_lock_task(autolock_rx);
    let listener = tokio::net::TcpListener::bind(listen_addr)
        .await
        .map_err(StartupError::Listen)?;
    let bound_addr = listener.local_addr().unwrap_or(listen_addr);

    tracing::info!(
        listen_addr = %bound_addr,
        tls = tls_config.is_some(),
        auto_lock_secs = built.vault_state.auto_lock_secs,
        "vaelguard-server listening"
    );

    let serve_result = if let Some(tls_cfg) = tls_config {
        serve_tls_with_shutdown(listener, tls_cfg, built.router.clone(), shutdown).await
    } else {
        axum::serve(
            listener,
            built
                .router
                .clone()
                .into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown)
        .await
    };

    let _ = autolock_tx.send(true);
    if let Some(handle) = autolock_handle {
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    run_graceful_shutdown(
        &built,
        SHUTDOWN_AUDIT_FLUSH_DEADLINE,
        SHUTDOWN_ALERT_DRAIN_DEADLINE,
    )
    .await;
    let _ = tokio::time::timeout(Duration::from_secs(12), reaper_handle).await;

    serve_result.map_err(StartupError::Listen)
}
