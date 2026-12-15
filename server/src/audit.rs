//! Multi-sink audit pipeline (`vaelx-audit` + `vaelx-audit-sink-dbapi`), configurable
//! notification router (`neotales-notification-sinks`), audit hash-chain verification,
//! and bounded graceful shutdown flush helpers.
//!
//! `VaultStore`'s transactional `vault_audit` hash chain remains the primary, fail-closed audit
//! record for vault mutations. This module layers `vaelx-audit` for auth `AuditHook` events and
//! secondary multi-sink / OpenTelemetry correlation.

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use neotales_dbapi::Pool;
use neotales_notification_sinks::sinks::webhook::{WebhookConfig, WebhookSink};
use neotales_notification_sinks::{
    AlertDispatcher, AlertEvent, AlertHandle, AlertRouter, DispatcherConfig, LogSink, Severity,
    SinkRule,
};
use serde::Serialize;
use subtle::ConstantTimeEq as _;
use vaelguard_core::{Id, StoreError, VaultAudit, VaultAuditInput, VaultStore};
use vaelx_audit::{AuditPipeline, GENESIS_CHAIN_HASH};
use vaelx_audit_core::{AuditOutcome, AuditRecord, OtelContext};
use vaelx_audit_sink_dbapi::DbapiAuditSink;
use vaelx_auth_core::{AuditHook, AuditHookEvent, AuthError};
use zeroize::Zeroizing;

use crate::config::AlertsSettings;
use crate::migrations::VAELX_AUDIT_TABLE;

/// Bridges [`vaelx_auth_core::AuditHook`] events into a shared [`AuditPipeline`].
#[derive(Debug, Clone)]
pub struct VaelxAuditHook {
    pipeline: Arc<AuditPipeline>,
}

impl VaelxAuditHook {
    /// Wrap `pipeline` as a [`vaelx_auth_core::AuditHook`].
    #[must_use]
    pub const fn new(pipeline: Arc<AuditPipeline>) -> Self {
        Self { pipeline }
    }
}

#[async_trait]
impl AuditHook for VaelxAuditHook {
    async fn on_audit(&self, event: &AuditHookEvent) -> Result<(), AuthError> {
        let outcome = match event.outcome.as_str() {
            "ok" => AuditOutcome::Ok,
            "denied" => AuditOutcome::Denied,
            _ => AuditOutcome::Error,
        };
        let mut record = AuditRecord::new(event.name.clone())
            .with_id(event.id)
            .with_timestamp(event.timestamp)
            .with_outcome(outcome);
        if let Some(tid) = event.tenant_id {
            record = record.with_tenant_id(tid.to_string());
        }
        if let Some(uid) = event.user_id {
            record = record.with_user_id(uid.to_string());
        }
        if let Some(name) = &event.user_name {
            record = record.with_user_name(name.clone());
        }
        if let Some(ip) = &event.ip {
            record = record.with_ip(ip.clone());
        }
        if let Some(ua) = &event.user_agent {
            record = record.with_user_agent(ua.clone());
        }
        if event.trace.trace_id.is_some() || event.trace.span_id.is_some() {
            let otel = OtelContext {
                trace_id: event.trace.trace_id.clone(),
                span_id: event.trace.span_id.clone(),
                parent_span_id: event.trace.parent_span_id.clone(),
                trace_flags: event.trace.trace_flags,
                trace_state: event.trace.trace_state.clone(),
                service_name: Some("vaelguard".to_owned()),
            };
            record = record.with_otel(otel);
        }
        record.metadata = event.metadata.clone();
        record.dimensions = event.dimensions.clone();
        self.pipeline
            .emit(record)
            .await
            .map_err(|_| AuthError::Store)?;
        Ok(())
    }
}

/// Build the default `vaelguard` [`AuditPipeline`] backed by [`DbapiAuditSink`] on `pool`
/// with SHA-256 hash-chaining.
///
/// # Panics
/// Never panics because [`VAELX_AUDIT_TABLE`] is a validated static SQL identifier.
#[must_use]
pub fn build_audit_pipeline(pool: Arc<dyn Pool>) -> Arc<AuditPipeline> {
    let sink = DbapiAuditSink::new(pool)
        .with_table(VAELX_AUDIT_TABLE)
        .expect("static VAELX_AUDIT_TABLE is a valid SQL identifier");
    Arc::new(
        AuditPipeline::builder()
            .with_chained_sync_sink(Arc::new(sink), GENESIS_CHAIN_HASH)
            .with_service_name("vaelguard")
            .build()
            .expect("audit pipeline configuration is valid"),
    )
}

fn parse_severity(raw: &str) -> Severity {
    match raw.trim().to_ascii_lowercase().as_str() {
        "info" => Severity::Info,
        "error" | "critical" => Severity::Critical,
        _ => Severity::Warn,
    }
}

/// Build the default `vaelguard` [`AlertRouter`] (`neotales-notification-sinks`) and spawn its
/// bounded non-blocking dispatcher.
///
/// # Panics
/// Never panics in practice: the default log-only alert configuration has no fallible sinks.
#[must_use]
pub fn build_alert_handle() -> (AlertHandle, AlertDispatcher) {
    build_alert_handle_from_config(&AlertsSettings::default())
        .expect("default alert settings always construct cleanly")
}

/// Build a configured [`AlertRouter`] attaching [`LogSink`] plus any configured [`WebhookSink`]s.
///
/// Webhook signing secrets are read strictly from environment variables named by
/// `signing_secret_env` and never stored in `neotales-config`.
///
/// # Errors
/// Returns an error string if a configured webhook sink cannot be constructed or its
/// referenced `signing_secret_env` variable is empty/missing.
pub fn build_alert_handle_from_config(
    settings: &AlertsSettings,
) -> Result<(AlertHandle, AlertDispatcher), String> {
    let mut router = AlertRouter::new()
        .with_dedupe_window(Duration::from_secs(settings.dedupe_window_secs.max(1)))
        .with_rule(
            SinkRule::new(LogSink::new("vaelguard-log"))
                .min_severity(parse_severity(&settings.min_log_severity)),
        );

    for wh in &settings.webhooks {
        let mut cfg = WebhookConfig::new(&wh.url)
            .with_name(&wh.name)
            .with_timeout_secs(wh.timeout_secs.clamp(1, 60));
        if let Some(env_name) = &wh.signing_secret_env {
            let secret = Zeroizing::new(
                std::env::var(env_name)
                    .map_err(|_| format!("missing webhook signing secret env '{env_name}'"))?,
            );
            if secret.is_empty() {
                return Err(format!("webhook signing secret env '{env_name}' is empty"));
            }
            cfg = cfg.with_signing_secret(secret.as_str());
        }
        let sink = WebhookSink::new(cfg)
            .map_err(|e| format!("failed to build webhook sink '{}': {e}", wh.name))?;
        router =
            router.with_rule(SinkRule::new(sink).min_severity(parse_severity(&wh.min_severity)));
    }

    Arc::new(router)
        .spawn_dispatcher(DispatcherConfig::new().with_queue_capacity(256))
        .map_err(|_| "invalid alert dispatcher configuration".to_owned())
}

/// Emit a non-blocking security alert through `handle` without leaking secret material.
pub fn notify_security_event(
    handle: &AlertHandle,
    severity: Severity,
    kind: &str,
    title: &str,
    message: &str,
) {
    let event = AlertEvent::new(severity, kind, title, message).with_source("vaelguard-server");
    let _ = handle.try_notify(event);
}

/// Flush [`AuditPipeline`] with a bounded deadline during graceful shutdown.
pub async fn flush_audit_bounded(pipeline: &AuditPipeline, deadline: Duration) {
    let _ = tokio::time::timeout(deadline, pipeline.flush()).await;
}

/// Result returned by `GET /api/v1/audit/verify`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AuditChainVerificationDto {
    /// `true` iff every entry has contiguous `chain_seq = 1..=N`, matching `prev_hash`,
    /// and recomputed `entry_hash`.
    pub valid: bool,
    /// Total audit entries verified.
    pub checked: u64,
    /// Highest verified `chain_seq` (`0` when empty).
    pub last_chain_seq: u64,
    /// Lowercase hex SHA-256 of the latest valid `entry_hash` (`None` if empty or invalid).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_entry_hash_hex: Option<String>,
    /// First broken `chain_seq`, if `valid == false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_invalid_seq: Option<u64>,
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Verify the cryptographic hash chain of all `vault_audit` entries for `tenant_id`.
///
/// # Errors
/// Returns [`StoreError`] if querying `vault_audit` fails.
pub async fn verify_tenant_audit_chain(
    store: &dyn VaultStore,
    tenant_id: Id,
) -> Result<AuditChainVerificationDto, StoreError> {
    const PAGE_SIZE: usize = 1000;

    let mut expected_seq = 1u64;
    let mut expected_prev = [0u8; 32];
    let mut checked = 0u64;
    let mut last_hash: Option<[u8; 32]> = None;
    let mut after_seq = 0u64;

    loop {
        let entries = store
            .list_audit(tenant_id, None, after_seq, PAGE_SIZE)
            .await?;
        if entries.is_empty() {
            break;
        }
        let page_len = entries.len();
        for row in entries {
            if row.chain_seq != expected_seq || !bool::from(row.prev_hash.ct_eq(&expected_prev)) {
                return Ok(AuditChainVerificationDto {
                    valid: false,
                    checked,
                    last_chain_seq: expected_seq.saturating_sub(1),
                    last_entry_hash_hex: None,
                    first_invalid_seq: Some(row.chain_seq),
                });
            }
            let input = VaultAuditInput {
                id: row.id,
                tenant_id: row.tenant_id,
                vault_id: row.vault_id,
                actor_kind: row.actor_kind,
                actor_id: row.actor_id,
                token_id: row.token_id,
                action: row.action.clone(),
                subject_kind: row.subject_kind.clone(),
                subject_id: row.subject_id,
                outcome: row.outcome,
                ip: row.ip.clone(),
                user_agent: row.user_agent.clone(),
                detail_code: row.detail_code.clone(),
                created_at: row.created_at,
            };
            let recomputed = VaultAudit::compute_entry_hash(
                &input,
                row.chain_scope,
                row.chain_seq,
                &row.prev_hash,
            )?;
            if !bool::from(row.entry_hash.ct_eq(&recomputed)) {
                return Ok(AuditChainVerificationDto {
                    valid: false,
                    checked,
                    last_chain_seq: expected_seq.saturating_sub(1),
                    last_entry_hash_hex: None,
                    first_invalid_seq: Some(row.chain_seq),
                });
            }
            after_seq = row.chain_seq;
            expected_prev = row.entry_hash;
            last_hash = Some(row.entry_hash);
            checked += 1;
            expected_seq += 1;
        }
        if page_len < PAGE_SIZE {
            break;
        }
    }

    Ok(AuditChainVerificationDto {
        valid: true,
        checked,
        last_chain_seq: checked,
        last_entry_hash_hex: last_hash.map(|h| hex_lower(&h)),
        first_invalid_seq: None,
    })
}
