//! Multi-sink audit pipeline (`vaelx-audit` + `vaelx-audit-sink-dbapi`) and notification
//! router (`neotales-notification-sinks`) registered in Laravel's container.
//!
//! `VaultStore`'s transactional `vault_audit` hash chain remains the primary, fail-closed audit
//! record for vault mutations. This module layers `vaelx-audit` for auth `AuditHook` events and
//! secondary multi-sink / OpenTelemetry correlation.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use neotales_dbapi::Pool;
use neotales_notification_sinks::{
    AlertEvent, AlertHandle, AlertRouter, LogSink, Severity, SinkRule,
};
use vaelx_audit::{AuditPipeline, BufferedSinkConfig, HashChainEnricher};
use vaelx_audit_core::{AuditOutcome, AuditRecord, OtelContext};
use vaelx_audit_sink_dbapi::DbapiAuditSink;
use vaelx_auth_core::{AuditHook, AuditHookEvent, AuthError};

use crate::schema::VAELX_AUDIT_TABLE;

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
/// with SHA-256 hash-chaining and privacy-masked usernames.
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
            .with_buffered_sink(Arc::new(sink), BufferedSinkConfig::default())
            .with_enricher(Arc::new(HashChainEnricher::new()))
            .with_service_name("vaelguard")
            .build(),
    )
}

/// Build the default `vaelguard` [`AlertRouter`] (`neotales-notification-sinks`) and spawn its
/// bounded non-blocking dispatcher.
#[must_use]
pub fn build_alert_handle() -> AlertHandle {
    let router = Arc::new(
        AlertRouter::new()
            .with_dedupe_window(Duration::from_secs(60))
            .with_rule(
                SinkRule::new(Arc::new(LogSink::new("vaelguard-log"))).min_severity(Severity::Warn),
            ),
    );
    router.spawn_dispatcher(256)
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
