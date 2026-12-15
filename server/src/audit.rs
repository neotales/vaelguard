//! Multi-sink audit pipeline (`vaelx-audit` + `vaelx-audit-sink-dbapi`), configurable
//! notification router (`neotales-notification-sinks`), audit hash-chain verification,
//! and bounded graceful shutdown flush helpers.
//!
//! `VaultStore`'s transactional `vault_audit` hash chain remains the primary, fail-closed audit
//! record for vault mutations. This module layers `vaelx-audit` for auth `AuditHook` events and
//! secondary multi-sink / OpenTelemetry correlation.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use neotales_dbapi::query::{Expr, Query as _, Select};
use neotales_dbapi::{Dialect, IsolationLevel, Pool, Row, RowLimit, TxOptions};
use neotales_notification_sinks::sinks::webhook::{WebhookConfig, WebhookSink};
use neotales_notification_sinks::{
    AlertDispatcher, AlertEvent, AlertHandle, AlertRouter, DispatcherConfig, LogSink, Severity,
    SinkRule,
};
use serde::Serialize;
use sha2::Digest as _;
use subtle::ConstantTimeEq as _;
use vaelguard_core::{Id, StoreError, VaultAudit, VaultAuditInput, VaultStore};
use vaelx_audit::{AuditPipeline, GENESIS_CHAIN_HASH, HashChainSink, is_valid_chain_hash};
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
/// Verify all legacy `vaelx-audit 0.0.0-alpha.2` epochs and resume from the latest tip.
/// Any subsequent v1 records must form a single linear chain anchored at that tip.
///
/// # Errors
/// Fails closed on query errors, invalid or ambiguous chains, or more than 100,000 rows.
#[allow(clippy::too_many_lines)]
pub async fn build_audit_pipeline(
    pool: Arc<dyn Pool>,
) -> Result<Arc<AuditPipeline>, vaelx_audit_core::AuditError> {
    const PAGE_SIZE: usize = 256;
    const MAX_VERIFIED_ROWS: u64 = 100_000;
    let query_failure = || {
        vaelx_audit_core::AuditError::Query("failed to inspect persisted audit chain".to_owned())
    };
    let invalid_chain =
        || vaelx_audit_core::AuditError::Query("ambiguous persisted audit chain".to_owned());
    let inspect = async {
        let dialect = pool.dialect().ok_or(())?;
        let mut session = pool.acquire_async().await.map_err(|_| ())?;
        let isolation = if pool.capabilities().isolation_level {
            match dialect {
                Dialect::Mssql => Some(IsolationLevel::Serializable),
                Dialect::Postgres | Dialect::MySql | Dialect::MariaDb => {
                    Some(IsolationLevel::RepeatableRead)
                }
                _ => None,
            }
        } else {
            None
        };
        let options = TxOptions::new().with_isolation(isolation);
        let mut tx = session.begin_async(options).await.map_err(|_| ())?;
        let count_query = Select::new()
            .from(VAELX_AUDIT_TABLE)
            .select_expr(Expr::count_all())
            .render(dialect)
            .map_err(|_| ())?;
        let count_options = count_query
            .to_query_options()
            .limit(RowLimit::new(1, 256).map_err(|_| ())?);
        let count_row = tx
            .fetch_one_async(count_query.sql(), count_options)
            .await
            .map_err(|_| ())?;
        let count = u64::try_from(count_row.read_at::<i64>(0).map_err(|_| ())?).map_err(|_| ())?;
        if count > MAX_VERIFIED_ROWS {
            return Err(());
        }
        let mut decoded = Vec::with_capacity(usize::try_from(count).map_err(|_| ())?);
        let mut offset = 0_u64;
        while offset < count || (count == 0 && offset == 0) {
            let page_query = Select::new()
                .from(VAELX_AUDIT_TABLE)
                .select([
                    "id",
                    "name",
                    "outcome",
                    "timestamp",
                    "tenant_id",
                    "user_id",
                    "user_name",
                    "ip",
                    "user_agent",
                    "node",
                    "trace_id",
                    "span_id",
                    "parent_span_id",
                    "trace_flags",
                    "trace_state",
                    "service_name",
                    "metadata_json",
                    "dimensions_json",
                ])
                .order_asc("timestamp")
                .order_asc("id")
                .page(PAGE_SIZE as u64, offset)
                .render(dialect)
                .map_err(|_| ())?;
            let page_options = page_query
                .to_query_options()
                .limit(RowLimit::new(PAGE_SIZE, PAGE_SIZE * 72 * 1024).map_err(|_| ())?);
            let rows = tx
                .fetch_all_async(page_query.sql(), page_options)
                .await
                .map_err(|_| ())?;
            if rows.is_empty() {
                break;
            }
            for row in rows {
                decoded.push(decode_audit_row(&row)?);
            }
            offset = u64::try_from(decoded.len()).map_err(|_| ())?;
            if count == 0 {
                break;
            }
        }
        if u64::try_from(decoded.len()).map_err(|_| ())? != count {
            return Err(());
        }
        tx.commit_async().await.map_err(|_| ())?;
        Ok::<_, ()>((count, decoded))
    }
    .await
    .map_err(|()| query_failure())?;
    let (count, rows) = inspect;
    let head = if count == 0 {
        if !rows.is_empty() {
            return Err(invalid_chain());
        }
        GENESIS_CHAIN_HASH.to_owned()
    } else {
        let mut v1_records = Vec::new();
        let mut legacy_records = Vec::new();
        let mut seen_hashes = HashSet::with_capacity(rows.len());
        for record in rows {
            let previous = record
                .metadata
                .get("chain_prev_hash")
                .and_then(serde_json::Value::as_str)
                .filter(|hash| is_valid_chain_hash(hash))
                .ok_or_else(invalid_chain)?;
            let hash = record
                .metadata
                .get("chain_hash")
                .and_then(serde_json::Value::as_str)
                .filter(|hash| is_valid_chain_hash(hash))
                .ok_or_else(invalid_chain)?;
            if !seen_hashes.insert(hash.to_owned()) {
                return Err(invalid_chain());
            }
            let is_v1 =
                vaelx_audit::verify_hash_chain_head(std::slice::from_ref(&record), previous)
                    .is_ok();
            let is_legacy = compute_legacy_alpha_chain_hash(previous, &record)
                .is_ok_and(|digest| bool::from(digest.as_bytes().ct_eq(hash.as_bytes())));
            if is_v1 == is_legacy {
                return Err(invalid_chain());
            }
            if is_v1 {
                v1_records.push(record);
            } else {
                legacy_records.push(record);
            }
        }
        if legacy_records.is_empty() {
            verify_linear_v1_chain(v1_records, GENESIS_CHAIN_HASH).map_err(|()| invalid_chain())?
        } else {
            let mut legacy_genesis = Vec::new();
            let mut legacy_next = HashMap::with_capacity(legacy_records.len());
            for record in legacy_records {
                let previous = record
                    .metadata
                    .get("chain_prev_hash")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(invalid_chain)?;
                if previous == GENESIS_CHAIN_HASH {
                    legacy_genesis.push(record);
                } else if legacy_next.insert(previous.to_owned(), record).is_some() {
                    return Err(invalid_chain());
                }
            }
            if legacy_genesis.is_empty() {
                return Err(invalid_chain());
            }
            let mut legacy_tips = HashMap::with_capacity(legacy_genesis.len());
            for root in legacy_genesis {
                let mut record = root;
                let mut max_timestamp = record.timestamp;
                loop {
                    let hash = record
                        .metadata
                        .get("chain_hash")
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(invalid_chain)?
                        .to_owned();
                    let id = record.id;
                    let next = legacy_next.remove(&hash);
                    if let Some(next) = next {
                        max_timestamp = max_timestamp.max(next.timestamp);
                        record = next;
                    } else {
                        legacy_tips.insert(hash, (max_timestamp, id));
                        break;
                    }
                }
            }
            if !legacy_next.is_empty() {
                return Err(invalid_chain());
            }
            let (latest_tip, latest_order) = legacy_tips
                .iter()
                .max_by_key(|(_, (max_ts, tip_id))| (*max_ts, *tip_id))
                .ok_or_else(invalid_chain)?;
            if legacy_tips
                .values()
                .filter(|order| *order == latest_order)
                .count()
                != 1
            {
                return Err(invalid_chain());
            }
            let latest_tip = latest_tip.clone();
            if v1_records.is_empty() {
                tracing::warn!(
                    legacy_epochs = legacy_tips.len(),
                    legacy_rows = count,
                    "resuming v1 audit chain from verified legacy alpha audit epoch"
                );
                latest_tip
            } else {
                let anchors: HashSet<_> = v1_records
                    .iter()
                    .filter_map(|record| {
                        record
                            .metadata
                            .get("chain_prev_hash")
                            .and_then(serde_json::Value::as_str)
                    })
                    .filter(|previous| legacy_tips.contains_key(*previous))
                    .collect();
                if anchors.len() != 1 || !anchors.contains(latest_tip.as_str()) {
                    return Err(invalid_chain());
                }
                verify_linear_v1_chain(v1_records, &latest_tip).map_err(|()| invalid_chain())?
            }
        }
    };
    let sink = DbapiAuditSink::new(Arc::clone(&pool))
        .with_table(VAELX_AUDIT_TABLE)
        .map_err(|_| {
            vaelx_audit_core::AuditError::Query(
                "failed to inspect persisted audit chain".to_owned(),
            )
        })?;
    let chain = HashChainSink::with_seed_and_count(Arc::new(sink), head, count).map_err(|_| {
        vaelx_audit_core::AuditError::Query("ambiguous persisted audit chain".to_owned())
    })?;
    Ok(Arc::new(
        AuditPipeline::builder()
            .with_chained_sink(Arc::new(chain))
            .with_service_name("vaelguard")
            .build()
            .map_err(|_| query_failure())?,
    ))
}

fn verify_linear_v1_chain(records: Vec<AuditRecord>, anchor: &str) -> Result<String, ()> {
    let mut by_previous = HashMap::with_capacity(records.len());
    for record in records {
        let previous = record
            .metadata
            .get("chain_prev_hash")
            .and_then(serde_json::Value::as_str)
            .ok_or(())?;
        if by_previous.insert(previous.to_owned(), record).is_some() {
            return Err(());
        }
    }
    let mut ordered = Vec::with_capacity(by_previous.len());
    let mut current = anchor.to_owned();
    for _ in 0..by_previous.len() {
        let record = by_previous.remove(&current).ok_or(())?;
        record
            .metadata
            .get("chain_hash")
            .and_then(serde_json::Value::as_str)
            .ok_or(())?
            .clone_into(&mut current);
        ordered.push(record);
    }
    if !by_previous.is_empty() {
        return Err(());
    }
    vaelx_audit::verify_hash_chain_head(&ordered, anchor).map_err(|_| ())
}

#[derive(Serialize)]
// Fixes declaration-order serialization for the 14 outer fields and OtelContext.
// Multi-key nested metadata and dimensions maps rely on serde_json/preserve_order,
// as enabled in pre-0.1.0 vaelguard builds.
struct LegacyAuditCanonical<'a> {
    prev_hash: &'a str,
    id: String,
    name: &'a str,
    outcome: &'a str,
    timestamp: String,
    tenant_id: &'a Option<String>,
    user_id: &'a Option<String>,
    user_name: &'a Option<String>,
    ip: &'a Option<String>,
    user_agent: &'a Option<String>,
    node: &'a Option<String>,
    otel: &'a OtelContext,
    metadata: &'a serde_json::Value,
    dimensions: &'a serde_json::Value,
}

fn compute_legacy_alpha_chain_hash(prev_hash: &str, record: &AuditRecord) -> Result<String, ()> {
    let mut metadata = record.metadata.clone();
    if let Some(object) = metadata.as_object_mut() {
        object.remove("chain_prev_hash");
        object.remove("chain_hash");
    }
    let canonical = LegacyAuditCanonical {
        prev_hash,
        id: record.id.to_string(),
        name: &record.name,
        outcome: record.outcome.as_str(),
        timestamp: record.timestamp.unix_timestamp_nanos().to_string(),
        tenant_id: &record.tenant_id,
        user_id: &record.user_id,
        user_name: &record.user_name,
        ip: &record.ip,
        user_agent: &record.user_agent,
        node: &record.node,
        otel: &record.otel,
        metadata: &metadata,
        dimensions: &record.dimensions,
    };
    Ok(hex::encode(sha2::Sha256::digest(
        &serde_json::to_vec(&canonical).map_err(|_| ())?,
    )))
}

fn decode_audit_row(row: &Row) -> Result<AuditRecord, ()> {
    let id = row
        .read::<String>("id")
        .map_err(|_| ())?
        .parse()
        .map_err(|_| ())?;
    let outcome = AuditOutcome::parse(&row.read::<String>("outcome").map_err(|_| ())?).ok_or(())?;
    let timestamp = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(
        row.read::<i64>("timestamp").map_err(|_| ())?,
    ))
    .map_err(|_| ())?;
    let metadata: serde_json::Value =
        serde_json::from_str(&row.read::<String>("metadata_json").map_err(|_| ())?)
            .map_err(|_| ())?;
    let dimensions: serde_json::Value =
        serde_json::from_str(&row.read::<String>("dimensions_json").map_err(|_| ())?)
            .map_err(|_| ())?;
    let trace_flags = row
        .read::<Option<i64>>("trace_flags")
        .map_err(|_| ())?
        .map(u8::try_from)
        .transpose()
        .map_err(|_| ())?;
    let record = AuditRecord {
        id,
        name: row.read("name").map_err(|_| ())?,
        outcome,
        timestamp,
        tenant_id: row.read("tenant_id").map_err(|_| ())?,
        user_id: row.read("user_id").map_err(|_| ())?,
        user_name: row.read("user_name").map_err(|_| ())?,
        ip: row.read("ip").map_err(|_| ())?,
        user_agent: row.read("user_agent").map_err(|_| ())?,
        node: row.read("node").map_err(|_| ())?,
        otel: OtelContext {
            trace_id: row.read("trace_id").map_err(|_| ())?,
            span_id: row.read("span_id").map_err(|_| ())?,
            parent_span_id: row.read("parent_span_id").map_err(|_| ())?,
            trace_flags,
            trace_state: row.read("trace_state").map_err(|_| ())?,
            service_name: row.read("service_name").map_err(|_| ())?,
        },
        metadata,
        dimensions,
    };
    record.validate().map_err(|_| ())?;
    Ok(record)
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

/// Verify the cryptographic hash chain of all `vault_audit` entries for `scope_id`.
///
/// # Errors
/// Returns [`StoreError`] if querying `vault_audit` fails.
pub async fn verify_scope_audit_chain(
    store: &dyn VaultStore,
    scope_id: Id,
) -> Result<AuditChainVerificationDto, StoreError> {
    const PAGE_SIZE: usize = 1000;

    let mut expected_seq = 1u64;
    let mut expected_prev = [0u8; 32];
    let mut checked = 0u64;
    let mut last_hash: Option<[u8; 32]> = None;
    let mut after_seq = 0u64;

    loop {
        let entries = store
            .list_audit(scope_id, None, after_seq, PAGE_SIZE)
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
                scope_id: row.scope_id,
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

/// Compatibility alias for [`verify_scope_audit_chain`].
///
/// # Errors
/// Returns [`StoreError`] if querying `vault_audit` fails.
pub async fn verify_tenant_audit_chain(
    store: &dyn VaultStore,
    tenant_id: Id,
) -> Result<AuditChainVerificationDto, StoreError> {
    verify_scope_audit_chain(store, tenant_id).await
}
