//! Shared error mapping, JSON parsing, RBAC/grant authorization, and DB helpers (Mark 2).

use std::collections::HashMap;

use axum::Json;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use neotales_dbapi::{DbType, Parameter, Value};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use vaelguard_core::api::RowVersionRequestDto;
use vaelguard_core::{
    ActorKind, AuditOutcome, EvalGrantRequest, GrantEffect, GrantPrincipalKind, Id, KeyBytes,
    MemberRole, PrincipalKind, SlotLayer, StoreError, Timestamp, Vault, VaultAuditInput,
    VaultCapability, VaultStore, WrappedDekBody, floor_micros, format_rfc3339_micros,
};
use vaelguard_seal::{ContextAad, KeyKind, KeyMaterial, OpenLimits, VgEnvelope};
use vaelx_auth_core::AuthError;
use zeroize::Zeroizing;

use crate::vault_auth::CallerContext;
use crate::vault_state::VaultServerState;

pub(super) fn fail(status: StatusCode, code: &'static str) -> Response {
    (status, Json(json!({ "error": code }))).into_response()
}

/// Uniform 404 for unauthorized/missing items on unprivileged callers (no existence oracle).
pub(super) fn not_found() -> Response {
    fail(StatusCode::NOT_FOUND, "not_found")
}

pub(super) fn precondition_failed() -> Response {
    fail(StatusCode::PRECONDITION_FAILED, "precondition_failed")
}

/// Zeroized secret-bearing JSON reply (`Cache-Control: no-store`, owned zeroizing bytes).
#[allow(dead_code)]
pub(super) fn secret_reply<T: Serialize>(
    status: StatusCode,
    value: &T,
    capacity: usize,
) -> Response {
    let mut buf = Zeroizing::new(Vec::with_capacity(capacity));
    if serde_json::to_writer(&mut *buf, value).is_err() {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    }
    let mut response = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(axum::body::Body::from(Bytes::from_owner(buf)))
        .expect("secret reply response");
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

pub(super) fn map_store_error(err: StoreError) -> Response {
    match err {
        StoreError::NotFound => fail(StatusCode::NOT_FOUND, "not_found"),
        StoreError::Conflict => fail(StatusCode::CONFLICT, "conflict"),
        StoreError::Invalid => fail(StatusCode::BAD_REQUEST, "invalid_input"),
        StoreError::PolicyViolation => fail(StatusCode::BAD_REQUEST, "policy_violation"),
        StoreError::RekeyRequired => fail(StatusCode::CONFLICT, "rekey_required"),
        StoreError::Refused => fail(StatusCode::FORBIDDEN, "refused"),
        StoreError::Revoked => fail(StatusCode::GONE, "key_revoked"),
        StoreError::Denied => fail(StatusCode::FORBIDDEN, "forbidden"),
        StoreError::Corrupt
        | StoreError::CorruptAcl
        | StoreError::CorruptSchema
        | StoreError::StoreModeMismatch
        | StoreError::UnsupportedSchemaVersion { .. }
        | StoreError::Store
        | StoreError::Unsupported => fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    }
}

/// Map a CAS `Conflict` (stale `expected_row_version`) to `412`; other errors as [`map_store_error`].
pub(super) fn map_cas_error(err: StoreError) -> Response {
    if matches!(err, StoreError::Conflict) {
        precondition_failed()
    } else {
        map_store_error(err)
    }
}

pub(super) fn map_auth_error(err: AuthError) -> Response {
    match err {
        AuthError::Unauthorized => fail(StatusCode::UNAUTHORIZED, "unauthorized"),
        AuthError::NotFound => fail(StatusCode::NOT_FOUND, "not_found"),
        AuthError::Invalid => fail(StatusCode::BAD_REQUEST, "invalid_input"),
        AuthError::Conflict => fail(StatusCode::CONFLICT, "conflict"),
        AuthError::Store | AuthError::AuditDelivery => {
            fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        }
        AuthError::Unsupported => fail(StatusCode::NOT_IMPLEMENTED, "unsupported"),
    }
}

pub(super) fn parse_json_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Response> {
    serde_json::from_slice(bytes).map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_json"))
}

pub(super) fn parse_optional_row_version(bytes: &[u8]) -> Result<Option<u64>, Response> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let body: RowVersionRequestDto = parse_json_bytes(bytes)?;
    Ok(Some(body.expected_row_version))
}

pub(super) fn parse_if_match_row_version(headers: &HeaderMap) -> Result<Option<u64>, Response> {
    let mut vals = headers.get_all(header::IF_MATCH).iter();
    let Some(first) = vals.next() else {
        return Ok(None);
    };
    if vals.next().is_some() {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_if_match"));
    }
    let raw = first
        .to_str()
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_if_match"))?
        .trim();
    let inner = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(raw);
    let ver = inner
        .parse::<u64>()
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_if_match"))?;
    Ok(Some(ver))
}

/// `412 Precondition Failed` when a present `If-Match` mismatches `current_ver`.
pub(super) fn check_if_match(
    headers: &HeaderMap,
    current_ver: u64,
) -> Result<Option<u64>, Response> {
    let parsed = parse_if_match_row_version(headers)?;
    if parsed.is_some_and(|ver| ver != current_ver) {
        return Err(precondition_failed());
    }
    Ok(parsed)
}

/// Resolve expected row version from `If-Match` / body, failing `412` on staleness vs `current_ver`.
pub(super) fn resolve_if_match_row_version(
    headers: &HeaderMap,
    body_expected: Option<u64>,
    current_ver: u64,
) -> Result<u64, Response> {
    let if_match_ver = parse_if_match_row_version(headers)?;
    let mut chosen = None;
    for candidate in [if_match_ver, body_expected].into_iter().flatten() {
        if let Some(prev) = chosen
            && prev != candidate
        {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                "conflicting_expected_row_version",
            ));
        }
        chosen = Some(candidate);
    }
    match chosen {
        Some(ver) if ver != current_ver => Err(precondition_failed()),
        Some(ver) => Ok(ver),
        None => Ok(current_ver),
    }
}

pub(super) fn resolve_expected_row_version(
    headers: &HeaderMap,
    query_ver: Option<u64>,
    body: &[u8],
    current_ver: u64,
) -> Result<u64, Response> {
    let body_ver = parse_optional_row_version(body)?;
    let if_match_ver = parse_if_match_row_version(headers)?;
    let mut chosen = None;
    for candidate in [query_ver, if_match_ver, body_ver].into_iter().flatten() {
        if let Some(prev) = chosen
            && prev != candidate
        {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                "conflicting_expected_row_version",
            ));
        }
        chosen = Some(candidate);
    }
    match chosen {
        Some(ver) if ver != current_ver => Err(precondition_failed()),
        Some(ver) => Ok(ver),
        None => Ok(current_ver),
    }
}

pub(super) fn require_scope(caller: &CallerContext, scope: &str) -> Result<(), Response> {
    if caller.has_scope(scope) {
        Ok(())
    } else {
        Err(fail(StatusCode::FORBIDDEN, "insufficient_scope"))
    }
}

pub(super) fn now_micros() -> Result<Timestamp, Response> {
    floor_micros(Timestamp::now_utc())
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))
}

pub(super) fn fmt_ts(ts: Timestamp) -> Result<String, Response> {
    format_rfc3339_micros(ts).map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))
}

/// Mark 2 vaults have no owner columns: admin fallback is `is_admin` / scope Owner|Admin.
pub(super) fn is_vault_owner(_vault: &Vault, caller: &CallerContext) -> bool {
    caller.is_admin
        || matches!(
            caller.member_role,
            Some(MemberRole::Owner | MemberRole::Admin)
        )
}

pub(super) fn is_role_owner(caller: &CallerContext) -> bool {
    caller.member_role == Some(MemberRole::Owner)
        || (caller.auth_source == crate::vault_auth::AuthSource::Standalone
            && caller.roles.iter().any(|r| r == "owner"))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn make_audit_input(
    caller: &CallerContext,
    vault_id: Option<Id>,
    action: &str,
    subject_kind: Option<&str>,
    subject_id: Option<Id>,
    outcome: AuditOutcome,
    detail_code: Option<&str>,
    now: Timestamp,
) -> VaultAuditInput {
    VaultAuditInput {
        id: Id::now_v7(),
        scope_id: Some(caller.scope_id),
        vault_id,
        actor_kind: caller.principal_kind,
        actor_id: Some(caller.user_id),
        token_id: caller.token_id,
        action: action.to_owned(),
        subject_kind: subject_kind.map(str::to_owned),
        subject_id,
        outcome,
        ip: caller.ip.clone(),
        user_agent: caller.user_agent.clone(),
        detail_code: detail_code.map(str::to_owned),
        created_at: now,
    }
}

pub(super) async fn record_denied_audit(
    state: &VaultServerState,
    caller: &CallerContext,
    vault_id: Option<Id>,
    action: &str,
    subject_kind: Option<&str>,
    subject_id: Option<Id>,
    detail: &str,
) -> Result<(), Response> {
    let now = now_micros()?;
    state
        .vault_store
        .append_audit(make_audit_input(
            caller,
            vault_id,
            action,
            subject_kind,
            subject_id,
            AuditOutcome::Denied,
            Some(detail),
            now,
        ))
        .await
        .map_err(map_store_error)?;
    Ok(())
}

const fn grant_principal_kind(kind: ActorKind) -> GrantPrincipalKind {
    match kind {
        ActorKind::ServiceAccount | ActorKind::System => GrantPrincipalKind::ServiceAccount,
        ActorKind::User | ActorKind::Anonymous => GrantPrincipalKind::User,
    }
}

pub(super) fn eval_grant_request(
    caller: &CallerContext,
    vault_id: Id,
    group_id: Option<Id>,
    secret_id: Option<Id>,
    now: Timestamp,
) -> EvalGrantRequest {
    EvalGrantRequest {
        scope_id: caller.scope_id,
        vault_id,
        group_id,
        secret_id,
        principal_kind: grant_principal_kind(caller.principal_kind),
        principal_id: caller.user_id,
        group_ids: caller.group_ids.clone(),
        now,
    }
}

pub(super) async fn has_effective_capability(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    group_id: Option<Id>,
    secret_id: Option<Id>,
    required: VaultCapability,
    now: Timestamp,
) -> Result<bool, Response> {
    let (allowed, explicit_denied) = state
        .vault_store
        .evaluate_effective_grants(&eval_grant_request(
            caller, vault.id, group_id, secret_id, now,
        ))
        .await
        .map_err(map_store_error)?;
    if explicit_denied.contains(&required) {
        return Ok(false);
    }
    if let Some(decision) =
        super::authz::native_decision(state, caller, vault, secret_id, required).await?
        && !decision.defer_legacy
    {
        return Ok(decision.effect == vaelguard_access::Effect::Allow);
    }
    Ok(is_vault_owner(vault, caller) || allowed.contains(&required))
}

#[allow(dead_code)]
pub(super) struct PreAuth {
    pub(super) has_vault_level: bool,
}

#[allow(dead_code)]
pub(super) async fn pre_authorize_vault_or_scoped(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    required: VaultCapability,
    action: &str,
) -> Result<PreAuth, Response> {
    let now = now_micros()?;
    let (allowed, explicit_denied) = state
        .vault_store
        .evaluate_effective_grants(&eval_grant_request(caller, vault.id, None, None, now))
        .await
        .map_err(map_store_error)?;
    if explicit_denied.contains(&required) {
        record_denied_audit(
            state,
            caller,
            Some(vault.id),
            action,
            Some("vault"),
            Some(vault.id),
            "explicit_deny",
        )
        .await?;
        return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
    }
    if super::authz::has_live_policies(state, caller.scope_id).await? {
        return Ok(PreAuth {
            has_vault_level: false,
        });
    }
    let has_vault_level = is_vault_owner(vault, caller) || allowed.contains(&required);
    if has_vault_level {
        return Ok(PreAuth {
            has_vault_level: true,
        });
    }

    let grants = state
        .vault_store
        .list_grants(caller.scope_id, vault.id)
        .await
        .map_err(map_store_error)?;
    let has_scoped = grants.iter().any(|g| {
        g.revoked_at.is_none()
            && g.effect == GrantEffect::Allow
            && g.expires_at.is_none_or(|exp| exp > now)
            && g.permissions.contains(&required)
            && match g.principal_kind {
                GrantPrincipalKind::User => {
                    caller.principal_kind == ActorKind::User && g.principal_id == caller.user_id
                }
                GrantPrincipalKind::ServiceAccount => {
                    caller.principal_kind == ActorKind::ServiceAccount
                        && g.principal_id == caller.user_id
                }
                GrantPrincipalKind::Group => caller.group_ids.contains(&g.principal_id),
            }
    });
    if !has_scoped {
        record_denied_audit(
            state,
            caller,
            Some(vault.id),
            action,
            Some("vault"),
            Some(vault.id),
            "missing_capability",
        )
        .await?;
        return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
    }
    Ok(PreAuth {
        has_vault_level: false,
    })
}

pub(super) async fn authorize_vault(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    group_id: Option<Id>,
    secret_id: Option<Id>,
    required: VaultCapability,
    action: &str,
) -> Result<(), Response> {
    let now = now_micros()?;
    let (allowed, explicit_denied) = state
        .vault_store
        .evaluate_effective_grants(&eval_grant_request(
            caller, vault.id, group_id, secret_id, now,
        ))
        .await
        .map_err(map_store_error)?;

    if explicit_denied.contains(&required) {
        record_denied_audit(
            state,
            caller,
            Some(vault.id),
            action,
            secret_id.map(|_| "item").or(Some("vault")),
            secret_id.or(Some(vault.id)),
            "explicit_deny",
        )
        .await?;
        return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
    }

    if let Some(decision) =
        super::authz::native_decision(state, caller, vault, secret_id, required).await?
        && !decision.defer_legacy
    {
        if decision.effect == vaelguard_access::Effect::Allow {
            return Ok(());
        }
        record_denied_audit(
            state,
            caller,
            Some(vault.id),
            action,
            Some("item"),
            secret_id,
            decision.reason,
        )
        .await?;
        return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
    }
    if is_vault_owner(vault, caller) || allowed.contains(&required) {
        return Ok(());
    }

    record_denied_audit(
        state,
        caller,
        Some(vault.id),
        action,
        secret_id.map(|_| "item").or(Some("vault")),
        secret_id.or(Some(vault.id)),
        "missing_capability",
    )
    .await?;
    Err(fail(StatusCode::FORBIDDEN, "forbidden"))
}

/// Unwrap a vault DEK epoch key from its `ServerKek` slot, cached by `(SlotLayer, key_id)`.
#[allow(dead_code)]
pub(super) async fn get_cached_key(
    state: &VaultServerState,
    vault: &Vault,
    server_kek: &KeyBytes,
    cache: &mut HashMap<(SlotLayer, Id), KeyBytes>,
    layer: SlotLayer,
    key_id: Id,
) -> Result<KeyBytes, Response> {
    if let Some(k) = cache.get(&(layer, key_id)) {
        return Ok(KeyBytes::new(*k.expose()));
    }
    let slots = state
        .vault_store
        .list_key_slots(state.scope_id, vault.id)
        .await
        .map_err(map_store_error)?;
    let slot = slots
        .into_iter()
        .find(|s| {
            SlotLayer::from_epoch_layer(s.layer) == layer
                && s.key_id == key_id
                && s.principal_kind == PrincipalKind::ServerKek
                && s.revoked_at.is_none()
        })
        .ok_or_else(|| fail(StatusCode::INTERNAL_SERVER_ERROR, "missing_server_slot"))?;
    let epoch = u32::try_from(slot.epoch)
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let aad = ContextAad::key_slot(
        state.scope_id,
        slot.vault_id,
        layer,
        slot.id,
        slot.key_id,
        epoch,
        slot.principal_kind,
        slot.principal_id,
        slot.recipient_key_id,
    )
    .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let (_hdr, pt) = VgEnvelope::open(
        KeyMaterial::Symmetric(server_kek),
        KeyKind::SymmetricKey,
        &OpenLimits::standard(),
        &aad,
        &slot.wrapped_key,
    )
    .map_err(|_| fail(StatusCode::FORBIDDEN, "unlock_key_mismatch"))?;
    let dek = WrappedDekBody::decode(pt.expose())
        .map(|body| body.dek)
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_key_slot"))?;
    cache.insert((layer, key_id), KeyBytes::new(*dek.expose()));
    Ok(dek)
}

pub(super) fn id_param(id: Id) -> Parameter {
    Parameter::new(DbType::Bytes, Value::Bytes(id.as_bytes().to_vec())).expect("uuid param")
}

pub(super) fn text_param(s: &str) -> Parameter {
    Parameter::new(DbType::Text, Value::Text(s.to_owned())).expect("text param")
}

pub(super) fn read_id_col(row: &neotales_dbapi::Row, col: &str) -> Result<Id, Response> {
    let bytes: Vec<u8> = row
        .read(col)
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    Id::from_slice(&bytes).map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))
}

pub(super) fn read_opt_id_col(
    row: &neotales_dbapi::Row,
    col: &str,
) -> Result<Option<Id>, Response> {
    let bytes: Option<Vec<u8>> = row
        .read(col)
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    bytes
        .map(|b| {
            Id::from_slice(&b)
                .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))
        })
        .transpose()
}
