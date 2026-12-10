//! Scoped Agent Policies, `vgc_*` Agent Tokens, External `vg://` Backends, and
//! `POST /api/v1/vg/resolve` HTTP handlers.

#![allow(unused_imports, clippy::result_large_err)]

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use time::Duration;
use vaelguard_core::{
    AuditOutcome, GrantEffect, Id, KeyBytes, Payload, PayloadCodec, SecretBody, SlotLayer,
    StoreError, VaultAgentPolicy, VaultAgentToken, VaultCapability, VgUri,
};
use vaelguard_seal::{ContextAad, KeyKind, KeyMaterial, OpenLimits, VgEnvelope};
use zeroize::Zeroizing;

use crate::backends::BackendError;
use crate::vault_auth::CallerContext;
use crate::vault_state::VaultServerState;

use super::{
    authorize_vault, fail, fmt_ts, make_audit_input, map_store_error, now_micros, parse_json_bytes,
    record_denied_audit, require_scope,
};

#[derive(Debug, Serialize)]
#[allow(clippy::struct_excessive_bools)]
struct AgentPolicyDto {
    id: Id,
    vault_id: Id,
    name: String,
    description: Option<String>,
    effect: GrantEffect,
    folder_id: Option<Id>,
    include_subfolders: bool,
    secret_id: Option<Id>,
    path_pattern: Option<String>,
    tag_key: Option<String>,
    tag_value: Option<String>,
    allowed_fields: Vec<String>,
    can_use: bool,
    can_read_meta: bool,
    can_reveal: bool,
    can_write: bool,
    allowed_commands: Vec<String>,
    priority: i32,
    disabled: bool,
    created_at: String,
    updated_at: String,
    revoked_at: Option<String>,
    row_version: u64,
}

fn policy_to_dto(p: &VaultAgentPolicy) -> Result<AgentPolicyDto, Response> {
    Ok(AgentPolicyDto {
        id: p.id,
        vault_id: p.vault_id,
        name: p.name.clone(),
        description: p.description.clone(),
        effect: p.effect,
        folder_id: p.folder_id,
        include_subfolders: p.include_subfolders,
        secret_id: p.secret_id,
        path_pattern: p.path_pattern.clone(),
        tag_key: p.tag_key.clone(),
        tag_value: p.tag_value.clone(),
        allowed_fields: p.allowed_fields.clone(),
        can_use: p.can_use,
        can_read_meta: p.can_read_meta,
        can_reveal: p.can_reveal,
        can_write: p.can_write,
        allowed_commands: p.allowed_commands.clone(),
        priority: p.priority,
        disabled: p.disabled,
        created_at: fmt_ts(p.created_at)?,
        updated_at: fmt_ts(p.updated_at)?,
        revoked_at: p.revoked_at.map(fmt_ts).transpose()?,
        row_version: p.row_version,
    })
}

#[derive(Deserialize)]
#[allow(clippy::struct_excessive_bools)]
struct UpsertAgentPolicyRequest {
    id: Option<Id>,
    name: String,
    description: Option<String>,
    effect: GrantEffect,
    folder_id: Option<Id>,
    #[serde(default)]
    include_subfolders: bool,
    secret_id: Option<Id>,
    path_pattern: Option<String>,
    tag_key: Option<String>,
    tag_value: Option<String>,
    #[serde(default)]
    allowed_fields: Vec<String>,
    #[serde(default)]
    can_use: bool,
    #[serde(default)]
    can_read_meta: bool,
    #[serde(default)]
    can_reveal: bool,
    #[serde(default)]
    can_write: bool,
    #[serde(default)]
    allowed_commands: Vec<String>,
    #[serde(default)]
    priority: i32,
    #[serde(default)]
    disabled: bool,
}

/// `GET /api/v1/vaults/{vault_id}/agent-policies`
pub(super) async fn list_agent_policies(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:admin") {
        return resp;
    }
    let vault = match state
        .vault_store
        .get_vault(caller.tenant_id, vault_id)
        .await
    {
        Ok(v) if v.deleted_at.is_none() => v,
        Ok(_) => return fail(StatusCode::NOT_FOUND, "not_found"),
        Err(err) => return map_store_error(err),
    };
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        None,
        None,
        VaultCapability::Grant,
        "agent_policy.list",
    )
    .await
    {
        return resp;
    }
    let rows = match state
        .vault_store
        .list_agent_policies(caller.tenant_id, vault_id, false)
        .await
    {
        Ok(r) => r,
        Err(err) => return map_store_error(err),
    };
    let mut policies = Vec::with_capacity(rows.len());
    for p in &rows {
        match policy_to_dto(p) {
            Ok(d) => policies.push(d),
            Err(r) => return r,
        }
    }
    Json(json!({ "policies": policies })).into_response()
}

/// `POST /api/v1/vaults/{vault_id}/agent-policies`
pub(super) async fn upsert_agent_policy(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:admin") {
        return resp;
    }
    let vault = match state
        .vault_store
        .get_vault(caller.tenant_id, vault_id)
        .await
    {
        Ok(v) if v.deleted_at.is_none() => v,
        Ok(_) => return fail(StatusCode::NOT_FOUND, "not_found"),
        Err(err) => return map_store_error(err),
    };
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        None,
        None,
        VaultCapability::Grant,
        "agent_policy.upsert",
    )
    .await
    {
        return resp;
    }
    let req: UpsertAgentPolicyRequest = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let policy_id = req.id.unwrap_or_else(Id::now_v7);
    let policy = VaultAgentPolicy {
        id: policy_id,
        tenant_id: caller.tenant_id,
        vault_id,
        name: req.name,
        description: req.description,
        effect: req.effect,
        folder_id: req.folder_id,
        include_subfolders: req.include_subfolders,
        secret_id: req.secret_id,
        path_pattern: req.path_pattern,
        tag_key: req.tag_key,
        tag_value: req.tag_value,
        allowed_fields: req.allowed_fields,
        can_use: req.can_use,
        can_read_meta: req.can_read_meta,
        can_reveal: req.can_reveal,
        can_write: req.can_write,
        allowed_commands: req.allowed_commands,
        priority: req.priority,
        disabled: req.disabled,
        created_at: now,
        updated_at: now,
        revoked_at: None,
        row_version: 0,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "agent_policy.upsert",
        Some("agent_policy"),
        Some(policy_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .upsert_agent_policy(&policy, Some(audit))
        .await
    {
        Ok(sync_seq) => match policy_to_dto(&policy) {
            Ok(dto) => (
                StatusCode::CREATED,
                Json(json!({ "policy": dto, "sync_seq": sync_seq })),
            )
                .into_response(),
            Err(r) => r,
        },
        Err(err) => map_store_error(err),
    }
}

/// `DELETE /api/v1/vaults/{vault_id}/agent-policies/{policy_id}`
pub(super) async fn delete_agent_policy(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((vault_id, policy_id)): Path<(Id, Id)>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:admin") {
        return resp;
    }
    let vault = match state
        .vault_store
        .get_vault(caller.tenant_id, vault_id)
        .await
    {
        Ok(v) if v.deleted_at.is_none() => v,
        Ok(_) => return fail(StatusCode::NOT_FOUND, "not_found"),
        Err(err) => return map_store_error(err),
    };
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        None,
        None,
        VaultCapability::Grant,
        "agent_policy.revoke",
    )
    .await
    {
        return resp;
    }
    let existing = match state
        .vault_store
        .list_agent_policies(caller.tenant_id, vault_id, false)
        .await
    {
        Ok(rows) => rows.into_iter().find(|p| p.id == policy_id),
        Err(err) => return map_store_error(err),
    };
    let Some(policy) = existing else {
        return fail(StatusCode::NOT_FOUND, "not_found");
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "agent_policy.revoke",
        Some("agent_policy"),
        Some(policy_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .revoke_agent_policy(
            caller.tenant_id,
            vault_id,
            policy_id,
            policy.row_version,
            now,
            Some(audit),
        )
        .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => map_store_error(err),
    }
}

#[derive(Debug, Serialize)]
struct AgentTokenDto {
    id: Id,
    vault_id: Id,
    label: String,
    token_prefix: String,
    policy_ids: Vec<Id>,
    expires_at: Option<String>,
    max_uses: Option<u64>,
    used_count: u64,
    last_used_at: Option<String>,
    created_at: String,
    revoked_at: Option<String>,
    row_version: u64,
}

fn token_to_dto(t: &VaultAgentToken) -> Result<AgentTokenDto, Response> {
    Ok(AgentTokenDto {
        id: t.id,
        vault_id: t.vault_id,
        label: t.label.clone(),
        token_prefix: t.token_prefix.clone(),
        policy_ids: t.policy_ids.clone(),
        expires_at: t.expires_at.map(fmt_ts).transpose()?,
        max_uses: t.max_uses,
        used_count: t.used_count,
        last_used_at: t.last_used_at.map(fmt_ts).transpose()?,
        created_at: fmt_ts(t.created_at)?,
        revoked_at: t.revoked_at.map(fmt_ts).transpose()?,
        row_version: t.row_version,
    })
}

#[derive(Deserialize)]
struct CreateAgentTokenRequest {
    label: String,
    policy_ids: Vec<Id>,
    ttl_secs: Option<i64>,
    max_uses: Option<u64>,
}

/// `GET /api/v1/vaults/{vault_id}/agent-tokens`
pub(super) async fn list_agent_tokens(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:admin") {
        return resp;
    }
    let vault = match state
        .vault_store
        .get_vault(caller.tenant_id, vault_id)
        .await
    {
        Ok(v) if v.deleted_at.is_none() => v,
        Ok(_) => return fail(StatusCode::NOT_FOUND, "not_found"),
        Err(err) => return map_store_error(err),
    };
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        None,
        None,
        VaultCapability::Grant,
        "agent_token.list",
    )
    .await
    {
        return resp;
    }
    let rows = match state
        .vault_store
        .list_agent_tokens(caller.tenant_id, vault_id, false)
        .await
    {
        Ok(r) => r,
        Err(err) => return map_store_error(err),
    };
    let mut tokens = Vec::with_capacity(rows.len());
    for t in &rows {
        match token_to_dto(t) {
            Ok(d) => tokens.push(d),
            Err(r) => return r,
        }
    }
    Json(json!({ "tokens": tokens })).into_response()
}

/// `POST /api/v1/vaults/{vault_id}/agent-tokens`
pub(super) async fn create_agent_token(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:admin") {
        return resp;
    }
    let vault = match state
        .vault_store
        .get_vault(caller.tenant_id, vault_id)
        .await
    {
        Ok(v) if v.deleted_at.is_none() => v,
        Ok(_) => return fail(StatusCode::NOT_FOUND, "not_found"),
        Err(err) => return map_store_error(err),
    };
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        None,
        None,
        VaultCapability::Grant,
        "agent_token.create",
    )
    .await
    {
        return resp;
    }
    let req: CreateAgentTokenRequest = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.policy_ids.is_empty() || req.policy_ids.len() > 32 {
        return fail(StatusCode::BAD_REQUEST, "invalid_policy_ids");
    }
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let expires_at = match req.ttl_secs {
        Some(secs) if secs > 0 => Some(now + Duration::seconds(secs)),
        Some(_) => return fail(StatusCode::BAD_REQUEST, "invalid_ttl_secs"),
        None => None,
    };

    // Generate 33 random bytes -> 44 base64url chars; prepend "vgc_" -> 48 chars total.
    let mut rnd = Zeroizing::new([0u8; 33]);
    if getrandom::fill(&mut *rnd).is_err() {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    }
    let mut raw_token = Zeroizing::new(String::with_capacity(48));
    raw_token.push_str("vgc_");
    URL_SAFE_NO_PAD.encode_string(*rnd, &mut raw_token);

    let token_prefix = raw_token.as_str()[..16].to_owned();
    let digest: [u8; 32] = Sha256::digest(raw_token.as_bytes()).into();
    let token_id = Id::now_v7();
    let token = VaultAgentToken {
        id: token_id,
        tenant_id: caller.tenant_id,
        vault_id,
        label: req.label,
        token_prefix,
        token_hash: KeyBytes::new(digest),
        policy_ids: req.policy_ids,
        expires_at,
        max_uses: req.max_uses,
        used_count: 0,
        last_used_at: None,
        created_at: now,
        revoked_at: None,
        row_version: 0,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "agent_token.create",
        Some("agent_token"),
        Some(token_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .create_agent_token(&token, Some(audit))
        .await
    {
        Ok(()) => match token_to_dto(&token) {
            Ok(meta) => (
                StatusCode::CREATED,
                Json(json!({
                    "token": raw_token.as_str(),
                    "meta": meta,
                })),
            )
                .into_response(),
            Err(r) => r,
        },
        Err(err) => map_store_error(err),
    }
}

/// `DELETE /api/v1/vaults/{vault_id}/agent-tokens/{token_id}`
pub(super) async fn delete_agent_token(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((vault_id, token_id)): Path<(Id, Id)>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:admin") {
        return resp;
    }
    let vault = match state
        .vault_store
        .get_vault(caller.tenant_id, vault_id)
        .await
    {
        Ok(v) if v.deleted_at.is_none() => v,
        Ok(_) => return fail(StatusCode::NOT_FOUND, "not_found"),
        Err(err) => return map_store_error(err),
    };
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        None,
        None,
        VaultCapability::Grant,
        "agent_token.revoke",
    )
    .await
    {
        return resp;
    }
    let existing = match state
        .vault_store
        .list_agent_tokens(caller.tenant_id, vault_id, false)
        .await
    {
        Ok(rows) => rows.into_iter().find(|t| t.id == token_id),
        Err(err) => return map_store_error(err),
    };
    let Some(tok) = existing else {
        return fail(StatusCode::NOT_FOUND, "not_found");
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "agent_token.revoke",
        Some("agent_token"),
        Some(token_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .revoke_agent_token(
            caller.tenant_id,
            vault_id,
            token_id,
            tok.row_version,
            now,
            Some(audit),
        )
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => map_store_error(err),
    }
}

// ---------------------------------------------------------------------------
// External `vg://` Backends & Canonical Resolver (`GET /api/v1/backends`, `POST /api/v1/vg/resolve`)
// ---------------------------------------------------------------------------

/// `GET /api/v1/backends` — list configured allowlisted external backends (non-secret metadata).
pub(super) async fn list_backends(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    let mut backends = state.ext.remotes.summaries();
    backends.extend(
        state
            .backends
            .summaries()
            .into_iter()
            .filter(|b| state.ext.remotes.get(&b.name).is_none()),
    );
    Json(json!({ "backends": backends })).into_response()
}

#[derive(Deserialize)]
struct ResolveVgUriRequest {
    uri: String,
}

#[derive(Serialize)]
struct ExternalResolved {
    source: &'static str,
    backend: String,
    value: vaelguard_core::api::WireSecretText,
}

/// `POST /api/v1/vg/resolve` — parse canonical `vg://` URI, enforce authorization BEFORE
/// dispatching to either an explicitly allowlisted external backend or a local vault secret.
#[allow(clippy::too_many_lines)]
pub(super) async fn post_vg_resolve(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:reveal") {
        return resp;
    }
    let req: ResolveVgUriRequest = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let Ok(parsed) = VgUri::parse(&req.uri) else {
        return fail(StatusCode::BAD_REQUEST, "invalid_vg_uri");
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };

    if state.ext.remotes.get(parsed.vault_slug.as_str()).is_some() {
        if !caller.is_admin {
            return fail(StatusCode::FORBIDDEN, "forbidden");
        }
        let kind = match parsed.kind {
            vaelguard_core::VaultSecretKind::Secret => vaelguard_remote::RemoteKind::Secret,
            vaelguard_core::VaultSecretKind::Certificate => vaelguard_remote::RemoteKind::Cert,
            vaelguard_core::VaultSecretKind::Key => vaelguard_remote::RemoteKind::Key,
            _ => return fail(StatusCode::BAD_REQUEST, "invalid_input"),
        };
        if let Err(resp) = super::authz::require_access(
            &state,
            &caller,
            &super::remote_items::request(
                parsed.vault_slug.as_str(),
                kind,
                Some(parsed.path.as_str()),
                vaelguard_access::AccessCapability::Reveal,
            ),
            vaelguard_access::EmptyPolicy::Deny,
        )
        .await
        {
            return resp;
        }
        if parsed.field.is_some() {
            return fail(StatusCode::BAD_REQUEST, "invalid_input");
        }
        let driver =
            match super::remote_items::store(&state, &caller, parsed.vault_slug.as_str()).await {
                Ok(s) => s,
                Err(r) => return r,
            };
        let value = match driver.reveal(kind, parsed.path.as_str()).await {
            Ok(v) => v,
            Err(e) => return super::remote_items::remote_error(e),
        };
        if let Err(r) = super::remote_items::audit(&state, &caller, "backend.reveal").await {
            return r;
        }
        return (
            [(axum::http::header::CACHE_CONTROL, "no-store")],
            Json(ExternalResolved {
                source: "external_backend",
                backend: parsed.vault_slug.as_str().into(),
                value: vaelguard_core::api::WireSecretText::from_str_slice(&value),
            }),
        )
            .into_response();
    }

    // 1. Check explicitly configured external backends first (admin-only anti-confused-deputy gate).
    if let Some(backend) = state.backends.get(parsed.vault_slug.as_str()) {
        // The compatibility trait has no typed dispatch: it resolves secrets only.
        if parsed.kind != vaelguard_core::VaultSecretKind::Secret {
            return fail(StatusCode::BAD_REQUEST, "invalid_input");
        }
        if let Err(e) = vaelguard_remote::validate_path(parsed.path.as_str()) {
            return super::remote_items::remote_error(e);
        }
        if !caller.is_admin {
            let _ = record_denied_audit(
                &state,
                &caller,
                None,
                "vg.resolve.external",
                Some("external_backend"),
                None,
                "admin_required",
            )
            .await;
            return fail(StatusCode::FORBIDDEN, "forbidden");
        }
        let kind = match parsed.kind {
            vaelguard_core::VaultSecretKind::Secret => vaelguard_remote::RemoteKind::Secret,
            vaelguard_core::VaultSecretKind::Certificate => vaelguard_remote::RemoteKind::Cert,
            vaelguard_core::VaultSecretKind::Key => vaelguard_remote::RemoteKind::Key,
            _ => return fail(StatusCode::BAD_REQUEST, "invalid_input"),
        };
        if let Err(resp) = super::authz::require_access(
            &state,
            &caller,
            &super::remote_items::request(
                backend.name(),
                kind,
                Some(parsed.path.as_str()),
                vaelguard_access::AccessCapability::Reveal,
            ),
            vaelguard_access::EmptyPolicy::Deny,
        )
        .await
        {
            return resp;
        }
        let val = match backend
            .resolve(parsed.path.as_str(), parsed.field.as_deref())
            .await
        {
            Ok(v) => v,
            Err(BackendError::NotFound) => return fail(StatusCode::NOT_FOUND, "not_found"),
            Err(BackendError::Invalid) => return fail(StatusCode::BAD_REQUEST, "invalid_input"),
            Err(BackendError::Unavailable) => {
                return fail(StatusCode::BAD_GATEWAY, "backend_unavailable");
            }
        };
        if let Err(error) = state
            .vault_store
            .append_audit(make_audit_input(
                &caller,
                None,
                "vg.resolve.external",
                Some("external_backend"),
                None,
                AuditOutcome::Ok,
                Some(backend.name()),
                now,
            ))
            .await
        {
            return map_store_error(error);
        }
        return (
            [(axum::http::header::CACHE_CONTROL, "no-store")],
            Json(ExternalResolved {
                source: "external_backend",
                backend: backend.name().into(),
                value: vaelguard_core::api::WireSecretText::from_str_slice(&val),
            }),
        )
            .into_response();
    }

    // 2. Otherwise resolve from local `VaultStore` (requires unlocked KEK + VaultCapability::Reveal).
    let (_, server_kek) = match state.require_unlocked_kek().await {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    state.touch_activity();

    let vaults = match state.vault_store.list_vaults(caller.tenant_id).await {
        Ok(v) => v,
        Err(err) => return map_store_error(err),
    };
    let Some(vault) = vaults
        .into_iter()
        .find(|v| v.slug == parsed.vault_slug && v.deleted_at.is_none())
    else {
        return fail(StatusCode::NOT_FOUND, "not_found");
    };
    let secret = match state
        .vault_store
        .get_secret_by_path(caller.tenant_id, vault.id, parsed.kind, &parsed.path)
        .await
    {
        Ok(s) if s.deleted_at.is_none() && s.secret_kind == parsed.kind => s,
        Ok(_) | Err(StoreError::NotFound) => return fail(StatusCode::NOT_FOUND, "not_found"),
        Err(err) => return map_store_error(err),
    };

    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        secret.folder_id,
        Some(secret.id),
        VaultCapability::ReadSecret,
        "vg.resolve.local",
    )
    .await
    {
        return resp;
    }

    let version = match state
        .vault_store
        .get_secret_version(caller.tenant_id, vault.id, secret.id, None)
        .await
    {
        Ok(v) => v,
        Err(err) => return map_store_error(err),
    };
    let slots = match state
        .vault_store
        .list_key_slots(caller.tenant_id, vault.id)
        .await
    {
        Ok(s) => s,
        Err(err) => return map_store_error(err),
    };
    let Some(slot) = slots.into_iter().find(|s| {
        s.slot_layer == SlotLayer::VaultDek
            && s.dek_epoch == version.dek_epoch
            && s.principal_kind == vaelguard_core::PrincipalKind::ServerKek
            && s.status != vaelguard_core::KeyStatus::Revoked
    }) else {
        return fail(StatusCode::UNPROCESSABLE_ENTITY, "secret_not_server_sealed");
    };
    let Ok(slot_aad) = ContextAad::key_slot(
        slot.tenant_id,
        slot.vault_id,
        slot.slot_layer,
        slot.id,
        slot.dek_id,
        slot.dek_epoch,
        slot.principal_kind,
        slot.principal_id,
        slot.recipient_key_id,
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    let Ok((_, slot_pt)) = VgEnvelope::open(
        KeyMaterial::Symmetric(&server_kek),
        KeyKind::SymmetricKey,
        &OpenLimits::standard(),
        &slot_aad,
        &slot.wrapped_dek,
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    let Ok(Payload::WrappedDek(wrapped)) = PayloadCodec::decode(slot_pt.expose()) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };

    let Ok(ver_aad) = ContextAad::secret_version(
        secret.tenant_id,
        secret.vault_id,
        secret.secret_kind,
        secret.id,
        version.id,
        version.version_num,
        version.dek_id,
        version.dek_epoch,
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    let Ok((_, pt)) = VgEnvelope::open(
        KeyMaterial::Symmetric(&wrapped.dek),
        KeyKind::SymmetricKey,
        &OpenLimits::standard(),
        &ver_aad,
        &version.ciphertext,
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    let Ok(payload) = PayloadCodec::decode(pt.expose()) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    let val =
        match crate::agent_proxy::extract_secret_field_value(&payload, parsed.field.as_deref()) {
            Ok(v) => v,
            Err("field_not_found") => return fail(StatusCode::NOT_FOUND, "field_not_found"),
            Err(code) => return fail(StatusCode::UNPROCESSABLE_ENTITY, code),
        };

    let _ = state
        .vault_store
        .append_audit(make_audit_input(
            &caller,
            Some(vault.id),
            "vg.resolve.local",
            Some("secret"),
            Some(secret.id),
            AuditOutcome::Ok,
            None,
            now,
        ))
        .await;

    Json(json!({
        "source": "local_vault",
        "vault_id": vault.id,
        "secret_id": secret.id,
        "value": val.as_str(),
    }))
    .into_response()
}
