//! Canonical `vg://` resolution (`POST /api/v1/vg/resolve`), permission-filtered
//! metadata search (`GET /api/v1/search`), agent policies/tokens, and backend
//! discovery (`GET /api/v1/backends`).
//!
//! Native resolution canonicalizes the `#selector` through the pinned template
//! **before** policy evaluation, so `#password`, `#csv`, `#number`, `#user`,
//! and `#private_key` can never bypass a denial on their canonical target.
//! Remote mounts are policy-evaluated before any dispatch; search facets and
//! totals are computed strictly from already-authorized hits.
#![allow(clippy::manual_let_else)]

use std::collections::{BTreeMap, HashMap};

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use neotales_dbapi::{Dialect, IsolationLevel, QueryOptions, RowLimit, TxOptions};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vaelguard_access::{AccessCapability, AccessKind, Effect, EmptyPolicy};
use vaelguard_core::api::{
    SyncSeqResponseDto, VgResolveRequest, VgResolveResponse, WireSecretBytes, WireSecretText,
};
use vaelguard_core::{
    ActorKind, AuditOutcome, CanonicalSelector, EncryptionMode, FieldKey, FieldStorage,
    FieldTypeHint, GrantEffect, Id, KeyBytes, PathSegment, ROOT_UUID, SecretBytes, StoreError,
    Timestamp, VaultCapability, VaultSecret, VaultStore, VgAuthority, VgSelector, VgUri,
    resolve_selector, validate_agent_policy, validate_plaintext_url, validate_uuid_v7,
};
use vaelguard_remote::{RemoteError, RemoteKind, RemoteStore};
use vaelguard_store::params::{
    id as id_param, map_db_error, read_bool, read_i64, read_id, read_opt_id, read_opt_ts, read_ts,
    read_u64, read_varbinary, varbinary,
};
use zeroize::Zeroizing;

use crate::backends::BackendError;
use crate::search_query::parse_search_query;
use crate::vault_auth::CallerContext;
use crate::vault_state::VaultServerState;

use super::authz::{load_snapshot, require_access};
use super::common::{
    authorize_vault, fail, fmt_ts, make_audit_input, map_store_error, not_found, now_micros,
    parse_json_bytes, require_scope, secret_reply,
};
use super::remote_items::{
    audit as remote_audit, list_gate_with_snapshot, remote_error, request as remote_request,
    store as remote_store_entry,
};
use super::secrets::{
    DekCache, attachment_meta_dto, decrypt_field_cell, decrypt_notes_cell, decrypt_value_cell,
    group_prefix_map, key_string_for, load_vault_live, require_secret_cap, resource_cap_allowed,
    secret_cap_allowed, secret_key_for, tags_to_dtos, template_for,
};

/// Routes mounted behind `require_unlocked_middleware`.
pub(super) fn router() -> Router<VaultServerState> {
    Router::new()
        .route("/search", get(search_handler))
        .route("/backends", get(list_backends_handler))
        .route(
            "/vaults/{vault_id}/agent-policies",
            get(list_agent_policies_handler).post(upsert_agent_policy_handler),
        )
        .route(
            "/vaults/{vault_id}/agent-policies/{policy_id}",
            delete(delete_agent_policy_handler),
        )
        .route(
            "/vaults/{vault_id}/agent-tokens",
            get(list_agent_tokens_handler).post(create_agent_token_handler),
        )
        .route(
            "/vaults/{vault_id}/agent-tokens/{token_id}",
            delete(delete_agent_token_handler),
        )
}

/// `POST /vg/resolve`, mounted outside `require_unlocked_middleware` so
/// non-KDBX remote mounts resolve while the server KEK is locked; native and
/// DB-KDBX resolution check `require_unlocked_kek` in-handler.
pub(super) fn resolve_router() -> Router<VaultServerState> {
    Router::new().route("/vg/resolve", post(vg_resolve_handler))
}

// ---------------------------------------------------------------------------
// POST /vg/resolve
// ---------------------------------------------------------------------------

pub(super) async fn vg_resolve_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: Bytes,
) -> Response {
    let req: VgResolveRequest = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let uri = match VgUri::parse(&req.uri) {
        Ok(u) => u,
        Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_uri"),
    };
    match uri.authority() {
        VgAuthority::Vault(slug) => native_resolve(&state, &caller, &uri, slug.as_str()).await,
        VgAuthority::Mount(slug) => remote_resolve(&state, &caller, &uri, slug.as_str()).await,
    }
}

async fn append_resolve_audit(
    state: &VaultServerState,
    caller: &CallerContext,
    vault_id: Id,
    secret_id: Id,
    now: Timestamp,
) -> Result<(), Response> {
    state
        .vault_store
        .append_audit(make_audit_input(
            caller,
            Some(vault_id),
            "vg.resolve",
            Some("secret"),
            Some(secret_id),
            AuditOutcome::Ok,
            None,
            now,
        ))
        .await
        .map_err(map_store_error)?;
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn native_resolve(
    state: &VaultServerState,
    caller: &CallerContext,
    uri: &VgUri,
    vault_slug: &str,
) -> Response {
    let (_kek_id, kek) = match state.require_unlocked_kek().await {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let slug = match vaelguard_core::VaultSlug::parse(vault_slug) {
        Ok(s) => s,
        Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_uri"),
    };
    let vault = match state
        .vault_store
        .get_vault_by_slug(caller.scope_id, &slug)
        .await
    {
        Ok(v) => v,
        Err(StoreError::NotFound) => return not_found(),
        Err(err) => return map_store_error(err),
    };
    let secret = match state
        .vault_store
        .get_secret_by_key(caller.scope_id, vault.id, uri.key())
        .await
    {
        Ok(s) => s,
        Err(StoreError::NotFound) => return not_found(),
        Err(err) => return map_store_error(err),
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    if secret.deleted_at.is_some()
        || secret.disabled
        || secret.expires_at.is_some_and(|exp| exp <= now)
    {
        return not_found();
    }
    let template = match template_for(state, &secret.secret_type, secret.template_revision).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let fields = match state
        .vault_store
        .list_secret_fields(caller.scope_id, vault.id, secret.id)
        .await
    {
        Ok(f) => f,
        Err(err) => return map_store_error(err),
    };
    let custom_keys: Vec<FieldKey> = fields.iter().map(|f| f.field_key.clone()).collect();
    // Canonicalize BEFORE any policy evaluation; unknown selectors fail
    // closed and never fall back to the primary value.
    let canonical = match resolve_selector(&template, uri.selector(), &custom_keys) {
        Ok(c) => c,
        Err(_) => return not_found(),
    };
    let tags = match state
        .vault_store
        .list_secret_tags(caller.scope_id, vault.id, secret.id)
        .await
    {
        Ok(t) => t,
        Err(err) => return map_store_error(err),
    };
    let prefixes = match group_prefix_map(state, caller.scope_id, vault.id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let secret_key = secret_key_for(&secret, &prefixes);
    let canonical_target = canonical.to_string();
    let base = VgResolveResponse {
        uri: uri.to_string(),
        canonical_target: canonical_target.clone(),
        secret_id: Some(secret.id),
        vault_id: Some(vault.id),
        key: uri.key().as_str().to_owned(),
        ..Default::default()
    };

    match &canonical {
        CanonicalSelector::Attachment(att_key) => {
            if let Err(resp) = require_scope(caller, "vault:read") {
                return resp;
            }
            if let Err(resp) = require_secret_cap(
                state,
                caller,
                &vault,
                &secret,
                secret_key,
                &tags,
                AccessCapability::DownloadAttachment,
                VaultCapability::DownloadAttachment,
                Some(canonical.clone()),
                None,
                &match load_snapshot(state, caller).await {
                    Ok(s) => s,
                    Err(resp) => return resp,
                },
                now,
                "vg.resolve",
            )
            .await
            {
                return resp;
            }
            // Manifest only: the sealed blob is never serialized here.
            let attachment = match state
                .vault_store
                .get_secret_attachment_by_name(caller.scope_id, vault.id, secret.id, att_key)
                .await
            {
                Ok(a) => a,
                Err(StoreError::NotFound) => return not_found(),
                Err(err) => return map_store_error(err),
            };
            if let Err(resp) = append_resolve_audit(state, caller, vault.id, secret.id, now).await {
                return resp;
            }
            let dto = VgResolveResponse {
                attachment: Some(attachment_meta_dto(&attachment.meta)),
                ..base
            };
            secret_reply(StatusCode::OK, &dto, 4096)
        }
        CanonicalSelector::Username | CanonicalSelector::Url => {
            if let Err(resp) = require_scope(caller, "vault:read") {
                return resp;
            }
            let snapshot = match load_snapshot(state, caller).await {
                Ok(s) => s,
                Err(resp) => return resp,
            };
            if let Err(resp) = require_secret_cap(
                state,
                caller,
                &vault,
                &secret,
                secret_key,
                &tags,
                AccessCapability::ReadMetadata,
                VaultCapability::ReadMetadata,
                Some(canonical.clone()),
                None,
                &snapshot,
                now,
                "vg.resolve",
            )
            .await
            {
                return resp;
            }
            let value = match &canonical {
                CanonicalSelector::Username => secret.username.clone(),
                _ => secret.url.clone(),
            };
            let Some(value) = value else {
                return not_found();
            };
            if let Err(resp) = append_resolve_audit(state, caller, vault.id, secret.id, now).await {
                return resp;
            }
            let dto = VgResolveResponse {
                value_text: Some(WireSecretText::from_str_slice(&value)),
                ..base
            };
            secret_reply(StatusCode::OK, &dto, 4096)
        }
        CanonicalSelector::CustomField(field_key)
            if fields
                .iter()
                .find(|f| &f.field_key == field_key)
                .is_some_and(|f| f.storage == FieldStorage::Plain) =>
        {
            if let Err(resp) = require_scope(caller, "vault:read") {
                return resp;
            }
            let Some(stored) = fields.iter().find(|f| &f.field_key == field_key) else {
                return not_found();
            };
            let snapshot = match load_snapshot(state, caller).await {
                Ok(s) => s,
                Err(resp) => return resp,
            };
            if let Err(resp) = require_secret_cap(
                state,
                caller,
                &vault,
                &secret,
                secret_key,
                &tags,
                AccessCapability::ReadMetadata,
                VaultCapability::ReadMetadata,
                Some(canonical.clone()),
                Some(stored.field_id),
                &snapshot,
                now,
                "vg.resolve",
            )
            .await
            {
                return resp;
            }
            let Some(plain) = &stored.plain_value else {
                return not_found();
            };
            if let Err(resp) = append_resolve_audit(state, caller, vault.id, secret.id, now).await {
                return resp;
            }
            let dto = VgResolveResponse {
                value_text: Some(WireSecretText::from_str_slice(plain)),
                ..base
            };
            secret_reply(StatusCode::OK, &dto, 4096)
        }
        CanonicalSelector::Value | CanonicalSelector::Notes | CanonicalSelector::CustomField(_) => {
            // Sealed targets only; the server cannot decrypt E2EE inner cells.
            let e2ee = vault.encryption_mode == EncryptionMode::ClientE2eeDouble
                || secret.value_outer_key_id.is_some()
                || secret.notes_outer_key_id.is_some();
            if e2ee {
                return fail(StatusCode::CONFLICT, "e2ee_resolve_unsupported");
            }
            if let Err(resp) = require_scope(caller, "vault:reveal") {
                return resp;
            }
            let stored = match &canonical {
                CanonicalSelector::CustomField(field_key) => {
                    match fields.iter().find(|f| &f.field_key == field_key) {
                        Some(f) => Some(f),
                        None => return not_found(),
                    }
                }
                _ => None,
            };
            let snapshot = match load_snapshot(state, caller).await {
                Ok(s) => s,
                Err(resp) => return resp,
            };
            if let Err(resp) = require_secret_cap(
                state,
                caller,
                &vault,
                &secret,
                secret_key,
                &tags,
                AccessCapability::RevealField,
                VaultCapability::RevealField,
                Some(canonical.clone()),
                stored.map(|f| f.field_id),
                &snapshot,
                now,
                "vg.resolve",
            )
            .await
            {
                return resp;
            }
            let mut cache: DekCache = HashMap::new();
            let dto = match &canonical {
                CanonicalSelector::Value => {
                    let bytes = match decrypt_value_cell(
                        state,
                        caller.scope_id,
                        &vault,
                        &kek,
                        &mut cache,
                        secret.id,
                        &secret.value_cipher,
                        secret.value_seal_id,
                        secret.value_key_id,
                        secret.value_outer_key_id,
                    )
                    .await
                    {
                        Ok(b) => b,
                        Err(resp) => return resp,
                    };
                    VgResolveResponse {
                        value_bytes: Some(WireSecretBytes::new(bytes)),
                        ..base
                    }
                }
                CanonicalSelector::Notes => {
                    let (Some(cipher), Some(nseal), Some(nkey)) = (
                        &secret.notes_cipher,
                        secret.notes_seal_id,
                        secret.notes_key_id,
                    ) else {
                        return not_found();
                    };
                    let bytes = match decrypt_notes_cell(
                        state,
                        caller.scope_id,
                        &vault,
                        &kek,
                        &mut cache,
                        secret.id,
                        cipher,
                        nseal,
                        nkey,
                        secret.notes_outer_key_id,
                    )
                    .await
                    {
                        Ok(b) => b,
                        Err(resp) => return resp,
                    };
                    let text = match String::from_utf8(bytes.expose().to_vec()) {
                        Ok(s) => s,
                        Err(_) => {
                            return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                        }
                    };
                    VgResolveResponse {
                        value_text: Some(WireSecretText::from_str_slice(&text)),
                        ..base
                    }
                }
                CanonicalSelector::CustomField(_) => {
                    let Some(field) = stored else {
                        return not_found();
                    };
                    let (Some(cipher), Some(fseal), Some(fkey)) =
                        (&field.sealed_value, field.seal_id, field.key_id)
                    else {
                        return not_found();
                    };
                    let bytes = match decrypt_field_cell(
                        state,
                        caller.scope_id,
                        &vault,
                        &kek,
                        &mut cache,
                        secret.id,
                        field.field_id,
                        cipher,
                        fseal,
                        fkey,
                        field.outer_key_id,
                    )
                    .await
                    {
                        Ok(b) => b,
                        Err(resp) => return resp,
                    };
                    let text = match String::from_utf8(bytes.expose().to_vec()) {
                        Ok(s) => s,
                        Err(_) => {
                            return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                        }
                    };
                    VgResolveResponse {
                        value_text: Some(WireSecretText::from_str_slice(&text)),
                        ..base
                    }
                }
                CanonicalSelector::Username
                | CanonicalSelector::Url
                | CanonicalSelector::Attachment(_) => return not_found(),
            };
            if let Err(resp) = append_resolve_audit(state, caller, vault.id, secret.id, now).await {
                return resp;
            }
            secret_reply(StatusCode::OK, &dto, 16384)
        }
    }
}

/// Canonical target for a legacy external-backend selector: omitted and
/// `#value` address the primary value, reserved names keep their reserved
/// targets, attachments stay attachments, everything else is a custom field.
fn backend_canonical(selector: Option<&VgSelector>) -> CanonicalSelector {
    match selector {
        None => CanonicalSelector::Value,
        Some(VgSelector::Attachment(key)) => CanonicalSelector::Attachment(key.clone()),
        Some(VgSelector::Field(field)) => match field.as_str() {
            "value" => CanonicalSelector::Value,
            "username" => CanonicalSelector::Username,
            "url" => CanonicalSelector::Url,
            "notes" => CanonicalSelector::Notes,
            _ => CanonicalSelector::CustomField(field.clone()),
        },
    }
}

/// Render a canonical selector back as the `VgSelector` to dispatch, so the
/// exact target that was authorized is the target that is revealed.
fn canonical_to_vg_selector(canonical: &CanonicalSelector) -> VgSelector {
    let field = |name: &str| VgSelector::Field(FieldKey::parse(name).expect("valid field key"));
    match canonical {
        CanonicalSelector::Value => field("value"),
        CanonicalSelector::Username => field("username"),
        CanonicalSelector::Url => field("url"),
        CanonicalSelector::Notes => field("notes"),
        CanonicalSelector::CustomField(key) => VgSelector::Field(key.clone()),
        CanonicalSelector::Attachment(key) => VgSelector::Attachment(key.clone()),
    }
}

#[allow(clippy::too_many_lines)]
async fn remote_resolve(
    state: &VaultServerState,
    caller: &CallerContext,
    uri: &VgUri,
    mount_name: &str,
) -> Response {
    if let Err(resp) = require_scope(caller, "vault:reveal") {
        return resp;
    }
    let in_remotes = state.ext.remotes.get(mount_name).is_some();
    let in_backends = state.backends.get(mount_name).is_some();
    if !in_remotes && !in_backends {
        return not_found();
    }

    if in_remotes {
        // Acquire the driver first: constructing a DB-KDBX driver wrapper
        // performs no decryption, and `canonicalize_selector` is pure (no
        // I/O, network, or decryption), so ambiguous KDBX aliases fail
        // closed with 400 before any policy evaluation or decryption.
        let driver = match remote_store_entry(state, caller, mount_name).await {
            Ok(d) => d,
            Err(resp) => return resp,
        };
        let canonical = match driver.canonicalize_selector(uri.selector()) {
            Ok(c) => c,
            Err(RemoteError::Unsupported) => {
                return fail(StatusCode::BAD_REQUEST, "unsupported_selector");
            }
            Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_input"),
        };
        let capability = if matches!(canonical, CanonicalSelector::Attachment(_)) {
            AccessCapability::DownloadAttachment
        } else {
            AccessCapability::RevealField
        };
        let mut request = native_request_for_remote(mount_name, uri, capability, caller.scope_id);
        // NEVER `None`: an omitted selector canonicalizes to `Value`, so a
        // `field_keys: ["value"]` deny still matches and blocks the reveal.
        request.selector = Some(canonical.clone());
        if let CanonicalSelector::CustomField(field_key) = &canonical {
            request.field_key = Some(field_key.clone());
        }
        if let Err(resp) = require_access(state, caller, &request, EmptyPolicy::Deny).await {
            return resp;
        }
        let canonical_target = canonical.to_string();
        let dispatched = canonical_to_vg_selector(&canonical);
        let bytes = match driver
            .reveal_selector(
                RemoteKind::Secret,
                caller.scope_id,
                uri.key(),
                Some(&dispatched),
            )
            .await
        {
            Ok(b) => b,
            Err(RemoteError::Unsupported) => {
                return fail(StatusCode::BAD_REQUEST, "unsupported_selector");
            }
            Err(RemoteError::NotFound) => return not_found(),
            Err(RemoteError::Unavailable) => {
                return fail(StatusCode::BAD_GATEWAY, "backend_unavailable");
            }
            Err(RemoteError::Invalid) => return fail(StatusCode::BAD_REQUEST, "invalid_input"),
            Err(RemoteError::Conflict) => return fail(StatusCode::CONFLICT, "conflict"),
            Err(RemoteError::Locked) => {
                return fail(StatusCode::SERVICE_UNAVAILABLE, "vault_locked");
            }
        };
        if let Err(resp) = remote_audit(state, caller, "vg.resolve").await {
            return resp;
        }
        let (value_text, value_bytes) = match String::from_utf8(bytes.to_vec()) {
            Ok(text) => (Some(WireSecretText::from_str_slice(&text)), None),
            Err(_) => (
                None,
                Some(WireSecretBytes::new(SecretBytes::from_slice(&bytes))),
            ),
        };
        let dto = VgResolveResponse {
            uri: uri.to_string(),
            canonical_target,
            key: uri.key().as_str().to_owned(),
            value_text,
            value_bytes,
            ..Default::default()
        };
        return secret_reply(StatusCode::OK, &dto, 16384);
    }

    // Legacy external backend (`ExternalSecretBackend`).
    let canonical = backend_canonical(uri.selector());
    let capability = if matches!(canonical, CanonicalSelector::Attachment(_)) {
        AccessCapability::DownloadAttachment
    } else {
        AccessCapability::RevealField
    };
    let mut request = native_request_for_remote(mount_name, uri, capability, caller.scope_id);
    request.selector = Some(canonical.clone());
    if let CanonicalSelector::CustomField(field_key) = &canonical {
        request.field_key = Some(field_key.clone());
    }
    if let Err(resp) = require_access(state, caller, &request, EmptyPolicy::Deny).await {
        return resp;
    }
    // Attachments are never served by legacy backends; authorization above
    // still runs first so an ungranted caller sees a generic 403.
    if matches!(canonical, CanonicalSelector::Attachment(_)) {
        return fail(StatusCode::BAD_REQUEST, "unsupported_selector");
    }
    let Some(backend) = state.backends.get(mount_name) else {
        return not_found();
    };
    // Dispatch the exact canonical field. The backend `field` parameter's
    // `None` is the primary-value representation, so an omitted selector
    // (canonical `Value`) dispatches as `None`, while an explicit `#value`
    // dispatches as `"value"` exactly as before.
    let field: Option<String> = match &canonical {
        CanonicalSelector::Value => uri.selector().map(|_| CanonicalSelector::Value.to_string()),
        other => Some(other.to_string()),
    };
    let value = match backend.resolve(uri.key().as_str(), field.as_deref()).await {
        Ok(v) => v,
        Err(BackendError::NotFound) => return not_found(),
        Err(BackendError::Invalid) => return fail(StatusCode::BAD_REQUEST, "invalid_input"),
        Err(BackendError::Unavailable) => {
            return fail(StatusCode::BAD_GATEWAY, "backend_unavailable");
        }
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    if let Err(err) = state
        .vault_store
        .append_audit(make_audit_input(
            caller,
            None,
            "vg.resolve",
            Some("external_backend"),
            None,
            AuditOutcome::Ok,
            None,
            now,
        ))
        .await
    {
        return map_store_error(err);
    }
    let dto = VgResolveResponse {
        uri: uri.to_string(),
        canonical_target: canonical.to_string(),
        key: uri.key().as_str().to_owned(),
        value_text: Some(WireSecretText::from_str_slice(&value)),
        ..Default::default()
    };
    secret_reply(StatusCode::OK, &dto, 16384)
}

fn native_request_for_remote(
    mount_name: &str,
    uri: &VgUri,
    capability: AccessCapability,
    scope_id: Id,
) -> vaelguard_access::AccessRequest {
    vaelguard_access::AccessRequest {
        targets: vec![format!("backend:{mount_name}")],
        entry_id: Some(uri.key().as_str().to_owned()),
        path: Some(uri.key().as_str().to_owned()),
        kind: AccessKind::Secret,
        capability,
        scope_id: Some(scope_id),
        ..vaelguard_access::AccessRequest::default()
    }
}

// ---------------------------------------------------------------------------
// GET /search
// ---------------------------------------------------------------------------

struct SearchHitAcc {
    value: serde_json::Value,
    path: String,
    updated: Option<Timestamp>,
    expiry: Option<Timestamp>,
    kind: String,
    secret_type: String,
    vault_slug: String,
    tags: Vec<String>,
}

fn secret_status(
    deleted_at: Option<Timestamp>,
    disabled: bool,
    expires_at: Option<Timestamp>,
    revoked_at: Option<Timestamp>,
    now: Timestamp,
) -> &'static str {
    if deleted_at.is_some() {
        "trashed"
    } else if revoked_at.is_some() {
        "revoked"
    } else if disabled {
        "disabled"
    } else if expires_at.is_some_and(|exp| exp <= now) {
        "expired"
    } else {
        "live"
    }
}

fn facet_add(map: &mut BTreeMap<String, usize>, key: &str) {
    *map.entry(key.to_owned()).or_insert(0) += 1;
}

fn db_response(err: neotales_dbapi::DbError) -> Response {
    map_store_error(map_db_error(err))
}

/// Non-ciphertext `vault_secret` projection for search. Ciphertext columns
/// (`value_cipher`, `notes_cipher`) are never selected on this surface.
struct SearchSecretMeta {
    id: Id,
    vault_id: Id,
    group_id: Option<Id>,
    leaf_key: PathSegment,
    secret_type: String,
    template_revision: i64,
    url: Option<String>,
    url_origin: Option<vaelguard_core::UrlOrigin>,
    username: Option<String>,
    icon_id: Option<String>,
    sort_order: i64,
    disabled: bool,
    expires_at: Option<Timestamp>,
    deleted_at: Option<Timestamp>,
    created_at: Timestamp,
    updated_at: Timestamp,
    row_version: u64,
    has_notes: bool,
}

impl SearchSecretMeta {
    /// Authz-only projection: cipher fields are empty placeholders and are
    /// never persisted, decrypted, or serialized from search.
    fn authz_secret(&self) -> VaultSecret {
        VaultSecret {
            id: self.id,
            vault_id: self.vault_id,
            group_id: self.group_id,
            group_slot: self.group_id.unwrap_or(ROOT_UUID),
            leaf_key: self.leaf_key.clone(),
            secret_type: self.secret_type.clone(),
            template_revision: self.template_revision,
            url: self.url.clone(),
            url_origin: self.url_origin.clone(),
            username: self.username.clone(),
            sort_order: self.sort_order,
            icon_id: self.icon_id.clone(),
            row_version: self.row_version,
            created_at: self.created_at,
            updated_at: self.updated_at,
            deleted_at: self.deleted_at,
            expires_at: self.expires_at,
            disabled: self.disabled,
            created_by_kind: ActorKind::System,
            created_by_id: None,
            updated_by_kind: ActorKind::System,
            updated_by_id: None,
            value_cipher: Vec::new(),
            value_seal_id: ROOT_UUID,
            value_key_id: ROOT_UUID,
            value_outer_key_id: None,
            notes_cipher: self.has_notes.then(Vec::new),
            notes_seal_id: None,
            notes_key_id: None,
            notes_outer_key_id: None,
        }
    }
}

/// Metadata-only secret rows for one vault via `state.ext.pool` (never reads
/// `value_cipher` or `notes_cipher`).
async fn list_search_secret_metas(
    state: &VaultServerState,
    vault_id: Id,
    include_trashed: bool,
) -> Result<Vec<SearchSecretMeta>, Response> {
    let dialect = vaelguard_store::SqlDialect::from_dbapi(state.ext.dialect)
        .ok_or_else(|| map_store_error(StoreError::Unsupported))?;
    let mut session = state.ext.pool.acquire_async().await.map_err(db_response)?;
    let transaction = session
        .begin_async(TxOptions::new().with_isolation(
            (state.ext.dialect == Dialect::Postgres).then_some(IsolationLevel::RepeatableRead),
        ))
        .await
        .map_err(db_response)?;
    let mut tx = vaelguard_store::DialectTx::from_transaction(dialect, transaction);
    let sql = if include_trashed {
        "SELECT id, vault_id, group_id, leaf_key, secret_type, template_revision, url, url_origin, username, icon_id, sort_order, disabled, expires_at, deleted_at, created_at, updated_at, row_version, CASE WHEN notes_seal_id IS NOT NULL THEN 1 ELSE 0 END AS has_notes FROM vault_secret WHERE vault_id = ?1 ORDER BY group_slot ASC, sort_order ASC, id ASC"
    } else {
        "SELECT id, vault_id, group_id, leaf_key, secret_type, template_revision, url, url_origin, username, icon_id, sort_order, disabled, expires_at, deleted_at, created_at, updated_at, row_version, CASE WHEN notes_seal_id IS NOT NULL THEN 1 ELSE 0 END AS has_notes FROM vault_secret WHERE vault_id = ?1 AND deleted_at IS NULL ORDER BY group_slot ASC, sort_order ASC, id ASC"
    };
    let limit = RowLimit::new(16384, 16 * 1024 * 1024).map_err(db_response)?;
    let options = QueryOptions::new()
        .bind_all(&[id_param(vault_id)])
        .indexed([])
        .limit(limit);
    let rows = tx
        .fetch_all_async(sql, options)
        .await
        .map_err(db_response)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let leaf_raw = read_varbinary(row, "leaf_key").map_err(map_store_error)?;
        let leaf_key =
            PathSegment::parse(&leaf_raw).map_err(|_| map_store_error(StoreError::Corrupt))?;
        let url_origin = match vaelguard_store::params::read_opt_varbinary(row, "url_origin")
            .map_err(map_store_error)?
        {
            Some(raw) => Some(
                validate_plaintext_url(&raw)
                    .map_err(|_| map_store_error(StoreError::Corrupt))?
                    .ok_or_else(|| map_store_error(StoreError::Corrupt))?,
            ),
            None => None,
        };
        out.push(SearchSecretMeta {
            id: read_id(row, "id").map_err(map_store_error)?,
            vault_id: read_id(row, "vault_id").map_err(map_store_error)?,
            group_id: read_opt_id(row, "group_id").map_err(map_store_error)?,
            leaf_key,
            secret_type: row.read("secret_type").map_err(db_response)?,
            template_revision: read_i64(row, "template_revision").map_err(map_store_error)?,
            url: row.read("url").map_err(db_response)?,
            url_origin,
            username: row.read("username").map_err(db_response)?,
            icon_id: row.read("icon_id").map_err(db_response)?,
            sort_order: read_i64(row, "sort_order").map_err(map_store_error)?,
            disabled: read_bool(row, "disabled").map_err(map_store_error)?,
            expires_at: read_opt_ts(row, "expires_at").map_err(map_store_error)?,
            deleted_at: read_opt_ts(row, "deleted_at").map_err(map_store_error)?,
            created_at: read_ts(row, "created_at").map_err(map_store_error)?,
            updated_at: read_ts(row, "updated_at").map_err(map_store_error)?,
            row_version: read_u64(row, "row_version").map_err(map_store_error)?,
            has_notes: read_i64(row, "has_notes").map_err(map_store_error)? != 0,
        });
    }
    tx.commit_async().await.map_err(db_response)?;
    Ok(out)
}

/// Non-ciphertext `vault_secret_field` metadata for one secret's `passkey`
/// field (never reads `plain_value` or `sealed_value`).
struct SearchFieldMeta {
    field_id: Id,
    field_key: FieldKey,
}

async fn passkey_field_meta(
    state: &VaultServerState,
    vault_id: Id,
    secret_id: Id,
) -> Result<Option<SearchFieldMeta>, Response> {
    let dialect = vaelguard_store::SqlDialect::from_dbapi(state.ext.dialect)
        .ok_or_else(|| map_store_error(StoreError::Unsupported))?;
    let mut session = state.ext.pool.acquire_async().await.map_err(db_response)?;
    let transaction = session
        .begin_async(TxOptions::new().with_isolation(
            (state.ext.dialect == Dialect::Postgres).then_some(IsolationLevel::RepeatableRead),
        ))
        .await
        .map_err(db_response)?;
    let mut tx = vaelguard_store::DialectTx::from_transaction(dialect, transaction);
    let sql = "SELECT secret_id, field_id, field_key, type_hint FROM vault_secret_field WHERE vault_id = ?1 AND secret_id = ?2 AND field_key = ?3";
    let limit = RowLimit::new(4, 64 * 1024).map_err(db_response)?;
    let options = QueryOptions::new()
        .bind_all(&[
            id_param(vault_id),
            id_param(secret_id),
            varbinary("passkey"),
        ])
        .indexed([])
        .limit(limit);
    let rows = tx
        .fetch_all_async(sql, options)
        .await
        .map_err(db_response)?;
    let mut found = None;
    if let Some(row) = rows.first() {
        let _secret_id = read_id(row, "secret_id").map_err(map_store_error)?;
        let field_id = read_id(row, "field_id").map_err(map_store_error)?;
        let key_raw = read_varbinary(row, "field_key").map_err(map_store_error)?;
        let field_key =
            FieldKey::parse(&key_raw).map_err(|_| map_store_error(StoreError::Corrupt))?;
        let hint_raw: String = row.read("type_hint").map_err(db_response)?;
        let _type_hint =
            FieldTypeHint::parse(&hint_raw).map_err(|_| map_store_error(StoreError::Corrupt))?;
        found = Some(SearchFieldMeta {
            field_id,
            field_key,
        });
    }
    tx.commit_async().await.map_err(db_response)?;
    Ok(found)
}

#[allow(clippy::too_many_lines)]
pub(super) async fn search_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    RawQuery(raw): RawQuery,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    let query = match parse_search_query(raw.as_deref().unwrap_or("")) {
        Ok(q) => q,
        Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_query"),
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let snapshot = match load_snapshot(&state, &caller).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let needle_lower = query.q.to_lowercase();
    let include_trashed = query.status.as_deref() == Some("trashed");
    let mut hits: Vec<SearchHitAcc> = Vec::new();

    if query.backend.is_none() {
        let vaults = match state.vault_store.list_vaults(caller.scope_id).await {
            Ok(v) => v,
            Err(err) => return map_store_error(err),
        };
        for vault in &vaults {
            if vault.deleted_at.is_some() {
                continue;
            }
            if let Some(filter) = &query.vault {
                let matches = match Id::parse_str(filter) {
                    Ok(id) => id == vault.id,
                    Err(_) => filter == vault.slug.as_str(),
                };
                if !matches {
                    continue;
                }
            }
            let prefixes = match group_prefix_map(&state, caller.scope_id, vault.id).await {
                Ok(p) => p,
                Err(resp) => return resp,
            };
            // Secrets.
            let kind_allows_secrets = !matches!(
                query.kind,
                Some(AccessKind::Cert | AccessKind::Key | AccessKind::Pki | AccessKind::Jit)
            );
            if kind_allows_secrets {
                let secrets =
                    match list_search_secret_metas(&state, vault.id, include_trashed).await {
                        Ok(s) => s,
                        Err(resp) => return resp,
                    };
                for secret in &secrets {
                    if let Some(status) = &query.status
                        && secret_status(
                            secret.deleted_at,
                            secret.disabled,
                            secret.expires_at,
                            None,
                            now,
                        ) != status
                    {
                        continue;
                    }
                    if let Some(days) = query.expiring_within_days
                        && !secret.expires_at.is_some_and(|exp| {
                            exp > now && exp <= now + time::Duration::days(i64::from(days))
                        })
                    {
                        continue;
                    }
                    if let Some(st) = &query.secret_type
                        && &secret.secret_type != st
                    {
                        continue;
                    }
                    if let Some(origin) = &query.url_origin
                        && secret
                            .url_origin
                            .as_ref()
                            .map(vaelguard_core::UrlOrigin::as_str)
                            != Some(origin.as_str())
                    {
                        continue;
                    }
                    if let Some(group_filter) = &query.group {
                        if group_filter == "root" {
                            if secret.group_id.is_some() {
                                continue;
                            }
                        } else if let Ok(gid) = Id::parse_str(group_filter) {
                            if secret.group_id != Some(gid) {
                                continue;
                            }
                        } else {
                            let prefix = secret
                                .group_id
                                .and_then(|g| prefixes.get(&g))
                                .map_or("", String::as_str);
                            if prefix != group_filter {
                                continue;
                            }
                        }
                    }
                    let tags = match state
                        .vault_store
                        .list_secret_tags(caller.scope_id, vault.id, secret.id)
                        .await
                    {
                        Ok(t) => t,
                        Err(err) => return map_store_error(err),
                    };
                    if let Some((tk, tv)) = &query.tag {
                        let hit = match tv {
                            Some(v) => tags.iter().any(|t| &t.tag_key == tk && &t.tag_value == v),
                            None => tags.iter().any(|t| &t.tag_key == tk),
                        };
                        if !hit {
                            continue;
                        }
                    }
                    match query.kind {
                        Some(AccessKind::Login) if secret.secret_type != "login" => continue,
                        Some(AccessKind::Note)
                            if secret.secret_type != "login" || !secret.has_notes =>
                        {
                            continue;
                        }
                        Some(AccessKind::Passkey) => {
                            let passkey_field =
                                match passkey_field_meta(&state, vault.id, secret.id).await {
                                    Ok(f) => f,
                                    Err(resp) => return resp,
                                };
                            let Some(passkey_field) = passkey_field else {
                                continue;
                            };
                            // Authorize the canonical passkey field target
                            // BEFORE it can affect hits/total/facets, so a
                            // field-level deny excludes this secret entirely.
                            let authz_secret = secret.authz_secret();
                            let field_allowed = match secret_cap_allowed(
                                &state,
                                &caller,
                                vault,
                                Some(&authz_secret),
                                secret_key_for(&authz_secret, &prefixes),
                                &tags,
                                AccessCapability::ReadMetadata,
                                VaultCapability::ReadMetadata,
                                Some(CanonicalSelector::CustomField(
                                    passkey_field.field_key.clone(),
                                )),
                                Some(passkey_field.field_id),
                                &snapshot,
                                now,
                            )
                            .await
                            {
                                Ok(a) => a,
                                Err(resp) => return resp,
                            };
                            if !field_allowed {
                                continue;
                            }
                        }
                        _ => {}
                    }
                    let authz_secret = secret.authz_secret();
                    let key_str = key_string_for(&authz_secret, &prefixes);
                    let mut matched: Vec<String> = Vec::new();
                    for (label, hay) in [
                        ("key", key_str.as_str()),
                        ("leaf_key", secret.leaf_key.as_str()),
                        ("username", secret.username.as_deref().unwrap_or("")),
                        ("url", secret.url.as_deref().unwrap_or("")),
                    ] {
                        if !needle_lower.is_empty()
                            && hay.to_lowercase().contains(needle_lower.as_str())
                            && !matched.iter().any(|m| m == label)
                        {
                            matched.push(label.to_owned());
                        }
                    }
                    if !needle_lower.is_empty() && matched.is_empty() {
                        continue;
                    }
                    let allowed = match secret_cap_allowed(
                        &state,
                        &caller,
                        vault,
                        Some(&authz_secret),
                        secret_key_for(&authz_secret, &prefixes),
                        &tags,
                        AccessCapability::ReadMetadata,
                        VaultCapability::ReadMetadata,
                        None,
                        None,
                        &snapshot,
                        now,
                    )
                    .await
                    {
                        Ok(a) => a,
                        Err(resp) => return resp,
                    };
                    if !allowed {
                        continue;
                    }
                    let dto = vaelguard_core::api::SearchHitDto {
                        secret_id: secret.id,
                        vault_id: vault.id,
                        key: key_str.clone(),
                        leaf_key: secret.leaf_key.as_str().to_owned(),
                        group_id: secret.group_id,
                        secret_type: secret.secret_type.clone(),
                        tags: tags_to_dtos(&tags),
                        username: secret.username.clone(),
                        url_origin: secret
                            .url_origin
                            .as_ref()
                            .map(vaelguard_core::UrlOrigin::as_str)
                            .map(str::to_owned),
                        matched_fields: matched,
                    };
                    hits.push(SearchHitAcc {
                        value: serde_json::to_value(&dto).unwrap_or(serde_json::Value::Null),
                        path: key_str,
                        updated: Some(secret.updated_at),
                        expiry: secret.expires_at,
                        kind: "secret".to_owned(),
                        secret_type: secret.secret_type.clone(),
                        vault_slug: vault.slug.as_str().to_owned(),
                        tags: tags
                            .iter()
                            .map(vaelguard_core::VaultSecretTag::as_pair)
                            .collect(),
                    });
                }
            }
            // Certs (no tags/groups/secret_type/url_origin surfaces).
            let cert_ok = matches!(query.kind, None | Some(AccessKind::Any | AccessKind::Cert))
                && query.group.is_none()
                && query.tag.is_none()
                && query.secret_type.is_none()
                && query.url_origin.is_none();
            if cert_ok {
                let metas = match state
                    .vault_store
                    .list_certs(caller.scope_id, vault.id, include_trashed)
                    .await
                {
                    Ok(m) => m,
                    Err(err) => return map_store_error(err),
                };
                for meta in &metas {
                    if let Some(status) = &query.status
                        && secret_status(meta.deleted_at, meta.disabled, meta.expires_at, None, now)
                            != status
                    {
                        continue;
                    }
                    if let Some(days) = query.expiring_within_days
                        && !meta.expires_at.is_some_and(|exp| {
                            exp > now && exp <= now + time::Duration::days(i64::from(days))
                        })
                    {
                        continue;
                    }
                    if !needle_lower.is_empty() {
                        let hay = format!("{} {} {}", meta.name, meta.subject, meta.issuer)
                            .to_lowercase();
                        if !hay.contains(needle_lower.as_str()) {
                            continue;
                        }
                    }
                    let allowed = match resource_cap_allowed(
                        &state,
                        &caller,
                        vault,
                        AccessKind::Cert,
                        Some(meta.id),
                        None,
                        AccessCapability::ReadMetadata,
                        VaultCapability::ReadMetadata,
                        None,
                        &snapshot,
                        now,
                    )
                    .await
                    {
                        Ok(a) => a,
                        Err(resp) => return resp,
                    };
                    if !allowed {
                        continue;
                    }
                    hits.push(SearchHitAcc {
                        value: serde_json::json!({
                            "secret_id": meta.id,
                            "vault_id": vault.id,
                            "key": meta.name,
                            "leaf_key": meta.name,
                            "group_id": null,
                            "secret_type": "cert",
                            "tags": [],
                            "username": null,
                            "url_origin": null,
                            "matched_fields": if needle_lower.is_empty() { Vec::<String>::new() } else { vec!["key".to_owned()] },
                        }),
                        path: meta.name.clone(),
                        updated: Some(meta.updated_at),
                        expiry: meta.expires_at,
                        kind: "cert".to_owned(),
                        secret_type: "cert".to_owned(),
                        vault_slug: vault.slug.as_str().to_owned(),
                        tags: Vec::new(),
                    });
                }
            }
            // Keys.
            let key_ok_domain =
                matches!(query.kind, None | Some(AccessKind::Any | AccessKind::Key))
                    && query.group.is_none()
                    && query.tag.is_none()
                    && query.secret_type.is_none()
                    && query.url_origin.is_none();
            if key_ok_domain {
                let metas = match state
                    .vault_store
                    .list_keys(caller.scope_id, vault.id, include_trashed)
                    .await
                {
                    Ok(m) => m,
                    Err(err) => return map_store_error(err),
                };
                for meta in &metas {
                    if let Some(status) = &query.status
                        && secret_status(
                            meta.deleted_at,
                            meta.disabled,
                            meta.expires_at,
                            meta.revoked_at,
                            now,
                        ) != status
                    {
                        continue;
                    }
                    if let Some(days) = query.expiring_within_days
                        && !meta.expires_at.is_some_and(|exp| {
                            exp > now && exp <= now + time::Duration::days(i64::from(days))
                        })
                    {
                        continue;
                    }
                    if !needle_lower.is_empty() {
                        let hay = format!(
                            "{} {} {}",
                            meta.name,
                            meta.algorithm,
                            meta.comment.as_deref().unwrap_or("")
                        )
                        .to_lowercase();
                        if !hay.contains(needle_lower.as_str()) {
                            continue;
                        }
                    }
                    let allowed = match resource_cap_allowed(
                        &state,
                        &caller,
                        vault,
                        AccessKind::Key,
                        Some(meta.id),
                        None,
                        AccessCapability::ReadMetadata,
                        VaultCapability::ReadMetadata,
                        None,
                        &snapshot,
                        now,
                    )
                    .await
                    {
                        Ok(a) => a,
                        Err(resp) => return resp,
                    };
                    if !allowed {
                        continue;
                    }
                    hits.push(SearchHitAcc {
                        value: serde_json::json!({
                            "secret_id": meta.id,
                            "vault_id": vault.id,
                            "key": meta.name,
                            "leaf_key": meta.name,
                            "group_id": null,
                            "secret_type": "key",
                            "tags": [],
                            "username": null,
                            "url_origin": null,
                            "matched_fields": if needle_lower.is_empty() { Vec::<String>::new() } else { vec!["key".to_owned()] },
                        }),
                        path: meta.name.clone(),
                        updated: Some(meta.updated_at),
                        expiry: meta.expires_at,
                        kind: "key".to_owned(),
                        secret_type: "key".to_owned(),
                        vault_slug: vault.slug.as_str().to_owned(),
                        tags: Vec::new(),
                    });
                }
            }
        }
    }

    // Mounted remote stores, only when no vault filter is set.
    let remote_eligible = query.vault.is_none()
        && query.tag.is_none()
        && query.expiring_within_days.is_none()
        && query.status.as_deref().is_none_or(|s| s == "live")
        && query
            .group
            .as_deref()
            .is_none_or(|g| Id::parse_str(g).is_err());
    if remote_eligible {
        let prefix = query.group.as_deref().unwrap_or("");
        for summary in state.ext.remotes.summaries() {
            if let Some(backend_filter) = &query.backend
                && backend_filter != &summary.name
            {
                continue;
            }
            for (remote_kind, kind) in [
                (RemoteKind::Secret, AccessKind::Secret),
                (RemoteKind::Cert, AccessKind::Cert),
                (RemoteKind::Key, AccessKind::Key),
            ] {
                let kind_matches = query.kind.is_none_or(|k| k == AccessKind::Any || k == kind);
                if !kind_matches {
                    continue;
                }
                if let Err(resp) = list_gate_with_snapshot(
                    &state,
                    &caller,
                    &snapshot,
                    &summary.name,
                    remote_kind,
                    prefix,
                )
                .await
                {
                    if resp.status() == StatusCode::FORBIDDEN {
                        continue;
                    }
                    return resp;
                }
                let driver = match remote_store_entry(&state, &caller, &summary.name).await {
                    Ok(d) => d,
                    Err(resp) => return resp,
                };
                let rows = match driver.list_items(remote_kind, prefix, 500).await {
                    Ok(r) => r,
                    Err(err) => return remote_error(err),
                };
                let kind_str = match kind {
                    AccessKind::Cert => "cert",
                    AccessKind::Key => "key",
                    _ => "secret",
                };
                for item in rows {
                    if item.kind != remote_kind
                        || !item.path.starts_with(prefix)
                        || (!needle_lower.is_empty()
                            && !item.path.to_lowercase().contains(needle_lower.as_str()))
                    {
                        continue;
                    }
                    if let Some(st) = &query.secret_type
                        && item.secret_type.as_deref() != Some(st.as_str())
                    {
                        continue;
                    }
                    let mut req = remote_request(
                        &summary.name,
                        remote_kind,
                        Some(&item.path),
                        AccessCapability::ReadMetadata,
                    );
                    req.entry_id = Some(item.id.clone());
                    if snapshot.evaluate(&req, EmptyPolicy::Deny).effect != Effect::Allow {
                        continue;
                    }
                    let leaf = item
                        .path
                        .rsplit('/')
                        .next()
                        .unwrap_or(item.path.as_str())
                        .to_owned();
                    let secret_type = item
                        .secret_type
                        .clone()
                        .unwrap_or_else(|| kind_str.to_owned());
                    hits.push(SearchHitAcc {
                        value: serde_json::json!({
                            "secret_id": item.id,
                            "vault_id": null,
                            "key": item.path,
                            "leaf_key": leaf,
                            "group_id": null,
                            "secret_type": secret_type,
                            "tags": item.tags,
                            "username": null,
                            "url_origin": null,
                            "matched_fields": if needle_lower.is_empty() { Vec::<String>::new() } else { vec!["path".to_owned()] },
                        }),
                        path: item.path.clone(),
                        updated: None,
                        expiry: None,
                        kind: kind_str.to_owned(),
                        secret_type: secret_type.clone(),
                        vault_slug: summary.name.clone(),
                        tags: item.tags.clone(),
                    });
                }
            }
        }
    }

    // Facets and total come STRICTLY from already-authorized matching hits.
    let total = hits.len();
    let mut facet_types: BTreeMap<String, usize> = BTreeMap::new();
    let mut facet_tags: BTreeMap<String, usize> = BTreeMap::new();
    let mut facet_vaults: BTreeMap<String, usize> = BTreeMap::new();
    let mut facet_kinds: BTreeMap<String, usize> = BTreeMap::new();
    for hit in &hits {
        facet_add(&mut facet_types, &hit.secret_type);
        facet_add(&mut facet_vaults, &hit.vault_slug);
        facet_add(&mut facet_kinds, &hit.kind);
        for tag in &hit.tags {
            facet_add(&mut facet_tags, tag);
        }
    }
    hits.sort_by(|a, b| {
        let order = match query.sort.as_str() {
            "updated" => b.updated.cmp(&a.updated),
            "expiry" => a
                .expiry
                .is_none()
                .cmp(&b.expiry.is_none())
                .then(a.expiry.cmp(&b.expiry)),
            "kind" => a.kind.cmp(&b.kind),
            _ => a.path.cmp(&b.path),
        };
        order.then(a.path.cmp(&b.path)).then(a.kind.cmp(&b.kind))
    });
    hits.truncate(query.limit);
    Json(serde_json::json!({
        "hits": hits.into_iter().map(|h| h.value).collect::<Vec<_>>(),
        "facets": {
            "secret_types": facet_types,
            "tags": facet_tags,
            "vaults": facet_vaults,
            "kinds": facet_kinds,
        },
        "total": total,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// GET /backends
// ---------------------------------------------------------------------------

pub(super) async fn list_backends_handler(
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
    backends.dedup_by(|a, b| a.name == b.name);
    Json(serde_json::json!({ "backends": backends })).into_response()
}

// ---------------------------------------------------------------------------
// Agent policies & tokens
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[allow(clippy::struct_excessive_bools)]
struct AgentPolicyDto {
    id: Id,
    vault_id: Id,
    name: String,
    description: Option<String>,
    effect: GrantEffect,
    group_id: Option<Id>,
    include_subgroups: bool,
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
    priority: i64,
    disabled: bool,
    created_at: String,
    updated_at: String,
    revoked_at: Option<String>,
    row_version: u64,
}

fn policy_to_dto(p: &vaelguard_core::VaultAgentPolicy) -> Result<AgentPolicyDto, Response> {
    Ok(AgentPolicyDto {
        id: p.id,
        vault_id: p.vault_id,
        name: p.name.clone(),
        description: p.description.clone(),
        effect: p.effect,
        group_id: p.group_id,
        include_subgroups: p.include_subgroups,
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
        revoked_at: match p.revoked_at {
            Some(ts) => Some(fmt_ts(ts)?),
            None => None,
        },
        row_version: p.row_version,
    })
}

#[derive(Debug, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
struct UpsertAgentPolicyRequest {
    #[serde(default)]
    id: Option<Id>,
    name: String,
    #[serde(default)]
    description: Option<String>,
    effect: GrantEffect,
    #[serde(default)]
    group_id: Option<Id>,
    #[serde(default)]
    include_subgroups: bool,
    #[serde(default)]
    secret_id: Option<Id>,
    #[serde(default)]
    path_pattern: Option<String>,
    #[serde(default)]
    tag_key: Option<String>,
    #[serde(default)]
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
    priority: i64,
    #[serde(default)]
    disabled: bool,
}

async fn authorize_agent_admin(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &vaelguard_core::Vault,
    action: &str,
) -> Result<(), Response> {
    require_scope(caller, "vault:admin")?;
    authorize_vault(
        state,
        caller,
        vault,
        None,
        None,
        VaultCapability::ManageVault,
        action,
    )
    .await
}

pub(super) async fn list_agent_policies_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
) -> Response {
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(resp) = authorize_agent_admin(&state, &caller, &vault, "agent_policy.list").await {
        return resp;
    }
    let rows = match state
        .vault_store
        .list_agent_policies(caller.scope_id, vault_id, false)
        .await
    {
        Ok(r) => r,
        Err(err) => return map_store_error(err),
    };
    let mut policies = Vec::with_capacity(rows.len());
    for p in &rows {
        match policy_to_dto(p) {
            Ok(d) => policies.push(d),
            Err(resp) => return resp,
        }
    }
    Json(serde_json::json!({ "policies": policies })).into_response()
}

#[allow(clippy::too_many_lines)]
pub(super) async fn upsert_agent_policy_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
    body: Bytes,
) -> Response {
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(resp) = authorize_agent_admin(&state, &caller, &vault, "agent_policy.upsert").await {
        return resp;
    }
    let req: UpsertAgentPolicyRequest = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if let Some(group_id) = req.group_id
        && let Err(err) = state
            .vault_store
            .get_group(caller.scope_id, vault_id, group_id)
            .await
    {
        return map_store_error(err);
    }
    if let Some(secret_id) = req.secret_id
        && let Err(err) = state
            .vault_store
            .get_secret(caller.scope_id, vault_id, secret_id)
            .await
    {
        return map_store_error(err);
    }
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let policy_id = req.id.unwrap_or_else(Id::now_v7);
    if !validate_uuid_v7(policy_id) {
        return fail(StatusCode::BAD_REQUEST, "invalid_input");
    }
    let policy = vaelguard_core::VaultAgentPolicy {
        scope_id: caller.scope_id,
        vault_id,
        id: policy_id,
        name: req.name,
        description: req.description,
        effect: req.effect,
        group_id: req.group_id,
        include_subgroups: req.include_subgroups,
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
        row_version: 1,
    };
    if validate_agent_policy(&policy).is_err() {
        return fail(StatusCode::BAD_REQUEST, "invalid_input");
    }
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
    let sync_seq = match state
        .vault_store
        .upsert_agent_policy(caller.scope_id, &policy, Some(audit))
        .await
    {
        Ok(seq) => seq,
        Err(err) => return map_store_error(err),
    };
    let stored = state
        .vault_store
        .get_agent_policy(caller.scope_id, vault_id, policy_id)
        .await
        .unwrap_or(policy);
    match policy_to_dto(&stored) {
        Ok(dto) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "policy": dto, "sync_seq": sync_seq })),
        )
            .into_response(),
        Err(resp) => resp,
    }
}

pub(super) async fn delete_agent_policy_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((vault_id, policy_id)): Path<(Id, Id)>,
) -> Response {
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(resp) = authorize_agent_admin(&state, &caller, &vault, "agent_policy.revoke").await {
        return resp;
    }
    let existing = match state
        .vault_store
        .get_agent_policy(caller.scope_id, vault_id, policy_id)
        .await
    {
        Ok(p) => p,
        Err(StoreError::NotFound) => return not_found(),
        Err(err) => return map_store_error(err),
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
            caller.scope_id,
            vault_id,
            policy_id,
            existing.row_version,
            now,
            Some(audit),
        )
        .await
    {
        Ok(seq) => Json(SyncSeqResponseDto { sync_seq: seq }).into_response(),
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

fn token_to_dto(t: &vaelguard_core::VaultAgentToken) -> Result<AgentTokenDto, Response> {
    Ok(AgentTokenDto {
        id: t.id,
        vault_id: t.vault_id,
        label: t.label.clone(),
        token_prefix: t.token_prefix.clone(),
        policy_ids: t.policy_ids.clone(),
        expires_at: match t.expires_at {
            Some(ts) => Some(fmt_ts(ts)?),
            None => None,
        },
        max_uses: t.max_uses,
        used_count: t.used_count,
        last_used_at: match t.last_used_at {
            Some(ts) => Some(fmt_ts(ts)?),
            None => None,
        },
        created_at: fmt_ts(t.created_at)?,
        revoked_at: match t.revoked_at {
            Some(ts) => Some(fmt_ts(ts)?),
            None => None,
        },
        row_version: t.row_version,
    })
}

#[derive(Debug, Deserialize)]
struct CreateAgentTokenRequest {
    label: String,
    policy_ids: Vec<Id>,
    #[serde(default)]
    ttl_secs: Option<i64>,
    #[serde(default)]
    max_uses: Option<u64>,
}

#[derive(Serialize)]
struct CreateAgentTokenResponse<'a> {
    token: &'a str,
    meta: AgentTokenDto,
}

pub(super) async fn list_agent_tokens_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
) -> Response {
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(resp) = authorize_agent_admin(&state, &caller, &vault, "agent_token.list").await {
        return resp;
    }
    let rows = match state
        .vault_store
        .list_agent_tokens(caller.scope_id, vault_id, false)
        .await
    {
        Ok(r) => r,
        Err(err) => return map_store_error(err),
    };
    let mut tokens = Vec::with_capacity(rows.len());
    for t in &rows {
        match token_to_dto(t) {
            Ok(d) => tokens.push(d),
            Err(resp) => return resp,
        }
    }
    Json(serde_json::json!({ "tokens": tokens })).into_response()
}

#[allow(clippy::too_many_lines)]
pub(super) async fn create_agent_token_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
    body: Bytes,
) -> Response {
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(resp) = authorize_agent_admin(&state, &caller, &vault, "agent_token.create").await {
        return resp;
    }
    let req: CreateAgentTokenRequest = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.label.is_empty()
        || req.label.len() > 128
        || req.label.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return fail(StatusCode::BAD_REQUEST, "invalid_label");
    }
    if req.policy_ids.is_empty() || req.policy_ids.len() > 32 {
        return fail(StatusCode::BAD_REQUEST, "invalid_policy_ids");
    }
    for policy_id in &req.policy_ids {
        match state
            .vault_store
            .get_agent_policy(caller.scope_id, vault_id, *policy_id)
            .await
        {
            Ok(_) => {}
            Err(StoreError::NotFound) => {
                return fail(StatusCode::BAD_REQUEST, "invalid_policy_ids");
            }
            Err(err) => return map_store_error(err),
        }
    }
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let expires_at = match req.ttl_secs {
        Some(secs) if secs > 0 => Some(now + time::Duration::seconds(secs)),
        Some(_) => return fail(StatusCode::BAD_REQUEST, "invalid_ttl_secs"),
        None => None,
    };
    // 33 random bytes -> 44 base64url chars; "vgc_" prefix -> 48 chars total.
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
    let token = vaelguard_core::VaultAgentToken {
        scope_id: caller.scope_id,
        vault_id,
        id: token_id,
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
        row_version: 1,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "agent_token.create",
        Some("agent_policy"),
        Some(token_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    if let Err(err) = state
        .vault_store
        .create_agent_token(caller.scope_id, &token, Some(audit))
        .await
    {
        return map_store_error(err);
    }
    match token_to_dto(&token) {
        Ok(meta) => {
            let dto = CreateAgentTokenResponse {
                token: raw_token.as_str(),
                meta,
            };
            secret_reply(StatusCode::CREATED, &dto, 1024)
        }
        Err(resp) => resp,
    }
}

pub(super) async fn delete_agent_token_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((vault_id, token_id)): Path<(Id, Id)>,
) -> Response {
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(resp) = authorize_agent_admin(&state, &caller, &vault, "agent_token.revoke").await {
        return resp;
    }
    let rows = match state
        .vault_store
        .list_agent_tokens(caller.scope_id, vault_id, false)
        .await
    {
        Ok(r) => r,
        Err(err) => return map_store_error(err),
    };
    let Some(existing) = rows.into_iter().find(|t| t.id == token_id) else {
        return not_found();
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "agent_token.revoke",
        Some("agent_policy"),
        Some(token_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .revoke_agent_token(
            caller.scope_id,
            vault_id,
            token_id,
            existing.row_version,
            now,
            Some(audit),
        )
        .await
    {
        Ok(()) => Json(serde_json::json!({ "revoked": true })).into_response(),
        Err(err) => map_store_error(err),
    }
}
