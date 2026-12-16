//! Vault ACL grants (`vault_grant`) and expiring member-share links
//! (`vault_member_share`, server-sealed targets only).
//!
//! Grants are managed behind `ManageVault` authorization. Member-share
//! issuance mints a high-entropy `vgs_<urlsafe>` bearer token once (only its
//! SHA-256 digest is persisted) and redemption peeks (read-only), verifies
//! live recipient/issuer policy before consuming so a denial burns zero
//! views, then runs the serialized consume transaction and re-verifies the
//! live policy once more before decrypting exactly the granted projection.
#![allow(clippy::manual_let_else)]

use std::collections::HashMap;

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use neotales_dbapi::{Dialect, IsolationLevel, QueryOptions, RowLimit, TxOptions};
use serde::Serialize;
use sha2::{Digest, Sha256};
use vaelguard_access::{AccessCapability, AccessKind, Effect, EmptyPolicy};
use vaelguard_core::api::{
    Base64Bytes, CreateGrantDto, GrantDto, ListGrantsResponseDto, MemberShareCreateDto,
    MemberShareRedeemDto, MemberShareRedeemResponseDto, SecretFieldDto, SyncSeqResponseDto,
    WireSecretBytes, WireSecretText,
};
use vaelguard_core::{
    ActorKind, AuditOutcome, CanonicalSelector, EncryptionMode, FieldKey, FieldStorage,
    GrantScopeKind, Id, InstanceFlavor, KeyBytes, KeyVisibility, MAX_MEMBER_SHARE_TTL_SECS,
    MAX_MEMBER_SHARE_VIEWS, MemberState, ROOT_UUID, RedeemMemberShareRequest, ShareDomain,
    SlotLayer, StoreError, Timestamp, Vault, VaultCapability, VaultGrant, VaultMember,
    VaultMemberShare, VaultStore, VgSelector, Vgpm2Codec, Vgpm2Payload, parse_rfc3339_micros,
    resolve_selector, vgpm2_tag,
};
use vaelguard_seal::ContextAad;
use vaelguard_store::params::{id, map_db_error, read_id, read_opt_ts, read_ts, read_u64};
use zeroize::Zeroizing;

use crate::vault_auth::CallerContext;
use crate::vault_state::VaultServerState;

use super::authz::{PolicySnapshot, load_snapshot, native_request};
use super::common::{
    authorize_vault, eval_grant_request, fail, fmt_ts, id_param, make_audit_input, map_store_error,
    not_found, now_micros, parse_json_bytes, parse_optional_row_version, record_denied_audit,
    require_scope, resolve_if_match_row_version, secret_reply,
};
use super::secrets::{
    DekCache, decrypt_field_cell, decrypt_notes_cell, decrypt_value_cell, dek_for, epoch_u32,
    field_key_for_selector, group_prefix_map, load_vault_live, open_inner, resource_cap_allowed,
    secret_cap_allowed, secret_key_for, template_for,
};

pub(super) fn router() -> Router<VaultServerState> {
    Router::new()
        .route(
            "/vaults/{vault_id}/grants",
            get(list_grants_handler).post(create_grant_handler),
        )
        .route(
            "/vaults/{vault_id}/grants/{grant_id}",
            delete(delete_grant_handler),
        )
        .route(
            "/member-shares",
            get(list_member_shares_handler).post(create_member_share_handler),
        )
        .route(
            "/member-shares/{share_id}/revoke",
            post(revoke_member_share_handler),
        )
        // Redemption is POST-only by design (never GET): the token travels in
        // the JSON body, never in a URL that logs or previews would capture.
        .route("/member-shares/redeem", post(redeem_member_share_handler))
}

// ---------------------------------------------------------------------------
// Vault grants
// ---------------------------------------------------------------------------

fn grant_to_dto(grant: &VaultGrant) -> Result<GrantDto, Response> {
    Ok(GrantDto {
        id: grant.id,
        scope_id: grant.scope_id,
        vault_id: grant.vault_id,
        grant_scope: grant.grant_scope,
        group_id: grant.group_id,
        secret_id: grant.secret_id,
        principal_kind: grant.principal_kind,
        principal_id: grant.principal_id,
        effect: grant.effect,
        permissions: grant.permissions.clone(),
        expires_at: match grant.expires_at {
            Some(ts) => Some(fmt_ts(ts)?),
            None => None,
        },
        created_at: fmt_ts(grant.created_at)?,
        revoked_at: match grant.revoked_at {
            Some(ts) => Some(fmt_ts(ts)?),
            None => None,
        },
        row_version: grant.row_version,
    })
}

pub(super) async fn list_grants_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
) -> Response {
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        None,
        None,
        VaultCapability::ManageVault,
        "grant.list",
    )
    .await
    {
        return resp;
    }
    let grants = match state
        .vault_store
        .list_grants(caller.scope_id, vault_id)
        .await
    {
        Ok(g) => g,
        Err(err) => return map_store_error(err),
    };
    let mut out = Vec::with_capacity(grants.len());
    for grant in &grants {
        match grant_to_dto(grant) {
            Ok(dto) => out.push(dto),
            Err(resp) => return resp,
        }
    }
    Json(ListGrantsResponseDto { grants: out }).into_response()
}

#[allow(clippy::too_many_lines)]
pub(super) async fn create_grant_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
    body: Bytes,
) -> Response {
    let req: CreateGrantDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        None,
        None,
        VaultCapability::ManageVault,
        "grant.create",
    )
    .await
    {
        return resp;
    }
    if req.principal_id == ROOT_UUID {
        return fail(StatusCode::BAD_REQUEST, "invalid_input");
    }
    // Scope/target coherence plus ownership inside this vault.
    match req.grant_scope {
        GrantScopeKind::Vault => {
            if req.group_id.is_some() || req.secret_id.is_some() {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
        }
        GrantScopeKind::Group => {
            let Some(group_id) = req.group_id else {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            };
            if req.secret_id.is_some() {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
            if let Err(err) = state
                .vault_store
                .get_group(caller.scope_id, vault_id, group_id)
                .await
            {
                return map_store_error(err);
            }
        }
        GrantScopeKind::Secret => {
            let Some(secret_id) = req.secret_id else {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            };
            if req.group_id.is_some() {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
            if let Err(err) = state
                .vault_store
                .get_secret(caller.scope_id, vault_id, secret_id)
                .await
            {
                return map_store_error(err);
            }
        }
    }
    let mut permissions = req.permissions.clone();
    permissions.sort_unstable();
    permissions.dedup();
    if permissions.is_empty() {
        return fail(StatusCode::BAD_REQUEST, "invalid_input");
    }
    let expires_at = match req.expires_at.as_deref() {
        None => None,
        Some(raw) => match parse_rfc3339_micros(raw) {
            Ok(ts) => Some(ts),
            Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_expires_at"),
        },
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let grant = VaultGrant {
        scope_id: caller.scope_id,
        vault_id,
        id: Id::now_v7(),
        grant_scope: req.grant_scope,
        group_id: req.group_id,
        secret_id: req.secret_id,
        principal_kind: req.principal_kind,
        principal_id: req.principal_id,
        effect: req.effect,
        permissions,
        expires_at,
        granted_by_kind: caller.principal_kind,
        granted_by_id: Some(caller.user_id),
        created_at: now,
        updated_at: now,
        revoked_at: None,
        row_version: 1,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "grant.create",
        Some("grant"),
        Some(grant.id),
        AuditOutcome::Ok,
        None,
        now,
    );
    if let Err(err) = state
        .vault_store
        .create_grant(caller.scope_id, &grant, Some(audit))
        .await
    {
        return map_store_error(err);
    }
    match grant_to_dto(&grant) {
        Ok(dto) => (StatusCode::CREATED, Json(dto)).into_response(),
        Err(resp) => resp,
    }
}

pub(super) async fn delete_grant_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    headers: HeaderMap,
    Path((vault_id, grant_id)): Path<(Id, Id)>,
    body: Bytes,
) -> Response {
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        None,
        None,
        VaultCapability::ManageVault,
        "grant.revoke",
    )
    .await
    {
        return resp;
    }
    let existing = match state
        .vault_store
        .get_grant(caller.scope_id, vault_id, grant_id)
        .await
    {
        Ok(g) => g,
        Err(StoreError::NotFound) => return not_found(),
        Err(err) => return map_store_error(err),
    };
    let body_expected = match parse_optional_row_version(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let expected = match resolve_if_match_row_version(&headers, body_expected, existing.row_version)
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "grant.revoke",
        Some("grant"),
        Some(grant_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .revoke_grant(
            caller.scope_id,
            vault_id,
            grant_id,
            expected,
            now,
            Some(audit),
        )
        .await
    {
        Ok(seq) => Json(SyncSeqResponseDto { sync_seq: seq }).into_response(),
        Err(err) => map_store_error(err),
    }
}

// ---------------------------------------------------------------------------
// Shared membership helpers
// ---------------------------------------------------------------------------

async fn active_member(
    state: &VaultServerState,
    scope_id: Id,
    principal_id: Id,
) -> Result<VaultMember, Response> {
    match state.vault_store.get_member(scope_id, principal_id).await {
        Ok(member) if member.state == MemberState::Active => Ok(member),
        Ok(_) | Err(StoreError::NotFound) => Err(fail(StatusCode::FORBIDDEN, "forbidden")),
        Err(err) => Err(map_store_error(err)),
    }
}

async fn member_group_ids(
    state: &VaultServerState,
    scope_id: Id,
    principal_id: Id,
) -> Result<Vec<Id>, Response> {
    let groups = state
        .vault_store
        .list_member_groups(scope_id)
        .await
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let mut out = Vec::new();
    for group in &groups {
        let members = state
            .vault_store
            .list_member_group_members(scope_id, group.id)
            .await
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
        if members.contains(&principal_id) && !out.contains(&group.id) {
            out.push(group.id);
        }
    }
    Ok(out)
}

/// Read/reveal capability for one canonical secret target.
fn target_caps(
    canonical: &CanonicalSelector,
    storage: Option<FieldStorage>,
) -> (AccessCapability, VaultCapability) {
    match canonical {
        CanonicalSelector::Value | CanonicalSelector::Notes => {
            (AccessCapability::RevealField, VaultCapability::RevealField)
        }
        CanonicalSelector::Username | CanonicalSelector::Url => (
            AccessCapability::ReadMetadata,
            VaultCapability::ReadMetadata,
        ),
        CanonicalSelector::CustomField(_) => match storage {
            Some(FieldStorage::Plain) => (
                AccessCapability::ReadMetadata,
                VaultCapability::ReadMetadata,
            ),
            _ => (AccessCapability::RevealField, VaultCapability::RevealField),
        },
        CanonicalSelector::Attachment(_) => (
            AccessCapability::DownloadAttachment,
            VaultCapability::DownloadAttachment,
        ),
    }
}

/// Whether the snapshot/grants path explicitly denies `capability` (distinct
/// from a mere no-match, which a member share may still satisfy as a narrow
/// grant).
#[allow(clippy::too_many_arguments)]
async fn secret_explicitly_denied(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    secret: &vaelguard_core::VaultSecret,
    secret_key: Option<vaelguard_core::SecretKey>,
    tags: &[vaelguard_core::VaultSecretTag],
    cap: AccessCapability,
    vault_cap: VaultCapability,
    selector: Option<CanonicalSelector>,
    field_id: Option<Id>,
    snapshot: &PolicySnapshot,
    now: Timestamp,
) -> Result<bool, Response> {
    let mut request = native_request(vault, Some(secret), secret_key, cap);
    request.tags = tags.to_vec();
    if let Some(sel) = &selector {
        request.field_key = field_key_for_selector(sel);
    }
    request.selector = selector;
    request.field_id = field_id;
    let decision = snapshot.evaluate(&request, EmptyPolicy::Deny);
    if decision.effect == Effect::Deny && decision.reason != "no_match" {
        return Ok(true);
    }
    let (_allowed, denied) = state
        .vault_store
        .evaluate_effective_grants(&eval_grant_request(
            caller,
            vault.id,
            secret.group_id,
            Some(secret.id),
            now,
        ))
        .await
        .map_err(map_store_error)?;
    Ok(denied.contains(&vault_cap))
}

#[allow(clippy::too_many_arguments)]
async fn resource_explicitly_denied(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    kind: AccessKind,
    entry_id: Id,
    cap: AccessCapability,
    vault_cap: VaultCapability,
    snapshot: &PolicySnapshot,
    now: Timestamp,
) -> Result<bool, Response> {
    let mut request = native_request(vault, None, None, cap);
    request.kind = kind;
    request.entry_id = Some(entry_id.to_string());
    let decision = snapshot.evaluate(&request, EmptyPolicy::Deny);
    if decision.effect == Effect::Deny && decision.reason != "no_match" {
        return Ok(true);
    }
    let (_allowed, denied) = state
        .vault_store
        .evaluate_effective_grants(&eval_grant_request(caller, vault.id, None, None, now))
        .await
        .map_err(map_store_error)?;
    Ok(denied.contains(&vault_cap))
}

// ---------------------------------------------------------------------------
// Member-share listing (explicit non-digest columns only)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct MemberShareSummaryDto {
    share_id: Id,
    issuer_principal_id: Id,
    recipient_principal_id: Id,
    vault_id: Id,
    domain: ShareDomain,
    item_id: Id,
    pinned_row_version: u64,
    projection: Vec<String>,
    created_at: String,
    expires_at: String,
    max_views: Option<u64>,
    view_count: u64,
    revoked_at: Option<String>,
}

#[derive(Debug, Serialize)]
struct ListMemberSharesResponseDto {
    shares: Vec<MemberShareSummaryDto>,
}

fn db_response(err: neotales_dbapi::DbError) -> Response {
    map_store_error(map_db_error(err))
}

async fn query_share_summaries(
    state: &VaultServerState,
    caller: &CallerContext,
) -> Result<Vec<MemberShareSummaryDto>, Response> {
    let is_admin = caller.is_admin
        || matches!(
            caller.member_role,
            Some(vaelguard_core::MemberRole::Owner | vaelguard_core::MemberRole::Admin)
        );
    // Explicit non-digest columns only: token_digest and every secret-bearing
    // column are never selected for the listing surface.
    let (sql, params): (&str, Vec<neotales_dbapi::Parameter>) = if is_admin {
        (
            "SELECT id, issuer_principal_id, recipient_principal_id, vault_id, domain, item_id, pinned_row_version, projection_json, created_at, expires_at, max_views, view_count, revoked_at FROM vault_member_share WHERE scope_id = ?1 ORDER BY created_at ASC, id ASC",
            vec![id(caller.scope_id)],
        )
    } else {
        (
            "SELECT id, issuer_principal_id, recipient_principal_id, vault_id, domain, item_id, pinned_row_version, projection_json, created_at, expires_at, max_views, view_count, revoked_at FROM vault_member_share WHERE scope_id = ?1 AND issuer_principal_id = ?2 ORDER BY created_at ASC, id ASC",
            vec![id(caller.scope_id), id(caller.user_id)],
        )
    };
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
    let limit = RowLimit::new(500, 4 * 1024 * 1024).map_err(db_response)?;
    let options = QueryOptions::new()
        .bind_all(&params)
        .indexed([])
        .limit(limit);
    let rows = tx
        .fetch_all_async(sql, options)
        .await
        .map_err(db_response)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let domain_raw: String = row.read("domain").map_err(db_response)?;
        let domain = ShareDomain::parse(&domain_raw).map_err(map_store_error)?;
        let projection_json: String = row.read("projection_json").map_err(db_response)?;
        let projection: Vec<String> = serde_json::from_str(&projection_json).unwrap_or_default();
        out.push(MemberShareSummaryDto {
            share_id: read_id(row, "id").map_err(map_store_error)?,
            issuer_principal_id: read_id(row, "issuer_principal_id").map_err(map_store_error)?,
            recipient_principal_id: read_id(row, "recipient_principal_id")
                .map_err(map_store_error)?,
            vault_id: read_id(row, "vault_id").map_err(map_store_error)?,
            domain,
            item_id: read_id(row, "item_id").map_err(map_store_error)?,
            pinned_row_version: read_u64(row, "pinned_row_version").map_err(map_store_error)?,
            projection,
            created_at: fmt_ts(read_ts(row, "created_at").map_err(map_store_error)?)?,
            expires_at: fmt_ts(read_ts(row, "expires_at").map_err(map_store_error)?)?,
            max_views: {
                let raw: Option<i64> = row.read("max_views").map_err(db_response)?;
                raw.map(|v| u64::try_from(v).unwrap_or(0))
            },
            view_count: read_u64(row, "view_count").map_err(map_store_error)?,
            revoked_at: match read_opt_ts(row, "revoked_at").map_err(map_store_error)? {
                Some(ts) => Some(fmt_ts(ts)?),
                None => None,
            },
        });
    }
    tx.commit_async().await.map_err(db_response)?;
    Ok(out)
}

pub(super) async fn list_member_shares_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
) -> Response {
    match query_share_summaries(&state, &caller).await {
        Ok(shares) => Json(ListMemberSharesResponseDto { shares }).into_response(),
        Err(resp) => resp,
    }
}

// ---------------------------------------------------------------------------
// Member-share issuance
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct CreateShareResponse<'a> {
    share_id: Id,
    token: &'a str,
    expires_at: String,
    max_views: Option<u64>,
    pinned_row_version: u64,
    projection: Vec<String>,
}

fn resolve_share_expiry(
    now: Timestamp,
    ttl_secs: Option<u64>,
    expires_at: Option<&str>,
) -> Result<Timestamp, Response> {
    match (ttl_secs, expires_at) {
        (Some(_), Some(_)) | (None, None) => Err(fail(StatusCode::BAD_REQUEST, "invalid_expiry")),
        (Some(ttl), None) => {
            if ttl == 0 || ttl > MAX_MEMBER_SHARE_TTL_SECS {
                return Err(fail(StatusCode::BAD_REQUEST, "invalid_expiry"));
            }
            let secs =
                i64::try_from(ttl).map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_expiry"))?;
            Ok(now + time::Duration::seconds(secs))
        }
        (None, Some(raw)) => {
            let exp = parse_rfc3339_micros(raw)
                .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_expires_at"))?;
            let max = now + time::Duration::seconds(MAX_MEMBER_SHARE_TTL_SECS.cast_signed());
            if exp <= now || exp > max {
                return Err(fail(StatusCode::BAD_REQUEST, "invalid_expiry"));
            }
            Ok(exp)
        }
    }
}

/// Canonicalize a secret projection. Returns canonical selectors with their
/// stored-field ids plus the canonical projection strings to persist.
#[allow(clippy::type_complexity)]
fn canonicalize_secret_projection(
    entries: &[String],
    template: &vaelguard_core::SecretTemplateManifest,
    fields: &[vaelguard_core::VaultSecretField],
) -> Result<(Vec<(CanonicalSelector, Option<Id>)>, Vec<String>), Response> {
    let custom_keys: Vec<FieldKey> = fields.iter().map(|f| f.field_key.clone()).collect();
    let effective: Vec<String> = if entries.is_empty() {
        vec!["value".to_owned()]
    } else {
        entries.to_vec()
    };
    let mut out: Vec<(CanonicalSelector, Option<Id>)> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for entry in &effective {
        if entry.starts_with('#') || entry.starts_with("attachment:") || entry.contains(':') {
            return Err(fail(StatusCode::BAD_REQUEST, "invalid_projection"));
        }
        let field_key = FieldKey::parse(entry)
            .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_projection"))?;
        let selector = VgSelector::Field(field_key);
        let canonical = resolve_selector(template, Some(&selector), &custom_keys)
            .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_projection"))?;
        if matches!(canonical, CanonicalSelector::Attachment(_)) {
            return Err(fail(StatusCode::BAD_REQUEST, "invalid_projection"));
        }
        let name = canonical.to_string();
        if seen.contains(&name) {
            continue;
        }
        let field_id = match &canonical {
            CanonicalSelector::CustomField(key) => {
                let row = fields
                    .iter()
                    .find(|f| &f.field_key == key)
                    .ok_or_else(|| fail(StatusCode::BAD_REQUEST, "invalid_projection"))?;
                Some(row.field_id)
            }
            _ => None,
        };
        seen.push(name);
        out.push((canonical, field_id));
    }
    let projection: Vec<String> = out.iter().map(|(c, _)| c.to_string()).collect();
    Ok((out, projection))
}

fn canonicalize_cert_projection(entries: &[String]) -> Result<Vec<String>, Response> {
    // Only exactly `["leaf"]` is supported: `MemberShareRedeemResponseDto`
    // carries only the leaf, so `[]`, repeated `["leaf", "leaf"]`, `"chain"`,
    // and anything else are rejected fail-closed at both issuance and
    // redemption.
    if entries.len() == 1 && entries[0] == "leaf" {
        return Ok(vec!["leaf".to_owned()]);
    }
    Err(fail(StatusCode::BAD_REQUEST, "invalid_projection"))
}

fn canonicalize_key_projection(entries: &[String]) -> Result<Vec<String>, Response> {
    if entries.is_empty() {
        return Ok(vec!["public_blob".to_owned()]);
    }
    let mut out: Vec<String> = Vec::new();
    for entry in entries {
        if entry != "public_blob" {
            return Err(fail(StatusCode::BAD_REQUEST, "invalid_projection"));
        }
        if !out.contains(entry) {
            out.push(entry.clone());
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_lines)]
pub(super) async fn create_member_share_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: Bytes,
) -> Response {
    if state.instance_flavor == InstanceFlavor::User {
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    if caller.principal_kind != ActorKind::User {
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    let req: MemberShareCreateDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if let Err(resp) = active_member(&state, caller.scope_id, caller.user_id).await {
        return resp;
    }
    // The recipient must be an active scope member (human members hold
    // vault_member rows; a service account without one fails closed here).
    // Self-shares to the same active member are permitted.
    if let Err(resp) = active_member(&state, caller.scope_id, req.recipient_principal_id).await {
        return resp;
    }
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    if let Some(max_views) = req.max_views
        && (max_views == 0 || max_views > MAX_MEMBER_SHARE_VIEWS)
    {
        return fail(StatusCode::BAD_REQUEST, "invalid_max_views");
    }
    let expires_at = match resolve_share_expiry(now, req.ttl_secs, req.expires_at.as_deref()) {
        Ok(ts) => ts,
        Err(resp) => return resp,
    };
    let vault = match state
        .vault_store
        .get_vault(caller.scope_id, req.vault_id)
        .await
    {
        Ok(v) if v.deleted_at.is_none() => v,
        Ok(_) | Err(StoreError::NotFound) => return not_found(),
        Err(err) => return map_store_error(err),
    };
    if vault.encryption_mode != EncryptionMode::ServerSealed {
        return fail(StatusCode::BAD_REQUEST, "e2ee_share_unsupported");
    }
    let snapshot = match load_snapshot(&state, &caller).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    let projection: Vec<String> = match req.domain {
        ShareDomain::Secret => {
            let secret = match state
                .vault_store
                .get_secret(caller.scope_id, req.vault_id, req.item_id)
                .await
            {
                Ok(s) => s,
                Err(StoreError::NotFound) => return not_found(),
                Err(err) => return map_store_error(err),
            };
            if secret.deleted_at.is_some()
                || secret.disabled
                || secret.expires_at.is_some_and(|exp| exp <= now)
            {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
            if secret.row_version != req.pinned_row_version {
                return fail(StatusCode::CONFLICT, "conflict");
            }
            let template =
                match template_for(&state, &secret.secret_type, secret.template_revision).await {
                    Ok(t) => t,
                    Err(resp) => return resp,
                };
            let fields = match state
                .vault_store
                .list_secret_fields(caller.scope_id, req.vault_id, secret.id)
                .await
            {
                Ok(f) => f,
                Err(err) => return map_store_error(err),
            };
            let (canonicals, projection) =
                match canonicalize_secret_projection(&req.projection, &template, &fields) {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
            let prefixes = match group_prefix_map(&state, caller.scope_id, req.vault_id).await {
                Ok(p) => p,
                Err(resp) => return resp,
            };
            let tags = match state
                .vault_store
                .list_secret_tags(caller.scope_id, req.vault_id, secret.id)
                .await
            {
                Ok(t) => t,
                Err(err) => return map_store_error(err),
            };
            let secret_key = secret_key_for(&secret, &prefixes);
            let share_ok = match secret_cap_allowed(
                &state,
                &caller,
                &vault,
                Some(&secret),
                secret_key.clone(),
                &tags,
                AccessCapability::Share,
                VaultCapability::Share,
                None,
                None,
                &snapshot,
                now,
            )
            .await
            {
                Ok(ok) => ok,
                Err(resp) => return resp,
            };
            let mut allowed = share_ok;
            for (canonical, field_id) in &canonicals {
                if !allowed {
                    break;
                }
                let storage = match canonical {
                    CanonicalSelector::CustomField(key) => fields
                        .iter()
                        .find(|f| &f.field_key == key)
                        .map(|f| f.storage),
                    _ => None,
                };
                let (cap, vault_cap) = target_caps(canonical, storage);
                allowed = match secret_cap_allowed(
                    &state,
                    &caller,
                    &vault,
                    Some(&secret),
                    secret_key.clone(),
                    &tags,
                    cap,
                    vault_cap,
                    Some(canonical.clone()),
                    *field_id,
                    &snapshot,
                    now,
                )
                .await
                {
                    Ok(ok) => ok,
                    Err(resp) => return resp,
                };
            }
            if !allowed {
                let _ = record_denied_audit(
                    &state,
                    &caller,
                    Some(req.vault_id),
                    "member_share.create",
                    Some("item"),
                    Some(req.item_id),
                    "missing_capability",
                )
                .await;
                return fail(StatusCode::FORBIDDEN, "forbidden");
            }
            projection
        }
        ShareDomain::Cert => {
            let cert = match state
                .vault_store
                .get_cert(caller.scope_id, req.vault_id, req.item_id)
                .await
            {
                Ok(c) => c,
                Err(StoreError::NotFound) => return not_found(),
                Err(err) => return map_store_error(err),
            };
            if cert.disabled
                || cert.deleted_at.is_some()
                || cert.expires_at.is_some_and(|exp| exp <= now)
            {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
            if cert.row_version != req.pinned_row_version {
                return fail(StatusCode::CONFLICT, "conflict");
            }
            let projection = match canonicalize_cert_projection(&req.projection) {
                Ok(p) => p,
                Err(resp) => return resp,
            };
            let share_ok = match resource_cap_allowed(
                &state,
                &caller,
                &vault,
                AccessKind::Cert,
                Some(req.item_id),
                None,
                AccessCapability::Share,
                VaultCapability::Share,
                None,
                &snapshot,
                now,
            )
            .await
            {
                Ok(ok) => ok,
                Err(resp) => return resp,
            };
            let read_ok = match resource_cap_allowed(
                &state,
                &caller,
                &vault,
                AccessKind::Cert,
                Some(req.item_id),
                None,
                AccessCapability::ReadMetadata,
                VaultCapability::ReadMetadata,
                None,
                &snapshot,
                now,
            )
            .await
            {
                Ok(ok) => ok,
                Err(resp) => return resp,
            };
            if !share_ok || !read_ok {
                let _ = record_denied_audit(
                    &state,
                    &caller,
                    Some(req.vault_id),
                    "member_share.create",
                    Some("cert"),
                    Some(req.item_id),
                    "missing_capability",
                )
                .await;
                return fail(StatusCode::FORBIDDEN, "forbidden");
            }
            projection
        }
        ShareDomain::Key => {
            let meta = match state
                .vault_store
                .get_key_meta(caller.scope_id, req.vault_id, req.item_id)
                .await
            {
                Ok(m) => m,
                Err(StoreError::NotFound) => return not_found(),
                Err(err) => return map_store_error(err),
            };
            if meta.visibility != KeyVisibility::Public || meta.public_blob.is_none() {
                return fail(StatusCode::FORBIDDEN, "private_key_share_forbidden");
            }
            if meta.disabled
                || meta.deleted_at.is_some()
                || meta.revoked_at.is_some()
                || meta.expires_at.is_some_and(|exp| exp <= now)
            {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
            if meta.row_version != req.pinned_row_version {
                return fail(StatusCode::CONFLICT, "conflict");
            }
            let projection = match canonicalize_key_projection(&req.projection) {
                Ok(p) => p,
                Err(resp) => return resp,
            };
            let share_ok = match resource_cap_allowed(
                &state,
                &caller,
                &vault,
                AccessKind::Key,
                Some(req.item_id),
                None,
                AccessCapability::Share,
                VaultCapability::Share,
                None,
                &snapshot,
                now,
            )
            .await
            {
                Ok(ok) => ok,
                Err(resp) => return resp,
            };
            let read_ok = match resource_cap_allowed(
                &state,
                &caller,
                &vault,
                AccessKind::Key,
                Some(req.item_id),
                None,
                AccessCapability::ReadMetadata,
                VaultCapability::ReadMetadata,
                None,
                &snapshot,
                now,
            )
            .await
            {
                Ok(ok) => ok,
                Err(resp) => return resp,
            };
            if !share_ok || !read_ok {
                let _ = record_denied_audit(
                    &state,
                    &caller,
                    Some(req.vault_id),
                    "member_share.create",
                    Some("key"),
                    Some(req.item_id),
                    "missing_capability",
                )
                .await;
                return fail(StatusCode::FORBIDDEN, "forbidden");
            }
            projection
        }
    };

    let projection_json = match serde_json::to_string(&projection) {
        Ok(s) => s,
        Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    };
    // Mint the bearer token once; only its SHA-256 digest is persisted.
    let mut raw = Zeroizing::new([0u8; 32]);
    if getrandom::fill(&mut *raw).is_err() {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    }
    let mut token = Zeroizing::new(String::from("vgs_"));
    URL_SAFE_NO_PAD.encode_string(*raw, &mut token);
    let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let share_id = Id::now_v7();
    let share = VaultMemberShare {
        scope_id: caller.scope_id,
        id: share_id,
        token_digest: digest,
        issuer_principal_id: caller.user_id,
        recipient_principal_id: req.recipient_principal_id,
        vault_id: req.vault_id,
        domain: req.domain,
        item_id: req.item_id,
        pinned_row_version: req.pinned_row_version,
        projection_json,
        created_at: now,
        expires_at,
        max_views: req.max_views,
        view_count: 0,
        revoked_at: None,
    };
    let audit = make_audit_input(
        &caller,
        Some(req.vault_id),
        "member_share.create",
        Some("member_share"),
        Some(share_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    if let Err(err) = state
        .vault_store
        .create_member_share(&share, Some(audit))
        .await
    {
        return map_store_error(err);
    }
    let expires_str = match fmt_ts(expires_at) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let dto = CreateShareResponse {
        share_id,
        token: token.as_str(),
        expires_at: expires_str,
        max_views: req.max_views,
        pinned_row_version: req.pinned_row_version,
        projection,
    };
    secret_reply(StatusCode::CREATED, &dto, 1024)
}

pub(super) async fn revoke_member_share_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(share_id): Path<Id>,
) -> Response {
    let share = match state
        .vault_store
        .get_member_share(caller.scope_id, share_id)
        .await
    {
        Ok(s) => s,
        Err(StoreError::NotFound) => return not_found(),
        Err(err) => return map_store_error(err),
    };
    let is_admin = caller.is_admin
        || matches!(
            caller.member_role,
            Some(vaelguard_core::MemberRole::Owner | vaelguard_core::MemberRole::Admin)
        );
    if share.issuer_principal_id != caller.user_id && !is_admin {
        return not_found();
    }
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let audit = make_audit_input(
        &caller,
        Some(share.vault_id),
        "member_share.revoke",
        Some("member_share"),
        Some(share_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .revoke_member_share(caller.scope_id, share_id, now, Some(audit))
        .await
    {
        Ok(()) => Json(serde_json::json!({ "revoked": true })).into_response(),
        Err(StoreError::NotFound) => not_found(),
        Err(err) => map_store_error(err),
    }
}

// ---------------------------------------------------------------------------
// Member-share redemption
// ---------------------------------------------------------------------------

async fn decrypt_cert_leaf(
    state: &VaultServerState,
    scope_id: Id,
    vault: &Vault,
    kek: &KeyBytes,
    cache: &mut DekCache,
    cert: &vaelguard_core::VaultCert,
) -> Result<Vec<u8>, Response> {
    let dek = dek_for(
        state,
        vault,
        kek,
        cache,
        SlotLayer::VaultDek,
        cert.key_id_dek,
    )
    .await?;
    let epoch = epoch_u32(state, scope_id, vault.id, cert.key_id_dek).await?;
    let aad = ContextAad::vault_cert(
        scope_id,
        vault.id,
        cert.id,
        cert.seal_id,
        cert.key_id_dek,
        epoch,
    )
    .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let pt = open_inner(&dek, &aad, &cert.cert_cipher)?;
    match Vgpm2Codec::decode_expected(pt.expose(), vgpm2_tag::CERTIFICATE) {
        Ok(Vgpm2Payload::Certificate(body)) => Ok(body.leaf),
        _ => Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")),
    }
}

fn stored_projection_entries(share: &VaultMemberShare) -> Result<Vec<String>, Response> {
    serde_json::from_str::<Vec<String>>(&share.projection_json).map_err(|_| not_found())
}

/// Target data loaded and authorized by [`verify_live_share_target`], reused
/// for decryption after the serialized consume.
enum VerifiedShareTarget {
    Secret {
        secret: vaelguard_core::VaultSecret,
        fields: Vec<vaelguard_core::VaultSecretField>,
        canonicals: Vec<(CanonicalSelector, Option<Id>)>,
    },
    Cert {
        cert: vaelguard_core::VaultCert,
    },
    Key {
        meta: vaelguard_core::VaultKeyMeta,
    },
}

/// Rebuild the issuer's live principal for redemption-time re-verification,
/// plus its policy snapshot.
///
/// Group membership is authoritative: `vault_member_group` IDs (DB errors
/// propagate as `500 internal_error`, never swallowed) merged with the
/// issuer's active standalone `auth_group_member` group IDs. External
/// (Vaelspire) group names cannot be re-verified offline for another
/// principal, so any active external-name binding in scope fails closed
/// with `403` instead of evaluating with empty `external_group_names`.
async fn load_issuer_principal(
    state: &VaultServerState,
    recipient: &CallerContext,
    share: &VaultMemberShare,
) -> Result<(CallerContext, PolicySnapshot), Response> {
    let issuer_member = match state
        .vault_store
        .get_member(recipient.scope_id, share.issuer_principal_id)
        .await
    {
        Ok(m) if m.state == MemberState::Active => m,
        Ok(_) | Err(StoreError::NotFound) => return Err(fail(StatusCode::FORBIDDEN, "forbidden")),
        Err(err) => return Err(map_store_error(err)),
    };
    let mut group_ids =
        member_group_ids(state, recipient.scope_id, share.issuer_principal_id).await?;
    let auth_rows = state
        .auth_fetch_all(
            "SELECT gm.group_id AS group_id FROM auth_group_member gm \
             JOIN auth_membership m ON m.id = gm.membership_id \
             JOIN auth_group g ON g.id = gm.group_id \
              WHERE m.tenant_id = ?1 AND g.tenant_id = ?2 AND m.user_id = ?3 AND m.status = 'active'",
            QueryOptions::new()
                .bind(id_param(state.tenant_id))
                .bind(id_param(state.tenant_id))
                .bind(id_param(share.issuer_principal_id)),
        )
        .await
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    for row in &auth_rows {
        let raw: Vec<u8> = row
            .read("group_id")
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
        let group_id = Id::from_slice(&raw)
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
        if !group_ids.contains(&group_id) {
            group_ids.push(group_id);
        }
    }
    let mut issuer_caller = recipient.clone();
    issuer_caller.user_id = share.issuer_principal_id;
    issuer_caller.principal_kind = ActorKind::User;
    issuer_caller.group_ids = group_ids;
    issuer_caller.groups = Vec::new();
    issuer_caller.member_role = Some(issuer_member.role);
    issuer_caller.member_state = Some(issuer_member.state);
    issuer_caller.is_admin = matches!(
        issuer_member.role,
        vaelguard_core::MemberRole::Owner | vaelguard_core::MemberRole::Admin
    );
    issuer_caller.token_id = None;
    issuer_caller.scopes = None;
    let issuer_snapshot = load_snapshot(state, &issuer_caller).await?;
    if issuer_snapshot
        .bindings
        .iter()
        .any(|b| !b.revoked && b.external_name.is_some())
    {
        return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
    }
    Ok((issuer_caller, issuer_snapshot))
}

/// Full live policy verification for one share target: item state at the
/// pinned row version, issuer still holding `Share` plus every projection
/// capability, and no explicit recipient deny on any projected target.
/// Runs BEFORE the serialized consume (so a denial burns zero views and
/// writes no `Ok` audit row) and again after it (closing the TOCTOU window).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn verify_live_share_target(
    state: &VaultServerState,
    recipient: &CallerContext,
    share: &VaultMemberShare,
    vault: &Vault,
    issuer_caller: &CallerContext,
    recipient_snapshot: &PolicySnapshot,
    issuer_snapshot: &PolicySnapshot,
    now: Timestamp,
) -> Result<VerifiedShareTarget, Response> {
    let projection_entries = stored_projection_entries(share)?;
    match share.domain {
        ShareDomain::Secret => {
            let secret = match state
                .vault_store
                .get_secret(recipient.scope_id, share.vault_id, share.item_id)
                .await
            {
                Ok(s) => s,
                Err(StoreError::NotFound) => return Err(not_found()),
                Err(err) => return Err(map_store_error(err)),
            };
            if secret.deleted_at.is_some()
                || secret.disabled
                || secret.expires_at.is_some_and(|exp| exp <= now)
                || secret.row_version != share.pinned_row_version
            {
                return Err(not_found());
            }
            let template =
                template_for(state, &secret.secret_type, secret.template_revision).await?;
            let fields = match state
                .vault_store
                .list_secret_fields(recipient.scope_id, share.vault_id, secret.id)
                .await
            {
                Ok(f) => f,
                Err(err) => return Err(map_store_error(err)),
            };
            let (canonicals, _projection) =
                match canonicalize_secret_projection(&projection_entries, &template, &fields) {
                    Ok(v) => v,
                    Err(_) => return Err(not_found()),
                };
            let prefixes = group_prefix_map(state, recipient.scope_id, share.vault_id).await?;
            let tags = match state
                .vault_store
                .list_secret_tags(recipient.scope_id, share.vault_id, secret.id)
                .await
            {
                Ok(t) => t,
                Err(err) => return Err(map_store_error(err)),
            };
            let secret_key = secret_key_for(&secret, &prefixes);
            let issuer_share_ok = secret_cap_allowed(
                state,
                issuer_caller,
                vault,
                Some(&secret),
                secret_key.clone(),
                &tags,
                AccessCapability::Share,
                VaultCapability::Share,
                None,
                None,
                issuer_snapshot,
                now,
            )
            .await?;
            if !issuer_share_ok {
                return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
            }
            for (canonical, field_id) in &canonicals {
                let storage = match canonical {
                    CanonicalSelector::CustomField(key) => fields
                        .iter()
                        .find(|f| &f.field_key == key)
                        .map(|f| f.storage),
                    _ => None,
                };
                let (cap, vault_cap) = target_caps(canonical, storage);
                let denied = secret_explicitly_denied(
                    state,
                    recipient,
                    vault,
                    &secret,
                    secret_key.clone(),
                    &tags,
                    cap,
                    vault_cap,
                    Some(canonical.clone()),
                    *field_id,
                    recipient_snapshot,
                    now,
                )
                .await?;
                if denied {
                    return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
                }
                let issuer_ok = secret_cap_allowed(
                    state,
                    issuer_caller,
                    vault,
                    Some(&secret),
                    secret_key.clone(),
                    &tags,
                    cap,
                    vault_cap,
                    Some(canonical.clone()),
                    *field_id,
                    issuer_snapshot,
                    now,
                )
                .await?;
                if !issuer_ok {
                    return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
                }
            }
            Ok(VerifiedShareTarget::Secret {
                secret,
                fields,
                canonicals,
            })
        }
        ShareDomain::Cert => {
            let cert = match state
                .vault_store
                .get_cert(recipient.scope_id, share.vault_id, share.item_id)
                .await
            {
                Ok(c) => c,
                Err(StoreError::NotFound) => return Err(not_found()),
                Err(err) => return Err(map_store_error(err)),
            };
            if cert.disabled
                || cert.deleted_at.is_some()
                || cert.expires_at.is_some_and(|exp| exp <= now)
                || cert.row_version != share.pinned_row_version
            {
                return Err(not_found());
            }
            // Stored projections are re-canonicalized strictly (only
            // `["leaf"]`); a legacy `"chain"` entry fails closed with 400.
            canonicalize_cert_projection(&projection_entries)?;
            let denied = resource_explicitly_denied(
                state,
                recipient,
                vault,
                AccessKind::Cert,
                share.item_id,
                AccessCapability::ReadMetadata,
                VaultCapability::ReadMetadata,
                recipient_snapshot,
                now,
            )
            .await?;
            if denied {
                return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
            }
            for cap_pair in [
                (AccessCapability::Share, VaultCapability::Share),
                (
                    AccessCapability::ReadMetadata,
                    VaultCapability::ReadMetadata,
                ),
            ] {
                let ok = resource_cap_allowed(
                    state,
                    issuer_caller,
                    vault,
                    AccessKind::Cert,
                    Some(share.item_id),
                    None,
                    cap_pair.0,
                    cap_pair.1,
                    None,
                    issuer_snapshot,
                    now,
                )
                .await?;
                if !ok {
                    return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
                }
            }
            Ok(VerifiedShareTarget::Cert { cert })
        }
        ShareDomain::Key => {
            // Metadata projection only: private_cipher is never loaded here.
            let meta = match state
                .vault_store
                .get_key_meta(recipient.scope_id, share.vault_id, share.item_id)
                .await
            {
                Ok(m) => m,
                Err(StoreError::NotFound) => return Err(not_found()),
                Err(err) => return Err(map_store_error(err)),
            };
            if meta.visibility != KeyVisibility::Public || meta.public_blob.is_none() {
                return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
            }
            if meta.disabled
                || meta.deleted_at.is_some()
                || meta.revoked_at.is_some()
                || meta.expires_at.is_some_and(|exp| exp <= now)
                || meta.row_version != share.pinned_row_version
            {
                return Err(not_found());
            }
            canonicalize_key_projection(&projection_entries)?;
            let denied = resource_explicitly_denied(
                state,
                recipient,
                vault,
                AccessKind::Key,
                share.item_id,
                AccessCapability::ReadMetadata,
                VaultCapability::ReadMetadata,
                recipient_snapshot,
                now,
            )
            .await?;
            if denied {
                return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
            }
            for cap_pair in [
                (AccessCapability::Share, VaultCapability::Share),
                (
                    AccessCapability::ReadMetadata,
                    VaultCapability::ReadMetadata,
                ),
            ] {
                let ok = resource_cap_allowed(
                    state,
                    issuer_caller,
                    vault,
                    AccessKind::Key,
                    Some(share.item_id),
                    None,
                    cap_pair.0,
                    cap_pair.1,
                    None,
                    issuer_snapshot,
                    now,
                )
                .await?;
                if !ok {
                    return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
                }
            }
            Ok(VerifiedShareTarget::Key { meta })
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(super) async fn redeem_member_share_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: Bytes,
) -> Response {
    if state.instance_flavor == InstanceFlavor::User {
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    if caller.principal_kind != ActorKind::User {
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    if let Err(resp) = active_member(&state, caller.scope_id, caller.user_id).await {
        return resp;
    }
    let mut req: MemberShareRedeemDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let digest: [u8; 32] = Sha256::digest(req.token.as_secret().as_bytes()).into();
    let token_digest = KeyBytes::new(digest);
    req.token.wipe();
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };

    // Pre-consume peek (read-only: no view_count mutation, no audit row).
    // Wrong recipient, revoked, expired, or exhausted shares are a uniform
    // 404 without leaking share state.
    let peeked = match state
        .vault_store
        .peek_member_share_by_digest(caller.scope_id, &token_digest)
        .await
    {
        Ok(s) => s,
        Err(StoreError::NotFound) => return not_found(),
        Err(err) => return map_store_error(err),
    };
    if peeked.recipient_principal_id != caller.user_id
        || peeked.revoked_at.is_some()
        || now >= peeked.expires_at
        || now < peeked.created_at
        || peeked.max_views.is_some_and(|max| peeked.view_count >= max)
    {
        return not_found();
    }
    let vault = match state
        .vault_store
        .get_vault(caller.scope_id, peeked.vault_id)
        .await
    {
        Ok(v) if v.deleted_at.is_none() => v,
        Ok(_) | Err(StoreError::NotFound) => return not_found(),
        Err(err) => return map_store_error(err),
    };
    if vault.encryption_mode != EncryptionMode::ServerSealed {
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }

    // Full live policy evaluation BEFORE consuming: a denial here burns zero
    // views and writes zero `member_share.redeem` Ok audit rows.
    let (issuer_caller, issuer_snapshot) =
        match load_issuer_principal(&state, &caller, &peeked).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let recipient_snapshot = match load_snapshot(&state, &caller).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = verify_live_share_target(
        &state,
        &caller,
        &peeked,
        &vault,
        &issuer_caller,
        &recipient_snapshot,
        &issuer_snapshot,
        now,
    )
    .await
    {
        return resp;
    }

    // Issuer's standalone auth group IDs, merged with in-transaction
    // `vault_member_group_member` groups by the store consume below.
    let issuer_extra_group_ids: Vec<Id> = {
        let auth_rows = match state
            .auth_fetch_all(
                "SELECT gm.group_id AS group_id FROM auth_group_member gm \
                 JOIN auth_membership m ON m.id = gm.membership_id \
                 JOIN auth_group g ON g.id = gm.group_id \
                  WHERE m.tenant_id = ?1 AND g.tenant_id = ?2 AND m.user_id = ?3 AND m.status = 'active'",
                QueryOptions::new()
                    .bind(id_param(state.tenant_id))
                    .bind(id_param(state.tenant_id))
                    .bind(id_param(peeked.issuer_principal_id)),
            )
            .await
        {
            Ok(r) => r,
            Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        };
        let mut ids = Vec::with_capacity(auth_rows.len());
        for row in &auth_rows {
            let raw: Vec<u8> = match row.read("group_id") {
                Ok(r) => r,
                Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            };
            match Id::from_slice(&raw) {
                Ok(gid) => ids.push(gid),
                Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            }
        }
        ids
    };

    // Serialized consume transaction (expiry/member/pinned/view budget/audit).
    // Failures map uniformly without leaking share state or the raw token.
    let redemption = match state
        .vault_store
        .redeem_member_share(&RedeemMemberShareRequest {
            scope_id: caller.scope_id,
            token_digest,
            recipient_principal_id: caller.user_id,
            actor_kind: caller.principal_kind,
            now,
            audit: None,
            issuer_extra_group_ids,
            recipient_extra_group_ids: caller.group_ids.clone(),
            recipient_external_groups: caller.groups.clone(),
            issuer_is_admin: issuer_caller.is_admin,
            recipient_is_admin: caller.is_admin,
            enforce_live_policy: true,
        })
        .await
    {
        Ok(r) => r,
        Err(
            StoreError::NotFound
            | StoreError::Conflict
            | StoreError::PreconditionFailed
            | StoreError::Revoked,
        ) => {
            return not_found();
        }
        Err(StoreError::Denied | StoreError::Refused | StoreError::Unsupported) => {
            return fail(StatusCode::FORBIDDEN, "forbidden");
        }
        Err(err) => return map_store_error(err),
    };
    let share = redemption.share;
    let projection_entries = match stored_projection_entries(&share) {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    // Post-consume refresh before decrypting: re-sample the evaluation
    // instant, reload the live vault (still `ServerSealed`), and re-verify
    // the recipient is still an active member.
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let vault = match load_vault_live(&state, &caller, share.vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if vault.encryption_mode != EncryptionMode::ServerSealed {
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    if let Err(resp) = active_member(&state, caller.scope_id, caller.user_id).await {
        return resp;
    }

    // Re-verify the live policy snapshot once more after consume (fresh
    // issuer principal, snapshots, and target loads) before decrypting or
    // releasing any bytes, closing any TOCTOU window.
    let (issuer_caller, issuer_snapshot) =
        match load_issuer_principal(&state, &caller, &share).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let recipient_snapshot = match load_snapshot(&state, &caller).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let verified = match verify_live_share_target(
        &state,
        &caller,
        &share,
        &vault,
        &issuer_caller,
        &recipient_snapshot,
        &issuer_snapshot,
        now,
    )
    .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let (_kek_id, kek) = match state.require_unlocked_kek().await {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let mut cache: DekCache = HashMap::new();

    match verified {
        VerifiedShareTarget::Secret {
            secret,
            fields,
            canonicals,
        } => {
            // Decrypt ONLY the granted projection.
            let mut dto = MemberShareRedeemResponseDto {
                share_id: share.id,
                vault_id: share.vault_id,
                domain: share.domain,
                item_id: share.item_id,
                pinned_row_version: share.pinned_row_version,
                projection: projection_entries,
                value: None,
                fields: Vec::new(),
                leaf: None,
                public_blob: None,
            };
            for (canonical, _field_id) in &canonicals {
                match canonical {
                    CanonicalSelector::Value => {
                        let bytes = match decrypt_value_cell(
                            &state,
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
                        dto.value = Some(WireSecretBytes::new(bytes));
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
                            &state,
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
                        dto.fields.push(SecretFieldDto {
                            field_id: None,
                            name: "notes".to_owned(),
                            label: None,
                            type_hint: vaelguard_core::FieldTypeHint::Multiline,
                            encrypted: true,
                            sort_order: 0,
                            value: Some(WireSecretText::from_str_slice(&text)),
                            sealed_value: None,
                            seal_id: secret.notes_seal_id,
                            key_id: secret.notes_key_id,
                            outer_key_id: secret.notes_outer_key_id,
                        });
                    }
                    CanonicalSelector::Username => {
                        let Some(username) = &secret.username else {
                            return not_found();
                        };
                        dto.fields.push(SecretFieldDto {
                            field_id: None,
                            name: "username".to_owned(),
                            label: None,
                            type_hint: vaelguard_core::FieldTypeHint::Text,
                            encrypted: false,
                            sort_order: 0,
                            value: Some(WireSecretText::from_str_slice(username)),
                            sealed_value: None,
                            seal_id: None,
                            key_id: None,
                            outer_key_id: None,
                        });
                    }
                    CanonicalSelector::Url => {
                        let Some(url) = &secret.url else {
                            return not_found();
                        };
                        dto.fields.push(SecretFieldDto {
                            field_id: None,
                            name: "url".to_owned(),
                            label: None,
                            type_hint: vaelguard_core::FieldTypeHint::Url,
                            encrypted: false,
                            sort_order: 0,
                            value: Some(WireSecretText::from_str_slice(url)),
                            sealed_value: None,
                            seal_id: None,
                            key_id: None,
                            outer_key_id: None,
                        });
                    }
                    CanonicalSelector::CustomField(key) => {
                        let Some(field) = fields.iter().find(|f| &f.field_key == key) else {
                            return not_found();
                        };
                        if field.storage == FieldStorage::Plain {
                            let Some(plain) = &field.plain_value else {
                                return not_found();
                            };
                            dto.fields.push(SecretFieldDto {
                                field_id: Some(field.field_id),
                                name: field.field_key.as_str().to_owned(),
                                label: field.label.clone(),
                                type_hint: field.type_hint,
                                encrypted: false,
                                sort_order: field.sort_order,
                                value: Some(WireSecretText::from_str_slice(plain)),
                                sealed_value: None,
                                seal_id: field.seal_id,
                                key_id: field.key_id,
                                outer_key_id: field.outer_key_id,
                            });
                        } else {
                            let (Some(cipher), Some(fseal), Some(fkey)) =
                                (&field.sealed_value, field.seal_id, field.key_id)
                            else {
                                return not_found();
                            };
                            let bytes = match decrypt_field_cell(
                                &state,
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
                                    return fail(
                                        StatusCode::INTERNAL_SERVER_ERROR,
                                        "internal_error",
                                    );
                                }
                            };
                            dto.fields.push(SecretFieldDto {
                                field_id: Some(field.field_id),
                                name: field.field_key.as_str().to_owned(),
                                label: field.label.clone(),
                                type_hint: field.type_hint,
                                encrypted: true,
                                sort_order: field.sort_order,
                                value: Some(WireSecretText::from_str_slice(&text)),
                                sealed_value: None,
                                seal_id: field.seal_id,
                                key_id: field.key_id,
                                outer_key_id: field.outer_key_id,
                            });
                        }
                    }
                    CanonicalSelector::Attachment(_) => return not_found(),
                }
            }
            secret_reply(StatusCode::OK, &dto, 16384)
        }
        VerifiedShareTarget::Cert { cert } => {
            let leaf =
                match decrypt_cert_leaf(&state, caller.scope_id, &vault, &kek, &mut cache, &cert)
                    .await
                {
                    Ok(l) => l,
                    Err(resp) => return resp,
                };
            let dto = MemberShareRedeemResponseDto {
                share_id: share.id,
                vault_id: share.vault_id,
                domain: share.domain,
                item_id: share.item_id,
                pinned_row_version: share.pinned_row_version,
                projection: projection_entries,
                value: None,
                fields: Vec::new(),
                leaf: Some(Base64Bytes(leaf)),
                public_blob: None,
            };
            secret_reply(StatusCode::OK, &dto, 16384)
        }
        VerifiedShareTarget::Key { meta } => {
            let public_blob = meta.public_blob.unwrap_or_default();
            let dto = MemberShareRedeemResponseDto {
                share_id: share.id,
                vault_id: share.vault_id,
                domain: share.domain,
                item_id: share.item_id,
                pinned_row_version: share.pinned_row_version,
                projection: projection_entries,
                value: None,
                fields: Vec::new(),
                leaf: None,
                public_blob: Some(Base64Bytes(public_blob)),
            };
            secret_reply(StatusCode::OK, &dto, 8192)
        }
    }
}
