//! Secret link and fine-grained vault grant handlers.

#![allow(unused_imports, clippy::result_large_err)]

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Extension, Path, RawQuery, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use neotales_dbapi::{DbType, Parameter, QueryOptions, TxOptions, Value};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use sha2::{Digest, Sha256};
use time::Duration;
use vaelguard_core::api::{
    ApiKeyMetaDto, AssignMemberRoleRequestDto, AuditEntryDto, Base64Bytes, CertMetaDto,
    CertMetaInputDto, ChangeLogEntryDto, CreateApiKeyRequestDto, CreateApiKeyResponseDto,
    CreateFolderRequestDto, CreateGrantRequestDto, CreateSecretLinkRequestDto,
    CreateSecretRequestDto, CreateVaultRequestDto, FolderDto, GrantDto, KeyMetaDto,
    KeyMetaInputDto, ListApiKeysResponseDto, ListAuditResponseDto, ListChangesResponseDto,
    ListFoldersResponseDto, ListGrantsResponseDto, ListItemsResponseDto, ListLinksResponseDto,
    ListMembersResponseDto, ListRolesResponseDto, ListSecretVersionsResponseDto,
    ListVaultsResponseDto, LoginIndexInputDto, MeResponseDto, MemberDto, ParentIdPatch,
    RevealSecretRequestDto, RevealSecretResponseDto, RoleDto, RowVersionRequestDto,
    SecretDetailDto, SecretLinkDto, SecretSummaryDto, SecretVersionMetaDto, SyncSeqResponseDto,
    UnlockRequestDto, UpdateFolderRequestDto, UpdateSecretRequestDto, VaultDto, VaultPayloadDto,
    WireSecretText,
};
use vaelguard_core::{
    ActorKind, AuditOutcome, CascadeItemPathUpdate, CreateSecretRequest, EncryptionMode,
    EvalGrantRequest, FolderLabelBody, GrantEffect, GrantPrincipalKind, GrantScopeKind, Id,
    KeyBody, KeyBodyFormat, KeyBytes, KeyKind as CoreKeyKind, KeyStatus, KeyUsage, KeyVisibility,
    LoginMatchKind, MAX_FOLDER_DEPTH, Payload, PayloadCodec, PrincipalKind,
    PutSecretVersionRequest, SecretBody, SecretLinkKind, SecretMetadataBody, SecretText, SlotLayer,
    StoreError, Timestamp, UpdateFolderCascadeRequest, Vault, VaultAudit, VaultAuditInput,
    VaultCapability, VaultCertMeta, VaultFolder, VaultGrant, VaultKeyMeta, VaultKeySlot, VaultKind,
    VaultLoginIndex, VaultOwnerKind, VaultPath, VaultSecret, VaultSecretKind, VaultSecretLink,
    VaultSecretVersion, VaultSlug, derive_canonical_path, floor_micros, format_rfc3339_micros,
    parse_rfc3339_micros, public_blob_has_private_markers, slugify_segment, validate_icon_id,
    validate_uuid_v7,
};
use vaelguard_seal::{
    ContextAad, HeaderExt, KeyKind, KeyMaterial, OpenLimits, SealConfig, VgEnvelope,
    parse_cert_metadata,
};
use vaelguard_store_dbapi::{SqlDialect, rewrite_sql};
use vaelx_auth::{ApiKeys, Auth, Policy, token_digest};
use vaelx_auth_core::{AuthError, AuthStore as _, MembershipStatus};
use zeroize::Zeroizing;

use crate::audit::VaelxAuditHook;

use crate::vault_auth::{API_KEY_PREFIX, CallerContext, vault_auth_middleware};
use crate::vault_query::{
    ItemsQueryFilter, VersionSelector, parse_audit_query, parse_changes_query,
    parse_delete_secret_query, parse_items_query, parse_optional_secret_id_query,
    parse_row_version_query, parse_version_selector,
};
use crate::vault_state::{DEFAULT_KEK_ID, UnlockError, VaultServerState, decode_key_hex};

use super::{
    authorize_vault, deny_with_audit, fail, fmt_ts, has_effective_capability, is_role_owner,
    is_vault_owner, link_to_dto, make_audit_input, map_store_error, now_micros, parse_json_bytes,
    pre_authorize_vault_or_scoped, require_scope,
};

// ---------------------------------------------------------------------------
// Links, Grants, Changes, Audit
// ---------------------------------------------------------------------------

pub(super) async fn filter_readable_links(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    links_raw: &[VaultSecretLink],
    now: Timestamp,
) -> Result<Vec<SecretLinkDto>, Response> {
    let mut links = Vec::with_capacity(links_raw.len());
    for l in links_raw {
        let can_src = has_effective_capability(
            state,
            caller,
            vault,
            None,
            Some(l.source_id),
            VaultCapability::ReadMeta,
            now,
        )
        .await?;
        let can_dst = has_effective_capability(
            state,
            caller,
            vault,
            None,
            Some(l.target_id),
            VaultCapability::ReadMeta,
            now,
        )
        .await?;
        if can_src && can_dst {
            links.push(link_to_dto(l)?);
        }
    }
    Ok(links)
}

pub(super) async fn list_links(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    if let Err(resp) = state.require_unlocked_kek().await {
        return resp;
    }
    let Ok(secret_filter) = parse_optional_secret_id_query(raw_query.as_deref().unwrap_or(""))
    else {
        return fail(StatusCode::BAD_REQUEST, "invalid_query");
    };
    let vault = match state
        .vault_store
        .get_vault(caller.tenant_id, vault_id)
        .await
    {
        Ok(v) if v.deleted_at.is_none() => v,
        Ok(_) => return fail(StatusCode::NOT_FOUND, "not_found"),
        Err(err) => return map_store_error(err),
    };
    let pre = match pre_authorize_vault_or_scoped(
        &state,
        &caller,
        &vault,
        VaultCapability::ReadMeta,
        "link.list",
    )
    .await
    {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    if let Some(secret_id) = secret_filter {
        let secret = match state
            .vault_store
            .get_secret(caller.tenant_id, vault_id, secret_id)
            .await
        {
            Ok(i) => i,
            Err(StoreError::NotFound) if !pre.has_vault_level => {
                return fail(StatusCode::FORBIDDEN, "forbidden");
            }
            Err(err) => return map_store_error(err),
        };
        if let Err(resp) = authorize_vault(
            &state,
            &caller,
            &vault,
            secret.folder_id,
            Some(secret.id),
            VaultCapability::ReadMeta,
            "link.list",
        )
        .await
        {
            return resp;
        }
    }

    let raw = match secret_filter {
        Some(secret_id) => {
            state
                .vault_store
                .list_secret_links(caller.tenant_id, vault_id, secret_id)
                .await
        }
        None => {
            state
                .vault_store
                .list_vault_links(caller.tenant_id, vault_id)
                .await
        }
    };
    let links_raw = match raw {
        Ok(l) => l,
        Err(err) => return map_store_error(err),
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    match filter_readable_links(&state, &caller, &vault, &links_raw, now).await {
        Ok(links) => Json(ListLinksResponseDto { links }).into_response(),
        Err(resp) => resp,
    }
}

pub(super) async fn create_link(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    if let Err(resp) = state.require_unlocked_kek().await {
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
    let pre = match pre_authorize_vault_or_scoped(
        &state,
        &caller,
        &vault,
        VaultCapability::Write,
        "link.create",
    )
    .await
    {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let req: CreateSecretLinkRequestDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    for target in [req.source_id, req.target_id] {
        let secret = match state
            .vault_store
            .get_secret(caller.tenant_id, vault_id, target)
            .await
        {
            Ok(i) => i,
            Err(StoreError::NotFound) if !pre.has_vault_level => {
                return fail(StatusCode::FORBIDDEN, "forbidden");
            }
            Err(err) => return map_store_error(err),
        };
        if let Err(resp) = authorize_vault(
            &state,
            &caller,
            &vault,
            secret.folder_id,
            Some(secret.id),
            VaultCapability::Write,
            "link.create",
        )
        .await
        {
            return resp;
        }
    }
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let link = VaultSecretLink {
        tenant_id: caller.tenant_id,
        vault_id,
        link_kind: req.link_kind,
        source_id: req.source_id,
        source_kind: req.source_kind,
        target_id: req.target_id,
        target_kind: req.target_kind,
        created_at: now,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "link.create",
        Some("item"),
        Some(req.source_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .create_secret_link(&link, Some(audit))
        .await
    {
        Ok(_) => match link_to_dto(&link) {
            Ok(dto) => (StatusCode::CREATED, Json(dto)).into_response(),
            Err(r) => r,
        },
        Err(err) => map_store_error(err),
    }
}

/// Parse composite `<link_kind>:<source_id>:<target_id>` path segment.
///
/// # Errors
/// Returns a `400 Bad Request` Axum [`Response`] if syntax, link kind, or UUIDs are invalid.
pub fn parse_composite_link_id(raw: &str) -> Result<(SecretLinkKind, Id, Id), Response> {
    let mut parts = raw.split(':');
    let (Some(kind_s), Some(src_s), Some(dst_s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_link_id"));
    };
    let kind = SecretLinkKind::parse(kind_s)
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_link_id"))?;
    let src = Id::parse_str(src_s).map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_link_id"))?;
    let dst = Id::parse_str(dst_s).map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_link_id"))?;
    Ok((kind, src, dst))
}

pub(super) async fn delete_link(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((vault_id, link_id)): Path<(Id, String)>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:delete") {
        return resp;
    }
    if let Err(resp) = state.require_unlocked_kek().await {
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
    let pre = match pre_authorize_vault_or_scoped(
        &state,
        &caller,
        &vault,
        VaultCapability::Write,
        "link.delete",
    )
    .await
    {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let (link_kind, source_id, target_id) = match parse_composite_link_id(&link_id) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    for target in [source_id, target_id] {
        let secret = match state
            .vault_store
            .get_secret(caller.tenant_id, vault_id, target)
            .await
        {
            Ok(i) => i,
            Err(StoreError::NotFound) if !pre.has_vault_level => {
                return fail(StatusCode::FORBIDDEN, "forbidden");
            }
            Err(err) => return map_store_error(err),
        };
        if let Err(resp) = authorize_vault(
            &state,
            &caller,
            &vault,
            secret.folder_id,
            Some(secret.id),
            VaultCapability::Write,
            "link.delete",
        )
        .await
        {
            return resp;
        }
    }
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "link.delete",
        Some("item"),
        Some(source_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .delete_secret_link(
            caller.tenant_id,
            vault_id,
            link_kind,
            source_id,
            target_id,
            now,
            Some(audit),
        )
        .await
    {
        Ok(sync_seq) => Json(SyncSeqResponseDto { sync_seq }).into_response(),
        Err(err) => map_store_error(err),
    }
}

fn grant_to_dto(g: &VaultGrant) -> Result<GrantDto, Response> {
    Ok(GrantDto {
        id: g.id,
        vault_id: g.vault_id,
        scope_kind: g.scope_kind,
        folder_id: g.folder_id,
        secret_id: g.secret_id,
        principal_kind: g.principal_kind,
        principal_id: g.principal_id,
        effect: g.effect,
        permissions: g.permissions.clone(),
        expires_at: g.expires_at.map(fmt_ts).transpose()?,
        created_at: fmt_ts(g.created_at)?,
        revoked_at: g.revoked_at.map(fmt_ts).transpose()?,
    })
}

pub(super) async fn list_grants(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:admin") {
        return resp;
    }
    if let Err(resp) = state.require_unlocked_kek().await {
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
        "grant.list",
    )
    .await
    {
        return resp;
    }

    let grants_raw = match state
        .vault_store
        .list_grants(caller.tenant_id, vault_id)
        .await
    {
        Ok(g) => g,
        Err(err) => return map_store_error(err),
    };
    let mut grants = Vec::with_capacity(grants_raw.len());
    for g in &grants_raw {
        match grant_to_dto(g) {
            Ok(d) => grants.push(d),
            Err(r) => return r,
        }
    }
    Json(ListGrantsResponseDto { grants }).into_response()
}

fn validate_grant_request(req: &CreateGrantRequestDto) -> Result<(), Response> {
    let valid_scope = match req.scope_kind {
        GrantScopeKind::Vault => req.folder_id.is_none() && req.secret_id.is_none(),
        GrantScopeKind::Folder => req.folder_id.is_some() && req.secret_id.is_none(),
        GrantScopeKind::Item => req.folder_id.is_none() && req.secret_id.is_some(),
    };
    if !valid_scope {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_grant_scope"));
    }
    if req.permissions.is_empty() {
        return Err(fail(StatusCode::BAD_REQUEST, "empty_permissions"));
    }
    Ok(())
}

fn grant_targets_caller(grant: &VaultGrant, caller: &CallerContext) -> bool {
    match grant.principal_kind {
        GrantPrincipalKind::User => {
            caller.principal_kind == ActorKind::User && grant.principal_id == caller.user_id
        }
        GrantPrincipalKind::ServiceAccount => {
            caller.principal_kind == ActorKind::ServiceAccount
                && grant.principal_id == caller.user_id
        }
        GrantPrincipalKind::Group => caller.group_ids.contains(&grant.principal_id),
    }
}

fn build_grant_record(
    caller: &CallerContext,
    vault_id: Id,
    req: CreateGrantRequestDto,
    now: Timestamp,
) -> Result<VaultGrant, Response> {
    let canonical_perms: Vec<VaultCapability> = req
        .permissions
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let expires_at = req
        .expires_at
        .as_deref()
        .map(parse_rfc3339_micros)
        .transpose()
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_expires_at"))?;
    Ok(VaultGrant {
        id: Id::now_v7(),
        tenant_id: caller.tenant_id,
        vault_id,
        scope_kind: req.scope_kind,
        folder_id: req.folder_id,
        secret_id: req.secret_id,
        principal_kind: req.principal_kind,
        principal_id: req.principal_id,
        effect: req.effect,
        permissions: canonical_perms,
        expires_at,
        granted_by_kind: caller.principal_kind,
        granted_by_id: Some(caller.user_id),
        created_at: now,
        updated_at: now,
        revoked_at: None,
    })
}

pub(super) async fn create_grant(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:admin") {
        return resp;
    }
    if let Err(resp) = state.require_unlocked_kek().await {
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
    if let Err(resp) = pre_authorize_vault_or_scoped(
        &state,
        &caller,
        &vault,
        VaultCapability::Grant,
        "grant.create",
    )
    .await
    {
        return resp;
    }
    let req: CreateGrantRequestDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if let Err(resp) = validate_grant_request(&req) {
        return resp;
    }
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        req.folder_id,
        req.secret_id,
        VaultCapability::Grant,
        "grant.create",
    )
    .await
    {
        return resp;
    }
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let grant = match build_grant_record(&caller, vault_id, req, now) {
        Ok(g) => g,
        Err(resp) => return resp,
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
    match state.vault_store.create_grant(&grant, Some(audit)).await {
        Ok(_) => match grant_to_dto(&grant) {
            Ok(dto) => (StatusCode::CREATED, Json(dto)).into_response(),
            Err(r) => r,
        },
        Err(err) => map_store_error(err),
    }
}

pub(super) async fn delete_grant(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((vault_id, grant_id)): Path<(Id, Id)>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:admin") {
        return resp;
    }
    if let Err(resp) = state.require_unlocked_kek().await {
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
    let pre = match pre_authorize_vault_or_scoped(
        &state,
        &caller,
        &vault,
        VaultCapability::Grant,
        "grant.revoke",
    )
    .await
    {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let grant = match state
        .vault_store
        .get_grant(caller.tenant_id, vault_id, grant_id)
        .await
    {
        Ok(g) if g.revoked_at.is_none() => g,
        Ok(_) => return fail(StatusCode::NOT_FOUND, "not_found"),
        Err(StoreError::NotFound) if !pre.has_vault_level => {
            return fail(StatusCode::FORBIDDEN, "forbidden");
        }
        Err(err) => return map_store_error(err),
    };
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        grant.folder_id,
        grant.secret_id,
        VaultCapability::Grant,
        "grant.revoke",
    )
    .await
    {
        return resp;
    }
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    if grant.effect == GrantEffect::Deny
        && grant.expires_at.is_none_or(|exp| exp > now)
        && grant_targets_caller(&grant, &caller)
        && !(is_role_owner(&caller) || is_vault_owner(&vault, &caller))
    {
        return deny_with_audit(
            &state,
            &caller,
            Some(vault_id),
            "grant.revoke",
            Some("grant"),
            Some(grant_id),
            "cannot_revoke_self_deny",
        )
        .await;
    }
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
        .revoke_grant(caller.tenant_id, vault_id, grant_id, now, Some(audit))
        .await
    {
        Ok(sync_seq) => Json(SyncSeqResponseDto { sync_seq }).into_response(),
        Err(err) => map_store_error(err),
    }
}
