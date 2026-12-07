//! `/api/v1/**` Vault, Identity, API Key, Role, System Lock/Unlock, Sync, and Audit HTTP handlers.

#![allow(clippy::result_large_err)]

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

/// Maximum JSON request body size across `/api/v1/**` (`256 KiB`).
const MAX_API_BODY_BYTES: usize = 256 * 1024;

/// Allowed API key scopes accepted by `POST /api/v1/api-keys`.
const ALLOWED_API_KEY_SCOPES: [&str; 8] = [
    "vault:read",
    "vault:reveal",
    "vault:write",
    "vault:delete",
    "vault:admin",
    "audit:read",
    "keys:manage",
    "*",
];

async fn require_unlocked_middleware(
    State(state): State<VaultServerState>,
    request: Request,
    next: Next,
) -> Response {
    if state.is_locked().await {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "vault_locked");
    }
    next.run(request).await
}

async fn require_system_admin_middleware(
    State(state): State<VaultServerState>,
    request: Request,
    next: Next,
) -> Response {
    let Some(caller) = request.extensions().get::<CallerContext>().cloned() else {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    if let Err(resp) = require_scope(&caller, "vault:admin") {
        return resp;
    }
    if !caller.is_admin {
        let action = if request.uri().path().ends_with("/lock") {
            "system.lock"
        } else {
            "system.unlock"
        };
        if let Err(resp) = record_denied_audit(
            &state,
            &caller,
            None,
            action,
            Some("server_kek"),
            None,
            "admin_required",
        )
        .await
        {
            return resp;
        }
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    next.run(request).await
}

/// Typed resource URL segment mappings mounted under `/api/v1/vaults/{vault}/...`.
const TYPED_RESOURCE_PREFIXES: [(&str, VaultSecretKind); 6] = [
    ("secrets", VaultSecretKind::Secret),
    ("certs", VaultSecretKind::Certificate),
    ("certificates", VaultSecretKind::Certificate),
    ("keys", VaultSecretKind::Key),
    ("logins", VaultSecretKind::Login),
    ("notes", VaultSecretKind::Note),
];

fn mount_typed_routes(mut router: Router<VaultServerState>) -> Router<VaultServerState> {
    for (prefix, kind) in TYPED_RESOURCE_PREFIXES {
        router = router
            .route(
                &format!("/vaults/{{vault_id}}/{prefix}"),
                get(move |s, c, Path(v), q| list_typed_secrets(s, c, v, kind, q))
                    .post(move |s, c, Path(v), b| create_typed_secret(s, c, v, kind, b)),
            )
            .route(
                &format!("/vaults/{{vault_id}}/{prefix}/{{name_or_id}}"),
                get(move |s, c, Path((v, n))| get_typed_secret(s, c, v, kind, n))
                    .put(move |s, c, Path((v, n)), b| update_typed_secret(s, c, v, kind, n, b))
                    .delete(move |s, c, Path((v, n)), q, h, b| {
                        delete_typed_secret(s, c, v, kind, n, q, h, b)
                    }),
            )
            .route(
                &format!("/vaults/{{vault_id}}/{prefix}/{{name_or_id}}/reveal"),
                post(move |s, c, Path((v, n)), b| reveal_typed_secret(s, c, v, kind, n, b)),
            )
            .route(
                &format!("/vaults/{{vault_id}}/{prefix}/{{name_or_id}}/versions"),
                get(move |s, c, Path((v, n))| list_typed_secret_versions(s, c, v, kind, n)),
            )
            .route(
                &format!("/vaults/{{vault_id}}/{prefix}/{{name_or_id}}/restore"),
                post(move |s, c, Path((v, n)), b| restore_typed_secret(s, c, v, kind, n, b)),
            )
            .route(
                &format!("/vaults/{{vault_id}}/{prefix}/{{name_or_id}}/{{version}}"),
                get(move |s, c, Path((v, n, ver))| get_typed_secret_version(s, c, v, kind, n, ver)),
            )
            .route(
                &format!("/vaults/{{vault_id}}/{prefix}/{{name_or_id}}/{{version}}/reveal"),
                post(move |s, c, Path((v, n, ver))| {
                    reveal_typed_secret_version(s, c, v, kind, n, ver)
                }),
            )
            .route(
                &format!("/vaults/{{vault_id}}/{prefix}/{{name_or_id}}/{{version}}/restore"),
                post(move |s, c, Path((v, n, ver)), b| {
                    restore_typed_secret_version(s, c, v, kind, n, ver, b)
                }),
            );
        if kind == VaultSecretKind::Key {
            router = router.route(
                &format!("/vaults/{{vault_id}}/{prefix}/{{name_or_id}}/revoke"),
                post(move |s, c, Path((v, n)), b| revoke_typed_key_secret(s, c, v, n, b)),
            );
        }
    }
    router
}

/// Build the `/api/v1` router protected by dual-channel auth, body limit, and `no-store`.
pub fn vault_api_router(state: VaultServerState) -> Router {
    let vaults_router = Router::new()
        .route("/vaults", get(list_vaults).post(create_vault))
        .route("/vaults/{vault_id}", delete(delete_vault))
        .route(
            "/vaults/{vault_id}/folders",
            get(list_folders).post(create_folder),
        )
        .route(
            "/vaults/{vault_id}/folders/{folder_id}",
            put(update_folder).delete(delete_folder),
        )
        .route("/vaults/{vault_id}/items", get(list_items))
        .route(
            "/vaults/{vault_id}/links",
            get(list_links).post(create_link),
        )
        .route("/vaults/{vault_id}/links/{link_id}", delete(delete_link))
        .route(
            "/vaults/{vault_id}/grants",
            get(list_grants).post(create_grant),
        )
        .route("/vaults/{vault_id}/grants/{grant_id}", delete(delete_grant))
        .route("/vaults/{vault_id}/changes", get(list_changes));

    let vaults_router = mount_typed_routes(vaults_router).layer(middleware::from_fn_with_state(
        state.clone(),
        require_unlocked_middleware,
    ));

    let system_admin_router = Router::new()
        .route("/system/unlock", post(post_system_unlock))
        .route("/system/lock", post(post_system_lock))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_system_admin_middleware,
        ));

    let authed = Router::new()
        // Identity, API keys, roles, members
        .route("/me", get(get_me))
        .route("/api-keys", get(list_api_keys).post(create_api_key))
        .route("/api-keys/{id}", delete(delete_api_key))
        .route("/roles", get(list_roles))
        .route("/members", get(list_members))
        .route("/members/{user_id}/roles", post(assign_member_role))
        .route("/members/{user_id}/roles/{role}", delete(remove_member_role))
        // System status (accessible to authenticated vault:read users) and admin lock/unlock
        .route("/system/status", get(get_system_status))
        .route("/audit", get(list_audit))
        .route("/audit/verify", get(verify_audit_chain))
        .merge(system_admin_router)
        .merge(vaults_router)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            vault_auth_middleware,
        ))
        .layer(DefaultBodyLimit::max(MAX_API_BODY_BYTES))
        .with_state(state);

    Router::new().nest("/api/v1", authed)
}

// ---------------------------------------------------------------------------
// Error / Parsing / AuthZ Helpers
// ---------------------------------------------------------------------------

fn fail(status: StatusCode, code: &'static str) -> Response {
    (status, Json(json!({ "error": code }))).into_response()
}

fn map_store_error(err: StoreError) -> Response {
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

fn map_auth_error(err: AuthError) -> Response {
    match err {
        AuthError::Unauthorized => fail(StatusCode::UNAUTHORIZED, "unauthorized"),
        AuthError::NotFound => fail(StatusCode::NOT_FOUND, "not_found"),
        AuthError::Invalid => fail(StatusCode::BAD_REQUEST, "invalid_input"),
        AuthError::Conflict => fail(StatusCode::CONFLICT, "conflict"),
        AuthError::Store => fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        AuthError::Unsupported => fail(StatusCode::NOT_IMPLEMENTED, "unsupported"),
    }
}

fn parse_json_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Response> {
    serde_json::from_slice(bytes).map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_json"))
}

fn parse_optional_row_version(bytes: &[u8]) -> Result<Option<u64>, Response> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let body: RowVersionRequestDto = parse_json_bytes(bytes)?;
    Ok(Some(body.expected_row_version))
}

fn parse_if_match_row_version(headers: &HeaderMap) -> Result<Option<u64>, Response> {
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

fn resolve_expected_row_version(
    headers: &HeaderMap,
    query_ver: Option<u64>,
    body: &[u8],
    current_ver: u64,
) -> Result<u64, Response> {
    let if_match_ver = parse_if_match_row_version(headers)?;
    let body_ver = parse_optional_row_version(body)?;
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
    Ok(chosen.unwrap_or(current_ver))
}

fn require_scope(caller: &CallerContext, scope: &str) -> Result<(), Response> {
    if caller.has_scope(scope) {
        Ok(())
    } else {
        Err(fail(StatusCode::FORBIDDEN, "insufficient_scope"))
    }
}

fn now_micros() -> Result<Timestamp, Response> {
    floor_micros(Timestamp::now_utc())
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))
}

fn fmt_ts(ts: Timestamp) -> Result<String, Response> {
    format_rfc3339_micros(ts).map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))
}

fn is_vault_owner(vault: &Vault, caller: &CallerContext) -> bool {
    match vault.owner_kind {
        VaultOwnerKind::User => {
            caller.principal_kind == ActorKind::User && vault.owner_id == caller.user_id
        }
        VaultOwnerKind::ServiceAccount => {
            caller.principal_kind == ActorKind::ServiceAccount && vault.owner_id == caller.user_id
        }
        VaultOwnerKind::Tenant => false,
    }
}

fn is_role_owner(caller: &CallerContext) -> bool {
    caller.roles.iter().any(|r| r == "owner")
}

#[allow(clippy::too_many_arguments)]
fn make_audit_input(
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
        tenant_id: Some(caller.tenant_id),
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

async fn record_denied_audit(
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

async fn has_effective_capability(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    folder_id: Option<Id>,
    secret_id: Option<Id>,
    required: VaultCapability,
    now: Timestamp,
) -> Result<bool, Response> {
    let (allowed, explicit_denied) = state
        .vault_store
        .evaluate_effective_grants(&EvalGrantRequest {
            tenant_id: caller.tenant_id,
            vault_id: vault.id,
            folder_id,
            secret_id,
            principal_kind: caller.principal_kind,
            principal_id: caller.user_id,
            group_ids: caller.group_ids.clone(),
            now,
        })
        .await
        .map_err(map_store_error)?;
    if explicit_denied.contains(&required) {
        return Ok(false);
    }
    Ok(caller.is_admin || is_vault_owner(vault, caller) || allowed.contains(&required))
}

struct PreAuth {
    has_vault_level: bool,
}

async fn pre_authorize_vault_or_scoped(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    required: VaultCapability,
    action: &str,
) -> Result<PreAuth, Response> {
    let now = now_micros()?;
    let (allowed, explicit_denied) = state
        .vault_store
        .evaluate_effective_grants(&EvalGrantRequest {
            tenant_id: caller.tenant_id,
            vault_id: vault.id,
            folder_id: None,
            secret_id: None,
            principal_kind: caller.principal_kind,
            principal_id: caller.user_id,
            group_ids: caller.group_ids.clone(),
            now,
        })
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
    let has_vault_level =
        caller.is_admin || is_vault_owner(vault, caller) || allowed.contains(&required);
    if has_vault_level {
        return Ok(PreAuth {
            has_vault_level: true,
        });
    }

    let grants = state
        .vault_store
        .list_grants(caller.tenant_id, vault.id)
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

async fn authorize_vault(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    folder_id: Option<Id>,
    secret_id: Option<Id>,
    required: VaultCapability,
    action: &str,
) -> Result<(), Response> {
    let now = now_micros()?;
    let (allowed, explicit_denied) = state
        .vault_store
        .evaluate_effective_grants(&EvalGrantRequest {
            tenant_id: caller.tenant_id,
            vault_id: vault.id,
            folder_id,
            secret_id,
            principal_kind: caller.principal_kind,
            principal_id: caller.user_id,
            group_ids: caller.group_ids.clone(),
            now,
        })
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

    if caller.is_admin || is_vault_owner(vault, caller) || allowed.contains(&required) {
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

fn id_param(id: Id) -> Parameter {
    Parameter::new(DbType::Bytes, Value::Bytes(id.as_bytes().to_vec())).expect("uuid param")
}

fn text_param(s: &str) -> Parameter {
    Parameter::new(DbType::Text, Value::Text(s.to_owned())).expect("text param")
}

fn read_id_col(row: &neotales_dbapi::Row, col: &str) -> Result<Id, Response> {
    let bytes: Vec<u8> = row
        .read(col)
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    Id::from_slice(&bytes).map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))
}

fn read_opt_id_col(row: &neotales_dbapi::Row, col: &str) -> Result<Option<Id>, Response> {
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

// ---------------------------------------------------------------------------
// Identity, API Keys, Roles, Members Endpoints
// ---------------------------------------------------------------------------

async fn get_me(Extension(caller): Extension<CallerContext>) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    Json(MeResponseDto {
        tenant_id: caller.tenant_id,
        user_id: caller.user_id,
        principal_kind: caller.principal_kind,
        roles: caller.roles,
        group_ids: caller.group_ids,
        token_id: caller.token_id,
        is_admin: caller.is_admin,
        channel: caller.channel,
    })
    .into_response()
}

async fn list_api_keys(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "keys:manage") {
        return resp;
    }
    if caller.principal_kind != ActorKind::User {
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    let rows = if caller.is_admin {
        state
            .auth_fetch_all(
                "SELECT id, tenant_id, user_id, service_account_id, name, prefix, scopes, expires_at, last_used_at, revoked_at, created_at \
                 FROM auth_api_key WHERE tenant_id = ? ORDER BY created_at DESC, id DESC",
                QueryOptions::new().bind(id_param(caller.tenant_id)),
            )
            .await
    } else {
        state
            .auth_fetch_all(
                "SELECT id, tenant_id, user_id, service_account_id, name, prefix, scopes, expires_at, last_used_at, revoked_at, created_at \
                 FROM auth_api_key WHERE tenant_id = ? AND user_id = ? ORDER BY created_at DESC, id DESC",
                QueryOptions::new()
                    .bind(id_param(caller.tenant_id))
                    .bind(id_param(caller.user_id)),
            )
            .await
    };

    let Ok(rows) = rows else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    let mut api_keys = Vec::with_capacity(rows.len());
    for row in rows {
        match row_to_api_key_meta(&row) {
            Ok(meta) => api_keys.push(meta),
            Err(resp) => return resp,
        }
    }
    Json(ListApiKeysResponseDto { api_keys }).into_response()
}

fn read_auth_ts_opt(row: &neotales_dbapi::Row, col: &str) -> Result<Option<String>, Response> {
    if let Ok(opt) = row.read::<Option<String>>(col) {
        return Ok(opt);
    }
    let micros = row
        .read::<Option<i64>>(col)
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    match micros {
        None => Ok(None),
        Some(us) => {
            let ts = Timestamp::from_unix_timestamp_nanos(i128::from(us) * 1_000)
                .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            format_rfc3339_micros(ts)
                .map(Some)
                .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))
        }
    }
}

fn read_auth_ts_req(row: &neotales_dbapi::Row, col: &str) -> Result<String, Response> {
    read_auth_ts_opt(row, col)?
        .ok_or_else(|| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))
}

fn row_to_api_key_meta(row: &neotales_dbapi::Row) -> Result<ApiKeyMetaDto, Response> {
    let scopes_json: String = row
        .read("scopes")
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let scopes: Vec<String> = serde_json::from_str(&scopes_json)
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    Ok(ApiKeyMetaDto {
        id: read_id_col(row, "id")?,
        tenant_id: read_id_col(row, "tenant_id")?,
        user_id: read_opt_id_col(row, "user_id")?,
        service_account_id: read_opt_id_col(row, "service_account_id")?,
        name: row
            .read("name")
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?,
        prefix: row
            .read("prefix")
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?,
        scopes,
        expires_at: read_auth_ts_req(row, "expires_at")?,
        last_used_at: read_auth_ts_opt(row, "last_used_at")?,
        revoked_at: read_auth_ts_opt(row, "revoked_at")?,
        created_at: read_auth_ts_req(row, "created_at")?,
    })
}

#[allow(clippy::too_many_lines)]
async fn create_api_key(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "keys:manage") {
        return resp;
    }
    if caller.principal_kind != ActorKind::User {
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    let req: CreateApiKeyRequestDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req
        .scopes
        .iter()
        .any(|s| !ALLOWED_API_KEY_SCOPES.contains(&s.as_str()))
    {
        return fail(StatusCode::BAD_REQUEST, "invalid_scope");
    }
    let target_user_id = req.user_id.unwrap_or(caller.user_id);
    if target_user_id != caller.user_id && !caller.is_admin {
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    let auth_check = Auth::new(
        &state.auth_store,
        *state.digest_key.as_bytes(),
        Policy::default(),
    );
    match auth_check
        .membership(caller.tenant_id, target_user_id)
        .await
    {
        Ok(m) if m.status == MembershipStatus::Active => {}
        Ok(_) => return fail(StatusCode::FORBIDDEN, "inactive_membership"),
        Err(err) => return map_auth_error(err),
    }
    let now = Timestamp::now_utc();
    let expires_at = match req.expires_at {
        Some(raw) => match parse_rfc3339_micros(&raw) {
            Ok(ts) => ts,
            Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_expiry"),
        },
        None => now + Duration::days(90),
    };

    let trimmed_name = req.name.trim();
    if trimmed_name.is_empty()
        || trimmed_name.len() > 128
        || trimmed_name.chars().any(char::is_control)
    {
        return fail(StatusCode::BAD_REQUEST, "invalid_input");
    }

    let Ok(keys) = ApiKeys::new(
        &state.auth_store,
        *state.digest_key.as_bytes(),
        Some(API_KEY_PREFIX),
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    let user = vaelx_auth_core::User {
        id: target_user_id,
        tenant_id: caller.tenant_id,
        email: String::new(),
    };
    let secret = match keys
        .auditing(true)
        .audit_hook(Arc::new(VaelxAuditHook::new(Arc::clone(
            &state.audit_pipeline,
        ))))
        .issue(&user, req.scopes, expires_at, now)
        .await
    {
        Ok(s) => s,
        Err(err) => return map_auth_error(err),
    };

    let (digest, _) = token_digest(state.digest_key.as_bytes(), "api_key", secret.expose());
    let mut versioned_digest = Vec::with_capacity(digest.len() + 1);
    versioned_digest.push(1);
    versioned_digest.extend_from_slice(&digest);
    let digest_param = Parameter::new(DbType::Bytes, Value::Bytes(versioned_digest.clone()))
        .expect("digest bytes parameter");
    if state
        .auth_execute(
            "UPDATE auth_api_key SET name = ? WHERE tenant_id = ? AND secret_digest = ?",
            QueryOptions::new()
                .bind(text_param(trimmed_name))
                .bind(id_param(caller.tenant_id))
                .bind(digest_param),
        )
        .await
        .is_err()
    {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    }
    let digest_param = Parameter::new(DbType::Bytes, Value::Bytes(versioned_digest))
        .expect("digest bytes parameter");
    let Ok(Some(row)) = state
        .auth_fetch_first(
            "SELECT id, tenant_id, user_id, service_account_id, name, prefix, scopes, expires_at, last_used_at, revoked_at, created_at \
             FROM auth_api_key WHERE tenant_id = ? AND secret_digest = ?",
            QueryOptions::new()
                .bind(id_param(caller.tenant_id))
                .bind(digest_param),
        )
        .await
    else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    let meta = match row_to_api_key_meta(&row) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    (
        StatusCode::CREATED,
        Json(CreateApiKeyResponseDto {
            api_key: meta,
            key: WireSecretText::new(SecretText::new(secret.expose())),
        }),
    )
        .into_response()
}

async fn delete_api_key(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(key_id): Path<Id>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "keys:manage") {
        return resp;
    }
    if caller.principal_kind != ActorKind::User {
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    let row = match state
        .auth_fetch_first(
            "SELECT user_id, service_account_id FROM auth_api_key \
             WHERE tenant_id = ? AND id = ? AND revoked_at IS NULL",
            QueryOptions::new()
                .bind(id_param(caller.tenant_id))
                .bind(id_param(key_id)),
        )
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return fail(StatusCode::NOT_FOUND, "not_found"),
        Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    };

    let owner_user_id = match read_opt_id_col(&row, "user_id") {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let owner_sa_id = match read_opt_id_col(&row, "service_account_id") {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    let is_owner =
        owner_user_id == Some(caller.user_id) && caller.principal_kind == ActorKind::User;
    if !is_owner && !caller.is_admin {
        return fail(StatusCode::NOT_FOUND, "not_found");
    }

    let now = Timestamp::now_utc();
    let audit = vaelx_auth_core::AuditEvent {
        id: Id::now_v7(),
        tenant_id: Some(caller.tenant_id),
        actor_id: Some(caller.user_id),
        action: "auth.api_key.revoked".to_owned(),
        outcome: "ok".to_owned(),
        fields: Vec::new(),
    };
    let res = match (owner_user_id, owner_sa_id) {
        (Some(uid), None) => {
            state
                .auth_store
                .revoke_api_key(uid, key_id, Some(audit), now)
                .await
        }
        _ => return fail(StatusCode::NOT_FOUND, "not_found"),
    };
    match res {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => map_auth_error(err),
    }
}

async fn list_roles(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:admin") {
        return resp;
    }
    let Ok(rows) = state
        .auth_fetch_all(
            "SELECT id, name FROM auth_role WHERE tenant_id = ? ORDER BY name ASC",
            QueryOptions::new().bind(id_param(caller.tenant_id)),
        )
        .await
    else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    let mut roles = Vec::with_capacity(rows.len());
    for row in rows {
        let Ok(id) = read_id_col(&row, "id") else {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
        };
        let Ok(name) = row.read::<String>("name") else {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
        };
        roles.push(RoleDto { id, name });
    }
    Json(ListRolesResponseDto { roles }).into_response()
}

async fn list_members(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:admin") {
        return resp;
    }
    if !caller.is_admin {
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    let Ok(member_rows) = state
        .auth_fetch_all(
            "SELECT m.id AS membership_id, m.user_id, u.email, m.status \
             FROM auth_membership m \
             JOIN auth_user u ON u.id = m.user_id AND u.tenant_id = m.tenant_id \
             WHERE m.tenant_id = ? AND u.deleted_at IS NULL \
             ORDER BY u.created_at ASC, u.id ASC",
            QueryOptions::new().bind(id_param(caller.tenant_id)),
        )
        .await
    else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };

    let Ok(role_rows) = state
        .auth_fetch_all(
            "SELECT mr.membership_id, r.name \
             FROM auth_membership_role mr \
             JOIN auth_membership m ON m.id = mr.membership_id \
             JOIN auth_role r ON r.id = mr.role_id \
             WHERE m.tenant_id = ? AND r.tenant_id = ? ORDER BY r.name ASC",
            QueryOptions::new()
                .bind(id_param(caller.tenant_id))
                .bind(id_param(caller.tenant_id)),
        )
        .await
    else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };

    let mut roles_by_membership: HashMap<Id, Vec<String>> = HashMap::new();
    for r in role_rows {
        if let (Ok(mid), Ok(name)) = (read_id_col(&r, "membership_id"), r.read::<String>("name")) {
            roles_by_membership.entry(mid).or_default().push(name);
        }
    }

    let mut members = Vec::with_capacity(member_rows.len());
    for row in member_rows {
        let Ok(membership_id) = read_id_col(&row, "membership_id") else {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
        };
        let Ok(user_id) = read_id_col(&row, "user_id") else {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
        };
        let (Ok(email), Ok(status)) = (row.read::<String>("email"), row.read::<String>("status"))
        else {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
        };
        let roles = roles_by_membership
            .remove(&membership_id)
            .unwrap_or_default();
        members.push(MemberDto {
            membership_id,
            user_id,
            email,
            status,
            roles,
        });
    }
    Json(ListMembersResponseDto { members }).into_response()
}

async fn assign_member_role(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(user_id): Path<Id>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:admin") {
        return resp;
    }
    if caller.principal_kind != ActorKind::User || !caller.is_admin {
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    let req: AssignMemberRoleRequestDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let role_name = req.role.trim();
    if role_name.is_empty() || role_name.len() > 64 {
        return fail(StatusCode::BAD_REQUEST, "invalid_role");
    }
    if role_name == "owner" && !is_role_owner(&caller) {
        if let Err(resp) = record_denied_audit(
            &state,
            &caller,
            None,
            "member_role.assign",
            Some("user"),
            Some(user_id),
            "owner_required",
        )
        .await
        {
            return resp;
        }
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }

    let auth = Auth::new(
        &state.auth_store,
        *state.digest_key.as_bytes(),
        Policy::default(),
    )
    .auditing(true);
    let membership = match auth.membership(caller.tenant_id, user_id).await {
        Ok(m) => m,
        Err(err) => return map_auth_error(err),
    };
    let Ok(Some(role_row)) = state
        .auth_fetch_first(
            "SELECT id FROM auth_role WHERE tenant_id = ? AND name = ?",
            QueryOptions::new()
                .bind(id_param(caller.tenant_id))
                .bind(text_param(role_name)),
        )
        .await
    else {
        return fail(StatusCode::NOT_FOUND, "role_not_found");
    };
    let Ok(role_id) = read_id_col(&role_row, "id") else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    match auth
        .call()
        .assign_role(membership.id, role_id, Timestamp::now_utc())
        .await
    {
        Ok(_) | Err(AuthError::Conflict) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => map_auth_error(err),
    }
}

async fn deny_with_audit(
    state: &VaultServerState,
    caller: &CallerContext,
    vault_id: Option<Id>,
    action: &str,
    target_type: Option<&str>,
    target_id: Option<Id>,
    reason: &str,
) -> Response {
    if let Err(resp) = record_denied_audit(
        state,
        caller,
        vault_id,
        action,
        target_type,
        target_id,
        reason,
    )
    .await
    {
        return resp;
    }
    fail(StatusCode::FORBIDDEN, "forbidden")
}

#[allow(clippy::too_many_lines)]
async fn remove_member_role_tx(
    state: &VaultServerState,
    tenant_id: Id,
    user_id: Id,
    role_name: &str,
) -> Result<(), Response> {
    let dialect = state.auth_dialect;
    let Ok(mut conn) = state.auth_pool.acquire_async().await else {
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"));
    };
    let Ok(mut tx) = conn.begin_async(TxOptions::default()).await else {
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"));
    };

    if dialect == SqlDialect::Postgres {
        // Serialize last-owner check per tenant under READ COMMITTED.
        let lock_key = i64::from_le_bytes(
            tenant_id.as_bytes()[..8]
                .try_into()
                .expect("8 bytes of uuid"),
        );
        let lock_param =
            Parameter::new(DbType::I64, Value::I64(lock_key)).expect("i64 lock parameter");
        if tx
            .fetch_first_async(
                "SELECT 1::bigint AS ok FROM (SELECT pg_advisory_xact_lock($1)) AS _l",
                QueryOptions::new().bind(lock_param),
            )
            .await
            .is_err()
        {
            return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"));
        }
    }

    let q_member = rewrite_sql(
        dialect,
        "SELECT id FROM auth_membership WHERE tenant_id = ? AND user_id = ?",
    );
    let Ok(Some(m_row)) = tx
        .fetch_first_async(
            &q_member,
            QueryOptions::new()
                .bind(id_param(tenant_id))
                .bind(id_param(user_id)),
        )
        .await
    else {
        return Err(fail(StatusCode::NOT_FOUND, "not_found"));
    };
    let membership_id = read_id_col(&m_row, "id")
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;

    let q_role = rewrite_sql(
        dialect,
        "SELECT id FROM auth_role WHERE tenant_id = ? AND name = ?",
    );
    let Ok(Some(r_row)) = tx
        .fetch_first_async(
            &q_role,
            QueryOptions::new()
                .bind(id_param(tenant_id))
                .bind(text_param(role_name)),
        )
        .await
    else {
        return Err(fail(StatusCode::NOT_FOUND, "role_not_found"));
    };
    let role_id = read_id_col(&r_row, "id")
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;

    if role_name == "owner" {
        let q_cnt = rewrite_sql(
            dialect,
            "SELECT COUNT(*) AS n FROM auth_membership_role mr \
             JOIN auth_membership m ON m.id = mr.membership_id \
             JOIN auth_user u ON u.id = m.user_id AND u.tenant_id = m.tenant_id \
             WHERE m.tenant_id = ? AND mr.role_id = ? AND mr.membership_id <> ? \
               AND m.status = 'active' AND u.deleted_at IS NULL AND u.status = 'active'",
        );
        let Ok(Some(cnt_row)) = tx
            .fetch_first_async(
                &q_cnt,
                QueryOptions::new()
                    .bind(id_param(tenant_id))
                    .bind(id_param(role_id))
                    .bind(id_param(membership_id)),
            )
            .await
        else {
            return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"));
        };
        if cnt_row.read::<i64>("n").unwrap_or(0) <= 0 {
            return Err(fail(StatusCode::CONFLICT, "cannot_remove_last_owner"));
        }
    }

    let q_del = rewrite_sql(
        dialect,
        "DELETE FROM auth_membership_role WHERE membership_id = ? AND role_id = ?",
    );
    let Ok(affected) = tx
        .execute_async(
            &q_del,
            QueryOptions::new()
                .bind(id_param(membership_id))
                .bind(id_param(role_id)),
        )
        .await
    else {
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"));
    };
    if affected == 0 {
        return Err(fail(StatusCode::NOT_FOUND, "not_found"));
    }
    if tx.commit_async().await.is_err() {
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"));
    }
    Ok(())
}

async fn remove_member_role(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((user_id, role_name)): Path<(Id, String)>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:admin") {
        return resp;
    }
    if caller.principal_kind != ActorKind::User || !caller.is_admin {
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    if role_name == "owner" && !is_role_owner(&caller) {
        return deny_with_audit(
            &state,
            &caller,
            None,
            "member_role.remove",
            Some("user"),
            Some(user_id),
            "owner_required",
        )
        .await;
    }
    if let Err(resp) = remove_member_role_tx(&state, caller.tenant_id, user_id, &role_name).await {
        return resp;
    }
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    if let Err(err) = state
        .vault_store
        .append_audit(make_audit_input(
            &caller,
            None,
            "member_role.remove",
            Some("user"),
            Some(user_id),
            AuditOutcome::Ok,
            None,
            now,
        ))
        .await
    {
        return map_store_error(err);
    }
    StatusCode::NO_CONTENT.into_response()
}

// ---------------------------------------------------------------------------
// System Lock / Unlock Endpoints
// ---------------------------------------------------------------------------

async fn get_system_status(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    Json(state.system_status().await).into_response()
}

async fn post_system_unlock(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:admin") {
        return resp;
    }
    if !caller.is_admin {
        if let Err(resp) = record_denied_audit(
            &state,
            &caller,
            None,
            "system.unlock",
            Some("server_kek"),
            None,
            "admin_required",
        )
        .await
        {
            return resp;
        }
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }

    let req: UnlockRequestDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let kek_id = req.kek_id.unwrap_or_else(|| DEFAULT_KEK_ID.to_owned());

    let candidate = match (req.kek_hex, req.passphrase) {
        (Some(hex_key), None) => {
            let Some(k) = decode_key_hex(hex_key.as_secret().as_str()) else {
                return fail(StatusCode::BAD_REQUEST, "invalid_kek_hex");
            };
            k
        }
        (None, Some(pass)) => {
            match VaultServerState::derive_kek_from_passphrase(
                caller.tenant_id,
                &kek_id,
                pass.into_inner(),
            )
            .await
            {
                Ok(k) => k,
                Err(UnlockError::InvalidInput) => {
                    return fail(StatusCode::BAD_REQUEST, "invalid_passphrase");
                }
                Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            }
        }
        _ => return fail(StatusCode::BAD_REQUEST, "provide_kek_hex_or_passphrase"),
    };

    match state.unlock(kek_id, candidate, &caller).await {
        Ok(()) => Json(state.system_status().await).into_response(),
        Err(UnlockError::InvalidInput) => fail(StatusCode::BAD_REQUEST, "invalid_kek_id"),
        Err(UnlockError::InvalidKey) => fail(StatusCode::FORBIDDEN, "invalid_unlock_key"),
        Err(UnlockError::Internal) => fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    }
}

async fn post_system_lock(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:admin") {
        return resp;
    }
    if !caller.is_admin {
        if let Err(resp) = record_denied_audit(
            &state,
            &caller,
            None,
            "system.lock",
            Some("server_kek"),
            None,
            "admin_required",
        )
        .await
        {
            return resp;
        }
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    if let Err(err) = state.lock(&caller).await {
        return map_store_error(err);
    }
    Json(state.system_status().await).into_response()
}

// ---------------------------------------------------------------------------
// Vault & Folder Endpoints
// ---------------------------------------------------------------------------

fn vault_to_dto(v: &Vault) -> Result<VaultDto, Response> {
    Ok(VaultDto {
        id: v.id,
        tenant_id: v.tenant_id,
        vault_kind: v.vault_kind,
        owner_kind: v.owner_kind,
        owner_id: v.owner_id,
        slug: v.slug.as_str().to_owned(),
        name: v.name.clone(),
        description: v.description.clone(),
        encryption_mode: v.encryption_mode,
        current_dek_id: v.current_dek_id,
        current_dek_epoch: v.current_dek_epoch,
        outer_dek_id: v.outer_dek_id,
        outer_dek_epoch: v.outer_dek_epoch,
        rekey_required: v.rekey_required,
        sync_seq: v.sync_seq,
        min_sync_seq: v.min_sync_seq,
        created_at: fmt_ts(v.created_at)?,
        updated_at: fmt_ts(v.updated_at)?,
        row_version: v.row_version,
    })
}

#[allow(clippy::too_many_arguments)]
fn make_server_kek_slot(
    tenant_id: Id,
    vault_id: Id,
    slot_layer: SlotLayer,
    dek_id: Id,
    dek_epoch: u32,
    dek: &KeyBytes,
    kek_id: &str,
    server_kek: &KeyBytes,
    now: Timestamp,
) -> Result<VaultKeySlot, Response> {
    let slot_id = Id::now_v7();
    let body = PayloadCodec::encode(&Payload::WrappedDek(vaelguard_core::WrappedDekBody {
        dek: KeyBytes::new(*dek.expose()),
    }))
    .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let ext = HeaderExt {
        kek_id: Some(kek_id.to_owned()),
        dek_id: Some(dek_id),
        dek_epoch: Some(dek_epoch),
        slot_id: Some(slot_id),
        ..HeaderExt::default()
    };
    let aad = ContextAad::key_slot(
        tenant_id,
        vault_id,
        slot_layer,
        slot_id,
        dek_id,
        dek_epoch,
        PrincipalKind::ServerKek,
        tenant_id,
        None,
    )
    .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let wrapped = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(server_kek),
        &ext,
        &aad,
        body.expose(),
    )
    .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;

    Ok(VaultKeySlot {
        id: slot_id,
        tenant_id,
        vault_id,
        slot_layer,
        dek_id,
        dek_epoch,
        principal_kind: PrincipalKind::ServerKek,
        principal_id: tenant_id,
        recipient_key_id: None,
        wrapped_dek: wrapped,
        status: KeyStatus::Active,
        expires_at: None,
        created_at: now,
        updated_at: now,
        revoked_at: None,
        row_version: 1,
    })
}

async fn unwrap_vault_server_key_with_id(
    state: &VaultServerState,
    vault: &Vault,
    server_kek: &KeyBytes,
    slot_layer: SlotLayer,
    target_epoch: u32,
) -> Result<(Id, KeyBytes), Response> {
    let slots = state
        .vault_store
        .list_key_slots(vault.tenant_id, vault.id)
        .await
        .map_err(map_store_error)?;
    let slot = slots
        .into_iter()
        .find(|s| {
            s.slot_layer == slot_layer
                && s.principal_kind == PrincipalKind::ServerKek
                && s.dek_epoch == target_epoch
                && s.status != KeyStatus::Revoked
        })
        .ok_or_else(|| fail(StatusCode::INTERNAL_SERVER_ERROR, "missing_server_slot"))?;
    let aad = ContextAad::key_slot(
        slot.tenant_id,
        slot.vault_id,
        slot.slot_layer,
        slot.id,
        slot.dek_id,
        slot.dek_epoch,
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
        &slot.wrapped_dek,
    )
    .map_err(|_| fail(StatusCode::FORBIDDEN, "unlock_key_mismatch"))?;
    match PayloadCodec::decode(pt.expose()) {
        Ok(Payload::WrappedDek(w)) => Ok((slot.dek_id, w.dek)),
        _ => Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_key_slot")),
    }
}

async fn unwrap_vault_server_key(
    state: &VaultServerState,
    vault: &Vault,
    server_kek: &KeyBytes,
    slot_layer: SlotLayer,
    target_epoch: u32,
) -> Result<KeyBytes, Response> {
    unwrap_vault_server_key_with_id(state, vault, server_kek, slot_layer, target_epoch)
        .await
        .map(|(_, key)| key)
}

fn random_32() -> Result<KeyBytes, Response> {
    let mut raw = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *raw)
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "rng_failure"))?;
    Ok(KeyBytes::from_zeroizing(raw))
}

async fn list_vaults(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    if let Err(resp) = state.require_unlocked_kek().await {
        return resp;
    }
    let vaults = match state.vault_store.list_vaults(caller.tenant_id).await {
        Ok(v) => v,
        Err(err) => return map_store_error(err),
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };

    let mut out = Vec::new();
    for vault in vaults {
        let Ok((allowed, denied)) = state
            .vault_store
            .evaluate_effective_grants(&EvalGrantRequest {
                tenant_id: caller.tenant_id,
                vault_id: vault.id,
                folder_id: None,
                secret_id: None,
                principal_kind: caller.principal_kind,
                principal_id: caller.user_id,
                group_ids: caller.group_ids.clone(),
                now,
            })
            .await
        else {
            continue;
        };
        if denied.contains(&VaultCapability::ReadMeta) {
            continue;
        }
        if caller.is_admin
            || is_vault_owner(&vault, &caller)
            || allowed.contains(&VaultCapability::ReadMeta)
        {
            match vault_to_dto(&vault) {
                Ok(dto) => out.push(dto),
                Err(r) => return r,
            }
        }
    }
    Json(ListVaultsResponseDto { vaults: out }).into_response()
}

#[allow(clippy::too_many_lines)]
async fn create_vault(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    let (kek_id, server_kek) = match state.require_unlocked_kek().await {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let req: CreateVaultRequestDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let Ok(slug) = VaultSlug::parse(&req.slug) else {
        return fail(StatusCode::BAD_REQUEST, "invalid_slug");
    };
    let trimmed_name = req.name.trim();
    if trimmed_name.is_empty() || trimmed_name.len() > 128 {
        return fail(StatusCode::BAD_REQUEST, "invalid_name");
    }
    if req.description.as_deref().is_some_and(|d| d.len() > 512) {
        return fail(StatusCode::BAD_REQUEST, "invalid_description");
    }

    let owner_kind = req.owner_kind.unwrap_or(if caller.is_admin {
        VaultOwnerKind::Tenant
    } else {
        match caller.principal_kind {
            ActorKind::ServiceAccount => VaultOwnerKind::ServiceAccount,
            _ => VaultOwnerKind::User,
        }
    });
    let (owner_kind, owner_id, default_vault_kind) = match owner_kind {
        VaultOwnerKind::Tenant => {
            if !caller.is_admin {
                if let Err(resp) = record_denied_audit(
                    &state,
                    &caller,
                    None,
                    "vault.create",
                    Some("vault"),
                    None,
                    "admin_required_for_tenant_vault",
                )
                .await
                {
                    return resp;
                }
                return fail(StatusCode::FORBIDDEN, "forbidden");
            }
            (VaultOwnerKind::Tenant, caller.tenant_id, VaultKind::Shared)
        }
        VaultOwnerKind::User => (VaultOwnerKind::User, caller.user_id, VaultKind::Personal),
        VaultOwnerKind::ServiceAccount => {
            if caller.principal_kind == ActorKind::ServiceAccount || caller.is_admin {
                (
                    VaultOwnerKind::ServiceAccount,
                    caller.user_id,
                    VaultKind::Service,
                )
            } else {
                return fail(StatusCode::FORBIDDEN, "forbidden");
            }
        }
    };
    let vault_kind = req.vault_kind.unwrap_or(default_vault_kind);
    let encryption_mode = req.encryption_mode.unwrap_or(EncryptionMode::ServerSealed);
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let vault_id = req.id.unwrap_or_else(Id::now_v7);
    if !validate_uuid_v7(vault_id) {
        return fail(StatusCode::BAD_REQUEST, "invalid_vault_id");
    }

    let (dek_id, outer_dek_id, outer_dek_epoch, slots) = match encryption_mode {
        EncryptionMode::ServerSealed => {
            let dek_id = Id::now_v7();
            let dek = match random_32() {
                Ok(k) => k,
                Err(r) => return r,
            };
            let slot = match make_server_kek_slot(
                caller.tenant_id,
                vault_id,
                SlotLayer::VaultDek,
                dek_id,
                1,
                &dek,
                &kek_id,
                &server_kek,
                now,
            ) {
                Ok(s) => s,
                Err(r) => return r,
            };
            (dek_id, None, None, vec![slot])
        }
        EncryptionMode::ClientE2eeDouble => {
            let Some(dek_id) = req.dek_id else {
                return fail(StatusCode::BAD_REQUEST, "missing_client_dek_id");
            };
            if !validate_uuid_v7(dek_id) {
                return fail(StatusCode::BAD_REQUEST, "invalid_dek_id");
            }
            if req.initial_slots.is_empty() {
                return fail(StatusCode::BAD_REQUEST, "missing_initial_slots");
            }
            let mut slots = Vec::with_capacity(req.initial_slots.len() + 1);
            for s in req.initial_slots {
                let slot_id = s.id.unwrap_or_else(Id::now_v7);
                if !validate_uuid_v7(slot_id) || s.wrapped_dek.0.len() < 62 {
                    return fail(StatusCode::BAD_REQUEST, "invalid_key_slot");
                }
                let valid_principal = match s.principal_kind {
                    PrincipalKind::User
                    | PrincipalKind::ServiceAccount
                    | PrincipalKind::OrgEscrow => s.recipient_key_id.is_some(),
                    PrincipalKind::Recovery => s.recipient_key_id.is_none(),
                    PrincipalKind::ServerKek | PrincipalKind::LocalMk => false,
                };
                if !valid_principal {
                    return fail(StatusCode::BAD_REQUEST, "invalid_key_slot");
                }
                slots.push(VaultKeySlot {
                    id: slot_id,
                    tenant_id: caller.tenant_id,
                    vault_id,
                    slot_layer: SlotLayer::VaultDek,
                    dek_id,
                    dek_epoch: 1,
                    principal_kind: s.principal_kind,
                    principal_id: s.principal_id,
                    recipient_key_id: s.recipient_key_id,
                    wrapped_dek: s.wrapped_dek.0,
                    status: KeyStatus::Active,
                    expires_at: None,
                    created_at: now,
                    updated_at: now,
                    revoked_at: None,
                    row_version: 1,
                });
            }
            let outer_id = Id::now_v7();
            let outer_dek = match random_32() {
                Ok(k) => k,
                Err(r) => return r,
            };
            let outer_slot = match make_server_kek_slot(
                caller.tenant_id,
                vault_id,
                SlotLayer::OuterServerDek,
                outer_id,
                1,
                &outer_dek,
                &kek_id,
                &server_kek,
                now,
            ) {
                Ok(s) => s,
                Err(r) => return r,
            };
            slots.push(outer_slot);
            (dek_id, Some(outer_id), Some(1), slots)
        }
    };

    let vault = Vault {
        id: vault_id,
        tenant_id: caller.tenant_id,
        vault_kind,
        owner_kind,
        owner_id,
        slug,
        name: trimmed_name.to_owned(),
        description: req.description,
        encryption_mode,
        current_dek_id: dek_id,
        current_dek_epoch: 1,
        outer_dek_id,
        outer_dek_epoch,
        rekey_required: false,
        sync_seq: 0,
        min_sync_seq: 0,
        created_by_kind: caller.principal_kind,
        created_by_id: Some(caller.user_id),
        created_at: now,
        updated_at: now,
        deleted_at: None,
        row_version: 1,
    };

    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "vault.create",
        Some("vault"),
        Some(vault_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    if let Err(err) = state
        .vault_store
        .create_vault(&vault, &slots, Some(audit))
        .await
    {
        return map_store_error(err);
    }

    match vault_to_dto(&vault) {
        Ok(dto) => (StatusCode::CREATED, Json(dto)).into_response(),
        Err(r) => r,
    }
}

async fn delete_vault(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:delete") {
        return resp;
    }
    if let Err(resp) = state.require_unlocked_kek().await {
        return resp;
    }
    let Ok(query_ver) = parse_row_version_query(raw_query.as_deref().unwrap_or("")) else {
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
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        None,
        None,
        VaultCapability::Delete,
        "vault.delete",
    )
    .await
    {
        return resp;
    }
    let expected_row_version =
        match resolve_expected_row_version(&headers, query_ver, &body, vault.row_version) {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "vault.delete",
        Some("vault"),
        Some(vault_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .trash_vault(
            caller.tenant_id,
            vault_id,
            expected_row_version,
            now,
            Some(audit),
        )
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => map_store_error(err),
    }
}

async fn list_folders(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    let (_kek_id, server_kek) = match state.require_unlocked_kek().await {
        Ok(k) => k,
        Err(resp) => return resp,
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
    if let Err(resp) = pre_authorize_vault_or_scoped(
        &state,
        &caller,
        &vault,
        VaultCapability::ReadMeta,
        "folder.list",
    )
    .await
    {
        return resp;
    }

    let folders = match state
        .vault_store
        .list_folders(caller.tenant_id, vault_id, false)
        .await
    {
        Ok(f) => f,
        Err(err) => return map_store_error(err),
    };

    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let mut key_cache: HashMap<(SlotLayer, u32), (Id, KeyBytes)> = HashMap::new();
    let mut out = Vec::with_capacity(folders.len());
    for folder in folders {
        match has_effective_capability(
            &state,
            &caller,
            &vault,
            Some(folder.id),
            None,
            VaultCapability::ReadMeta,
            now,
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => continue,
            Err(r) => return r,
        }
        match folder_to_dto(&state, &vault, &folder, &server_kek, &mut key_cache).await {
            Ok(dto) => out.push(dto),
            Err(r) => return r,
        }
    }
    Json(ListFoldersResponseDto { folders: out }).into_response()
}

async fn get_cached_key_with_id(
    state: &VaultServerState,
    vault: &Vault,
    server_kek: &KeyBytes,
    cache: &mut HashMap<(SlotLayer, u32), (Id, KeyBytes)>,
    layer: SlotLayer,
    epoch: u32,
) -> Result<(Id, KeyBytes), Response> {
    if let Some((dek_id, k)) = cache.get(&(layer, epoch)) {
        return Ok((*dek_id, KeyBytes::new(*k.expose())));
    }
    let (dek_id, key) =
        unwrap_vault_server_key_with_id(state, vault, server_kek, layer, epoch).await?;
    cache.insert((layer, epoch), (dek_id, KeyBytes::new(*key.expose())));
    Ok((dek_id, key))
}

async fn get_cached_key(
    state: &VaultServerState,
    vault: &Vault,
    server_kek: &KeyBytes,
    cache: &mut HashMap<(SlotLayer, u32), (Id, KeyBytes)>,
    layer: SlotLayer,
    epoch: u32,
) -> Result<KeyBytes, Response> {
    get_cached_key_with_id(state, vault, server_kek, cache, layer, epoch)
        .await
        .map(|(_, key)| key)
}

async fn folder_to_dto(
    state: &VaultServerState,
    vault: &Vault,
    folder: &VaultFolder,
    server_kek: &KeyBytes,
    key_cache: &mut HashMap<(SlotLayer, u32), (Id, KeyBytes)>,
) -> Result<FolderDto, Response> {
    match vault.encryption_mode {
        EncryptionMode::ServerSealed => {
            let dek = get_cached_key(
                state,
                vault,
                server_kek,
                key_cache,
                SlotLayer::VaultDek,
                folder.dek_epoch,
            )
            .await?;
            let aad = ContextAad::folder_label(
                folder.tenant_id,
                folder.vault_id,
                folder.id,
                folder.dek_epoch,
                folder.row_version,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            let (_hdr, pt) = VgEnvelope::open(
                KeyMaterial::Symmetric(&dek),
                KeyKind::SymmetricKey,
                &OpenLimits::standard(),
                &aad,
                &folder.label_cipher,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_folder"))?;
            let Ok(Payload::FolderLabel(label)) = PayloadCodec::decode(pt.expose()) else {
                return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_folder"));
            };
            Ok(FolderDto {
                id: folder.id,
                vault_id: folder.vault_id,
                parent_id: folder.parent_id,
                name: Some(label.name.as_str().to_owned()),
                icon: (!label.icon.is_empty()).then(|| label.icon.as_str().to_owned()),
                notes: (!label.notes.is_empty()).then(|| label.notes.as_str().to_owned()),
                label_cipher: None,
                dek_epoch: folder.dek_epoch,
                created_at: fmt_ts(folder.created_at)?,
                updated_at: fmt_ts(folder.updated_at)?,
                deleted_at: folder.deleted_at.map(fmt_ts).transpose()?,
                row_version: folder.row_version,
            })
        }
        EncryptionMode::ClientE2eeDouble => {
            let outer_epoch = folder
                .outer_dek_epoch
                .ok_or_else(|| fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_folder"))?;
            let outer_dek = get_cached_key(
                state,
                vault,
                server_kek,
                key_cache,
                SlotLayer::OuterServerDek,
                outer_epoch,
            )
            .await?;
            let outer_aad = ContextAad::outer_folder_label(
                folder.tenant_id,
                folder.vault_id,
                folder.id,
                outer_epoch,
                folder.dek_epoch,
                folder.row_version,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            let (_hdr, inner) = VgEnvelope::open(
                KeyMaterial::Symmetric(&outer_dek),
                KeyKind::SymmetricKey,
                &OpenLimits::standard(),
                &outer_aad,
                &folder.label_cipher,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_folder"))?;
            Ok(FolderDto {
                id: folder.id,
                vault_id: folder.vault_id,
                parent_id: folder.parent_id,
                name: None,
                icon: folder.icon_id.clone(),
                notes: None,
                label_cipher: Some(Base64Bytes(inner.expose().to_vec())),
                dek_epoch: folder.dek_epoch,
                created_at: fmt_ts(folder.created_at)?,
                updated_at: fmt_ts(folder.updated_at)?,
                deleted_at: folder.deleted_at.map(fmt_ts).transpose()?,
                row_version: folder.row_version,
            })
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn create_folder(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    let (_kek_id, server_kek) = match state.require_unlocked_kek().await {
        Ok(k) => k,
        Err(resp) => return resp,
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
    if let Err(resp) = pre_authorize_vault_or_scoped(
        &state,
        &caller,
        &vault,
        VaultCapability::Write,
        "folder.create",
    )
    .await
    {
        return resp;
    }
    let req: CreateFolderRequestDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        req.parent_id,
        None,
        VaultCapability::Write,
        "folder.create",
    )
    .await
    {
        return resp;
    }

    let folder_id = req.id.unwrap_or_else(Id::now_v7);
    if !validate_uuid_v7(folder_id) {
        return fail(StatusCode::BAD_REQUEST, "invalid_folder_id");
    }
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let dek_epoch = req.dek_epoch.unwrap_or(vault.current_dek_epoch);

    let (label_cipher, outer_dek_epoch) = match vault.encryption_mode {
        EncryptionMode::ServerSealed => {
            let Some(name) = req.name.as_deref() else {
                return fail(StatusCode::BAD_REQUEST, "missing_folder_name");
            };
            let Ok(encoded) = PayloadCodec::encode(&Payload::FolderLabel(FolderLabelBody {
                name: SecretText::new(name),
                icon: SecretText::new(req.icon.as_deref().unwrap_or("")),
                notes: SecretText::new(req.notes.as_deref().unwrap_or("")),
            })) else {
                return fail(StatusCode::BAD_REQUEST, "invalid_folder_label");
            };
            let dek = match unwrap_vault_server_key(
                &state,
                &vault,
                &server_kek,
                SlotLayer::VaultDek,
                dek_epoch,
            )
            .await
            {
                Ok(k) => k,
                Err(r) => return r,
            };
            let Ok(aad) =
                ContextAad::folder_label(caller.tenant_id, vault.id, folder_id, dek_epoch, 1)
            else {
                return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
            };
            let Ok(sealed) = VgEnvelope::seal(
                &SealConfig::symmetric_default(),
                KeyMaterial::Symmetric(&dek),
                &HeaderExt::default(),
                &aad,
                encoded.expose(),
            ) else {
                return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
            };
            (sealed, None)
        }
        EncryptionMode::ClientE2eeDouble => {
            if req.name.is_some() || req.icon.is_some() || req.notes.is_some() {
                return fail(
                    StatusCode::BAD_REQUEST,
                    "plaintext_forbidden_in_client_e2ee_double",
                );
            }
            let Some(inner) = req.inner_label_cipher else {
                return fail(StatusCode::BAD_REQUEST, "missing_inner_label_cipher");
            };
            let outer_epoch = vault.outer_dek_epoch.unwrap_or(1);
            let outer_id = vault.outer_dek_id;
            let outer_dek = match unwrap_vault_server_key(
                &state,
                &vault,
                &server_kek,
                SlotLayer::OuterServerDek,
                outer_epoch,
            )
            .await
            {
                Ok(k) => k,
                Err(r) => return r,
            };
            let Ok(outer_aad) = ContextAad::outer_folder_label(
                caller.tenant_id,
                vault.id,
                folder_id,
                outer_epoch,
                dek_epoch,
                1,
            ) else {
                return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
            };
            let outer_ext = HeaderExt {
                dek_id: outer_id,
                dek_epoch: Some(outer_epoch),
                ..HeaderExt::default()
            };
            let Ok(wrapped) = VgEnvelope::seal_outer_envelope(
                &SealConfig::outer_default(),
                &outer_dek,
                &outer_ext,
                &outer_aad,
                &inner.0,
            ) else {
                return fail(StatusCode::BAD_REQUEST, "invalid_inner_envelope");
            };
            (wrapped, Some(outer_epoch))
        }
    };

    let folder = VaultFolder {
        id: folder_id,
        tenant_id: caller.tenant_id,
        vault_id: vault.id,
        parent_id: req.parent_id,
        icon_id: None,
        label_cipher,
        dek_epoch,
        outer_dek_epoch,
        created_at: now,
        updated_at: now,
        deleted_at: None,
        row_version: 1,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault.id),
        "folder.create",
        Some("folder"),
        Some(folder_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    if let Err(err) = state.vault_store.create_folder(&folder, Some(audit)).await {
        return map_store_error(err);
    }

    let mut cache = HashMap::new();
    match folder_to_dto(&state, &vault, &folder, &server_kek, &mut cache).await {
        Ok(dto) => (StatusCode::CREATED, Json(dto)).into_response(),
        Err(r) => r,
    }
}

fn resolve_folder_icon_patch(
    req_icon: Option<String>,
    existing_icon: Option<String>,
) -> Result<Option<String>, Response> {
    let final_icon = req_icon.or(existing_icon);
    if let Some(ref ic) = final_icon
        && !ic.is_empty()
        && validate_icon_id(ic).is_err()
    {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_icon"));
    }
    Ok(final_icon.filter(|s| !s.is_empty()))
}

async fn authorize_folder_subtree_write(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    root_folder_id: Id,
    subtree_folder_ids: &HashSet<Id>,
    subtree_items: &[(Option<Id>, Id)],
) -> Result<(), Response> {
    let mut folder_ids: Vec<Id> = subtree_folder_ids
        .iter()
        .copied()
        .filter(|&fid| fid != root_folder_id)
        .collect();
    folder_ids.sort_unstable();
    for fid in folder_ids {
        authorize_vault(
            state,
            caller,
            vault,
            Some(fid),
            None,
            VaultCapability::Write,
            "folder.update",
        )
        .await?;
    }
    let mut items = subtree_items.to_vec();
    items.sort_unstable_by_key(|(_, sid)| *sid);
    for (item_folder_id, secret_id) in items {
        authorize_vault(
            state,
            caller,
            vault,
            item_folder_id,
            Some(secret_id),
            VaultCapability::Write,
            "folder.update",
        )
        .await?;
    }
    Ok(())
}

fn resolve_unique_cascade_path(
    ancestors: &[&str],
    title: &str,
    taken: &HashSet<String>,
) -> Result<VaultPath, Response> {
    let base_path = derive_canonical_path(ancestors, title)
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_path"))?;
    if !taken.contains(base_path.as_str()) {
        return Ok(base_path);
    }
    let base_slug =
        slugify_segment(title).map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_path"))?;
    let prefix = if ancestors.is_empty() {
        String::new()
    } else {
        let mut p = Vec::with_capacity(ancestors.len());
        for a in ancestors {
            p.push(
                slugify_segment(a)
                    .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_folder_name"))?,
            );
        }
        format!("{}/", p.join("/"))
    };

    let build_candidate = |suffix: &str| -> Result<Option<VaultPath>, Response> {
        let max_seg_bytes = 128usize.saturating_sub(suffix.len());
        let mut end = base_slug.len().min(max_seg_bytes);
        while end > 0 && !base_slug.is_char_boundary(end) {
            end -= 1;
        }
        let stem = base_slug[..end].trim_end_matches(['-', '.']);
        if stem.is_empty() {
            return Ok(None);
        }
        let seg = format!("{stem}{suffix}");
        let full = format!("{prefix}{seg}");
        if full.len() > vaelguard_core::MAX_VAULT_PATH_BYTES {
            return Ok(None);
        }
        VaultPath::parse(&full)
            .map(Some)
            .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_path"))
    };

    for n in 2..=1000u32 {
        let suffix = format!("-{n}");
        if let Some(cand) = build_candidate(&suffix)?
            && !taken.contains(cand.as_str())
        {
            return Ok(cand);
        }
    }
    for _ in 0..8 {
        let u_str = Id::now_v7().simple().to_string();
        let suffix = format!("-{}", &u_str[..8]);
        if let Some(cand) = build_candidate(&suffix)?
            && !taken.contains(cand.as_str())
        {
            return Ok(cand);
        }
    }
    Err(fail(StatusCode::CONFLICT, "conflict"))
}

#[allow(clippy::too_many_lines)]
async fn update_folder(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((vault_id, folder_id)): Path<(Id, Id)>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    let (_kek_id, server_kek) = match state.require_unlocked_kek().await {
        Ok(k) => k,
        Err(resp) => return resp,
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
        VaultCapability::Write,
        "folder.update",
    )
    .await
    {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let existing = match state
        .vault_store
        .get_folder(caller.tenant_id, vault_id, folder_id)
        .await
    {
        Ok(f) => f,
        Err(StoreError::NotFound) if !pre.has_vault_level => {
            return fail(StatusCode::FORBIDDEN, "forbidden");
        }
        Err(err) => return map_store_error(err),
    };
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        Some(folder_id),
        None,
        VaultCapability::Write,
        "folder.update",
    )
    .await
    {
        return resp;
    }

    let req: UpdateFolderRequestDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let expected_folder_row_version = req.expected_row_version;
    if existing.deleted_at.is_some() || expected_folder_row_version != existing.row_version {
        return fail(StatusCode::CONFLICT, "conflict");
    }
    let new_parent_id = match req.parent_id {
        ParentIdPatch::Keep => existing.parent_id,
        ParentIdPatch::Set(p) => p,
    };
    if new_parent_id != existing.parent_id
        && let Err(resp) = authorize_vault(
            &state,
            &caller,
            &vault,
            new_parent_id,
            None,
            VaultCapability::Write,
            "folder.move",
        )
        .await
    {
        return resp;
    }

    let Some(next_folder_row_ver) = existing.row_version.checked_add(1) else {
        return fail(StatusCode::CONFLICT, "version_overflow");
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let mut key_cache: HashMap<(SlotLayer, u32), (Id, KeyBytes)> = HashMap::new();

    let cascade_req = match vault.encryption_mode {
        EncryptionMode::ServerSealed => {
            if req.inner_label_cipher.is_some() || !req.descendant_items.is_empty() {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
            let existing_dto =
                match folder_to_dto(&state, &vault, &existing, &server_kek, &mut key_cache).await {
                    Ok(d) => d,
                    Err(r) => return r,
                };
            let final_name = req
                .name
                .unwrap_or_else(|| existing_dto.name.unwrap_or_default());
            if slugify_segment(&final_name).is_err() {
                return fail(StatusCode::BAD_REQUEST, "invalid_folder_name");
            }
            let final_icon_opt = match resolve_folder_icon_patch(req.icon, existing_dto.icon) {
                Ok(ic) => ic,
                Err(r) => return r,
            };
            let final_notes = req.notes.or(existing_dto.notes).unwrap_or_default();

            let folders = match state
                .vault_store
                .list_folders(caller.tenant_id, vault_id, true)
                .await
            {
                Ok(f) => f,
                Err(err) => return map_store_error(err),
            };
            let folder_map: HashMap<Id, VaultFolder> =
                folders.into_iter().map(|f| (f.id, f)).collect();

            // Collect and validate ancestor chain above `new_parent_id`.
            let mut parent_names = Vec::new();
            let mut visited_ancestors = HashSet::from([folder_id]);
            let mut cur_parent = new_parent_id;
            while let Some(pid) = cur_parent {
                if parent_names.len() >= MAX_FOLDER_DEPTH || !visited_ancestors.insert(pid) {
                    return fail(StatusCode::CONFLICT, "conflict");
                }
                let Some(pf) = folder_map.get(&pid) else {
                    return fail(StatusCode::CONFLICT, "conflict");
                };
                if pf.deleted_at.is_some() {
                    return fail(StatusCode::CONFLICT, "conflict");
                }
                let dto = match folder_to_dto(&state, &vault, pf, &server_kek, &mut key_cache).await
                {
                    Ok(d) => d,
                    Err(r) => return r,
                };
                let Some(pname) = dto.name.filter(|n| !n.trim().is_empty()) else {
                    return fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_folder");
                };
                parent_names.push(pname);
                cur_parent = pf.parent_id;
            }
            parent_names.reverse();

            // Collect subtree folders rooted at `folder_id` and validate MAX_FOLDER_DEPTH = 8.
            let mut children_map: HashMap<Option<Id>, Vec<Id>> = HashMap::new();
            for f in folder_map.values() {
                children_map.entry(f.parent_id).or_default().push(f.id);
            }
            let mut folder_ancestors: HashMap<Id, Vec<String>> = HashMap::new();
            let mut root_names = parent_names;
            root_names.push(final_name.clone());
            if root_names.len() > MAX_FOLDER_DEPTH {
                return fail(StatusCode::CONFLICT, "conflict");
            }
            folder_ancestors.insert(folder_id, root_names.clone());

            let mut stack = vec![(folder_id, root_names)];
            while let Some((fid, anc)) = stack.pop() {
                if let Some(children) = children_map.get(&Some(fid)) {
                    for &cid in children {
                        if anc.len() >= MAX_FOLDER_DEPTH || folder_ancestors.contains_key(&cid) {
                            return fail(StatusCode::CONFLICT, "conflict");
                        }
                        let Some(cf) = folder_map.get(&cid) else {
                            return fail(StatusCode::CONFLICT, "conflict");
                        };
                        let dto =
                            match folder_to_dto(&state, &vault, cf, &server_kek, &mut key_cache)
                                .await
                            {
                                Ok(d) => d,
                                Err(r) => return r,
                            };
                        let Some(cname) = dto.name.filter(|n| !n.trim().is_empty()) else {
                            return fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_folder");
                        };
                        let mut child_anc = anc.clone();
                        child_anc.push(cname);
                        folder_ancestors.insert(cid, child_anc.clone());
                        stack.push((cid, child_anc));
                    }
                }
            }

            let folder_dek = match get_cached_key(
                &state,
                &vault,
                &server_kek,
                &mut key_cache,
                SlotLayer::VaultDek,
                existing.dek_epoch,
            )
            .await
            {
                Ok(k) => k,
                Err(r) => return r,
            };
            let Ok(encoded_label) = PayloadCodec::encode(&Payload::FolderLabel(FolderLabelBody {
                name: SecretText::new(&final_name),
                icon: SecretText::new(final_icon_opt.as_deref().unwrap_or("")),
                notes: SecretText::new(&final_notes),
            })) else {
                return fail(StatusCode::BAD_REQUEST, "invalid_folder_label");
            };
            let Ok(label_aad) = ContextAad::folder_label(
                existing.tenant_id,
                existing.vault_id,
                existing.id,
                existing.dek_epoch,
                next_folder_row_ver,
            ) else {
                return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
            };
            let Ok(new_label_cipher) = VgEnvelope::seal(
                &SealConfig::symmetric_default(),
                KeyMaterial::Symmetric(&folder_dek),
                &HeaderExt::default(),
                &label_aad,
                encoded_label.expose(),
            ) else {
                return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
            };

            let all_items = match state
                .vault_store
                .list_secrets(caller.tenant_id, vault_id, true)
                .await
            {
                Ok(i) => i,
                Err(err) => return map_store_error(err),
            };
            let mut taken_by_kind: HashMap<VaultSecretKind, HashSet<String>> = HashMap::new();
            let mut subtree_items = Vec::new();
            for item in all_items {
                let in_subtree = item
                    .folder_id
                    .is_some_and(|fid| folder_ancestors.contains_key(&fid));
                if in_subtree {
                    subtree_items.push(item);
                } else if item.deleted_at.is_none() {
                    taken_by_kind
                        .entry(item.secret_kind)
                        .or_default()
                        .insert(item.path.as_str().to_owned());
                }
            }
            subtree_items.sort_by_key(|item| item.deleted_at.is_some());

            let subtree_folder_ids: HashSet<Id> = folder_ancestors.keys().copied().collect();
            let subtree_item_refs: Vec<(Option<Id>, Id)> = subtree_items
                .iter()
                .map(|item| (item.folder_id, item.id))
                .collect();
            if let Err(resp) = authorize_folder_subtree_write(
                &state,
                &caller,
                &vault,
                folder_id,
                &subtree_folder_ids,
                &subtree_item_refs,
            )
            .await
            {
                return resp;
            }

            let mut descendant_updates = Vec::with_capacity(subtree_items.len());
            for item in subtree_items {
                let Some(fid) = item.folder_id else {
                    return fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_secret_metadata");
                };
                let Some(anc) = folder_ancestors.get(&fid) else {
                    return fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_secret_metadata");
                };
                let anc_refs: Vec<&str> = anc.iter().map(String::as_str).collect();
                let item_dek = match get_cached_key(
                    &state,
                    &vault,
                    &server_kek,
                    &mut key_cache,
                    SlotLayer::VaultDek,
                    item.dek_epoch,
                )
                .await
                {
                    Ok(k) => k,
                    Err(r) => return r,
                };
                let Ok(old_aad) = ContextAad::secret_metadata(
                    item.tenant_id,
                    item.vault_id,
                    item.folder_id,
                    item.secret_kind,
                    item.id,
                    item.dek_epoch,
                    item.row_version,
                ) else {
                    return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                };
                let Ok((_hdr, pt)) = VgEnvelope::open(
                    KeyMaterial::Symmetric(&item_dek),
                    KeyKind::SymmetricKey,
                    &OpenLimits::standard(),
                    &old_aad,
                    &item.metadata_cipher,
                ) else {
                    return fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_secret_metadata");
                };
                let Ok(Payload::SecretMetadata(meta)) = PayloadCodec::decode(pt.expose()) else {
                    return fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_secret_metadata");
                };
                let fallback_slug = item
                    .path
                    .as_str()
                    .rsplit('/')
                    .next()
                    .unwrap_or("item")
                    .to_owned();
                let item_title = if meta.title.is_empty() {
                    fallback_slug
                } else {
                    meta.title.as_str().to_owned()
                };
                let taken = taken_by_kind.entry(item.secret_kind).or_default();
                let new_path = match resolve_unique_cascade_path(&anc_refs, &item_title, taken) {
                    Ok(p) => p,
                    Err(r) => return r,
                };
                if item.deleted_at.is_none() {
                    taken.insert(new_path.as_str().to_owned());
                }
                let Some(next_item_row_ver) = item.row_version.checked_add(1) else {
                    return fail(StatusCode::CONFLICT, "version_overflow");
                };
                let new_meta = Payload::SecretMetadata(SecretMetadataBody {
                    path: new_path.clone(),
                    folder_id: item.folder_id,
                    title: meta.title,
                    tags: meta.tags,
                    summary: meta.summary,
                });
                let Ok(encoded_meta) = PayloadCodec::encode(&new_meta) else {
                    return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                };
                let Ok(new_aad) = ContextAad::secret_metadata(
                    item.tenant_id,
                    item.vault_id,
                    item.folder_id,
                    item.secret_kind,
                    item.id,
                    item.dek_epoch,
                    next_item_row_ver,
                ) else {
                    return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                };
                let Ok(new_metadata_cipher) = VgEnvelope::seal(
                    &SealConfig::symmetric_default(),
                    KeyMaterial::Symmetric(&item_dek),
                    &HeaderExt::default(),
                    &new_aad,
                    encoded_meta.expose(),
                ) else {
                    return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                };
                descendant_updates.push(CascadeItemPathUpdate {
                    secret_id: item.id,
                    new_path,
                    new_metadata_cipher,
                    expected_row_version: item.row_version,
                });
            }

            let audit = make_audit_input(
                &caller,
                Some(vault_id),
                "folder.cascade_update",
                Some("folder"),
                Some(folder_id),
                AuditOutcome::Ok,
                None,
                now,
            );
            UpdateFolderCascadeRequest {
                tenant_id: caller.tenant_id,
                vault_id,
                folder_id,
                new_parent_id,
                new_icon_id: final_icon_opt,
                new_label_cipher,
                expected_folder_row_version,
                descendant_items: descendant_updates,
                now,
                audit: Some(audit),
            }
        }
        EncryptionMode::ClientE2eeDouble => {
            if req.name.is_some() || req.notes.is_some() {
                return fail(
                    StatusCode::BAD_REQUEST,
                    "plaintext_forbidden_in_client_e2ee_double",
                );
            }
            let final_icon_opt = match resolve_folder_icon_patch(req.icon, existing.icon_id.clone())
            {
                Ok(ic) => ic,
                Err(r) => return r,
            };
            let Some(inner_label) = req.inner_label_cipher else {
                return fail(StatusCode::BAD_REQUEST, "missing_inner_label_cipher");
            };
            let folders = match state
                .vault_store
                .list_folders(caller.tenant_id, vault_id, true)
                .await
            {
                Ok(f) => f,
                Err(err) => return map_store_error(err),
            };
            let mut children_map: HashMap<Option<Id>, Vec<Id>> = HashMap::new();
            for f in &folders {
                children_map.entry(f.parent_id).or_default().push(f.id);
            }
            let mut subtree_folder_ids = HashSet::from([folder_id]);
            let mut stack = vec![folder_id];
            while let Some(fid) = stack.pop() {
                if let Some(children) = children_map.get(&Some(fid)) {
                    for &cid in children {
                        if subtree_folder_ids.insert(cid) {
                            stack.push(cid);
                        }
                    }
                }
            }
            let all_items = match state
                .vault_store
                .list_secrets(caller.tenant_id, vault_id, true)
                .await
            {
                Ok(i) => i,
                Err(err) => return map_store_error(err),
            };
            let mut subtree_item_refs = Vec::new();
            let mut item_map: HashMap<Id, VaultSecret> = HashMap::with_capacity(all_items.len());
            for item in all_items {
                if item
                    .folder_id
                    .is_some_and(|fid| subtree_folder_ids.contains(&fid))
                {
                    subtree_item_refs.push((item.folder_id, item.id));
                }
                item_map.insert(item.id, item);
            }
            if let Err(resp) = authorize_folder_subtree_write(
                &state,
                &caller,
                &vault,
                folder_id,
                &subtree_folder_ids,
                &subtree_item_refs,
            )
            .await
            {
                return resp;
            }

            let outer_epoch = existing
                .outer_dek_epoch
                .or(vault.outer_dek_epoch)
                .unwrap_or(1);
            let (outer_id, outer_dek) = match get_cached_key_with_id(
                &state,
                &vault,
                &server_kek,
                &mut key_cache,
                SlotLayer::OuterServerDek,
                outer_epoch,
            )
            .await
            {
                Ok(k) => k,
                Err(r) => return r,
            };
            let Ok(outer_label_aad) = ContextAad::outer_folder_label(
                caller.tenant_id,
                vault.id,
                folder_id,
                outer_epoch,
                existing.dek_epoch,
                next_folder_row_ver,
            ) else {
                return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
            };
            let outer_ext = HeaderExt {
                dek_id: Some(outer_id),
                dek_epoch: Some(outer_epoch),
                ..HeaderExt::default()
            };
            let Ok(new_label_cipher) = VgEnvelope::seal_outer_envelope(
                &SealConfig::outer_default(),
                &outer_dek,
                &outer_ext,
                &outer_label_aad,
                &inner_label.0,
            ) else {
                return fail(StatusCode::BAD_REQUEST, "invalid_inner_envelope");
            };

            let mut descendant_updates = Vec::with_capacity(req.descendant_items.len());
            for d in req.descendant_items {
                let Ok(new_path) = VaultPath::parse(&d.new_path) else {
                    return fail(StatusCode::BAD_REQUEST, "invalid_path");
                };
                let Some(item) = item_map.get(&d.secret_id) else {
                    return fail(StatusCode::CONFLICT, "conflict");
                };
                let Some(next_item_row_ver) = d.expected_row_version.checked_add(1) else {
                    return fail(StatusCode::CONFLICT, "version_overflow");
                };
                let item_outer_epoch = item.outer_dek_epoch.unwrap_or(outer_epoch);
                let (item_outer_id, item_outer_dek) = match get_cached_key_with_id(
                    &state,
                    &vault,
                    &server_kek,
                    &mut key_cache,
                    SlotLayer::OuterServerDek,
                    item_outer_epoch,
                )
                .await
                {
                    Ok(k) => k,
                    Err(r) => return r,
                };
                let Ok(outer_meta_aad) = ContextAad::outer_secret_metadata(
                    item.tenant_id,
                    item.vault_id,
                    item.folder_id,
                    item.secret_kind,
                    item.id,
                    item_outer_epoch,
                    item.dek_epoch,
                    next_item_row_ver,
                ) else {
                    return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                };
                let item_ext = HeaderExt {
                    dek_id: Some(item_outer_id),
                    dek_epoch: Some(item_outer_epoch),
                    ..HeaderExt::default()
                };
                let Ok(new_metadata_cipher) = VgEnvelope::seal_outer_envelope(
                    &SealConfig::outer_default(),
                    &item_outer_dek,
                    &item_ext,
                    &outer_meta_aad,
                    &d.inner_metadata_cipher.0,
                ) else {
                    return fail(StatusCode::BAD_REQUEST, "invalid_inner_metadata_envelope");
                };
                descendant_updates.push(CascadeItemPathUpdate {
                    secret_id: d.secret_id,
                    new_path,
                    new_metadata_cipher,
                    expected_row_version: d.expected_row_version,
                });
            }

            let audit = make_audit_input(
                &caller,
                Some(vault_id),
                "folder.cascade_update",
                Some("folder"),
                Some(folder_id),
                AuditOutcome::Ok,
                None,
                now,
            );
            UpdateFolderCascadeRequest {
                tenant_id: caller.tenant_id,
                vault_id,
                folder_id,
                new_parent_id,
                new_icon_id: final_icon_opt,
                new_label_cipher,
                expected_folder_row_version,
                descendant_items: descendant_updates,
                now,
                audit: Some(audit),
            }
        }
    };

    if let Err(err) = state
        .vault_store
        .update_folder_and_cascade_paths(cascade_req)
        .await
    {
        return map_store_error(err);
    }
    let updated = match state
        .vault_store
        .get_folder(caller.tenant_id, vault_id, folder_id)
        .await
    {
        Ok(f) => f,
        Err(err) => return map_store_error(err),
    };
    match folder_to_dto(&state, &vault, &updated, &server_kek, &mut key_cache).await {
        Ok(dto) => Json(dto).into_response(),
        Err(r) => r,
    }
}

async fn delete_folder(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((vault_id, folder_id)): Path<(Id, Id)>,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:delete") {
        return resp;
    }
    if let Err(resp) = state.require_unlocked_kek().await {
        return resp;
    }
    let Ok(query_ver) = parse_row_version_query(raw_query.as_deref().unwrap_or("")) else {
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
        VaultCapability::Delete,
        "folder.delete",
    )
    .await
    {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let folder = match state
        .vault_store
        .get_folder(caller.tenant_id, vault_id, folder_id)
        .await
    {
        Ok(f) => f,
        Err(StoreError::NotFound) if !pre.has_vault_level => {
            return fail(StatusCode::FORBIDDEN, "forbidden");
        }
        Err(err) => return map_store_error(err),
    };
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        Some(folder_id),
        None,
        VaultCapability::Delete,
        "folder.delete",
    )
    .await
    {
        return resp;
    }
    let expected_row_version =
        match resolve_expected_row_version(&headers, query_ver, &body, folder.row_version) {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "folder.delete",
        Some("folder"),
        Some(folder_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .trash_folder(
            caller.tenant_id,
            vault_id,
            folder_id,
            expected_row_version,
            now,
            Some(audit),
        )
        .await
    {
        Ok(sync_seq) => Json(SyncSeqResponseDto { sync_seq }).into_response(),
        Err(err) => map_store_error(err),
    }
}

// ---------------------------------------------------------------------------
// Secret CRUD, Reveal, Versions, Trash, Restore, Revoke
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
async fn secret_to_summary_dto(
    state: &VaultServerState,
    vault: &Vault,
    secret: &VaultSecret,
    server_kek: &KeyBytes,
    key_cache: &mut HashMap<(SlotLayer, u32), (Id, KeyBytes)>,
) -> Result<SecretSummaryDto, Response> {
    match vault.encryption_mode {
        EncryptionMode::ServerSealed => {
            let dek = get_cached_key(
                state,
                vault,
                server_kek,
                key_cache,
                SlotLayer::VaultDek,
                secret.dek_epoch,
            )
            .await?;
            let aad = ContextAad::secret_metadata(
                secret.tenant_id,
                secret.vault_id,
                secret.folder_id,
                secret.secret_kind,
                secret.id,
                secret.dek_epoch,
                secret.row_version,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            let (_hdr, pt) = VgEnvelope::open(
                KeyMaterial::Symmetric(&dek),
                KeyKind::SymmetricKey,
                &OpenLimits::standard(),
                &aad,
                &secret.metadata_cipher,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_secret_metadata"))?;
            let Ok(Payload::SecretMetadata(meta)) = PayloadCodec::decode(pt.expose()) else {
                return Err(fail(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "corrupt_secret_metadata",
                ));
            };
            let title = if meta.title.is_empty() {
                secret.title.clone()
            } else {
                Some(meta.title.as_str().to_owned())
            };
            let tags = meta
                .tags
                .into_iter()
                .map(|t| t.as_str().to_owned())
                .collect();
            let summary = (!meta.summary.is_empty()).then(|| meta.summary.as_str().to_owned());
            Ok(SecretSummaryDto {
                id: secret.id,
                vault_id: secret.vault_id,
                folder_id: secret.folder_id,
                secret_kind: secret.secret_kind,
                key_usage: None,
                key_kind: None,
                path: secret.path.as_str().to_owned(),
                title,
                tags,
                summary,
                metadata_cipher: None,
                current_version_id: secret.current_version_id,
                current_version_num: secret.current_version_num,
                dek_epoch: secret.dek_epoch,
                disabled: secret.disabled,
                expires_at: secret.expires_at.map(fmt_ts).transpose()?,
                deleted_at: secret.deleted_at.map(fmt_ts).transpose()?,
                created_at: fmt_ts(secret.created_at)?,
                updated_at: fmt_ts(secret.updated_at)?,
                row_version: secret.row_version,
            })
        }
        EncryptionMode::ClientE2eeDouble => {
            let outer_epoch = secret.outer_dek_epoch.ok_or_else(|| {
                fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_secret_metadata")
            })?;
            let outer_dek = get_cached_key(
                state,
                vault,
                server_kek,
                key_cache,
                SlotLayer::OuterServerDek,
                outer_epoch,
            )
            .await?;
            let outer_aad = ContextAad::outer_secret_metadata(
                secret.tenant_id,
                secret.vault_id,
                secret.folder_id,
                secret.secret_kind,
                secret.id,
                outer_epoch,
                secret.dek_epoch,
                secret.row_version,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            let (_hdr, inner) = VgEnvelope::open(
                KeyMaterial::Symmetric(&outer_dek),
                KeyKind::SymmetricKey,
                &OpenLimits::standard(),
                &outer_aad,
                &secret.metadata_cipher,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_secret_metadata"))?;
            Ok(SecretSummaryDto {
                id: secret.id,
                vault_id: secret.vault_id,
                folder_id: secret.folder_id,
                secret_kind: secret.secret_kind,
                key_usage: None,
                key_kind: None,
                path: secret.path.as_str().to_owned(),
                title: None,
                tags: Vec::new(),
                summary: None,
                metadata_cipher: Some(Base64Bytes(inner.expose().to_vec())),
                current_version_id: secret.current_version_id,
                current_version_num: secret.current_version_num,
                dek_epoch: secret.dek_epoch,
                disabled: secret.disabled,
                expires_at: secret.expires_at.map(fmt_ts).transpose()?,
                deleted_at: secret.deleted_at.map(fmt_ts).transpose()?,
                created_at: fmt_ts(secret.created_at)?,
                updated_at: fmt_ts(secret.updated_at)?,
                row_version: secret.row_version,
            })
        }
    }
}

async fn resolve_vault(
    state: &VaultServerState,
    tenant_id: Id,
    raw_vault: &str,
) -> Result<Vault, Response> {
    let res = if let Ok(vault_id) = Id::parse_str(raw_vault) {
        state.vault_store.get_vault(tenant_id, vault_id).await
    } else {
        let Ok(slug) = VaultSlug::parse(raw_vault) else {
            return Err(fail(StatusCode::BAD_REQUEST, "invalid_slug"));
        };
        state.vault_store.get_vault_by_slug(tenant_id, &slug).await
    };
    match res {
        Ok(v) if v.deleted_at.is_none() => Ok(v),
        Ok(_) => Err(fail(StatusCode::NOT_FOUND, "not_found")),
        Err(err) => Err(map_store_error(err)),
    }
}

async fn resolve_typed_secret(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    route_kind: VaultSecretKind,
    raw_name_or_id: &str,
    has_vault_level: bool,
) -> Result<VaultSecret, Response> {
    let res = if let Ok(secret_id) = Id::parse_str(raw_name_or_id) {
        state
            .vault_store
            .get_secret(caller.tenant_id, vault.id, secret_id)
            .await
    } else {
        let Ok(path) = VaultPath::parse(raw_name_or_id) else {
            return Err(fail(StatusCode::BAD_REQUEST, "invalid_path"));
        };
        state
            .vault_store
            .get_secret_by_path(caller.tenant_id, vault.id, route_kind, &path)
            .await
    };
    match res {
        Ok(secret) => Ok(secret),
        Err(StoreError::NotFound) if !has_vault_level => {
            Err(fail(StatusCode::FORBIDDEN, "forbidden"))
        }
        Err(err) => Err(map_store_error(err)),
    }
}

async fn list_secrets_with_vault(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    server_kek: &KeyBytes,
    filter: ItemsQueryFilter,
) -> Response {
    if let Err(resp) =
        pre_authorize_vault_or_scoped(state, caller, vault, VaultCapability::ReadMeta, "item.list")
            .await
    {
        return resp;
    }

    let secrets = match state
        .vault_store
        .list_secrets(caller.tenant_id, vault.id, filter.include_deleted)
        .await
    {
        Ok(i) => i,
        Err(err) => return map_store_error(err),
    };
    let key_meta_map: HashMap<Id, (KeyUsage, Option<CoreKeyKind>)> =
        if filter.kind.is_none_or(|k| k == VaultSecretKind::Key) {
            match state
                .vault_store
                .list_secret_key_meta(caller.tenant_id, vault.id)
                .await
            {
                Ok(rows) => rows
                    .into_iter()
                    .map(|(sid, usage, kind)| (sid, (usage, kind)))
                    .collect(),
                Err(err) => return map_store_error(err),
            }
        } else {
            HashMap::new()
        };

    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let q_lower = filter.q.as_deref().map(str::to_ascii_lowercase);
    let mut key_cache: HashMap<(SlotLayer, u32), (Id, KeyBytes)> = HashMap::new();
    let mut out = Vec::new();
    for secret in secrets {
        if let Some(kind) = filter.kind
            && secret.secret_kind != kind
        {
            continue;
        }
        match has_effective_capability(
            state,
            caller,
            vault,
            secret.folder_id,
            Some(secret.id),
            VaultCapability::ReadMeta,
            now,
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => continue,
            Err(r) => return r,
        }
        let mut dto =
            match secret_to_summary_dto(state, vault, &secret, server_kek, &mut key_cache).await {
                Ok(d) => d,
                Err(r) => return r,
            };
        if dto.secret_kind == VaultSecretKind::Key
            && let Some(&(ku, kk)) = key_meta_map.get(&dto.id)
        {
            dto.key_usage = Some(ku);
            dto.key_kind = kk;
        }
        if let Some(q) = &q_lower {
            let path_match = dto.path.to_ascii_lowercase().contains(q);
            let title_match = dto
                .title
                .as_deref()
                .is_some_and(|t| t.to_ascii_lowercase().contains(q));
            if !path_match && !title_match {
                continue;
            }
        }
        out.push(dto);
    }
    Json(ListItemsResponseDto { items: out }).into_response()
}

async fn list_items(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    let (_kek_id, server_kek) = match state.require_unlocked_kek().await {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let Ok(filter) = parse_items_query(raw_query.as_deref().unwrap_or("")) else {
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
    list_secrets_with_vault(&state, &caller, &vault, &server_kek, filter).await
}

async fn list_typed_secrets(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    raw_vault: String,
    route_kind: VaultSecretKind,
    RawQuery(raw_query): RawQuery,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    let (_kek_id, server_kek) = match state.require_unlocked_kek().await {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let Ok(mut filter) = parse_items_query(raw_query.as_deref().unwrap_or("")) else {
        return fail(StatusCode::BAD_REQUEST, "invalid_query");
    };
    if filter.kind.is_some_and(|k| k != route_kind) {
        return fail(StatusCode::BAD_REQUEST, "invalid_query");
    }
    filter.kind = Some(route_kind);
    let vault = match resolve_vault(&state, caller.tenant_id, &raw_vault).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    list_secrets_with_vault(&state, &caller, &vault, &server_kek, filter).await
}

fn sha256_hex_lower(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn has_control_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7F) || s.chars().any(char::is_control)
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn unwrap_extended_inner(mut payload: &Payload) -> &Payload {
    while let Payload::Extended { inner, .. } = payload {
        payload = inner.as_ref();
    }
    payload
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut i_pad = Zeroizing::new([0x36u8; 64]);
    let mut o_pad = Zeroizing::new([0x5cu8; 64]);
    for i in 0..64 {
        i_pad[i] ^= k_block[i];
        o_pad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(*i_pad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(*o_pad);
    outer.update(inner_digest);
    outer.finalize().into()
}

fn extract_origin_from_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (scheme_raw, rest) = trimmed.split_once("://")?;
    if scheme_raw.is_empty()
        || !scheme_raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let scheme = scheme_raw.to_ascii_lowercase();
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if host_port.is_empty() {
        return None;
    }
    let (host, port_opt) = if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        let bracketed = host_port[..=end].to_ascii_lowercase();
        let after = &host_port[end + 1..];
        let port = if let Some(p_str) = after.strip_prefix(':') {
            Some(p_str.parse::<u16>().ok()?)
        } else if after.is_empty() {
            None
        } else {
            return None;
        };
        (bracketed, port)
    } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
        if h.is_empty() {
            return None;
        }
        (h.to_ascii_lowercase(), Some(p_str.parse::<u16>().ok()?))
    } else {
        (host_port.to_ascii_lowercase(), None)
    };
    let effective_port = match (scheme.as_str(), port_opt) {
        ("http", Some(80)) | ("https", Some(443)) => None,
        _ => port_opt,
    };
    Some(match effective_port {
        Some(p) => format!("{scheme}://{host}:{p}"),
        None => format!("{scheme}://{host}"),
    })
}

fn build_server_login_index(
    dek: &KeyBytes,
    tenant_id: Id,
    vault_id: Id,
    secret_id: Id,
    dek_epoch: u32,
    payload: &Payload,
) -> Vec<VaultLoginIndex> {
    let Payload::Login(login) = unwrap_extended_inner(payload) else {
        return Vec::new();
    };
    if login.urls.is_empty() {
        return Vec::new();
    }
    let prk = Zeroizing::new(hmac_sha256(&[0u8; 32], dek.expose()));
    let mut expand_input = Zeroizing::new(Vec::with_capacity(25));
    expand_input.extend_from_slice(b"vaelguard-login-index-v1");
    expand_input.push(0x01);
    let index_key = Zeroizing::new(hmac_sha256(&*prk, &expand_input));

    let mut origins = BTreeSet::new();
    for raw_url in &login.urls {
        if let Some(origin) = extract_origin_from_url(raw_url.as_str()) {
            origins.insert(origin);
        }
    }
    let mut out = Vec::with_capacity(origins.len());
    for origin in origins {
        let origin_hmac = hmac_sha256(&*index_key, origin.as_bytes());
        out.push(VaultLoginIndex {
            tenant_id,
            vault_id,
            secret_id,
            dek_epoch,
            match_kind: LoginMatchKind::Origin,
            origin_hmac,
        });
    }
    out
}

fn validate_key_meta_bounds(km: &VaultKeyMeta) -> Result<(), Response> {
    if km.algorithm.is_empty()
        || km.algorithm.len() > 64
        || has_control_or_nul(&km.algorithm)
        || !is_lower_hex_64(&km.fingerprint)
        || km.public_blob.as_ref().is_some_and(|b| b.len() > 8192)
        || km
            .comment
            .as_deref()
            .is_some_and(|c| c.len() > 256 || has_control_or_nul(c))
    {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_key_meta"));
    }
    Ok(())
}

fn validate_cert_meta_bounds(cm: &VaultCertMeta) -> Result<(), Response> {
    if !is_lower_hex_64(&cm.fingerprint)
        || cm.subject.len() > 512
        || has_control_or_nul(&cm.subject)
        || cm.issuer.len() > 512
        || has_control_or_nul(&cm.issuer)
        || cm.serial.is_empty()
        || cm.serial.len() > 128
        || has_control_or_nul(&cm.serial)
    {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_cert_meta"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn build_key_meta(
    tenant_id: Id,
    vault_id: Id,
    secret_id: Id,
    payload: Option<&Payload>,
    key_meta_in: Option<&vaelguard_core::api::KeyMetaInputDto>,
    now: Timestamp,
) -> Result<VaultKeyMeta, Response> {
    let inner_payload = payload.map(unwrap_extended_inner);
    let derived_key_kind = match inner_payload {
        Some(Payload::Key(KeyBody {
            format: KeyBodyFormat::Unified(u),
            ..
        })) => Some(u.key_kind),
        _ => None,
    };
    if let Some(km) = key_meta_in {
        if let Some(p) = inner_payload {
            let Payload::Key(KeyBody {
                key_usage,
                visibility,
                format,
                ..
            }) = p
            else {
                return Err(fail(StatusCode::BAD_REQUEST, "invalid_key_payload"));
            };
            let has_private_material = *visibility == KeyVisibility::Private
                || matches!(
                    format,
                    KeyBodyFormat::SshParsed {
                        private: Some(_),
                        ..
                    }
                )
                || matches!(
                    format,
                    KeyBodyFormat::Unified(u) if u.private_key.is_some()
                );
            if has_private_material && km.visibility != KeyVisibility::Private {
                return Err(fail(StatusCode::BAD_REQUEST, "invalid_key_meta"));
            }
            if km.visibility != *visibility || km.key_usage != *key_usage {
                return Err(fail(StatusCode::BAD_REQUEST, "invalid_key_meta"));
            }
            if let (Some(in_kind), Some(der_kind)) = (km.key_kind, derived_key_kind)
                && in_kind != der_kind
            {
                return Err(fail(StatusCode::BAD_REQUEST, "invalid_key_meta"));
            }
        }
        if let Some(kind) = km.key_kind
            && kind.is_symmetric() != (km.key_usage == KeyUsage::Symmetric)
        {
            return Err(fail(StatusCode::BAD_REQUEST, "invalid_key_meta"));
        }
        if !is_lower_hex_64(&km.fingerprint) {
            return Err(fail(StatusCode::BAD_REQUEST, "invalid_key_meta"));
        }
        let is_sym = km.key_usage == KeyUsage::Symmetric
            || derived_key_kind.is_some_and(CoreKeyKind::is_symmetric)
            || km.key_kind.is_some_and(CoreKeyKind::is_symmetric);
        let (fingerprint, public_blob) = if is_sym {
            ("0".repeat(64), None)
        } else {
            if let Some(ref blob) = km.public_blob
                && public_blob_has_private_markers(km.key_usage, &blob.0)
            {
                return Err(fail(StatusCode::BAD_REQUEST, "invalid_key_meta"));
            }
            match inner_payload {
                Some(Payload::Key(KeyBody {
                    format: KeyBodyFormat::Unified(u),
                    ..
                })) => {
                    let fp = u
                        .public_key
                        .as_deref()
                        .map_or_else(|| "0".repeat(64), sha256_hex_lower);
                    (fp, u.public_key.clone())
                }
                _ => (
                    km.fingerprint.clone(),
                    km.public_blob.as_ref().map(|b| b.0.clone()),
                ),
            }
        };
        return Ok(VaultKeyMeta {
            secret_id,
            tenant_id,
            vault_id,
            key_usage: km.key_usage,
            key_kind: derived_key_kind.or(km.key_kind),
            visibility: km.visibility,
            algorithm: km.algorithm.clone(),
            fingerprint,
            public_blob,
            comment: km.comment.clone(),
            revoked_at: None,
            updated_at: now,
            row_version: 1,
        });
    }
    let Some(Payload::Key(KeyBody {
        key_usage,
        visibility,
        algorithm,
        format,
    })) = inner_payload
    else {
        return Err(fail(StatusCode::BAD_REQUEST, "missing_key_meta"));
    };
    let (fingerprint, public_blob, comment) = match format {
        KeyBodyFormat::SshParsed {
            pub_blob, comment, ..
        } => (
            sha256_hex_lower(pub_blob),
            Some(pub_blob.clone()),
            (!comment.is_empty()).then(|| comment.clone()),
        ),
        // Never hash raw private/symmetric key bytes into plaintext vault_key_meta.fingerprint.
        KeyBodyFormat::GenericRaw(raw)
            if *visibility == KeyVisibility::Public && *key_usage != KeyUsage::Symmetric =>
        {
            (sha256_hex_lower(raw.expose()), None, None)
        }
        KeyBodyFormat::GenericRaw(_) => ("0".repeat(64), None, None),
        KeyBodyFormat::Unified(u) => {
            let comment = (!u.comment.is_empty()).then(|| u.comment.clone());
            if u.key_kind.is_symmetric() {
                ("0".repeat(64), None, comment)
            } else {
                let fp = u
                    .public_key
                    .as_deref()
                    .map_or_else(|| "0".repeat(64), sha256_hex_lower);
                (fp, u.public_key.clone(), comment)
            }
        }
    };
    Ok(VaultKeyMeta {
        secret_id,
        tenant_id,
        vault_id,
        key_usage: *key_usage,
        key_kind: derived_key_kind,
        visibility: *visibility,
        algorithm: algorithm.clone(),
        fingerprint,
        public_blob,
        comment,
        revoked_at: None,
        updated_at: now,
        row_version: 1,
    })
}

fn build_cert_meta(
    tenant_id: Id,
    vault_id: Id,
    secret_id: Id,
    payload: Option<&Payload>,
    cm: &vaelguard_core::api::CertMetaInputDto,
    now: Timestamp,
) -> Result<VaultCertMeta, Response> {
    let (encoding, default_fp) = match payload {
        Some(Payload::Certificate(cb)) => (
            cm.encoding.unwrap_or(cb.encoding),
            Some(sha256_hex_lower(&cb.leaf)),
        ),
        _ => (
            cm.encoding
                .ok_or_else(|| fail(StatusCode::BAD_REQUEST, "missing_cert_encoding"))?,
            None,
        ),
    };
    let fingerprint = cm
        .fingerprint
        .clone()
        .or(default_fp)
        .ok_or_else(|| fail(StatusCode::BAD_REQUEST, "missing_cert_fingerprint"))?;
    let not_before = parse_rfc3339_micros(&cm.not_before)
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_not_before"))?;
    let not_after = parse_rfc3339_micros(&cm.not_after)
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_not_after"))?;
    Ok(VaultCertMeta {
        secret_id,
        tenant_id,
        vault_id,
        encoding,
        fingerprint,
        subject: cm.subject.clone(),
        issuer: cm.issuer.clone(),
        serial: cm.serial.clone(),
        not_before,
        not_after,
        updated_at: now,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_aux_meta_from_payload(
    tenant_id: Id,
    vault_id: Id,
    secret_id: Id,
    secret_kind: VaultSecretKind,
    payload: Option<&Payload>,
    key_meta_in: Option<&vaelguard_core::api::KeyMetaInputDto>,
    cert_meta_in: Option<&vaelguard_core::api::CertMetaInputDto>,
    now: Timestamp,
) -> Result<(Option<VaultKeyMeta>, Option<VaultCertMeta>), Response> {
    let key_meta = match secret_kind {
        VaultSecretKind::Key => {
            let km = build_key_meta(tenant_id, vault_id, secret_id, payload, key_meta_in, now)?;
            validate_key_meta_bounds(&km)?;
            Some(km)
        }
        _ => None,
    };
    let cert_meta = match secret_kind {
        VaultSecretKind::Certificate => {
            let Some(cm_in) = cert_meta_in else {
                return Err(fail(StatusCode::BAD_REQUEST, "missing_cert_meta"));
            };
            let cm = build_cert_meta(tenant_id, vault_id, secret_id, payload, cm_in, now)?;
            validate_cert_meta_bounds(&cm)?;
            Some(cm)
        }
        _ => None,
    };
    Ok((key_meta, cert_meta))
}

fn convert_login_index(
    tenant_id: Id,
    vault_id: Id,
    secret_id: Id,
    entries: Vec<vaelguard_core::api::LoginIndexInputDto>,
) -> Result<Vec<VaultLoginIndex>, Response> {
    let mut out = Vec::with_capacity(entries.len());
    for e in entries {
        let hmac: [u8; 32] = e
            .origin_hmac
            .0
            .try_into()
            .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_origin_hmac"))?;
        out.push(VaultLoginIndex {
            tenant_id,
            vault_id,
            secret_id,
            dek_epoch: e.dek_epoch,
            match_kind: e.match_kind,
            origin_hmac: hmac,
        });
    }
    Ok(out)
}

fn extract_field_manifest(payload: &Payload) -> Option<Vec<String>> {
    match unwrap_extended_inner(payload) {
        Payload::Secret(SecretBody::KvFields(fields)) => {
            Some(fields.iter().map(|f| f.name.clone()).collect())
        }
        _ => None,
    }
}

struct SealedSecretParts {
    title: Option<String>,
    metadata_cipher: Vec<u8>,
    ciphertext: Vec<u8>,
    dek_id: Id,
    dek_epoch: u32,
    outer_dek_id: Option<Id>,
    outer_dek_epoch: Option<u32>,
    field_manifest: Option<Vec<String>>,
    key_meta: Option<VaultKeyMeta>,
    cert_meta: Option<VaultCertMeta>,
    derived_login_index: Vec<VaultLoginIndex>,
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn prepare_secret_crypto(
    state: &VaultServerState,
    vault: &Vault,
    server_kek: &KeyBytes,
    secret_id: Id,
    version_id: Id,
    version_num: u64,
    row_version: u64,
    secret_kind: VaultSecretKind,
    path: &VaultPath,
    folder_id: Option<Id>,
    title: Option<String>,
    tags: Vec<String>,
    summary: Option<String>,
    payload_dto: Option<VaultPayloadDto>,
    inner_ciphertext: Option<Base64Bytes>,
    inner_metadata_cipher: Option<Base64Bytes>,
    req_dek_id: Option<Id>,
    req_dek_epoch: Option<u32>,
    key_meta_in: Option<&vaelguard_core::api::KeyMetaInputDto>,
    cert_meta_in: Option<&vaelguard_core::api::CertMetaInputDto>,
    now: Timestamp,
) -> Result<SealedSecretParts, Response> {
    match vault.encryption_mode {
        EncryptionMode::ServerSealed => {
            let Some(p_dto) = payload_dto else {
                return Err(fail(StatusCode::BAD_REQUEST, "missing_payload"));
            };
            if p_dto.secret_kind() != secret_kind {
                return Err(fail(StatusCode::BAD_REQUEST, "secret_kind_mismatch"));
            }
            let payload = p_dto
                .into_payload()
                .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_payload"))?;
            let encoded_payload = PayloadCodec::encode(&payload)
                .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_payload"))?;
            let field_manifest = extract_field_manifest(&payload);
            let (key_meta, cert_meta) = build_aux_meta_from_payload(
                vault.tenant_id,
                vault.id,
                secret_id,
                secret_kind,
                Some(&payload),
                key_meta_in,
                cert_meta_in,
                now,
            )?;

            let dek_id = vault.current_dek_id;
            let dek_epoch = vault.current_dek_epoch;
            let dek =
                unwrap_vault_server_key(state, vault, server_kek, SlotLayer::VaultDek, dek_epoch)
                    .await?;

            let ver_aad = ContextAad::secret_version(
                vault.tenant_id,
                vault.id,
                secret_kind,
                secret_id,
                version_id,
                version_num,
                dek_id,
                dek_epoch,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            let ciphertext = VgEnvelope::seal(
                &SealConfig::symmetric_default(),
                KeyMaterial::Symmetric(&dek),
                &HeaderExt {
                    dek_id: Some(dek_id),
                    dek_epoch: Some(dek_epoch),
                    ..HeaderExt::default()
                },
                &ver_aad,
                encoded_payload.expose(),
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;

            let meta_title = title.clone().unwrap_or_default();
            let meta_body = Payload::SecretMetadata(SecretMetadataBody {
                path: path.clone(),
                folder_id,
                title: SecretText::new(&meta_title),
                tags: tags.into_iter().map(SecretText::new).collect(),
                summary: SecretText::new(summary.as_deref().unwrap_or("")),
            });
            let encoded_meta = PayloadCodec::encode(&meta_body)
                .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_metadata"))?;
            let meta_aad = ContextAad::secret_metadata(
                vault.tenant_id,
                vault.id,
                folder_id,
                secret_kind,
                secret_id,
                dek_epoch,
                row_version,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            let metadata_cipher = VgEnvelope::seal(
                &SealConfig::symmetric_default(),
                KeyMaterial::Symmetric(&dek),
                &HeaderExt::default(),
                &meta_aad,
                encoded_meta.expose(),
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;

            let derived_login_index = if secret_kind == VaultSecretKind::Login {
                build_server_login_index(
                    &dek,
                    vault.tenant_id,
                    vault.id,
                    secret_id,
                    dek_epoch,
                    &payload,
                )
            } else {
                Vec::new()
            };

            Ok(SealedSecretParts {
                title,
                metadata_cipher,
                ciphertext,
                dek_id,
                dek_epoch,
                outer_dek_id: None,
                outer_dek_epoch: None,
                field_manifest,
                key_meta,
                cert_meta,
                derived_login_index,
            })
        }
        EncryptionMode::ClientE2eeDouble => {
            if title.is_some() || !tags.is_empty() || summary.is_some() || payload_dto.is_some() {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "plaintext_forbidden_in_client_e2ee_double",
                ));
            }
            let Some(inner_ct) = inner_ciphertext else {
                return Err(fail(StatusCode::BAD_REQUEST, "missing_inner_ciphertext"));
            };
            let Some(inner_meta) = inner_metadata_cipher else {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "missing_inner_metadata_cipher",
                ));
            };
            let (key_meta, cert_meta) = build_aux_meta_from_payload(
                vault.tenant_id,
                vault.id,
                secret_id,
                secret_kind,
                None,
                key_meta_in,
                cert_meta_in,
                now,
            )?;
            let dek_id = req_dek_id.unwrap_or(vault.current_dek_id);
            let dek_epoch = req_dek_epoch.unwrap_or(vault.current_dek_epoch);
            let outer_dek_id = vault
                .outer_dek_id
                .ok_or_else(|| fail(StatusCode::INTERNAL_SERVER_ERROR, "missing_outer_dek"))?;
            let outer_dek_epoch = vault
                .outer_dek_epoch
                .ok_or_else(|| fail(StatusCode::INTERNAL_SERVER_ERROR, "missing_outer_dek"))?;
            let outer_dek = unwrap_vault_server_key(
                state,
                vault,
                server_kek,
                SlotLayer::OuterServerDek,
                outer_dek_epoch,
            )
            .await?;

            let outer_ver_aad = ContextAad::outer_secret_version(
                vault.tenant_id,
                vault.id,
                secret_kind,
                secret_id,
                version_id,
                version_num,
                outer_dek_id,
                outer_dek_epoch,
                dek_id,
                dek_epoch,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            let outer_ext = HeaderExt {
                dek_id: Some(outer_dek_id),
                dek_epoch: Some(outer_dek_epoch),
                ..HeaderExt::default()
            };
            let ciphertext = VgEnvelope::seal_outer_envelope(
                &SealConfig::outer_default(),
                &outer_dek,
                &outer_ext,
                &outer_ver_aad,
                &inner_ct.0,
            )
            .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_inner_envelope"))?;

            let outer_meta_aad = ContextAad::outer_secret_metadata(
                vault.tenant_id,
                vault.id,
                folder_id,
                secret_kind,
                secret_id,
                outer_dek_epoch,
                dek_epoch,
                row_version,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            let metadata_cipher = VgEnvelope::seal_outer_envelope(
                &SealConfig::outer_default(),
                &outer_dek,
                &outer_ext,
                &outer_meta_aad,
                &inner_meta.0,
            )
            .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_inner_metadata_envelope"))?;

            Ok(SealedSecretParts {
                title: None,
                metadata_cipher,
                ciphertext,
                dek_id,
                dek_epoch,
                outer_dek_id: Some(outer_dek_id),
                outer_dek_epoch: Some(outer_dek_epoch),
                field_manifest: None,
                key_meta,
                cert_meta,
                derived_login_index: Vec::new(),
            })
        }
    }
}

#[derive(Deserialize)]
struct CreateTypedSecretBody {
    #[serde(default)]
    id: Option<Id>,
    #[serde(default)]
    version_id: Option<Id>,
    #[serde(default)]
    secret_kind: Option<VaultSecretKind>,
    path: String,
    #[serde(default)]
    folder_id: Option<Id>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    disabled: bool,
    #[serde(default)]
    expires_at: Option<String>,
    #[serde(default)]
    payload: Option<VaultPayloadDto>,
    #[serde(default)]
    inner_ciphertext: Option<Base64Bytes>,
    #[serde(default)]
    inner_metadata_cipher: Option<Base64Bytes>,
    #[serde(default)]
    dek_id: Option<Id>,
    #[serde(default)]
    dek_epoch: Option<u32>,
    #[serde(default)]
    key_meta: Option<KeyMetaInputDto>,
    #[serde(default)]
    cert_meta: Option<CertMetaInputDto>,
    #[serde(default)]
    login_index: Vec<LoginIndexInputDto>,
}

impl CreateTypedSecretBody {
    fn into_request(self, route_kind: VaultSecretKind) -> Result<CreateSecretRequestDto, Response> {
        if let Some(kind) = self.secret_kind
            && kind != route_kind
        {
            return Err(fail(StatusCode::BAD_REQUEST, "kind_mismatch"));
        }
        Ok(CreateSecretRequestDto {
            id: self.id,
            version_id: self.version_id,
            secret_kind: route_kind,
            path: self.path,
            folder_id: self.folder_id,
            title: self.title,
            tags: self.tags,
            summary: self.summary,
            disabled: self.disabled,
            expires_at: self.expires_at,
            payload: self.payload,
            inner_ciphertext: self.inner_ciphertext,
            inner_metadata_cipher: self.inner_metadata_cipher,
            dek_id: self.dek_id,
            dek_epoch: self.dek_epoch,
            key_meta: self.key_meta,
            cert_meta: self.cert_meta,
            login_index: self.login_index,
        })
    }
}

#[allow(clippy::too_many_lines)]
async fn create_secret_with_vault(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    server_kek: &KeyBytes,
    req: CreateSecretRequestDto,
) -> Response {
    if let Err(resp) = authorize_vault(
        state,
        caller,
        vault,
        req.folder_id,
        None,
        VaultCapability::Write,
        "item.create",
    )
    .await
    {
        return resp;
    }

    let Ok(path) = VaultPath::parse(&req.path) else {
        return fail(StatusCode::BAD_REQUEST, "invalid_path");
    };
    let expires_at = match req.expires_at {
        Some(ref raw) => match parse_rfc3339_micros(raw) {
            Ok(ts) => Some(ts),
            Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_expires_at"),
        },
        None => None,
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let secret_id = req.id.unwrap_or_else(Id::now_v7);
    let version_id = req.version_id.unwrap_or_else(Id::now_v7);
    if !validate_uuid_v7(secret_id) || !validate_uuid_v7(version_id) {
        return fail(StatusCode::BAD_REQUEST, "invalid_id");
    }
    let login_index =
        match convert_login_index(caller.tenant_id, vault.id, secret_id, req.login_index) {
            Ok(idx) => idx,
            Err(r) => return r,
        };

    let parts = match prepare_secret_crypto(
        state,
        vault,
        server_kek,
        secret_id,
        version_id,
        1,
        1,
        req.secret_kind,
        &path,
        req.folder_id,
        req.title,
        req.tags,
        req.summary,
        req.payload,
        req.inner_ciphertext,
        req.inner_metadata_cipher,
        req.dek_id,
        req.dek_epoch,
        req.key_meta.as_ref(),
        req.cert_meta.as_ref(),
        now,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return r,
    };

    let secret = VaultSecret {
        id: secret_id,
        tenant_id: caller.tenant_id,
        vault_id: vault.id,
        folder_id: req.folder_id,
        secret_kind: req.secret_kind,
        path,
        title: parts.title,
        icon_id: None,
        metadata_cipher: parts.metadata_cipher,
        current_version_id: Some(version_id),
        current_version_num: 1,
        dek_epoch: parts.dek_epoch,
        outer_dek_epoch: parts.outer_dek_epoch,
        disabled: req.disabled,
        expires_at,
        deleted_at: None,
        created_by_kind: caller.principal_kind,
        created_by_id: Some(caller.user_id),
        updated_by_kind: caller.principal_kind,
        updated_by_id: Some(caller.user_id),
        created_at: now,
        updated_at: now,
        row_version: 1,
    };
    let version = VaultSecretVersion {
        id: version_id,
        tenant_id: caller.tenant_id,
        vault_id: vault.id,
        secret_id,
        secret_kind: req.secret_kind,
        version_num: 1,
        dek_id: parts.dek_id,
        dek_epoch: parts.dek_epoch,
        outer_dek_id: parts.outer_dek_id,
        outer_dek_epoch: parts.outer_dek_epoch,
        ciphertext: parts.ciphertext,
        field_manifest: parts.field_manifest,
        created_by_kind: caller.principal_kind,
        created_by_id: Some(caller.user_id),
        created_at: now,
    };
    let audit = make_audit_input(
        caller,
        Some(vault.id),
        "item.create",
        Some("item"),
        Some(secret_id),
        AuditOutcome::Ok,
        None,
        now,
    );

    let login_index = if login_index.is_empty() {
        parts.derived_login_index
    } else {
        login_index
    };

    let created_key_meta_summary = parts
        .key_meta
        .as_ref()
        .map(|km| (km.key_usage, km.key_kind));

    if let Err(err) = state
        .vault_store
        .create_secret(CreateSecretRequest {
            secret: secret.clone(),
            version,
            key_meta: parts.key_meta,
            cert_meta: parts.cert_meta,
            login_index,
            audit: Some(audit),
        })
        .await
    {
        return map_store_error(err);
    }

    let mut cache = HashMap::new();
    match secret_to_summary_dto(state, vault, &secret, server_kek, &mut cache).await {
        Ok(mut dto) => {
            if let Some((ku, kk)) = created_key_meta_summary {
                dto.key_usage = Some(ku);
                dto.key_kind = kk;
            }
            (StatusCode::CREATED, Json(dto)).into_response()
        }
        Err(r) => r,
    }
}

async fn create_typed_secret(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    raw_vault: String,
    route_kind: VaultSecretKind,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    let (_kek_id, server_kek) = match state.require_unlocked_kek().await {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let vault = match resolve_vault(&state, caller.tenant_id, &raw_vault).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(resp) = pre_authorize_vault_or_scoped(
        &state,
        &caller,
        &vault,
        VaultCapability::Write,
        "item.create",
    )
    .await
    {
        return resp;
    }
    let parsed: CreateTypedSecretBody = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let req = match parsed.into_request(route_kind) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    create_secret_with_vault(&state, &caller, &vault, &server_kek, req).await
}

fn key_meta_to_dto(km: &VaultKeyMeta) -> Result<KeyMetaDto, Response> {
    Ok(KeyMetaDto {
        key_usage: km.key_usage,
        key_kind: km.key_kind,
        visibility: km.visibility,
        algorithm: km.algorithm.clone(),
        fingerprint: km.fingerprint.clone(),
        public_blob: km.public_blob.clone().map(Base64Bytes),
        comment: km.comment.clone(),
        revoked_at: km.revoked_at.map(fmt_ts).transpose()?,
        row_version: km.row_version,
    })
}

fn cert_meta_to_dto(cm: &VaultCertMeta) -> Result<CertMetaDto, Response> {
    Ok(CertMetaDto {
        encoding: cm.encoding,
        fingerprint: cm.fingerprint.clone(),
        subject: cm.subject.clone(),
        issuer: cm.issuer.clone(),
        serial: cm.serial.clone(),
        not_before: fmt_ts(cm.not_before)?,
        not_after: fmt_ts(cm.not_after)?,
    })
}

fn link_to_dto(l: &VaultSecretLink) -> Result<SecretLinkDto, Response> {
    Ok(SecretLinkDto {
        link_kind: l.link_kind,
        source_id: l.source_id,
        source_kind: l.source_kind,
        target_id: l.target_id,
        target_kind: l.target_kind,
        created_at: fmt_ts(l.created_at)?,
    })
}

struct LoadedTypedSecret {
    server_kek: KeyBytes,
    vault: Vault,
    secret: VaultSecret,
}

#[allow(clippy::too_many_arguments)]
async fn authorize_typed_secret_access(
    state: &VaultServerState,
    caller: &CallerContext,
    raw_vault: &str,
    route_kind: VaultSecretKind,
    raw_name_or_id: &str,
    scope: &str,
    cap: VaultCapability,
    action: &str,
) -> Result<LoadedTypedSecret, Response> {
    require_scope(caller, scope)?;
    let (_kek_id, server_kek) = state.require_unlocked_kek().await?;
    let vault = resolve_vault(state, caller.tenant_id, raw_vault).await?;
    let pre = pre_authorize_vault_or_scoped(state, caller, &vault, cap, action).await?;
    let secret = resolve_typed_secret(
        state,
        caller,
        &vault,
        route_kind,
        raw_name_or_id,
        pre.has_vault_level,
    )
    .await?;
    authorize_vault(
        state,
        caller,
        &vault,
        secret.folder_id,
        Some(secret.id),
        cap,
        action,
    )
    .await?;
    if secret.secret_kind != route_kind {
        return Err(fail(StatusCode::NOT_FOUND, "not_found"));
    }
    Ok(LoadedTypedSecret {
        server_kek,
        vault,
        secret,
    })
}

#[allow(clippy::too_many_lines)]
async fn get_secret_detail_with_loaded(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    server_kek: &KeyBytes,
    secret: &VaultSecret,
) -> Response {
    let mut cache = HashMap::new();
    let mut summary =
        match secret_to_summary_dto(state, vault, secret, server_kek, &mut cache).await {
            Ok(s) => s,
            Err(r) => return r,
        };

    let field_manifest = if vault.encryption_mode == EncryptionMode::ServerSealed {
        state
            .vault_store
            .list_secret_versions(caller.tenant_id, vault.id, secret.id)
            .await
            .ok()
            .and_then(|v| v.into_iter().next().and_then(|m| m.field_manifest))
    } else {
        None
    };

    let key_meta = if secret.secret_kind == VaultSecretKind::Key {
        match state
            .vault_store
            .read_key_meta(caller.tenant_id, vault.id, secret.id)
            .await
        {
            Ok(km) => {
                summary.key_usage = Some(km.key_usage);
                summary.key_kind = km.key_kind;
                match key_meta_to_dto(&km) {
                    Ok(d) => Some(d),
                    Err(r) => return r,
                }
            }
            Err(StoreError::NotFound) => None,
            Err(err) => return map_store_error(err),
        }
    } else {
        None
    };

    let cert_meta = if secret.secret_kind == VaultSecretKind::Certificate {
        match state
            .vault_store
            .read_cert_meta(caller.tenant_id, vault.id, secret.id)
            .await
        {
            Ok(cm) => match cert_meta_to_dto(&cm) {
                Ok(d) => Some(d),
                Err(r) => return r,
            },
            Err(StoreError::NotFound) => None,
            Err(err) => return map_store_error(err),
        }
    } else {
        None
    };

    let links_raw = match state
        .vault_store
        .list_secret_links(caller.tenant_id, vault.id, secret.id)
        .await
    {
        Ok(l) => l,
        Err(err) => return map_store_error(err),
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let mut links = Vec::with_capacity(links_raw.len());
    for l in &links_raw {
        let can_src = match has_effective_capability(
            state,
            caller,
            vault,
            None,
            Some(l.source_id),
            VaultCapability::ReadMeta,
            now,
        )
        .await
        {
            Ok(b) => b,
            Err(r) => return r,
        };
        let can_dst = match has_effective_capability(
            state,
            caller,
            vault,
            None,
            Some(l.target_id),
            VaultCapability::ReadMeta,
            now,
        )
        .await
        {
            Ok(b) => b,
            Err(r) => return r,
        };
        if !can_src || !can_dst {
            continue;
        }
        match link_to_dto(l) {
            Ok(d) => links.push(d),
            Err(r) => return r,
        }
    }

    Json(SecretDetailDto {
        secret: summary,
        field_manifest,
        key_meta,
        cert_meta,
        links,
    })
    .into_response()
}

async fn get_typed_secret(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    raw_vault: String,
    route_kind: VaultSecretKind,
    raw_name_or_id: String,
) -> Response {
    let loaded = match authorize_typed_secret_access(
        &state,
        &caller,
        &raw_vault,
        route_kind,
        &raw_name_or_id,
        "vault:read",
        VaultCapability::ReadMeta,
        "item.read_meta",
    )
    .await
    {
        Ok(l) => l,
        Err(resp) => return resp,
    };
    get_secret_detail_with_loaded(
        &state,
        &caller,
        &loaded.vault,
        &loaded.server_kek,
        &loaded.secret,
    )
    .await
}

#[allow(clippy::too_many_lines)]
async fn update_secret_with_existing(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    server_kek: &KeyBytes,
    existing: VaultSecret,
    body: Bytes,
) -> Response {
    let req: UpdateSecretRequestDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.folder_id != existing.folder_id
        && let Err(resp) = authorize_vault(
            state,
            caller,
            vault,
            req.folder_id,
            None,
            VaultCapability::Write,
            "item.move",
        )
        .await
    {
        return resp;
    }

    if req.expected_row_version != existing.row_version {
        return fail(StatusCode::CONFLICT, "conflict");
    }
    let Ok(new_path) = VaultPath::parse(&req.path) else {
        return fail(StatusCode::BAD_REQUEST, "invalid_path");
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let Some(next_ver_num) = existing.current_version_num.checked_add(1) else {
        return fail(StatusCode::CONFLICT, "version_overflow");
    };
    let Some(next_row_ver) = existing.row_version.checked_add(1) else {
        return fail(StatusCode::CONFLICT, "version_overflow");
    };
    let version_id = req.version_id.unwrap_or_else(Id::now_v7);
    if !validate_uuid_v7(version_id) {
        return fail(StatusCode::BAD_REQUEST, "invalid_id");
    }
    let login_index =
        match convert_login_index(caller.tenant_id, vault.id, existing.id, req.login_index) {
            Ok(idx) => idx,
            Err(r) => return r,
        };

    let parts = match prepare_secret_crypto(
        state,
        vault,
        server_kek,
        existing.id,
        version_id,
        next_ver_num,
        next_row_ver,
        existing.secret_kind,
        &new_path,
        req.folder_id,
        req.title,
        req.tags,
        req.summary,
        req.payload,
        req.inner_ciphertext,
        req.inner_metadata_cipher,
        req.dek_id,
        req.dek_epoch,
        req.key_meta.as_ref(),
        req.cert_meta.as_ref(),
        now,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return r,
    };

    let new_version = VaultSecretVersion {
        id: version_id,
        tenant_id: caller.tenant_id,
        vault_id: vault.id,
        secret_id: existing.id,
        secret_kind: existing.secret_kind,
        version_num: next_ver_num,
        dek_id: parts.dek_id,
        dek_epoch: parts.dek_epoch,
        outer_dek_id: parts.outer_dek_id,
        outer_dek_epoch: parts.outer_dek_epoch,
        ciphertext: parts.ciphertext,
        field_manifest: parts.field_manifest,
        created_by_kind: caller.principal_kind,
        created_by_id: Some(caller.user_id),
        created_at: now,
    };
    let audit = make_audit_input(
        caller,
        Some(vault.id),
        "item.update",
        Some("item"),
        Some(existing.id),
        AuditOutcome::Ok,
        None,
        now,
    );

    let login_index = if login_index.is_empty() {
        parts.derived_login_index
    } else {
        login_index
    };

    let updated_key_meta_summary = parts
        .key_meta
        .as_ref()
        .map(|km| (km.key_usage, km.key_kind));

    if let Err(err) = state
        .vault_store
        .put_secret_version(PutSecretVersionRequest {
            tenant_id: caller.tenant_id,
            vault_id: vault.id,
            secret_id: existing.id,
            new_version,
            new_folder_id: req.folder_id,
            new_path,
            new_title: parts.title,
            new_metadata_cipher: parts.metadata_cipher,
            key_meta: parts.key_meta,
            cert_meta: parts.cert_meta,
            login_index,
            updated_by_kind: caller.principal_kind,
            updated_by_id: Some(caller.user_id),
            expected_row_version: req.expected_row_version,
            now,
            audit: Some(audit),
        })
        .await
    {
        return map_store_error(err);
    }

    let updated = match state
        .vault_store
        .get_secret(caller.tenant_id, vault.id, existing.id)
        .await
    {
        Ok(i) => i,
        Err(err) => return map_store_error(err),
    };
    let mut cache = HashMap::new();
    match secret_to_summary_dto(state, vault, &updated, server_kek, &mut cache).await {
        Ok(mut dto) => {
            if let Some((ku, kk)) = updated_key_meta_summary {
                dto.key_usage = Some(ku);
                dto.key_kind = kk;
            }
            Json(dto).into_response()
        }
        Err(r) => r,
    }
}

async fn update_typed_secret(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    raw_vault: String,
    route_kind: VaultSecretKind,
    raw_name_or_id: String,
    body: Bytes,
) -> Response {
    let loaded = match authorize_typed_secret_access(
        &state,
        &caller,
        &raw_vault,
        route_kind,
        &raw_name_or_id,
        "vault:write",
        VaultCapability::Write,
        "item.update",
    )
    .await
    {
        Ok(l) => l,
        Err(resp) => return resp,
    };
    update_secret_with_existing(
        &state,
        &caller,
        &loaded.vault,
        &loaded.server_kek,
        loaded.secret,
        body,
    )
    .await
}

#[allow(clippy::too_many_lines)]
async fn reveal_secret_with_loaded(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    server_kek: &KeyBytes,
    secret: &VaultSecret,
    version_num: Option<u64>,
) -> Response {
    if secret.deleted_at.is_some() {
        return fail(StatusCode::NOT_FOUND, "not_found");
    }
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };

    let version = match state
        .vault_store
        .get_secret_version(caller.tenant_id, vault.id, secret.id, version_num)
        .await
    {
        Ok(v) => v,
        Err(StoreError::Revoked) => {
            if let Err(resp) = record_denied_audit(
                state,
                caller,
                Some(vault.id),
                "item.reveal",
                Some("item"),
                Some(secret.id),
                "key_revoked",
            )
            .await
            {
                return resp;
            }
            return fail(StatusCode::GONE, "key_revoked");
        }
        Err(err) => return map_store_error(err),
    };
    if !(version.secret_id == secret.id
        && version.secret_kind == secret.secret_kind
        && secret.deleted_at.is_none())
    {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_version");
    }

    let response_dto = match vault.encryption_mode {
        EncryptionMode::ServerSealed => {
            let dek = match unwrap_vault_server_key(
                state,
                vault,
                server_kek,
                SlotLayer::VaultDek,
                version.dek_epoch,
            )
            .await
            {
                Ok(k) => k,
                Err(r) => return r,
            };
            let Ok(aad) = ContextAad::secret_version(
                version.tenant_id,
                version.vault_id,
                version.secret_kind,
                version.secret_id,
                version.id,
                version.version_num,
                version.dek_id,
                version.dek_epoch,
            ) else {
                return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
            };
            let Ok((_hdr, pt)) = VgEnvelope::open(
                KeyMaterial::Symmetric(&dek),
                KeyKind::SymmetricKey,
                &OpenLimits::standard(),
                &aad,
                &version.ciphertext,
            ) else {
                return fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_ciphertext");
            };
            let Ok(payload) =
                PayloadCodec::decode_for_secret_kind(pt.expose(), version.secret_kind)
            else {
                return fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_payload");
            };
            let Ok(dto) = VaultPayloadDto::from_payload(payload) else {
                return fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_payload");
            };
            RevealSecretResponseDto::ServerSealed {
                secret_id: secret.id,
                version_id: version.id,
                version_num: version.version_num,
                payload: dto,
            }
        }
        EncryptionMode::ClientE2eeDouble => {
            let Some(outer_id) = version.outer_dek_id else {
                return fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_version");
            };
            let Some(outer_epoch) = version.outer_dek_epoch else {
                return fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_version");
            };
            let outer_dek = match unwrap_vault_server_key(
                state,
                vault,
                server_kek,
                SlotLayer::OuterServerDek,
                outer_epoch,
            )
            .await
            {
                Ok(k) => k,
                Err(r) => return r,
            };
            let Ok(outer_aad) = ContextAad::outer_secret_version(
                version.tenant_id,
                version.vault_id,
                version.secret_kind,
                version.secret_id,
                version.id,
                version.version_num,
                outer_id,
                outer_epoch,
                version.dek_id,
                version.dek_epoch,
            ) else {
                return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
            };
            let Ok((_hdr, inner)) = VgEnvelope::open(
                KeyMaterial::Symmetric(&outer_dek),
                KeyKind::SymmetricKey,
                &OpenLimits::standard(),
                &outer_aad,
                &version.ciphertext,
            ) else {
                return fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_ciphertext");
            };
            RevealSecretResponseDto::ClientE2eeDouble {
                secret_id: secret.id,
                version_id: version.id,
                version_num: version.version_num,
                secret_kind: version.secret_kind,
                dek_id: version.dek_id,
                dek_epoch: version.dek_epoch,
                inner_ciphertext: Base64Bytes(inner.expose().to_vec()),
            }
        }
    };

    if let Err(err) = state
        .vault_store
        .append_audit(make_audit_input(
            caller,
            Some(vault.id),
            "item.reveal",
            Some("item"),
            Some(secret.id),
            AuditOutcome::Ok,
            None,
            now,
        ))
        .await
    {
        return map_store_error(err);
    }

    Json(response_dto).into_response()
}

async fn reveal_typed_secret(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    raw_vault: String,
    route_kind: VaultSecretKind,
    raw_name_or_id: String,
    body: Bytes,
) -> Response {
    let loaded = match authorize_typed_secret_access(
        &state,
        &caller,
        &raw_vault,
        route_kind,
        &raw_name_or_id,
        "vault:reveal",
        VaultCapability::ReadSecret,
        "item.reveal",
    )
    .await
    {
        Ok(l) => l,
        Err(resp) => return resp,
    };
    let req: RevealSecretRequestDto = if body.is_empty() {
        RevealSecretRequestDto::default()
    } else {
        match parse_json_bytes(&body) {
            Ok(r) => r,
            Err(resp) => return resp,
        }
    };
    reveal_secret_with_loaded(
        &state,
        &caller,
        &loaded.vault,
        &loaded.server_kek,
        &loaded.secret,
        req.version_num,
    )
    .await
}

async fn resolve_version_num_for_secret(
    state: &VaultServerState,
    tenant_id: Id,
    vault_id: Id,
    secret_id: Id,
    selector: VersionSelector,
) -> Result<Option<u64>, Response> {
    match selector {
        VersionSelector::Latest => Ok(None),
        VersionSelector::Num(num) => Ok(Some(num)),
        VersionSelector::Id(version_id) => {
            let metas = state
                .vault_store
                .list_secret_versions(tenant_id, vault_id, secret_id)
                .await
                .map_err(map_store_error)?;
            let Some(found) = metas.into_iter().find(|m| m.id == version_id) else {
                return Err(fail(StatusCode::NOT_FOUND, "not_found"));
            };
            Ok(Some(found.version_num))
        }
    }
}

async fn reveal_typed_secret_version(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    raw_vault: String,
    route_kind: VaultSecretKind,
    raw_name_or_id: String,
    raw_version: String,
) -> Response {
    let Ok(selector) = parse_version_selector(&raw_version) else {
        return fail(StatusCode::BAD_REQUEST, "invalid_version");
    };
    let loaded = match authorize_typed_secret_access(
        &state,
        &caller,
        &raw_vault,
        route_kind,
        &raw_name_or_id,
        "vault:reveal",
        VaultCapability::ReadSecret,
        "item.reveal",
    )
    .await
    {
        Ok(l) => l,
        Err(resp) => return resp,
    };
    let version_num = match resolve_version_num_for_secret(
        &state,
        caller.tenant_id,
        loaded.vault.id,
        loaded.secret.id,
        selector,
    )
    .await
    {
        Ok(n) => n,
        Err(resp) => return resp,
    };
    reveal_secret_with_loaded(
        &state,
        &caller,
        &loaded.vault,
        &loaded.server_kek,
        &loaded.secret,
        version_num,
    )
    .await
}

fn version_meta_to_dto(
    m: vaelguard_core::VaultSecretVersionMeta,
) -> Result<SecretVersionMetaDto, Response> {
    let Ok(created_at) = fmt_ts(m.created_at) else {
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"));
    };
    Ok(SecretVersionMetaDto {
        id: m.id,
        secret_id: m.secret_id,
        version_num: m.version_num,
        dek_id: m.dek_id,
        dek_epoch: m.dek_epoch,
        field_manifest: m.field_manifest,
        created_at,
    })
}

async fn list_secret_versions_for_secret(
    state: &VaultServerState,
    tenant_id: Id,
    vault_id: Id,
    secret_id: Id,
) -> Response {
    let metas = match state
        .vault_store
        .list_secret_versions(tenant_id, vault_id, secret_id)
        .await
    {
        Ok(m) => m,
        Err(err) => return map_store_error(err),
    };
    let mut versions = Vec::with_capacity(metas.len());
    for m in metas {
        match version_meta_to_dto(m) {
            Ok(dto) => versions.push(dto),
            Err(r) => return r,
        }
    }
    Json(ListSecretVersionsResponseDto { versions }).into_response()
}

async fn list_typed_secret_versions(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    raw_vault: String,
    route_kind: VaultSecretKind,
    raw_name_or_id: String,
) -> Response {
    let loaded = match authorize_typed_secret_access(
        &state,
        &caller,
        &raw_vault,
        route_kind,
        &raw_name_or_id,
        "vault:read",
        VaultCapability::ReadMeta,
        "item.versions",
    )
    .await
    {
        Ok(l) => l,
        Err(resp) => return resp,
    };
    list_secret_versions_for_secret(&state, caller.tenant_id, loaded.vault.id, loaded.secret.id)
        .await
}

async fn get_typed_secret_version(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    raw_vault: String,
    route_kind: VaultSecretKind,
    raw_name_or_id: String,
    raw_version: String,
) -> Response {
    let Ok(selector) = parse_version_selector(&raw_version) else {
        return fail(StatusCode::BAD_REQUEST, "invalid_version");
    };
    let loaded = match authorize_typed_secret_access(
        &state,
        &caller,
        &raw_vault,
        route_kind,
        &raw_name_or_id,
        "vault:read",
        VaultCapability::ReadMeta,
        "item.versions",
    )
    .await
    {
        Ok(l) => l,
        Err(resp) => return resp,
    };
    let metas = match state
        .vault_store
        .list_secret_versions(caller.tenant_id, loaded.vault.id, loaded.secret.id)
        .await
    {
        Ok(m) => m,
        Err(err) => return map_store_error(err),
    };
    let found = match selector {
        VersionSelector::Latest => {
            if loaded.secret.current_version_num == 0 {
                None
            } else {
                metas
                    .into_iter()
                    .find(|m| m.version_num == loaded.secret.current_version_num)
            }
        }
        VersionSelector::Num(num) => metas.into_iter().find(|m| m.version_num == num),
        VersionSelector::Id(vid) => metas.into_iter().find(|m| m.id == vid),
    };
    let Some(meta) = found else {
        return fail(StatusCode::NOT_FOUND, "not_found");
    };
    match version_meta_to_dto(meta) {
        Ok(dto) => Json(dto).into_response(),
        Err(r) => r,
    }
}

#[allow(clippy::too_many_lines)]
async fn restore_typed_secret_version(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    raw_vault: String,
    route_kind: VaultSecretKind,
    raw_name_or_id: String,
    raw_version: String,
    body: Bytes,
) -> Response {
    let Ok(selector) = parse_version_selector(&raw_version) else {
        return fail(StatusCode::BAD_REQUEST, "invalid_version");
    };
    let loaded = match authorize_typed_secret_access(
        &state,
        &caller,
        &raw_vault,
        route_kind,
        &raw_name_or_id,
        "vault:write",
        VaultCapability::Write,
        "item.restore_version",
    )
    .await
    {
        Ok(l) => l,
        Err(resp) => return resp,
    };
    if loaded.vault.encryption_mode != EncryptionMode::ServerSealed {
        return fail(
            StatusCode::BAD_REQUEST,
            "plaintext_forbidden_in_client_e2ee_double",
        );
    }
    if loaded.secret.deleted_at.is_some() {
        return fail(StatusCode::CONFLICT, "conflict");
    }
    let expected_row_version = match parse_optional_row_version(&body) {
        Ok(Some(v)) => v,
        Ok(None) => loaded.secret.row_version,
        Err(resp) => return resp,
    };
    if expected_row_version != loaded.secret.row_version {
        return fail(StatusCode::CONFLICT, "conflict");
    }

    let version_num = match resolve_version_num_for_secret(
        &state,
        caller.tenant_id,
        loaded.vault.id,
        loaded.secret.id,
        selector,
    )
    .await
    {
        Ok(n) => n,
        Err(resp) => return resp,
    };
    let old_version = match state
        .vault_store
        .get_secret_version(
            caller.tenant_id,
            loaded.vault.id,
            loaded.secret.id,
            version_num,
        )
        .await
    {
        Ok(v) => v,
        Err(StoreError::Revoked) => return fail(StatusCode::GONE, "key_revoked"),
        Err(err) => return map_store_error(err),
    };
    let old_dek = match unwrap_vault_server_key(
        &state,
        &loaded.vault,
        &loaded.server_kek,
        SlotLayer::VaultDek,
        old_version.dek_epoch,
    )
    .await
    {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Ok(old_ver_aad) = ContextAad::secret_version(
        old_version.tenant_id,
        old_version.vault_id,
        old_version.secret_kind,
        old_version.secret_id,
        old_version.id,
        old_version.version_num,
        old_version.dek_id,
        old_version.dek_epoch,
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    let Ok((_hdr, pt)) = VgEnvelope::open(
        KeyMaterial::Symmetric(&old_dek),
        KeyKind::SymmetricKey,
        &OpenLimits::standard(),
        &old_ver_aad,
        &old_version.ciphertext,
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_ciphertext");
    };
    let Ok(restored_payload) =
        PayloadCodec::decode_for_secret_kind(pt.expose(), loaded.secret.secret_kind)
    else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_payload");
    };
    let Ok(encoded_payload) = PayloadCodec::encode(&restored_payload) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_payload");
    };
    let field_manifest = extract_field_manifest(&restored_payload);

    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let Some(next_ver_num) = loaded.secret.current_version_num.checked_add(1) else {
        return fail(StatusCode::CONFLICT, "version_overflow");
    };
    let Some(next_row_ver) = loaded.secret.row_version.checked_add(1) else {
        return fail(StatusCode::CONFLICT, "version_overflow");
    };
    let version_id = Id::now_v7();

    let cert_meta_in = if loaded.secret.secret_kind == VaultSecretKind::Certificate {
        if let Payload::Certificate(cb) = unwrap_extended_inner(&restored_payload) {
            if let Ok(parsed) = parse_cert_metadata(&cb.leaf, Some(cb.encoding)) {
                let Ok(nb) = format_rfc3339_micros(parsed.not_before) else {
                    return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                };
                let Ok(na) = format_rfc3339_micros(parsed.not_after) else {
                    return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                };
                Some(CertMetaInputDto {
                    encoding: Some(parsed.encoding),
                    fingerprint: Some(parsed.fingerprint),
                    subject: parsed.subject,
                    issuer: parsed.issuer,
                    serial: parsed.serial,
                    not_before: nb,
                    not_after: na,
                })
            } else {
                let prev = match state
                    .vault_store
                    .read_cert_meta(caller.tenant_id, loaded.vault.id, loaded.secret.id)
                    .await
                {
                    Ok(m) => m,
                    Err(err) => return map_store_error(err),
                };
                let Ok(nb) = format_rfc3339_micros(prev.not_before) else {
                    return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                };
                let Ok(na) = format_rfc3339_micros(prev.not_after) else {
                    return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                };
                Some(CertMetaInputDto {
                    encoding: Some(cb.encoding),
                    fingerprint: Some(sha256_hex_lower(&cb.leaf)),
                    subject: prev.subject,
                    issuer: prev.issuer,
                    serial: prev.serial,
                    not_before: nb,
                    not_after: na,
                })
            }
        } else {
            None
        }
    } else {
        None
    };

    let (key_meta, cert_meta) = match build_aux_meta_from_payload(
        caller.tenant_id,
        loaded.vault.id,
        loaded.secret.id,
        loaded.secret.secret_kind,
        Some(&restored_payload),
        None,
        cert_meta_in.as_ref(),
        now,
    ) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let restored_key_meta_summary = key_meta.as_ref().map(|km| (km.key_usage, km.key_kind));

    // Decrypt existing metadata_cipher so we preserve title, tags, and summary cleanly.
    let mut key_cache: HashMap<(SlotLayer, u32), (Id, KeyBytes)> = HashMap::new();
    let existing_summary = match secret_to_summary_dto(
        &state,
        &loaded.vault,
        &loaded.secret,
        &loaded.server_kek,
        &mut key_cache,
    )
    .await
    {
        Ok(s) => s,
        Err(r) => return r,
    };

    let dek_id = loaded.vault.current_dek_id;
    let dek_epoch = loaded.vault.current_dek_epoch;
    let cur_dek = match get_cached_key(
        &state,
        &loaded.vault,
        &loaded.server_kek,
        &mut key_cache,
        SlotLayer::VaultDek,
        dek_epoch,
    )
    .await
    {
        Ok(k) => k,
        Err(r) => return r,
    };

    let Ok(ver_aad) = ContextAad::secret_version(
        caller.tenant_id,
        loaded.vault.id,
        loaded.secret.secret_kind,
        loaded.secret.id,
        version_id,
        next_ver_num,
        dek_id,
        dek_epoch,
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    let Ok(ciphertext) = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&cur_dek),
        &HeaderExt {
            dek_id: Some(dek_id),
            dek_epoch: Some(dek_epoch),
            ..HeaderExt::default()
        },
        &ver_aad,
        encoded_payload.expose(),
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };

    let meta_body = Payload::SecretMetadata(SecretMetadataBody {
        path: loaded.secret.path.clone(),
        folder_id: loaded.secret.folder_id,
        title: SecretText::new(existing_summary.title.as_deref().unwrap_or("")),
        tags: existing_summary
            .tags
            .into_iter()
            .map(SecretText::new)
            .collect(),
        summary: SecretText::new(existing_summary.summary.as_deref().unwrap_or("")),
    });
    let Ok(encoded_meta) = PayloadCodec::encode(&meta_body) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    let Ok(meta_aad) = ContextAad::secret_metadata(
        caller.tenant_id,
        loaded.vault.id,
        loaded.secret.folder_id,
        loaded.secret.secret_kind,
        loaded.secret.id,
        dek_epoch,
        next_row_ver,
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    let Ok(metadata_cipher) = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&cur_dek),
        &HeaderExt::default(),
        &meta_aad,
        encoded_meta.expose(),
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };

    let login_index = if loaded.secret.secret_kind == VaultSecretKind::Login {
        build_server_login_index(
            &cur_dek,
            caller.tenant_id,
            loaded.vault.id,
            loaded.secret.id,
            dek_epoch,
            &restored_payload,
        )
    } else {
        Vec::new()
    };

    let new_version = VaultSecretVersion {
        id: version_id,
        tenant_id: caller.tenant_id,
        vault_id: loaded.vault.id,
        secret_id: loaded.secret.id,
        secret_kind: loaded.secret.secret_kind,
        version_num: next_ver_num,
        dek_id,
        dek_epoch,
        outer_dek_id: None,
        outer_dek_epoch: None,
        ciphertext,
        field_manifest,
        created_by_kind: caller.principal_kind,
        created_by_id: Some(caller.user_id),
        created_at: now,
    };
    let audit = make_audit_input(
        &caller,
        Some(loaded.vault.id),
        "item.restore_version",
        Some("item"),
        Some(loaded.secret.id),
        AuditOutcome::Ok,
        None,
        now,
    );

    if let Err(err) = state
        .vault_store
        .put_secret_version(PutSecretVersionRequest {
            tenant_id: caller.tenant_id,
            vault_id: loaded.vault.id,
            secret_id: loaded.secret.id,
            new_version,
            new_folder_id: loaded.secret.folder_id,
            new_path: loaded.secret.path.clone(),
            new_title: existing_summary.title,
            new_metadata_cipher: metadata_cipher,
            key_meta,
            cert_meta,
            login_index,
            updated_by_kind: caller.principal_kind,
            updated_by_id: Some(caller.user_id),
            expected_row_version,
            now,
            audit: Some(audit),
        })
        .await
    {
        return map_store_error(err);
    }

    let updated = match state
        .vault_store
        .get_secret(caller.tenant_id, loaded.vault.id, loaded.secret.id)
        .await
    {
        Ok(i) => i,
        Err(err) => return map_store_error(err),
    };
    match secret_to_summary_dto(
        &state,
        &loaded.vault,
        &updated,
        &loaded.server_kek,
        &mut key_cache,
    )
    .await
    {
        Ok(mut dto) => {
            if let Some((ku, kk)) = restored_key_meta_summary {
                dto.key_usage = Some(ku);
                dto.key_kind = kk;
            }
            Json(dto).into_response()
        }
        Err(r) => r,
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_secret_delete(
    state: &VaultServerState,
    tenant_id: Id,
    vault_id: Id,
    secret_id: Id,
    purge: bool,
    expected_row_version: u64,
    now: Timestamp,
    audit: VaultAuditInput,
) -> Response {
    let res = if purge {
        state
            .vault_store
            .purge_secret(
                tenant_id,
                vault_id,
                secret_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await
    } else {
        state
            .vault_store
            .soft_delete_secret(
                tenant_id,
                vault_id,
                secret_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await
    };
    match res {
        Ok(sync_seq) => Json(SyncSeqResponseDto { sync_seq }).into_response(),
        Err(err) => map_store_error(err),
    }
}

#[allow(clippy::too_many_arguments)]
async fn delete_secret_with_loaded(
    state: &VaultServerState,
    caller: &CallerContext,
    vault_id: Id,
    secret: &VaultSecret,
    purge: bool,
    query_ver: Option<u64>,
    action: &str,
    headers: &HeaderMap,
    body: &Bytes,
) -> Response {
    let expected_row_version =
        match resolve_expected_row_version(headers, query_ver, body, secret.row_version) {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let audit = make_audit_input(
        caller,
        Some(vault_id),
        action,
        Some("item"),
        Some(secret.id),
        AuditOutcome::Ok,
        None,
        now,
    );
    execute_secret_delete(
        state,
        caller.tenant_id,
        vault_id,
        secret.id,
        purge,
        expected_row_version,
        now,
        audit,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn delete_typed_secret(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    raw_vault: String,
    route_kind: VaultSecretKind,
    raw_name_or_id: String,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Ok((purge, query_ver)) = parse_delete_secret_query(raw_query.as_deref().unwrap_or(""))
    else {
        return fail(StatusCode::BAD_REQUEST, "invalid_query");
    };
    let (cap, action) = if purge {
        (VaultCapability::Purge, "item.purge")
    } else {
        (VaultCapability::Delete, "item.trash")
    };
    let loaded = match authorize_typed_secret_access(
        &state,
        &caller,
        &raw_vault,
        route_kind,
        &raw_name_or_id,
        "vault:delete",
        cap,
        action,
    )
    .await
    {
        Ok(l) => l,
        Err(resp) => return resp,
    };
    delete_secret_with_loaded(
        &state,
        &caller,
        loaded.vault.id,
        &loaded.secret,
        purge,
        query_ver,
        action,
        &headers,
        &body,
    )
    .await
}

async fn restore_secret_with_loaded(
    state: &VaultServerState,
    caller: &CallerContext,
    vault_id: Id,
    secret: &VaultSecret,
    body: &Bytes,
) -> Response {
    let expected_row_version = match parse_optional_row_version(body) {
        Ok(Some(v)) => v,
        Ok(None) => secret.row_version,
        Err(resp) => return resp,
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let audit = make_audit_input(
        caller,
        Some(vault_id),
        "item.restore",
        Some("item"),
        Some(secret.id),
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .restore_secret(
            caller.tenant_id,
            vault_id,
            secret.id,
            expected_row_version,
            now,
            Some(audit),
        )
        .await
    {
        Ok(sync_seq) => Json(SyncSeqResponseDto { sync_seq }).into_response(),
        Err(err) => map_store_error(err),
    }
}

async fn restore_typed_secret(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    raw_vault: String,
    route_kind: VaultSecretKind,
    raw_name_or_id: String,
    body: Bytes,
) -> Response {
    let loaded = match authorize_typed_secret_access(
        &state,
        &caller,
        &raw_vault,
        route_kind,
        &raw_name_or_id,
        "vault:write",
        VaultCapability::Write,
        "item.restore",
    )
    .await
    {
        Ok(l) => l,
        Err(resp) => return resp,
    };
    restore_secret_with_loaded(&state, &caller, loaded.vault.id, &loaded.secret, &body).await
}

async fn revoke_key_with_loaded(
    state: &VaultServerState,
    caller: &CallerContext,
    vault_id: Id,
    secret: &VaultSecret,
    body: &Bytes,
) -> Response {
    if secret.secret_kind != VaultSecretKind::Key {
        return fail(StatusCode::BAD_REQUEST, "not_a_key_secret");
    }
    let expected_key_row_version = match parse_optional_row_version(body) {
        Ok(Some(v)) => v,
        Ok(None) => match state
            .vault_store
            .read_key_meta(caller.tenant_id, vault_id, secret.id)
            .await
        {
            Ok(km) => km.row_version,
            Err(err) => return map_store_error(err),
        },
        Err(resp) => return resp,
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let audit = make_audit_input(
        caller,
        Some(vault_id),
        "key.revoke",
        Some("key"),
        Some(secret.id),
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .revoke_key(
            caller.tenant_id,
            vault_id,
            secret.id,
            expected_key_row_version,
            caller.principal_kind,
            Some(caller.user_id),
            now,
            Some(audit),
        )
        .await
    {
        Ok(sync_seq) => Json(SyncSeqResponseDto { sync_seq }).into_response(),
        Err(err) => map_store_error(err),
    }
}

async fn revoke_typed_key_secret(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    raw_vault: String,
    raw_name_or_id: String,
    body: Bytes,
) -> Response {
    let loaded = match authorize_typed_secret_access(
        &state,
        &caller,
        &raw_vault,
        VaultSecretKind::Key,
        &raw_name_or_id,
        "vault:delete",
        VaultCapability::Write,
        "key.revoke",
    )
    .await
    {
        Ok(l) => l,
        Err(resp) => return resp,
    };
    revoke_key_with_loaded(&state, &caller, loaded.vault.id, &loaded.secret, &body).await
}

// ---------------------------------------------------------------------------
// Links, Grants, Changes, Audit
// ---------------------------------------------------------------------------

async fn filter_readable_links(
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

async fn list_links(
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

async fn create_link(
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

async fn delete_link(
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

async fn list_grants(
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

async fn create_grant(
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

async fn delete_grant(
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

async fn list_changes(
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
    let Ok(filter) = parse_changes_query(raw_query.as_deref().unwrap_or("")) else {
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
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        None,
        None,
        VaultCapability::ReadMeta,
        "vault.changes",
    )
    .await
    {
        return resp;
    }

    let raw = match state
        .vault_store
        .list_changes(caller.tenant_id, vault_id, filter.since_seq, filter.limit)
        .await
    {
        Ok(c) => c,
        Err(err) => return map_store_error(err),
    };
    let mut changes = Vec::with_capacity(raw.len());
    for c in raw {
        let Ok(created_at) = fmt_ts(c.created_at) else {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
        };
        changes.push(ChangeLogEntryDto {
            sync_seq: c.sync_seq,
            folder_id: c.folder_id,
            entity_kind: c.entity_kind,
            entity_id: c.entity_id,
            secret_kind: c.secret_kind,
            op: c.op,
            created_at,
        });
    }
    Json(ListChangesResponseDto {
        vault_id,
        sync_seq: vault.sync_seq,
        min_sync_seq: vault.min_sync_seq,
        changes,
    })
    .into_response()
}

fn audit_to_dto(a: &VaultAudit) -> Result<AuditEntryDto, Response> {
    Ok(AuditEntryDto {
        id: a.id,
        chain_seq: a.chain_seq,
        tenant_id: a.tenant_id,
        vault_id: a.vault_id,
        actor_kind: a.actor_kind,
        actor_id: a.actor_id,
        token_id: a.token_id,
        action: a.action.clone(),
        subject_kind: a.subject_kind.clone(),
        subject_id: a.subject_id,
        outcome: a.outcome,
        detail_code: a.detail_code.clone(),
        created_at: fmt_ts(a.created_at)?,
    })
}

async fn list_audit(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    if let Err(resp) = require_scope(&caller, "audit:read") {
        return resp;
    }
    if let Err(resp) = state.require_unlocked_kek().await {
        return resp;
    }
    let Ok(filter) = parse_audit_query(raw_query.as_deref().unwrap_or("")) else {
        return fail(StatusCode::BAD_REQUEST, "invalid_query");
    };
    if let Some(vault_id) = filter.vault_id {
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
            VaultCapability::ReadMeta,
            "audit.list",
        )
        .await
        {
            return resp;
        }
    } else if !caller.is_admin {
        if let Err(resp) = record_denied_audit(
            &state,
            &caller,
            None,
            "audit.list",
            None,
            None,
            "admin_required",
        )
        .await
        {
            return resp;
        }
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }

    let rows = match state
        .vault_store
        .list_audit(
            caller.tenant_id,
            filter.vault_id,
            filter.after_seq,
            filter.limit,
        )
        .await
    {
        Ok(r) => r,
        Err(err) => return map_store_error(err),
    };
    let mut audit = Vec::with_capacity(rows.len());
    for entry in rows {
        match audit_to_dto(&entry) {
            Ok(d) => audit.push(d),
            Err(r) => return r,
        }
    }
    Json(ListAuditResponseDto { audit }).into_response()
}

async fn verify_audit_chain(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "audit:read") {
        return resp;
    }
    if !caller.is_admin {
        if let Err(resp) = record_denied_audit(
            &state,
            &caller,
            None,
            "audit.verify",
            None,
            None,
            "admin_required",
        )
        .await
        {
            return resp;
        }
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    match crate::audit::verify_tenant_audit_chain(&*state.vault_store, caller.tenant_id).await {
        Ok(report) => Json(report).into_response(),
        Err(err) => map_store_error(err),
    }
}
