//! Identity, API key, role, and tenant member management handlers.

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
use vaelguard_store::SqlDialect;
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
    ALLOWED_API_KEY_SCOPES, fail, fmt_ts, id_param, is_role_owner, make_audit_input,
    map_auth_error, map_store_error, now_micros, parse_json_bytes, read_id_col, read_opt_id_col,
    record_denied_audit, require_scope, text_param,
};

// ---------------------------------------------------------------------------
// Identity, API Keys, Roles, Members Endpoints
// ---------------------------------------------------------------------------

pub(super) async fn get_me(Extension(caller): Extension<CallerContext>) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    let groups = caller.groups.clone();
    let source = caller.auth_source;
    let email = caller.email.clone();
    let org = caller.external_org.clone();
    let actor = caller.actor.clone();
    let mut document = serde_json::to_value(MeResponseDto {
        tenant_id: caller.tenant_id,
        user_id: caller.user_id,
        principal_kind: caller.principal_kind,
        roles: caller.roles,
        group_ids: caller.group_ids,
        token_id: caller.token_id,
        is_admin: caller.is_admin,
        channel: caller.channel,
    })
    .expect("identity DTO serializes");
    document["groups"] = json!(groups);
    document["auth_source"] = json!(source);
    document["email"] = json!(email);
    document["org"] = json!(org);
    document["actor"] = json!(actor);
    Json(document).into_response()
}

pub(super) async fn list_api_keys(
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
                 FROM auth_api_key WHERE tenant_id = ?1 ORDER BY created_at DESC, id DESC",
                QueryOptions::new().indexed([]).bind(id_param(caller.tenant_id)),
            )
            .await
    } else {
        state
            .auth_fetch_all(
                "SELECT id, tenant_id, user_id, service_account_id, name, prefix, scopes, expires_at, last_used_at, revoked_at, created_at \
                 FROM auth_api_key WHERE tenant_id = ?1 AND user_id = ?2 ORDER BY created_at DESC, id DESC",
                QueryOptions::new().indexed([])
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

pub(super) fn read_auth_ts_opt(
    row: &neotales_dbapi::Row,
    col: &str,
) -> Result<Option<String>, Response> {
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

pub(super) fn read_auth_ts_req(row: &neotales_dbapi::Row, col: &str) -> Result<String, Response> {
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
pub(super) async fn create_api_key(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: Bytes,
) -> Response {
    if caller.auth_source != crate::vault_auth::AuthSource::Standalone {
        return fail(StatusCode::FORBIDDEN, "auth_mode_disabled");
    }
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
    if req.scopes.iter().any(|scope| !caller.has_scope(scope)) {
        return fail(StatusCode::FORBIDDEN, "forbidden");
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
        .allowed_scopes(
            ALLOWED_API_KEY_SCOPES
                .iter()
                .map(|&s| s.to_owned())
                .collect(),
        )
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
            "UPDATE auth_api_key SET name = ?1 WHERE tenant_id = ?2 AND secret_digest = ?3",
            QueryOptions::new()
                .indexed([])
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
             FROM auth_api_key WHERE tenant_id = ?1 AND secret_digest = ?2",
            QueryOptions::new().indexed([])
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

pub(super) async fn delete_api_key(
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
             WHERE tenant_id = ?1 AND id = ?2 AND revoked_at IS NULL",
            QueryOptions::new()
                .indexed([])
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

pub(super) async fn list_roles(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:admin") {
        return resp;
    }
    let Ok(rows) = state
        .auth_fetch_all(
            "SELECT id, name FROM auth_role WHERE tenant_id = ?1 ORDER BY name ASC",
            QueryOptions::new()
                .indexed([])
                .bind(id_param(caller.tenant_id)),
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

pub(super) async fn list_members(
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
             WHERE m.tenant_id = ?1 AND u.deleted_at IS NULL \
             ORDER BY u.created_at ASC, u.id ASC",
            QueryOptions::new()
                .indexed([])
                .bind(id_param(caller.tenant_id)),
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
             WHERE m.tenant_id = ?1 AND r.tenant_id = ?2 ORDER BY r.name ASC",
            QueryOptions::new()
                .indexed([])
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

pub(super) async fn assign_member_role(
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
            "SELECT id FROM auth_role WHERE tenant_id = ?1 AND name = ?2",
            QueryOptions::new()
                .indexed([])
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

pub(super) async fn deny_with_audit(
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
pub(super) async fn remove_member_role_tx(
    state: &VaultServerState,
    tenant_id: Id,
    user_id: Id,
    role_name: &str,
) -> Result<(), Response> {
    let dialect = state.auth_dialect;
    let Ok(mut conn) = state.auth_pool.acquire_async().await else {
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"));
    };
    let mysql_lock_name = if matches!(dialect, SqlDialect::MySql | SqlDialect::MariaDb) {
        let name = format!("vaelguard:role:{tenant_id}");
        let Ok(Some(row)) = conn
            .fetch_first_async(
                "SELECT GET_LOCK(?1, 10) AS ok",
                QueryOptions::new().indexed([]).bind(text_param(&name)),
            )
            .await
        else {
            return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"));
        };
        if row.read::<i64>("ok").unwrap_or(0) != 1 {
            return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"));
        }
        Some(name)
    } else {
        None
    };

    let result = async {
        let Ok(mut tx) = conn.begin_async(TxOptions::default()).await else {
            return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"));
        };

        match dialect {
            SqlDialect::Postgres => {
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
                        "SELECT 1::bigint AS ok FROM (SELECT pg_advisory_xact_lock(?1)) AS _l",
                        QueryOptions::new().indexed([]).bind(lock_param),
                    )
                    .await
                    .is_err()
                {
                    return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"));
                }
            }
            SqlDialect::Mssql => {
                // DBAPI accepts variables in single statements, but rejects batches.
                // Bind this fixed batch natively.
                let res = format!("vaelguard:role:{tenant_id}");
                let Ok(Some(row)) = tx
                    .fetch_first_async(
                        "DECLARE @r INT; EXEC @r = sp_getapplock @Resource = @P1, @LockMode = 'Exclusive', @LockOwner = 'Transaction', @LockTimeout = 10000; SELECT CAST(@r AS BIGINT) AS ok",
                        QueryOptions::new().bind(text_param(&res)),
                    )
                    .await
                else {
                    return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"));
                };
                if row.read::<i64>("ok").unwrap_or(-1) < 0 {
                    return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"));
                }
            }
            _ => {}
        }

        let q_member = "SELECT id FROM auth_membership WHERE tenant_id = ?1 AND user_id = ?2";
        let Ok(Some(m_row)) = tx
            .fetch_first_async(
                q_member,
                QueryOptions::new().indexed([])
                    .bind(id_param(tenant_id))
                    .bind(id_param(user_id)),
            )
            .await
        else {
            return Err(fail(StatusCode::NOT_FOUND, "not_found"));
        };
        let membership_id = read_id_col(&m_row, "id")
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;

        let q_role = "SELECT id FROM auth_role WHERE tenant_id = ?1 AND name = ?2";
        let Ok(Some(r_row)) = tx
            .fetch_first_async(
                q_role,
                QueryOptions::new().indexed([])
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
            let q_cnt = "SELECT COUNT(*) AS n FROM auth_membership_role mr \
                 JOIN auth_membership m ON m.id = mr.membership_id \
                 JOIN auth_user u ON u.id = m.user_id AND u.tenant_id = m.tenant_id \
                 WHERE m.tenant_id = ?1 AND mr.role_id = ?2 AND mr.membership_id <> ?3 \
                   AND m.status = 'active' AND u.deleted_at IS NULL AND u.status = 'active'";
            let Ok(Some(cnt_row)) = tx
                .fetch_first_async(
                    q_cnt,
                    QueryOptions::new().indexed([])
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

        let q_del = "DELETE FROM auth_membership_role WHERE membership_id = ?1 AND role_id = ?2";
        let Ok(affected) = tx
            .execute_async(
                q_del,
                QueryOptions::new().indexed([])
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
    .await;

    if let Some(name) = mysql_lock_name {
        let _ = conn
            .fetch_first_async(
                "SELECT RELEASE_LOCK(?1) AS ok",
                QueryOptions::new().indexed([]).bind(text_param(&name)),
            )
            .await;
    }

    result
}

pub(super) async fn remove_member_role(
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
