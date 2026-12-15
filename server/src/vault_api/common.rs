//! Shared error mapping, JSON parsing, RBAC/grant authorization, and DB helpers.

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

// ---------------------------------------------------------------------------
// Error / Parsing / AuthZ Helpers
// ---------------------------------------------------------------------------

pub(super) fn fail(status: StatusCode, code: &'static str) -> Response {
    (status, Json(json!({ "error": code }))).into_response()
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

pub(super) fn resolve_expected_row_version(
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

pub(super) fn is_vault_owner(vault: &Vault, caller: &CallerContext) -> bool {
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

pub(super) fn is_role_owner(caller: &CallerContext) -> bool {
    caller.auth_source == crate::vault_auth::AuthSource::Standalone
        && caller.roles.iter().any(|r| r == "owner")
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

pub(super) async fn has_effective_capability(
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
    if let Some(decision) =
        super::authz::native_decision(state, caller, vault, secret_id, required).await?
        && !decision.defer_legacy
    {
        return Ok(decision.effect == vaelguard_access::Effect::Allow);
    }
    Ok(caller.is_admin || is_vault_owner(vault, caller) || allowed.contains(&required))
}

pub(super) struct PreAuth {
    pub(super) has_vault_level: bool,
}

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
    if super::authz::has_live_policies(state, caller.tenant_id).await? {
        // Resolve metadata only; the exact item gate below decides access before any decrypt.
        return Ok(PreAuth {
            has_vault_level: false,
        });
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

pub(super) async fn authorize_vault(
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
