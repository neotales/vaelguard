//! Vault change-log sync, audit log query, and cryptographic hash-chain verification handlers.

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

use super::{authorize_vault, fail, fmt_ts, map_store_error, record_denied_audit, require_scope};

pub(super) async fn list_changes(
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

pub(super) async fn list_audit(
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

pub(super) async fn verify_audit_chain(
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
