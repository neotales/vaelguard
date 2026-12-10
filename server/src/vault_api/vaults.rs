//! Vault CRUD handlers and server KEK / vault DEK wrapping helpers.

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
    authorize_vault, fail, fmt_ts, is_vault_owner, make_audit_input, map_store_error, now_micros,
    parse_json_bytes, record_denied_audit, require_scope, resolve_expected_row_version,
};

// ---------------------------------------------------------------------------
// Vault & Folder Endpoints
// ---------------------------------------------------------------------------

pub(super) fn vault_to_dto(v: &Vault) -> Result<VaultDto, Response> {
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
pub(super) fn make_server_kek_slot(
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

pub(super) async fn unwrap_vault_server_key_with_id(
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

pub(super) async fn unwrap_vault_server_key(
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

pub(super) fn random_32() -> Result<KeyBytes, Response> {
    let mut raw = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *raw)
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "rng_failure"))?;
    Ok(KeyBytes::from_zeroizing(raw))
}

#[allow(clippy::too_many_lines)]
pub(super) async fn list_vaults(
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
        if match super::authz::has_live_policies(&state, caller.tenant_id).await {
            Ok(live) => live,
            Err(r) => return r,
        } {
            let mut visible = match super::common::has_effective_capability(
                &state,
                &caller,
                &vault,
                None,
                None,
                VaultCapability::ReadMeta,
                now,
            )
            .await
            {
                Ok(v) => v,
                Err(r) => return r,
            };
            if !visible {
                let entries = match state
                    .vault_store
                    .list_secrets(caller.tenant_id, vault.id, false)
                    .await
                {
                    Ok(entries) => entries,
                    Err(err) => return map_store_error(err),
                };
                for entry in entries {
                    match super::common::has_effective_capability(
                        &state,
                        &caller,
                        &vault,
                        entry.folder_id,
                        Some(entry.id),
                        VaultCapability::ReadMeta,
                        now,
                    )
                    .await
                    {
                        Ok(true) => {
                            visible = true;
                            break;
                        }
                        Ok(false) => {}
                        Err(r) => return r,
                    }
                }
            }
            if visible {
                match vault_to_dto(&vault) {
                    Ok(dto) => out.push(dto),
                    Err(r) => return r,
                }
            }
            continue;
        }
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
pub(super) async fn create_vault(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    // Hold the KEK read lease across slot sealing AND DB commit so `rotate_kek` (which takes
    // `lock_key.write()`) cleanly fences concurrent in-process vault creation until commit.
    let kek_lease = state.lock_key.read().await;
    let Some(active_kek) = kek_lease.as_ref() else {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "vault_locked");
    };
    let kek_id = active_kek.kek_id.clone();
    let server_kek = KeyBytes::new(*active_kek.kek.expose());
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
    let request = vaelguard_access::AccessRequest {
        targets: vec![
            format!("vault:{vault_id}"),
            format!("slug:{}", slug.as_str()),
        ],
        entry_id: None,
        path: None,
        kind: vaelguard_access::AccessKind::Secret,
        capability: vaelguard_access::AccessCapability::Write,
    };
    if let Err(resp) = super::authz::require_access(
        &state,
        &caller,
        &request,
        vaelguard_access::EmptyPolicy::DeferToLegacyGrant,
    )
    .await
    {
        return resp;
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

pub(super) async fn delete_vault(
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
