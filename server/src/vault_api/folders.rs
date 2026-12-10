//! Folder CRUD, subtree authorization, and cascade path update handlers.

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
    authorize_vault, fail, fmt_ts, has_effective_capability, make_audit_input, map_store_error,
    now_micros, parse_json_bytes, pre_authorize_vault_or_scoped, require_scope,
    resolve_expected_row_version, unwrap_vault_server_key, unwrap_vault_server_key_with_id,
};

pub(super) async fn list_folders(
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

pub(super) async fn get_cached_key_with_id(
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

pub(super) async fn get_cached_key(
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

pub(super) async fn folder_to_dto(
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
pub(super) async fn create_folder(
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
    subtree_items: &[VaultSecret],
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
    items.sort_unstable_by_key(|item| item.id);
    for item in items {
        super::authz::require_entry(
            state,
            caller,
            vault,
            (item.id, item.path.as_str(), item.secret_kind),
            item.folder_id,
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
pub(super) async fn update_folder(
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
            if let Err(resp) = authorize_folder_subtree_write(
                &state,
                &caller,
                &vault,
                folder_id,
                &subtree_folder_ids,
                &subtree_items,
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
                if let Err(resp) = super::authz::require_entry(
                    &state,
                    &caller,
                    &vault,
                    (item.id, new_path.as_str(), item.secret_kind),
                    item.folder_id,
                    VaultCapability::Write,
                    "folder.update",
                )
                .await
                {
                    return resp;
                }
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
                    subtree_item_refs.push(item.clone());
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
                if item.row_version != d.expected_row_version
                    || !item
                        .folder_id
                        .is_some_and(|fid| subtree_folder_ids.contains(&fid))
                {
                    return fail(StatusCode::CONFLICT, "conflict");
                }
                if let Err(resp) = super::authz::require_entry(
                    &state,
                    &caller,
                    &vault,
                    (item.id, new_path.as_str(), item.secret_kind),
                    item.folder_id,
                    VaultCapability::Write,
                    "folder.update",
                )
                .await
                {
                    return resp;
                }
                let Some(next_item_row_ver) = item.row_version.checked_add(1) else {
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

pub(super) async fn delete_folder(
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
