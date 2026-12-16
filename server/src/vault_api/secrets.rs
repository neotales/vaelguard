//! Mark 2 secret CRUD, reorder, reveal, restore, SSH signing, and vault icons.
//!
//! Secrets are KV items addressed by `(group_id, leaf_key)` (Tree view) or a full
//! canonical `key` (Flat view). Metadata list/detail responses never carry plaintext
//! or ciphertext values; plaintext is released only through the reveal routes behind
//! `vault:reveal` scope and per-target `RevealField` authorization, and SSH signing
//! never exports private key material.
#![allow(clippy::manual_let_else)]

use std::collections::{HashMap, HashSet};

use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, RawQuery, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::Deserialize;
use vaelguard_access::{AccessCapability, AccessKind, Effect, EmptyPolicy};
use vaelguard_core::api::{
    AttachmentMetaDto, Base64Bytes, CreateSecretDto, ListSecretsResponseDto, ReorderRequest,
    RevealSecretRequestDto, RevealedSecretDto, SecretDetailDto, SecretFieldDto,
    SecretFieldUpdateDto, SecretSummaryDto, SecretTagDto, SshSignRequestDto, SshSignResponseDto,
    SyncSeqResponseDto, UpdateSecretDto, WireSecretBytes, WireSecretText,
};
use vaelguard_core::{
    AuditOutcome, CanonicalSelector, CreateSecretRequest, EncryptionMode, FieldKey, FieldStorage,
    FieldTypeHint, GroupPrefix, Id, MAX_AGGREGATE_FIELDS_BYTES, MAX_FIELDS_PER_SECRET,
    MAX_PAYLOAD_BYTES, MAX_TAGS_PER_SECRET, MAX_USERNAME_BYTES, PatchField, PathSegment, ROOT_UUID,
    SecretAddressWrite, SecretKey, SecretTemplateManifest, SecretText, SlotLayer, StoreError,
    TemplateFieldDef, TemplateState, Timestamp, UpdateSecretRequest, UrlOrigin, Vault,
    VaultAttachmentMeta, VaultCapability, VaultGroup, VaultIcon, VaultIconKind, VaultSecret,
    VaultSecretField, VaultSecretTag, VaultStore, Vgpm2Codec, Vgpm2Payload, builtin_templates,
    parse_rfc3339_micros, slot_for_optional, validate_field_value, validate_icon_id,
    validate_plaintext_url, validate_uuid_v7, vgpm2_tag,
};
use vaelguard_seal::{
    ContextAad, HeaderExt, KeyKind as SealKeyKind, KeyMaterial, OpenLimits, SealConfig, VgEnvelope,
};
use zeroize::{Zeroize, Zeroizing};

use crate::pki_ssh_signer::fips_mode;
use crate::vault_auth::CallerContext;
use crate::vault_query::{parse_delete_secret_query, parse_items_query};
use crate::vault_state::VaultServerState;

use super::authz::{PolicySnapshot, load_snapshot, native_request, require_tag_mutation_access};
use super::common::{
    eval_grant_request, fail, fmt_ts, get_cached_key, is_vault_owner, make_audit_input,
    map_store_error, not_found, now_micros, parse_json_bytes, parse_optional_row_version,
    record_denied_audit, require_scope, resolve_expected_row_version, resolve_if_match_row_version,
    secret_reply,
};
use vaelguard_core::SecretBytes;

pub(super) fn router() -> Router<VaultServerState> {
    Router::new()
        .route(
            "/vaults/{vault_id}/secrets",
            get(list_secrets_handler).post(create_secret_handler),
        )
        .route(
            "/vaults/{vault_id}/secrets/reorder",
            post(reorder_secrets_handler),
        )
        .route(
            "/vaults/{vault_id}/secrets/{secret_id}",
            get(get_secret_handler)
                .put(update_secret_handler)
                .delete(delete_secret_handler),
        )
        .route(
            "/vaults/{vault_id}/secrets/{secret_id}/restore",
            post(restore_secret_handler),
        )
        .route(
            "/vaults/{vault_id}/secrets/{secret_id}/reveal",
            post(reveal_secret_handler),
        )
        .route(
            "/vaults/{vault_id}/secrets/{secret_id}/ssh-sign",
            post(ssh_sign_handler),
        )
        .route(
            "/vaults/{vault_id}/icons/{icon_id}",
            get(get_icon_handler)
                .put(put_icon_handler)
                .delete(delete_icon_handler),
        )
}

// ---------------------------------------------------------------------------
// Shared helpers (used by fields_attachments and certs_keys)
// ---------------------------------------------------------------------------

pub(super) type DekCache = HashMap<(SlotLayer, Id), vaelguard_core::KeyBytes>;

pub(super) async fn load_vault_live(
    state: &VaultServerState,
    caller: &CallerContext,
    vault_id: Id,
) -> Result<Vault, Response> {
    match state.vault_store.get_vault(caller.scope_id, vault_id).await {
        Ok(v) if v.deleted_at.is_none() => Ok(v),
        Ok(_) | Err(StoreError::NotFound) => Err(not_found()),
        Err(err) => Err(map_store_error(err)),
    }
}

pub(super) async fn load_secret_row(
    state: &VaultServerState,
    caller: &CallerContext,
    vault_id: Id,
    secret_id: Id,
) -> Result<VaultSecret, Response> {
    match state
        .vault_store
        .get_secret(caller.scope_id, vault_id, secret_id)
        .await
    {
        Ok(s) => Ok(s),
        Err(StoreError::NotFound) => Err(not_found()),
        Err(err) => Err(map_store_error(err)),
    }
}

pub(super) async fn epoch_u32(
    state: &VaultServerState,
    scope_id: Id,
    vault_id: Id,
    key_id: Id,
) -> Result<u32, Response> {
    let epoch = state
        .vault_store
        .get_key_epoch(scope_id, vault_id, key_id)
        .await
        .map_err(map_store_error)?
        .epoch;
    u32::try_from(epoch).map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))
}

pub(super) async fn dek_for(
    state: &VaultServerState,
    vault: &Vault,
    kek: &vaelguard_core::KeyBytes,
    cache: &mut DekCache,
    layer: SlotLayer,
    key_id: Id,
) -> Result<vaelguard_core::KeyBytes, Response> {
    get_cached_key(state, vault, kek, cache, layer, key_id).await
}

fn seal_with(
    config: &SealConfig,
    dek: &vaelguard_core::KeyBytes,
    key_id: Id,
    epoch: u32,
    aad: &ContextAad,
    plaintext: &[u8],
) -> Result<Vec<u8>, Response> {
    let ext = HeaderExt {
        dek_id: Some(key_id),
        dek_epoch: Some(epoch),
        ..HeaderExt::default()
    };
    VgEnvelope::seal(config, KeyMaterial::Symmetric(dek), &ext, aad, plaintext)
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))
}

pub(super) fn seal_inner(
    dek: &vaelguard_core::KeyBytes,
    key_id: Id,
    epoch: u32,
    aad: &ContextAad,
    plaintext: &[u8],
) -> Result<Vec<u8>, Response> {
    seal_with(
        &SealConfig::symmetric_default(),
        dek,
        key_id,
        epoch,
        aad,
        plaintext,
    )
}

pub(super) fn seal_attachment_inner(
    dek: &vaelguard_core::KeyBytes,
    key_id: Id,
    epoch: u32,
    aad: &ContextAad,
    plaintext: &[u8],
) -> Result<Vec<u8>, Response> {
    seal_with(
        &SealConfig::attachment_default(),
        dek,
        key_id,
        epoch,
        aad,
        plaintext,
    )
}

pub(super) fn seal_outer(
    dek: &vaelguard_core::KeyBytes,
    key_id: Id,
    epoch: u32,
    aad: &ContextAad,
    inner: &[u8],
) -> Result<Vec<u8>, Response> {
    let ext = HeaderExt {
        dek_id: Some(key_id),
        dek_epoch: Some(epoch),
        ..HeaderExt::default()
    };
    VgEnvelope::seal_outer_envelope(&SealConfig::outer_default(), dek, &ext, aad, inner)
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_input"))
}

pub(super) fn seal_outer_attachment(
    dek: &vaelguard_core::KeyBytes,
    key_id: Id,
    epoch: u32,
    aad: &ContextAad,
    inner: &[u8],
) -> Result<Vec<u8>, Response> {
    let ext = HeaderExt {
        dek_id: Some(key_id),
        dek_epoch: Some(epoch),
        ..HeaderExt::default()
    };
    VgEnvelope::seal_outer_envelope(
        &SealConfig::outer_attachment_default(),
        dek,
        &ext,
        aad,
        inner,
    )
    .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_input"))
}

fn open_with(
    dek: &vaelguard_core::KeyBytes,
    aad: &ContextAad,
    cipher: &[u8],
    limits: &OpenLimits,
) -> Result<SecretBytes, Response> {
    let (_hdr, pt) = VgEnvelope::open(
        KeyMaterial::Symmetric(dek),
        SealKeyKind::SymmetricKey,
        limits,
        aad,
        cipher,
    )
    .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    Ok(pt)
}

pub(super) fn open_inner(
    dek: &vaelguard_core::KeyBytes,
    aad: &ContextAad,
    cipher: &[u8],
) -> Result<SecretBytes, Response> {
    open_with(dek, aad, cipher, &OpenLimits::standard())
}

pub(super) fn open_outer(
    dek: &vaelguard_core::KeyBytes,
    aad: &ContextAad,
    cipher: &[u8],
) -> Result<SecretBytes, Response> {
    open_with(dek, aad, cipher, &OpenLimits::for_outer())
}

pub(super) fn open_attachment_inner(
    dek: &vaelguard_core::KeyBytes,
    aad: &ContextAad,
    cipher: &[u8],
) -> Result<SecretBytes, Response> {
    open_with(dek, aad, cipher, &OpenLimits::for_attachment())
}

pub(super) fn open_outer_attachment(
    dek: &vaelguard_core::KeyBytes,
    aad: &ContextAad,
    cipher: &[u8],
) -> Result<SecretBytes, Response> {
    open_with(dek, aad, cipher, &OpenLimits::for_outer_attachment())
}

/// Current inner DEK epoch key `(key_id, epoch, dek)` for a `server_sealed` vault.
pub(super) async fn current_inner(
    state: &VaultServerState,
    scope_id: Id,
    vault: &Vault,
    kek: &vaelguard_core::KeyBytes,
    cache: &mut DekCache,
) -> Result<(Id, u32, vaelguard_core::KeyBytes), Response> {
    let key_id = vault.current_inner_key_id;
    let epoch = epoch_u32(state, scope_id, vault.id, key_id).await?;
    let dek = dek_for(state, vault, kek, cache, SlotLayer::VaultDek, key_id).await?;
    Ok((key_id, epoch, dek))
}

/// Current outer DEK epoch key `(key_id, epoch, dek)` for a `client_e2ee_double` vault.
pub(super) async fn current_outer(
    state: &VaultServerState,
    scope_id: Id,
    vault: &Vault,
    kek: &vaelguard_core::KeyBytes,
    cache: &mut DekCache,
) -> Result<(Id, u32, vaelguard_core::KeyBytes), Response> {
    let key_id = vault
        .current_outer_key_id
        .ok_or_else(|| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let epoch = epoch_u32(state, scope_id, vault.id, key_id).await?;
    let dek = dek_for(state, vault, kek, cache, SlotLayer::OuterServerDek, key_id).await?;
    Ok((key_id, epoch, dek))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn decrypt_value_cell(
    state: &VaultServerState,
    scope_id: Id,
    vault: &Vault,
    kek: &vaelguard_core::KeyBytes,
    cache: &mut DekCache,
    secret_id: Id,
    cipher: &[u8],
    seal_id: Id,
    key_id: Id,
    outer_key_id: Option<Id>,
) -> Result<SecretBytes, Response> {
    match vault.encryption_mode {
        EncryptionMode::ServerSealed => {
            let dek = dek_for(state, vault, kek, cache, SlotLayer::VaultDek, key_id).await?;
            let epoch = epoch_u32(state, scope_id, vault.id, key_id).await?;
            let aad =
                ContextAad::secret_value(scope_id, vault.id, secret_id, seal_id, key_id, epoch)
                    .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            let pt = open_inner(&dek, &aad, cipher)?;
            match Vgpm2Codec::decode_expected(pt.expose(), vgpm2_tag::VALUE) {
                Ok(Vgpm2Payload::Value(bytes)) => Ok(bytes),
                _ => Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")),
            }
        }
        EncryptionMode::ClientE2eeDouble => {
            let outer_id = outer_key_id
                .ok_or_else(|| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            let dek = dek_for(
                state,
                vault,
                kek,
                cache,
                SlotLayer::OuterServerDek,
                outer_id,
            )
            .await?;
            let inner_epoch = epoch_u32(state, scope_id, vault.id, key_id).await?;
            let outer_epoch = epoch_u32(state, scope_id, vault.id, outer_id).await?;
            let aad = ContextAad::outer_secret_value(
                scope_id,
                vault.id,
                secret_id,
                seal_id,
                key_id,
                inner_epoch,
                outer_id,
                outer_epoch,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            open_outer(&dek, &aad, cipher)
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn decrypt_notes_cell(
    state: &VaultServerState,
    scope_id: Id,
    vault: &Vault,
    kek: &vaelguard_core::KeyBytes,
    cache: &mut DekCache,
    secret_id: Id,
    cipher: &[u8],
    seal_id: Id,
    key_id: Id,
    outer_key_id: Option<Id>,
) -> Result<SecretBytes, Response> {
    match vault.encryption_mode {
        EncryptionMode::ServerSealed => {
            let dek = dek_for(state, vault, kek, cache, SlotLayer::VaultDek, key_id).await?;
            let epoch = epoch_u32(state, scope_id, vault.id, key_id).await?;
            let aad =
                ContextAad::secret_notes(scope_id, vault.id, secret_id, seal_id, key_id, epoch)
                    .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            let pt = open_inner(&dek, &aad, cipher)?;
            match Vgpm2Codec::decode_expected(pt.expose(), vgpm2_tag::NOTES) {
                Ok(Vgpm2Payload::Notes(text)) => Ok(SecretBytes::from_slice(text.as_bytes())),
                _ => Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")),
            }
        }
        EncryptionMode::ClientE2eeDouble => {
            let outer_id = outer_key_id
                .ok_or_else(|| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            let dek = dek_for(
                state,
                vault,
                kek,
                cache,
                SlotLayer::OuterServerDek,
                outer_id,
            )
            .await?;
            let inner_epoch = epoch_u32(state, scope_id, vault.id, key_id).await?;
            let outer_epoch = epoch_u32(state, scope_id, vault.id, outer_id).await?;
            let aad = ContextAad::outer_secret_notes(
                scope_id,
                vault.id,
                secret_id,
                seal_id,
                key_id,
                inner_epoch,
                outer_id,
                outer_epoch,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            open_outer(&dek, &aad, cipher)
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn decrypt_field_cell(
    state: &VaultServerState,
    scope_id: Id,
    vault: &Vault,
    kek: &vaelguard_core::KeyBytes,
    cache: &mut DekCache,
    secret_id: Id,
    field_id: Id,
    cipher: &[u8],
    seal_id: Id,
    key_id: Id,
    outer_key_id: Option<Id>,
) -> Result<SecretBytes, Response> {
    match vault.encryption_mode {
        EncryptionMode::ServerSealed => {
            let dek = dek_for(state, vault, kek, cache, SlotLayer::VaultDek, key_id).await?;
            let epoch = epoch_u32(state, scope_id, vault.id, key_id).await?;
            let aad = ContextAad::secret_field(
                scope_id, vault.id, secret_id, field_id, seal_id, key_id, epoch,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            let pt = open_inner(&dek, &aad, cipher)?;
            match Vgpm2Codec::decode_expected(pt.expose(), vgpm2_tag::FIELD) {
                Ok(Vgpm2Payload::Field(text)) => Ok(SecretBytes::from_slice(text.as_bytes())),
                _ => Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")),
            }
        }
        EncryptionMode::ClientE2eeDouble => {
            let outer_id = outer_key_id
                .ok_or_else(|| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            let dek = dek_for(
                state,
                vault,
                kek,
                cache,
                SlotLayer::OuterServerDek,
                outer_id,
            )
            .await?;
            let inner_epoch = epoch_u32(state, scope_id, vault.id, key_id).await?;
            let outer_epoch = epoch_u32(state, scope_id, vault.id, outer_id).await?;
            let aad = ContextAad::outer_secret_field(
                scope_id,
                vault.id,
                secret_id,
                field_id,
                seal_id,
                key_id,
                inner_epoch,
                outer_id,
                outer_epoch,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            open_outer(&dek, &aad, cipher)
        }
    }
}

pub(super) async fn template_for(
    state: &VaultServerState,
    secret_type: &str,
    revision: i64,
) -> Result<SecretTemplateManifest, Response> {
    match state.vault_store.get_template(secret_type, revision).await {
        Ok(t) => Ok(t),
        Err(StoreError::NotFound) => builtin_templates()
            .into_iter()
            .find(|t| t.secret_type == secret_type && t.revision == revision)
            .ok_or_else(|| fail(StatusCode::BAD_REQUEST, "invalid_template")),
        Err(err) => Err(map_store_error(err)),
    }
}

pub(super) fn field_key_for_selector(selector: &CanonicalSelector) -> Option<FieldKey> {
    match selector {
        CanonicalSelector::CustomField(key) => Some(key.clone()),
        CanonicalSelector::Value => FieldKey::parse("value").ok(),
        CanonicalSelector::Username => FieldKey::parse("username").ok(),
        CanonicalSelector::Url => FieldKey::parse("url").ok(),
        CanonicalSelector::Notes => FieldKey::parse("notes").ok(),
        CanonicalSelector::Attachment(_) => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn secret_cap_allowed(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    secret: Option<&VaultSecret>,
    secret_key: Option<SecretKey>,
    tags: &[VaultSecretTag],
    cap: AccessCapability,
    vault_cap: VaultCapability,
    selector: Option<CanonicalSelector>,
    field_id: Option<Id>,
    snapshot: &PolicySnapshot,
    now: Timestamp,
) -> Result<bool, Response> {
    let mut request = native_request(vault, secret, secret_key, cap);
    request.tags = tags.to_vec();
    if let Some(sel) = &selector {
        request.field_key = field_key_for_selector(sel);
    }
    request.selector = selector;
    request.field_id = field_id;
    let decision = snapshot.evaluate(&request, EmptyPolicy::DeferToLegacyGrant);
    if !decision.defer_legacy {
        return Ok(decision.effect == Effect::Allow);
    }
    let (allowed, denied) = state
        .vault_store
        .evaluate_effective_grants(&eval_grant_request(
            caller,
            vault.id,
            secret.and_then(|s| s.group_id),
            secret.map(|s| s.id),
            now,
        ))
        .await
        .map_err(map_store_error)?;
    if denied.contains(&vault_cap) {
        return Ok(false);
    }
    Ok(is_vault_owner(vault, caller) || allowed.contains(&vault_cap))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn resource_cap_allowed(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    kind: AccessKind,
    entry_id: Option<Id>,
    secret_key: Option<SecretKey>,
    cap: AccessCapability,
    vault_cap: VaultCapability,
    selector: Option<CanonicalSelector>,
    snapshot: &PolicySnapshot,
    now: Timestamp,
) -> Result<bool, Response> {
    let mut request = native_request(vault, None, secret_key, cap);
    request.kind = kind;
    request.entry_id = entry_id.map(|id| id.to_string());
    request.secret_id = None;
    if let Some(sel) = &selector {
        request.field_key = field_key_for_selector(sel);
    }
    request.selector = selector;
    let decision = snapshot.evaluate(&request, EmptyPolicy::DeferToLegacyGrant);
    if !decision.defer_legacy {
        return Ok(decision.effect == Effect::Allow);
    }
    let (allowed, denied) = state
        .vault_store
        .evaluate_effective_grants(&eval_grant_request(caller, vault.id, None, None, now))
        .await
        .map_err(map_store_error)?;
    if denied.contains(&vault_cap) {
        return Ok(false);
    }
    Ok(is_vault_owner(vault, caller) || allowed.contains(&vault_cap))
}

pub(super) fn deny_response(vault: &Vault, caller: &CallerContext) -> Response {
    if is_vault_owner(vault, caller) {
        fail(StatusCode::FORBIDDEN, "forbidden")
    } else {
        not_found()
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn require_secret_cap(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    secret: &VaultSecret,
    secret_key: Option<SecretKey>,
    tags: &[VaultSecretTag],
    cap: AccessCapability,
    vault_cap: VaultCapability,
    selector: Option<CanonicalSelector>,
    field_id: Option<Id>,
    snapshot: &PolicySnapshot,
    now: Timestamp,
    action: &str,
) -> Result<(), Response> {
    let ok = secret_cap_allowed(
        state,
        caller,
        vault,
        Some(secret),
        secret_key,
        tags,
        cap,
        vault_cap,
        selector,
        field_id,
        snapshot,
        now,
    )
    .await?;
    if ok {
        return Ok(());
    }
    let _ = record_denied_audit(
        state,
        caller,
        Some(vault.id),
        action,
        Some("item"),
        Some(secret.id),
        "missing_capability",
    )
    .await;
    Err(deny_response(vault, caller))
}

pub(super) fn key_string_for(secret: &VaultSecret, prefixes: &HashMap<Id, String>) -> String {
    match secret.group_id.and_then(|g| prefixes.get(&g)) {
        Some(prefix) => format!("{prefix}/{}", secret.leaf_key.as_str()),
        None => secret.leaf_key.as_str().to_owned(),
    }
}

pub(super) async fn group_prefix_map(
    state: &VaultServerState,
    scope_id: Id,
    vault_id: Id,
) -> Result<HashMap<Id, String>, Response> {
    let groups = state
        .vault_store
        .list_groups(scope_id, vault_id)
        .await
        .map_err(map_store_error)?;
    Ok(groups
        .into_iter()
        .map(|g| (g.id, g.full_prefix.as_str().to_owned()))
        .collect())
}

pub(super) fn secret_key_for(
    secret: &VaultSecret,
    prefixes: &HashMap<Id, String>,
) -> Option<SecretKey> {
    let key = key_string_for(secret, prefixes);
    SecretKey::parse(&key).ok()
}

pub(super) fn summary_dto(
    secret: &VaultSecret,
    key_str: &str,
    tags: Vec<SecretTagDto>,
) -> Result<SecretSummaryDto, Response> {
    Ok(SecretSummaryDto {
        id: secret.id,
        vault_id: secret.vault_id,
        group_id: secret.group_id,
        leaf_key: secret.leaf_key.as_str().to_owned(),
        key: key_str.to_owned(),
        secret_type: secret.secret_type.clone(),
        template_revision: secret.template_revision,
        url: secret.url.clone(),
        url_origin: secret.url_origin.as_ref().map(|o| o.as_str().to_owned()),
        username: secret.username.clone(),
        icon_id: secret.icon_id.clone(),
        sort_order: secret.sort_order,
        tags,
        disabled: secret.disabled,
        expires_at: match secret.expires_at {
            Some(ts) => Some(fmt_ts(ts)?),
            None => None,
        },
        deleted_at: match secret.deleted_at {
            Some(ts) => Some(fmt_ts(ts)?),
            None => None,
        },
        created_at: fmt_ts(secret.created_at)?,
        updated_at: fmt_ts(secret.updated_at)?,
        row_version: secret.row_version,
    })
}

pub(super) fn tags_to_dtos(tags: &[VaultSecretTag]) -> Vec<SecretTagDto> {
    tags.iter()
        .map(|t| SecretTagDto {
            key: t.tag_key.clone(),
            value: t.tag_value.clone(),
        })
        .collect()
}

pub(super) fn field_descriptor(field: &VaultSecretField) -> SecretFieldDto {
    SecretFieldDto {
        field_id: Some(field.field_id),
        name: field.field_key.as_str().to_owned(),
        label: field.label.clone(),
        type_hint: field.type_hint,
        encrypted: field.storage == FieldStorage::Sealed,
        sort_order: field.sort_order,
        value: None,
        sealed_value: None,
        seal_id: field.seal_id,
        key_id: field.key_id,
        outer_key_id: field.outer_key_id,
    }
}

pub(super) fn attachment_meta_dto(meta: &VaultAttachmentMeta) -> AttachmentMetaDto {
    AttachmentMetaDto {
        secret_id: meta.secret_id,
        attachment_id: meta.attachment_id,
        name: meta.name.as_str().to_owned(),
        filename: meta.filename.clone(),
        media_type: meta.media_type.clone(),
        sort_order: meta.sort_order,
        byte_len: meta.byte_len,
        seal_id: meta.seal_id,
    }
}

pub(super) async fn secret_detail_dto(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    secret: &VaultSecret,
) -> Result<SecretDetailDto, Response> {
    let prefixes = group_prefix_map(state, caller.scope_id, vault.id).await?;
    let key_str = key_string_for(secret, &prefixes);
    let tags = state
        .vault_store
        .list_secret_tags(caller.scope_id, vault.id, secret.id)
        .await
        .map_err(map_store_error)?;
    let fields = state
        .vault_store
        .list_secret_fields(caller.scope_id, vault.id, secret.id)
        .await
        .map_err(map_store_error)?;
    let attachments = state
        .vault_store
        .list_secret_attachments(caller.scope_id, vault.id, secret.id)
        .await
        .map_err(map_store_error)?;
    Ok(SecretDetailDto {
        secret: summary_dto(secret, &key_str, tags_to_dtos(&tags))?,
        fields: fields.iter().map(field_descriptor).collect(),
        attachments: attachments.iter().map(attachment_meta_dto).collect(),
    })
}

pub(super) fn store_tags_for(
    vault_id: Id,
    secret_id: Id,
    tags: &[SecretTagDto],
) -> Result<Vec<VaultSecretTag>, Response> {
    if tags.len() > MAX_TAGS_PER_SECRET {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_tag"));
    }
    let mut out: Vec<VaultSecretTag> = Vec::with_capacity(tags.len());
    for tag in tags {
        let parsed = VaultSecretTag::new(vault_id, secret_id, tag.key.clone(), tag.value.clone())
            .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_tag"))?;
        if !out.contains(&parsed) {
            out.push(parsed);
        }
    }
    Ok(out)
}

pub(super) fn validate_username(username: Option<&str>) -> Result<Option<String>, Response> {
    match username {
        None => Ok(None),
        Some(u) => {
            if u.len() > MAX_USERNAME_BYTES || u.chars().any(char::is_control) {
                return Err(fail(StatusCode::BAD_REQUEST, "invalid_username"));
            }
            Ok(Some(u.to_owned()))
        }
    }
}

pub(super) fn validate_icon(icon_id: Option<&str>) -> Result<Option<String>, Response> {
    match icon_id {
        None => Ok(None),
        Some(i) => {
            validate_icon_id(i).map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_icon_id"))?;
            Ok(Some(i.to_owned()))
        }
    }
}

pub(super) fn parse_expires(expires_at: Option<&str>) -> Result<Option<Timestamp>, Response> {
    match expires_at {
        None => Ok(None),
        Some(raw) => parse_rfc3339_micros(raw)
            .map(Some)
            .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_expires_at")),
    }
}

pub(super) fn validate_url(
    url: Option<&str>,
) -> Result<(Option<String>, Option<UrlOrigin>), Response> {
    match url {
        None => Ok((None, None)),
        Some(u) => {
            let origin = validate_plaintext_url(u)
                .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_url"))?;
            Ok((Some(u.to_owned()), origin))
        }
    }
}

fn validate_field_text(
    def: Option<&TemplateFieldDef>,
    hint: FieldTypeHint,
    text: &str,
) -> Result<(), Response> {
    if text.len() > hint.max_value_bytes() {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_field_value"));
    }
    let result = match def {
        Some(def) => def.validate_value(text),
        None => validate_field_value(hint, text, false),
    };
    result.map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_field_value"))
}

/// Build (and seal, on `server_sealed`) one stored custom-field row from its DTO.
/// Returns the row plus its plaintext byte length for aggregate-limit accounting.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
pub(super) async fn build_field_row(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    kek: &vaelguard_core::KeyBytes,
    cache: &mut DekCache,
    secret_id: Id,
    template: &SecretTemplateManifest,
    dto: &SecretFieldDto,
    existing_by_key: Option<&VaultSecretField>,
) -> Result<(VaultSecretField, usize), Response> {
    let key_str = dto.name.as_str();
    let field_key =
        FieldKey::parse(key_str).map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_field_key"))?;
    if matches!(key_str, "value" | "username" | "url" | "notes") {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_field_key"));
    }
    if template.aliases.iter().any(|a| a.alias.as_str() == key_str) {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_field_key"));
    }
    let def = template.field(key_str);
    if let Some(def) = def
        && def.target != vaelguard_core::TemplateFieldTarget::Custom
    {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_field_key"));
    }
    if let Some(def) = def {
        if dto.type_hint != def.type_hint {
            return Err(fail(StatusCode::BAD_REQUEST, "invalid_field_value"));
        }
        if dto.encrypted != (def.storage == FieldStorage::Sealed) {
            return Err(fail(StatusCode::BAD_REQUEST, "invalid_field_value"));
        }
    }
    if dto.type_hint.must_be_sealed() && !dto.encrypted {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_field_value"));
    }
    if let Some(existing) = existing_by_key
        && existing.storage == FieldStorage::Sealed
        && !dto.encrypted
    {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_field_value"));
    }
    if dto
        .label
        .as_ref()
        .is_some_and(|l| l.len() > 1024 || l.chars().any(char::is_control))
    {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_field_value"));
    }
    let field_id = dto
        .field_id
        .or_else(|| existing_by_key.map(|f| f.field_id))
        .unwrap_or_else(Id::now_v7);
    if !validate_uuid_v7(field_id) {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_field_key"));
    }

    match vault.encryption_mode {
        EncryptionMode::ServerSealed => {
            if dto.encrypted {
                if dto.sealed_value.is_some() {
                    return Err(fail(StatusCode::BAD_REQUEST, "invalid_input"));
                }
                let value = dto
                    .value
                    .as_ref()
                    .ok_or_else(|| fail(StatusCode::BAD_REQUEST, "invalid_input"))?;
                let text = value.as_secret().as_str();
                validate_field_text(def, dto.type_hint, text)?;
                let plain_len = text.len();
                let encoded = Vgpm2Codec::encode(&Vgpm2Payload::Field(SecretText::new(text)))
                    .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_field_value"))?;
                let (key_id, epoch, dek) =
                    current_inner(state, caller.scope_id, vault, kek, cache).await?;
                let seal_id = Id::now_v7();
                let aad = ContextAad::secret_field(
                    caller.scope_id,
                    vault.id,
                    secret_id,
                    field_id,
                    seal_id,
                    key_id,
                    epoch,
                )
                .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
                let cipher = seal_inner(&dek, key_id, epoch, &aad, encoded.expose())?;
                Ok((
                    VaultSecretField::sealed(
                        vault.id,
                        secret_id,
                        field_id,
                        field_key,
                        dto.label.clone(),
                        dto.type_hint,
                        dto.sort_order,
                        cipher,
                        seal_id,
                        key_id,
                        None,
                    ),
                    plain_len,
                ))
            } else {
                if dto.sealed_value.is_some() {
                    return Err(fail(StatusCode::BAD_REQUEST, "invalid_input"));
                }
                let value = dto
                    .value
                    .as_ref()
                    .ok_or_else(|| fail(StatusCode::BAD_REQUEST, "invalid_input"))?;
                let text = value.as_secret().as_str();
                validate_field_text(def, dto.type_hint, text)?;
                Ok((
                    VaultSecretField::plain(
                        vault.id,
                        secret_id,
                        field_id,
                        field_key,
                        dto.label.clone(),
                        dto.type_hint,
                        dto.sort_order,
                        text.to_owned(),
                    ),
                    text.len(),
                ))
            }
        }
        EncryptionMode::ClientE2eeDouble => {
            if dto.encrypted {
                if dto.value.is_some() {
                    return Err(fail(StatusCode::BAD_REQUEST, "invalid_input"));
                }
                let sealed = dto
                    .sealed_value
                    .as_ref()
                    .ok_or_else(|| fail(StatusCode::BAD_REQUEST, "invalid_input"))?;
                let seal_id = dto
                    .seal_id
                    .ok_or_else(|| fail(StatusCode::BAD_REQUEST, "invalid_input"))?;
                let key_id = dto
                    .key_id
                    .ok_or_else(|| fail(StatusCode::BAD_REQUEST, "invalid_input"))?;
                if key_id != vault.current_inner_key_id {
                    return Err(fail(StatusCode::BAD_REQUEST, "invalid_input"));
                }
                let (outer_id, outer_epoch, outer_dek) =
                    current_outer(state, caller.scope_id, vault, kek, cache).await?;
                if dto.outer_key_id.is_some_and(|o| o != outer_id) {
                    return Err(fail(StatusCode::BAD_REQUEST, "invalid_input"));
                }
                let inner_epoch = epoch_u32(state, caller.scope_id, vault.id, key_id).await?;
                let aad = ContextAad::outer_secret_field(
                    caller.scope_id,
                    vault.id,
                    secret_id,
                    field_id,
                    seal_id,
                    key_id,
                    inner_epoch,
                    outer_id,
                    outer_epoch,
                )
                .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
                let cipher = seal_outer(&outer_dek, outer_id, outer_epoch, &aad, &sealed.0)?;
                Ok((
                    VaultSecretField::sealed(
                        vault.id,
                        secret_id,
                        field_id,
                        field_key,
                        dto.label.clone(),
                        dto.type_hint,
                        dto.sort_order,
                        cipher,
                        seal_id,
                        key_id,
                        Some(outer_id),
                    ),
                    0,
                ))
            } else {
                if dto.sealed_value.is_some() {
                    return Err(fail(StatusCode::BAD_REQUEST, "invalid_input"));
                }
                let value = dto
                    .value
                    .as_ref()
                    .ok_or_else(|| fail(StatusCode::BAD_REQUEST, "invalid_input"))?;
                let text = value.as_secret().as_str();
                validate_field_text(def, dto.type_hint, text)?;
                Ok((
                    VaultSecretField::plain(
                        vault.id,
                        secret_id,
                        field_id,
                        field_key,
                        dto.label.clone(),
                        dto.type_hint,
                        dto.sort_order,
                        text.to_owned(),
                    ),
                    text.len(),
                ))
            }
        }
    }
}

pub(super) fn check_aggregate_fields(total: usize) -> Result<(), Response> {
    if total > MAX_AGGREGATE_FIELDS_BYTES {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_field_value"));
    }
    Ok(())
}

pub(super) fn check_field_counts(rows: &[VaultSecretField]) -> Result<(), Response> {
    if rows.len() > MAX_FIELDS_PER_SECRET {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_field_value"));
    }
    let mut seen: HashSet<&str> = HashSet::new();
    for row in rows {
        if !seen.insert(row.field_key.as_str()) {
            return Err(fail(StatusCode::CONFLICT, "conflict"));
        }
    }
    Ok(())
}

pub(super) fn check_required_custom_fields(
    template: &SecretTemplateManifest,
    rows: &[VaultSecretField],
) -> Result<(), Response> {
    for def in &template.fields {
        if def.required
            && def.target == vaelguard_core::TemplateFieldTarget::Custom
            && !rows.iter().any(|r| r.field_key == def.field_key)
        {
            return Err(fail(StatusCode::BAD_REQUEST, "invalid_field_value"));
        }
    }
    Ok(())
}

fn derive_ssh_wire(
    private_pem: &[u8],
    passphrase: Option<&[u8]>,
) -> Result<(String, Vec<u8>), Response> {
    let line =
        vaelguard_seal::derive_openssh_public_key_line(private_pem, passphrase, None, fips_mode())
            .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_ssh_private_key"))?;
    let mut parts = line.split(' ').filter(|p| !p.is_empty());
    let _alg = parts.next();
    let b64 = parts
        .next()
        .ok_or_else(|| fail(StatusCode::BAD_REQUEST, "invalid_ssh_private_key"))?;
    let wire = B64
        .decode(b64)
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_ssh_private_key"))?;
    Ok((line, wire))
}

fn ssh_passphrase_text(fields: &[SecretFieldDto]) -> Option<&str> {
    fields
        .iter()
        .find(|f| f.name == "passphrase")
        .and_then(|f| f.value.as_ref())
        .and_then(|v| {
            let s = v.as_secret().as_str();
            if s.is_empty() { None } else { Some(s) }
        })
}

// ---------------------------------------------------------------------------
// List / create
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
pub(super) async fn list_secrets_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    let filter = match parse_items_query(raw_query.as_deref().unwrap_or("")) {
        Ok(f) => f,
        Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_query"),
    };
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let snapshot = match load_snapshot(&state, &caller).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let prefixes = match group_prefix_map(&state, caller.scope_id, vault_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let secrets = match state
        .vault_store
        .list_secrets(caller.scope_id, vault_id, filter.include_deleted)
        .await
    {
        Ok(s) => s,
        Err(err) => return map_store_error(err),
    };
    let q_lower = filter.q.as_deref().map(str::to_ascii_lowercase);
    let mut out = Vec::new();
    for secret in &secrets {
        if let Some(gid) = filter.group_id
            && secret.group_id != Some(gid)
        {
            continue;
        }
        if let Some(st) = &filter.secret_type
            && &secret.secret_type != st
        {
            continue;
        }
        if let Some(origin) = &filter.url_origin
            && secret
                .url_origin
                .as_ref()
                .map(vaelguard_core::UrlOrigin::as_str)
                != Some(origin.as_str())
        {
            continue;
        }
        let tags = match state
            .vault_store
            .list_secret_tags(caller.scope_id, vault_id, secret.id)
            .await
        {
            Ok(t) => t,
            Err(err) => return map_store_error(err),
        };
        if let Some((tk, tv)) = &filter.tag {
            let hit = match tv {
                Some(v) => tags.iter().any(|t| &t.tag_key == tk && &t.tag_value == v),
                None => tags.iter().any(|t| &t.tag_key == tk),
            };
            if !hit {
                continue;
            }
        }
        let key_str = key_string_for(secret, &prefixes);
        if let Some(q) = &q_lower {
            let haystacks: [&str; 4] = [
                key_str.as_str(),
                secret.leaf_key.as_str(),
                secret.username.as_deref().unwrap_or(""),
                secret.url.as_deref().unwrap_or(""),
            ];
            if !haystacks
                .iter()
                .any(|h| h.to_ascii_lowercase().contains(q.as_str()))
            {
                continue;
            }
        }
        let secret_key = secret_key_for(secret, &prefixes);
        let allowed = match secret_cap_allowed(
            &state,
            &caller,
            &vault,
            Some(secret),
            secret_key,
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
        match summary_dto(secret, &key_str, tags_to_dtos(&tags)) {
            Ok(dto) => out.push(dto),
            Err(resp) => return resp,
        }
    }
    Json(ListSecretsResponseDto { secrets: out }).into_response()
}

#[allow(clippy::too_many_lines)]
pub(super) async fn create_secret_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    let (_kek_id, kek) = match state.require_unlocked_kek().await {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let req: CreateSecretDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let address = match req.address() {
        Ok(a) => a,
        Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_address"),
    };
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let secret_id = req.id.unwrap_or_else(Id::now_v7);
    if !validate_uuid_v7(secret_id) || secret_id == ROOT_UUID {
        return fail(StatusCode::BAD_REQUEST, "invalid_input");
    }

    // Resolve the destination group/key for authorization.
    let prefixes = match group_prefix_map(&state, caller.scope_id, vault_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let (dest_group_id, dest_key_str): (Option<Id>, Option<String>) = match &address {
        SecretAddressWrite::ByGroup { group_id, leaf_key } => {
            let key_str = match group_id.and_then(|g| prefixes.get(&g)) {
                Some(prefix) => Some(format!("{prefix}/{}", leaf_key.as_str())),
                None => {
                    if group_id.is_some() {
                        None
                    } else {
                        Some(leaf_key.as_str().to_owned())
                    }
                }
            };
            (*group_id, key_str)
        }
        SecretAddressWrite::ByKey { key, .. } => {
            let group_id = key.group_prefix().and_then(|prefix| {
                prefixes
                    .iter()
                    .find(|(_, p)| *p == prefix.as_str())
                    .map(|(id, _)| *id)
            });
            (group_id, Some(key.as_str().to_owned()))
        }
    };

    let snapshot = match load_snapshot(&state, &caller).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let dest_key: Option<SecretKey> = dest_key_str
        .as_deref()
        .and_then(|k| SecretKey::parse(k).ok());
    let write_ok = match resource_cap_allowed(
        &state,
        &caller,
        &vault,
        AccessKind::Secret,
        Some(secret_id),
        dest_key.clone(),
        AccessCapability::Write,
        VaultCapability::Write,
        None,
        &snapshot,
        now,
    )
    .await
    {
        Ok(ok) => ok,
        Err(resp) => return resp,
    };
    if !write_ok {
        let _ = record_denied_audit(
            &state,
            &caller,
            Some(vault_id),
            "secret.create",
            Some("vault"),
            Some(vault_id),
            "missing_capability",
        )
        .await;
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }

    // Ancestor prefix write checks when flat addressing may create groups.
    if let SecretAddressWrite::ByKey {
        key,
        create_missing_groups: true,
    } = &address
        && let Some(prefix) = key.group_prefix()
    {
        let segments = prefix.segments();
        for end in 1..=segments.len() {
            let cumulative: Vec<&PathSegment> = segments[..end].iter().collect();
            let joined = cumulative
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join("/");
            if prefixes.values().any(|p| p == &joined) {
                continue;
            }
            let anc_key = SecretKey::parse(&joined).ok();
            let ok = match resource_cap_allowed(
                &state,
                &caller,
                &vault,
                AccessKind::Secret,
                None,
                anc_key,
                AccessCapability::Write,
                VaultCapability::Write,
                None,
                &snapshot,
                now,
            )
            .await
            {
                Ok(ok) => ok,
                Err(resp) => return resp,
            };
            if !ok {
                let _ = record_denied_audit(
                    &state,
                    &caller,
                    Some(vault_id),
                    "secret.create",
                    Some("vault"),
                    Some(vault_id),
                    "missing_capability",
                )
                .await;
                return fail(StatusCode::FORBIDDEN, "forbidden");
            }
        }
    }

    let template = match template_for(&state, &req.secret_type, req.template_revision).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    if template.state != TemplateState::Published {
        return fail(StatusCode::CONFLICT, "template_retired");
    }
    let (url, url_origin) = match validate_url(req.url.as_deref()) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let username = match validate_username(req.username.as_deref()) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let icon_id = match validate_icon(req.icon_id.as_deref()) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let expires_at = match parse_expires(req.expires_at.as_deref()) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let tags = match store_tags_for(vault_id, secret_id, &req.tags) {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    if !tags.is_empty()
        && let Err(resp) =
            require_tag_mutation_access(&state, &caller, &vault, None, &[], &tags).await
    {
        return resp;
    }

    let mut cache: DekCache = HashMap::new();
    let is_ssh = req.secret_type == "ssh";

    // Primary value / notes cells per encryption mode.
    let (value_cipher, value_seal_id, value_key_id, value_outer_key_id) = match vault
        .encryption_mode
    {
        EncryptionMode::ServerSealed => {
            if req.value_cipher.is_some()
                || req.value_seal_id.is_some()
                || req.value_key_id.is_some()
                || req.value_outer_key_id.is_some()
                || req.notes_cipher.is_some()
                || req.notes_seal_id.is_some()
                || req.notes_key_id.is_some()
                || req.notes_outer_key_id.is_some()
            {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
            let (key_id, epoch, dek) =
                match current_inner(&state, caller.scope_id, &vault, &kek, &mut cache).await {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
            let plain: &[u8] = req
                .value
                .as_ref()
                .map_or(&[][..], |v| v.as_secret().expose());
            if plain.len() > MAX_PAYLOAD_BYTES {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
            if let Err(resp) = check_primary_value(&template, plain) {
                return resp;
            }
            let encoded =
                match Vgpm2Codec::encode(&Vgpm2Payload::Value(SecretBytes::from_slice(plain))) {
                    Ok(e) => e,
                    Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_input"),
                };
            let seal_id = Id::now_v7();
            let aad = match ContextAad::secret_value(
                caller.scope_id,
                vault_id,
                secret_id,
                seal_id,
                key_id,
                epoch,
            ) {
                Ok(a) => a,
                Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            };
            match seal_inner(&dek, key_id, epoch, &aad, encoded.expose()) {
                Ok(cipher) => (cipher, seal_id, key_id, None),
                Err(resp) => return resp,
            }
        }
        EncryptionMode::ClientE2eeDouble => {
            if req.value.is_some() || req.notes.is_some() {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
            let (Some(cipher), Some(seal_id), Some(key_id)) = (
                req.value_cipher.as_ref(),
                req.value_seal_id,
                req.value_key_id,
            ) else {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            };
            if key_id != vault.current_inner_key_id {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
            let (outer_id, outer_epoch, outer_dek) =
                match current_outer(&state, caller.scope_id, &vault, &kek, &mut cache).await {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
            if req.value_outer_key_id.is_some_and(|o| o != outer_id) {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
            let inner_epoch = match epoch_u32(&state, caller.scope_id, vault_id, key_id).await {
                Ok(e) => e,
                Err(resp) => return resp,
            };
            let aad = match ContextAad::outer_secret_value(
                caller.scope_id,
                vault_id,
                secret_id,
                seal_id,
                key_id,
                inner_epoch,
                outer_id,
                outer_epoch,
            ) {
                Ok(a) => a,
                Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            };
            match seal_outer(&outer_dek, outer_id, outer_epoch, &aad, &cipher.0) {
                Ok(wrapped) => (wrapped, seal_id, key_id, Some(outer_id)),
                Err(resp) => return resp,
            }
        }
    };

    let (notes_cipher, notes_seal_id, notes_key_id, notes_outer_key_id) = match vault
        .encryption_mode
    {
        EncryptionMode::ServerSealed => match req.notes.as_ref() {
            None => (None, None, None, None),
            Some(notes) => {
                let text = notes.as_secret().as_str();
                if text.len() > MAX_PAYLOAD_BYTES {
                    return fail(StatusCode::BAD_REQUEST, "invalid_input");
                }
                let (key_id, epoch, dek) =
                    match current_inner(&state, caller.scope_id, &vault, &kek, &mut cache).await {
                        Ok(v) => v,
                        Err(resp) => return resp,
                    };
                let encoded = match Vgpm2Codec::encode(&Vgpm2Payload::Notes(SecretText::new(text)))
                {
                    Ok(e) => e,
                    Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_input"),
                };
                let seal_id = Id::now_v7();
                let aad = match ContextAad::secret_notes(
                    caller.scope_id,
                    vault_id,
                    secret_id,
                    seal_id,
                    key_id,
                    epoch,
                ) {
                    Ok(a) => a,
                    Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
                };
                match seal_inner(&dek, key_id, epoch, &aad, encoded.expose()) {
                    Ok(cipher) => (Some(cipher), Some(seal_id), Some(key_id), None),
                    Err(resp) => return resp,
                }
            }
        },
        EncryptionMode::ClientE2eeDouble => {
            if req.notes_cipher.is_none()
                && req.notes_seal_id.is_none()
                && req.notes_key_id.is_none()
                && req.notes_outer_key_id.is_none()
            {
                (None, None, None, None)
            } else {
                let (Some(cipher), Some(seal_id), Some(key_id)) = (
                    req.notes_cipher.as_ref(),
                    req.notes_seal_id,
                    req.notes_key_id,
                ) else {
                    return fail(StatusCode::BAD_REQUEST, "invalid_input");
                };
                if key_id != vault.current_inner_key_id {
                    return fail(StatusCode::BAD_REQUEST, "invalid_input");
                }
                let (outer_id, outer_epoch, outer_dek) =
                    match current_outer(&state, caller.scope_id, &vault, &kek, &mut cache).await {
                        Ok(v) => v,
                        Err(resp) => return resp,
                    };
                if req.notes_outer_key_id.is_some_and(|o| o != outer_id) {
                    return fail(StatusCode::BAD_REQUEST, "invalid_input");
                }
                let inner_epoch = match epoch_u32(&state, caller.scope_id, vault_id, key_id).await {
                    Ok(e) => e,
                    Err(resp) => return resp,
                };
                let aad = match ContextAad::outer_secret_notes(
                    caller.scope_id,
                    vault_id,
                    secret_id,
                    seal_id,
                    key_id,
                    inner_epoch,
                    outer_id,
                    outer_epoch,
                ) {
                    Ok(a) => a,
                    Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
                };
                match seal_outer(&outer_dek, outer_id, outer_epoch, &aad, &cipher.0) {
                    Ok(wrapped) => (Some(wrapped), Some(seal_id), Some(key_id), Some(outer_id)),
                    Err(resp) => return resp,
                }
            }
        }
    };

    // Custom fields.
    let mut field_rows: Vec<VaultSecretField> = Vec::with_capacity(req.fields.len() + 1);
    let mut aggregate: usize = 0;
    for dto in &req.fields {
        match build_field_row(
            &state, &caller, &vault, &kek, &mut cache, secret_id, &template, dto, None,
        )
        .await
        {
            Ok((row, plain_len)) => {
                aggregate += plain_len;
                field_rows.push(row);
            }
            Err(resp) => return resp,
        }
    }

    // SSH public-key parity (server-sealed only).
    if is_ssh && vault.encryption_mode == EncryptionMode::ServerSealed {
        let plain_value: &[u8] = req
            .value
            .as_ref()
            .map_or(&[][..], |v| v.as_secret().expose());
        let passphrase = ssh_passphrase_text(&req.fields);
        let passphrase_bytes: Option<&[u8]> =
            passphrase.map(str::as_bytes).filter(|b| !b.is_empty());
        let supplied = req
            .fields
            .iter()
            .find(|f| f.name == "public_key")
            .and_then(|f| f.value.as_ref())
            .map(|v| v.as_secret().as_str().to_owned());
        match derive_ssh_wire(plain_value, passphrase_bytes) {
            Ok((line, wire)) => {
                if let Some(supplied_line) = &supplied {
                    let matches = vaelguard_seal::openssh_public_key_matches(supplied_line, &wire)
                        .unwrap_or(false);
                    if !matches {
                        return fail(StatusCode::BAD_REQUEST, "ssh_public_key_mismatch");
                    }
                } else {
                    let (label, sort_order) = match template.field("public_key") {
                        Some(def) => (Some(def.label.clone()), def.sort_order),
                        None => (Some("Public Key".to_owned()), 0),
                    };
                    let key = FieldKey::parse("public_key")
                        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_field_key"))
                        .unwrap_or_else(|_| FieldKey::parse("public_key").expect("valid"));
                    aggregate += line.len();
                    field_rows.push(VaultSecretField::plain(
                        vault_id,
                        secret_id,
                        Id::now_v7(),
                        key,
                        label,
                        FieldTypeHint::SshPublicKey,
                        sort_order,
                        line,
                    ));
                }
            }
            Err(resp) => {
                let _ = &supplied;
                return resp;
            }
        }
    }

    if let Err(resp) = check_field_counts(&field_rows) {
        return resp;
    }
    if let Err(resp) = check_aggregate_fields(aggregate) {
        return resp;
    }
    if let Err(resp) = check_required_custom_fields(&template, &field_rows) {
        return resp;
    }

    let leaf_key = address.leaf_key().clone();
    let secret = VaultSecret {
        id: secret_id,
        vault_id,
        group_id: dest_group_id,
        group_slot: slot_for_optional(dest_group_id),
        leaf_key,
        secret_type: req.secret_type.clone(),
        template_revision: req.template_revision,
        url,
        url_origin,
        username,
        sort_order: req.sort_order,
        icon_id,
        row_version: 1,
        created_at: now,
        updated_at: now,
        deleted_at: None,
        expires_at,
        disabled: req.disabled,
        created_by_kind: caller.principal_kind,
        created_by_id: Some(caller.user_id),
        updated_by_kind: caller.principal_kind,
        updated_by_id: Some(caller.user_id),
        value_cipher,
        value_seal_id,
        value_key_id,
        value_outer_key_id,
        notes_cipher,
        notes_seal_id,
        notes_key_id,
        notes_outer_key_id,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "secret.create",
        Some("secret"),
        Some(secret_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    let sync_seq = match state
        .vault_store
        .create_secret(CreateSecretRequest {
            scope_id: caller.scope_id,
            secret,
            address,
            fields: field_rows,
            tags,
            audit: Some(audit),
        })
        .await
    {
        Ok(seq) => seq,
        Err(err) => return map_store_error(err),
    };
    let _ = sync_seq;
    let created = match load_secret_row(&state, &caller, vault_id, secret_id).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    match secret_detail_dto(&state, &caller, &vault, &created).await {
        Ok(dto) => (StatusCode::CREATED, Json(dto)).into_response(),
        Err(resp) => resp,
    }
}

fn check_primary_value(template: &SecretTemplateManifest, plain: &[u8]) -> Result<(), Response> {
    let Some(def) = template
        .fields
        .iter()
        .find(|f| f.target == vaelguard_core::TemplateFieldTarget::Value)
    else {
        return Ok(());
    };
    if def.required && plain.is_empty() {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_input"));
    }
    if plain.len() > def.type_hint.max_value_bytes().max(MAX_PAYLOAD_BYTES)
        && plain.len() > MAX_PAYLOAD_BYTES
    {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_input"));
    }
    match std::str::from_utf8(plain) {
        Ok(text) => {
            if matches!(
                def.type_hint,
                FieldTypeHint::Number
                    | FieldTypeHint::Date
                    | FieldTypeHint::Email
                    | FieldTypeHint::Url
                    | FieldTypeHint::Totp
                    | FieldTypeHint::Hotp
                    | FieldTypeHint::SshPublicKey
            ) {
                def.validate_value(text)
                    .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_field_value"))?;
            }
            Ok(())
        }
        Err(_) => {
            if matches!(
                def.type_hint,
                FieldTypeHint::Number
                    | FieldTypeHint::Date
                    | FieldTypeHint::Email
                    | FieldTypeHint::Url
                    | FieldTypeHint::Totp
                    | FieldTypeHint::Hotp
                    | FieldTypeHint::SshPublicKey
            ) {
                Err(fail(StatusCode::BAD_REQUEST, "invalid_field_value"))
            } else {
                Ok(())
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Get / update / delete / restore / reorder
// ---------------------------------------------------------------------------

pub(super) async fn get_secret_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((vault_id, secret_id)): Path<(Id, Id)>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let secret = match load_secret_row(&state, &caller, vault_id, secret_id).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let snapshot = match load_snapshot(&state, &caller).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let prefixes = match group_prefix_map(&state, caller.scope_id, vault_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let tags = match state
        .vault_store
        .list_secret_tags(caller.scope_id, vault_id, secret.id)
        .await
    {
        Ok(t) => t,
        Err(err) => return map_store_error(err),
    };
    if let Err(resp) = require_secret_cap(
        &state,
        &caller,
        &vault,
        &secret,
        secret_key_for(&secret, &prefixes),
        &tags,
        AccessCapability::ReadMetadata,
        VaultCapability::ReadMetadata,
        None,
        None,
        &snapshot,
        now,
        "secret.get",
    )
    .await
    {
        return resp;
    }
    match secret_detail_dto(&state, &caller, &vault, &secret).await {
        Ok(dto) => Json(dto).into_response(),
        Err(resp) => resp,
    }
}

#[allow(clippy::too_many_lines)]
pub(super) async fn update_secret_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    headers: HeaderMap,
    Path((vault_id, secret_id)): Path<(Id, Id)>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    let (_kek_id, kek) = match state.require_unlocked_kek().await {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let req: UpdateSecretDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let existing = match load_secret_row(&state, &caller, vault_id, secret_id).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let expected = match resolve_if_match_row_version(
        &headers,
        Some(req.expected_row_version),
        existing.row_version,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let address = match req.address() {
        Ok(a) => a,
        Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_address"),
    };

    let snapshot = match load_snapshot(&state, &caller).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let prefixes = match group_prefix_map(&state, caller.scope_id, vault_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let old_tags = match state
        .vault_store
        .list_secret_tags(caller.scope_id, vault_id, secret_id)
        .await
    {
        Ok(t) => t,
        Err(err) => return map_store_error(err),
    };
    // Write authorization on the existing secret.
    if let Err(resp) = require_secret_cap(
        &state,
        &caller,
        &vault,
        &existing,
        secret_key_for(&existing, &prefixes),
        &old_tags,
        AccessCapability::Write,
        VaultCapability::Write,
        None,
        None,
        &snapshot,
        now,
        "secret.update",
    )
    .await
    {
        return resp;
    }
    // Destination authorization when the address changes.
    if let Some(addr) = &address {
        let dest_key: Option<SecretKey> = match addr {
            SecretAddressWrite::ByGroup { group_id, leaf_key } => {
                match group_id.and_then(|g| prefixes.get(&g)) {
                    Some(prefix) => {
                        SecretKey::parse(&format!("{prefix}/{}", leaf_key.as_str())).ok()
                    }
                    None => {
                        if group_id.is_some() {
                            None
                        } else {
                            SecretKey::parse(leaf_key.as_str()).ok()
                        }
                    }
                }
            }
            SecretAddressWrite::ByKey { key, .. } => Some(key.clone()),
        };
        let ok = match resource_cap_allowed(
            &state,
            &caller,
            &vault,
            AccessKind::Secret,
            Some(secret_id),
            dest_key,
            AccessCapability::Write,
            VaultCapability::Write,
            None,
            &snapshot,
            now,
        )
        .await
        {
            Ok(ok) => ok,
            Err(resp) => return resp,
        };
        if !ok {
            let _ = record_denied_audit(
                &state,
                &caller,
                Some(vault_id),
                "secret.update",
                Some("item"),
                Some(secret_id),
                "missing_capability",
            )
            .await;
            return deny_response(&vault, &caller);
        }
        if let SecretAddressWrite::ByKey {
            key,
            create_missing_groups: true,
        } = addr
            && let Some(prefix) = key.group_prefix()
        {
            let segments = prefix.segments();
            for end in 1..=segments.len() {
                let joined = segments[..end]
                    .iter()
                    .map(vaelguard_core::PathSegment::as_str)
                    .collect::<Vec<_>>()
                    .join("/");
                if prefixes.values().any(|p| p == &joined) {
                    continue;
                }
                let anc_key = SecretKey::parse(&joined).ok();
                let ok = match resource_cap_allowed(
                    &state,
                    &caller,
                    &vault,
                    AccessKind::Secret,
                    None,
                    anc_key,
                    AccessCapability::Write,
                    VaultCapability::Write,
                    None,
                    &snapshot,
                    now,
                )
                .await
                {
                    Ok(ok) => ok,
                    Err(resp) => return resp,
                };
                if !ok {
                    return deny_response(&vault, &caller);
                }
            }
        }
    }
    // Deleted check AFTER authorization: unauthorized callers already
    // received a uniform 404 via `require_secret_cap` above, and destination
    // authorization failures likewise return before this conflict.
    if existing.deleted_at.is_some() {
        return fail(StatusCode::CONFLICT, "conflict");
    }

    // Template (pinned unless type/revision changes).
    let new_type = req
        .secret_type
        .clone()
        .unwrap_or_else(|| existing.secret_type.clone());
    let new_revision = req.template_revision.unwrap_or(existing.template_revision);
    let template_changed =
        new_type != existing.secret_type || new_revision != existing.template_revision;
    let template = match template_for(&state, &new_type, new_revision).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    if template_changed && template.state != TemplateState::Published {
        return fail(StatusCode::CONFLICT, "template_retired");
    }

    let mut cache: DekCache = HashMap::new();
    let mut updated = existing.clone();

    if let Some(addr) = &address {
        match addr {
            SecretAddressWrite::ByGroup { group_id, leaf_key } => {
                updated.group_id = *group_id;
                updated.group_slot = slot_for_optional(*group_id);
                updated.leaf_key = leaf_key.clone();
            }
            SecretAddressWrite::ByKey { key, .. } => {
                updated.leaf_key = key.leaf_key().clone();
            }
        }
    }
    updated.secret_type = new_type.clone();
    updated.template_revision = new_revision;

    // Metadata patches.
    match &req.url {
        PatchField::Unchanged => {}
        PatchField::Clear => {
            updated.url = None;
            updated.url_origin = None;
        }
        PatchField::Set(u) => {
            let (url, origin) = match validate_url(Some(u.as_str())) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            updated.url = url;
            updated.url_origin = origin;
        }
    }
    match &req.username {
        PatchField::Unchanged => {}
        PatchField::Clear => updated.username = None,
        PatchField::Set(u) => match validate_username(Some(u.as_str())) {
            Ok(v) => updated.username = v,
            Err(resp) => return resp,
        },
    }
    match &req.icon_id {
        PatchField::Unchanged => {}
        PatchField::Clear => updated.icon_id = None,
        PatchField::Set(i) => match validate_icon(Some(i.as_str())) {
            Ok(v) => updated.icon_id = v,
            Err(resp) => return resp,
        },
    }
    match &req.expires_at {
        PatchField::Unchanged => {}
        PatchField::Clear => updated.expires_at = None,
        PatchField::Set(e) => match parse_expires(Some(e.as_str())) {
            Ok(v) => updated.expires_at = v,
            Err(resp) => return resp,
        },
    }
    if let Some(sort_order) = req.sort_order {
        updated.sort_order = sort_order;
    }
    if let Some(disabled) = req.disabled {
        updated.disabled = disabled;
    }

    // Primary value / notes.
    match vault.encryption_mode {
        EncryptionMode::ServerSealed => {
            if req.value_cipher.is_some()
                || req.value_seal_id.is_some()
                || req.value_key_id.is_some()
                || req.value_outer_key_id.is_some()
                || req.notes_cipher.is_some()
                || req.notes_seal_id.is_some()
                || req.notes_key_id.is_some()
                || req.notes_outer_key_id.is_some()
            {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
            if let Some(value) = req.value.as_ref() {
                let plain = value.as_secret().expose();
                if plain.len() > MAX_PAYLOAD_BYTES {
                    return fail(StatusCode::BAD_REQUEST, "invalid_input");
                }
                if let Err(resp) = check_primary_value(&template, plain) {
                    return resp;
                }
                let (key_id, epoch, dek) =
                    match current_inner(&state, caller.scope_id, &vault, &kek, &mut cache).await {
                        Ok(v) => v,
                        Err(resp) => return resp,
                    };
                let encoded = match Vgpm2Codec::encode(&Vgpm2Payload::Value(
                    SecretBytes::from_slice(plain),
                )) {
                    Ok(e) => e,
                    Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_input"),
                };
                let seal_id = Id::now_v7();
                let aad = match ContextAad::secret_value(
                    caller.scope_id,
                    vault_id,
                    secret_id,
                    seal_id,
                    key_id,
                    epoch,
                ) {
                    Ok(a) => a,
                    Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
                };
                match seal_inner(&dek, key_id, epoch, &aad, encoded.expose()) {
                    Ok(cipher) => {
                        updated.value_cipher = cipher;
                        updated.value_seal_id = seal_id;
                        updated.value_key_id = key_id;
                        updated.value_outer_key_id = None;
                    }
                    Err(resp) => return resp,
                }
            }
            match &req.notes {
                PatchField::Unchanged => {}
                PatchField::Clear => {
                    updated.notes_cipher = None;
                    updated.notes_seal_id = None;
                    updated.notes_key_id = None;
                    updated.notes_outer_key_id = None;
                }
                PatchField::Set(notes) => {
                    let text = notes.as_secret().as_str();
                    if text.len() > MAX_PAYLOAD_BYTES {
                        return fail(StatusCode::BAD_REQUEST, "invalid_input");
                    }
                    let (key_id, epoch, dek) = match current_inner(
                        &state,
                        caller.scope_id,
                        &vault,
                        &kek,
                        &mut cache,
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(resp) => return resp,
                    };
                    let encoded =
                        match Vgpm2Codec::encode(&Vgpm2Payload::Notes(SecretText::new(text))) {
                            Ok(e) => e,
                            Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_input"),
                        };
                    let seal_id = Id::now_v7();
                    let aad = match ContextAad::secret_notes(
                        caller.scope_id,
                        vault_id,
                        secret_id,
                        seal_id,
                        key_id,
                        epoch,
                    ) {
                        Ok(a) => a,
                        Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
                    };
                    match seal_inner(&dek, key_id, epoch, &aad, encoded.expose()) {
                        Ok(cipher) => {
                            updated.notes_cipher = Some(cipher);
                            updated.notes_seal_id = Some(seal_id);
                            updated.notes_key_id = Some(key_id);
                            updated.notes_outer_key_id = None;
                        }
                        Err(resp) => return resp,
                    }
                }
            }
        }
        EncryptionMode::ClientE2eeDouble => {
            if req.value.is_some() || matches!(req.notes, PatchField::Set(_)) {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
            if req.value_cipher.is_some()
                || req.value_seal_id.is_some()
                || req.value_key_id.is_some()
            {
                let (Some(cipher), Some(seal_id), Some(key_id)) = (
                    req.value_cipher.as_ref(),
                    req.value_seal_id,
                    req.value_key_id,
                ) else {
                    return fail(StatusCode::BAD_REQUEST, "invalid_input");
                };
                if key_id != vault.current_inner_key_id {
                    return fail(StatusCode::BAD_REQUEST, "invalid_input");
                }
                let (outer_id, outer_epoch, outer_dek) =
                    match current_outer(&state, caller.scope_id, &vault, &kek, &mut cache).await {
                        Ok(v) => v,
                        Err(resp) => return resp,
                    };
                if req.value_outer_key_id.is_some_and(|o| o != outer_id) {
                    return fail(StatusCode::BAD_REQUEST, "invalid_input");
                }
                let inner_epoch = match epoch_u32(&state, caller.scope_id, vault_id, key_id).await {
                    Ok(e) => e,
                    Err(resp) => return resp,
                };
                let aad = match ContextAad::outer_secret_value(
                    caller.scope_id,
                    vault_id,
                    secret_id,
                    seal_id,
                    key_id,
                    inner_epoch,
                    outer_id,
                    outer_epoch,
                ) {
                    Ok(a) => a,
                    Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
                };
                match seal_outer(&outer_dek, outer_id, outer_epoch, &aad, &cipher.0) {
                    Ok(wrapped) => {
                        updated.value_cipher = wrapped;
                        updated.value_seal_id = seal_id;
                        updated.value_key_id = key_id;
                        updated.value_outer_key_id = Some(outer_id);
                    }
                    Err(resp) => return resp,
                }
            }
            if req.notes_cipher.is_some()
                || req.notes_seal_id.is_some()
                || req.notes_key_id.is_some()
            {
                let (Some(cipher), Some(seal_id), Some(key_id)) = (
                    req.notes_cipher.as_ref(),
                    req.notes_seal_id,
                    req.notes_key_id,
                ) else {
                    return fail(StatusCode::BAD_REQUEST, "invalid_input");
                };
                if key_id != vault.current_inner_key_id {
                    return fail(StatusCode::BAD_REQUEST, "invalid_input");
                }
                let (outer_id, outer_epoch, outer_dek) =
                    match current_outer(&state, caller.scope_id, &vault, &kek, &mut cache).await {
                        Ok(v) => v,
                        Err(resp) => return resp,
                    };
                if req.notes_outer_key_id.is_some_and(|o| o != outer_id) {
                    return fail(StatusCode::BAD_REQUEST, "invalid_input");
                }
                let inner_epoch = match epoch_u32(&state, caller.scope_id, vault_id, key_id).await {
                    Ok(e) => e,
                    Err(resp) => return resp,
                };
                let aad = match ContextAad::outer_secret_notes(
                    caller.scope_id,
                    vault_id,
                    secret_id,
                    seal_id,
                    key_id,
                    inner_epoch,
                    outer_id,
                    outer_epoch,
                ) {
                    Ok(a) => a,
                    Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
                };
                match seal_outer(&outer_dek, outer_id, outer_epoch, &aad, &cipher.0) {
                    Ok(wrapped) => {
                        updated.notes_cipher = Some(wrapped);
                        updated.notes_seal_id = Some(seal_id);
                        updated.notes_key_id = Some(key_id);
                        updated.notes_outer_key_id = Some(outer_id);
                    }
                    Err(resp) => return resp,
                }
            } else if matches!(req.notes, PatchField::Clear) {
                updated.notes_cipher = None;
                updated.notes_seal_id = None;
                updated.notes_key_id = None;
                updated.notes_outer_key_id = None;
            }
        }
    }

    // Custom fields (replacement list when present).
    let existing_fields = match state
        .vault_store
        .list_secret_fields(caller.scope_id, vault_id, secret_id)
        .await
    {
        Ok(f) => f,
        Err(err) => return map_store_error(err),
    };
    let mut final_fields: Option<Vec<VaultSecretField>> = None;
    if let Some(entries) = req.fields.as_ref() {
        // SSH parity inputs (server-sealed) resolved before rows are built.
        let mut rows: Vec<VaultSecretField> = Vec::with_capacity(entries.len());
        let mut aggregate: usize = 0;
        for entry in entries {
            match entry {
                SecretFieldUpdateDto::Keep { field_key } => {
                    let Some(found) = existing_fields
                        .iter()
                        .find(|f| f.field_key.as_str() == field_key)
                    else {
                        return fail(StatusCode::BAD_REQUEST, "invalid_field_key");
                    };
                    if let Some(plain) = &found.plain_value {
                        aggregate += plain.len();
                    }
                    rows.push(found.clone());
                }
                SecretFieldUpdateDto::Clear { .. } => {}
                SecretFieldUpdateDto::Set(dto) => {
                    let existing_by_key = existing_fields
                        .iter()
                        .find(|f| f.field_key.as_str() == dto.name);
                    match build_field_row(
                        &state,
                        &caller,
                        &vault,
                        &kek,
                        &mut cache,
                        secret_id,
                        &template,
                        dto,
                        existing_by_key,
                    )
                    .await
                    {
                        Ok((row, plain_len)) => {
                            aggregate += plain_len;
                            rows.push(row);
                        }
                        Err(resp) => return resp,
                    }
                }
            }
        }
        // SSH public-key parity on server-sealed vaults.
        if new_type == "ssh" && vault.encryption_mode == EncryptionMode::ServerSealed {
            let public_set = entries.iter().find_map(|e| match e {
                SecretFieldUpdateDto::Set(dto) if dto.name == "public_key" => dto
                    .value
                    .as_ref()
                    .map(|v| v.as_secret().as_str().to_owned()),
                _ => None,
            });
            let passphrase_set = entries.iter().find_map(|e| match e {
                SecretFieldUpdateDto::Set(dto) if dto.name == "passphrase" => dto
                    .value
                    .as_ref()
                    .map(|v| Zeroizing::new(v.as_secret().as_str().to_owned())),
                _ => None,
            });
            let value_changed = req.value.is_some();
            let has_public = rows.iter().any(|r| r.field_key.as_str() == "public_key");
            if public_set.is_some() || !has_public || value_changed || passphrase_set.is_some() {
                // Effective private key bytes.
                let effective_value: Zeroizing<Vec<u8>> = if let Some(v) = req.value.as_ref() {
                    Zeroizing::new(v.as_secret().expose().to_vec())
                } else {
                    match decrypt_value_cell(
                        &state,
                        caller.scope_id,
                        &vault,
                        &kek,
                        &mut cache,
                        secret_id,
                        &existing.value_cipher,
                        existing.value_seal_id,
                        existing.value_key_id,
                        existing.value_outer_key_id,
                    )
                    .await
                    {
                        Ok(b) => Zeroizing::new(b.expose().to_vec()),
                        Err(resp) => return resp,
                    }
                };
                // Effective passphrase (plaintext only on server-sealed).
                let effective_passphrase: Option<Zeroizing<Vec<u8>>> =
                    if let Some(p) = &passphrase_set {
                        if p.is_empty() {
                            None
                        } else {
                            Some(Zeroizing::new(p.as_bytes().to_vec()))
                        }
                    } else if let Some(f) = existing_fields
                        .iter()
                        .find(|f| f.field_key.as_str() == "passphrase")
                    {
                        if f.storage == FieldStorage::Plain {
                            f.plain_value
                                .as_ref()
                                .filter(|s| !s.is_empty())
                                .map(|s| Zeroizing::new(s.as_bytes().to_vec()))
                        } else if let (Some(cipher), Some(seal), Some(kid)) =
                            (&f.sealed_value, f.seal_id, f.key_id)
                        {
                            match decrypt_field_cell(
                                &state,
                                caller.scope_id,
                                &vault,
                                &kek,
                                &mut cache,
                                secret_id,
                                f.field_id,
                                cipher,
                                seal,
                                kid,
                                f.outer_key_id,
                            )
                            .await
                            {
                                Ok(b) => {
                                    if b.is_empty() {
                                        None
                                    } else {
                                        Some(Zeroizing::new(b.expose().to_vec()))
                                    }
                                }
                                Err(resp) => return resp,
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                let (line, wire) = match derive_ssh_wire(
                    &effective_value,
                    effective_passphrase.as_deref().map(|v| &**v),
                ) {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
                if let Some(supplied_line) = &public_set {
                    let matches = vaelguard_seal::openssh_public_key_matches(supplied_line, &wire)
                        .unwrap_or(false);
                    if !matches {
                        return fail(StatusCode::BAD_REQUEST, "ssh_public_key_mismatch");
                    }
                } else if let Some(pos) = rows
                    .iter()
                    .position(|r| r.field_key.as_str() == "public_key")
                {
                    let old = &rows[pos];
                    aggregate =
                        aggregate.saturating_sub(old.plain_value.as_ref().map_or(0, String::len));
                    aggregate += line.len();
                    rows[pos] = VaultSecretField::plain(
                        vault_id,
                        secret_id,
                        old.field_id,
                        old.field_key.clone(),
                        old.label.clone(),
                        FieldTypeHint::SshPublicKey,
                        old.sort_order,
                        line,
                    );
                } else {
                    // No public_key row in the replacement set: preserve the
                    // existing row's immutable field_id when one exists.
                    let existing_public = existing_fields
                        .iter()
                        .find(|f| f.field_key.as_str() == "public_key");
                    let (label, sort_order, field_id) = if let Some(old) = existing_public {
                        (old.label.clone(), old.sort_order, old.field_id)
                    } else {
                        let (label, sort_order) = match template.field("public_key") {
                            Some(def) => (Some(def.label.clone()), def.sort_order),
                            None => (Some("Public Key".to_owned()), 0),
                        };
                        (label, sort_order, Id::now_v7())
                    };
                    aggregate += line.len();
                    rows.push(VaultSecretField::plain(
                        vault_id,
                        secret_id,
                        field_id,
                        FieldKey::parse("public_key").expect("valid"),
                        label,
                        FieldTypeHint::SshPublicKey,
                        sort_order,
                        line,
                    ));
                }
            }
        }
        if let Err(resp) = check_field_counts(&rows) {
            return resp;
        }
        if let Err(resp) = check_aggregate_fields(aggregate) {
            return resp;
        }
        if let Err(resp) = check_required_custom_fields(&template, &rows) {
            return resp;
        }
        final_fields = Some(rows);
    } else if new_type == "ssh"
        && vault.encryption_mode == EncryptionMode::ServerSealed
        && req.value.is_some()
    {
        // SSH rotation with `fields: None`: the field list is otherwise
        // untouched by the store, so public_key would go stale. Re-derive it
        // from the new value + effective passphrase and replace the whole
        // field set, preserving the existing public_key row's field_id.
        let mut rows: Vec<VaultSecretField> = existing_fields.clone();
        let mut aggregate: usize = 0;
        for f in &rows {
            if let Some(plain) = &f.plain_value {
                aggregate += plain.len();
            }
        }
        let effective_value: Zeroizing<Vec<u8>> = Zeroizing::new(
            req.value
                .as_ref()
                .map_or_else(Vec::new, |v| v.as_secret().expose().to_vec()),
        );
        let effective_passphrase: Option<Zeroizing<Vec<u8>>> = if let Some(f) = existing_fields
            .iter()
            .find(|f| f.field_key.as_str() == "passphrase")
        {
            if f.storage == FieldStorage::Plain {
                f.plain_value
                    .as_ref()
                    .filter(|s| !s.is_empty())
                    .map(|s| Zeroizing::new(s.as_bytes().to_vec()))
            } else if let (Some(cipher), Some(seal), Some(kid)) =
                (&f.sealed_value, f.seal_id, f.key_id)
            {
                match decrypt_field_cell(
                    &state,
                    caller.scope_id,
                    &vault,
                    &kek,
                    &mut cache,
                    secret_id,
                    f.field_id,
                    cipher,
                    seal,
                    kid,
                    f.outer_key_id,
                )
                .await
                {
                    Ok(b) => {
                        if b.is_empty() {
                            None
                        } else {
                            Some(Zeroizing::new(b.expose().to_vec()))
                        }
                    }
                    Err(resp) => return resp,
                }
            } else {
                None
            }
        } else {
            None
        };
        let (line, _wire) = match derive_ssh_wire(
            &effective_value,
            effective_passphrase.as_deref().map(|v| &**v),
        ) {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        if let Some(pos) = rows
            .iter()
            .position(|r| r.field_key.as_str() == "public_key")
        {
            let old = &rows[pos];
            aggregate = aggregate.saturating_sub(old.plain_value.as_ref().map_or(0, String::len));
            aggregate += line.len();
            rows[pos] = VaultSecretField::plain(
                vault_id,
                secret_id,
                old.field_id,
                old.field_key.clone(),
                old.label.clone(),
                FieldTypeHint::SshPublicKey,
                old.sort_order,
                line,
            );
        } else {
            let (label, sort_order) = match template.field("public_key") {
                Some(def) => (Some(def.label.clone()), def.sort_order),
                None => (Some("Public Key".to_owned()), 0),
            };
            aggregate += line.len();
            rows.push(VaultSecretField::plain(
                vault_id,
                secret_id,
                Id::now_v7(),
                FieldKey::parse("public_key").expect("valid"),
                label,
                FieldTypeHint::SshPublicKey,
                sort_order,
                line,
            ));
        }
        if let Err(resp) = check_field_counts(&rows) {
            return resp;
        }
        if let Err(resp) = check_aggregate_fields(aggregate) {
            return resp;
        }
        if let Err(resp) = check_required_custom_fields(&template, &rows) {
            return resp;
        }
        final_fields = Some(rows);
    }

    // Tags.
    let mut final_tags: Option<Vec<VaultSecretTag>> = None;
    if let Some(new_tags) = req.tags.as_ref() {
        let parsed = match store_tags_for(vault_id, secret_id, new_tags) {
            Ok(t) => t,
            Err(resp) => return resp,
        };
        if let Err(resp) = require_tag_mutation_access(
            &state,
            &caller,
            &vault,
            Some(&existing),
            &old_tags,
            &parsed,
        )
        .await
        {
            return resp;
        }
        final_tags = Some(parsed);
    }

    updated.updated_by_kind = caller.principal_kind;
    updated.updated_by_id = Some(caller.user_id);
    updated.updated_at = now;
    updated.row_version = expected + 1;
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "secret.update",
        Some("secret"),
        Some(secret_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    if let Err(err) = state
        .vault_store
        .update_secret(UpdateSecretRequest {
            scope_id: caller.scope_id,
            vault_id,
            secret_id,
            secret: updated,
            address,
            fields: final_fields,
            tags: final_tags,
            expected_row_version: expected,
            updated_by_kind: caller.principal_kind,
            updated_by_id: Some(caller.user_id),
            now,
            audit: Some(audit),
        })
        .await
    {
        return map_store_error(err);
    }
    let reloaded = match load_secret_row(&state, &caller, vault_id, secret_id).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    match secret_detail_dto(&state, &caller, &vault, &reloaded).await {
        Ok(dto) => Json(dto).into_response(),
        Err(resp) => resp,
    }
}

#[allow(clippy::too_many_lines)]
pub(super) async fn delete_secret_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    headers: HeaderMap,
    Path((vault_id, secret_id)): Path<(Id, Id)>,
    RawQuery(raw_query): RawQuery,
    body: Bytes,
) -> Response {
    if !caller.has_scope("vault:delete") && !caller.has_scope("vault:write") {
        return fail(StatusCode::FORBIDDEN, "insufficient_scope");
    }
    let (purge, query_ver) = match parse_delete_secret_query(raw_query.as_deref().unwrap_or("")) {
        Ok(v) => v,
        Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_query"),
    };
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let secret = match load_secret_row(&state, &caller, vault_id, secret_id).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let snapshot = match load_snapshot(&state, &caller).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let prefixes = match group_prefix_map(&state, caller.scope_id, vault_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let tags = match state
        .vault_store
        .list_secret_tags(caller.scope_id, vault_id, secret_id)
        .await
    {
        Ok(t) => t,
        Err(err) => return map_store_error(err),
    };
    let secret_key = secret_key_for(&secret, &prefixes);
    let mut allowed = false;
    for (cap, vault_cap) in [
        (AccessCapability::Write, VaultCapability::Write),
        (AccessCapability::Delete, VaultCapability::Write),
        (AccessCapability::Admin, VaultCapability::ManageVault),
    ] {
        match secret_cap_allowed(
            &state,
            &caller,
            &vault,
            Some(&secret),
            secret_key.clone(),
            &tags,
            cap,
            vault_cap,
            None,
            None,
            &snapshot,
            now,
        )
        .await
        {
            Ok(true) => {
                allowed = true;
                break;
            }
            Ok(false) => {}
            Err(resp) => return resp,
        }
    }
    if !allowed {
        let _ = record_denied_audit(
            &state,
            &caller,
            Some(vault_id),
            "secret.delete",
            Some("item"),
            Some(secret_id),
            "missing_capability",
        )
        .await;
        return deny_response(&vault, &caller);
    }
    let expected =
        match resolve_expected_row_version(&headers, query_ver, &body, secret.row_version) {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "secret.delete",
        Some("secret"),
        Some(secret_id),
        AuditOutcome::Ok,
        if purge { Some("purge") } else { Some("trash") },
        now,
    );
    let result = if purge {
        state
            .vault_store
            .purge_secret(
                caller.scope_id,
                vault_id,
                secret_id,
                expected,
                now,
                Some(audit),
            )
            .await
    } else {
        state
            .vault_store
            .trash_secret(
                caller.scope_id,
                vault_id,
                secret_id,
                expected,
                now,
                Some(audit),
            )
            .await
    };
    match result {
        Ok(seq) => Json(SyncSeqResponseDto { sync_seq: seq }).into_response(),
        Err(err) => map_store_error(err),
    }
}

pub(super) async fn restore_secret_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    headers: HeaderMap,
    Path((vault_id, secret_id)): Path<(Id, Id)>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let secret = match load_secret_row(&state, &caller, vault_id, secret_id).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let snapshot = match load_snapshot(&state, &caller).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let prefixes = match group_prefix_map(&state, caller.scope_id, vault_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let tags = match state
        .vault_store
        .list_secret_tags(caller.scope_id, vault_id, secret_id)
        .await
    {
        Ok(t) => t,
        Err(err) => return map_store_error(err),
    };
    if let Err(resp) = require_secret_cap(
        &state,
        &caller,
        &vault,
        &secret,
        secret_key_for(&secret, &prefixes),
        &tags,
        AccessCapability::Write,
        VaultCapability::Write,
        None,
        None,
        &snapshot,
        now,
        "secret.restore",
    )
    .await
    {
        return resp;
    }
    let expected = match resolve_expected_row_version(&headers, None, &body, secret.row_version) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "secret.restore",
        Some("secret"),
        Some(secret_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .restore_secret(
            caller.scope_id,
            vault_id,
            secret_id,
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

#[derive(Deserialize, Default)]
pub(super) struct ReorderSecretsQuery {
    #[serde(default)]
    group_id: Option<Id>,
}

pub(super) async fn reorder_secrets_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
    Query(query): Query<ReorderSecretsQuery>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    let req: ReorderRequest = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let snapshot = match load_snapshot(&state, &caller).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let ok = match resource_cap_allowed(
        &state,
        &caller,
        &vault,
        AccessKind::Secret,
        None,
        None,
        AccessCapability::Write,
        VaultCapability::Write,
        None,
        &snapshot,
        now,
    )
    .await
    {
        Ok(ok) => ok,
        Err(resp) => return resp,
    };
    if !ok {
        let _ = record_denied_audit(
            &state,
            &caller,
            Some(vault_id),
            "secret.reorder",
            Some("vault"),
            Some(vault_id),
            "missing_capability",
        )
        .await;
        return deny_response(&vault, &caller);
    }
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "secret.reorder",
        Some("vault"),
        Some(vault_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .reorder_secrets(
            caller.scope_id,
            vault_id,
            query.group_id,
            &req.ordered_ids,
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
// Reveal & SSH sign
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
pub(super) async fn reveal_secret_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((vault_id, secret_id)): Path<(Id, Id)>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:reveal") {
        return resp;
    }
    let (_kek_id, kek) = match state.require_unlocked_kek().await {
        Ok(k) => k,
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
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let secret = match load_secret_row(&state, &caller, vault_id, secret_id).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let snapshot = match load_snapshot(&state, &caller).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let prefixes = match group_prefix_map(&state, caller.scope_id, vault_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let tags = match state
        .vault_store
        .list_secret_tags(caller.scope_id, vault_id, secret_id)
        .await
    {
        Ok(t) => t,
        Err(err) => return map_store_error(err),
    };
    let secret_key = secret_key_for(&secret, &prefixes);

    // Resolve live vs historical snapshot.
    let historical = req.row_version.is_some_and(|v| v != secret.row_version);
    let (cell_cipher, cell_seal, cell_key, cell_outer, notes_cells, field_rows, version_row) =
        if historical {
            if let Err(resp) = require_secret_cap(
                &state,
                &caller,
                &vault,
                &secret,
                secret_key.clone(),
                &tags,
                AccessCapability::ReadHistory,
                VaultCapability::ReadHistory,
                None,
                None,
                &snapshot,
                now,
                "secret.reveal",
            )
            .await
            {
                return resp;
            }
            let version_row = req.row_version.unwrap_or(secret.row_version);
            let version = match state
                .vault_store
                .get_secret_version(caller.scope_id, vault_id, secret_id, version_row)
                .await
            {
                Ok(v) => v,
                Err(StoreError::NotFound) => return not_found(),
                Err(err) => return map_store_error(err),
            };
            let vfields = match state
                .vault_store
                .list_secret_version_fields(caller.scope_id, vault_id, secret_id, version_row)
                .await
            {
                Ok(f) => f,
                Err(err) => return map_store_error(err),
            };
            let live_fields: Vec<VaultSecretField> = vfields
                .iter()
                .map(|f| VaultSecretField {
                    vault_id: f.vault_id,
                    secret_id: f.secret_id,
                    field_id: f.field_id,
                    field_key: f.field_key.clone(),
                    label: f.label.clone(),
                    type_hint: f.type_hint,
                    sort_order: f.sort_order,
                    storage: f.storage,
                    plain_value: f.plain_value.clone(),
                    plain_digest: f.plain_digest,
                    sealed_value: f.sealed_value.clone(),
                    seal_id: f.seal_id,
                    key_id: f.key_id,
                    outer_key_id: f.outer_key_id,
                })
                .collect();
            (
                version.value_cipher,
                version.value_seal_id,
                version.value_key_id,
                version.value_outer_key_id,
                (
                    version.notes_cipher,
                    version.notes_seal_id,
                    version.notes_key_id,
                    version.notes_outer_key_id,
                ),
                live_fields,
                version_row,
            )
        } else {
            let fields = match state
                .vault_store
                .list_secret_fields(caller.scope_id, vault_id, secret_id)
                .await
            {
                Ok(f) => f,
                Err(err) => return map_store_error(err),
            };
            (
                secret.value_cipher.clone(),
                secret.value_seal_id,
                secret.value_key_id,
                secret.value_outer_key_id,
                (
                    secret.notes_cipher.clone(),
                    secret.notes_seal_id,
                    secret.notes_key_id,
                    secret.notes_outer_key_id,
                ),
                fields,
                secret.row_version,
            )
        };

    // Per-target RevealField authorization.
    let value_allowed = match secret_cap_allowed(
        &state,
        &caller,
        &vault,
        Some(&secret),
        secret_key.clone(),
        &tags,
        AccessCapability::RevealField,
        VaultCapability::RevealField,
        Some(CanonicalSelector::Value),
        None,
        &snapshot,
        now,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if !value_allowed {
        let _ = record_denied_audit(
            &state,
            &caller,
            Some(vault_id),
            "secret.reveal",
            Some("item"),
            Some(secret_id),
            "missing_capability",
        )
        .await;
        return deny_response(&vault, &caller);
    }
    if secret.deleted_at.is_some() {
        return not_found();
    }
    // Disabled check AFTER authorization: unauthorized callers already
    // received a uniform 404 via `deny_response` above, so this 403 leaks
    // nothing to them.
    if secret.disabled {
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    let notes_allowed = match &notes_cells {
        (Some(_), _, _, _) => match secret_cap_allowed(
            &state,
            &caller,
            &vault,
            Some(&secret),
            secret_key.clone(),
            &tags,
            AccessCapability::RevealField,
            VaultCapability::RevealField,
            Some(CanonicalSelector::Notes),
            None,
            &snapshot,
            now,
        )
        .await
        {
            Ok(a) => a,
            Err(resp) => return resp,
        },
        _ => false,
    };

    let mut cache: DekCache = HashMap::new();
    let value_bytes = match decrypt_value_cell(
        &state,
        caller.scope_id,
        &vault,
        &kek,
        &mut cache,
        secret_id,
        &cell_cipher,
        cell_seal,
        cell_key,
        cell_outer,
    )
    .await
    {
        Ok(b) => b,
        Err(resp) => return resp,
    };

    let notes_out: Option<WireSecretText> = if notes_allowed {
        let (Some(cipher), Some(nseal), Some(nkey)) =
            (&notes_cells.0, notes_cells.1, notes_cells.2)
        else {
            return not_found();
        };
        match decrypt_notes_cell(
            &state,
            caller.scope_id,
            &vault,
            &kek,
            &mut cache,
            secret_id,
            cipher,
            nseal,
            nkey,
            notes_cells.3,
        )
        .await
        {
            Ok(bytes) => match vault.encryption_mode {
                EncryptionMode::ServerSealed => match String::from_utf8(bytes.expose().to_vec()) {
                    Ok(s) => Some(WireSecretText::from_str_slice(&s)),
                    Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
                },
                EncryptionMode::ClientE2eeDouble => {
                    Some(WireSecretText::from_str_slice(&B64.encode(bytes.expose())))
                }
            },
            Err(resp) => return resp,
        }
    } else {
        None
    };

    let mut out_fields: Vec<SecretFieldDto> = Vec::new();
    for field in &field_rows {
        let sel = CanonicalSelector::CustomField(field.field_key.clone());
        let allowed = match secret_cap_allowed(
            &state,
            &caller,
            &vault,
            Some(&secret),
            secret_key.clone(),
            &tags,
            AccessCapability::RevealField,
            VaultCapability::RevealField,
            Some(sel),
            Some(field.field_id),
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
        if field.storage == FieldStorage::Plain {
            out_fields.push(SecretFieldDto {
                field_id: Some(field.field_id),
                name: field.field_key.as_str().to_owned(),
                label: field.label.clone(),
                type_hint: field.type_hint,
                encrypted: false,
                sort_order: field.sort_order,
                value: field
                    .plain_value
                    .as_deref()
                    .map(WireSecretText::from_str_slice),
                sealed_value: None,
                seal_id: field.seal_id,
                key_id: field.key_id,
                outer_key_id: field.outer_key_id,
            });
            continue;
        }
        let (Some(cipher), Some(fseal), Some(fkey)) =
            (&field.sealed_value, field.seal_id, field.key_id)
        else {
            continue;
        };
        let decrypted = match decrypt_field_cell(
            &state,
            caller.scope_id,
            &vault,
            &kek,
            &mut cache,
            secret_id,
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
        match vault.encryption_mode {
            EncryptionMode::ServerSealed => {
                let text = match String::from_utf8(decrypted.expose().to_vec()) {
                    Ok(s) => s,
                    Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
                };
                out_fields.push(SecretFieldDto {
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
            EncryptionMode::ClientE2eeDouble => {
                out_fields.push(SecretFieldDto {
                    field_id: Some(field.field_id),
                    name: field.field_key.as_str().to_owned(),
                    label: field.label.clone(),
                    type_hint: field.type_hint,
                    encrypted: true,
                    sort_order: field.sort_order,
                    value: None,
                    sealed_value: Some(Base64Bytes(decrypted.expose().to_vec())),
                    seal_id: field.seal_id,
                    key_id: field.key_id,
                    outer_key_id: field.outer_key_id,
                });
            }
        }
    }

    let dto = RevealedSecretDto {
        secret_id,
        row_version: version_row,
        value: WireSecretBytes::new(value_bytes),
        notes: notes_out,
        fields: out_fields,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "secret.reveal",
        Some("secret"),
        Some(secret_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    if let Err(err) = state.vault_store.append_audit(audit).await {
        return map_store_error(err);
    }
    secret_reply(StatusCode::OK, &dto, 8192)
}

#[allow(clippy::too_many_lines)]
pub(super) async fn ssh_sign_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((vault_id, secret_id)): Path<(Id, Id)>,
    body: Bytes,
) -> Response {
    if !caller.has_scope("vault:ssh-sign") && !caller.has_scope("vault:read") {
        return fail(StatusCode::FORBIDDEN, "insufficient_scope");
    }
    let (_kek_id, kek) = match state.require_unlocked_kek().await {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let req: SshSignRequestDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let secret = match load_secret_row(&state, &caller, vault_id, secret_id).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Some(member_state) = caller.member_state
        && member_state != vaelguard_core::MemberState::Active
    {
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let snapshot = match load_snapshot(&state, &caller).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let prefixes = match group_prefix_map(&state, caller.scope_id, vault_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let tags = match state
        .vault_store
        .list_secret_tags(caller.scope_id, vault_id, secret_id)
        .await
    {
        Ok(t) => t,
        Err(err) => return map_store_error(err),
    };
    if let Err(resp) = require_secret_cap(
        &state,
        &caller,
        &vault,
        &secret,
        secret_key_for(&secret, &prefixes),
        &tags,
        AccessCapability::SshSign,
        VaultCapability::SshSign,
        Some(CanonicalSelector::Value),
        None,
        &snapshot,
        now,
        "secret.ssh_sign",
    )
    .await
    {
        return resp;
    }
    if secret.secret_type != "ssh" {
        return fail(StatusCode::BAD_REQUEST, "not_ssh_secret");
    }
    if secret.deleted_at.is_some() {
        return not_found();
    }
    if secret.disabled {
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    if vault.encryption_mode != EncryptionMode::ServerSealed {
        return fail(StatusCode::BAD_REQUEST, "ssh_sign_requires_server_sealed");
    }

    let fields = match state
        .vault_store
        .list_secret_fields(caller.scope_id, vault_id, secret_id)
        .await
    {
        Ok(f) => f,
        Err(err) => return map_store_error(err),
    };
    // Mandatory stored plaintext `public_key` parity: signing is refused
    // unless the secret carries a non-empty plaintext public_key field, and
    // that exact stored line is passed to `sign_ssh_message` as the expected
    // public key (never derived silently here, never optional).
    let stored_public_key: String =
        match fields.iter().find(|f| f.field_key.as_str() == "public_key") {
            Some(f) if f.storage == FieldStorage::Plain => match &f.plain_value {
                Some(v) if !v.trim().is_empty() => v.clone(),
                _ => return fail(StatusCode::BAD_REQUEST, "invalid_input"),
            },
            _ => return fail(StatusCode::BAD_REQUEST, "invalid_input"),
        };
    let mut cache: DekCache = HashMap::new();
    let private_bytes = match decrypt_value_cell(
        &state,
        caller.scope_id,
        &vault,
        &kek,
        &mut cache,
        secret_id,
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
    let mut private_pem = Zeroizing::new(private_bytes.expose().to_vec());
    drop(private_bytes);

    let mut passphrase_buf: Option<Zeroizing<Vec<u8>>> = None;
    if let Some(f) = fields.iter().find(|f| f.field_key.as_str() == "passphrase") {
        if f.storage == FieldStorage::Plain {
            if let Some(p) = &f.plain_value
                && !p.is_empty()
            {
                passphrase_buf = Some(Zeroizing::new(p.as_bytes().to_vec()));
            }
        } else if let (Some(cipher), Some(fseal), Some(fkey)) =
            (&f.sealed_value, f.seal_id, f.key_id)
        {
            match decrypt_field_cell(
                &state,
                caller.scope_id,
                &vault,
                &kek,
                &mut cache,
                secret_id,
                f.field_id,
                cipher,
                fseal,
                fkey,
                f.outer_key_id,
            )
            .await
            {
                Ok(b) => {
                    if !b.is_empty() {
                        passphrase_buf = Some(Zeroizing::new(b.expose().to_vec()));
                    }
                }
                Err(resp) => {
                    private_pem.zeroize();
                    return resp;
                }
            }
        }
    }
    let passphrase_ref: Option<&[u8]> = passphrase_buf.as_deref().map(|v| &**v);
    let sign_result = vaelguard_seal::sign_ssh_message(
        &private_pem,
        passphrase_ref,
        &stored_public_key,
        &req.data.0,
        fips_mode(),
    );
    private_pem.zeroize();
    if let Some(buf) = passphrase_buf.as_mut() {
        buf.zeroize();
    }
    drop(passphrase_buf);
    let output = match sign_result {
        Ok(o) => o,
        Err(_) => return fail(StatusCode::BAD_REQUEST, "ssh_sign_failed"),
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "secret.ssh_sign",
        Some("secret"),
        Some(secret_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    if let Err(err) = state.vault_store.append_audit(audit).await {
        return map_store_error(err);
    }
    let dto = SshSignResponseDto {
        signature: Base64Bytes(output.signature),
        public_key: Base64Bytes(output.public_key),
    };
    secret_reply(StatusCode::OK, &dto, 4096)
}

// ---------------------------------------------------------------------------
// Icons
// ---------------------------------------------------------------------------

#[derive(serde::Serialize)]
struct IconMetaJson {
    id: String,
    kind: String,
    width: Option<u16>,
    height: Option<u16>,
    sha256: Option<String>,
}

fn icon_meta_json(icon: &VaultIcon) -> IconMetaJson {
    IconMetaJson {
        id: icon.id.clone(),
        kind: match icon.kind {
            VaultIconKind::BuiltIn => "built_in".to_owned(),
            VaultIconKind::CustomPng => "custom_png".to_owned(),
        },
        width: icon.width,
        height: icon.height,
        sha256: icon.sha256.map(|digest| {
            use std::fmt::Write as _;
            digest.iter().fold(String::with_capacity(64), |mut out, b| {
                let _ = write!(out, "{b:02x}");
                out
            })
        }),
    }
}

pub(super) async fn get_icon_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((vault_id, icon_id)): Path<(Id, String)>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let snapshot = match load_snapshot(&state, &caller).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let ok = match resource_cap_allowed(
        &state,
        &caller,
        &vault,
        AccessKind::Secret,
        None,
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
    if !ok {
        return not_found();
    }
    match state
        .vault_store
        .get_icon(caller.scope_id, vault_id, &icon_id)
        .await
    {
        Ok(icon) => {
            if let Some(png) = icon.png_bytes {
                let mut response = Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "image/png")
                    .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                    .header(header::CACHE_CONTROL, "private, no-store")
                    .body(axum::body::Body::from(png))
                    .expect("icon response");
                response.headers_mut().insert(
                    header::CONTENT_TYPE,
                    header::HeaderValue::from_static("image/png"),
                );
                response
            } else {
                Json(icon_meta_json(&icon)).into_response()
            }
        }
        Err(StoreError::NotFound) => {
            if vaelguard_core::icon::is_builtin_icon(&icon_id) {
                Json(IconMetaJson {
                    id: icon_id,
                    kind: "built_in".to_owned(),
                    width: None,
                    height: None,
                    sha256: None,
                })
                .into_response()
            } else {
                not_found()
            }
        }
        Err(err) => map_store_error(err),
    }
}

#[allow(clippy::too_many_lines)]
pub(super) async fn put_icon_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    headers: HeaderMap,
    Path((vault_id, icon_id)): Path<(Id, String)>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let snapshot = match load_snapshot(&state, &caller).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let ok = match resource_cap_allowed(
        &state,
        &caller,
        &vault,
        AccessKind::Secret,
        None,
        None,
        AccessCapability::Write,
        VaultCapability::Write,
        None,
        &snapshot,
        now,
    )
    .await
    {
        Ok(ok) => ok,
        Err(resp) => return resp,
    };
    if !ok {
        let _ = record_denied_audit(
            &state,
            &caller,
            Some(vault_id),
            "icon.update",
            Some("vault"),
            Some(vault_id),
            "missing_capability",
        )
        .await;
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    let parsed_id = Id::parse_str(&icon_id)
        .ok()
        .filter(|id| validate_uuid_v7(*id) && id.hyphenated().to_string() == icon_id);
    let Some(parsed_id) = parsed_id else {
        return fail(StatusCode::BAD_REQUEST, "invalid_icon_id");
    };
    // Accept raw PNG/JPEG bytes, or JSON {"data": "<base64>"}.
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let raw: Vec<u8> = if content_type.contains("application/json") {
        let value: serde_json::Value = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_json"),
        };
        let data_str = value
            .get("data")
            .or_else(|| value.get("png_bytes"))
            .or_else(|| value.get("bytes"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| fail(StatusCode::BAD_REQUEST, "invalid_input"));
        let data_str = match data_str {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        match B64.decode(data_str) {
            Ok(b) => b,
            Err(_) => match base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(data_str) {
                Ok(b) => b,
                Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_input"),
            },
        }
    } else {
        body.to_vec()
    };
    if raw.len() > vaelguard_core::MAX_ICON_BYTES {
        return fail(StatusCode::BAD_REQUEST, "invalid_icon");
    }
    let normalized = match vaelguard_core::icon::validate_and_normalize_icon(&raw) {
        Ok(n) => n,
        Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_icon"),
    };
    let icon = VaultIcon::custom_png(vault_id, parsed_id, normalized, now);
    if icon.validate().is_err() {
        return fail(StatusCode::BAD_REQUEST, "invalid_icon");
    }
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "icon.upsert",
        Some("icon"),
        None,
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .upsert_icon(caller.scope_id, &icon, Some(audit))
        .await
    {
        Ok(_) => Json(icon_meta_json(&icon)).into_response(),
        Err(err) => map_store_error(err),
    }
}

pub(super) async fn delete_icon_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((vault_id, icon_id)): Path<(Id, String)>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let snapshot = match load_snapshot(&state, &caller).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let ok = match resource_cap_allowed(
        &state,
        &caller,
        &vault,
        AccessKind::Secret,
        None,
        None,
        AccessCapability::Write,
        VaultCapability::Write,
        None,
        &snapshot,
        now,
    )
    .await
    {
        Ok(ok) => ok,
        Err(resp) => return resp,
    };
    if !ok {
        let _ = record_denied_audit(
            &state,
            &caller,
            Some(vault_id),
            "icon.delete",
            Some("vault"),
            Some(vault_id),
            "missing_capability",
        )
        .await;
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "icon.delete",
        Some("icon"),
        None,
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .delete_icon(caller.scope_id, vault_id, &icon_id, now, Some(audit))
        .await
    {
        Ok(seq) => Json(SyncSeqResponseDto { sync_seq: seq }).into_response(),
        Err(err) => map_store_error(err),
    }
}
