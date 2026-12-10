//! Typed secret, certificate, key, login, and note CRUD, reveal, versioning, and revoke handlers.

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
    authorize_vault, fail, fmt_ts, get_cached_key, has_effective_capability, make_audit_input,
    map_store_error, now_micros, parse_json_bytes, parse_optional_row_version,
    pre_authorize_vault_or_scoped, record_denied_audit, require_scope,
    resolve_expected_row_version, unwrap_vault_server_key,
};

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

pub(super) async fn resolve_vault(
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

    let q_lower = filter.q.as_deref().map(str::to_ascii_lowercase);
    let mut key_cache: HashMap<(SlotLayer, u32), (Id, KeyBytes)> = HashMap::new();
    let mut out = Vec::new();
    for secret in secrets {
        if let Some(kind) = filter.kind
            && secret.secret_kind != kind
        {
            continue;
        }
        match super::authz::entry_allowed(
            state,
            caller,
            vault,
            (secret.id, secret.path.as_str(), secret.secret_kind),
            secret.folder_id,
            VaultCapability::ReadMeta,
        )
        .await
        {
            Ok((true, _)) => {}
            Ok((false, _)) => continue,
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

pub(super) async fn list_items(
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

pub(super) async fn list_typed_secrets(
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

pub(super) fn sha256_hex_lower(bytes: &[u8]) -> String {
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
pub(super) async fn create_secret_with_vault(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    server_kek: &KeyBytes,
    req: CreateSecretRequestDto,
) -> Response {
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
    if let Err(resp) = super::authz::require_entry_destination(
        state,
        caller,
        vault,
        (secret_id, path.as_str(), req.secret_kind),
        req.folder_id,
        "item.create",
    )
    .await
    {
        return resp;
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

pub(super) async fn create_typed_secret(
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

pub(super) fn link_to_dto(l: &VaultSecretLink) -> Result<SecretLinkDto, Response> {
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
    super::authz::require_entry(
        state,
        caller,
        &vault,
        (secret.id, secret.path.as_str(), secret.secret_kind),
        secret.folder_id,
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
            .and_then(|v| {
                v.into_iter()
                    .find(|m| m.version_num == secret.current_version_num)
                    .and_then(|m| m.field_manifest)
            })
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

pub(super) async fn get_typed_secret(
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
    if req.expected_row_version != existing.row_version {
        return fail(StatusCode::CONFLICT, "conflict");
    }
    let Ok(new_path) = VaultPath::parse(&req.path) else {
        return fail(StatusCode::BAD_REQUEST, "invalid_path");
    };
    // Authorize the destination attributes too: a permitted item cannot be moved
    // outside its path policy or into an explicitly denied path.
    let destination_access = if req.folder_id == existing.folder_id {
        super::authz::require_entry(
            state,
            caller,
            vault,
            (existing.id, new_path.as_str(), existing.secret_kind),
            req.folder_id,
            VaultCapability::Write,
            "item.move",
        )
        .await
    } else {
        super::authz::require_entry_destination(
            state,
            caller,
            vault,
            (existing.id, new_path.as_str(), existing.secret_kind),
            req.folder_id,
            "item.move",
        )
        .await
    };
    if let Err(resp) = destination_access {
        return resp;
    }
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
    if updated.row_version != next_row_ver {
        return fail(StatusCode::CONFLICT, "conflict");
    }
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

pub(super) async fn update_typed_secret(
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
    if version_num.is_some_and(|n| n > secret.current_version_num) {
        return fail(StatusCode::NOT_FOUND, "not_found");
    }
    if secret.deleted_at.is_some() {
        return fail(StatusCode::NOT_FOUND, "not_found");
    }
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };

    let version = match state
        .vault_store
        .get_secret_version(
            caller.tenant_id,
            vault.id,
            secret.id,
            Some(version_num.unwrap_or(secret.current_version_num)),
        )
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

pub(super) async fn reveal_typed_secret(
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

pub(super) async fn reveal_typed_secret_version(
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
    max_version: u64,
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
        if m.version_num > max_version {
            continue;
        }
        match version_meta_to_dto(m) {
            Ok(dto) => versions.push(dto),
            Err(r) => return r,
        }
    }
    Json(ListSecretVersionsResponseDto { versions }).into_response()
}

pub(super) async fn list_typed_secret_versions(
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
    list_secret_versions_for_secret(
        &state,
        caller.tenant_id,
        loaded.vault.id,
        loaded.secret.id,
        loaded.secret.current_version_num,
    )
    .await
}

pub(super) async fn get_typed_secret_version(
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
    let metas = metas
        .into_iter()
        .filter(|m| m.version_num <= loaded.secret.current_version_num)
        .collect::<Vec<_>>();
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
pub(super) async fn restore_typed_secret_version(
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
    if version_num.is_some_and(|n| n > loaded.secret.current_version_num) {
        return fail(StatusCode::NOT_FOUND, "not_found");
    }
    let old_version = match state
        .vault_store
        .get_secret_version(
            caller.tenant_id,
            loaded.vault.id,
            loaded.secret.id,
            Some(version_num.unwrap_or(loaded.secret.current_version_num)),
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
    if updated.row_version != next_row_ver {
        return fail(StatusCode::CONFLICT, "conflict");
    }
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
    if expected_row_version != secret.row_version {
        return fail(StatusCode::CONFLICT, "conflict");
    }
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
pub(super) async fn delete_typed_secret(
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
    if expected_row_version != secret.row_version {
        return fail(StatusCode::CONFLICT, "conflict");
    }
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

pub(super) async fn restore_typed_secret(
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
            secret.row_version,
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

pub(super) async fn revoke_typed_key_secret(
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
