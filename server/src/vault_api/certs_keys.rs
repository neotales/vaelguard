//! Standalone Mark 2 certificates (`vault_cert`) and keys (`vault_key`).
//!
//! These are fixed top-level domains (never secret templates): certificates seal a
//! `VGPM2` tag-4 `CertificateBody`, private keys seal a tag-5 `KeyBody`. Public key
//! summaries never carry private material; private reveal requires `vault:reveal`
//! scope plus `RevealField` and fails closed with `410` once revoked.
#![allow(clippy::manual_let_else)]

use std::collections::HashMap;

use axum::body::Bytes;
use axum::extract::{Extension, Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use sha2::{Digest, Sha256};
use vaelguard_access::{AccessCapability, AccessKind};
use vaelguard_core::UnifiedKeyMaterial;
use vaelguard_core::api::{
    Base64Bytes, CertDetailDto, CertSummaryDto, CreateCertDto, CreateKeyDto, KeyDetailDto,
    KeySummaryDto, ListCertsResponseDto, ListKeysResponseDto, SyncSeqResponseDto, UpdateCertDto,
    UpdateKeyDto, WireSecretBytes,
};
use vaelguard_core::{
    AuditOutcome, CertEncoding, CertificateBody, EncryptionMode, Id, KeyBody, KeyBodyFormat,
    KeyUsage, KeyVisibility, SecretBytes, SlotLayer, StoreError, Timestamp, Vault, VaultCapability,
    VaultCert, VaultKey, Vgpm2Codec, Vgpm2Payload, parse_rfc3339_micros, validate_domain_name,
    validate_uuid_v7, vgpm2_tag,
};
use vaelguard_seal::ContextAad;
use zeroize::Zeroizing;

use crate::pki_ssh_signer::fips_mode;
use crate::vault_auth::CallerContext;
use crate::vault_query::{parse_delete_secret_query, parse_items_query};
use crate::vault_state::VaultServerState;

use super::authz::load_snapshot;
use super::common::{
    fail, fmt_ts, make_audit_input, map_store_error, not_found, now_micros, parse_json_bytes,
    parse_optional_row_version, record_denied_audit, require_scope, resolve_expected_row_version,
    resolve_if_match_row_version,
};
use super::secrets::{
    DekCache, current_inner, current_outer, dek_for, epoch_u32, load_vault_live, open_inner,
    open_outer, resource_cap_allowed, seal_inner, seal_outer,
};
use vaelguard_core::KeyBytes;

pub(super) fn router() -> Router<VaultServerState> {
    Router::new()
        .route(
            "/vaults/{vault_id}/certs",
            get(list_certs_handler).post(create_cert_handler),
        )
        .route(
            "/vaults/{vault_id}/certs/{cert_id}",
            get(get_cert_handler)
                .patch(update_cert_handler)
                .delete(delete_cert_handler),
        )
        .route(
            "/vaults/{vault_id}/keys",
            get(list_keys_handler).post(create_key_handler),
        )
        .route(
            "/vaults/{vault_id}/keys/{key_id}",
            get(get_key_handler)
                .patch(update_key_handler)
                .delete(delete_key_handler),
        )
        .route(
            "/vaults/{vault_id}/keys/{key_id}/reveal",
            post(reveal_key_handler),
        )
        .route(
            "/vaults/{vault_id}/keys/{key_id}/revoke",
            post(revoke_key_handler),
        )
}

fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

fn valid_fingerprint(fp: &str) -> bool {
    fp.len() == 64 && fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_ts(raw: &str, code: &'static str) -> Result<Timestamp, Response> {
    parse_rfc3339_micros(raw).map_err(|_| fail(StatusCode::BAD_REQUEST, code))
}

fn opt_ts(raw: Option<&str>, code: &'static str) -> Result<Option<Timestamp>, Response> {
    match raw {
        None => Ok(None),
        Some(s) => Ok(Some(parse_ts(s, code)?)),
    }
}

fn cert_summary(cert: &vaelguard_core::VaultCertMeta) -> Result<CertSummaryDto, Response> {
    Ok(CertSummaryDto {
        id: cert.id,
        vault_id: cert.vault_id,
        name: cert.name.clone(),
        description: cert.description.clone(),
        encoding: cert.encoding,
        fingerprint: cert.fingerprint.clone(),
        subject: cert.subject.clone(),
        issuer: cert.issuer.clone(),
        serial: cert.serial.clone(),
        not_before: fmt_ts(cert.not_before)?,
        not_after: fmt_ts(cert.not_after)?,
        key_id: cert.key_id,
        disabled: cert.disabled,
        expires_at: match cert.expires_at {
            Some(ts) => Some(fmt_ts(ts)?),
            None => None,
        },
        deleted_at: match cert.deleted_at {
            Some(ts) => Some(fmt_ts(ts)?),
            None => None,
        },
        created_at: fmt_ts(cert.created_at)?,
        updated_at: fmt_ts(cert.updated_at)?,
        row_version: cert.row_version,
    })
}

fn key_summary(key: &vaelguard_core::VaultKeyMeta) -> Result<KeySummaryDto, Response> {
    Ok(KeySummaryDto {
        id: key.id,
        vault_id: key.vault_id,
        name: key.name.clone(),
        description: key.description.clone(),
        key_usage: key.key_usage,
        key_kind: key.key_kind,
        visibility: key.visibility,
        algorithm: key.algorithm.clone(),
        fingerprint: key.fingerprint.clone(),
        public_blob: key.public_blob.clone().map(Base64Bytes),
        comment: key.comment.clone(),
        disabled: key.disabled,
        revoked_at: match key.revoked_at {
            Some(ts) => Some(fmt_ts(ts)?),
            None => None,
        },
        expires_at: match key.expires_at {
            Some(ts) => Some(fmt_ts(ts)?),
            None => None,
        },
        deleted_at: match key.deleted_at {
            Some(ts) => Some(fmt_ts(ts)?),
            None => None,
        },
        created_at: fmt_ts(key.created_at)?,
        updated_at: fmt_ts(key.updated_at)?,
        row_version: key.row_version,
    })
}

async fn cert_cap_ok(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    cert_id: Option<Id>,
    cap: AccessCapability,
    vault_cap: VaultCapability,
    now: Timestamp,
) -> Result<bool, Response> {
    let snapshot = load_snapshot(state, caller).await?;
    resource_cap_allowed(
        state,
        caller,
        vault,
        AccessKind::Cert,
        cert_id,
        None,
        cap,
        vault_cap,
        None,
        &snapshot,
        now,
    )
    .await
}

async fn key_cap_ok(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    key_id: Option<Id>,
    cap: AccessCapability,
    vault_cap: VaultCapability,
    now: Timestamp,
) -> Result<bool, Response> {
    let snapshot = load_snapshot(state, caller).await?;
    resource_cap_allowed(
        state,
        caller,
        vault,
        AccessKind::Key,
        key_id,
        None,
        cap,
        vault_cap,
        None,
        &snapshot,
        now,
    )
    .await
}

async fn decrypt_cert_body(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    kek: &KeyBytes,
    cache: &mut DekCache,
    cert: &VaultCert,
) -> Result<CertificateBody, Response> {
    match vault.encryption_mode {
        EncryptionMode::ServerSealed => {
            let dek = dek_for(
                state,
                vault,
                kek,
                cache,
                SlotLayer::VaultDek,
                cert.key_id_dek,
            )
            .await?;
            let epoch = epoch_u32(state, caller.scope_id, vault.id, cert.key_id_dek).await?;
            let aad = ContextAad::vault_cert(
                caller.scope_id,
                vault.id,
                cert.id,
                cert.seal_id,
                cert.key_id_dek,
                epoch,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            let pt = open_inner(&dek, &aad, &cert.cert_cipher)?;
            match Vgpm2Codec::decode_expected(pt.expose(), vgpm2_tag::CERTIFICATE) {
                Ok(Vgpm2Payload::Certificate(body)) => Ok(body),
                _ => Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")),
            }
        }
        EncryptionMode::ClientE2eeDouble => {
            let outer_id = cert
                .outer_key_id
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
            let inner_epoch = epoch_u32(state, caller.scope_id, vault.id, cert.key_id_dek).await?;
            let outer_epoch = epoch_u32(state, caller.scope_id, vault.id, outer_id).await?;
            let aad = ContextAad::outer_vault_cert(
                caller.scope_id,
                vault.id,
                cert.id,
                cert.seal_id,
                cert.key_id_dek,
                inner_epoch,
                outer_id,
                outer_epoch,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            let inner = open_outer(&dek, &aad, &cert.cert_cipher)?;
            match Vgpm2Codec::decode_expected(inner.expose(), vgpm2_tag::CERTIFICATE) {
                Ok(Vgpm2Payload::Certificate(body)) => Ok(body),
                _ => Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")),
            }
        }
    }
}

async fn cert_detail_dto(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    kek: &KeyBytes,
    cache: &mut DekCache,
    cert: &VaultCert,
) -> Result<CertDetailDto, Response> {
    match vault.encryption_mode {
        EncryptionMode::ServerSealed => {
            let body = decrypt_cert_body(state, caller, vault, kek, cache, cert).await?;
            Ok(CertDetailDto {
                cert: cert_summary(&cert.meta())?,
                leaf: Some(Base64Bytes(body.leaf)),
                chain: body.chain.into_iter().map(Base64Bytes).collect(),
                cert_cipher: None,
                seal_id: Some(cert.seal_id),
                key_id_dek: Some(cert.key_id_dek),
                outer_key_id: cert.outer_key_id,
            })
        }
        EncryptionMode::ClientE2eeDouble => {
            // Unwrap the outer envelope and hand back the inner sealed bytes;
            // the client holds the inner key.
            let outer_id = cert
                .outer_key_id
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
            let inner_epoch = epoch_u32(state, caller.scope_id, vault.id, cert.key_id_dek).await?;
            let outer_epoch = epoch_u32(state, caller.scope_id, vault.id, outer_id).await?;
            let aad = ContextAad::outer_vault_cert(
                caller.scope_id,
                vault.id,
                cert.id,
                cert.seal_id,
                cert.key_id_dek,
                inner_epoch,
                outer_id,
                outer_epoch,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            let inner = open_outer(&dek, &aad, &cert.cert_cipher)?;
            Ok(CertDetailDto {
                cert: cert_summary(&cert.meta())?,
                leaf: None,
                chain: Vec::new(),
                cert_cipher: Some(Base64Bytes(inner.expose().to_vec())),
                seal_id: Some(cert.seal_id),
                key_id_dek: Some(cert.key_id_dek),
                outer_key_id: cert.outer_key_id,
            })
        }
    }
}

async fn seal_cert_ss(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    kek: &KeyBytes,
    cache: &mut DekCache,
    cert_id: Id,
    body: CertificateBody,
) -> Result<(Vec<u8>, Id, Id), Response> {
    let encoded = Vgpm2Codec::encode(&Vgpm2Payload::Certificate(body))
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_cert"))?;
    let (key_id, epoch, dek) = current_inner(state, caller.scope_id, vault, kek, cache).await?;
    let seal_id = Id::now_v7();
    let aad = ContextAad::vault_cert(caller.scope_id, vault.id, cert_id, seal_id, key_id, epoch)
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let cipher = seal_inner(&dek, key_id, epoch, &aad, encoded.expose())?;
    Ok((cipher, seal_id, key_id))
}

#[allow(clippy::too_many_arguments)]
async fn wrap_cert_e2ee(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    kek: &KeyBytes,
    cache: &mut DekCache,
    cert_id: Id,
    seal_id: Id,
    key_id: Id,
    inner: &[u8],
) -> Result<(Vec<u8>, Id), Response> {
    let (outer_id, outer_epoch, outer_dek) =
        current_outer(state, caller.scope_id, vault, kek, cache).await?;
    let inner_epoch = epoch_u32(state, caller.scope_id, vault.id, key_id).await?;
    let aad = ContextAad::outer_vault_cert(
        caller.scope_id,
        vault.id,
        cert_id,
        seal_id,
        key_id,
        inner_epoch,
        outer_id,
        outer_epoch,
    )
    .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let cipher = seal_outer(&outer_dek, outer_id, outer_epoch, &aad, inner)?;
    Ok((cipher, outer_id))
}

#[allow(clippy::too_many_arguments)]
async fn decrypt_key_body(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    kek: &KeyBytes,
    cache: &mut DekCache,
    key_id_dek: Id,
    seal_id: Id,
    outer_key_id: Option<Id>,
    item_id: Id,
    cipher: &[u8],
) -> Result<KeyBody, Response> {
    match vault.encryption_mode {
        EncryptionMode::ServerSealed => {
            let dek = dek_for(state, vault, kek, cache, SlotLayer::VaultDek, key_id_dek).await?;
            let epoch = epoch_u32(state, caller.scope_id, vault.id, key_id_dek).await?;
            let aad = ContextAad::vault_key(
                caller.scope_id,
                vault.id,
                item_id,
                seal_id,
                key_id_dek,
                epoch,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            let pt = open_inner(&dek, &aad, cipher)?;
            match Vgpm2Codec::decode_expected(pt.expose(), vgpm2_tag::KEY) {
                Ok(Vgpm2Payload::Key(body)) => Ok(body),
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
            let inner_epoch = epoch_u32(state, caller.scope_id, vault.id, key_id_dek).await?;
            let outer_epoch = epoch_u32(state, caller.scope_id, vault.id, outer_id).await?;
            let aad = ContextAad::outer_vault_key(
                caller.scope_id,
                vault.id,
                item_id,
                seal_id,
                key_id_dek,
                inner_epoch,
                outer_id,
                outer_epoch,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            let inner = open_outer(&dek, &aad, cipher)?;
            match Vgpm2Codec::decode_expected(inner.expose(), vgpm2_tag::KEY) {
                Ok(Vgpm2Payload::Key(body)) => Ok(body),
                _ => Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")),
            }
        }
    }
}

async fn seal_key_ss(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    kek: &KeyBytes,
    cache: &mut DekCache,
    key_id_item: Id,
    body: KeyBody,
) -> Result<(Vec<u8>, Id, Id), Response> {
    let encoded = Vgpm2Codec::encode(&Vgpm2Payload::Key(body))
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_key"))?;
    let (kid, epoch, dek) = current_inner(state, caller.scope_id, vault, kek, cache).await?;
    let seal_id = Id::now_v7();
    let aad = ContextAad::vault_key(caller.scope_id, vault.id, key_id_item, seal_id, kid, epoch)
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let cipher = seal_inner(&dek, kid, epoch, &aad, encoded.expose())?;
    Ok((cipher, seal_id, kid))
}

#[allow(clippy::too_many_arguments)]
async fn wrap_key_e2ee(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    kek: &KeyBytes,
    cache: &mut DekCache,
    item_id: Id,
    seal_id: Id,
    key_id: Id,
    inner: &[u8],
) -> Result<(Vec<u8>, Id), Response> {
    let (outer_id, outer_epoch, outer_dek) =
        current_outer(state, caller.scope_id, vault, kek, cache).await?;
    let inner_epoch = epoch_u32(state, caller.scope_id, vault.id, key_id).await?;
    let aad = ContextAad::outer_vault_key(
        caller.scope_id,
        vault.id,
        item_id,
        seal_id,
        key_id,
        inner_epoch,
        outer_id,
        outer_epoch,
    )
    .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let cipher = seal_outer(&outer_dek, outer_id, outer_epoch, &aad, inner)?;
    Ok((cipher, outer_id))
}

fn build_private_key_body(
    usage: KeyUsage,
    algorithm: &str,
    private_bytes: &[u8],
    comment: &str,
) -> Result<KeyBody, Response> {
    if usage != KeyUsage::Ssh {
        return Ok(KeyBody {
            key_usage: usage,
            visibility: KeyVisibility::Private,
            algorithm: algorithm.to_owned(),
            format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(private_bytes)),
        });
    }
    // SSH private material: parse PEM/DER into unified material and re-encode as a
    // validated Unified body with SSH wire public key.
    let fips = fips_mode();
    let material = parse_ssh_private_material(private_bytes, fips)?;
    let line = vaelguard_seal::format_openssh_public_key(&material)
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_key"))?;
    let b64_token = line
        .split(' ')
        .filter(|p| !p.is_empty())
        .nth(1)
        .ok_or_else(|| fail(StatusCode::BAD_REQUEST, "invalid_key"))?;
    let wire = B64
        .decode(b64_token)
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_key"))?;
    let mut unified_comment = material.comment.clone();
    if !comment.is_empty() {
        comment.clone_into(&mut unified_comment);
    }
    Ok(KeyBody {
        key_usage: usage,
        visibility: KeyVisibility::Private,
        algorithm: algorithm.to_owned(),
        format: KeyBodyFormat::Unified(UnifiedKeyMaterial {
            key_kind: material.key_kind,
            public_key: Some(wire),
            private_key: material.private_key,
            comment: unified_comment,
        }),
    })
}

fn parse_ssh_private_material(bytes: &[u8], fips: bool) -> Result<UnifiedKeyMaterial, Response> {
    let text = String::from_utf8_lossy(bytes);
    if text.contains("BEGIN OPENSSH PRIVATE KEY") {
        return vaelguard_seal::decrypt_openssh_private_key(bytes, None, fips)
            .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_key"));
    }
    if let Ok(material) = (|| {
        let der = vaelguard_seal::decode_plain_private_key_pem(bytes, fips)?;
        vaelguard_seal::unified_key_from_pkcs8_der(&der, KeyUsage::Ssh, "", fips)
    })() {
        return Ok(material);
    }
    vaelguard_seal::unified_key_from_pkcs8_der(bytes, KeyUsage::Ssh, "", fips)
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_key"))
}

fn validate_algorithm(algorithm: &str) -> Result<(), Response> {
    if algorithm.is_empty()
        || algorithm.len() > 64
        || algorithm.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_algorithm"));
    }
    Ok(())
}

fn validate_comment(comment: Option<&str>) -> Result<(), Response> {
    if let Some(c) = comment
        && (c.len() > 256 || c.bytes().any(|b| b == 0 || b < 0x20))
    {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_comment"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Certs
// ---------------------------------------------------------------------------

pub(super) async fn list_certs_handler(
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
    let metas = match state
        .vault_store
        .list_certs(caller.scope_id, vault_id, filter.include_deleted)
        .await
    {
        Ok(m) => m,
        Err(err) => return map_store_error(err),
    };
    let q_lower = filter.q.as_deref().map(str::to_ascii_lowercase);
    let mut out = Vec::new();
    for meta in &metas {
        if let Some(q) = &q_lower {
            let hay =
                format!("{} {} {}", meta.name, meta.subject, meta.issuer).to_ascii_lowercase();
            if !hay.contains(q.as_str()) {
                continue;
            }
        }
        let ok = match cert_cap_ok(
            &state,
            &caller,
            &vault,
            Some(meta.id),
            AccessCapability::ReadMetadata,
            VaultCapability::ReadMetadata,
            now,
        )
        .await
        {
            Ok(ok) => ok,
            Err(resp) => return resp,
        };
        if !ok {
            continue;
        }
        match cert_summary(meta) {
            Ok(s) => out.push(s),
            Err(resp) => return resp,
        }
    }
    Json(ListCertsResponseDto { certs: out }).into_response()
}

#[allow(clippy::too_many_lines)]
pub(super) async fn create_cert_handler(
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
    let req: CreateCertDto = match parse_json_bytes(&body) {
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
    let cert_id = req.id.unwrap_or_else(Id::now_v7);
    if !validate_uuid_v7(cert_id) {
        return fail(StatusCode::BAD_REQUEST, "invalid_input");
    }
    if validate_domain_name(&req.name).is_err() {
        return fail(StatusCode::BAD_REQUEST, "invalid_name");
    }
    if req.subject.len() > 512 || req.issuer.len() > 512 || req.serial.len() > 128 {
        return fail(StatusCode::BAD_REQUEST, "invalid_cert_meta");
    }
    if let Some(fp) = &req.fingerprint
        && !valid_fingerprint(fp)
    {
        return fail(StatusCode::BAD_REQUEST, "invalid_fingerprint");
    }
    let not_before = match parse_ts(&req.not_before, "invalid_not_before") {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let not_after = match parse_ts(&req.not_after, "invalid_not_after") {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    if not_after < not_before {
        return fail(StatusCode::BAD_REQUEST, "invalid_cert_window");
    }
    let expires_at = match opt_ts(req.expires_at.as_deref(), "invalid_expires_at") {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let ok = match cert_cap_ok(
        &state,
        &caller,
        &vault,
        Some(cert_id),
        AccessCapability::Write,
        VaultCapability::Write,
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
            "cert.create",
            Some("vault"),
            Some(vault_id),
            "missing_capability",
        )
        .await;
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }

    let mut cache: DekCache = HashMap::new();
    let (cert_cipher, seal_id, key_id_dek, outer_key_id, fingerprint) = match vault.encryption_mode
    {
        EncryptionMode::ServerSealed => {
            if req.cert_cipher.is_some() || req.seal_id.is_some() || req.key_id_dek.is_some() {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
            let leaf = match req.leaf.as_ref() {
                Some(l) if !l.0.is_empty() => l.0.clone(),
                _ => return fail(StatusCode::BAD_REQUEST, "invalid_input"),
            };
            let chain: Vec<Vec<u8>> = req.chain.iter().map(|c| c.0.clone()).collect();
            let fp = req.fingerprint.clone().unwrap_or_else(|| sha256_hex(&leaf));
            let body = CertificateBody {
                encoding: req.encoding,
                leaf,
                chain,
            };
            match seal_cert_ss(&state, &caller, &vault, &kek, &mut cache, cert_id, body).await {
                Ok((cipher, seal, kid)) => (cipher, seal, kid, None, fp),
                Err(resp) => return resp,
            }
        }
        EncryptionMode::ClientE2eeDouble => {
            if req.leaf.is_some() || !req.chain.is_empty() {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
            let (Some(cipher), Some(seal), Some(kid)) =
                (req.cert_cipher.as_ref(), req.seal_id, req.key_id_dek)
            else {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            };
            if kid != vault.current_inner_key_id {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
            let fp = req
                .fingerprint
                .clone()
                .ok_or_else(|| fail(StatusCode::BAD_REQUEST, "invalid_fingerprint"));
            let fp = match fp {
                Ok(f) => f,
                Err(resp) => return resp,
            };
            match wrap_cert_e2ee(
                &state, &caller, &vault, &kek, &mut cache, cert_id, seal, kid, &cipher.0,
            )
            .await
            {
                Ok((wrapped, outer)) => (wrapped, seal, kid, Some(outer), fp),
                Err(resp) => return resp,
            }
        }
    };

    let cert = VaultCert {
        vault_id,
        id: cert_id,
        name: req.name.clone(),
        description: req.description.clone(),
        encoding: req.encoding,
        fingerprint,
        subject: req.subject.clone(),
        issuer: req.issuer.clone(),
        serial: req.serial.clone(),
        not_before,
        not_after,
        key_id: req.key_id,
        cert_cipher,
        seal_id,
        key_id_dek,
        outer_key_id,
        disabled: req.disabled,
        expires_at,
        deleted_at: None,
        created_at: now,
        updated_at: now,
        row_version: 1,
    };
    if cert.validate().is_err() {
        return fail(StatusCode::BAD_REQUEST, "invalid_input");
    }
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "cert.create",
        Some("cert"),
        Some(cert_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    if let Err(err) = state
        .vault_store
        .create_cert(caller.scope_id, &cert, Some(audit))
        .await
    {
        return map_store_error(err);
    }
    match cert_detail_dto(&state, &caller, &vault, &kek, &mut cache, &cert).await {
        Ok(dto) => (StatusCode::CREATED, Json(dto)).into_response(),
        Err(resp) => resp,
    }
}

pub(super) async fn get_cert_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((vault_id, cert_id)): Path<(Id, Id)>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    let (_kek_id, kek) = match state.require_unlocked_kek().await {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let cert = match state
        .vault_store
        .get_cert(caller.scope_id, vault_id, cert_id)
        .await
    {
        Ok(c) => c,
        Err(StoreError::NotFound) => return not_found(),
        Err(err) => return map_store_error(err),
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let ok = match cert_cap_ok(
        &state,
        &caller,
        &vault,
        Some(cert_id),
        AccessCapability::ReadMetadata,
        VaultCapability::ReadMetadata,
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
            "cert.get",
            Some("cert"),
            Some(cert_id),
            "missing_capability",
        )
        .await;
        return not_found();
    }
    let mut cache: DekCache = HashMap::new();
    match cert_detail_dto(&state, &caller, &vault, &kek, &mut cache, &cert).await {
        Ok(dto) => Json(dto).into_response(),
        Err(resp) => resp,
    }
}

#[allow(clippy::too_many_lines)]
pub(super) async fn update_cert_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    headers: HeaderMap,
    Path((vault_id, cert_id)): Path<(Id, Id)>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    let (_kek_id, kek) = match state.require_unlocked_kek().await {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let req: UpdateCertDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let existing = match state
        .vault_store
        .get_cert(caller.scope_id, vault_id, cert_id)
        .await
    {
        Ok(c) => c,
        Err(StoreError::NotFound) => return not_found(),
        Err(err) => return map_store_error(err),
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let ok = match cert_cap_ok(
        &state,
        &caller,
        &vault,
        Some(cert_id),
        AccessCapability::Write,
        VaultCapability::Write,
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
            "cert.update",
            Some("cert"),
            Some(cert_id),
            "missing_capability",
        )
        .await;
        return not_found();
    }
    let expected = match resolve_if_match_row_version(
        &headers,
        Some(req.expected_row_version),
        existing.row_version,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let mut updated = existing.clone();
    if let Some(name) = &req.name {
        if validate_domain_name(name).is_err() {
            return fail(StatusCode::BAD_REQUEST, "invalid_name");
        }
        updated.name = name.clone();
    }
    if req.description.is_some() {
        updated.description = req.description.clone();
    }
    if let Some(enc) = req.encoding {
        updated.encoding = enc;
    }
    if let Some(fp) = &req.fingerprint {
        if !valid_fingerprint(fp) {
            return fail(StatusCode::BAD_REQUEST, "invalid_fingerprint");
        }
        updated.fingerprint = fp.clone();
    }
    if let Some(s) = &req.subject {
        if s.len() > 512 {
            return fail(StatusCode::BAD_REQUEST, "invalid_cert_meta");
        }
        updated.subject = s.clone();
    }
    if let Some(s) = &req.issuer {
        if s.len() > 512 {
            return fail(StatusCode::BAD_REQUEST, "invalid_cert_meta");
        }
        updated.issuer = s.clone();
    }
    if let Some(s) = &req.serial {
        if s.len() > 128 {
            return fail(StatusCode::BAD_REQUEST, "invalid_cert_meta");
        }
        updated.serial = s.clone();
    }
    if let Some(nb) = &req.not_before {
        match parse_ts(nb, "invalid_not_before") {
            Ok(t) => updated.not_before = t,
            Err(resp) => return resp,
        }
    }
    if let Some(na) = &req.not_after {
        match parse_ts(na, "invalid_not_after") {
            Ok(t) => updated.not_after = t,
            Err(resp) => return resp,
        }
    }
    if req.key_id.is_some() {
        updated.key_id = req.key_id;
    }
    if let Some(disabled) = req.disabled {
        updated.disabled = disabled;
    }
    if let Some(exp) = &req.expires_at {
        match parse_ts(exp, "invalid_expires_at") {
            Ok(t) => updated.expires_at = Some(t),
            Err(resp) => return resp,
        }
    }
    if updated.not_after < updated.not_before {
        return fail(StatusCode::BAD_REQUEST, "invalid_cert_window");
    }

    let mut cache: DekCache = HashMap::new();
    match vault.encryption_mode {
        EncryptionMode::ServerSealed => {
            if req.cert_cipher.is_some() || req.seal_id.is_some() || req.key_id_dek.is_some() {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
            if req.leaf.is_some() || req.chain.is_some() {
                let existing_body =
                    match decrypt_cert_body(&state, &caller, &vault, &kek, &mut cache, &existing)
                        .await
                    {
                        Ok(b) => b,
                        Err(resp) => return resp,
                    };
                let leaf = req
                    .leaf
                    .as_ref()
                    .map_or_else(|| existing_body.leaf.clone(), |l| l.0.clone());
                let chain: Vec<Vec<u8>> = match &req.chain {
                    Some(c) => c.iter().map(|x| x.0.clone()).collect(),
                    None => existing_body.chain.clone(),
                };
                let body = CertificateBody {
                    encoding: updated.encoding,
                    leaf,
                    chain,
                };
                match seal_cert_ss(&state, &caller, &vault, &kek, &mut cache, cert_id, body).await {
                    Ok((cipher, seal, kid)) => {
                        updated.cert_cipher = cipher;
                        updated.seal_id = seal;
                        updated.key_id_dek = kid;
                        updated.outer_key_id = None;
                    }
                    Err(resp) => return resp,
                }
            }
        }
        EncryptionMode::ClientE2eeDouble => {
            if req.leaf.is_some() || req.chain.is_some() {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
            if req.cert_cipher.is_some() || req.seal_id.is_some() || req.key_id_dek.is_some() {
                let (Some(cipher), Some(seal), Some(kid)) =
                    (req.cert_cipher.as_ref(), req.seal_id, req.key_id_dek)
                else {
                    return fail(StatusCode::BAD_REQUEST, "invalid_input");
                };
                if kid != vault.current_inner_key_id {
                    return fail(StatusCode::BAD_REQUEST, "invalid_input");
                }
                match wrap_cert_e2ee(
                    &state, &caller, &vault, &kek, &mut cache, cert_id, seal, kid, &cipher.0,
                )
                .await
                {
                    Ok((wrapped, outer)) => {
                        updated.cert_cipher = wrapped;
                        updated.seal_id = seal;
                        updated.key_id_dek = kid;
                        updated.outer_key_id = Some(outer);
                    }
                    Err(resp) => return resp,
                }
            }
        }
    }
    updated.updated_at = now;
    updated.row_version = expected + 1;
    if updated.validate().is_err() {
        return fail(StatusCode::BAD_REQUEST, "invalid_input");
    }
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "cert.update",
        Some("cert"),
        Some(cert_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    if let Err(err) = state
        .vault_store
        .update_cert(caller.scope_id, &updated, expected, Some(audit))
        .await
    {
        return map_store_error(err);
    }
    let reloaded = match state
        .vault_store
        .get_cert(caller.scope_id, vault_id, cert_id)
        .await
    {
        Ok(c) => c,
        Err(err) => return map_store_error(err),
    };
    match cert_detail_dto(&state, &caller, &vault, &kek, &mut cache, &reloaded).await {
        Ok(dto) => Json(dto).into_response(),
        Err(resp) => resp,
    }
}

pub(super) async fn delete_cert_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    headers: HeaderMap,
    Path((vault_id, cert_id)): Path<(Id, Id)>,
    RawQuery(raw_query): RawQuery,
    body: Bytes,
) -> Response {
    if !caller.has_scope("vault:write") && !caller.has_scope("vault:delete") {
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
    let existing = match state
        .vault_store
        .get_cert(caller.scope_id, vault_id, cert_id)
        .await
    {
        Ok(c) => c,
        Err(StoreError::NotFound) => return not_found(),
        Err(err) => return map_store_error(err),
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let mut allowed = false;
    for (cap, vc) in [
        (AccessCapability::Write, VaultCapability::Write),
        (AccessCapability::Delete, VaultCapability::Write),
    ] {
        if cert_cap_ok(&state, &caller, &vault, Some(cert_id), cap, vc, now)
            .await
            .unwrap_or(false)
        {
            allowed = true;
            break;
        }
    }
    if !allowed {
        let _ = record_denied_audit(
            &state,
            &caller,
            Some(vault_id),
            "cert.delete",
            Some("cert"),
            Some(cert_id),
            "missing_capability",
        )
        .await;
        return not_found();
    }
    let expected =
        match resolve_expected_row_version(&headers, query_ver, &body, existing.row_version) {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "cert.delete",
        Some("cert"),
        Some(cert_id),
        AuditOutcome::Ok,
        if purge { Some("purge") } else { Some("trash") },
        now,
    );
    let result = if purge {
        state
            .vault_store
            .purge_cert(
                caller.scope_id,
                vault_id,
                cert_id,
                expected,
                now,
                Some(audit),
            )
            .await
    } else {
        state
            .vault_store
            .trash_cert(
                caller.scope_id,
                vault_id,
                cert_id,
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

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

pub(super) async fn list_keys_handler(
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
    let metas = match state
        .vault_store
        .list_keys(caller.scope_id, vault_id, filter.include_deleted)
        .await
    {
        Ok(m) => m,
        Err(err) => return map_store_error(err),
    };
    let q_lower = filter.q.as_deref().map(str::to_ascii_lowercase);
    let mut out = Vec::new();
    for meta in &metas {
        if let Some(q) = &q_lower {
            let hay = format!(
                "{} {} {}",
                meta.name,
                meta.algorithm,
                meta.comment.as_deref().unwrap_or("")
            )
            .to_ascii_lowercase();
            if !hay.contains(q.as_str()) {
                continue;
            }
        }
        let ok = match key_cap_ok(
            &state,
            &caller,
            &vault,
            Some(meta.id),
            AccessCapability::ReadMetadata,
            VaultCapability::ReadMetadata,
            now,
        )
        .await
        {
            Ok(ok) => ok,
            Err(resp) => return resp,
        };
        if !ok {
            continue;
        }
        match key_summary(meta) {
            Ok(s) => out.push(s),
            Err(resp) => return resp,
        }
    }
    Json(ListKeysResponseDto { keys: out }).into_response()
}

#[allow(clippy::too_many_lines)]
pub(super) async fn create_key_handler(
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
    let req: CreateKeyDto = match parse_json_bytes(&body) {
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
    let key_id = req.id.unwrap_or_else(Id::now_v7);
    if !validate_uuid_v7(key_id) {
        return fail(StatusCode::BAD_REQUEST, "invalid_input");
    }
    if validate_domain_name(&req.name).is_err() {
        return fail(StatusCode::BAD_REQUEST, "invalid_name");
    }
    if let Err(resp) = validate_algorithm(&req.algorithm) {
        return resp;
    }
    if let Err(resp) = validate_comment(req.comment.as_deref()) {
        return resp;
    }
    if let Some(fp) = &req.fingerprint
        && !valid_fingerprint(fp)
    {
        return fail(StatusCode::BAD_REQUEST, "invalid_fingerprint");
    }
    if let Some(kind) = req.key_kind
        && kind.validate_for_usage(req.key_usage, fips_mode()).is_err()
    {
        return fail(StatusCode::BAD_REQUEST, "invalid_key_kind");
    }
    let expires_at = match opt_ts(req.expires_at.as_deref(), "invalid_expires_at") {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let ok = match key_cap_ok(
        &state,
        &caller,
        &vault,
        Some(key_id),
        AccessCapability::Write,
        VaultCapability::Write,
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
            "key.create",
            Some("vault"),
            Some(vault_id),
            "missing_capability",
        )
        .await;
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }

    let mut cache: DekCache = HashMap::new();
    let is_private = req.visibility == KeyVisibility::Private;
    let (private_cipher, seal_id, key_id_dek, outer_key_id) = match vault.encryption_mode {
        EncryptionMode::ServerSealed => {
            if req.private_cipher.is_some()
                || req.seal_id.is_some()
                || req.key_id_dek.is_some()
                || req.outer_key_id.is_some()
            {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
            if is_private {
                let priv_bytes: &[u8] = match req.private_key.as_ref() {
                    Some(p) if !p.as_secret().is_empty() => p.as_secret().expose(),
                    _ => return fail(StatusCode::BAD_REQUEST, "invalid_input"),
                };
                let body = match build_private_key_body(
                    req.key_usage,
                    &req.algorithm,
                    priv_bytes,
                    req.comment.as_deref().unwrap_or(""),
                ) {
                    Ok(b) => b,
                    Err(resp) => return resp,
                };
                match seal_key_ss(&state, &caller, &vault, &kek, &mut cache, key_id, body).await {
                    Ok((cipher, seal, kid)) => (Some(cipher), Some(seal), Some(kid), None),
                    Err(resp) => return resp,
                }
            } else {
                if req.private_key.is_some() {
                    return fail(StatusCode::BAD_REQUEST, "invalid_input");
                }
                (None, None, None, None)
            }
        }
        EncryptionMode::ClientE2eeDouble => {
            if req.private_key.is_some() {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
            if is_private {
                let (Some(cipher), Some(seal), Some(kid)) =
                    (req.private_cipher.as_ref(), req.seal_id, req.key_id_dek)
                else {
                    return fail(StatusCode::BAD_REQUEST, "invalid_input");
                };
                if kid != vault.current_inner_key_id {
                    return fail(StatusCode::BAD_REQUEST, "invalid_input");
                }
                match wrap_key_e2ee(
                    &state, &caller, &vault, &kek, &mut cache, key_id, seal, kid, &cipher.0,
                )
                .await
                {
                    Ok((wrapped, outer)) => (Some(wrapped), Some(seal), Some(kid), Some(outer)),
                    Err(resp) => return resp,
                }
            } else {
                if req.private_cipher.is_some()
                    || req.seal_id.is_some()
                    || req.key_id_dek.is_some()
                    || req.outer_key_id.is_some()
                {
                    return fail(StatusCode::BAD_REQUEST, "invalid_input");
                }
                (None, None, None, None)
            }
        }
    };

    let fingerprint = req.fingerprint.clone().unwrap_or_else(|| {
        if let Some(pub_blob) = req.public_blob.as_ref() {
            sha256_hex(&pub_blob.0)
        } else {
            "0".repeat(64)
        }
    });
    let key = VaultKey {
        vault_id,
        id: key_id,
        name: req.name.clone(),
        description: req.description.clone(),
        key_usage: req.key_usage,
        key_kind: req.key_kind,
        visibility: req.visibility,
        algorithm: req.algorithm.clone(),
        fingerprint,
        public_blob: req.public_blob.as_ref().map(|b| b.0.clone()),
        comment: req.comment.clone(),
        private_cipher,
        seal_id,
        key_id_dek,
        outer_key_id,
        revoked_at: None,
        disabled: req.disabled,
        expires_at,
        deleted_at: None,
        created_at: now,
        updated_at: now,
        row_version: 1,
    };
    if key.validate().is_err() {
        return fail(StatusCode::BAD_REQUEST, "invalid_input");
    }
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "key.create",
        Some("key"),
        Some(key_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    if let Err(err) = state
        .vault_store
        .create_key(caller.scope_id, &key, Some(audit))
        .await
    {
        return map_store_error(err);
    }
    match key_summary(&key.meta()) {
        Ok(dto) => (StatusCode::CREATED, Json(dto)).into_response(),
        Err(resp) => resp,
    }
}

pub(super) async fn get_key_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((vault_id, key_id)): Path<(Id, Id)>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let meta = match state
        .vault_store
        .get_key_meta(caller.scope_id, vault_id, key_id)
        .await
    {
        Ok(m) => m,
        Err(StoreError::NotFound) => return not_found(),
        Err(err) => return map_store_error(err),
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let ok = match key_cap_ok(
        &state,
        &caller,
        &vault,
        Some(key_id),
        AccessCapability::ReadMetadata,
        VaultCapability::ReadMetadata,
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
            "key.get",
            Some("key"),
            Some(key_id),
            "missing_capability",
        )
        .await;
        return not_found();
    }
    match key_summary(&meta) {
        Ok(dto) => Json(dto).into_response(),
        Err(resp) => resp,
    }
}

#[allow(clippy::too_many_lines)]
pub(super) async fn update_key_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    headers: HeaderMap,
    Path((vault_id, key_id)): Path<(Id, Id)>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    let (_kek_id, kek) = match state.require_unlocked_kek().await {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let req: UpdateKeyDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let existing_meta = match state
        .vault_store
        .get_key_meta(caller.scope_id, vault_id, key_id)
        .await
    {
        Ok(m) => m,
        Err(StoreError::NotFound) => return not_found(),
        Err(err) => return map_store_error(err),
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let ok = match key_cap_ok(
        &state,
        &caller,
        &vault,
        Some(key_id),
        AccessCapability::Write,
        VaultCapability::Write,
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
            "key.update",
            Some("key"),
            Some(key_id),
            "missing_capability",
        )
        .await;
        return not_found();
    }
    // Revoked check AFTER authorization: unauthorized callers already
    // received a uniform 404 above, so this 410 leaks nothing to them.
    if existing_meta.revoked_at.is_some() {
        return fail(StatusCode::GONE, "key_revoked");
    }
    let expected = match resolve_if_match_row_version(
        &headers,
        Some(req.expected_row_version),
        existing_meta.row_version,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    // Load full row for body handling (meta alone lacks cipher cells).
    let existing = match state
        .vault_store
        .get_key(caller.scope_id, vault_id, key_id)
        .await
    {
        Ok(k) => k,
        Err(StoreError::Revoked) => return fail(StatusCode::GONE, "key_revoked"),
        Err(StoreError::NotFound) => return not_found(),
        Err(err) => return map_store_error(err),
    };
    let mut updated = existing.clone();
    if let Some(name) = &req.name {
        if validate_domain_name(name).is_err() {
            return fail(StatusCode::BAD_REQUEST, "invalid_name");
        }
        updated.name = name.clone();
    }
    if req.description.is_some() {
        updated.description = req.description.clone();
    }
    if let Some(u) = req.key_usage {
        updated.key_usage = u;
    }
    if req.key_kind.is_some() {
        updated.key_kind = req.key_kind;
    }
    if let Some(v) = req.visibility {
        updated.visibility = v;
    }
    if let Some(a) = &req.algorithm {
        if let Err(resp) = validate_algorithm(a) {
            return resp;
        }
        updated.algorithm = a.clone();
    }
    if let Some(fp) = &req.fingerprint {
        if !valid_fingerprint(fp) {
            return fail(StatusCode::BAD_REQUEST, "invalid_fingerprint");
        }
        updated.fingerprint = fp.clone();
    }
    if req.public_blob.is_some() {
        updated.public_blob = req.public_blob.as_ref().map(|b| b.0.clone());
    }
    if req.comment.is_some() {
        if let Err(resp) = validate_comment(req.comment.as_deref()) {
            return resp;
        }
        updated.comment = req.comment.clone();
    }
    if let Some(d) = req.disabled {
        updated.disabled = d;
    }
    if let Some(exp) = &req.expires_at {
        match parse_ts(exp, "invalid_expires_at") {
            Ok(t) => updated.expires_at = Some(t),
            Err(resp) => return resp,
        }
    }
    if let Some(kind) = updated.key_kind
        && kind
            .validate_for_usage(updated.key_usage, fips_mode())
            .is_err()
    {
        return fail(StatusCode::BAD_REQUEST, "invalid_key_kind");
    }

    let mut cache: DekCache = HashMap::new();
    match vault.encryption_mode {
        EncryptionMode::ServerSealed => {
            if req.private_cipher.is_some()
                || req.seal_id.is_some()
                || req.key_id_dek.is_some()
                || req.outer_key_id.is_some()
            {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
            if updated.visibility == KeyVisibility::Public {
                if req.private_key.is_some() {
                    return fail(StatusCode::BAD_REQUEST, "invalid_input");
                }
                updated.private_cipher = None;
                updated.seal_id = None;
                updated.key_id_dek = None;
                updated.outer_key_id = None;
            } else if let Some(priv_key) = req.private_key.as_ref() {
                let priv_bytes: &[u8] = priv_key.as_secret().expose();
                if priv_bytes.is_empty() {
                    return fail(StatusCode::BAD_REQUEST, "invalid_input");
                }
                let body = match build_private_key_body(
                    updated.key_usage,
                    &updated.algorithm,
                    priv_bytes,
                    updated.comment.as_deref().unwrap_or(""),
                ) {
                    Ok(b) => b,
                    Err(resp) => return resp,
                };
                match seal_key_ss(&state, &caller, &vault, &kek, &mut cache, key_id, body).await {
                    Ok((cipher, seal, kid)) => {
                        updated.private_cipher = Some(cipher);
                        updated.seal_id = Some(seal);
                        updated.key_id_dek = Some(kid);
                        updated.outer_key_id = None;
                    }
                    Err(resp) => return resp,
                }
            } else if existing.visibility == KeyVisibility::Public {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            } else if let (Some(cipher), Some(seal), Some(kid)) = (
                existing.private_cipher.clone(),
                existing.seal_id,
                existing.key_id_dek,
            ) {
                // Re-seal the decoded body with any algorithm/comment changes.
                let mut body = match decrypt_key_body(
                    &state,
                    &caller,
                    &vault,
                    &kek,
                    &mut cache,
                    kid,
                    seal,
                    existing.outer_key_id,
                    key_id,
                    &cipher,
                )
                .await
                {
                    Ok(b) => b,
                    Err(resp) => return resp,
                };
                body.algorithm = updated.algorithm.clone();
                body.key_usage = updated.key_usage;
                body.visibility = updated.visibility;
                if let KeyBodyFormat::Unified(u) = &mut body.format
                    && let Some(c) = &updated.comment
                {
                    c.clone_into(&mut u.comment);
                }
                match seal_key_ss(&state, &caller, &vault, &kek, &mut cache, key_id, body).await {
                    Ok((cipher2, seal2, kid2)) => {
                        updated.private_cipher = Some(cipher2);
                        updated.seal_id = Some(seal2);
                        updated.key_id_dek = Some(kid2);
                        updated.outer_key_id = None;
                    }
                    Err(resp) => return resp,
                }
            }
        }
        EncryptionMode::ClientE2eeDouble => {
            if req.private_key.is_some() {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
            if updated.visibility == KeyVisibility::Public {
                if req.private_cipher.is_some() {
                    return fail(StatusCode::BAD_REQUEST, "invalid_input");
                }
                updated.private_cipher = None;
                updated.seal_id = None;
                updated.key_id_dek = None;
                updated.outer_key_id = None;
            } else if req.private_cipher.is_some()
                || req.seal_id.is_some()
                || req.key_id_dek.is_some()
            {
                let (Some(cipher), Some(seal), Some(kid)) =
                    (req.private_cipher.as_ref(), req.seal_id, req.key_id_dek)
                else {
                    return fail(StatusCode::BAD_REQUEST, "invalid_input");
                };
                if kid != vault.current_inner_key_id {
                    return fail(StatusCode::BAD_REQUEST, "invalid_input");
                }
                match wrap_key_e2ee(
                    &state, &caller, &vault, &kek, &mut cache, key_id, seal, kid, &cipher.0,
                )
                .await
                {
                    Ok((wrapped, outer)) => {
                        updated.private_cipher = Some(wrapped);
                        updated.seal_id = Some(seal);
                        updated.key_id_dek = Some(kid);
                        updated.outer_key_id = Some(outer);
                    }
                    Err(resp) => return resp,
                }
            } else if existing.visibility == KeyVisibility::Public {
                return fail(StatusCode::BAD_REQUEST, "invalid_input");
            }
        }
    }
    updated.updated_at = now;
    updated.row_version = expected + 1;
    if updated.validate().is_err() {
        return fail(StatusCode::BAD_REQUEST, "invalid_input");
    }
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "key.update",
        Some("key"),
        Some(key_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    if let Err(err) = state
        .vault_store
        .update_key(caller.scope_id, &updated, expected, Some(audit))
        .await
    {
        return map_store_error(err);
    }
    match key_summary(&updated.meta()) {
        Ok(dto) => Json(dto).into_response(),
        Err(resp) => resp,
    }
}

pub(super) async fn delete_key_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    headers: HeaderMap,
    Path((vault_id, key_id)): Path<(Id, Id)>,
    RawQuery(raw_query): RawQuery,
    body: Bytes,
) -> Response {
    if !caller.has_scope("vault:write") && !caller.has_scope("vault:delete") {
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
    let meta = match state
        .vault_store
        .get_key_meta(caller.scope_id, vault_id, key_id)
        .await
    {
        Ok(m) => m,
        Err(StoreError::NotFound) => return not_found(),
        Err(err) => return map_store_error(err),
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let mut allowed = false;
    for (cap, vc) in [
        (AccessCapability::Write, VaultCapability::Write),
        (AccessCapability::Delete, VaultCapability::Write),
    ] {
        if key_cap_ok(&state, &caller, &vault, Some(key_id), cap, vc, now)
            .await
            .unwrap_or(false)
        {
            allowed = true;
            break;
        }
    }
    if !allowed {
        let _ = record_denied_audit(
            &state,
            &caller,
            Some(vault_id),
            "key.delete",
            Some("key"),
            Some(key_id),
            "missing_capability",
        )
        .await;
        return not_found();
    }
    let expected = match resolve_expected_row_version(&headers, query_ver, &body, meta.row_version)
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "key.delete",
        Some("key"),
        Some(key_id),
        AuditOutcome::Ok,
        if purge { Some("purge") } else { Some("trash") },
        now,
    );
    let result = if purge {
        state
            .vault_store
            .purge_key(
                caller.scope_id,
                vault_id,
                key_id,
                expected,
                now,
                Some(audit),
            )
            .await
    } else {
        state
            .vault_store
            .trash_key(
                caller.scope_id,
                vault_id,
                key_id,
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

#[allow(clippy::too_many_lines)]
pub(super) async fn reveal_key_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((vault_id, key_id)): Path<(Id, Id)>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:reveal") {
        return resp;
    }
    let (_kek_id, kek) = match state.require_unlocked_kek().await {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let meta = match state
        .vault_store
        .get_key_meta(caller.scope_id, vault_id, key_id)
        .await
    {
        Ok(m) => m,
        Err(StoreError::NotFound) => return not_found(),
        Err(err) => return map_store_error(err),
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let ok = match key_cap_ok(
        &state,
        &caller,
        &vault,
        Some(key_id),
        AccessCapability::RevealField,
        VaultCapability::RevealField,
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
            "key.reveal",
            Some("key"),
            Some(key_id),
            "missing_capability",
        )
        .await;
        return not_found();
    }
    if meta.revoked_at.is_some() {
        return fail(StatusCode::GONE, "key_revoked");
    }
    if meta.visibility != KeyVisibility::Private {
        return fail(StatusCode::BAD_REQUEST, "invalid_input");
    }
    let full = match state
        .vault_store
        .get_key(caller.scope_id, vault_id, key_id)
        .await
    {
        Ok(k) => k,
        Err(StoreError::Revoked) => return fail(StatusCode::GONE, "key_revoked"),
        Err(StoreError::NotFound) => return not_found(),
        Err(err) => return map_store_error(err),
    };
    let (Some(cipher), Some(seal), Some(kid)) =
        (full.private_cipher.clone(), full.seal_id, full.key_id_dek)
    else {
        return fail(StatusCode::BAD_REQUEST, "invalid_input");
    };
    let mut cache: DekCache = HashMap::new();
    let summary = match key_summary(&full.meta()) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let dto = match vault.encryption_mode {
        EncryptionMode::ServerSealed => {
            let body = match decrypt_key_body(
                &state,
                &caller,
                &vault,
                &kek,
                &mut cache,
                kid,
                seal,
                full.outer_key_id,
                key_id,
                &cipher,
            )
            .await
            {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            let private_bytes: Zeroizing<Vec<u8>> = Zeroizing::new(match &body.format {
                KeyBodyFormat::GenericRaw(bytes) => bytes.expose().to_vec(),
                KeyBodyFormat::Unified(u) => {
                    let Some(priv_bytes) = u.private_key.as_ref() else {
                        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                    };
                    if body.key_usage == KeyUsage::Ssh {
                        match vaelguard_seal::encrypt_openssh_private_key(u, None, fips_mode()) {
                            Ok(pem) => pem.as_bytes().to_vec(),
                            Err(_) => match vaelguard_seal::encode_pkcs8_plain_pem(
                                priv_bytes.expose(),
                                fips_mode(),
                            ) {
                                Ok(pem) => pem.as_bytes().to_vec(),
                                Err(_) => priv_bytes.expose().to_vec(),
                            },
                        }
                    } else {
                        priv_bytes.expose().to_vec()
                    }
                }
                KeyBodyFormat::SshParsed { .. } => {
                    return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                }
            });
            KeyDetailDto {
                key: summary.clone(),
                private_key: Some(WireSecretBytes::new(SecretBytes::from_slice(
                    &private_bytes,
                ))),
                private_cipher: None,
                seal_id: Some(seal),
                key_id_dek: Some(kid),
                outer_key_id: full.outer_key_id,
            }
        }
        EncryptionMode::ClientE2eeDouble => {
            let outer_id = match full.outer_key_id {
                Some(o) => o,
                None => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            };
            let dek = match dek_for(
                &state,
                &vault,
                &kek,
                &mut cache,
                SlotLayer::OuterServerDek,
                outer_id,
            )
            .await
            {
                Ok(d) => d,
                Err(resp) => return resp,
            };
            let inner_epoch = match epoch_u32(&state, caller.scope_id, vault.id, kid).await {
                Ok(e) => e,
                Err(resp) => return resp,
            };
            let outer_epoch = match epoch_u32(&state, caller.scope_id, vault.id, outer_id).await {
                Ok(e) => e,
                Err(resp) => return resp,
            };
            let aad = match ContextAad::outer_vault_key(
                caller.scope_id,
                vault.id,
                key_id,
                seal,
                kid,
                inner_epoch,
                outer_id,
                outer_epoch,
            ) {
                Ok(a) => a,
                Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            };
            let inner = match open_outer(&dek, &aad, &cipher) {
                Ok(i) => i,
                Err(resp) => return resp,
            };
            KeyDetailDto {
                key: summary.clone(),
                private_key: None,
                private_cipher: Some(Base64Bytes(inner.expose().to_vec())),
                seal_id: Some(seal),
                key_id_dek: Some(kid),
                outer_key_id: full.outer_key_id,
            }
        }
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "key.reveal",
        Some("key"),
        Some(key_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    if let Err(err) = state.vault_store.append_audit(audit).await {
        return map_store_error(err);
    }
    super::common::secret_reply(StatusCode::OK, &dto, 8192)
}

pub(super) async fn revoke_key_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    headers: HeaderMap,
    Path((vault_id, key_id)): Path<(Id, Id)>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    let vault = match load_vault_live(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let meta = match state
        .vault_store
        .get_key_meta(caller.scope_id, vault_id, key_id)
        .await
    {
        Ok(m) => m,
        Err(StoreError::NotFound) => return not_found(),
        Err(err) => return map_store_error(err),
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let ok = match key_cap_ok(
        &state,
        &caller,
        &vault,
        Some(key_id),
        AccessCapability::Write,
        VaultCapability::Write,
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
            "key.revoke",
            Some("key"),
            Some(key_id),
            "missing_capability",
        )
        .await;
        return not_found();
    }
    let body_expected = match parse_optional_row_version(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let expected = match resolve_if_match_row_version(&headers, body_expected, meta.row_version) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "key.revoke",
        Some("key"),
        Some(key_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .revoke_key(
            caller.scope_id,
            vault_id,
            key_id,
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
