//! Per-secret custom fields (incl. stateful OTP/recovery-code reveal), attachments,
//! and version history for Mark 2 secrets.
#![allow(clippy::manual_let_else)]

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Extension, Path, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use vaelguard_access::AccessCapability;
use vaelguard_core::api::{
    AttachmentMetaDto, Base64Bytes, ListSecretVersionsResponseDto, SecretDetailDto, SecretFieldDto,
    SecretVersionSummaryDto, SyncSeqResponseDto, WireSecretBytes, WireSecretText,
};
use vaelguard_core::{
    AttachmentKey, AuditOutcome, CanonicalSelector, EncryptionMode, FieldKey, FieldStorage,
    FieldTypeHint, Id, MAX_ATTACHMENT_BYTES, MAX_ATTACHMENTS_PER_SECRET, SecretBytes,
    StatefulFieldAdvanceRequest, StoreError, TemplateFieldTarget, Timestamp, VaultAttachment,
    VaultCapability, VaultSecretField, VaultStore, VgSelector, resolve_selector, validate_uuid_v7,
};
use vaelguard_seal::{ContextAad, MAX_ATTACHMENT_ENVELOPE_BYTES, OtpAuthUri, OtpKind};
use zeroize::{Zeroize, Zeroizing};

use crate::pki_ssh_signer::fips_mode;
use crate::vault_auth::CallerContext;
use crate::vault_state::VaultServerState;

use super::authz::load_snapshot;
use super::common::{
    check_if_match, fail, fmt_ts, make_audit_input, map_store_error, not_found, now_micros,
    parse_json_bytes, record_denied_audit, require_scope, resolve_expected_row_version,
    resolve_if_match_row_version, secret_reply,
};
use super::secrets::{
    DekCache, attachment_meta_dto, build_field_row, check_aggregate_fields, check_field_counts,
    current_inner, current_outer, decrypt_field_cell, decrypt_value_cell, deny_response, epoch_u32,
    field_descriptor, group_prefix_map, load_secret_row, load_vault_live, open_attachment_inner,
    open_outer, open_outer_attachment, require_secret_cap, seal_attachment_inner,
    seal_outer_attachment, secret_detail_dto, secret_key_for, template_for,
};

pub(super) fn router() -> Router<VaultServerState> {
    let attachments = Router::new()
        .route(
            "/vaults/{vault_id}/secrets/{secret_id}/attachments",
            get(list_attachments_handler).post(create_attachment_handler),
        )
        .route(
            "/vaults/{vault_id}/secrets/{secret_id}/attachments/{attachment_id}",
            delete(delete_attachment_handler),
        )
        .route(
            "/vaults/{vault_id}/secrets/{secret_id}/attachments/{attachment_id}/download",
            get(download_attachment_handler),
        )
        .layer(DefaultBodyLimit::max(MAX_ATTACHMENT_ENVELOPE_BYTES));
    Router::new()
        .route(
            "/vaults/{vault_id}/secrets/{secret_id}/fields/{field_key}",
            put(put_field_handler).delete(delete_field_handler),
        )
        .route(
            "/vaults/{vault_id}/secrets/{secret_id}/fields/{field_key}/reveal",
            post(reveal_field_handler),
        )
        .route(
            "/vaults/{vault_id}/secrets/{secret_id}/versions",
            get(list_versions_handler),
        )
        .route(
            "/vaults/{vault_id}/secrets/{secret_id}/versions/{row_version}",
            get(get_version_handler),
        )
        .route(
            "/vaults/{vault_id}/secrets/{secret_id}/versions/{row_version}/restore",
            post(restore_version_handler),
        )
        .merge(attachments)
}

// ---------------------------------------------------------------------------
// Shared per-secret loading / authorization
// ---------------------------------------------------------------------------

async fn load_secret_for_field(
    state: &VaultServerState,
    caller: &CallerContext,
    vault_id: Id,
    secret_id: Id,
) -> Result<(vaelguard_core::Vault, vaelguard_core::VaultSecret), Response> {
    let vault = load_vault_live(state, caller, vault_id).await?;
    let secret = load_secret_row(state, caller, vault_id, secret_id).await?;
    Ok((vault, secret))
}

// ---------------------------------------------------------------------------
// Single-field PUT / DELETE
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
pub(super) async fn put_field_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    headers: HeaderMap,
    Path((vault_id, secret_id, raw_key)): Path<(Id, Id, String)>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    let (_kek_id, kek) = match state.require_unlocked_kek().await {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let mut dto: SecretFieldDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let parsed = match FieldKey::parse(&raw_key) {
        Ok(k) => k,
        Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_field_key"),
    };
    let (vault, secret) = match load_secret_for_field(&state, &caller, vault_id, secret_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if secret.deleted_at.is_some() {
        return fail(StatusCode::CONFLICT, "conflict");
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
        AccessCapability::Write,
        VaultCapability::Write,
        None,
        None,
        &snapshot,
        now,
        "secret.field.update",
    )
    .await
    {
        return resp;
    }
    let template = match template_for(&state, &secret.secret_type, secret.template_revision).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let existing_fields = match state
        .vault_store
        .list_secret_fields(caller.scope_id, vault_id, secret_id)
        .await
    {
        Ok(f) => f,
        Err(err) => return map_store_error(err),
    };
    let custom_keys: Vec<FieldKey> = existing_fields
        .iter()
        .map(|f| f.field_key.clone())
        .collect();
    let selector = VgSelector::Field(parsed.clone());
    let canonical = match resolve_selector(&template, Some(&selector), &custom_keys) {
        Ok(c) => c,
        Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_field_key"),
    };
    let stored_key = match &canonical {
        CanonicalSelector::CustomField(key) => key.clone(),
        _ => return fail(StatusCode::BAD_REQUEST, "invalid_field_key"),
    };
    if !dto.name.is_empty() && dto.name != raw_key && dto.name != stored_key.as_str() {
        return fail(StatusCode::BAD_REQUEST, "invalid_field_key");
    }
    dto.name = stored_key.as_str().to_owned();
    let existing_by_key = existing_fields.iter().find(|f| f.field_key == stored_key);
    let expected = match check_if_match(&headers, secret.row_version) {
        Ok(v) => v.unwrap_or(secret.row_version),
        Err(resp) => return resp,
    };
    let mut cache: DekCache = std::collections::HashMap::new();
    let (row, plain_len) = match build_field_row(
        &state,
        &caller,
        &vault,
        &kek,
        &mut cache,
        secret_id,
        &template,
        &dto,
        existing_by_key,
    )
    .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    // Aggregate plaintext check including the other live plain fields.
    let mut total = plain_len;
    for f in &existing_fields {
        if f.field_key != stored_key
            && let Some(plain) = &f.plain_value
        {
            total += plain.len();
        }
    }
    if let Err(resp) = check_aggregate_fields(total) {
        return resp;
    }
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "secret.field.update",
        Some("secret_field"),
        Some(row.field_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    if let Err(err) = state
        .vault_store
        .put_secret_field(
            caller.scope_id,
            vault_id,
            secret_id,
            &row,
            expected,
            now,
            Some(audit),
        )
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
pub(super) async fn delete_field_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    headers: HeaderMap,
    Path((vault_id, secret_id, raw_key)): Path<(Id, Id, String)>,
    body: Bytes,
) -> Response {
    if !caller.has_scope("vault:write") && !caller.has_scope("vault:delete") {
        return fail(StatusCode::FORBIDDEN, "insufficient_scope");
    }
    let parsed = match FieldKey::parse(&raw_key) {
        Ok(k) => k,
        Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_field_key"),
    };
    let (vault, secret) = match load_secret_for_field(&state, &caller, vault_id, secret_id).await {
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
        "secret.field.delete",
    )
    .await
    {
        return resp;
    }
    let template = match template_for(&state, &secret.secret_type, secret.template_revision).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let existing_fields = match state
        .vault_store
        .list_secret_fields(caller.scope_id, vault_id, secret_id)
        .await
    {
        Ok(f) => f,
        Err(err) => return map_store_error(err),
    };
    let custom_keys: Vec<FieldKey> = existing_fields
        .iter()
        .map(|f| f.field_key.clone())
        .collect();
    let selector = VgSelector::Field(parsed);
    let canonical = match resolve_selector(&template, Some(&selector), &custom_keys) {
        Ok(c) => c,
        Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_field_key"),
    };
    let stored_key = match &canonical {
        CanonicalSelector::CustomField(key) => key.clone(),
        _ => return fail(StatusCode::BAD_REQUEST, "invalid_field_key"),
    };
    let Some(existing) = existing_fields.iter().find(|f| f.field_key == stored_key) else {
        return not_found();
    };
    let field_id = existing.field_id;
    let body_expected = match super::common::parse_optional_row_version(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let expected = match resolve_if_match_row_version(&headers, body_expected, secret.row_version) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "secret.field.delete",
        Some("secret_field"),
        Some(field_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .delete_secret_field(
            caller.scope_id,
            vault_id,
            secret_id,
            field_id,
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

// ---------------------------------------------------------------------------
// Field reveal (incl. stateful OTP / recovery codes)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
pub(super) struct RevealFieldBody {
    #[serde(default)]
    consume: bool,
    #[serde(default)]
    code: Option<String>,
}

#[derive(Serialize)]
struct FieldRevealTextDto {
    field_key: String,
    type_hint: String,
    value: WireSecretText,
}

#[derive(Serialize)]
struct FieldRevealBytesDto {
    field_key: String,
    type_hint: String,
    value: WireSecretBytes,
}

#[derive(Serialize)]
struct TotpRevealDto {
    field_key: String,
    type_hint: &'static str,
    code: WireSecretText,
    remaining_secs: u16,
    period: u16,
}

#[derive(Serialize)]
struct HotpRevealDto {
    field_key: String,
    type_hint: &'static str,
    code: WireSecretText,
    counter: u64,
}

#[derive(Serialize)]
struct RecoveryRevealDto {
    field_key: String,
    type_hint: &'static str,
    code: WireSecretText,
    remaining: u64,
}

fn base32_decode(input: &str) -> Result<Vec<u8>, Response> {
    fn value_of(b: u8) -> Result<u32, Response> {
        match b {
            b'A'..=b'Z' => Ok(u32::from(b - b'A')),
            b'a'..=b'z' => Ok(u32::from(b - b'a')),
            b'2'..=b'7' => Ok(u32::from(b - b'2') + 26),
            _ => Err(fail(StatusCode::BAD_REQUEST, "invalid_otp_secret")),
        }
    }
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let trimmed = match cleaned.iter().position(|b| *b == b'=') {
        Some(pos) => &cleaned[..pos],
        None => &cleaned[..],
    };
    let mut out = Vec::with_capacity(trimmed.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in trimmed {
        acc = (acc << 5) | value_of(b)?;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xFF).unwrap_or(0));
        }
    }
    if out.is_empty() || out.len() > 128 {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_otp_secret"));
    }
    Ok(out)
}

fn bump_hotp_counter(uri: &str, new_counter: u64) -> Result<String, Response> {
    let Some(qpos) = uri.find('?') else {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_otp_uri"));
    };
    let (head, query) = uri.split_at(qpos + 1);
    let mut parts: Vec<String> = Vec::new();
    let mut replaced = false;
    for pair in query.split('&') {
        if let Some((k, _v)) = pair.split_once('=')
            && k == "counter"
        {
            parts.push(format!("counter={new_counter}"));
            replaced = true;
        } else {
            parts.push(pair.to_owned());
        }
    }
    if !replaced {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_otp_uri"));
    }
    Ok(format!("{head}{}", parts.join("&")))
}

fn parse_recovery_codes(text: &str) -> Result<(Vec<String>, bool), Response> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok((Vec::new(), false));
    }
    if trimmed.starts_with('[') {
        let parsed: Vec<String> = serde_json::from_str(trimmed)
            .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_recovery_codes"))?;
        return Ok((parsed, true));
    }
    let codes: Vec<String> = trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    Ok((codes, false))
}

#[allow(clippy::too_many_lines)]
pub(super) async fn reveal_field_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    headers: HeaderMap,
    Path((vault_id, secret_id, raw_key)): Path<(Id, Id, String)>,
    body: Bytes,
) -> Response {
    let parsed = match FieldKey::parse(&raw_key) {
        Ok(k) => k,
        Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_field_key"),
    };
    let (_kek_id, kek) = match state.require_unlocked_kek().await {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let reveal_body: RevealFieldBody = if body.is_empty() {
        RevealFieldBody::default()
    } else {
        match parse_json_bytes(&body) {
            Ok(r) => r,
            Err(resp) => return resp,
        }
    };
    let (vault, secret) = match load_secret_for_field(&state, &caller, vault_id, secret_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if secret.deleted_at.is_some() {
        return not_found();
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
    let template = match template_for(&state, &secret.secret_type, secret.template_revision).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let existing_fields = match state
        .vault_store
        .list_secret_fields(caller.scope_id, vault_id, secret_id)
        .await
    {
        Ok(f) => f,
        Err(err) => return map_store_error(err),
    };
    let custom_keys: Vec<FieldKey> = existing_fields
        .iter()
        .map(|f| f.field_key.clone())
        .collect();
    let selector = VgSelector::Field(parsed);
    let canonical = match resolve_selector(&template, Some(&selector), &custom_keys) {
        Ok(c) => c,
        Err(_) => return not_found(),
    };

    // Determine stored field (for custom targets) and plain/sealed classification.
    let stored: Option<&VaultSecretField> = match &canonical {
        CanonicalSelector::CustomField(key) => {
            match existing_fields.iter().find(|f| &f.field_key == key) {
                Some(f) => Some(f),
                None => return not_found(),
            }
        }
        _ => None,
    };
    let is_sealed_target = match &canonical {
        CanonicalSelector::Username | CanonicalSelector::Url => false,
        CanonicalSelector::CustomField(_) => {
            stored.is_some_and(|f| f.storage == FieldStorage::Sealed)
        }
        CanonicalSelector::Value | CanonicalSelector::Notes | CanonicalSelector::Attachment(_) => {
            true
        }
    };
    if matches!(canonical, CanonicalSelector::Attachment(_)) {
        return not_found();
    }

    // Scope + capability authorization per target class.
    if is_sealed_target {
        if let Err(resp) = require_scope(&caller, "vault:reveal") {
            return resp;
        }
        if let Err(resp) = require_secret_cap(
            &state,
            &caller,
            &vault,
            &secret,
            secret_key_for(&secret, &prefixes),
            &tags,
            AccessCapability::RevealField,
            VaultCapability::RevealField,
            Some(canonical.clone()),
            stored.map(|f| f.field_id),
            &snapshot,
            now,
            "secret.field.reveal",
        )
        .await
        {
            return resp;
        }
    } else if let Err(resp) = require_secret_cap(
        &state,
        &caller,
        &vault,
        &secret,
        secret_key_for(&secret, &prefixes),
        &tags,
        AccessCapability::ReadMetadata,
        VaultCapability::ReadMetadata,
        Some(canonical.clone()),
        stored.map(|f| f.field_id),
        &snapshot,
        now,
        "secret.field.reveal",
    )
    .await
    {
        return resp;
    }

    // Disabled check AFTER authorization: unauthorized callers already
    // received a uniform 404 above, so this 403 leaks nothing to them.
    if secret.disabled {
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }

    let mut cache: DekCache = std::collections::HashMap::new();
    let unix_secs: u64 = u64::try_from(now.unix_timestamp()).unwrap_or(0);

    // Stateful consumption for custom fields.
    if reveal_body.consume
        && let Some(field) = stored
        && matches!(
            field.type_hint,
            FieldTypeHint::Totp | FieldTypeHint::Hotp | FieldTypeHint::RecoveryCodes
        )
    {
        if vault.encryption_mode != EncryptionMode::ServerSealed {
            return fail(StatusCode::BAD_REQUEST, "stateful_requires_server_sealed");
        }
        if field.storage != FieldStorage::Sealed {
            return fail(StatusCode::BAD_REQUEST, "invalid_input");
        }
        let (Some(cipher), Some(fseal), Some(fkey)) =
            (&field.sealed_value, field.seal_id, field.key_id)
        else {
            return not_found();
        };
        let plain_bytes = match decrypt_field_cell(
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
        let plain_text = match String::from_utf8(plain_bytes.expose().to_vec()) {
            Ok(s) => Zeroizing::new(s),
            Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_field_value"),
        };
        let expected = match check_if_match(&headers, secret.row_version) {
            Ok(v) => v.unwrap_or(secret.row_version),
            Err(resp) => return resp,
        };

        match field.type_hint {
            FieldTypeHint::Totp => {
                let (alg, secret_bytes, digits, period) = if plain_text.starts_with("otpauth://") {
                    let uri = match OtpAuthUri::parse(&plain_text) {
                        Ok(u) => u,
                        Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_otp_uri"),
                    };
                    if uri.kind != OtpKind::Totp {
                        return fail(StatusCode::BAD_REQUEST, "invalid_otp_uri");
                    }
                    (
                        uri.alg,
                        uri.secret,
                        uri.digits,
                        uri.period_secs.unwrap_or(30),
                    )
                } else {
                    let raw_secret = match base32_decode(&plain_text) {
                        Ok(b) => SecretBytes::from_slice(&b),
                        Err(resp) => return resp,
                    };
                    (vaelguard_seal::OtpAlgorithm::Sha1, raw_secret, 6, 30)
                };
                let code = match vaelguard_seal::compute_totp_fips(
                    alg,
                    &secret_bytes,
                    unix_secs,
                    period,
                    digits,
                    fips_mode(),
                ) {
                    Ok(c) => c,
                    Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_otp_secret"),
                };
                let dto = TotpRevealDto {
                    field_key: raw_key.clone(),
                    type_hint: "totp",
                    code: WireSecretText::new(code.code.clone()),
                    remaining_secs: code.remaining_secs,
                    period: code.period_secs,
                };
                return secret_reply(StatusCode::OK, &dto, 512);
            }
            FieldTypeHint::Hotp => {
                let uri = match OtpAuthUri::parse(&plain_text) {
                    Ok(u) => u,
                    Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_otp_uri"),
                };
                if uri.kind != OtpKind::Hotp {
                    return fail(StatusCode::BAD_REQUEST, "invalid_otp_uri");
                }
                let counter = match uri.counter {
                    Some(c) => c,
                    None => return fail(StatusCode::BAD_REQUEST, "invalid_otp_uri"),
                };
                let code_text = match vaelguard_seal::compute_hotp_fips(
                    uri.alg,
                    &uri.secret,
                    counter,
                    uri.digits,
                    fips_mode(),
                ) {
                    Ok(c) => c,
                    Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_otp_secret"),
                };
                let new_counter = match counter.checked_add(1) {
                    Some(c) => c,
                    None => return fail(StatusCode::BAD_REQUEST, "invalid_otp_uri"),
                };
                let new_uri = match bump_hotp_counter(&plain_text, new_counter) {
                    Ok(u) => u,
                    Err(resp) => return resp,
                };
                // Re-seal and CAS-commit BEFORE releasing the code.
                let (kid, epoch, dek) =
                    match current_inner(&state, caller.scope_id, &vault, &kek, &mut cache).await {
                        Ok(v) => v,
                        Err(resp) => return resp,
                    };
                let seal_id = Id::now_v7();
                let encoded = match vaelguard_core::Vgpm2Codec::encode(
                    &vaelguard_core::Vgpm2Payload::Field(vaelguard_core::SecretText::new(&new_uri)),
                ) {
                    Ok(e) => e,
                    Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_field_value"),
                };
                let aad = match ContextAad::secret_field(
                    caller.scope_id,
                    vault_id,
                    secret_id,
                    field.field_id,
                    seal_id,
                    kid,
                    epoch,
                ) {
                    Ok(a) => a,
                    Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
                };
                let cipher =
                    match super::secrets::seal_inner(&dek, kid, epoch, &aad, encoded.expose()) {
                        Ok(c) => c,
                        Err(resp) => return resp,
                    };
                let audit = make_audit_input(
                    &caller,
                    Some(vault_id),
                    "secret.field.reveal",
                    Some("secret_field"),
                    Some(field.field_id),
                    AuditOutcome::Ok,
                    Some("hotp_consume"),
                    now,
                );
                if let Err(err) = state
                    .vault_store
                    .cas_update_stateful_field(StatefulFieldAdvanceRequest {
                        scope_id: caller.scope_id,
                        vault_id,
                        secret_id,
                        field_id: field.field_id,
                        plain_value: None,
                        plain_digest: None,
                        sealed_value: Some(cipher),
                        seal_id: Some(seal_id),
                        key_id: Some(kid),
                        outer_key_id: None,
                        expected_row_version: expected,
                        now,
                        audit: Some(audit),
                    })
                    .await
                {
                    return map_store_error(err);
                }
                let dto = HotpRevealDto {
                    field_key: raw_key.clone(),
                    type_hint: "hotp",
                    code: WireSecretText::new(code_text),
                    counter,
                };
                return secret_reply(StatusCode::OK, &dto, 512);
            }
            FieldTypeHint::RecoveryCodes => {
                let (codes, was_json) = match parse_recovery_codes(&plain_text) {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
                if codes.is_empty() {
                    return fail(StatusCode::BAD_REQUEST, "no_unused_recovery_codes");
                }
                let chosen_idx: usize = if let Some(want) = &reveal_body.code {
                    let want_bytes = want.as_bytes();
                    let mut found: Option<usize> = None;
                    for (i, candidate) in codes.iter().enumerate() {
                        let eq: bool = candidate.as_bytes().ct_eq(want_bytes).into();
                        if eq {
                            found = Some(i);
                            break;
                        }
                    }
                    match found {
                        Some(i) => i,
                        None => return fail(StatusCode::BAD_REQUEST, "recovery_code_not_found"),
                    }
                } else {
                    0
                };
                let chosen = codes[chosen_idx].clone();
                let remaining: Vec<String> = codes
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != chosen_idx)
                    .map(|(_, c)| c.clone())
                    .collect();
                let remaining_count = remaining.len() as u64;
                let new_text = if was_json {
                    match serde_json::to_string(&remaining) {
                        Ok(s) => s,
                        Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
                    }
                } else {
                    remaining.join("\n")
                };
                let (kid, epoch, dek) =
                    match current_inner(&state, caller.scope_id, &vault, &kek, &mut cache).await {
                        Ok(v) => v,
                        Err(resp) => return resp,
                    };
                let seal_id = Id::now_v7();
                let encoded =
                    match vaelguard_core::Vgpm2Codec::encode(&vaelguard_core::Vgpm2Payload::Field(
                        vaelguard_core::SecretText::new(&new_text),
                    )) {
                        Ok(e) => e,
                        Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_field_value"),
                    };
                let aad = match ContextAad::secret_field(
                    caller.scope_id,
                    vault_id,
                    secret_id,
                    field.field_id,
                    seal_id,
                    kid,
                    epoch,
                ) {
                    Ok(a) => a,
                    Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
                };
                let cipher =
                    match super::secrets::seal_inner(&dek, kid, epoch, &aad, encoded.expose()) {
                        Ok(c) => c,
                        Err(resp) => return resp,
                    };
                let audit = make_audit_input(
                    &caller,
                    Some(vault_id),
                    "secret.field.reveal",
                    Some("secret_field"),
                    Some(field.field_id),
                    AuditOutcome::Ok,
                    Some("recovery_consume"),
                    now,
                );
                if let Err(err) = state
                    .vault_store
                    .cas_update_stateful_field(StatefulFieldAdvanceRequest {
                        scope_id: caller.scope_id,
                        vault_id,
                        secret_id,
                        field_id: field.field_id,
                        plain_value: None,
                        plain_digest: None,
                        sealed_value: Some(cipher),
                        seal_id: Some(seal_id),
                        key_id: Some(kid),
                        outer_key_id: None,
                        expected_row_version: expected,
                        now,
                        audit: Some(audit),
                    })
                    .await
                {
                    return map_store_error(err);
                }
                let dto = RecoveryRevealDto {
                    field_key: raw_key.clone(),
                    type_hint: "recovery_codes",
                    code: WireSecretText::from_str_slice(&chosen),
                    remaining: remaining_count,
                };
                return secret_reply(StatusCode::OK, &dto, 512);
            }
            _ => unreachable!("stateful hint checked above"),
        }
    }

    // Generic reveal of the canonical target.
    let hint_str = match &canonical {
        CanonicalSelector::CustomField(_) => {
            stored.map_or_else(|| "text".to_owned(), |f| f.type_hint.as_str().to_owned())
        }
        CanonicalSelector::Value => template
            .fields
            .iter()
            .find(|f| f.target == TemplateFieldTarget::Value)
            .map_or_else(|| "secret".to_owned(), |f| f.type_hint.as_str().to_owned()),
        CanonicalSelector::Username | CanonicalSelector::Attachment(_) => "text".to_owned(),
        CanonicalSelector::Url => "url".to_owned(),
        CanonicalSelector::Notes => "multiline".to_owned(),
    };
    match canonical {
        CanonicalSelector::Value => {
            let bytes = match decrypt_value_cell(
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
            let dto = FieldRevealBytesDto {
                field_key: raw_key,
                type_hint: hint_str,
                value: WireSecretBytes::new(bytes),
            };
            secret_reply(StatusCode::OK, &dto, 4096)
        }
        CanonicalSelector::Username => match &secret.username {
            Some(u) => {
                let dto = FieldRevealTextDto {
                    field_key: raw_key,
                    type_hint: hint_str,
                    value: WireSecretText::from_str_slice(u),
                };
                secret_reply(StatusCode::OK, &dto, 512)
            }
            None => not_found(),
        },
        CanonicalSelector::Url => match &secret.url {
            Some(u) => {
                let dto = FieldRevealTextDto {
                    field_key: raw_key,
                    type_hint: hint_str,
                    value: WireSecretText::from_str_slice(u),
                };
                secret_reply(StatusCode::OK, &dto, 512)
            }
            None => not_found(),
        },
        CanonicalSelector::Notes => {
            let (Some(cipher), Some(nseal), Some(nkey)) = (
                &secret.notes_cipher,
                secret.notes_seal_id,
                secret.notes_key_id,
            ) else {
                return not_found();
            };
            let bytes = match super::secrets::decrypt_notes_cell(
                &state,
                caller.scope_id,
                &vault,
                &kek,
                &mut cache,
                secret_id,
                cipher,
                nseal,
                nkey,
                secret.notes_outer_key_id,
            )
            .await
            {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            let dto = match vault.encryption_mode {
                EncryptionMode::ServerSealed => {
                    let text = match String::from_utf8(bytes.expose().to_vec()) {
                        Ok(s) => s,
                        Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
                    };
                    FieldRevealTextDto {
                        field_key: raw_key,
                        type_hint: hint_str,
                        value: WireSecretText::from_str_slice(&text),
                    }
                }
                EncryptionMode::ClientE2eeDouble => FieldRevealTextDto {
                    field_key: raw_key,
                    type_hint: hint_str,
                    value: WireSecretText::from_str_slice(&B64.encode(bytes.expose())),
                },
            };
            secret_reply(StatusCode::OK, &dto, 4096)
        }
        CanonicalSelector::CustomField(_) => {
            let Some(field) = stored else {
                return not_found();
            };
            if field.storage == FieldStorage::Plain {
                let Some(plain) = &field.plain_value else {
                    return not_found();
                };
                let dto = FieldRevealTextDto {
                    field_key: raw_key,
                    type_hint: hint_str,
                    value: WireSecretText::from_str_slice(plain),
                };
                secret_reply(StatusCode::OK, &dto, 4096)
            } else {
                let (Some(cipher), Some(fseal), Some(fkey)) =
                    (&field.sealed_value, field.seal_id, field.key_id)
                else {
                    return not_found();
                };
                let bytes = match decrypt_field_cell(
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
                        let text = match String::from_utf8(bytes.expose().to_vec()) {
                            Ok(s) => s,
                            Err(_) => {
                                return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                            }
                        };
                        let dto = FieldRevealTextDto {
                            field_key: raw_key,
                            type_hint: hint_str,
                            value: WireSecretText::from_str_slice(&text),
                        };
                        secret_reply(StatusCode::OK, &dto, 4096)
                    }
                    EncryptionMode::ClientE2eeDouble => {
                        let dto = FieldRevealBytesDto {
                            field_key: raw_key,
                            type_hint: hint_str,
                            value: WireSecretBytes::new(bytes),
                        };
                        secret_reply(StatusCode::OK, &dto, 4096)
                    }
                }
            }
        }
        CanonicalSelector::Attachment(_) => not_found(),
    }
}

// ---------------------------------------------------------------------------
// Attachments
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub(super) struct ListAttachmentsResponseDto {
    pub(super) attachments: Vec<AttachmentMetaDto>,
}

fn sanitize_filename(raw: &str) -> Result<String, Response> {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim()
        .to_owned();
    if base.is_empty() || base.len() > 255 || base.chars().any(char::is_control) {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_filename"));
    }
    if base.contains('"') {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_filename"));
    }
    Ok(base)
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

#[allow(clippy::too_many_lines)]
pub(super) async fn list_attachments_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((vault_id, secret_id)): Path<(Id, Id)>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    let (vault, secret) = match load_secret_for_field(&state, &caller, vault_id, secret_id).await {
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
        AccessCapability::ReadMetadata,
        VaultCapability::ReadMetadata,
        None,
        None,
        &snapshot,
        now,
        "secret.attachment.list",
    )
    .await
    {
        return resp;
    }
    match state
        .vault_store
        .list_secret_attachments(caller.scope_id, vault_id, secret_id)
        .await
    {
        Ok(list) => Json(ListAttachmentsResponseDto {
            attachments: list.iter().map(attachment_meta_dto).collect(),
        })
        .into_response(),
        Err(err) => map_store_error(err),
    }
}

#[allow(clippy::too_many_lines, clippy::type_complexity)]
pub(super) async fn create_attachment_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    headers: HeaderMap,
    Path((vault_id, secret_id)): Path<(Id, Id)>,
    request: Request,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    let (_kek_id, kek) = match state.require_unlocked_kek().await {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let content_type = header_str(&headers, "content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    let body_bytes = match axum::body::to_bytes(
        request.into_body(),
        MAX_ATTACHMENT_ENVELOPE_BYTES + (24 * 1024 * 1024),
    )
    .await
    {
        Ok(b) => b,
        Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_attachment_size"),
    };

    // Parse upload envelope: JSON {name, filename, media_type, data(base64), ...}
    // or raw binary with x-attachment-name headers.
    let (name_raw, filename_raw, media_type, plaintext, json_expected, json_sort, json_id): (
        String,
        Option<String>,
        Option<String>,
        Zeroizing<Vec<u8>>,
        Option<u64>,
        Option<i64>,
        Option<Id>,
    ) = if content_type.contains("application/json") {
        let value: serde_json::Value = match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_json"),
        };
        let name = match value.get("name").and_then(|v| v.as_str()) {
            Some(n) => n.to_owned(),
            None => return fail(StatusCode::BAD_REQUEST, "invalid_attachment_name"),
        };
        let filename = value
            .get("filename")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned);
        let media = value
            .get("media_type")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned);
        let data_str = match value.get("data").and_then(|v| v.as_str()) {
            Some(d) => d,
            None => return fail(StatusCode::BAD_REQUEST, "invalid_input"),
        };
        let decoded = match B64.decode(data_str) {
            Ok(b) => b,
            Err(_) => match base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(data_str) {
                Ok(b) => b,
                Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_base64"),
            },
        };
        let expected = value
            .get("expected_row_version")
            .and_then(serde_json::Value::as_u64);
        let sort = value.get("sort_order").and_then(serde_json::Value::as_i64);
        let aid = value
            .get("id")
            .and_then(|v| v.as_str())
            .and_then(|s| Id::parse_str(s).ok())
            .or_else(|| {
                value
                    .get("attachment_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| Id::parse_str(s).ok())
            });
        (
            name,
            filename,
            media,
            Zeroizing::new(decoded),
            expected,
            sort,
            aid,
        )
    } else {
        let name = match header_str(&headers, "x-attachment-name") {
            Some(n) => n.to_owned(),
            None => return fail(StatusCode::BAD_REQUEST, "invalid_attachment_name"),
        };
        let filename = header_str(&headers, "x-attachment-filename").map(ToOwned::to_owned);
        let media = {
            let ct = header_str(&headers, "content-type").unwrap_or("");
            if ct.is_empty() || ct.starts_with("application/octet-stream") {
                None
            } else {
                Some(ct.to_owned())
            }
        };
        let sort =
            header_str(&headers, "x-attachment-sort-order").and_then(|s| s.parse::<i64>().ok());
        (
            name,
            filename,
            media,
            Zeroizing::new(body_bytes.to_vec()),
            None,
            sort,
            None,
        )
    };

    let name_key = match AttachmentKey::parse(&name_raw) {
        Ok(k) => k,
        Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_attachment_name"),
    };
    let filename = match &filename_raw {
        Some(f) => match sanitize_filename(f) {
            Ok(s) => Some(s),
            Err(resp) => return resp,
        },
        None => None,
    };
    let media_type = match &media_type {
        Some(m) => {
            if m.len() > 255 || m.chars().any(char::is_control) {
                return fail(StatusCode::BAD_REQUEST, "invalid_media_type");
            }
            Some(m.clone())
        }
        None => None,
    };
    if plaintext.len() as u64 > MAX_ATTACHMENT_BYTES {
        return fail(StatusCode::BAD_REQUEST, "invalid_attachment_size");
    }

    let (vault, secret) = match load_secret_for_field(&state, &caller, vault_id, secret_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if secret.deleted_at.is_some() {
        return fail(StatusCode::CONFLICT, "conflict");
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
        AccessCapability::Write,
        VaultCapability::Write,
        None,
        None,
        &snapshot,
        now,
        "secret.attachment.create",
    )
    .await
    {
        return resp;
    }
    let expected = match resolve_if_match_row_version(&headers, json_expected, secret.row_version) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let existing = match state
        .vault_store
        .list_secret_attachments(caller.scope_id, vault_id, secret_id)
        .await
    {
        Ok(l) => l,
        Err(err) => return map_store_error(err),
    };
    if existing.len() >= MAX_ATTACHMENTS_PER_SECRET {
        return fail(StatusCode::BAD_REQUEST, "invalid_input");
    }
    if existing.iter().any(|m| m.name == name_key) {
        return fail(StatusCode::CONFLICT, "conflict");
    }

    let attachment_id = json_id.unwrap_or_else(Id::now_v7);
    if !validate_uuid_v7(attachment_id) {
        return fail(StatusCode::BAD_REQUEST, "invalid_input");
    }
    let seal_id = Id::now_v7();
    let mut cache: DekCache = std::collections::HashMap::new();
    let (ciphertext, key_id, outer_key_id) = match vault.encryption_mode {
        EncryptionMode::ServerSealed => {
            let (kid, epoch, dek) =
                match current_inner(&state, caller.scope_id, &vault, &kek, &mut cache).await {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
            let aad = match ContextAad::secret_attachment(
                caller.scope_id,
                vault_id,
                secret_id,
                attachment_id,
                seal_id,
                kid,
                epoch,
            ) {
                Ok(a) => a,
                Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            };
            match seal_attachment_inner(&dek, kid, epoch, &aad, &plaintext) {
                Ok(c) => (c, kid, None),
                Err(resp) => return resp,
            }
        }
        EncryptionMode::ClientE2eeDouble => {
            // Uploaded bytes are treated as the client inner envelope; wrap outer only.
            let (outer_id, outer_epoch, outer_dek) =
                match current_outer(&state, caller.scope_id, &vault, &kek, &mut cache).await {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
            let inner_epoch = match epoch_u32(
                &state,
                caller.scope_id,
                vault.id,
                vault.current_inner_key_id,
            )
            .await
            {
                Ok(e) => e,
                Err(resp) => return resp,
            };
            let aad = match ContextAad::outer_secret_attachment(
                caller.scope_id,
                vault_id,
                secret_id,
                attachment_id,
                seal_id,
                vault.current_inner_key_id,
                inner_epoch,
                outer_id,
                outer_epoch,
            ) {
                Ok(a) => a,
                Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            };
            match seal_outer_attachment(&outer_dek, outer_id, outer_epoch, &aad, &plaintext) {
                Ok(c) => (c, vault.current_inner_key_id, Some(outer_id)),
                Err(resp) => return resp,
            }
        }
    };
    let byte_len = plaintext.len() as u64;
    let attachment = VaultAttachment {
        meta: vaelguard_core::VaultAttachmentMeta {
            vault_id,
            secret_id,
            attachment_id,
            name: name_key,
            filename: filename.clone(),
            media_type: media_type.clone(),
            sort_order: json_sort.unwrap_or(0),
            byte_len,
            seal_id,
        },
        blob: vaelguard_core::VaultAttachmentBlob {
            vault_id,
            secret_id,
            attachment_id,
            seal_id,
            key_id,
            outer_key_id,
            ciphertext,
        },
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "secret.attachment.create",
        Some("attachment"),
        Some(attachment_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    if let Err(err) = state
        .vault_store
        .put_secret_attachment(
            caller.scope_id,
            vault_id,
            &attachment,
            expected,
            Some(audit),
        )
        .await
    {
        return map_store_error(err);
    }
    let dto = AttachmentMetaDto {
        secret_id,
        attachment_id,
        name: attachment.meta.name.as_str().to_owned(),
        filename,
        media_type,
        sort_order: attachment.meta.sort_order,
        byte_len,
        seal_id,
    };
    (StatusCode::CREATED, Json(dto)).into_response()
}

pub(super) async fn delete_attachment_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    headers: HeaderMap,
    Path((vault_id, secret_id, attachment_id)): Path<(Id, Id, Id)>,
    body: Bytes,
) -> Response {
    if !caller.has_scope("vault:write") && !caller.has_scope("vault:delete") {
        return fail(StatusCode::FORBIDDEN, "insufficient_scope");
    }
    let (vault, secret) = match load_secret_for_field(&state, &caller, vault_id, secret_id).await {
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
        "secret.attachment.delete",
    )
    .await
    {
        return resp;
    }
    let body_expected = match super::common::parse_optional_row_version(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let expected = match resolve_if_match_row_version(&headers, body_expected, secret.row_version) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "secret.attachment.delete",
        Some("attachment"),
        Some(attachment_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .delete_secret_attachment(
            caller.scope_id,
            vault_id,
            secret_id,
            attachment_id,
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

#[allow(clippy::too_many_lines)]
pub(super) async fn download_attachment_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((vault_id, secret_id, attachment_id)): Path<(Id, Id, Id)>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    let (_kek_id, kek) = match state.require_unlocked_kek().await {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let (vault, secret) = match load_secret_for_field(&state, &caller, vault_id, secret_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let attachment = match state
        .vault_store
        .get_secret_attachment(caller.scope_id, vault_id, secret_id, attachment_id)
        .await
    {
        Ok(a) => a,
        Err(StoreError::NotFound) => return not_found(),
        Err(err) => return map_store_error(err),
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
    let selector = CanonicalSelector::Attachment(attachment.meta.name.clone());
    if let Err(resp) = require_secret_cap(
        &state,
        &caller,
        &vault,
        &secret,
        secret_key_for(&secret, &prefixes),
        &tags,
        AccessCapability::DownloadAttachment,
        VaultCapability::DownloadAttachment,
        Some(selector),
        None,
        &snapshot,
        now,
        "secret.attachment.download",
    )
    .await
    {
        return resp;
    }
    let mut cache: DekCache = std::collections::HashMap::new();
    let plaintext: Zeroizing<Vec<u8>> = match vault.encryption_mode {
        EncryptionMode::ServerSealed => {
            let kid = attachment.blob.key_id;
            let dek = match super::secrets::dek_for(
                &state,
                &vault,
                &kek,
                &mut cache,
                vaelguard_core::SlotLayer::VaultDek,
                kid,
            )
            .await
            {
                Ok(d) => d,
                Err(resp) => return resp,
            };
            let epoch = match epoch_u32(&state, caller.scope_id, vault_id, kid).await {
                Ok(e) => e,
                Err(resp) => return resp,
            };
            let aad = match ContextAad::secret_attachment(
                caller.scope_id,
                vault_id,
                secret_id,
                attachment_id,
                attachment.blob.seal_id,
                kid,
                epoch,
            ) {
                Ok(a) => a,
                Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            };
            match open_attachment_inner(&dek, &aad, &attachment.blob.ciphertext) {
                Ok(pt) => Zeroizing::new(pt.expose().to_vec()),
                Err(resp) => return resp,
            }
        }
        EncryptionMode::ClientE2eeDouble => {
            let outer_id = match attachment.blob.outer_key_id {
                Some(o) => o,
                None => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            };
            let dek = match super::secrets::dek_for(
                &state,
                &vault,
                &kek,
                &mut cache,
                vaelguard_core::SlotLayer::OuterServerDek,
                outer_id,
            )
            .await
            {
                Ok(d) => d,
                Err(resp) => return resp,
            };
            let inner_kid = attachment.blob.key_id;
            let inner_epoch = match epoch_u32(&state, caller.scope_id, vault_id, inner_kid).await {
                Ok(e) => e,
                Err(resp) => return resp,
            };
            let outer_epoch = match epoch_u32(&state, caller.scope_id, vault_id, outer_id).await {
                Ok(e) => e,
                Err(resp) => return resp,
            };
            let aad = match ContextAad::outer_secret_attachment(
                caller.scope_id,
                vault_id,
                secret_id,
                attachment_id,
                attachment.blob.seal_id,
                inner_kid,
                inner_epoch,
                outer_id,
                outer_epoch,
            ) {
                Ok(a) => a,
                Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            };
            match open_outer_attachment(&dek, &aad, &attachment.blob.ciphertext) {
                Ok(pt) => Zeroizing::new(pt.expose().to_vec()),
                Err(resp) => return resp,
            }
        }
    };
    let download_name = match attachment.meta.filename.as_deref() {
        Some(f) => {
            sanitize_filename(f).unwrap_or_else(|_| attachment.meta.name.as_str().to_owned())
        }
        None => attachment.meta.name.as_str().to_owned(),
    };
    let disposition = format!("attachment; filename=\"{download_name}\"");
    let mut response = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_DISPOSITION, disposition)
        .body(axum::body::Body::from(Bytes::from_owner(plaintext)))
        .expect("attachment response");
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/octet-stream"),
    );
    response
}

// ---------------------------------------------------------------------------
// Versions
// ---------------------------------------------------------------------------

fn version_summary_from_meta(
    meta: &vaelguard_core::VaultSecretVersionMeta,
) -> Result<SecretVersionSummaryDto, Response> {
    Ok(SecretVersionSummaryDto {
        secret_id: meta.id,
        row_version: meta.row_version,
        secret_type: meta.secret_type.clone(),
        template_revision: meta.template_revision,
        group_id: meta.group_id,
        leaf_key: meta.leaf_key.as_str().to_owned(),
        disabled: meta.disabled,
        deleted_at: match meta.deleted_at {
            Some(ts) => Some(fmt_ts(ts)?),
            None => None,
        },
        recorded_at: fmt_ts(meta.recorded_at)?,
    })
}

pub(super) async fn list_versions_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((vault_id, secret_id)): Path<(Id, Id)>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    let (vault, secret) = match load_secret_for_field(&state, &caller, vault_id, secret_id).await {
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
        AccessCapability::ReadHistory,
        VaultCapability::ReadHistory,
        None,
        None,
        &snapshot,
        now,
        "secret.version.list",
    )
    .await
    {
        return resp;
    }
    match state
        .vault_store
        .list_secret_version_meta(caller.scope_id, vault_id, secret_id)
        .await
    {
        Ok(metas) => {
            let mut versions = Vec::with_capacity(metas.len());
            for meta in &metas {
                match version_summary_from_meta(meta) {
                    Ok(v) => versions.push(v),
                    Err(resp) => return resp,
                }
            }
            Json(ListSecretVersionsResponseDto { versions }).into_response()
        }
        Err(err) => map_store_error(err),
    }
}

#[derive(Serialize)]
struct SecretVersionDetailDto {
    #[serde(flatten)]
    version: SecretVersionSummaryDto,
    fields: Vec<SecretFieldDto>,
}

#[allow(clippy::too_many_lines)]
pub(super) async fn get_version_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((vault_id, secret_id, row_version)): Path<(Id, Id, u64)>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    let (vault, secret) = match load_secret_for_field(&state, &caller, vault_id, secret_id).await {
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
        AccessCapability::ReadHistory,
        VaultCapability::ReadHistory,
        None,
        None,
        &snapshot,
        now,
        "secret.version.get",
    )
    .await
    {
        return resp;
    }
    let version = match state
        .vault_store
        .get_secret_version(caller.scope_id, vault_id, secret_id, row_version)
        .await
    {
        Ok(v) => v,
        Err(StoreError::NotFound) => return not_found(),
        Err(err) => return map_store_error(err),
    };
    let vfields = match state
        .vault_store
        .list_secret_version_fields(caller.scope_id, vault_id, secret_id, row_version)
        .await
    {
        Ok(f) => f,
        Err(err) => return map_store_error(err),
    };
    let summary = SecretVersionSummaryDto {
        secret_id: version.id,
        row_version: version.row_version,
        secret_type: version.secret_type.clone(),
        template_revision: version.template_revision,
        group_id: version.group_id,
        leaf_key: version.leaf_key.as_str().to_owned(),
        disabled: version.disabled,
        deleted_at: match version.deleted_at {
            Some(ts) => match fmt_ts(ts) {
                Ok(s) => Some(s),
                Err(resp) => return resp,
            },
            None => None,
        },
        recorded_at: match fmt_ts(version.recorded_at) {
            Ok(s) => s,
            Err(resp) => return resp,
        },
    };
    let fields = vfields
        .iter()
        .map(|f| SecretFieldDto {
            field_id: Some(f.field_id),
            name: f.field_key.as_str().to_owned(),
            label: f.label.clone(),
            type_hint: f.type_hint,
            encrypted: f.storage == FieldStorage::Sealed,
            sort_order: f.sort_order,
            value: None,
            sealed_value: None,
            seal_id: f.seal_id,
            key_id: f.key_id,
            outer_key_id: f.outer_key_id,
        })
        .collect();
    Json(SecretVersionDetailDto {
        version: summary,
        fields,
    })
    .into_response()
}

pub(super) async fn restore_version_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    headers: HeaderMap,
    Path((vault_id, secret_id, row_version)): Path<(Id, Id, u64)>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    let (vault, secret) = match load_secret_for_field(&state, &caller, vault_id, secret_id).await {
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
    let tags = match state
        .vault_store
        .list_secret_tags(caller.scope_id, vault_id, secret_id)
        .await
    {
        Ok(t) => t,
        Err(err) => return map_store_error(err),
    };
    for (cap, vault_cap, action) in [
        (
            AccessCapability::ReadHistory,
            VaultCapability::ReadHistory,
            "secret.version.restore",
        ),
        (
            AccessCapability::Write,
            VaultCapability::Write,
            "secret.version.restore",
        ),
    ] {
        if let Err(resp) = require_secret_cap(
            &state,
            &caller,
            &vault,
            &secret,
            secret_key_for(&secret, &prefixes),
            &tags,
            cap,
            vault_cap,
            None,
            None,
            &snapshot,
            now,
            action,
        )
        .await
        {
            return resp;
        }
    }
    let expected = match resolve_expected_row_version(&headers, None, &body, secret.row_version) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "secret.version.restore",
        Some("secret"),
        Some(secret_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .restore_secret_version(
            caller.scope_id,
            vault_id,
            secret_id,
            row_version,
            expected,
            caller.principal_kind,
            Some(caller.user_id),
            now,
            Some(audit),
        )
        .await
    {
        Ok(seq) => Json(SyncSeqResponseDto { sync_seq: seq }).into_response(),
        Err(err) => map_store_error(err),
    }
}
