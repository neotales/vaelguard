//! KDBX import/export interop through the Mark 2 native secret paths.
//!
//! Import maps each `KeePass` entry to a Mark 2 template secret (strict
//! `key=value` tags, `ByKey` addressing with missing-group creation) by
//! reusing the canonical create-secret handler, so sealing, template
//! validation, and SSH public-key derivation match direct API writes exactly.
//! Export decrypts only caller-authorized projection targets
//! (`AccessCapability::RevealField` for sealed cells) into a KDBX bundle.
#![allow(clippy::manual_let_else, clippy::result_large_err)]

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Extension, Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::Deserialize;
use vaelguard_access::AccessCapability;
use vaelguard_core::api::{
    CreateSecretDto, SecretFieldDto, SecretTagDto, WireSecretBytes, WireSecretText,
};
use vaelguard_core::{
    CanonicalSelector, EncryptionMode, FieldKey, FieldStorage, FieldTypeHint, Id, SecretBytes,
    SecretKey, VaultCapability, VaultStore, format_rfc3339_micros,
};
use vaelguard_remote::{
    KdbxBundle, KdbxCredentialsInput, KdbxCustomField, KdbxEntry, KdbxFieldValue, MAX_OBJECT_BYTES,
    SecretBytes as RemoteSecretBytes, SecretText as RemoteSecretText,
};
use zeroize::Zeroizing;

use crate::vault_auth::CallerContext;
use crate::vault_state::VaultServerState;

use super::authz::load_snapshot;
use super::common::{authorize_vault, fail, map_store_error, require_scope};
use super::remote_items::{KdbxUpload, audit, decode_upload};
use super::secrets::{
    create_secret_handler, decrypt_field_cell, decrypt_notes_cell, decrypt_value_cell,
    group_prefix_map, key_string_for, load_vault_live, secret_cap_allowed, secret_key_for,
    template_for,
};

pub(super) fn router() -> Router<VaultServerState> {
    Router::new()
        .route("/kdbx/import", post(import_handler))
        .route("/kdbx/export", post(export_handler))
        .layer(DefaultBodyLimit::max(MAX_OBJECT_BYTES))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ImportRequest {
    vault_id: Id,
    #[serde(flatten)]
    upload: KdbxUpload,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExportRequest {
    vault_id: Id,
    password: WireSecretText,
}

fn unsupported_entry() -> Response {
    fail(StatusCode::UNPROCESSABLE_ENTITY, "unsupported_kdbx_entry")
}

/// Percent-decode each `/`-separated bundle path segment exactly once and
/// parse the result as a Mark 2 [`SecretKey`].
fn decoded_key(path: &str) -> Result<SecretKey, Response> {
    fn hex_nibble(b: u8) -> Result<u8, Response> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            _ => Err(unsupported_entry()),
        }
    }
    let mut segments: Vec<String> = Vec::new();
    for segment in path.split('/') {
        let bytes = segment.as_bytes();
        let mut decoded: Vec<u8> = Vec::with_capacity(bytes.len());
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                let hi = bytes.get(i + 1).ok_or_else(unsupported_entry)?;
                let lo = bytes.get(i + 2).ok_or_else(unsupported_entry)?;
                decoded.push((hex_nibble(*hi)? << 4) | hex_nibble(*lo)?);
                i += 3;
            } else {
                decoded.push(bytes[i]);
                i += 1;
            }
        }
        let text = String::from_utf8(decoded).map_err(|_| unsupported_entry())?;
        segments.push(text);
    }
    SecretKey::parse(&segments.join("/")).map_err(|_| unsupported_entry())
}

/// Normalize a `KeePass` custom-field name to a Mark 2 field key
/// (ASCII-lowercase; `-`/space become `_`) and validate it.
fn normalize_field_key(raw: &str) -> Option<String> {
    let normalized: String = raw
        .chars()
        .map(|c| {
            if c == '-' || c == ' ' {
                '_'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    FieldKey::parse(&normalized)
        .ok()
        .map(|k| k.as_str().to_owned())
}

/// Build import DTOs for every bundle entry BEFORE writing anything, so a
/// shape failure aborts the import instead of silently dropping data.
#[allow(clippy::too_many_lines)]
async fn prepare_import(
    state: &VaultServerState,
    bundle: &KdbxBundle,
) -> Result<Vec<CreateSecretDto>, Response> {
    let mut dtos = Vec::new();
    for meta in bundle.list() {
        let entry = bundle
            .get(&meta.path)
            .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_kdbx"))?;
        if entry.attachments.len() > 1 || entry.otp.is_some() {
            return Err(unsupported_entry());
        }
        let key = decoded_key(&meta.path)?;
        let secret_type = entry.secret_type().as_str().to_owned();
        let template = template_for(state, &secret_type, 1).await?;
        // Strict Mark 2 tags: invalid/overflow conversions abort the import.
        let conversion = entry.mark2_tags();
        if !conversion.is_clean() {
            return Err(unsupported_entry());
        }
        let tags: Vec<SecretTagDto> = conversion
            .tags
            .iter()
            .map(|t| SecretTagDto {
                key: t.key.clone(),
                value: t.value.clone(),
            })
            .collect();
        // Primary value bytes: a single attachment is opaque secret material;
        // anything richer would silently drop fields, so it fails closed.
        let value_bytes: &[u8] = if let Some(attachment) = entry.attachments.first() {
            let notes_empty = entry.notes.as_ref().is_none_or(|n| n.as_str().is_empty());
            let password_empty = entry
                .password
                .as_ref()
                .is_none_or(RemoteSecretBytes::is_empty);
            if !entry.username.is_empty()
                || !entry.url.is_empty()
                || !notes_empty
                || !password_empty
                || !entry.custom_fields.is_empty()
            {
                return Err(unsupported_entry());
            }
            attachment.bytes.expose()
        } else {
            entry.password.as_ref().map_or(&[][..], |p| p.expose())
        };
        let mut fields: Vec<SecretFieldDto> = Vec::with_capacity(entry.custom_fields.len());
        for (index, custom) in entry.custom_fields.iter().enumerate() {
            let Some(norm) = normalize_field_key(&custom.key) else {
                return Err(unsupported_entry());
            };
            if matches!(norm.as_str(), "value" | "username" | "url" | "notes") {
                return Err(unsupported_entry());
            }
            if fields.iter().any(|f| f.name == norm) {
                return Err(unsupported_entry());
            }
            let Some(text) = custom.value.as_text() else {
                return Err(unsupported_entry());
            };
            let (hint, encrypted) = match template.field(&norm) {
                Some(def) => {
                    if def.target != vaelguard_core::TemplateFieldTarget::Custom {
                        return Err(unsupported_entry());
                    }
                    (def.type_hint, def.storage == FieldStorage::Sealed)
                }
                None if custom.protected => (FieldTypeHint::Secret, true),
                None => (FieldTypeHint::Text, false),
            };
            fields.push(SecretFieldDto {
                field_id: None,
                name: norm,
                label: None,
                type_hint: hint,
                encrypted,
                sort_order: i64::try_from(index).unwrap_or(0),
                value: Some(WireSecretText::from_str_slice(text)),
                sealed_value: None,
                seal_id: None,
                key_id: None,
                outer_key_id: None,
            });
        }
        let expires_at = match entry.expires_unix {
            None => None,
            Some(secs) => {
                let ts = time::OffsetDateTime::from_unix_timestamp(secs)
                    .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_kdbx"))?;
                Some(format_rfc3339_micros(ts).map_err(map_store_error)?)
            }
        };
        let notes = entry
            .notes
            .as_ref()
            .filter(|n| !n.as_str().is_empty())
            .map(|n| WireSecretText::from_str_slice(n.as_str()));
        dtos.push(CreateSecretDto {
            id: Some(Id::now_v7()),
            leaf_key: None,
            group_id: None,
            key: Some(key.as_str().to_owned()),
            create_missing_groups: true,
            secret_type,
            template_revision: 1,
            url: if entry.url.is_empty() {
                None
            } else {
                Some(entry.url.clone())
            },
            username: if entry.username.is_empty() {
                None
            } else {
                Some(entry.username.clone())
            },
            value: Some(WireSecretBytes::new(SecretBytes::from_slice(value_bytes))),
            notes,
            fields,
            tags,
            expires_at,
            ..Default::default()
        });
    }
    Ok(dtos)
}

/// Import KDBX entries with partial-commit semantics: all entries are
/// shape-validated up front (`prepare_import`), then created one-by-one via
/// the canonical secret-create handler. If creation of an entry fails, the
/// handler returns that error immediately and entries already created stay
/// committed (no rollback); re-running the import may then conflict on the
/// already-imported keys.
#[allow(clippy::too_many_lines)]
pub(super) async fn import_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Json(body): Json<ImportRequest>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    if let Err(resp) = state.require_unlocked_kek().await {
        return resp;
    }
    let vault = match load_vault_live(&state, &caller, body.vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if vault.encryption_mode != EncryptionMode::ServerSealed {
        return fail(StatusCode::UNPROCESSABLE_ENTITY, "server_sealed_required");
    }
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        None,
        None,
        VaultCapability::Write,
        "kdbx.import",
    )
    .await
    {
        return resp;
    }
    let (data, credentials) = match decode_upload(body.upload) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let bundle = match tokio::time::timeout(
        std::time::Duration::from_secs(30),
        tokio::task::spawn_blocking(move || {
            vaelguard_remote::import_bytes(&data, &credentials, &vaelguard_remote::server_limits())
        }),
    )
    .await
    {
        Ok(Ok(Ok(bundle))) => bundle,
        Ok(Ok(Err(_))) => return fail(StatusCode::BAD_REQUEST, "invalid_kdbx"),
        _ => return fail(StatusCode::SERVICE_UNAVAILABLE, "kdbx_unavailable"),
    };
    let dtos = match prepare_import(&state, &bundle).await {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let count = dtos.len();
    // Reuse the canonical create handler per entry: identical template,
    // sealing, authorization, and SSH parity behavior to direct API writes.
    for dto in &dtos {
        let bytes = match serde_json::to_vec(dto) {
            Ok(b) => Zeroizing::new(b),
            Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        };
        let response = create_secret_handler(
            State(state.clone()),
            Extension(caller.clone()),
            Path(body.vault_id),
            Bytes::from_owner(bytes),
        )
        .await;
        if !response.status().is_success() {
            return response;
        }
    }
    if let Err(resp) = audit(&state, &caller, "kdbx.import").await {
        return resp;
    }
    (
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({ "imported": count })),
    )
        .into_response()
}

#[allow(clippy::too_many_lines)]
pub(super) async fn export_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Json(body): Json<ExportRequest>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:reveal") {
        return resp;
    }
    let (_kek_id, kek) = match state.require_unlocked_kek().await {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let vault = match load_vault_live(&state, &caller, body.vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if vault.encryption_mode != EncryptionMode::ServerSealed {
        return fail(StatusCode::UNPROCESSABLE_ENTITY, "server_sealed_required");
    }
    let now = match super::common::now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let snapshot = match load_snapshot(&state, &caller).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let prefixes = match group_prefix_map(&state, caller.scope_id, vault.id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let secrets = match state
        .vault_store
        .list_secrets(caller.scope_id, vault.id, false)
        .await
    {
        Ok(s) => s,
        Err(err) => return map_store_error(err),
    };
    let mut bundle = KdbxBundle::new("Vaelguard export");
    let mut cache: super::secrets::DekCache = std::collections::HashMap::new();
    let mut total: usize = 0;
    for secret in &secrets {
        if secret.disabled
            || secret.deleted_at.is_some()
            || secret.expires_at.is_some_and(|exp| exp <= now)
        {
            continue;
        }
        let secret_key = secret_key_for(secret, &prefixes);
        let tags = match state
            .vault_store
            .list_secret_tags(caller.scope_id, vault.id, secret.id)
            .await
        {
            Ok(t) => t,
            Err(err) => return map_store_error(err),
        };
        let value_ok = match secret_cap_allowed(
            &state,
            &caller,
            &vault,
            Some(secret),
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
            Ok(ok) => ok,
            Err(resp) => return resp,
        };
        if !value_ok {
            continue;
        }
        let value_bytes = match decrypt_value_cell(
            &state,
            caller.scope_id,
            &vault,
            &kek,
            &mut cache,
            secret.id,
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
        total += value_bytes.len();
        // Notes export only with per-target RevealField authorization.
        let mut notes_text: Option<Zeroizing<String>> = None;
        if secret.notes_cipher.is_some() {
            let notes_ok = match secret_cap_allowed(
                &state,
                &caller,
                &vault,
                Some(secret),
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
                Ok(ok) => ok,
                Err(resp) => return resp,
            };
            if notes_ok {
                let (Some(cipher), Some(nseal), Some(nkey)) = (
                    &secret.notes_cipher,
                    secret.notes_seal_id,
                    secret.notes_key_id,
                ) else {
                    return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                };
                let bytes = match decrypt_notes_cell(
                    &state,
                    caller.scope_id,
                    &vault,
                    &kek,
                    &mut cache,
                    secret.id,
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
                total += bytes.len();
                notes_text = match String::from_utf8(bytes.expose().to_vec()) {
                    Ok(s) => Some(Zeroizing::new(s)),
                    Err(_) => return unsupported_entry(),
                };
            }
        }
        let field_rows = match state
            .vault_store
            .list_secret_fields(caller.scope_id, vault.id, secret.id)
            .await
        {
            Ok(f) => f,
            Err(err) => return map_store_error(err),
        };
        let mut custom_fields: Vec<KdbxCustomField> = Vec::new();
        for field in &field_rows {
            let selector = CanonicalSelector::CustomField(field.field_key.clone());
            let (cap, vault_cap) = if field.storage == FieldStorage::Plain {
                (
                    AccessCapability::ReadMetadata,
                    VaultCapability::ReadMetadata,
                )
            } else {
                (AccessCapability::RevealField, VaultCapability::RevealField)
            };
            let allowed = match secret_cap_allowed(
                &state,
                &caller,
                &vault,
                Some(secret),
                secret_key.clone(),
                &tags,
                cap,
                vault_cap,
                Some(selector),
                Some(field.field_id),
                &snapshot,
                now,
            )
            .await
            {
                Ok(ok) => ok,
                Err(resp) => return resp,
            };
            if !allowed {
                continue;
            }
            let text: Zeroizing<String> = if field.storage == FieldStorage::Plain {
                match &field.plain_value {
                    Some(p) => Zeroizing::new(p.clone()),
                    None => continue,
                }
            } else {
                let (Some(cipher), Some(fseal), Some(fkey)) =
                    (&field.sealed_value, field.seal_id, field.key_id)
                else {
                    continue;
                };
                let bytes = match decrypt_field_cell(
                    &state,
                    caller.scope_id,
                    &vault,
                    &kek,
                    &mut cache,
                    secret.id,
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
                match String::from_utf8(bytes.expose().to_vec()) {
                    Ok(s) => Zeroizing::new(s),
                    Err(_) => return unsupported_entry(),
                }
            };
            total += text.len();
            if total > MAX_OBJECT_BYTES {
                return fail(StatusCode::PAYLOAD_TOO_LARGE, "export_too_large");
            }
            custom_fields.push(KdbxCustomField {
                key: field.field_key.as_str().to_owned(),
                value: KdbxFieldValue::Text(RemoteSecretText::new(text.as_str().to_owned())),
                protected: field.storage == FieldStorage::Sealed,
            });
        }
        if total > MAX_OBJECT_BYTES {
            return fail(StatusCode::PAYLOAD_TOO_LARGE, "export_too_large");
        }
        let mut entry = KdbxEntry::new(secret.leaf_key.as_str());
        entry.id = *secret.id.as_bytes();
        entry.username = secret.username.clone().unwrap_or_default();
        entry.password = Some(RemoteSecretBytes::from_slice(value_bytes.expose()));
        entry.url = secret.url.clone().unwrap_or_default();
        entry.notes = notes_text.map(|s| RemoteSecretText::new(s.as_str().to_owned()));
        entry.custom_fields = custom_fields;
        entry.tags = tags
            .iter()
            .map(vaelguard_core::VaultSecretTag::as_pair)
            .collect();
        entry.expires_unix = secret.expires_at.map(time::OffsetDateTime::unix_timestamp);
        let path = key_string_for(secret, &prefixes);
        if bundle.upsert(&path, entry).is_err() {
            return fail(StatusCode::UNPROCESSABLE_ENTITY, "unsupported_native_entry");
        }
    }
    let credentials =
        KdbxCredentialsInput::password_only(body.password.as_secret().as_str().as_bytes());
    let output = match tokio::time::timeout(
        std::time::Duration::from_secs(30),
        tokio::task::spawn_blocking(move || {
            vaelguard_remote::export_bytes(&bundle, &credentials).map(Zeroizing::new)
        }),
    )
    .await
    {
        Ok(Ok(Ok(out))) => out,
        Ok(Ok(Err(_))) => {
            return fail(StatusCode::UNPROCESSABLE_ENTITY, "export_failed");
        }
        _ => return fail(StatusCode::SERVICE_UNAVAILABLE, "kdbx_unavailable"),
    };
    if output.len() > MAX_OBJECT_BYTES {
        return fail(StatusCode::PAYLOAD_TOO_LARGE, "export_too_large");
    }
    if let Err(resp) = audit(&state, &caller, "kdbx.export").await {
        return resp;
    }
    (
        [
            (header::CONTENT_TYPE, "application/x-keepass2"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        output.to_vec(),
    )
        .into_response()
}
