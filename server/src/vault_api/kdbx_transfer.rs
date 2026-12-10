//! KDBX/native transfer through the existing native crypto and authorization paths.
#![allow(clippy::result_large_err)]
use super::remote_items::{KdbxUpload, audit, decode_upload};
use super::{
    authz,
    common::{authorize_vault, fail, map_store_error, require_scope},
    items,
};
use crate::{vault_auth::CallerContext, vault_state::VaultServerState};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Extension, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use serde::Deserialize;
use vaelguard_access::{AccessCapability, EmptyPolicy};
use vaelguard_core::api::{
    CreateSecretRequestDto, CustomFieldDto, CustomFieldKindDto, LoginPayloadDto, NotePayloadDto,
    SecretPayloadDto, VaultPayloadDto, WireSecretBytes, WireSecretText,
};
use vaelguard_core::{EncryptionMode, Id, PayloadCodec, SlotLayer, StoreError, VaultCapability};
use vaelguard_remote::{KdbxBundle, KdbxCredentialsInput, KdbxEntry, MAX_OBJECT_BYTES};
use vaelguard_seal::{ContextAad, KeyKind, KeyMaterial, OpenLimits, VgEnvelope};
use zeroize::Zeroizing;

pub(super) fn router() -> Router<VaultServerState> {
    Router::new()
        .route("/kdbx/import", post(import))
        .route("/kdbx/export", post(export))
        .layer(DefaultBodyLimit::max(MAX_OBJECT_BYTES))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportRequest {
    vault_id: Id,
    #[serde(flatten)]
    upload: KdbxUpload,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportRequest {
    vault_id: Id,
    password: WireSecretText,
}

fn bytes(b: &[u8]) -> WireSecretBytes {
    WireSecretBytes::new(vaelguard_core::SecretBytes::from_slice(b))
}
fn custom(entry: &KdbxEntry) -> Vec<CustomFieldDto> {
    entry
        .custom_fields
        .iter()
        .map(|f| CustomFieldDto {
            name: f.key.clone(),
            kind: CustomFieldKindDto::Hidden,
            value: bytes(f.value.as_bytes()),
        })
        .collect()
}
fn payload(entry: &KdbxEntry) -> Result<VaultPayloadDto, Response> {
    // Reject unsupported transfer shapes before writing anything rather than
    // silently dropping attachments or changing an OTP's semantics.
    if entry.attachments.len() > 1 || entry.otp.is_some() {
        return Err(fail(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_kdbx_entry",
        ));
    }
    let notes = WireSecretText::from_str_slice(entry.notes.as_ref().map_or("", |n| n.as_str()));
    let urls = if entry.url.is_empty() {
        vec![]
    } else {
        vec![WireSecretText::from_str_slice(&entry.url)]
    };
    if let Some(attachment) = entry.attachments.first() {
        if !entry.username.is_empty() || entry.password.as_ref().is_some_and(|p| !p.is_empty()) {
            return Err(fail(
                StatusCode::UNPROCESSABLE_ENTITY,
                "unsupported_kdbx_entry",
            ));
        }
        let raw = attachment.bytes.expose();
        let material = if raw.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----") {
            vaelguard_seal::decrypt_openssh_private_key(raw, None, false)
                .map(|key| (key, vaelguard_core::KeyUsage::Ssh))
        } else {
            let der = vaelguard_seal::decode_plain_private_key_pem(raw, false)
                .unwrap_or_else(|_| Zeroizing::new(raw.to_vec()));
            vaelguard_seal::unified_key_from_pkcs8_der(
                &der,
                vaelguard_core::KeyUsage::Signing,
                "",
                false,
            )
            .map(|key| (key, vaelguard_core::KeyUsage::Signing))
        };
        if let Ok((material, usage)) = material {
            if !urls.is_empty() || !notes.as_secret().is_empty() || !entry.custom_fields.is_empty()
            {
                return Err(fail(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "unsupported_kdbx_entry",
                ));
            }
            let key = vaelguard_core::KeyBody {
                key_usage: usage,
                visibility: vaelguard_core::KeyVisibility::Private,
                algorithm: material.key_kind.as_str().into(),
                format: vaelguard_core::KeyBodyFormat::Unified(material),
            };
            return VaultPayloadDto::from_payload(vaelguard_core::Payload::Key(key))
                .map_err(|_| fail(StatusCode::UNPROCESSABLE_ENTITY, "unsupported_kdbx_entry"));
        }
        // Recognition failure is an opaque secret, never a guessed key.
        return Ok(VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
            value: bytes(raw),
            urls,
            notes,
            custom_fields: custom(entry),
        }));
    }
    if !entry.username.trim().is_empty() {
        if entry
            .password
            .as_ref()
            .is_some_and(|_| entry.password_text().is_none())
        {
            return Err(fail(
                StatusCode::UNPROCESSABLE_ENTITY,
                "unsupported_kdbx_entry",
            ));
        }
        Ok(VaultPayloadDto::Login(LoginPayloadDto {
            username: WireSecretText::from_str_slice(&entry.username),
            password: WireSecretText::from_str_slice(entry.password_text().unwrap_or_default()),
            totp: None,
            hotp: None,
            urls,
            recovery_codes: vec![],
            custom_fields: custom(entry),
            notes,
        }))
    } else if entry.password.is_none() && entry.notes.is_some() && entry.url.is_empty() {
        Ok(VaultPayloadDto::Note(NotePayloadDto {
            body: notes,
            tags: vec![],
            custom_fields: custom(entry),
        }))
    } else {
        Ok(VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
            value: bytes(entry.password.as_ref().map_or(&[], |p| p.expose())),
            urls,
            notes,
            custom_fields: custom(entry),
        }))
    }
}

#[allow(clippy::too_many_lines)]
async fn import(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Json(body): Json<ImportRequest>,
) -> Response {
    let result = async {
        require_scope(&caller, "vault:write")?;
        let (_, kek) = state.require_unlocked_kek().await?;
        let vault =
            items::resolve_vault(&state, caller.tenant_id, &body.vault_id.to_string()).await?;
        if vault.encryption_mode != EncryptionMode::ServerSealed {
            return Err(fail(
                StatusCode::UNPROCESSABLE_ENTITY,
                "server_sealed_required",
            ));
        }
        authz::require_access(
            &state,
            &caller,
            &authz::native_request(&vault, None, AccessCapability::Write),
            EmptyPolicy::DeferToLegacyGrant,
        )
        .await?;
        authorize_vault(
            &state,
            &caller,
            &vault,
            None,
            None,
            VaultCapability::Write,
            "kdbx.import",
        )
        .await?;
        let (data, credentials) = decode_upload(body.upload)?;
        let bundle = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            tokio::task::spawn_blocking(move || {
                vaelguard_remote::import_bytes(
                    &data,
                    &credentials,
                    &vaelguard_remote::server_limits(),
                )
            }),
        )
        .await
        .map_err(|_| fail(StatusCode::SERVICE_UNAVAILABLE, "kdbx_unavailable"))?
        .map_err(|_| fail(StatusCode::SERVICE_UNAVAILABLE, "kdbx_unavailable"))?
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_kdbx"))?;
        let mut requests = Vec::new();
        for meta in bundle.list() {
            let entry = bundle
                .get(&meta.path)
                .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_kdbx"))?;
            let payload = payload(entry)?;
            let id = Id::now_v7();
            let req = CreateSecretRequestDto {
                id: Some(id),
                version_id: None,
                secret_kind: payload.secret_kind(),
                path: meta.path.clone(),
                folder_id: None,
                title: Some(entry.title.clone()),
                tags: entry.tags.clone(),
                summary: None,
                disabled: false,
                expires_at: entry
                    .expires_unix
                    .map(time::OffsetDateTime::from_unix_timestamp)
                    .transpose()
                    .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_kdbx"))?
                    .map(vaelguard_core::format_rfc3339_micros)
                    .transpose()
                    .map_err(map_store_error)?,
                payload: Some(payload),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            };
            authz::require_entry_destination(
                &state,
                &caller,
                &vault,
                (id, &req.path, req.secret_kind),
                None,
                "kdbx.import",
            )
            .await?;
            requests.push(req);
        }
        let count = requests.len();
        for req in requests {
            let response =
                items::create_secret_with_vault(&state, &caller, &vault, &kek, req).await;
            if !response.status().is_success() {
                return Err(response);
            }
        }
        audit(&state, &caller, "kdbx.import").await?;
        Ok((
            StatusCode::CREATED,
            Json(serde_json::json!({ "imported": count })),
        )
            .into_response())
    }
    .await;
    result.unwrap_or_else(|r| r)
}

fn map_custom(fields: Vec<CustomFieldDto>) -> Vec<vaelguard_remote::KdbxCustomField> {
    fields
        .into_iter()
        .map(|f| vaelguard_remote::KdbxCustomField {
            key: f.name,
            value: vaelguard_remote::KdbxFieldValue::Bytes(
                vaelguard_remote::SecretBytes::from_slice(f.value.as_secret().expose()),
            ),
        })
        .collect()
}

#[allow(clippy::too_many_lines)]
fn into_entry(title: String, id: Id, payload: VaultPayloadDto) -> Result<KdbxEntry, Response> {
    let mut entry = KdbxEntry::new(title);
    entry.id = *id.as_bytes();
    match payload {
        VaultPayloadDto::Login(l) => {
            if l.totp.is_some() || l.hotp.is_some() || !l.recovery_codes.is_empty() {
                return Err(fail(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "unsupported_native_entry",
                ));
            }
            l.username
                .as_secret()
                .as_str()
                .clone_into(&mut entry.username);
            entry.password = Some(vaelguard_remote::SecretBytes::from_slice(
                l.password.as_secret().as_str().as_bytes(),
            ));
            entry.notes = Some(vaelguard_remote::SecretText::new(
                l.notes.as_secret().as_str(),
            ));
            entry.url = l
                .urls
                .first()
                .map_or(String::new(), |s| s.as_secret().as_str().into());
            entry.custom_fields = map_custom(l.custom_fields);
        }
        VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
            value,
            urls,
            notes,
            custom_fields,
        }) => {
            entry.password = Some(vaelguard_remote::SecretBytes::from_slice(
                value.as_secret().expose(),
            ));
            entry.notes = Some(vaelguard_remote::SecretText::new(
                notes.as_secret().as_str(),
            ));
            entry.url = urls
                .first()
                .map_or(String::new(), |s| s.as_secret().as_str().into());
            entry.custom_fields = map_custom(custom_fields);
        }
        VaultPayloadDto::Note(n) => {
            entry.notes = Some(vaelguard_remote::SecretText::new(
                n.body.as_secret().as_str(),
            ));
            entry.custom_fields = map_custom(n.custom_fields);
        }
        VaultPayloadDto::Secret(SecretPayloadDto::KvFields {
            fields,
            urls,
            notes,
            custom_fields,
        }) => {
            entry.notes = Some(vaelguard_remote::SecretText::new(
                notes.as_secret().as_str(),
            ));
            entry.url = urls
                .first()
                .map_or(String::new(), |s| s.as_secret().as_str().into());
            entry.custom_fields = map_custom(custom_fields);
            entry.custom_fields.extend(fields.into_iter().map(|f| {
                vaelguard_remote::KdbxCustomField {
                    key: f.name,
                    value: vaelguard_remote::KdbxFieldValue::Bytes(
                        vaelguard_remote::SecretBytes::from_slice(f.value.as_secret().expose()),
                    ),
                }
            }));
        }
        VaultPayloadDto::Key(k) => {
            if k.key_usage != vaelguard_core::KeyUsage::Signing {
                return Err(fail(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "unsupported_native_entry",
                ));
            }
            let vaelguard_core::api::KeyFormatDto::Unified {
                key_kind,
                private_key: Some(raw),
                ..
            } = k.body
            else {
                return Err(fail(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "unsupported_native_entry",
                ));
            };
            let verified = vaelguard_seal::unified_key_from_pkcs8_der(
                raw.as_secret().expose(),
                k.key_usage,
                "",
                false,
            )
            .map_err(|_| fail(StatusCode::UNPROCESSABLE_ENTITY, "unsupported_native_entry"))?;
            if verified.key_kind != key_kind {
                return Err(fail(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "unsupported_native_entry",
                ));
            }
            entry.attachments.push(vaelguard_remote::KdbxAttachment {
                name: "private-key.pkcs8".into(),
                bytes: vaelguard_remote::SecretBytes::from_slice(raw.as_secret().expose()),
            });
        }
        VaultPayloadDto::Certificate(c) => {
            if !c.chain.is_empty() {
                return Err(fail(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "unsupported_native_entry",
                ));
            }
            entry.attachments.push(vaelguard_remote::KdbxAttachment {
                name: "certificate.der".into(),
                bytes: vaelguard_remote::SecretBytes::from_slice(&c.leaf.0),
            });
        }
    }
    Ok(entry)
}

#[allow(clippy::too_many_lines)]
async fn export(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Json(body): Json<ExportRequest>,
) -> Response {
    let result = async {
        require_scope(&caller, "vault:reveal")?;
        let (_, kek) = state.require_unlocked_kek().await?;
        let vault =
            items::resolve_vault(&state, caller.tenant_id, &body.vault_id.to_string()).await?;
        if vault.encryption_mode != EncryptionMode::ServerSealed {
            return Err(fail(
                StatusCode::UNPROCESSABLE_ENTITY,
                "server_sealed_required",
            ));
        }
        let secrets = state
            .vault_store
            .list_secrets(caller.tenant_id, vault.id, false)
            .await
            .map_err(map_store_error)?;
        let mut bundle = KdbxBundle::new("Vaelguard export");
        let now = super::common::now_micros()?;
        let mut total = 0;
        for secret in secrets {
            if secret.disabled
                || secret.deleted_at.is_some()
                || secret.expires_at.is_some_and(|e| e <= now)
            {
                continue;
            }
            let allowed = authz::entry_allowed(
                &state,
                &caller,
                &vault,
                (secret.id, secret.path.as_str(), secret.secret_kind),
                secret.folder_id,
                VaultCapability::ReadSecret,
            )
            .await?
            .0;
            if !allowed {
                continue;
            }
            let version = match state
                .vault_store
                .get_secret_version(
                    caller.tenant_id,
                    vault.id,
                    secret.id,
                    Some(secret.current_version_num),
                )
                .await
            {
                Ok(v) => v,
                Err(StoreError::Revoked) => continue,
                Err(e) => return Err(map_store_error(e)),
            };
            let ciphertext = match state
                .ext
                .remote_blobs()
                .current_native_ciphertext(&secret, &version, super::common::now_micros()?)
                .await
            {
                Ok(bytes) => bytes,
                Err(StoreError::Conflict | StoreError::NotFound) => continue,
                Err(e) => return Err(map_store_error(e)),
            };
            let dek = super::unwrap_vault_server_key(
                &state,
                &vault,
                &kek,
                SlotLayer::VaultDek,
                version.dek_epoch,
            )
            .await?;
            let aad = ContextAad::secret_version(
                version.tenant_id,
                version.vault_id,
                version.secret_kind,
                version.secret_id,
                version.id,
                version.version_num,
                version.dek_id,
                version.dek_epoch,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            let (_, plaintext) = VgEnvelope::open(
                KeyMaterial::Symmetric(&dek),
                KeyKind::SymmetricKey,
                &OpenLimits::standard(),
                &aad,
                &ciphertext,
            )
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_ciphertext"))?;
            total += plaintext.expose().len();
            if total > MAX_OBJECT_BYTES {
                return Err(fail(StatusCode::PAYLOAD_TOO_LARGE, "export_too_large"));
            }
            let payload =
                PayloadCodec::decode_for_secret_kind(plaintext.expose(), version.secret_kind)
                    .and_then(VaultPayloadDto::from_payload)
                    .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_payload"))?;
            let mut entry = into_entry(
                secret
                    .path
                    .as_str()
                    .rsplit('/')
                    .next()
                    .unwrap_or("entry")
                    .into(),
                secret.id,
                payload,
            )?;
            entry.expires_unix = secret.expires_at.map(time::OffsetDateTime::unix_timestamp);
            bundle
                .upsert(secret.path.as_str(), entry)
                .map_err(|_| fail(StatusCode::UNPROCESSABLE_ENTITY, "unsupported_native_entry"))?;
        }
        let credentials =
            KdbxCredentialsInput::password_only(body.password.as_secret().as_str().as_bytes());
        let output = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            tokio::task::spawn_blocking(move || {
                vaelguard_remote::export_bytes(&bundle, &credentials).map(Zeroizing::new)
            }),
        )
        .await
        .map_err(|_| fail(StatusCode::SERVICE_UNAVAILABLE, "kdbx_unavailable"))?
        .map_err(|_| fail(StatusCode::SERVICE_UNAVAILABLE, "kdbx_unavailable"))?
        .map_err(|_| fail(StatusCode::UNPROCESSABLE_ENTITY, "export_failed"))?;
        if output.len() > MAX_OBJECT_BYTES {
            return Err(fail(StatusCode::PAYLOAD_TOO_LARGE, "export_too_large"));
        }
        audit(&state, &caller, "kdbx.export").await?;
        Ok((
            [
                (header::CONTENT_TYPE, "application/x-keepass2"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            output.to_vec(),
        )
            .into_response())
    }
    .await;
    result.unwrap_or_else(|r| r)
}
