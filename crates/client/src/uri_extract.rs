//! Shared `vg://<slug>/<kind>/<path>[#<field>]` field extraction from [`ItemPayloadDto`].

use vaelsguard_core::api::{ItemPayloadDto, KeyFormatDto, SecretPayloadDto, SshPrivateKeyDto};
use vaelsguard_core::{KeyVisibility, SecretBytes};

use crate::error::ClientError;

/// Extract the requested field (or default secret value) from a revealed [`ItemPayloadDto`].
pub(crate) fn extract_vg_field(
    payload: ItemPayloadDto,
    field: Option<&str>,
) -> Result<SecretBytes, ClientError> {
    match payload {
        ItemPayloadDto::Secret(secret) => match secret {
            SecretPayloadDto::Opaque { value } => {
                if field.is_some() {
                    return Err(ClientError::InvalidInput(
                        "opaque secret does not support #field",
                    ));
                }
                Ok(value.into_inner())
            }
            SecretPayloadDto::KvFields { fields } => {
                let Some(target) = field else {
                    if fields.len() == 1 {
                        return Ok(fields.into_iter().next().unwrap().value.into_inner());
                    }
                    return Err(ClientError::InvalidInput(
                        "kv secret with multiple fields requires #field",
                    ));
                };
                fields
                    .into_iter()
                    .find(|f| f.name == target)
                    .map(|f| f.value.into_inner())
                    .ok_or(ClientError::NotFound)
            }
        },
        ItemPayloadDto::Login(login) => match field {
            None | Some("password") => Ok(SecretBytes::from_slice(
                login.password.as_secret().as_bytes(),
            )),
            Some("username") => Ok(SecretBytes::from_slice(
                login.username.as_secret().as_bytes(),
            )),
            Some("notes") => Ok(SecretBytes::from_slice(login.notes.as_secret().as_bytes())),
            Some("totp_secret") => login
                .totp
                .map(|t| t.secret.into_inner())
                .ok_or(ClientError::NotFound),
            Some(other) => login
                .custom_fields
                .into_iter()
                .find(|c| c.name == other)
                .map(|c| c.value.into_inner())
                .ok_or(ClientError::NotFound),
        },
        ItemPayloadDto::Note(note) => match field {
            None | Some("body") => Ok(SecretBytes::from_slice(note.body.as_secret().as_bytes())),
            Some(other) => note
                .custom_fields
                .into_iter()
                .find(|c| c.name == other)
                .map(|c| c.value.into_inner())
                .ok_or(ClientError::NotFound),
        },
        ItemPayloadDto::Certificate(cert) => {
            if field.is_some() {
                return Err(ClientError::InvalidInput(
                    "certificate URI must not specify #field",
                ));
            }
            Ok(SecretBytes::from_slice(&cert.leaf.0))
        }
        ItemPayloadDto::Key(key) => {
            if field.is_some() {
                return Err(ClientError::InvalidInput("key URI must not specify #field"));
            }
            match key.body {
                KeyFormatDto::GenericRaw { bytes } => Ok(bytes.into_inner()),
                KeyFormatDto::SshParsed {
                    pub_blob, private, ..
                } => match (key.visibility, private) {
                    (KeyVisibility::Private, Some(SshPrivateKeyDto::Ed25519 { seed })) => {
                        Ok(SecretBytes::from_slice(seed.as_key().expose()))
                    }
                    (KeyVisibility::Private, Some(SshPrivateKeyDto::EcdsaNistP256 { scalar })) => {
                        Ok(SecretBytes::from_slice(scalar.as_key().expose()))
                    }
                    (KeyVisibility::Private, Some(SshPrivateKeyDto::Rsa { .. })) => {
                        Err(ClientError::InvalidInput(
                            "structured RSA key cannot be extracted as a raw scalar; reveal full item",
                        ))
                    }
                    _ => Ok(SecretBytes::from_slice(&pub_blob.0)),
                },
            }
        }
    }
}
