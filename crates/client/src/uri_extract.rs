//! Shared `vg://<slug>/<kind>/<path>[#<field>]` field extraction from [`VaultPayloadDto`] and [`Payload`].

use vaelguard_core::api::{KeyFormatDto, SecretPayloadDto, SshPrivateKeyDto, VaultPayloadDto};
use vaelguard_core::{
    KeyBodyFormat, KeyVisibility, Payload, SecretBody, SecretBytes, SshPrivateKey,
};

use crate::error::ClientError;

/// Extract the requested field (or default secret value) from a revealed [`VaultPayloadDto`].
pub(crate) fn extract_vg_field(
    payload: VaultPayloadDto,
    field: Option<&str>,
) -> Result<SecretBytes, ClientError> {
    match payload {
        VaultPayloadDto::Secret(secret) => match secret {
            SecretPayloadDto::Opaque {
                value,
                notes,
                custom_fields,
                ..
            } => {
                if let Some(target) = field {
                    if let Some(cf) = custom_fields.into_iter().find(|c| c.name == target) {
                        return Ok(cf.value.into_inner());
                    }
                    if target == "notes" && !notes.as_secret().is_empty() {
                        return Ok(SecretBytes::from_slice(notes.as_secret().as_bytes()));
                    }
                    return Err(ClientError::InvalidInput(
                        "opaque secret does not support #field",
                    ));
                }
                Ok(value.into_inner())
            }
            SecretPayloadDto::KvFields {
                fields,
                notes,
                custom_fields,
                ..
            } => {
                let Some(target) = field else {
                    if fields.len() == 1 {
                        return Ok(fields.into_iter().next().unwrap().value.into_inner());
                    }
                    return Err(ClientError::InvalidInput(
                        "kv secret with multiple fields requires #field",
                    ));
                };
                if let Some(f) = fields.into_iter().find(|f| f.name == target) {
                    return Ok(f.value.into_inner());
                }
                if let Some(cf) = custom_fields.into_iter().find(|c| c.name == target) {
                    return Ok(cf.value.into_inner());
                }
                if target == "notes" && !notes.as_secret().is_empty() {
                    return Ok(SecretBytes::from_slice(notes.as_secret().as_bytes()));
                }
                Err(ClientError::NotFound)
            }
        },
        VaultPayloadDto::Login(login) => match field {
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
        VaultPayloadDto::Note(note) => match field {
            None | Some("body") => Ok(SecretBytes::from_slice(note.body.as_secret().as_bytes())),
            Some(other) => note
                .custom_fields
                .into_iter()
                .find(|c| c.name == other)
                .map(|c| c.value.into_inner())
                .ok_or(ClientError::NotFound),
        },
        VaultPayloadDto::Certificate(cert) => {
            if field.is_some() {
                return Err(ClientError::InvalidInput(
                    "certificate URI must not specify #field",
                ));
            }
            Ok(SecretBytes::from_slice(&cert.leaf.0))
        }
        VaultPayloadDto::Key(key) => extract_vg_key_dto_field(key, field),
    }
}

fn extract_vg_key_dto_field(
    key: vaelguard_core::api::KeyPayloadDto,
    field: Option<&str>,
) -> Result<SecretBytes, ClientError> {
    match field {
        None | Some("private_key") => {
            if field == Some("private_key") && key.visibility != KeyVisibility::Private {
                return Err(ClientError::InvalidInput(
                    "public key item has no private_key field",
                ));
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
                KeyFormatDto::Unified {
                    public_key,
                    private_key,
                    ..
                } => match (key.visibility, private_key, public_key) {
                    (KeyVisibility::Private, Some(priv_key), _) => Ok(priv_key.into_inner()),
                    (KeyVisibility::Public, _, Some(pub_key)) => {
                        Ok(SecretBytes::from_slice(&pub_key.0))
                    }
                    (KeyVisibility::Private, None, _) | (KeyVisibility::Public, _, None) => {
                        Err(ClientError::NotFound)
                    }
                },
            }
        }
        Some("public_key") => match key.body {
            KeyFormatDto::SshParsed { pub_blob, .. } => Ok(SecretBytes::from_slice(&pub_blob.0)),
            KeyFormatDto::GenericRaw { bytes } if key.visibility == KeyVisibility::Public => {
                Ok(bytes.into_inner())
            }
            KeyFormatDto::GenericRaw { .. } => Err(ClientError::InvalidInput(
                "raw private key has no separate public_key field",
            )),
            KeyFormatDto::Unified { public_key, .. } => public_key
                .map(|b| SecretBytes::from_slice(&b.0))
                .ok_or(ClientError::InvalidInput(
                    "unified key has no public_key field",
                )),
        },
        Some(_) => Err(ClientError::InvalidInput("unsupported key URI #field")),
    }
}

/// Extract the requested field (or default secret value) from a decoded domain [`Payload`],
/// supporting all 6 item kinds (`Secret`, `Login`, `Certificate`, `Key`, `Note`, `Passkey`) and
/// `CODEC_VERSION = 2` [`Payload::Extended`] wrappers.
///
/// # Errors
/// Returns [`ClientError`] if the field does not exist or cannot be extracted from the payload kind.
pub fn extract_vg_field_from_payload(
    payload: Payload,
    field: Option<&str>,
) -> Result<SecretBytes, ClientError> {
    match payload {
        Payload::Extended {
            inner,
            custom_fields,
            hotp,
            urls: _,
            notes,
        } => {
            if let Some(target) = field {
                if target == "hotp_secret"
                    && matches!(*inner, Payload::Login(_))
                    && let Some(h) = hotp
                {
                    return Ok(h.secret);
                }
                if let Some(cf) = custom_fields.into_iter().find(|c| c.name == target) {
                    return Ok(cf.value);
                }
            }
            let is_secret = matches!(*inner, Payload::Secret(_));
            match extract_vg_field_from_payload(*inner, field) {
                Ok(val) => Ok(val),
                Err(_) if is_secret && field == Some("notes") && !notes.is_empty() => Ok(notes),
                Err(e) => Err(e),
            }
        }
        Payload::Passkey(pk) => extract_passkey_field(pk, field),
        Payload::Secret(s) => extract_secret_field(s, field),
        Payload::Login(l) => match field {
            None | Some("password") => Ok(l.password),
            Some("username") => Ok(l.username),
            Some("notes") => Ok(l.notes),
            Some("totp_secret") => l.totp.map(|t| t.secret).ok_or(ClientError::NotFound),
            Some(other) => l
                .custom_fields
                .into_iter()
                .find(|c| c.name == other)
                .map(|c| c.value)
                .ok_or(ClientError::NotFound),
        },
        Payload::Note(n) => match field {
            None | Some("body") => Ok(n.body),
            Some(other) => n
                .custom_fields
                .into_iter()
                .find(|c| c.name == other)
                .map(|c| c.value)
                .ok_or(ClientError::NotFound),
        },
        Payload::Certificate(c) => {
            if field.is_some() {
                return Err(ClientError::InvalidInput(
                    "certificate URI must not specify #field",
                ));
            }
            Ok(SecretBytes::from_slice(&c.leaf))
        }
        Payload::Key(k) => extract_key_field(k, field),
        _ => Err(ClientError::Decode),
    }
}

fn extract_passkey_field(
    pk: vaelguard_core::PasskeyBody,
    field: Option<&str>,
) -> Result<SecretBytes, ClientError> {
    match field {
        None | Some("credential_id") => Ok(pk.credential_id),
        Some("rp_id") => Ok(SecretBytes::from_slice(pk.rp_id.as_bytes())),
        Some("rp_name") => Ok(SecretBytes::from_slice(pk.rp_name.as_bytes())),
        Some("user_name") => Ok(SecretBytes::from_slice(pk.user_name.as_bytes())),
        Some("user_handle") => Ok(pk.user_handle),
        Some("sign_count") => Ok(SecretBytes::from_slice(
            pk.sign_count.to_string().as_bytes(),
        )),
        Some("private_key") => Ok(SecretBytes::from_slice(pk.private_key.expose())),
        Some(other) => pk
            .custom_fields
            .into_iter()
            .find(|c| c.name == other)
            .map(|c| c.value)
            .ok_or(ClientError::NotFound),
    }
}

fn extract_secret_field(s: SecretBody, field: Option<&str>) -> Result<SecretBytes, ClientError> {
    match s {
        SecretBody::Opaque(val) => {
            if field.is_some() {
                return Err(ClientError::InvalidInput(
                    "opaque secret does not support #field",
                ));
            }
            Ok(val)
        }
        SecretBody::KvFields(fields) => {
            let Some(target) = field else {
                if fields.len() == 1
                    && let Some(single) = fields.into_iter().next()
                {
                    return Ok(single.value);
                }
                return Err(ClientError::InvalidInput(
                    "kv secret with multiple fields requires #field",
                ));
            };
            fields
                .into_iter()
                .find(|f| f.name == target)
                .map(|f| f.value)
                .ok_or(ClientError::NotFound)
        }
    }
}

fn extract_key_field(
    k: vaelguard_core::KeyBody,
    field: Option<&str>,
) -> Result<SecretBytes, ClientError> {
    match field {
        None | Some("private_key") => {
            if field == Some("private_key") && k.visibility != KeyVisibility::Private {
                return Err(ClientError::InvalidInput(
                    "public key item has no private_key field",
                ));
            }
            match k.format {
                KeyBodyFormat::GenericRaw(bytes) => Ok(bytes),
                KeyBodyFormat::SshParsed {
                    pub_blob, private, ..
                } => match (k.visibility, private) {
                    (KeyVisibility::Private, Some(SshPrivateKey::Ed25519 { seed })) => {
                        Ok(SecretBytes::from_slice(seed.expose()))
                    }
                    (KeyVisibility::Private, Some(SshPrivateKey::EcdsaNistP256 { scalar })) => {
                        Ok(SecretBytes::from_slice(scalar.expose()))
                    }
                    (KeyVisibility::Private, Some(SshPrivateKey::Rsa { .. })) => {
                        Err(ClientError::InvalidInput(
                            "structured RSA key cannot be extracted as a raw scalar; reveal full item",
                        ))
                    }
                    _ => Ok(SecretBytes::from_slice(&pub_blob)),
                },
                KeyBodyFormat::Unified(u) => match (k.visibility, u.private_key, u.public_key) {
                    (KeyVisibility::Private, Some(priv_key), _) => Ok(priv_key),
                    (KeyVisibility::Public, _, Some(pub_key)) => {
                        Ok(SecretBytes::from_slice(&pub_key))
                    }
                    (KeyVisibility::Private, None, _) | (KeyVisibility::Public, _, None) => {
                        Err(ClientError::NotFound)
                    }
                },
            }
        }
        Some("public_key") => match k.format {
            KeyBodyFormat::SshParsed { pub_blob, .. } => Ok(SecretBytes::from_slice(&pub_blob)),
            KeyBodyFormat::GenericRaw(bytes) if k.visibility == KeyVisibility::Public => Ok(bytes),
            KeyBodyFormat::GenericRaw(_) => Err(ClientError::InvalidInput(
                "raw private key has no separate public_key field",
            )),
            KeyBodyFormat::Unified(u) => {
                u.public_key
                    .map(|b| SecretBytes::from_slice(&b))
                    .ok_or(ClientError::InvalidInput(
                        "unified key has no public_key field",
                    ))
            }
        },
        Some(_) => Err(ClientError::InvalidInput("unsupported key URI #field")),
    }
}
