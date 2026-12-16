//! Shared `vg://<vault>/<key>[#<selector>]` field extraction from decoded Mark 2
//! [`Vgpm2Payload`] bodies and revealed local secrets.
//!
//! Mark 2 secrets are KV items: the primary sealed `value` is the default
//! target, and `#selector` addressing resolves through the pinned template
//! (see `crates/core/src/templates.rs::resolve_selector`) before extraction.
//! This module only extracts from already-decoded bodies; canonical-target
//! resolution and template alias handling live in the local client.

use vaelguard_core::{
    KeyBody, KeyBodyFormat, KeyVisibility, SecretBytes, SshPrivateKey, Vgpm2Payload,
};

use crate::error::ClientError;
use crate::local::RevealedLocalSecret;

/// Extract the requested field (or the primary value) from a decoded [`Vgpm2Payload`].
///
/// # Errors
/// Returns [`ClientError::NotFound`] when the requested field is absent and
/// [`ClientError::InvalidInput`] when the payload kind cannot serve it.
pub fn extract_vg_field_from_payload(
    payload: Vgpm2Payload,
    field: Option<&str>,
) -> Result<SecretBytes, ClientError> {
    match payload {
        Vgpm2Payload::Value(bytes) => match field {
            None | Some("value") => Ok(bytes),
            Some(_) => Err(ClientError::NotFound),
        },
        Vgpm2Payload::Notes(text) => match field {
            None | Some("notes") => Ok(SecretBytes::from_slice(text.as_bytes())),
            Some(_) => Err(ClientError::NotFound),
        },
        Vgpm2Payload::Field(text) => match field {
            None => Ok(SecretBytes::from_slice(text.as_bytes())),
            Some(_) => Err(ClientError::NotFound),
        },
        Vgpm2Payload::Certificate(body) => {
            if field.is_some() {
                return Err(ClientError::InvalidInput(
                    "certificate URI must not specify #field",
                ));
            }
            Ok(SecretBytes::from_slice(&body.leaf))
        }
        Vgpm2Payload::Key(body) => extract_key_field(body, field),
    }
}

fn extract_key_field(k: KeyBody, field: Option<&str>) -> Result<SecretBytes, ClientError> {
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

/// Extract a `#selector` target from a fully revealed local secret.
///
/// Reserved targets (`value`, `notes`) and exact custom-field keys are
/// supported; template alias canonicalization is the caller's job (the local
/// client resolves aliases through the pinned template before calling this).
///
/// # Errors
/// Returns [`ClientError::NotFound`] when the target is absent — never an
/// empty fallback to the primary value.
#[allow(dead_code)]
pub(crate) fn extract_vg_field_from_revealed(
    revealed: &RevealedLocalSecret,
    field: Option<&str>,
) -> Result<SecretBytes, ClientError> {
    match field {
        None | Some("value") => Ok(SecretBytes::from_slice(revealed.value.expose())),
        Some("notes") => revealed
            .notes
            .as_ref()
            .map(|n| SecretBytes::from_slice(n.as_bytes()))
            .ok_or(ClientError::NotFound),
        Some(other) => revealed
            .fields
            .iter()
            .find(|f| f.field_key == other)
            .map(|f| SecretBytes::from_slice(f.value.as_bytes()))
            .ok_or(ClientError::NotFound),
    }
}
