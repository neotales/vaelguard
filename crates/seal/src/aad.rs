//! Domain-separated external AAD constructors (`spec/envelope-format.md` §4).

use vaelsguard_core::{Id, PrincipalKind, SlotLayer, VaultSecretKind};

use crate::error::SealError;

/// Domain-separated `external_context_aad` serialized with length-prefixed tags and big-endian UUIDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextAad(Vec<u8>);

impl ContextAad {
    /// Wrap raw pre-serialized context AAD bytes (intended for tests and fuzz targets only).
    #[cfg(any(test, feature = "fuzzing"))]
    #[must_use]
    pub fn from_raw(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Borrow serialized context AAD bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Build `"vaelsguard-v1"` AAD for `vault_secret_versions.ciphertext` (single/inner layer).
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    #[allow(clippy::too_many_arguments)]
    pub fn secret_version(
        tenant_id: Id,
        vault_id: Id,
        secret_kind: VaultSecretKind,
        secret_id: Id,
        version_id: Id,
        version_num: u64,
        dek_id: Id,
        dek_epoch: u32,
    ) -> Result<Self, SealError> {
        let mut buf = Vec::with_capacity(112);
        push_u8_str(&mut buf, "vaelsguard-v1")?;
        buf.extend_from_slice(tenant_id.as_bytes());
        buf.extend_from_slice(vault_id.as_bytes());
        push_u8_str(&mut buf, secret_kind.as_str())?;
        buf.extend_from_slice(secret_id.as_bytes());
        buf.extend_from_slice(version_id.as_bytes());
        buf.extend_from_slice(&version_num.to_le_bytes());
        buf.extend_from_slice(dek_id.as_bytes());
        buf.extend_from_slice(&dek_epoch.to_le_bytes());
        Ok(Self(buf))
    }

    /// Build `"vaelsguard-meta-v1"` AAD for `vault_secrets.metadata_cipher` (single/inner layer).
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    pub fn secret_metadata(
        tenant_id: Id,
        vault_id: Id,
        folder_id: Option<Id>,
        secret_kind: VaultSecretKind,
        secret_id: Id,
        dek_epoch: u32,
        row_version: u64,
    ) -> Result<Self, SealError> {
        let mut buf = Vec::with_capacity(104);
        push_u8_str(&mut buf, "vaelsguard-meta-v1")?;
        buf.extend_from_slice(tenant_id.as_bytes());
        buf.extend_from_slice(vault_id.as_bytes());
        push_opt_uuid(&mut buf, folder_id);
        push_u8_str(&mut buf, secret_kind.as_str())?;
        buf.extend_from_slice(secret_id.as_bytes());
        buf.extend_from_slice(&dek_epoch.to_le_bytes());
        buf.extend_from_slice(&row_version.to_le_bytes());
        Ok(Self(buf))
    }

    /// Build `"vaelsguard-folder-v1"` AAD for `vault_folder.label_cipher` (single/inner layer).
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    pub fn folder_label(
        tenant_id: Id,
        vault_id: Id,
        folder_id: Id,
        dek_epoch: u32,
        row_version: u64,
    ) -> Result<Self, SealError> {
        let mut buf = Vec::with_capacity(80);
        push_u8_str(&mut buf, "vaelsguard-folder-v1")?;
        buf.extend_from_slice(tenant_id.as_bytes());
        buf.extend_from_slice(vault_id.as_bytes());
        buf.extend_from_slice(folder_id.as_bytes());
        buf.extend_from_slice(&dek_epoch.to_le_bytes());
        buf.extend_from_slice(&row_version.to_le_bytes());
        Ok(Self(buf))
    }

    /// Build `"vaelsguard-outer-v1"` AAD for outer at-rest wrapping of `vault_secret_versions.ciphertext`.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    #[allow(clippy::too_many_arguments)]
    pub fn outer_secret_version(
        tenant_id: Id,
        vault_id: Id,
        secret_kind: VaultSecretKind,
        secret_id: Id,
        version_id: Id,
        version_num: u64,
        outer_dek_id: Id,
        outer_dek_epoch: u32,
        dek_id: Id,
        dek_epoch: u32,
    ) -> Result<Self, SealError> {
        let mut buf = Vec::with_capacity(140);
        push_u8_str(&mut buf, "vaelsguard-outer-v1")?;
        buf.extend_from_slice(tenant_id.as_bytes());
        buf.extend_from_slice(vault_id.as_bytes());
        push_u8_str(&mut buf, secret_kind.as_str())?;
        buf.extend_from_slice(secret_id.as_bytes());
        buf.extend_from_slice(version_id.as_bytes());
        buf.extend_from_slice(&version_num.to_le_bytes());
        buf.extend_from_slice(outer_dek_id.as_bytes());
        buf.extend_from_slice(&outer_dek_epoch.to_le_bytes());
        buf.extend_from_slice(dek_id.as_bytes());
        buf.extend_from_slice(&dek_epoch.to_le_bytes());
        Ok(Self(buf))
    }

    /// Build `"vaelsguard-outer-meta-v1"` AAD for outer at-rest wrapping of `vault_secrets.metadata_cipher`.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    #[allow(clippy::too_many_arguments)]
    pub fn outer_secret_metadata(
        tenant_id: Id,
        vault_id: Id,
        folder_id: Option<Id>,
        secret_kind: VaultSecretKind,
        secret_id: Id,
        outer_dek_epoch: u32,
        dek_epoch: u32,
        row_version: u64,
    ) -> Result<Self, SealError> {
        let mut buf = Vec::with_capacity(116);
        push_u8_str(&mut buf, "vaelsguard-outer-meta-v1")?;
        buf.extend_from_slice(tenant_id.as_bytes());
        buf.extend_from_slice(vault_id.as_bytes());
        push_opt_uuid(&mut buf, folder_id);
        push_u8_str(&mut buf, secret_kind.as_str())?;
        buf.extend_from_slice(secret_id.as_bytes());
        buf.extend_from_slice(&outer_dek_epoch.to_le_bytes());
        buf.extend_from_slice(&dek_epoch.to_le_bytes());
        buf.extend_from_slice(&row_version.to_le_bytes());
        Ok(Self(buf))
    }

    /// Build `"vaelsguard-outer-folder-v1"` AAD for outer at-rest wrapping of `vault_folder.label_cipher`.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    pub fn outer_folder_label(
        tenant_id: Id,
        vault_id: Id,
        folder_id: Id,
        outer_dek_epoch: u32,
        dek_epoch: u32,
        row_version: u64,
    ) -> Result<Self, SealError> {
        let mut buf = Vec::with_capacity(96);
        push_u8_str(&mut buf, "vaelsguard-outer-folder-v1")?;
        buf.extend_from_slice(tenant_id.as_bytes());
        buf.extend_from_slice(vault_id.as_bytes());
        buf.extend_from_slice(folder_id.as_bytes());
        buf.extend_from_slice(&outer_dek_epoch.to_le_bytes());
        buf.extend_from_slice(&dek_epoch.to_le_bytes());
        buf.extend_from_slice(&row_version.to_le_bytes());
        Ok(Self(buf))
    }

    /// Build `"vaelsguard-slot-v1"` AAD for `vault_key_slot.wrapped_dek`.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    #[allow(clippy::too_many_arguments)]
    pub fn key_slot(
        tenant_id: Id,
        vault_id: Id,
        slot_layer: SlotLayer,
        slot_id: Id,
        dek_id: Id,
        dek_epoch: u32,
        principal_kind: PrincipalKind,
        principal_id: Id,
        recipient_key_id: Option<Id>,
    ) -> Result<Self, SealError> {
        let mut buf = Vec::with_capacity(140);
        push_u8_str(&mut buf, "vaelsguard-slot-v1")?;
        buf.extend_from_slice(tenant_id.as_bytes());
        buf.extend_from_slice(vault_id.as_bytes());
        push_u8_str(&mut buf, slot_layer.as_str())?;
        buf.extend_from_slice(slot_id.as_bytes());
        buf.extend_from_slice(dek_id.as_bytes());
        buf.extend_from_slice(&dek_epoch.to_le_bytes());
        push_u8_str(&mut buf, principal_kind.as_str())?;
        buf.extend_from_slice(principal_id.as_bytes());
        push_opt_uuid(&mut buf, recipient_key_id);
        Ok(Self(buf))
    }

    /// Build `"vaelsguard-keybackup-v1"` AAD for `vault_principal_key.encrypted_private_bundle` (`0x13`).
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    pub fn key_backup(
        tenant_id: Id,
        principal_kind: PrincipalKind,
        principal_id: Id,
        key_id: Id,
        key_epoch: u32,
    ) -> Result<Self, SealError> {
        let mut buf = Vec::with_capacity(92);
        push_u8_str(&mut buf, "vaelsguard-keybackup-v1")?;
        buf.extend_from_slice(tenant_id.as_bytes());
        push_u8_str(&mut buf, principal_kind.as_str())?;
        buf.extend_from_slice(principal_id.as_bytes());
        buf.extend_from_slice(key_id.as_bytes());
        buf.extend_from_slice(&key_epoch.to_le_bytes());
        Ok(Self(buf))
    }

    /// Build `"vaelsguard-local-unlock-v1"` AAD for `vault_local_unlock_slot.wrapped_local_mk` (`0x14`).
    ///
    /// Binds the database identifier, slot ID, SHA-256 digest of the canonical factor manifest,
    /// and master key epoch.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if serialization fails.
    pub fn local_mk(
        db_id: &[u8; 16],
        slot_id: Id,
        manifest_sha256: &[u8; 32],
        mk_epoch: u32,
    ) -> Result<Self, SealError> {
        let mut buf = Vec::with_capacity(96);
        push_u8_str(&mut buf, "vaelsguard-local-unlock-v1")?;
        buf.extend_from_slice(db_id);
        buf.extend_from_slice(slot_id.as_bytes());
        buf.extend_from_slice(manifest_sha256);
        buf.extend_from_slice(&mk_epoch.to_le_bytes());
        Ok(Self(buf))
    }

    /// Build `"vaelsguard-attach-v1"` AAD for `vault_attachments.ciphertext` (single/inner layer).
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if serialization fails.
    pub fn attachment(
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
        attachment_id: Id,
        dek_id: Id,
        dek_epoch: u32,
    ) -> Result<Self, SealError> {
        let mut buf = Vec::with_capacity(112);
        push_u8_str(&mut buf, "vaelsguard-attach-v1")?;
        buf.extend_from_slice(tenant_id.as_bytes());
        buf.extend_from_slice(vault_id.as_bytes());
        buf.extend_from_slice(secret_id.as_bytes());
        buf.extend_from_slice(attachment_id.as_bytes());
        buf.extend_from_slice(dek_id.as_bytes());
        buf.extend_from_slice(&dek_epoch.to_le_bytes());
        Ok(Self(buf))
    }

    /// Build `"vaelsguard-attach-meta-v1"` AAD for `vault_attachments.meta_cipher` (single/inner layer).
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if serialization fails.
    pub fn attachment_meta(
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
        attachment_id: Id,
        dek_id: Id,
        dek_epoch: u32,
    ) -> Result<Self, SealError> {
        let mut buf = Vec::with_capacity(112);
        push_u8_str(&mut buf, "vaelsguard-attach-meta-v1")?;
        buf.extend_from_slice(tenant_id.as_bytes());
        buf.extend_from_slice(vault_id.as_bytes());
        buf.extend_from_slice(secret_id.as_bytes());
        buf.extend_from_slice(attachment_id.as_bytes());
        buf.extend_from_slice(dek_id.as_bytes());
        buf.extend_from_slice(&dek_epoch.to_le_bytes());
        Ok(Self(buf))
    }
}

/// Construct full AEAD associated data: `header_bytes[0..nonce_end] || u32_le(ctx.len()) || ctx`.
///
/// # Errors
/// Returns [`SealError::Oversized`] if `context_aad` exceeds `u32::MAX`.
pub fn build_full_aad(
    header_prefix: &[u8],
    context_aad: &ContextAad,
) -> Result<Vec<u8>, SealError> {
    let ctx_len = u32::try_from(context_aad.0.len()).map_err(|_| SealError::Oversized)?;
    let mut aad = Vec::with_capacity(header_prefix.len() + 4 + context_aad.0.len());
    aad.extend_from_slice(header_prefix);
    aad.extend_from_slice(&ctx_len.to_le_bytes());
    aad.extend_from_slice(&context_aad.0);
    Ok(aad)
}

fn push_u8_str(buf: &mut Vec<u8>, s: &str) -> Result<(), SealError> {
    let len = u8::try_from(s.len()).map_err(|_| SealError::InvalidInput)?;
    buf.push(len);
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

fn push_opt_uuid(buf: &mut Vec<u8>, id: Option<Id>) {
    if let Some(u) = id {
        buf.push(1);
        buf.extend_from_slice(u.as_bytes());
    } else {
        buf.push(0);
    }
}
