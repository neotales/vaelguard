//! Domain-separated external AAD constructors (`spec/envelope-format.md` §4).

use vaelguard_core::{Id, PrincipalKind, SlotLayer, VaultSecretKind};

use crate::error::SealError;

/// Domain-separated `external_context_aad` serialized with length-prefixed tags and big-endian UUIDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextAad(Vec<u8>);

impl ContextAad {
    /// Bind a PKI CA key to its tenant, CA and purpose.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if `purpose` is not 1..=64 bytes.
    pub fn pki_ca_key(tenant_id: Id, ca_id: Id, purpose: &str) -> Result<Self, SealError> {
        if purpose.is_empty() || purpose.len() > 64 {
            return Err(SealError::InvalidInput);
        }
        let mut buf = Vec::with_capacity(119);
        push_u8_str(&mut buf, "vaelguard-pki-key-v1")?;
        buf.extend_from_slice(tenant_id.as_bytes());
        buf.extend_from_slice(ca_id.as_bytes());
        push_u8_str(&mut buf, purpose)?;
        Ok(Self(buf))
    }

    /// Bind a KDBX blob to its tenant, backend, row version and purpose.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if either string is not 1..=64 bytes.
    pub fn kdbx_blob(
        tenant_id: Id,
        backend_name: &str,
        row_version: u64,
        purpose: &str,
    ) -> Result<Self, SealError> {
        if backend_name.is_empty()
            || backend_name.len() > 64
            || purpose.is_empty()
            || purpose.len() > 64
        {
            return Err(SealError::InvalidInput);
        }
        let mut buf = Vec::with_capacity(178);
        push_u8_str(&mut buf, "vaelguard-kdbx-blob-v1")?;
        buf.extend_from_slice(tenant_id.as_bytes());
        push_u8_str(&mut buf, backend_name)?;
        buf.extend_from_slice(&row_version.to_le_bytes());
        push_u8_str(&mut buf, purpose)?;
        Ok(Self(buf))
    }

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

    /// Build `"vaelguard-v1"` AAD for `vault_secret_versions.ciphertext` (single/inner layer).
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
        push_u8_str(&mut buf, "vaelguard-v1")?;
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

    /// Build `"vaelguard-meta-v1"` AAD for `vault_secrets.metadata_cipher` (single/inner layer).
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
        push_u8_str(&mut buf, "vaelguard-meta-v1")?;
        buf.extend_from_slice(tenant_id.as_bytes());
        buf.extend_from_slice(vault_id.as_bytes());
        push_opt_uuid(&mut buf, folder_id);
        push_u8_str(&mut buf, secret_kind.as_str())?;
        buf.extend_from_slice(secret_id.as_bytes());
        buf.extend_from_slice(&dek_epoch.to_le_bytes());
        buf.extend_from_slice(&row_version.to_le_bytes());
        Ok(Self(buf))
    }

    /// Build `"vaelguard-folder-v1"` AAD for `vault_folder.label_cipher` (single/inner layer).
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
        push_u8_str(&mut buf, "vaelguard-folder-v1")?;
        buf.extend_from_slice(tenant_id.as_bytes());
        buf.extend_from_slice(vault_id.as_bytes());
        buf.extend_from_slice(folder_id.as_bytes());
        buf.extend_from_slice(&dek_epoch.to_le_bytes());
        buf.extend_from_slice(&row_version.to_le_bytes());
        Ok(Self(buf))
    }

    /// Build `"vaelguard-outer-v1"` AAD for outer at-rest wrapping of `vault_secret_versions.ciphertext`.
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
        push_u8_str(&mut buf, "vaelguard-outer-v1")?;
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

    /// Build `"vaelguard-outer-meta-v1"` AAD for outer at-rest wrapping of `vault_secrets.metadata_cipher`.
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
        push_u8_str(&mut buf, "vaelguard-outer-meta-v1")?;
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

    /// Build `"vaelguard-outer-folder-v1"` AAD for outer at-rest wrapping of `vault_folder.label_cipher`.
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
        push_u8_str(&mut buf, "vaelguard-outer-folder-v1")?;
        buf.extend_from_slice(tenant_id.as_bytes());
        buf.extend_from_slice(vault_id.as_bytes());
        buf.extend_from_slice(folder_id.as_bytes());
        buf.extend_from_slice(&outer_dek_epoch.to_le_bytes());
        buf.extend_from_slice(&dek_epoch.to_le_bytes());
        buf.extend_from_slice(&row_version.to_le_bytes());
        Ok(Self(buf))
    }

    /// Build `"vaelguard-slot-v1"` AAD for `vault_key_slot.wrapped_dek`.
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
        push_u8_str(&mut buf, "vaelguard-slot-v1")?;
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

    /// Build `"vaelguard-keybackup-v1"` AAD for `vault_principal_key.encrypted_private_bundle` (`0x13`).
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
        push_u8_str(&mut buf, "vaelguard-keybackup-v1")?;
        buf.extend_from_slice(tenant_id.as_bytes());
        push_u8_str(&mut buf, principal_kind.as_str())?;
        buf.extend_from_slice(principal_id.as_bytes());
        buf.extend_from_slice(key_id.as_bytes());
        buf.extend_from_slice(&key_epoch.to_le_bytes());
        Ok(Self(buf))
    }

    /// Build `"vaelguard-local-unlock-v1"` AAD for `vault_local_unlock_slot.wrapped_local_mk` (`0x14`).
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
        push_u8_str(&mut buf, "vaelguard-local-unlock-v1")?;
        buf.extend_from_slice(db_id);
        buf.extend_from_slice(slot_id.as_bytes());
        buf.extend_from_slice(manifest_sha256);
        buf.extend_from_slice(&mk_epoch.to_le_bytes());
        Ok(Self(buf))
    }

    /// Build `"vaelguard-wrap-v1"` AAD for `vault_wrapped_response.payload_cipher`.
    ///
    /// Binds the tenant, wrap row, and the row revision observed *before* a single-use
    /// consume increments it. The fixed domain separates wrapped responses from every
    /// other envelope purpose, so a ciphertext cannot be replayed into another table.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if serialization fails.
    pub fn wrapped_response(
        tenant_id: Id,
        wrap_id: Id,
        row_version: u64,
    ) -> Result<Self, SealError> {
        let mut buf = Vec::with_capacity(58);
        push_u8_str(&mut buf, "vaelguard-wrap-v1")?;
        buf.extend_from_slice(tenant_id.as_bytes());
        buf.extend_from_slice(wrap_id.as_bytes());
        buf.extend_from_slice(&row_version.to_le_bytes());
        Ok(Self(buf))
    }

    /// Build `"vaelguard-attach-v1"` AAD for `vault_attachments.ciphertext` (single/inner layer).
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
        push_u8_str(&mut buf, "vaelguard-attach-v1")?;
        buf.extend_from_slice(tenant_id.as_bytes());
        buf.extend_from_slice(vault_id.as_bytes());
        buf.extend_from_slice(secret_id.as_bytes());
        buf.extend_from_slice(attachment_id.as_bytes());
        buf.extend_from_slice(dek_id.as_bytes());
        buf.extend_from_slice(&dek_epoch.to_le_bytes());
        Ok(Self(buf))
    }

    /// Build `"vaelguard-attach-meta-v1"` AAD for `vault_attachments.meta_cipher` (single/inner layer).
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
        push_u8_str(&mut buf, "vaelguard-attach-meta-v1")?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_domains_bind_each_field() {
        let tenant = Id::now_v7();
        let other = Id::now_v7();
        let ca = Id::now_v7();
        let pki = ContextAad::pki_ca_key(tenant, ca, "key").unwrap();
        let blob = ContextAad::kdbx_blob(tenant, "backend", 1, "key").unwrap();
        assert_ne!(pki, blob);
        assert_ne!(pki, ContextAad::pki_ca_key(other, ca, "key").unwrap());
        assert_ne!(pki, ContextAad::pki_ca_key(tenant, other, "key").unwrap());
        assert_ne!(pki, ContextAad::pki_ca_key(tenant, ca, "other").unwrap());
        assert_ne!(
            blob,
            ContextAad::kdbx_blob(other, "backend", 1, "key").unwrap()
        );
        assert_ne!(
            blob,
            ContextAad::kdbx_blob(tenant, "other", 1, "key").unwrap()
        );
        assert_ne!(
            blob,
            ContextAad::kdbx_blob(tenant, "backend", 2, "key").unwrap()
        );
        assert_ne!(
            blob,
            ContextAad::kdbx_blob(tenant, "backend", 1, "other").unwrap()
        );
    }

    #[test]
    fn wrapped_response_domain_binds_tenant_wrap_and_revision() {
        let tenant = Id::now_v7();
        let wrap = Id::now_v7();
        let aad = ContextAad::wrapped_response(tenant, wrap, 0).unwrap();
        assert!(aad.as_bytes().starts_with(&[17]));
        assert_eq!(&aad.as_bytes()[1..18], b"vaelguard-wrap-v1");
        assert_ne!(
            aad,
            ContextAad::wrapped_response(Id::now_v7(), wrap, 0).unwrap()
        );
        assert_ne!(
            aad,
            ContextAad::wrapped_response(tenant, Id::now_v7(), 0).unwrap()
        );
        assert_ne!(aad, ContextAad::wrapped_response(tenant, wrap, 1).unwrap());
    }

    #[test]
    fn new_domains_check_string_byte_lengths() {
        let tenant = Id::now_v7();
        let ca = Id::now_v7();
        for invalid in ["", &"x".repeat(65), &"é".repeat(33)] {
            assert_eq!(
                ContextAad::pki_ca_key(tenant, ca, invalid),
                Err(SealError::InvalidInput)
            );
            assert_eq!(
                ContextAad::kdbx_blob(tenant, invalid, 0, "key"),
                Err(SealError::InvalidInput)
            );
            assert_eq!(
                ContextAad::kdbx_blob(tenant, "backend", 0, invalid),
                Err(SealError::InvalidInput)
            );
        }
        assert!(ContextAad::pki_ca_key(tenant, ca, &"x".repeat(64)).is_ok());
        assert!(ContextAad::kdbx_blob(tenant, &"x".repeat(64), 0, &"x".repeat(64)).is_ok());
    }
}
