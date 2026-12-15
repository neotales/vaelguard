//! Domain-separated external AAD constructors (`spec/envelope-format.md` §4).
//!
//! Mark 2 content AADs are domain-separated, length-prefixed encodings binding
//! `(scope_id, vault_id, item_id, purpose_tag, seal_id, key_id, epoch)` — plus `field_id`
//! for `field` cells, `attachment_id` for `attachment` cells, and
//! `(outer_key_id, outer_epoch)` for outer `client_e2ee_double` envelopes. Mutable
//! `group_id`, `full_prefix`, and `row_version` are strictly excluded, so renaming or
//! moving a group never requires resealing secret payloads and cross-cell, cross-item,
//! or inner/outer AAD substitution fails AEAD verification.

use vaelguard_core::{Id, PrincipalKind, SlotLayer};

use crate::error::SealError;

/// Domain-separated `external_context_aad` serialized with length-prefixed tags and big-endian UUIDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextAad(Vec<u8>);

impl ContextAad {
    /// Bind a PKI CA key to its scope, CA and purpose.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if `purpose` is not 1..=64 bytes.
    pub fn pki_ca_key(scope_id: Id, ca_id: Id, purpose: &str) -> Result<Self, SealError> {
        if purpose.is_empty() || purpose.len() > 64 {
            return Err(SealError::InvalidInput);
        }
        let mut buf = Vec::with_capacity(119);
        push_u8_str(&mut buf, "vaelguard-pki-key-v1")?;
        buf.extend_from_slice(scope_id.as_bytes());
        buf.extend_from_slice(ca_id.as_bytes());
        push_u8_str(&mut buf, purpose)?;
        Ok(Self(buf))
    }

    /// Bind a KDBX blob to its scope, backend, row version and purpose.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if either string is not 1..=64 bytes.
    pub fn kdbx_blob(
        scope_id: Id,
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
        buf.extend_from_slice(scope_id.as_bytes());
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

    /// Build `"vaelguard-mk2-value"` AAD for a primary secret `value` cell (inner/single layer).
    ///
    /// Binds `(scope_id, vault_id, item_id, "value", seal_id, key_id, epoch)`; never binds
    /// mutable `group_id`, `full_prefix`, or `row_version`.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    pub fn secret_value(
        scope_id: Id,
        vault_id: Id,
        item_id: Id,
        seal_id: Id,
        key_id: Id,
        epoch: u32,
    ) -> Result<Self, SealError> {
        mk2_aad(
            "vaelguard-mk2-value",
            "value",
            scope_id,
            vault_id,
            item_id,
            None,
            seal_id,
            key_id,
            epoch,
            None,
        )
    }

    /// Build `"vaelguard-mk2-notes"` AAD for a secret `notes` cell (inner/single layer).
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    pub fn secret_notes(
        scope_id: Id,
        vault_id: Id,
        item_id: Id,
        seal_id: Id,
        key_id: Id,
        epoch: u32,
    ) -> Result<Self, SealError> {
        mk2_aad(
            "vaelguard-mk2-notes",
            "notes",
            scope_id,
            vault_id,
            item_id,
            None,
            seal_id,
            key_id,
            epoch,
            None,
        )
    }

    /// Build `"vaelguard-mk2-field"` AAD for one sealed custom `field` cell (inner/single layer).
    ///
    /// Additionally binds the immutable `field_id`.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    #[allow(clippy::too_many_arguments)]
    pub fn secret_field(
        scope_id: Id,
        vault_id: Id,
        item_id: Id,
        field_id: Id,
        seal_id: Id,
        key_id: Id,
        epoch: u32,
    ) -> Result<Self, SealError> {
        mk2_aad(
            "vaelguard-mk2-field",
            "field",
            scope_id,
            vault_id,
            item_id,
            Some(field_id),
            seal_id,
            key_id,
            epoch,
            None,
        )
    }

    /// Build `"vaelguard-mk2-attachment"` AAD for an `attachment` blob cell (inner/single layer).
    ///
    /// Additionally binds the immutable `attachment_id`.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    #[allow(clippy::too_many_arguments)]
    pub fn secret_attachment(
        scope_id: Id,
        vault_id: Id,
        item_id: Id,
        attachment_id: Id,
        seal_id: Id,
        key_id: Id,
        epoch: u32,
    ) -> Result<Self, SealError> {
        mk2_aad(
            "vaelguard-mk2-attachment",
            "attachment",
            scope_id,
            vault_id,
            item_id,
            Some(attachment_id),
            seal_id,
            key_id,
            epoch,
            None,
        )
    }

    /// Build `"vaelguard-mk2-cert"` AAD for a `vault_cert` cell (inner/single layer).
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    pub fn vault_cert(
        scope_id: Id,
        vault_id: Id,
        item_id: Id,
        seal_id: Id,
        key_id: Id,
        epoch: u32,
    ) -> Result<Self, SealError> {
        mk2_aad(
            "vaelguard-mk2-cert",
            "cert",
            scope_id,
            vault_id,
            item_id,
            None,
            seal_id,
            key_id,
            epoch,
            None,
        )
    }

    /// Build `"vaelguard-mk2-key"` AAD for a `vault_key` cell (inner/single layer).
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    pub fn vault_key(
        scope_id: Id,
        vault_id: Id,
        item_id: Id,
        seal_id: Id,
        key_id: Id,
        epoch: u32,
    ) -> Result<Self, SealError> {
        mk2_aad(
            "vaelguard-mk2-key",
            "key",
            scope_id,
            vault_id,
            item_id,
            None,
            seal_id,
            key_id,
            epoch,
            None,
        )
    }

    /// Build `"vaelguard-mk2-outer-value"` AAD for the outer `client_e2ee_double` layer
    /// wrapping a primary secret `value` envelope.
    ///
    /// Additionally binds `(outer_key_id, outer_epoch)`.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    #[allow(clippy::too_many_arguments)]
    pub fn outer_secret_value(
        scope_id: Id,
        vault_id: Id,
        item_id: Id,
        seal_id: Id,
        key_id: Id,
        epoch: u32,
        outer_key_id: Id,
        outer_epoch: u32,
    ) -> Result<Self, SealError> {
        mk2_aad(
            "vaelguard-mk2-outer-value",
            "value",
            scope_id,
            vault_id,
            item_id,
            None,
            seal_id,
            key_id,
            epoch,
            Some((outer_key_id, outer_epoch)),
        )
    }

    /// Build `"vaelguard-mk2-outer-notes"` AAD for the outer layer wrapping a `notes` envelope.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    #[allow(clippy::too_many_arguments)]
    pub fn outer_secret_notes(
        scope_id: Id,
        vault_id: Id,
        item_id: Id,
        seal_id: Id,
        key_id: Id,
        epoch: u32,
        outer_key_id: Id,
        outer_epoch: u32,
    ) -> Result<Self, SealError> {
        mk2_aad(
            "vaelguard-mk2-outer-notes",
            "notes",
            scope_id,
            vault_id,
            item_id,
            None,
            seal_id,
            key_id,
            epoch,
            Some((outer_key_id, outer_epoch)),
        )
    }

    /// Build `"vaelguard-mk2-outer-field"` AAD for the outer layer wrapping a `field` envelope.
    ///
    /// Additionally binds `field_id`, `(outer_key_id, outer_epoch)`.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    #[allow(clippy::too_many_arguments)]
    pub fn outer_secret_field(
        scope_id: Id,
        vault_id: Id,
        item_id: Id,
        field_id: Id,
        seal_id: Id,
        key_id: Id,
        epoch: u32,
        outer_key_id: Id,
        outer_epoch: u32,
    ) -> Result<Self, SealError> {
        mk2_aad(
            "vaelguard-mk2-outer-field",
            "field",
            scope_id,
            vault_id,
            item_id,
            Some(field_id),
            seal_id,
            key_id,
            epoch,
            Some((outer_key_id, outer_epoch)),
        )
    }

    /// Build `"vaelguard-mk2-outer-attachment"` AAD for the outer layer wrapping an
    /// `attachment` envelope.
    ///
    /// Additionally binds `attachment_id`, `(outer_key_id, outer_epoch)`.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    #[allow(clippy::too_many_arguments)]
    pub fn outer_secret_attachment(
        scope_id: Id,
        vault_id: Id,
        item_id: Id,
        attachment_id: Id,
        seal_id: Id,
        key_id: Id,
        epoch: u32,
        outer_key_id: Id,
        outer_epoch: u32,
    ) -> Result<Self, SealError> {
        mk2_aad(
            "vaelguard-mk2-outer-attachment",
            "attachment",
            scope_id,
            vault_id,
            item_id,
            Some(attachment_id),
            seal_id,
            key_id,
            epoch,
            Some((outer_key_id, outer_epoch)),
        )
    }

    /// Build `"vaelguard-mk2-outer-cert"` AAD for the outer layer wrapping a `vault_cert` envelope.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    #[allow(clippy::too_many_arguments)]
    pub fn outer_vault_cert(
        scope_id: Id,
        vault_id: Id,
        item_id: Id,
        seal_id: Id,
        key_id: Id,
        epoch: u32,
        outer_key_id: Id,
        outer_epoch: u32,
    ) -> Result<Self, SealError> {
        mk2_aad(
            "vaelguard-mk2-outer-cert",
            "cert",
            scope_id,
            vault_id,
            item_id,
            None,
            seal_id,
            key_id,
            epoch,
            Some((outer_key_id, outer_epoch)),
        )
    }

    /// Build `"vaelguard-mk2-outer-key"` AAD for the outer layer wrapping a `vault_key` envelope.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    #[allow(clippy::too_many_arguments)]
    pub fn outer_vault_key(
        scope_id: Id,
        vault_id: Id,
        item_id: Id,
        seal_id: Id,
        key_id: Id,
        epoch: u32,
        outer_key_id: Id,
        outer_epoch: u32,
    ) -> Result<Self, SealError> {
        mk2_aad(
            "vaelguard-mk2-outer-key",
            "key",
            scope_id,
            vault_id,
            item_id,
            None,
            seal_id,
            key_id,
            epoch,
            Some((outer_key_id, outer_epoch)),
        )
    }

    /// Build `"vaelguard-slot-v1"` AAD for `vault_key_slot.wrapped_key`.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    #[allow(clippy::too_many_arguments)]
    pub fn key_slot(
        scope_id: Id,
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
        buf.extend_from_slice(scope_id.as_bytes());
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

    /// Build `"vaelguard-keybackup-v1"` AAD for a principal key-backup envelope (`0x13`).
    ///
    /// Mark 2 name for the principal key-backup AAD; identical bytes to [`Self::key_backup`].
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    pub fn principal_key_backup(
        scope_id: Id,
        principal_kind: PrincipalKind,
        principal_id: Id,
        key_id: Id,
        key_epoch: u32,
    ) -> Result<Self, SealError> {
        Self::key_backup(scope_id, principal_kind, principal_id, key_id, key_epoch)
    }

    /// Build `"vaelguard-keybackup-v1"` AAD for a principal key-backup envelope (`0x13`).
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if a domain string exceeds `u8::MAX`.
    pub fn key_backup(
        scope_id: Id,
        principal_kind: PrincipalKind,
        principal_id: Id,
        key_id: Id,
        key_epoch: u32,
    ) -> Result<Self, SealError> {
        let mut buf = Vec::with_capacity(92);
        push_u8_str(&mut buf, "vaelguard-keybackup-v1")?;
        buf.extend_from_slice(scope_id.as_bytes());
        push_u8_str(&mut buf, principal_kind.as_str())?;
        buf.extend_from_slice(principal_id.as_bytes());
        buf.extend_from_slice(key_id.as_bytes());
        buf.extend_from_slice(&key_epoch.to_le_bytes());
        Ok(Self(buf))
    }

    /// Build `"vaelguard-local-unlock-v1"` AAD for `vault_local_unlock_slot.wrapped_local_mk` (`0x14`).
    ///
    /// Mark 2 name for the local unlock slot AAD; identical bytes to [`Self::local_mk`].
    ///
    /// Binds the database identifier, slot ID, SHA-256 digest of the canonical factor manifest,
    /// and master key epoch.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if serialization fails.
    pub fn local_unlock_slot(
        db_id: &[u8; 16],
        slot_id: Id,
        manifest_sha256: &[u8; 32],
        mk_epoch: u32,
    ) -> Result<Self, SealError> {
        Self::local_mk(db_id, slot_id, manifest_sha256, mk_epoch)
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

    /// Build `"vaelguard-vgdb1-container-v1"` AAD binding a `VGDB1` container unlock slot
    /// to its database identifier, slot ID, factor-manifest digest, and master key epoch.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if serialization fails.
    pub fn vgdb1_container(
        db_id: &[u8; 16],
        slot_id: Id,
        manifest_sha256: &[u8; 32],
        mk_epoch: u32,
    ) -> Result<Self, SealError> {
        let mut buf = Vec::with_capacity(104);
        push_u8_str(&mut buf, "vaelguard-vgdb1-container-v1")?;
        buf.extend_from_slice(db_id);
        buf.extend_from_slice(slot_id.as_bytes());
        buf.extend_from_slice(manifest_sha256);
        buf.extend_from_slice(&mk_epoch.to_le_bytes());
        Ok(Self(buf))
    }

    /// Build `"vaelguard-wrap-v1"` AAD for `vault_wrapped_response.payload_cipher`.
    ///
    /// Binds the scope, wrap row, and the row revision observed *before* a single-use
    /// consume increments it. The fixed domain separates wrapped responses from every
    /// other envelope purpose, so a ciphertext cannot be replayed into another table.
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if serialization fails.
    pub fn wrapped_response(
        scope_id: Id,
        wrap_id: Id,
        row_version: u64,
    ) -> Result<Self, SealError> {
        let mut buf = Vec::with_capacity(58);
        push_u8_str(&mut buf, "vaelguard-wrap-v1")?;
        buf.extend_from_slice(scope_id.as_bytes());
        buf.extend_from_slice(wrap_id.as_bytes());
        buf.extend_from_slice(&row_version.to_le_bytes());
        Ok(Self(buf))
    }
}

/// Build a Mark 2 content AAD: length-prefixed `domain`, then `scope_id`, `vault_id`,
/// `item_id`, length-prefixed `purpose`, optional cell id (`field_id`/`attachment_id`),
/// `seal_id`, `key_id`, little-endian `epoch`, and optional outer `(key_id, epoch)`.
#[allow(clippy::too_many_arguments)]
fn mk2_aad(
    domain: &str,
    purpose: &str,
    scope_id: Id,
    vault_id: Id,
    item_id: Id,
    cell_id: Option<Id>,
    seal_id: Id,
    key_id: Id,
    epoch: u32,
    outer: Option<(Id, u32)>,
) -> Result<ContextAad, SealError> {
    let mut buf = Vec::with_capacity(1 + domain.len() + 48 + 1 + purpose.len() + 36 + 20);
    push_u8_str(&mut buf, domain)?;
    buf.extend_from_slice(scope_id.as_bytes());
    buf.extend_from_slice(vault_id.as_bytes());
    buf.extend_from_slice(item_id.as_bytes());
    push_u8_str(&mut buf, purpose)?;
    if let Some(cell_id) = cell_id {
        buf.extend_from_slice(cell_id.as_bytes());
    }
    buf.extend_from_slice(seal_id.as_bytes());
    buf.extend_from_slice(key_id.as_bytes());
    buf.extend_from_slice(&epoch.to_le_bytes());
    if let Some((outer_key_id, outer_epoch)) = outer {
        buf.extend_from_slice(outer_key_id.as_bytes());
        buf.extend_from_slice(&outer_epoch.to_le_bytes());
    }
    Ok(ContextAad(buf))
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
    use vaelguard_core::KeyBytes;

    use super::*;
    use crate::envelope::{KeyMaterial, SealConfig, VgEnvelope};
    use crate::header::{HeaderExt, KeyKind, OpenLimits};

    fn seal_with(dek: &KeyBytes, aad: &ContextAad, plaintext: &[u8]) -> Vec<u8> {
        VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(dek),
            &HeaderExt::default(),
            aad,
            plaintext,
        )
        .expect("seal")
    }

    fn open_fails(dek: &KeyBytes, aad: &ContextAad, sealed: &[u8]) {
        assert_eq!(
            VgEnvelope::open(
                KeyMaterial::Symmetric(dek),
                KeyKind::SymmetricKey,
                &OpenLimits::standard(),
                aad,
                sealed,
            )
            .unwrap_err(),
            SealError::AuthenticationFailed
        );
    }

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
    fn wrapped_response_domain_binds_scope_wrap_and_revision() {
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

    #[test]
    fn preserved_slot_aliases_match_legacy_names() {
        let tenant = Id::now_v7();
        let principal = Id::now_v7();
        let key_id = Id::now_v7();
        assert_eq!(
            ContextAad::principal_key_backup(tenant, PrincipalKind::User, principal, key_id, 1)
                .unwrap(),
            ContextAad::key_backup(tenant, PrincipalKind::User, principal, key_id, 1).unwrap()
        );
        let slot_id = Id::now_v7();
        assert_eq!(
            ContextAad::local_unlock_slot(&[1u8; 16], slot_id, &[2u8; 32], 1).unwrap(),
            ContextAad::local_mk(&[1u8; 16], slot_id, &[2u8; 32], 1).unwrap()
        );
        assert_ne!(
            ContextAad::vgdb1_container(&[1u8; 16], slot_id, &[2u8; 32], 1).unwrap(),
            ContextAad::local_mk(&[1u8; 16], slot_id, &[2u8; 32], 1).unwrap()
        );
    }

    #[test]
    fn mk2_inner_aad_substitution_fails_aead_verification() {
        let (scope, vault, item, seal_id, key_id, field_id, attachment_id) = (
            Id::now_v7(),
            Id::now_v7(),
            Id::now_v7(),
            Id::now_v7(),
            Id::now_v7(),
            Id::now_v7(),
            Id::now_v7(),
        );
        let (outer_key, outer_epoch) = (Id::now_v7(), 1u32);
        let dek = KeyBytes::new([0x42; 32]);

        let base = ContextAad::secret_value(scope, vault, item, seal_id, key_id, 1).unwrap();
        let sealed = seal_with(&dek, &base, b"mk2-value-secret");

        // Correct AAD opens.
        let (_, opened) = VgEnvelope::open(
            KeyMaterial::Symmetric(&dek),
            KeyKind::SymmetricKey,
            &OpenLimits::standard(),
            &base,
            &sealed,
        )
        .expect("open with correct mk2 value aad");
        assert_eq!(opened.expose(), b"mk2-value-secret");

        // Cross-cell substitution (every other inner domain).
        for wrong in [
            ContextAad::secret_notes(scope, vault, item, seal_id, key_id, 1).unwrap(),
            ContextAad::secret_field(scope, vault, item, field_id, seal_id, key_id, 1).unwrap(),
            ContextAad::secret_attachment(scope, vault, item, attachment_id, seal_id, key_id, 1)
                .unwrap(),
            ContextAad::vault_cert(scope, vault, item, seal_id, key_id, 1).unwrap(),
            ContextAad::vault_key(scope, vault, item, seal_id, key_id, 1).unwrap(),
        ] {
            assert_ne!(wrong, base);
            open_fails(&dek, &wrong, &sealed);
        }

        // Cross-scope / cross-vault / cross-item / cross-seal / cross-key / cross-epoch.
        let other = Id::now_v7();
        for wrong in [
            ContextAad::secret_value(other, vault, item, seal_id, key_id, 1).unwrap(),
            ContextAad::secret_value(scope, other, item, seal_id, key_id, 1).unwrap(),
            ContextAad::secret_value(scope, vault, other, seal_id, key_id, 1).unwrap(),
            ContextAad::secret_value(scope, vault, item, other, key_id, 1).unwrap(),
            ContextAad::secret_value(scope, vault, item, seal_id, other, 1).unwrap(),
            ContextAad::secret_value(scope, vault, item, seal_id, key_id, 2).unwrap(),
            // Swapped scope/vault must not collide with the base encoding.
            ContextAad::secret_value(vault, scope, item, seal_id, key_id, 1).unwrap(),
        ] {
            assert_ne!(wrong, base);
            open_fails(&dek, &wrong, &sealed);
        }

        // Cross-field and cross-attachment substitution on their own cells.
        let field_aad =
            ContextAad::secret_field(scope, vault, item, field_id, seal_id, key_id, 1).unwrap();
        let field_sealed = seal_with(&dek, &field_aad, b"field-secret");
        open_fails(
            &dek,
            &ContextAad::secret_field(scope, vault, item, other, seal_id, key_id, 1).unwrap(),
            &field_sealed,
        );
        open_fails(
            &dek,
            &ContextAad::secret_field(other, vault, item, field_id, seal_id, key_id, 1).unwrap(),
            &field_sealed,
        );
        open_fails(
            &dek,
            &ContextAad::secret_field(scope, vault, item, field_id, seal_id, key_id, 2).unwrap(),
            &field_sealed,
        );

        let att_aad =
            ContextAad::secret_attachment(scope, vault, item, attachment_id, seal_id, key_id, 1)
                .unwrap();
        let att_sealed = seal_with(&dek, &att_aad, b"attachment-secret");
        open_fails(
            &dek,
            &ContextAad::secret_attachment(scope, vault, item, other, seal_id, key_id, 1).unwrap(),
            &att_sealed,
        );
        open_fails(&dek, &base, &att_sealed);

        // Inner-vs-outer substitution: the outer value AAD must not open the inner envelope.
        open_fails(
            &dek,
            &ContextAad::outer_secret_value(
                scope,
                vault,
                item,
                seal_id,
                key_id,
                1,
                outer_key,
                outer_epoch,
            )
            .unwrap(),
            &sealed,
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn mk2_outer_aad_substitution_fails_aead_verification() {
        let (scope, vault, item, seal_id, key_id, field_id, attachment_id, outer_key) = (
            Id::now_v7(),
            Id::now_v7(),
            Id::now_v7(),
            Id::now_v7(),
            Id::now_v7(),
            Id::now_v7(),
            Id::now_v7(),
            Id::now_v7(),
        );
        let inner_dek = KeyBytes::new([0x11; 32]);
        let outer_dek = KeyBytes::new([0x22; 32]);

        let inner_aad = ContextAad::secret_value(scope, vault, item, seal_id, key_id, 1).unwrap();
        let inner_sealed = seal_with(&inner_dek, &inner_aad, b"inner-value-secret");

        let outer_aad =
            ContextAad::outer_secret_value(scope, vault, item, seal_id, key_id, 1, outer_key, 1)
                .unwrap();
        let outer_sealed = VgEnvelope::seal(
            &SealConfig::outer_default(),
            KeyMaterial::Symmetric(&outer_dek),
            &HeaderExt::default(),
            &outer_aad,
            &inner_sealed,
        )
        .expect("seal outer");

        let (_, unwrapped) = VgEnvelope::open(
            KeyMaterial::Symmetric(&outer_dek),
            KeyKind::SymmetricKey,
            &OpenLimits::for_outer(),
            &outer_aad,
            &outer_sealed,
        )
        .expect("open outer with correct aad");
        assert_eq!(unwrapped.expose(), inner_sealed.as_slice());

        let other = Id::now_v7();
        let wrong_outer_aads = [
            // Cross-cell (outer domains).
            ContextAad::outer_secret_notes(scope, vault, item, seal_id, key_id, 1, outer_key, 1)
                .unwrap(),
            ContextAad::outer_secret_field(
                scope, vault, item, field_id, seal_id, key_id, 1, outer_key, 1,
            )
            .unwrap(),
            ContextAad::outer_secret_attachment(
                scope,
                vault,
                item,
                attachment_id,
                seal_id,
                key_id,
                1,
                outer_key,
                1,
            )
            .unwrap(),
            ContextAad::outer_vault_cert(scope, vault, item, seal_id, key_id, 1, outer_key, 1)
                .unwrap(),
            ContextAad::outer_vault_key(scope, vault, item, seal_id, key_id, 1, outer_key, 1)
                .unwrap(),
            // Cross-scope / vault / item / seal / key / epoch.
            ContextAad::outer_secret_value(other, vault, item, seal_id, key_id, 1, outer_key, 1)
                .unwrap(),
            ContextAad::outer_secret_value(scope, other, item, seal_id, key_id, 1, outer_key, 1)
                .unwrap(),
            ContextAad::outer_secret_value(scope, vault, other, seal_id, key_id, 1, outer_key, 1)
                .unwrap(),
            ContextAad::outer_secret_value(scope, vault, item, other, key_id, 1, outer_key, 1)
                .unwrap(),
            ContextAad::outer_secret_value(scope, vault, item, seal_id, other, 1, outer_key, 1)
                .unwrap(),
            ContextAad::outer_secret_value(scope, vault, item, seal_id, key_id, 2, outer_key, 1)
                .unwrap(),
            // Cross outer key / outer epoch.
            ContextAad::outer_secret_value(scope, vault, item, seal_id, key_id, 1, other, 1)
                .unwrap(),
            ContextAad::outer_secret_value(scope, vault, item, seal_id, key_id, 1, outer_key, 2)
                .unwrap(),
            // Inner AAD must not open the outer envelope.
            inner_aad.clone(),
        ];

        for wrong in wrong_outer_aads {
            assert_ne!(wrong, outer_aad);
            assert_eq!(
                VgEnvelope::open(
                    KeyMaterial::Symmetric(&outer_dek),
                    KeyKind::SymmetricKey,
                    &OpenLimits::for_outer(),
                    &wrong,
                    &outer_sealed,
                )
                .unwrap_err(),
                SealError::AuthenticationFailed
            );
        }

        // Cross-field / cross-attachment on outer field & attachment envelopes.
        let outer_field_aad = ContextAad::outer_secret_field(
            scope, vault, item, field_id, seal_id, key_id, 1, outer_key, 1,
        )
        .unwrap();
        let outer_field_sealed = VgEnvelope::seal(
            &SealConfig::outer_default(),
            KeyMaterial::Symmetric(&outer_dek),
            &HeaderExt::default(),
            &outer_field_aad,
            &inner_sealed,
        )
        .expect("seal outer field");
        assert_eq!(
            VgEnvelope::open(
                KeyMaterial::Symmetric(&outer_dek),
                KeyKind::SymmetricKey,
                &OpenLimits::for_outer(),
                &ContextAad::outer_secret_field(
                    scope, vault, item, other, seal_id, key_id, 1, outer_key, 1,
                )
                .unwrap(),
                &outer_field_sealed,
            )
            .unwrap_err(),
            SealError::AuthenticationFailed
        );

        let outer_att_aad = ContextAad::outer_secret_attachment(
            scope,
            vault,
            item,
            attachment_id,
            seal_id,
            key_id,
            1,
            outer_key,
            1,
        )
        .unwrap();
        let outer_att_sealed = VgEnvelope::seal(
            &SealConfig::outer_default(),
            KeyMaterial::Symmetric(&outer_dek),
            &HeaderExt::default(),
            &outer_att_aad,
            &inner_sealed,
        )
        .expect("seal outer attachment");
        assert_eq!(
            VgEnvelope::open(
                KeyMaterial::Symmetric(&outer_dek),
                KeyKind::SymmetricKey,
                &OpenLimits::for_outer(),
                &ContextAad::outer_secret_attachment(
                    scope, vault, item, other, seal_id, key_id, 1, outer_key, 1,
                )
                .unwrap(),
                &outer_att_sealed,
            )
            .unwrap_err(),
            SealError::AuthenticationFailed
        );
    }

    #[test]
    fn mk2_domains_are_pairwise_distinct() {
        let (scope, vault, item, seal_id, key_id, field_id, attachment_id, outer_key) = (
            Id::now_v7(),
            Id::now_v7(),
            Id::now_v7(),
            Id::now_v7(),
            Id::now_v7(),
            Id::now_v7(),
            Id::now_v7(),
            Id::now_v7(),
        );
        let aads = [
            ContextAad::secret_value(scope, vault, item, seal_id, key_id, 1).unwrap(),
            ContextAad::secret_notes(scope, vault, item, seal_id, key_id, 1).unwrap(),
            ContextAad::secret_field(scope, vault, item, field_id, seal_id, key_id, 1).unwrap(),
            ContextAad::secret_attachment(scope, vault, item, attachment_id, seal_id, key_id, 1)
                .unwrap(),
            ContextAad::vault_cert(scope, vault, item, seal_id, key_id, 1).unwrap(),
            ContextAad::vault_key(scope, vault, item, seal_id, key_id, 1).unwrap(),
            ContextAad::outer_secret_value(scope, vault, item, seal_id, key_id, 1, outer_key, 1)
                .unwrap(),
            ContextAad::outer_secret_notes(scope, vault, item, seal_id, key_id, 1, outer_key, 1)
                .unwrap(),
            ContextAad::outer_secret_field(
                scope, vault, item, field_id, seal_id, key_id, 1, outer_key, 1,
            )
            .unwrap(),
            ContextAad::outer_secret_attachment(
                scope,
                vault,
                item,
                attachment_id,
                seal_id,
                key_id,
                1,
                outer_key,
                1,
            )
            .unwrap(),
            ContextAad::outer_vault_cert(scope, vault, item, seal_id, key_id, 1, outer_key, 1)
                .unwrap(),
            ContextAad::outer_vault_key(scope, vault, item, seal_id, key_id, 1, outer_key, 1)
                .unwrap(),
        ];
        for (i, left) in aads.iter().enumerate() {
            for right in &aads[i + 1..] {
                assert_ne!(left, right);
            }
        }
        // Domain strings themselves are the first length-prefixed field.
        assert_eq!(&aads[0].as_bytes()[1..20], b"vaelguard-mk2-value");
        assert!(
            aads[11]
                .as_bytes()
                .windows(b"vaelguard-mk2-outer-key".len())
                .any(|window| window == b"vaelguard-mk2-outer-key")
        );
    }
}
