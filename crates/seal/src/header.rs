//! `VG01` binary header parsing, pre-KDF `DoS` bounds, `KeyKind` gating, and canonical TLV `header_ext`.

use subtle::ConstantTimeEq;
use vaelsguard_core::{Id, PrincipalKind, validate_uuid_v7};

use crate::error::SealError;

/// `VG01` 4-byte ASCII magic header.
pub const VG01_MAGIC: [u8; 4] = *b"VG01";
/// Supported `VG01` format version (`1`).
pub const VG01_FORMAT_VER: u16 = 1;
/// Fixed header size in bytes (`12`).
pub const FIXED_HEADER_LEN: usize = 12;
/// AEAD authentication tag length (`16` bytes).
pub const AEAD_TAG_LEN: usize = 16;
/// Absolute minimum valid `VG01` envelope length (`12 + 22 + 12 + 16 = 62` bytes).
pub const MIN_ENVELOPE_BYTES: usize = 62;
/// Default maximum `VG01` envelope length (`128 KiB`).
pub const MAX_ENVELOPE_BYTES: usize = 131_072;
/// Maximum `kdf_params` length in bytes.
pub const MAX_KDF_PARAMS_BYTES: usize = 256;
/// Maximum `header_ext` TLV length in bytes.
pub const MAX_HEADER_EXT_BYTES: usize = 1024;
/// Maximum decoded plaintext length for single-layer / inner envelopes (`66,560` bytes).
pub const MAX_DECODED_INNER_BYTES: usize = 66_560;
/// Maximum decoded inner-envelope length for outer `client_e2ee_double` envelopes (`68,608` bytes).
pub const MAX_DECODED_OUTER_BYTES: usize = 68_608;
/// Maximum decoded attachment plaintext length (`16 MiB`).
pub const MAX_ATTACHMENT_PLAINTEXT_BYTES: usize = 16_777_216;
/// Maximum `VG01` attachment envelope length (`16 MiB + 2184` bytes overhead headroom).
pub const MAX_ATTACHMENT_ENVELOPE_BYTES: usize = 16_779_400;

/// Critical TLV bit (`0x8000`).
pub const TLV_CRITICAL_BIT: u16 = 0x8000;
/// Non-critical `key_hint` TLV tag (`0x0001`).
pub const TLV_KEY_HINT: u16 = 0x0001;
/// Critical `kek_id` TLV tag (`0x8001`).
pub const TLV_KEK_ID: u16 = 0x8001;
/// Critical `dek_epoch` TLV tag (`0x8002`).
pub const TLV_DEK_EPOCH: u16 = 0x8002;
/// Critical `slot_id` TLV tag (`0x8003`).
pub const TLV_SLOT_ID: u16 = 0x8003;
/// Critical `dek_id` TLV tag (`0x8004`).
pub const TLV_DEK_ID: u16 = 0x8004;
/// Critical `recipient_key_id` TLV tag (`0x8005`).
pub const TLV_RECIPIENT_KEY_ID: u16 = 0x8005;

/// AEAD cipher registry (`cipher_id: u8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CipherId {
    /// `XChaCha20-Poly1305` (`1`, 24-byte nonce, default write cipher).
    XChaCha20Poly1305 = 1,
    /// `AES-256-GCM` (`2`, 12-byte nonce, opt-in profile).
    Aes256Gcm = 2,
}

impl CipherId {
    /// Decode from raw header byte.
    ///
    /// # Errors
    /// Returns [`SealError::UnsupportedCipher`] for unknown cipher IDs.
    pub const fn from_byte(b: u8) -> Result<Self, SealError> {
        match b {
            1 => Ok(Self::XChaCha20Poly1305),
            2 => Ok(Self::Aes256Gcm),
            _ => Err(SealError::UnsupportedCipher),
        }
    }

    /// Nonce length in bytes (`24` for XChaCha20-Poly1305, `12` for AES-256-GCM).
    #[must_use]
    pub const fn nonce_len(self) -> usize {
        match self {
            Self::XChaCha20Poly1305 => 24,
            Self::Aes256Gcm => 12,
        }
    }
}

/// KDF / key-agreement registry (`kdf_id: u8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KdfId {
    /// `HKDF-SHA256` (`0`) for high-entropy 32-byte symmetric keys.
    HkdfSha256 = 0,
    /// `Argon2id` (`1`) for passphrases and backups.
    Argon2id = 1,
    /// `PBKDF2-HMAC` (`2`) for compatibility passphrase profiles.
    Pbkdf2Hmac = 2,
    /// `X25519 + HKDF-SHA256` (`3`) for asymmetric key slots.
    X25519HkdfSha256 = 3,
}

impl KdfId {
    /// Decode from raw header byte.
    ///
    /// # Errors
    /// Returns [`SealError::UnsupportedKdf`] for unknown KDF IDs.
    pub const fn from_byte(b: u8) -> Result<Self, SealError> {
        match b {
            0 => Ok(Self::HkdfSha256),
            1 => Ok(Self::Argon2id),
            2 => Ok(Self::Pbkdf2Hmac),
            3 => Ok(Self::X25519HkdfSha256),
            _ => Err(SealError::UnsupportedKdf),
        }
    }
}

/// Explicit caller key-type gate checked BEFORE allocating buffers or running any KDF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyKind {
    /// High-entropy 32-byte symmetric key (`kdf_id IN {0}`).
    SymmetricKey,
    /// User passphrase (`kdf_id IN {1, 2}`, further gated by `OpenLimits::allow_pbkdf2`).
    Passphrase,
    /// Recipient X25519 private key (`kdf_id IN {3}`).
    X25519,
}

impl KeyKind {
    /// Check whether `kdf_id` is permitted for this `KeyKind`.
    #[must_use]
    pub const fn allows(self, kdf_id: KdfId) -> bool {
        match self {
            Self::SymmetricKey => matches!(kdf_id, KdfId::HkdfSha256),
            Self::Passphrase => matches!(kdf_id, KdfId::Argon2id | KdfId::Pbkdf2Hmac),
            Self::X25519 => matches!(kdf_id, KdfId::X25519HkdfSha256),
        }
    }
}

/// PBKDF2-HMAC hash algorithm (`kdf_id = 2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Pbkdf2Hash {
    /// HMAC-SHA256 (`1`, minimum `310_000` iterations).
    Sha256 = 1,
    /// HMAC-SHA512 (`2`, minimum `210_000` iterations).
    Sha512 = 2,
}

impl Pbkdf2Hash {
    /// Decode from `hash_id` byte.
    ///
    /// # Errors
    /// Returns [`SealError::Corrupt`] for unknown hash IDs.
    pub const fn from_byte(b: u8) -> Result<Self, SealError> {
        match b {
            1 => Ok(Self::Sha256),
            2 => Ok(Self::Sha512),
            _ => Err(SealError::Corrupt),
        }
    }
}

/// Parsed `kdf_params` section strictly matching `kdf_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KdfParams {
    /// `kdf_id = 0`: 32-byte CSPRNG salt.
    HkdfSha256 {
        /// 32-byte HKDF salt.
        salt: [u8; 32],
    },
    /// `kdf_id = 1`: Argon2id v0x13 parameters + salt (`16..=64` bytes).
    Argon2id {
        /// Memory cost in KiB.
        mem_kib: u32,
        /// Iteration count (`t_cost`).
        time: u32,
        /// Parallelism lanes (`p_cost`).
        parallelism: u32,
        /// Per-envelope salt (`16..=64` bytes).
        salt: Vec<u8>,
    },
    /// `kdf_id = 2`: PBKDF2-HMAC parameters + salt (`16..=64` bytes).
    Pbkdf2Hmac {
        /// Underlying SHA-2 HMAC hash.
        hash: Pbkdf2Hash,
        /// Iteration count (`>= 310_000` for SHA-256, `>= 210_000` for SHA-512).
        iterations: u32,
        /// Per-envelope salt (`16..=64` bytes).
        salt: Vec<u8>,
    },
    /// `kdf_id = 3`: ephemeral X25519 public key + 32-byte HKDF salt.
    X25519HkdfSha256 {
        /// Ephemeral X25519 public key (verified non-zero).
        ephem_pub: [u8; 32],
        /// 32-byte HKDF salt.
        salt: [u8; 32],
    },
}

impl KdfParams {
    /// Serialized byte length of `kdf_params`.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::HkdfSha256 { .. } => 33,
            Self::Argon2id { salt, .. } => 13 + salt.len(),
            Self::Pbkdf2Hmac { salt, .. } => 6 + salt.len(),
            Self::X25519HkdfSha256 { .. } => 65,
        }
    }

    /// Encode `kdf_params` into `out`.
    ///
    /// # Panics
    /// Panics if `Argon2id` or `Pbkdf2Hmac` salt length exceeds `u8::MAX` (255 bytes).
    pub fn write_to(&self, out: &mut Vec<u8>) {
        match self {
            Self::HkdfSha256 { salt } => {
                out.push(32);
                out.extend_from_slice(salt);
            }
            Self::Argon2id {
                mem_kib,
                time,
                parallelism,
                salt,
            } => {
                out.push(u8::try_from(salt.len()).expect("validated 16..=64"));
                out.extend_from_slice(&mem_kib.to_le_bytes());
                out.extend_from_slice(&time.to_le_bytes());
                out.extend_from_slice(&parallelism.to_le_bytes());
                out.extend_from_slice(salt);
            }
            Self::Pbkdf2Hmac {
                hash,
                iterations,
                salt,
            } => {
                out.push(*hash as u8);
                out.push(u8::try_from(salt.len()).expect("validated 16..=64"));
                out.extend_from_slice(&iterations.to_le_bytes());
                out.extend_from_slice(salt);
            }
            Self::X25519HkdfSha256 { ephem_pub, salt } => {
                out.extend_from_slice(ephem_pub);
                out.push(32);
                out.extend_from_slice(salt);
            }
        }
    }
}

/// Authenticated canonical TLV extensions inside `VG01` `header_ext`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeaderExt {
    /// Non-critical `0x0001`: non-secret ASCII hint (`1..=64`, `0x20..=0x7E`).
    pub key_hint: Option<String>,
    /// Critical `0x8001`: server KEK identifier (`1..=64`, `[a-zA-Z0-9._-]`).
    pub kek_id: Option<String>,
    /// Critical `0x8002`: DEK epoch (`>= 1`).
    pub dek_epoch: Option<u32>,
    /// Critical `0x8003`: `vault_key_slot.id` (`UUIDv7`).
    pub slot_id: Option<Id>,
    /// Critical `0x8004`: DEK `UUIDv7`.
    pub dek_id: Option<Id>,
    /// Critical `0x8005`: recipient `vault_principal_key.id` (`UUIDv7`).
    pub recipient_key_id: Option<Id>,
    /// Unknown non-critical TLVs preserved in ascending tag order for canonical re-serialization.
    pub unknown_non_critical: Vec<(u16, Vec<u8>)>,
}

impl HeaderExt {
    /// Serialize all fields into canonical strictly ascending TLV order (`<= 1024` bytes).
    ///
    /// # Errors
    /// Returns [`SealError::Corrupt`] or [`SealError::Oversized`] if any value violates TLV
    /// validation rules or total length exceeds `1024` bytes.
    pub fn encode(&self) -> Result<Vec<u8>, SealError> {
        let mut entries: Vec<(u16, Vec<u8>)> = Vec::new();
        if let Some(hint) = &self.key_hint {
            validate_key_hint(hint.as_bytes())?;
            entries.push((TLV_KEY_HINT, hint.as_bytes().to_vec()));
        }
        for (tag, val) in &self.unknown_non_critical {
            if (*tag & TLV_CRITICAL_BIT) != 0 || is_known_tlv(*tag) {
                return Err(SealError::Corrupt);
            }
            entries.push((*tag, val.clone()));
        }
        if let Some(kek_id) = &self.kek_id {
            validate_kek_id(kek_id.as_bytes())?;
            entries.push((TLV_KEK_ID, kek_id.as_bytes().to_vec()));
        }
        if let Some(epoch) = self.dek_epoch {
            if epoch < 1 {
                return Err(SealError::Corrupt);
            }
            entries.push((TLV_DEK_EPOCH, epoch.to_le_bytes().to_vec()));
        }
        if let Some(slot_id) = self.slot_id {
            if !validate_uuid_v7(slot_id) {
                return Err(SealError::Corrupt);
            }
            entries.push((TLV_SLOT_ID, slot_id.as_bytes().to_vec()));
        }
        if let Some(dek_id) = self.dek_id {
            if !validate_uuid_v7(dek_id) {
                return Err(SealError::Corrupt);
            }
            entries.push((TLV_DEK_ID, dek_id.as_bytes().to_vec()));
        }
        if let Some(recipient_key_id) = self.recipient_key_id {
            if !validate_uuid_v7(recipient_key_id) {
                return Err(SealError::Corrupt);
            }
            entries.push((TLV_RECIPIENT_KEY_ID, recipient_key_id.as_bytes().to_vec()));
        }

        entries.sort_by_key(|(tag, _)| *tag);
        // Reject duplicate unknown tags.
        for pair in entries.windows(2) {
            if pair[0].0 == pair[1].0 {
                return Err(SealError::Corrupt);
            }
        }

        let mut total_len = 0usize;
        for (_, val) in &entries {
            if val.len() > usize::from(u16::MAX) {
                return Err(SealError::Oversized);
            }
            let entry_len = 4usize.checked_add(val.len()).ok_or(SealError::Oversized)?;
            total_len = total_len
                .checked_add(entry_len)
                .ok_or(SealError::Oversized)?;
        }
        if total_len > MAX_HEADER_EXT_BYTES {
            return Err(SealError::Oversized);
        }

        let mut out = Vec::with_capacity(total_len);
        for (tag, val) in entries {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(
                &u16::try_from(val.len())
                    .map_err(|_| SealError::Oversized)?
                    .to_le_bytes(),
            );
            out.extend_from_slice(&val);
        }
        Ok(out)
    }

    /// Parse canonical TLV sequence from an exact `header_ext` slice.
    ///
    /// # Errors
    /// Returns [`SealError::Corrupt`] for unsorted/duplicate tags, truncated entries, or
    /// malformed known tags, and [`SealError::UnsupportedHeaderExtension`] for unknown
    /// critical (`0x8000`) tags.
    pub fn decode(bytes: &[u8]) -> Result<Self, SealError> {
        if bytes.len() > MAX_HEADER_EXT_BYTES {
            return Err(SealError::Oversized);
        }
        let mut ext = Self::default();
        let mut pos = 0usize;
        let mut prev_tag: Option<u16> = None;

        while pos < bytes.len() {
            if bytes.len().checked_sub(pos).is_none_or(|rem| rem < 4) {
                return Err(SealError::Corrupt);
            }
            let tag = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
            let len = usize::from(u16::from_le_bytes([bytes[pos + 2], bytes[pos + 3]]));
            pos = pos.checked_add(4).ok_or(SealError::Corrupt)?;
            if bytes.len().checked_sub(pos).is_none_or(|rem| rem < len) {
                return Err(SealError::Corrupt);
            }
            if let Some(prev) = prev_tag
                && tag <= prev
            {
                return Err(SealError::Corrupt);
            }
            prev_tag = Some(tag);

            let end = pos.checked_add(len).ok_or(SealError::Corrupt)?;
            let val = &bytes[pos..end];
            pos = end;

            match tag {
                TLV_KEY_HINT => {
                    validate_key_hint(val)?;
                    let s = std::str::from_utf8(val).map_err(|_| SealError::Corrupt)?;
                    ext.key_hint = Some(s.to_owned());
                }
                TLV_KEK_ID => {
                    validate_kek_id(val)?;
                    let s = std::str::from_utf8(val).map_err(|_| SealError::Corrupt)?;
                    ext.kek_id = Some(s.to_owned());
                }
                TLV_DEK_EPOCH => {
                    if val.len() != 4 {
                        return Err(SealError::Corrupt);
                    }
                    let epoch = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
                    if epoch < 1 {
                        return Err(SealError::Corrupt);
                    }
                    ext.dek_epoch = Some(epoch);
                }
                TLV_SLOT_ID => ext.slot_id = Some(parse_uuid_v7_bytes(val)?),
                TLV_DEK_ID => ext.dek_id = Some(parse_uuid_v7_bytes(val)?),
                TLV_RECIPIENT_KEY_ID => ext.recipient_key_id = Some(parse_uuid_v7_bytes(val)?),
                _ if (tag & TLV_CRITICAL_BIT) != 0 => {
                    return Err(SealError::UnsupportedHeaderExtension);
                }
                _ => {
                    ext.unknown_non_critical.push((tag, val.to_vec()));
                }
            }
        }
        Ok(ext)
    }

    /// Cross-check TLVs for a `vault_secret_versions.ciphertext` envelope (inner/single or outer).
    ///
    /// # Errors
    /// Returns [`SealError::Corrupt`] if `dek_epoch`/`dek_id` mismatch or slot-only TLVs appear.
    pub fn validate_secret_version(
        &self,
        expected_dek_id: Id,
        expected_epoch: u32,
    ) -> Result<(), SealError> {
        if self.kek_id.is_some() || self.slot_id.is_some() || self.recipient_key_id.is_some() {
            return Err(SealError::Corrupt);
        }
        if self.dek_epoch != Some(expected_epoch) || self.dek_id != Some(expected_dek_id) {
            return Err(SealError::Corrupt);
        }
        Ok(())
    }

    /// Cross-check TLVs for `vault_item.metadata_cipher` or `vault_folder.label_cipher`.
    ///
    /// # Errors
    /// Returns [`SealError::Corrupt`] if `dek_epoch` mismatches or slot-only TLVs appear.
    pub fn validate_metadata_or_folder(&self, expected_epoch: u32) -> Result<(), SealError> {
        if self.kek_id.is_some() || self.slot_id.is_some() || self.recipient_key_id.is_some() {
            return Err(SealError::Corrupt);
        }
        if self.dek_epoch != Some(expected_epoch) {
            return Err(SealError::Corrupt);
        }
        Ok(())
    }

    /// Cross-check TLVs for a `vault_key_slot.wrapped_dek` row.
    ///
    /// # Errors
    /// Returns [`SealError::Corrupt`] on any TLV vs SQL column mismatch.
    pub fn validate_key_slot(
        &self,
        expected_slot_id: Id,
        expected_dek_id: Id,
        expected_epoch: u32,
        principal_kind: PrincipalKind,
        expected_recipient_key_id: Option<Id>,
    ) -> Result<(), SealError> {
        if self.slot_id != Some(expected_slot_id)
            || self.dek_id != Some(expected_dek_id)
            || self.dek_epoch != Some(expected_epoch)
        {
            return Err(SealError::Corrupt);
        }
        match principal_kind {
            PrincipalKind::ServerKek | PrincipalKind::LocalMk => {
                if self.kek_id.is_none() {
                    return Err(SealError::Corrupt);
                }
            }
            PrincipalKind::User
            | PrincipalKind::ServiceAccount
            | PrincipalKind::OrgEscrow
            | PrincipalKind::Recovery => {
                if self.kek_id.is_some() {
                    return Err(SealError::Corrupt);
                }
            }
        }
        if principal_kind.requires_recipient_key_id() {
            let Some(expected_rk) = expected_recipient_key_id else {
                return Err(SealError::Corrupt);
            };
            if self.recipient_key_id != Some(expected_rk) {
                return Err(SealError::Corrupt);
            }
        } else if self.recipient_key_id.is_some() {
            return Err(SealError::Corrupt);
        }
        Ok(())
    }
}

const fn is_known_tlv(tag: u16) -> bool {
    matches!(
        tag,
        TLV_KEY_HINT | TLV_KEK_ID | TLV_DEK_EPOCH | TLV_SLOT_ID | TLV_DEK_ID | TLV_RECIPIENT_KEY_ID
    )
}

fn validate_key_hint(val: &[u8]) -> Result<(), SealError> {
    if val.is_empty() || val.len() > 64 || !val.iter().all(|b| (0x20..=0x7E).contains(b)) {
        return Err(SealError::Corrupt);
    }
    Ok(())
}

fn validate_kek_id(val: &[u8]) -> Result<(), SealError> {
    if val.is_empty()
        || val.len() > 64
        || !val
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(SealError::Corrupt);
    }
    Ok(())
}

fn parse_uuid_v7_bytes(val: &[u8]) -> Result<Id, SealError> {
    let arr: [u8; 16] = val.try_into().map_err(|_| SealError::Corrupt)?;
    let id = Id::from_bytes(arr);
    if !validate_uuid_v7(id) {
        return Err(SealError::Corrupt);
    }
    Ok(id)
}

/// Pre-KDF, pre-allocation resource bounds enforced by [`parse_header`].
///
/// Fields are private and can only be tightened (never weakened below specification floors or
/// raised above ceilings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenLimits {
    max_total_len: usize,
    max_decoded_len: usize,
    min_argon2_mem_kib: u32,
    max_argon2_mem_kib: u32,
    min_argon2_time: u32,
    max_argon2_time: u32,
    max_argon2_parallelism: u32,
    allow_pbkdf2: bool,
    min_pbkdf2_sha256_iterations: u32,
    min_pbkdf2_sha512_iterations: u32,
    max_pbkdf2_iterations: u32,
    fips_only: bool,
}

impl OpenLimits {
    /// Standard native limits for single-layer `server_sealed`, inner `client_e2ee_double`,
    /// key slots, and local unlock (`max_decoded_len = 66,560`).
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            max_total_len: MAX_ENVELOPE_BYTES,
            max_decoded_len: MAX_DECODED_INNER_BYTES,
            min_argon2_mem_kib: 19_456,
            max_argon2_mem_kib: 262_144,
            min_argon2_time: 1,
            max_argon2_time: 16,
            max_argon2_parallelism: 16,
            allow_pbkdf2: true,
            min_pbkdf2_sha256_iterations: 310_000,
            min_pbkdf2_sha512_iterations: 210_000,
            max_pbkdf2_iterations: 5_000_000,
            fips_only: false,
        }
    }

    /// Strict FIPS limits (`fips_only = true`, `Aes256Gcm` only, `HkdfSha256` / `Pbkdf2Hmac`
    /// with `>= 600_000` iterations only; rejects `XChaCha20Poly1305`, `Argon2id`, `X25519`).
    #[must_use]
    pub const fn fips() -> Self {
        let mut limits = Self::standard();
        limits.fips_only = true;
        limits.min_pbkdf2_sha256_iterations = 600_000;
        limits.min_pbkdf2_sha512_iterations = 600_000;
        limits
    }

    /// Standard native limits for single-layer `server_sealed`, inner `client_e2ee_double`,
    /// key slots, and local unlock (`max_decoded_len = 66,560`).
    #[must_use]
    pub const fn for_inner() -> Self {
        Self::standard()
    }

    /// Standard native limits for outer at-rest `server_dek` envelopes (`max_decoded_len = 68,608`).
    #[must_use]
    pub const fn for_outer() -> Self {
        let mut limits = Self::standard();
        limits.max_decoded_len = MAX_DECODED_OUTER_BYTES;
        limits
    }

    /// Strict FIPS limits for outer at-rest `server_dek` envelopes (`max_decoded_len = 68,608`).
    #[must_use]
    pub const fn for_outer_fips() -> Self {
        let mut limits = Self::fips();
        limits.max_decoded_len = MAX_DECODED_OUTER_BYTES;
        limits
    }

    /// Limits for `vault_attachments` envelopes (`max_total_len = 16,779,400`, `max_decoded_len = 16,777,216`).
    #[must_use]
    pub const fn for_attachment() -> Self {
        let mut limits = Self::standard();
        limits.max_total_len = MAX_ATTACHMENT_ENVELOPE_BYTES;
        limits.max_decoded_len = MAX_ATTACHMENT_PLAINTEXT_BYTES;
        limits
    }

    /// Strict FIPS limits for `vault_attachments` envelopes (`max_total_len = 16,779,400`,
    /// `max_decoded_len = 16,777,216`).
    #[must_use]
    pub const fn for_attachment_fips() -> Self {
        let mut limits = Self::fips();
        limits.max_total_len = MAX_ATTACHMENT_ENVELOPE_BYTES;
        limits.max_decoded_len = MAX_ATTACHMENT_PLAINTEXT_BYTES;
        limits
    }

    /// Limits for outer at-rest `server_dek` envelopes wrapping `vault_attachments` (`<= 16 MiB`
    /// double-layer attachments: `max_decoded_len = MAX_ATTACHMENT_PLAINTEXT_BYTES + 1280`,
    /// `max_total_len = MAX_ATTACHMENT_ENVELOPE_BYTES + 256`).
    #[must_use]
    pub const fn for_outer_attachment() -> Self {
        let mut limits = Self::standard();
        limits.max_decoded_len = MAX_ATTACHMENT_PLAINTEXT_BYTES + 1280;
        limits.max_total_len = MAX_ATTACHMENT_ENVELOPE_BYTES + 256;
        limits
    }

    /// Strict FIPS limits for outer at-rest `server_dek` envelopes wrapping `vault_attachments`.
    #[must_use]
    pub const fn for_outer_attachment_fips() -> Self {
        let mut limits = Self::fips();
        limits.max_decoded_len = MAX_ATTACHMENT_PLAINTEXT_BYTES + 1280;
        limits.max_total_len = MAX_ATTACHMENT_ENVELOPE_BYTES + 256;
        limits
    }

    /// Stricter limits for `0x13` `PrincipalKeyBackupBody` (`Argon2id` only, `>= 64 MiB`, `t >= 3`).
    #[must_use]
    pub const fn for_key_backup() -> Self {
        let mut limits = Self::standard();
        limits.min_argon2_mem_kib = 65_536;
        limits.min_argon2_time = 3;
        limits.allow_pbkdf2 = false;
        limits
    }

    /// WASM-safe limits capping linear memory and single-lane execution.
    #[must_use]
    pub const fn for_wasm() -> Self {
        let mut limits = Self::standard();
        limits.max_argon2_mem_kib = 131_072;
        limits.max_argon2_time = 8;
        limits.max_argon2_parallelism = 1;
        limits
    }

    /// Return a copy of `self` with tightened-only bounds (raises floors, lowers ceilings,
    /// can only disable `allow_pbkdf2`, and can only tighten `fips_only` from `false` to `true`).
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn with_tightened(
        mut self,
        max_total_len: Option<usize>,
        max_decoded_len: Option<usize>,
        min_argon2_mem_kib: Option<u32>,
        max_argon2_mem_kib: Option<u32>,
        min_argon2_time: Option<u32>,
        max_argon2_time: Option<u32>,
        max_argon2_parallelism: Option<u32>,
        allow_pbkdf2: Option<bool>,
        fips_only: Option<bool>,
    ) -> Self {
        if let Some(v) = max_total_len
            && v < self.max_total_len
        {
            self.max_total_len = v;
        }
        if let Some(v) = max_decoded_len
            && v < self.max_decoded_len
        {
            self.max_decoded_len = v;
        }
        if let Some(v) = min_argon2_mem_kib
            && v > self.min_argon2_mem_kib
        {
            self.min_argon2_mem_kib = v;
        }
        if let Some(v) = max_argon2_mem_kib
            && v < self.max_argon2_mem_kib
        {
            self.max_argon2_mem_kib = v;
        }
        if let Some(v) = min_argon2_time
            && v > self.min_argon2_time
        {
            self.min_argon2_time = v;
        }
        if let Some(v) = max_argon2_time
            && v < self.max_argon2_time
        {
            self.max_argon2_time = v;
        }
        if let Some(v) = max_argon2_parallelism
            && v < self.max_argon2_parallelism
        {
            self.max_argon2_parallelism = v;
        }
        if let Some(allow) = allow_pbkdf2 {
            self.allow_pbkdf2 = self.allow_pbkdf2 && allow;
        }
        if let Some(true) = fips_only {
            self.fips_only = true;
            if self.min_pbkdf2_sha256_iterations < 600_000 {
                self.min_pbkdf2_sha256_iterations = 600_000;
            }
            if self.min_pbkdf2_sha512_iterations < 600_000 {
                self.min_pbkdf2_sha512_iterations = 600_000;
            }
        }
        self
    }

    /// Maximum total `VG01` envelope byte length.
    #[must_use]
    pub const fn max_total_len(&self) -> usize {
        self.max_total_len
    }

    /// Maximum decoded plaintext/inner-envelope byte length.
    #[must_use]
    pub const fn max_decoded_len(&self) -> usize {
        self.max_decoded_len
    }

    /// Minimum allowed Argon2id `mem_kib`.
    #[must_use]
    pub const fn min_argon2_mem_kib(&self) -> u32 {
        self.min_argon2_mem_kib
    }

    /// Maximum allowed Argon2id `mem_kib`.
    #[must_use]
    pub const fn max_argon2_mem_kib(&self) -> u32 {
        self.max_argon2_mem_kib
    }

    /// Minimum allowed Argon2id `time`.
    #[must_use]
    pub const fn min_argon2_time(&self) -> u32 {
        self.min_argon2_time
    }

    /// Maximum allowed Argon2id `time`.
    #[must_use]
    pub const fn max_argon2_time(&self) -> u32 {
        self.max_argon2_time
    }

    /// Maximum allowed Argon2id `parallelism`.
    #[must_use]
    pub const fn max_argon2_parallelism(&self) -> u32 {
        self.max_argon2_parallelism
    }

    /// Whether compatibility `kdf_id = 2` (`PBKDF2-HMAC`) is accepted for [`KeyKind::Passphrase`].
    #[must_use]
    pub const fn allow_pbkdf2(&self) -> bool {
        self.allow_pbkdf2
    }

    /// Minimum allowed PBKDF2-HMAC-SHA256 iterations.
    #[must_use]
    pub const fn min_pbkdf2_sha256_iterations(&self) -> u32 {
        self.min_pbkdf2_sha256_iterations
    }

    /// Minimum allowed PBKDF2-HMAC-SHA512 iterations.
    #[must_use]
    pub const fn min_pbkdf2_sha512_iterations(&self) -> u32 {
        self.min_pbkdf2_sha512_iterations
    }

    /// Maximum allowed PBKDF2-HMAC iterations.
    #[must_use]
    pub const fn max_pbkdf2_iterations(&self) -> u32 {
        self.max_pbkdf2_iterations
    }

    /// Whether strict FIPS algorithm restrictions (`Aes256Gcm` + `HkdfSha256`/`Pbkdf2Hmac >= 600k`) are enforced.
    #[must_use]
    pub const fn fips_only(&self) -> bool {
        self.fips_only
    }
}

impl Default for OpenLimits {
    fn default() -> Self {
        Self::for_inner()
    }
}

/// Authenticated parsed `VG01` envelope header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHeader {
    /// AEAD algorithm from header byte 6.
    pub cipher_id: CipherId,
    /// KDF / key-agreement algorithm from header byte 7.
    pub kdf_id: KdfId,
    /// Parsed KDF parameters.
    pub kdf_params: KdfParams,
    /// Parsed canonical TLV header extensions.
    pub header_ext: HeaderExt,
    /// Random nonce bytes (`24` for XChaCha20-Poly1305, `12` for AES-256-GCM).
    pub nonce: Vec<u8>,
    /// Byte offset where `ciphertext || tag[16]` begins.
    pub nonce_end: usize,
    /// Ciphertext byte length excluding the trailing 16-byte AEAD tag.
    pub ciphertext_len: usize,
}

impl ParsedHeader {
    /// Re-serialize the exact header prefix `0..nonce_end` canonically.
    ///
    /// # Errors
    /// Returns [`SealError::Oversized`] or [`SealError::Corrupt`] if header extensions fail encoding.
    pub fn encode_header_prefix(&self) -> Result<Vec<u8>, SealError> {
        let ext_bytes = self.header_ext.encode()?;
        let kdf_len =
            u16::try_from(self.kdf_params.encoded_len()).map_err(|_| SealError::Oversized)?;
        let ext_len = u16::try_from(ext_bytes.len()).map_err(|_| SealError::Oversized)?;
        if self.nonce.len() != self.cipher_id.nonce_len() {
            return Err(SealError::Corrupt);
        }

        let cap = FIXED_HEADER_LEN
            .checked_add(usize::from(kdf_len))
            .and_then(|n| n.checked_add(ext_bytes.len()))
            .and_then(|n| n.checked_add(self.nonce.len()))
            .ok_or(SealError::Oversized)?;
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(&VG01_MAGIC);
        out.extend_from_slice(&VG01_FORMAT_VER.to_le_bytes());
        out.push(self.cipher_id as u8);
        out.push(self.kdf_id as u8);
        out.extend_from_slice(&kdf_len.to_le_bytes());
        out.extend_from_slice(&ext_len.to_le_bytes());
        self.kdf_params.write_to(&mut out);
        out.extend_from_slice(&ext_bytes);
        out.extend_from_slice(&self.nonce);
        Ok(out)
    }
}

/// Parse and validate a `VG01` envelope header on a borrowed byte slice BEFORE any buffer
/// allocation or KDF execution (`spec/envelope-format.md` §3).
///
/// # Errors
/// Returns [`SealError`] on truncation, oversized input, wrong `KeyKind`, unsupported format/cipher/KDF/critical TLV,
/// or out-of-bounds KDF parameters.
pub fn parse_header(
    bytes: &[u8],
    key_kind: KeyKind,
    limits: &OpenLimits,
) -> Result<ParsedHeader, SealError> {
    if bytes.len() < MIN_ENVELOPE_BYTES {
        return Err(SealError::Truncated);
    }
    if bytes.len() > limits.max_total_len {
        return Err(SealError::Oversized);
    }
    if bytes[0..4] != VG01_MAGIC {
        return Err(SealError::Corrupt);
    }
    let format_ver = u16::from_le_bytes([bytes[4], bytes[5]]);
    if format_ver != VG01_FORMAT_VER {
        return Err(SealError::UnsupportedFormat);
    }
    let cipher_id = CipherId::from_byte(bytes[6])?;
    let kdf_id = KdfId::from_byte(bytes[7])?;
    if !key_kind.allows(kdf_id) {
        return Err(SealError::WrongKeyKind);
    }
    if limits.fips_only {
        if cipher_id != CipherId::Aes256Gcm {
            return Err(SealError::FipsDisallowed(
                "only AES-256-GCM is allowed in FIPS mode",
            ));
        }
        if !matches!(kdf_id, KdfId::HkdfSha256 | KdfId::Pbkdf2Hmac) {
            return Err(SealError::FipsDisallowed(
                "Argon2id and X25519 KDFs are disallowed in FIPS mode",
            ));
        }
    }
    if kdf_id == KdfId::Pbkdf2Hmac && !limits.allow_pbkdf2 {
        return Err(SealError::WrongKeyKind);
    }

    let kdf_params_len = usize::from(u16::from_le_bytes([bytes[8], bytes[9]]));
    let header_ext_len = usize::from(u16::from_le_bytes([bytes[10], bytes[11]]));
    if kdf_params_len > MAX_KDF_PARAMS_BYTES || header_ext_len > MAX_HEADER_EXT_BYTES {
        return Err(SealError::Oversized);
    }

    let header_end = FIXED_HEADER_LEN
        .checked_add(kdf_params_len)
        .and_then(|n| n.checked_add(header_ext_len))
        .ok_or(SealError::Truncated)?;
    let nonce_end = header_end
        .checked_add(cipher_id.nonce_len())
        .ok_or(SealError::Truncated)?;
    let min_end = nonce_end
        .checked_add(AEAD_TAG_LEN)
        .ok_or(SealError::Truncated)?;
    let ciphertext_len = bytes
        .len()
        .checked_sub(min_end)
        .ok_or(SealError::Truncated)?;
    if ciphertext_len > limits.max_decoded_len {
        return Err(SealError::Oversized);
    }

    let ext_start = FIXED_HEADER_LEN
        .checked_add(kdf_params_len)
        .ok_or(SealError::Truncated)?;
    let kdf_slice = &bytes[FIXED_HEADER_LEN..ext_start];
    let kdf_params = parse_kdf_params(kdf_id, kdf_slice, limits)?;

    let header_ext = HeaderExt::decode(&bytes[ext_start..header_end])?;
    let nonce = bytes[header_end..nonce_end].to_vec();

    Ok(ParsedHeader {
        cipher_id,
        kdf_id,
        kdf_params,
        header_ext,
        nonce,
        nonce_end,
        ciphertext_len,
    })
}

fn parse_kdf_params(
    kdf_id: KdfId,
    slice: &[u8],
    limits: &OpenLimits,
) -> Result<KdfParams, SealError> {
    match kdf_id {
        KdfId::HkdfSha256 => {
            if slice.len() != 33 || slice[0] != 32 {
                return Err(SealError::Corrupt);
            }
            let salt: [u8; 32] = slice[1..33].try_into().map_err(|_| SealError::Corrupt)?;
            Ok(KdfParams::HkdfSha256 { salt })
        }
        KdfId::Argon2id => {
            if slice.len() < 13 {
                return Err(SealError::Corrupt);
            }
            let salt_len = usize::from(slice[0]);
            if !(16..=64).contains(&salt_len) || 13usize.checked_add(salt_len) != Some(slice.len())
            {
                return Err(SealError::Corrupt);
            }
            let mem_kib = u32::from_le_bytes([slice[1], slice[2], slice[3], slice[4]]);
            let time = u32::from_le_bytes([slice[5], slice[6], slice[7], slice[8]]);
            let parallelism = u32::from_le_bytes([slice[9], slice[10], slice[11], slice[12]]);
            let Some(min_mem_for_p) = parallelism.checked_mul(8) else {
                return Err(SealError::Corrupt);
            };
            if parallelism < 1
                || parallelism > limits.max_argon2_parallelism
                || mem_kib < limits.min_argon2_mem_kib
                || mem_kib > limits.max_argon2_mem_kib
                || mem_kib < min_mem_for_p
                || time < limits.min_argon2_time
                || time > limits.max_argon2_time
            {
                return Err(SealError::Corrupt);
            }
            Ok(KdfParams::Argon2id {
                mem_kib,
                time,
                parallelism,
                salt: slice[13..].to_vec(),
            })
        }
        KdfId::Pbkdf2Hmac => {
            if slice.len() < 6 {
                return Err(SealError::Corrupt);
            }
            let hash = Pbkdf2Hash::from_byte(slice[0])?;
            let salt_len = usize::from(slice[1]);
            if !(16..=64).contains(&salt_len) || 6usize.checked_add(salt_len) != Some(slice.len()) {
                return Err(SealError::Corrupt);
            }
            let iterations = u32::from_le_bytes([slice[2], slice[3], slice[4], slice[5]]);
            if limits.fips_only && iterations < 600_000 {
                return Err(SealError::FipsDisallowed(
                    "PBKDF2 iterations below FIPS 600,000 minimum",
                ));
            }
            let min_iters = match hash {
                Pbkdf2Hash::Sha256 => limits.min_pbkdf2_sha256_iterations,
                Pbkdf2Hash::Sha512 => limits.min_pbkdf2_sha512_iterations,
            };
            if iterations < min_iters || iterations > limits.max_pbkdf2_iterations {
                return Err(SealError::Corrupt);
            }
            Ok(KdfParams::Pbkdf2Hmac {
                hash,
                iterations,
                salt: slice[6..].to_vec(),
            })
        }
        KdfId::X25519HkdfSha256 => {
            if slice.len() != 65 || slice[32] != 32 {
                return Err(SealError::Corrupt);
            }
            let ephem_pub: [u8; 32] = slice[0..32].try_into().map_err(|_| SealError::Corrupt)?;
            if bool::from(ephem_pub.ct_eq(&[0u8; 32])) {
                return Err(SealError::Corrupt);
            }
            let salt: [u8; 32] = slice[33..65].try_into().map_err(|_| SealError::Corrupt)?;
            Ok(KdfParams::X25519HkdfSha256 { ephem_pub, salt })
        }
    }
}
