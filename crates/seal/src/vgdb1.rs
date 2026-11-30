//! `VGDB1` whole-file encrypted SQLite container codec and streaming chunk AEAD/EtM.
//!
//! Implements the `VGDB1\0` binary container format (big-endian fixed 90-byte prefix, `1..=64`
//! canonical unlock slots, `HMAC-SHA256` header MAC, and deterministic per-chunk authenticated
//! encryption across Suites 1–3) with strict pre-KDF bounds and `FIPS_MODE` policy gating.

use std::collections::HashSet;

use aes::Aes256;
use aes_gcm::{
    Aes256Gcm,
    aead::{AeadInOut, KeyInit as AeadKeyInit},
};
use chacha20poly1305::XChaCha20Poly1305;
use cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use vaelsguard_core::{
    Id, KeyBytes, LocalFactorKind, validate_local_factor_hint_json, validate_uuid_v7,
};
use zeroize::{Zeroize, Zeroizing};

use crate::error::SealError;
use crate::header::{AEAD_TAG_LEN, KeyKind, OpenLimits, parse_header};
use crate::unlock::FactorManifest;

/// `VGDB1\0` 6-byte container magic header.
pub const VGDB1_MAGIC: [u8; 6] = *b"VGDB1\0";
/// `SQLite format 3\0` 16-byte plaintext database magic header.
pub const SQLITE3_MAGIC: [u8; 16] = *b"SQLite format 3\0";
/// Supported `VGDB1` format version (`1`).
pub const VGDB1_FORMAT_VERSION: u16 = 1;
/// Fixed header prefix byte length (`90` bytes).
pub const VGDB1_FIXED_HEADER_LEN: usize = 90;
/// `HMAC-SHA256` header MAC length (`32` bytes).
pub const VGDB1_HEADER_MAC_LEN: usize = 32;
/// Minimum valid `VGDB1` header byte length (`90` fixed + `93` min 1-slot + `32` MAC = `215`).
pub const MIN_VGDB1_HEADER_BYTES: usize = 215;
/// Maximum valid `VGDB1` header byte length (`256 KiB`).
pub const MAX_VGDB1_HEADER_BYTES: usize = 262_144;
/// Maximum `VGDB1` decrypted SQLite payload size (`256 MiB`).
pub const MAX_VGDB1_PLAINTEXT_BYTES: u64 = 268_435_456;
/// Minimum chunk size (`4 KiB`).
pub const MIN_VGDB1_CHUNK_SIZE: u32 = 4096;
/// Maximum chunk size (`1 MiB`).
pub const MAX_VGDB1_CHUNK_SIZE: u32 = 1_048_576;
/// Default chunk size (`64 KiB`).
pub const DEFAULT_VGDB1_CHUNK_SIZE: u32 = 65_536;
/// Minimum active unlock slot count in a `VGDB1` header (`1`).
pub const MIN_VGDB1_SLOTS: usize = 1;
/// Maximum active unlock slot count in a `VGDB1` header (`64`).
pub const MAX_VGDB1_SLOTS: usize = 64;
/// Header flag bit 0: strict `FIPS_MODE` container enforcement (`0x0000_0001`).
pub const VGDB1_FLAG_FIPS_MODE: u32 = 0x0000_0001;
/// Active unlock slot status wire tag (`1`).
pub const VGDB1_SLOT_STATUS_ACTIVE: u8 = 1;
/// Maximum slot label length in UTF-8 bytes (`128`).
const MAX_SLOT_LABEL_BYTES: usize = 128;
/// Maximum factor manifest bytes per slot (`4096`).
const MAX_SLOT_MANIFEST_BYTES: usize = 4096;
/// Minimum wrapped `local_mk` `VG01` envelope bytes (`62`).
const MIN_SLOT_WRAPPED_BYTES: usize = 62;
/// Maximum wrapped `local_mk` `VG01` envelope bytes (`4096`).
const MAX_SLOT_WRAPPED_BYTES: usize = 4096;
/// Expected plaintext length of `WrappedLocalMkBody` (`34` bytes).
const WRAPPED_LOCAL_MK_PLAINTEXT_LEN: usize = 34;
/// Maximum factor hints per slot (`8`).
const MAX_SLOT_HINTS: usize = 8;
/// Minimum factor hint JSON bytes (`2`).
const MIN_HINT_JSON_BYTES: usize = 2;
/// Maximum factor hint JSON bytes (`1024`).
const MAX_HINT_JSON_BYTES: usize = 1024;
/// Fixed per-chunk framing prefix length (`8B chunk_idx + 1B is_final + 4B ct_len = 13B`).
const CHUNK_FRAME_PREFIX_LEN: usize = 13;

/// Return `true` if `prefix` begins with the 6-byte `VGDB1\0` container magic.
#[must_use]
pub fn is_vgdb1_magic(prefix: &[u8]) -> bool {
    prefix.len() >= VGDB1_MAGIC.len() && prefix[..VGDB1_MAGIC.len()] == VGDB1_MAGIC
}

/// Return `true` if `prefix` begins with the 16-byte `SQLite format 3\0` magic.
#[must_use]
pub fn is_sqlite3_magic(prefix: &[u8]) -> bool {
    prefix.len() >= SQLITE3_MAGIC.len() && prefix[..SQLITE3_MAGIC.len()] == SQLITE3_MAGIC
}

/// `VGDB1` chunk authenticated encryption cipher suite (`cipher_suite: u8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Vgdb1CipherSuite {
    /// Suite `1`: `XChaCha20-Poly1305` (24-byte nonce, 16-byte AEAD tag; standard default).
    XChaCha20Poly1305 = 1,
    /// Suite `2`: `AES-256-CTR + HMAC-SHA256` Encrypt-then-MAC (16-byte IV, 32-byte tag; FIPS default).
    Aes256CtrHmacSha256 = 2,
    /// Suite `3`: `AES-256-GCM` (12-byte deterministic nonce, 16-byte AEAD tag; FIPS opt-in).
    Aes256Gcm = 3,
}

impl Vgdb1CipherSuite {
    /// Decode from raw header `cipher_suite` byte.
    ///
    /// # Errors
    /// Returns [`SealError::UnsupportedCipher`] for unknown suite identifiers.
    pub const fn from_byte(b: u8) -> Result<Self, SealError> {
        match b {
            1 => Ok(Self::XChaCha20Poly1305),
            2 => Ok(Self::Aes256CtrHmacSha256),
            3 => Ok(Self::Aes256Gcm),
            _ => Err(SealError::UnsupportedCipher),
        }
    }

    /// Per-chunk nonce/IV length in bytes (`24`, `16`, or `12`).
    #[must_use]
    pub const fn nonce_len(self) -> usize {
        match self {
            Self::XChaCha20Poly1305 => 24,
            Self::Aes256CtrHmacSha256 => 16,
            Self::Aes256Gcm => 12,
        }
    }

    /// Per-chunk authentication tag length in bytes (`16` or `32`).
    #[must_use]
    pub const fn tag_len(self) -> usize {
        match self {
            Self::XChaCha20Poly1305 | Self::Aes256Gcm => AEAD_TAG_LEN,
            Self::Aes256CtrHmacSha256 => 32,
        }
    }

    /// Return `true` if this cipher suite is permitted under `FIPS_MODE`.
    #[must_use]
    pub const fn is_fips_approved(self) -> bool {
        matches!(self, Self::Aes256CtrHmacSha256 | Self::Aes256Gcm)
    }
}

/// `VGDB1` slot KDF policy (`kdf_policy: u8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Vgdb1KdfPolicy {
    /// `0`: Standard mode (`Argon2id` / `BLAKE3` / `YubiKeyChallenge` / `XChaCha20` allowed).
    Standard = 0,
    /// `1`: Strict FIPS policy (`PBKDF2-HMAC-SHA256 >= 600k`, `SHA-256` keyfiles, `AES-256-GCM` slot wrapping).
    Fips = 1,
}

impl Vgdb1KdfPolicy {
    /// Decode from raw header `kdf_policy` byte.
    ///
    /// # Errors
    /// Returns [`SealError::Corrupt`] for unknown KDF policy values.
    pub const fn from_byte(b: u8) -> Result<Self, SealError> {
        match b {
            0 => Ok(Self::Standard),
            1 => Ok(Self::Fips),
            _ => Err(SealError::Corrupt),
        }
    }
}

/// Pre-unlock non-secret hardware/keyring discovery hint attached to a [`Vgdb1UnlockSlot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vgdb1FactorHint {
    /// Zero-based index into the slot's [`FactorManifest::descriptors`].
    pub factor_idx: u8,
    /// Factor kind (`Fido2HmacSecret`, `OsKeyring`, or `YubiKeyChallenge`).
    pub factor_kind: LocalFactorKind,
    /// Validated non-secret JSON hint (`2..=1024` bytes).
    pub hint_json: String,
}

/// Canonical unlock slot entry stored inside a `VGDB1` container header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vgdb1UnlockSlot {
    /// Unique `UUIDv7` slot identifier.
    pub slot_id: Id,
    /// Master key epoch (`>= 1`).
    pub mk_epoch: u32,
    /// Slot status (`1` = Active).
    pub status: u8,
    /// Human-readable slot label (`1..=128` UTF-8 bytes, trimmed, no control chars).
    pub slot_label: String,
    /// Binary-encoded [`FactorManifest`] bytes (`2..=4096`).
    pub factor_manifest: Vec<u8>,
    /// `VG01` envelope wrapping `WrappedLocalMkBody` (`62..=4096`).
    pub wrapped_local_mk: Vec<u8>,
    /// Strictly ascending per-factor hints (`0..=8`).
    pub factor_hints: Vec<Vgdb1FactorHint>,
}

/// Fast 90-byte fixed-prefix summary returned by [`verify_vgdb1_header_only`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vgdb1HeaderSummary {
    /// Container format version (`1`).
    pub format_version: u16,
    /// Total header length in bytes including the 32-byte `header_mac`.
    pub header_len: u32,
    /// Bitfield flags (`VGDB1_FLAG_FIPS_MODE = 0x0000_0001`).
    pub flags: u32,
    /// Chunk cipher suite.
    pub cipher_suite: Vgdb1CipherSuite,
    /// Slot KDF policy.
    pub kdf_policy: Vgdb1KdfPolicy,
    /// Chunk plaintext size in bytes (`4096..=1_048_576`, multiple of `16`).
    pub chunk_size: u32,
    /// Immutable database `UUIDv7` bytes.
    pub db_id: [u8; 16],
    /// Per-save CSPRNG salt (`32` non-zero bytes).
    pub file_salt: [u8; 32],
    /// Monotonic write generation counter (`>= 1`).
    pub generation: u64,
    /// Exact decrypted SQLite payload length in bytes (`<= 256 MiB`).
    pub plaintext_len: u64,
    /// Number of unlock slots in the header (`1..=64`).
    pub slot_count: u16,
}

impl Vgdb1HeaderSummary {
    /// Return `true` if `VGDB1_FLAG_FIPS_MODE` is set in `flags`.
    #[must_use]
    pub const fn fips_mode(self) -> bool {
        (self.flags & VGDB1_FLAG_FIPS_MODE) != 0
    }
}

/// Full parsed `VGDB1` container header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vgdb1Header {
    /// Container format version (`1`).
    pub format_version: u16,
    /// Total header length in bytes including `header_mac`.
    pub header_len: u32,
    /// Bitfield flags (`VGDB1_FLAG_FIPS_MODE = 0x0000_0001`).
    pub flags: u32,
    /// Chunk cipher suite.
    pub cipher_suite: Vgdb1CipherSuite,
    /// Slot KDF policy.
    pub kdf_policy: Vgdb1KdfPolicy,
    /// Chunk plaintext size in bytes.
    pub chunk_size: u32,
    /// Immutable database `UUIDv7` bytes.
    pub db_id: [u8; 16],
    /// Per-save CSPRNG salt (`32` non-zero bytes).
    pub file_salt: [u8; 32],
    /// Monotonic write generation counter (`>= 1`).
    pub generation: u64,
    /// Exact decrypted SQLite payload length in bytes.
    pub plaintext_len: u64,
    /// Canonical active unlock slots (`1..=64`).
    pub unlock_slots: Vec<Vgdb1UnlockSlot>,
    /// `HMAC-SHA256` header MAC covering `header[0..header_len - 32]`.
    pub header_mac: [u8; 32],
}

impl Vgdb1Header {
    /// Return `true` if `VGDB1_FLAG_FIPS_MODE` is set in `flags`.
    #[must_use]
    pub const fn fips_mode(&self) -> bool {
        (self.flags & VGDB1_FLAG_FIPS_MODE) != 0
    }

    /// Decode and structurally validate a `VGDB1` header without `local_mk` (pre-unlock slot/hint
    /// discovery and `FIPS_MODE` policy checks).
    ///
    /// Does **not** verify `header_mac` (call [`open_vgdb1_container`] with `local_mk` to
    /// authenticate the header and decrypt chunks).
    ///
    /// # Errors
    /// Returns [`SealError`] on truncation, oversized header/payload, corrupt magic/flags/fields,
    /// unsupported format/cipher, invalid slot/manifest/hint metadata, or `FIPS_MODE` policy
    /// violations on any slot.
    pub fn decode_unverified(bytes: &[u8]) -> Result<Self, SealError> {
        let summary = verify_vgdb1_header_only(bytes)?;
        let header_len = usize::try_from(summary.header_len).map_err(|_| SealError::Oversized)?;
        if bytes.len() < header_len {
            return Err(SealError::Truncated);
        }

        let mac_offset = header_len
            .checked_sub(VGDB1_HEADER_MAC_LEN)
            .ok_or(SealError::Corrupt)?;
        let slot_limits = if summary.fips_mode() || summary.kdf_policy == Vgdb1KdfPolicy::Fips {
            OpenLimits::fips()
        } else {
            OpenLimits::standard()
        };

        let mut pos = VGDB1_FIXED_HEADER_LEN;
        let slot_count = usize::from(summary.slot_count);
        let mut unlock_slots = Vec::with_capacity(slot_count);
        let mut seen_slot_ids = HashSet::with_capacity(slot_count);

        for _ in 0..slot_count {
            let slot = decode_slot(&bytes[..mac_offset], &mut pos, &slot_limits)?;
            if !seen_slot_ids.insert(slot.slot_id) {
                return Err(SealError::Corrupt);
            }
            unlock_slots.push(slot);
        }

        if pos != mac_offset {
            return Err(SealError::Corrupt);
        }

        let mut header_mac = [0u8; VGDB1_HEADER_MAC_LEN];
        header_mac.copy_from_slice(&bytes[mac_offset..header_len]);

        Ok(Self {
            format_version: summary.format_version,
            header_len: summary.header_len,
            flags: summary.flags,
            cipher_suite: summary.cipher_suite,
            kdf_policy: summary.kdf_policy,
            chunk_size: summary.chunk_size,
            db_id: summary.db_id,
            file_salt: summary.file_salt,
            generation: summary.generation,
            plaintext_len: summary.plaintext_len,
            unlock_slots,
            header_mac,
        })
    }
}

/// Parameters for sealing a `VGDB1` container via [`seal_vgdb1_container`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vgdb1SealParams {
    /// Header flags (`0` or `VGDB1_FLAG_FIPS_MODE`).
    pub flags: u32,
    /// Chunk authenticated encryption cipher suite.
    pub cipher_suite: Vgdb1CipherSuite,
    /// Slot KDF policy (`Standard` or `Fips`).
    pub kdf_policy: Vgdb1KdfPolicy,
    /// Chunk plaintext size (`4096..=1_048_576`, multiple of `16`).
    pub chunk_size: u32,
    /// Immutable database `UUIDv7` bytes.
    pub db_id: [u8; 16],
    /// Monotonic write generation counter (`>= 1`).
    pub generation: u64,
    /// Active unlock slots (`1..=64`).
    pub unlock_slots: Vec<Vgdb1UnlockSlot>,
}

/// Validate a `VGDB1` slot label (`1..=128` UTF-8 bytes, trimmed, no ASCII or Unicode control chars).
///
/// # Errors
/// Returns [`SealError::InvalidInput`] if `label` violates length, trimming, or control-char rules.
pub fn validate_slot_label(label: &str) -> Result<(), SealError> {
    if label.is_empty()
        || label.len() > MAX_SLOT_LABEL_BYTES
        || label.trim() != label
        || label.bytes().any(|b| b < 0x20 || b == 0x7F)
        || label.chars().any(char::is_control)
    {
        return Err(SealError::InvalidInput);
    }
    Ok(())
}

/// Parse and validate ONLY the 90-byte fixed `VGDB1` header prefix (for fast CAS generation checks
/// and pre-slot-parse bounds enforcement).
///
/// # Errors
/// Returns [`SealError`] on truncation (`< 90` bytes), corrupt magic/flags/bounds/salt/UUIDv7,
/// unsupported format or cipher, oversized header/plaintext, or `FIPS_MODE` violations.
pub fn verify_vgdb1_header_only(header_prefix: &[u8]) -> Result<Vgdb1HeaderSummary, SealError> {
    if header_prefix.len() < VGDB1_FIXED_HEADER_LEN {
        return Err(SealError::Truncated);
    }
    if header_prefix[0..6] != VGDB1_MAGIC {
        return Err(SealError::Corrupt);
    }

    let format_version = be_u16(header_prefix, 6);
    if format_version != VGDB1_FORMAT_VERSION {
        return Err(SealError::UnsupportedFormat);
    }

    let header_len = be_u32(header_prefix, 8);
    let header_len_usize = usize::try_from(header_len).map_err(|_| SealError::Oversized)?;
    if header_len_usize < MIN_VGDB1_HEADER_BYTES {
        return Err(SealError::Corrupt);
    }
    if header_len_usize > MAX_VGDB1_HEADER_BYTES {
        return Err(SealError::Oversized);
    }

    let flags = be_u32(header_prefix, 12);
    if (flags & !VGDB1_FLAG_FIPS_MODE) != 0 {
        return Err(SealError::Corrupt);
    }

    let cipher_suite = Vgdb1CipherSuite::from_byte(header_prefix[16])?;
    let kdf_policy = Vgdb1KdfPolicy::from_byte(header_prefix[17])?;
    validate_fips_header_policy(flags, cipher_suite, kdf_policy)?;

    if be_u16(header_prefix, 18) != 0 {
        return Err(SealError::Corrupt);
    }

    let chunk_size = be_u32(header_prefix, 20);
    if !(MIN_VGDB1_CHUNK_SIZE..=MAX_VGDB1_CHUNK_SIZE).contains(&chunk_size)
        || !chunk_size.is_multiple_of(16)
    {
        return Err(SealError::Corrupt);
    }

    let mut db_id = [0u8; 16];
    db_id.copy_from_slice(&header_prefix[24..40]);
    if !validate_uuid_v7(Id::from_bytes(db_id)) {
        return Err(SealError::Corrupt);
    }

    let mut file_salt = [0u8; 32];
    file_salt.copy_from_slice(&header_prefix[40..72]);
    if bool::from(file_salt.ct_eq(&[0u8; 32])) {
        return Err(SealError::Corrupt);
    }

    let generation = be_u64(header_prefix, 72);
    if generation < 1 {
        return Err(SealError::Corrupt);
    }

    let plaintext_len = be_u64(header_prefix, 80);
    if plaintext_len > MAX_VGDB1_PLAINTEXT_BYTES {
        return Err(SealError::Oversized);
    }

    let slot_count = be_u16(header_prefix, 88);
    if !(MIN_VGDB1_SLOTS..=MAX_VGDB1_SLOTS).contains(&usize::from(slot_count)) {
        return Err(SealError::Corrupt);
    }

    Ok(Vgdb1HeaderSummary {
        format_version,
        header_len,
        flags,
        cipher_suite,
        kdf_policy,
        chunk_size,
        db_id,
        file_salt,
        generation,
        plaintext_len,
        slot_count,
    })
}

fn validate_fips_header_policy(
    flags: u32,
    cipher_suite: Vgdb1CipherSuite,
    kdf_policy: Vgdb1KdfPolicy,
) -> Result<(), SealError> {
    if (flags & VGDB1_FLAG_FIPS_MODE) != 0 {
        if kdf_policy != Vgdb1KdfPolicy::Fips {
            return Err(SealError::FipsDisallowed(
                "FLAG_FIPS_MODE requires FIPS kdf_policy",
            ));
        }
        if !cipher_suite.is_fips_approved() {
            return Err(SealError::FipsDisallowed(
                "XChaCha20-Poly1305 is disallowed in FIPS mode",
            ));
        }
    }
    Ok(())
}

fn be_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

fn be_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn be_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

/// Seal `plaintext_sqlite` into a self-contained `VGDB1` encrypted container using `local_mk`.
///
/// Samples a fresh 32-byte CSPRNG `file_salt` on every invocation, validates all header params and
/// unlock slots against standard/FIPS policies, authenticates the header with `HMAC-SHA256`, and
/// encrypts chunks with deterministic nonces bound to `SHA-256(header)` and chunk metadata.
///
/// # Errors
/// Returns [`SealError`] on invalid configuration/slots, `FIPS_MODE` violations, oversized input,
/// CSPRNG failure, or AEAD failure.
pub fn seal_vgdb1_container(
    params: &Vgdb1SealParams,
    local_mk: &KeyBytes,
    plaintext_sqlite: &[u8],
) -> Result<Vec<u8>, SealError> {
    let mut file_salt = [0u8; 32];
    getrandom::fill(&mut file_salt).map_err(|_| SealError::RngFailure)?;
    if bool::from(file_salt.ct_eq(&[0u8; 32])) {
        return Err(SealError::RngFailure);
    }
    seal_vgdb1_container_with_salt(params, local_mk, plaintext_sqlite, file_salt)
}

/// Deterministic `VGDB1` container sealing helper accepting an explicit non-zero 32-byte
/// `file_salt` (intended for KAT / vector verification; production callers must use
/// [`seal_vgdb1_container`]).
///
/// # Errors
/// Returns [`SealError`] on all-zero `file_salt`, invalid configuration/slots, `FIPS_MODE`
/// violations, oversized input, or AEAD failure.
#[doc(hidden)]
pub fn seal_vgdb1_container_with_salt(
    params: &Vgdb1SealParams,
    local_mk: &KeyBytes,
    plaintext_sqlite: &[u8],
    file_salt: [u8; 32],
) -> Result<Vec<u8>, SealError> {
    if bool::from(file_salt.ct_eq(&[0u8; 32])) {
        return Err(SealError::InvalidInput);
    }
    let encoded_slots = validate_seal_params_and_encode_slots(params)?;
    let plaintext_len = u64::try_from(plaintext_sqlite.len()).map_err(|_| SealError::Oversized)?;
    if plaintext_len > MAX_VGDB1_PLAINTEXT_BYTES {
        return Err(SealError::Oversized);
    }

    let header_len_usize = VGDB1_FIXED_HEADER_LEN
        .checked_add(encoded_slots.len())
        .and_then(|n| n.checked_add(VGDB1_HEADER_MAC_LEN))
        .ok_or(SealError::Oversized)?;
    if header_len_usize < MIN_VGDB1_HEADER_BYTES {
        return Err(SealError::Corrupt);
    }
    if header_len_usize > MAX_VGDB1_HEADER_BYTES {
        return Err(SealError::Oversized);
    }

    let keys = derive_container_keys(
        &file_salt,
        local_mk,
        VGDB1_FORMAT_VERSION,
        params.flags,
        params.cipher_suite,
        &params.db_id,
    )?;

    let n_chunks = chunk_count(plaintext_len, params.chunk_size)?;
    let total_len = expected_container_len(
        header_len_usize,
        n_chunks,
        params.cipher_suite,
        plaintext_len,
    )?;

    let mut out = Zeroizing::new(Vec::with_capacity(total_len));
    write_vgdb1_header(
        &mut out,
        params,
        header_len_usize,
        &file_salt,
        plaintext_len,
        &encoded_slots,
        &keys,
    )?;
    debug_assert_eq!(out.len(), header_len_usize);

    let header_hash: [u8; 32] = Sha256::digest(&out[..header_len_usize]).into();
    encrypt_all_chunks(
        &mut out,
        params,
        &keys,
        &header_hash,
        plaintext_sqlite,
        n_chunks,
    )?;

    debug_assert_eq!(out.len(), total_len);
    Ok(std::mem::take(&mut *out))
}

fn validate_seal_params_and_encode_slots(params: &Vgdb1SealParams) -> Result<Vec<u8>, SealError> {
    if (params.flags & !VGDB1_FLAG_FIPS_MODE) != 0 {
        return Err(SealError::InvalidConfig);
    }
    validate_fips_header_policy(params.flags, params.cipher_suite, params.kdf_policy)?;
    if !(MIN_VGDB1_CHUNK_SIZE..=MAX_VGDB1_CHUNK_SIZE).contains(&params.chunk_size)
        || !params.chunk_size.is_multiple_of(16)
        || !validate_uuid_v7(Id::from_bytes(params.db_id))
        || params.generation < 1
    {
        return Err(SealError::InvalidConfig);
    }
    if !(MIN_VGDB1_SLOTS..=MAX_VGDB1_SLOTS).contains(&params.unlock_slots.len()) {
        return Err(SealError::InvalidInput);
    }

    let fips_mode = (params.flags & VGDB1_FLAG_FIPS_MODE) != 0;
    let slot_limits = if fips_mode || params.kdf_policy == Vgdb1KdfPolicy::Fips {
        OpenLimits::fips()
    } else {
        OpenLimits::standard()
    };
    let mut encoded_slots = Vec::new();
    let mut seen_slot_ids = HashSet::with_capacity(params.unlock_slots.len());
    for slot in &params.unlock_slots {
        if !seen_slot_ids.insert(slot.slot_id) {
            return Err(SealError::InvalidInput);
        }
        validate_and_encode_slot(slot, &slot_limits, &mut encoded_slots)?;
    }
    Ok(encoded_slots)
}

fn write_vgdb1_header(
    out: &mut Vec<u8>,
    params: &Vgdb1SealParams,
    header_len_usize: usize,
    file_salt: &[u8; 32],
    plaintext_len: u64,
    encoded_slots: &[u8],
    keys: &ContainerKeys,
) -> Result<(), SealError> {
    let header_len_u32 = u32::try_from(header_len_usize).map_err(|_| SealError::Oversized)?;
    let slot_count_u16 =
        u16::try_from(params.unlock_slots.len()).map_err(|_| SealError::InvalidInput)?;

    out.extend_from_slice(&VGDB1_MAGIC);
    out.extend_from_slice(&VGDB1_FORMAT_VERSION.to_be_bytes());
    out.extend_from_slice(&header_len_u32.to_be_bytes());
    out.extend_from_slice(&params.flags.to_be_bytes());
    out.push(params.cipher_suite as u8);
    out.push(params.kdf_policy as u8);
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&params.chunk_size.to_be_bytes());
    out.extend_from_slice(&params.db_id);
    out.extend_from_slice(file_salt);
    out.extend_from_slice(&params.generation.to_be_bytes());
    out.extend_from_slice(&plaintext_len.to_be_bytes());
    out.extend_from_slice(&slot_count_u16.to_be_bytes());
    out.extend_from_slice(encoded_slots);

    let mut hdr_mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(&*keys.header_mac_key)
        .map_err(|_| SealError::Corrupt)?;
    hdr_mac.update(out);
    let mac_bytes: [u8; 32] = hdr_mac.finalize().into_bytes().into();
    out.extend_from_slice(&mac_bytes);
    Ok(())
}

fn encrypt_all_chunks(
    out: &mut Vec<u8>,
    params: &Vgdb1SealParams,
    keys: &ContainerKeys,
    header_hash: &[u8; 32],
    plaintext_sqlite: &[u8],
    n_chunks: u64,
) -> Result<(), SealError> {
    let chunk_size_usize = usize::try_from(params.chunk_size).map_err(|_| SealError::Oversized)?;
    let nonce_len = params.cipher_suite.nonce_len();
    let mut aad_buf = Vec::with_capacity(32 + CHUNK_FRAME_PREFIX_LEN + nonce_len);

    for chunk_idx in 0..n_chunks {
        let is_final = u8::from(chunk_idx == n_chunks - 1);
        let pt_slice = if plaintext_sqlite.is_empty() {
            &[]
        } else {
            let start_u64 = chunk_idx
                .checked_mul(u64::from(params.chunk_size))
                .ok_or(SealError::Oversized)?;
            let start = usize::try_from(start_u64).map_err(|_| SealError::Oversized)?;
            let end = start
                .checked_add(chunk_size_usize)
                .map_or(plaintext_sqlite.len(), |e| e.min(plaintext_sqlite.len()));
            &plaintext_sqlite[start..end]
        };

        let ct_len = u32::try_from(pt_slice.len()).map_err(|_| SealError::Oversized)?;
        let nonce = derive_chunk_nonce(params.cipher_suite, &keys.nonce_prefix, chunk_idx);
        let nonce_slice = &nonce[..nonce_len];

        out.extend_from_slice(&chunk_idx.to_be_bytes());
        out.push(is_final);
        out.extend_from_slice(&ct_len.to_be_bytes());
        out.extend_from_slice(nonce_slice);

        build_chunk_aad(
            &mut aad_buf,
            header_hash,
            chunk_idx,
            is_final,
            ct_len,
            nonce_slice,
        );

        let ct_start = out.len();
        out.extend_from_slice(pt_slice);
        let ct_end = out.len();
        let (tag_buf, tag_len) = encrypt_chunk_in_place(
            params.cipher_suite,
            keys,
            nonce_slice,
            &aad_buf,
            &mut out[ct_start..ct_end],
        )?;
        out.extend_from_slice(&tag_buf[..tag_len]);
    }
    Ok(())
}

/// Authenticate and decrypt an entire `VGDB1` container using `local_mk`.
///
/// Enforces:
/// - `require_fips`: refuses any container lacking `VGDB1_FLAG_FIPS_MODE` BEFORE decoding slots.
/// - Exact pre-crypto total length check (`checked_mul` / `checked_add`).
/// - Constant-time `header_mac` verification BEFORE touching chunk 0.
/// - Per-chunk deterministic nonce verification, constant-time MAC/AEAD tag verification BEFORE
///   releasing decrypted bytes, and strict rejection of truncation, extension, reordering, or
///   cross-container chunk splicing.
/// - Exact single-allocation `Zeroizing<Vec<u8>>` output buffer (zero realloc leaks).
///
/// # Errors
/// Returns [`SealError`] on truncation, corruption, `FIPS_MODE` violations, header/chunk
/// authentication failure, or trailing bytes.
pub fn open_vgdb1_container(
    container_bytes: &[u8],
    local_mk: &KeyBytes,
    require_fips: bool,
) -> Result<(Vgdb1Header, Zeroizing<Vec<u8>>), SealError> {
    let summary = verify_vgdb1_header_only(container_bytes)?;
    if require_fips && !summary.fips_mode() {
        return Err(SealError::FipsDisallowed(
            "container does not have FLAG_FIPS_MODE set",
        ));
    }

    let header = Vgdb1Header::decode_unverified(container_bytes)?;
    let header_len = usize::try_from(header.header_len).map_err(|_| SealError::Oversized)?;
    let n_chunks = chunk_count(header.plaintext_len, header.chunk_size)?;
    let expected_total = expected_container_len(
        header_len,
        n_chunks,
        header.cipher_suite,
        header.plaintext_len,
    )?;

    if container_bytes.len() < expected_total {
        return Err(SealError::Truncated);
    }
    if container_bytes.len() > expected_total {
        return Err(SealError::Corrupt);
    }

    let keys = derive_container_keys(
        &header.file_salt,
        local_mk,
        header.format_version,
        header.flags,
        header.cipher_suite,
        &header.db_id,
    )?;

    let mac_offset = header_len
        .checked_sub(VGDB1_HEADER_MAC_LEN)
        .ok_or(SealError::Corrupt)?;
    let mut hdr_mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(&*keys.header_mac_key)
        .map_err(|_| SealError::Corrupt)?;
    hdr_mac.update(&container_bytes[..mac_offset]);
    hdr_mac
        .verify_slice(&header.header_mac)
        .map_err(|_| SealError::AuthenticationFailed)?;

    let header_hash: [u8; 32] = Sha256::digest(&container_bytes[..header_len]).into();
    let pt_cap = usize::try_from(header.plaintext_len).map_err(|_| SealError::Oversized)?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(pt_cap));
    let chunk_cap = usize::try_from(header.chunk_size).map_err(|_| SealError::Oversized)?;
    let mut chunk_scratch = Zeroizing::new(Vec::with_capacity(chunk_cap));
    let mut pos = header_len;
    let mut total_pt_len = 0u64;
    let mut aad_buf =
        Vec::with_capacity(32 + CHUNK_FRAME_PREFIX_LEN + header.cipher_suite.nonce_len());

    for chunk_idx in 0..n_chunks {
        let (next_pos, chunk_pt_len) = decrypt_single_chunk_frame(
            container_bytes,
            pos,
            &header,
            n_chunks,
            chunk_idx,
            &keys,
            &header_hash,
            &mut aad_buf,
            &mut chunk_scratch,
            &mut plaintext,
        )?;
        total_pt_len = total_pt_len
            .checked_add(u64::from(chunk_pt_len))
            .ok_or(SealError::Oversized)?;
        if total_pt_len > header.plaintext_len {
            return Err(SealError::Corrupt);
        }
        pos = next_pos;
    }

    if pos != container_bytes.len() || total_pt_len != header.plaintext_len {
        return Err(SealError::Corrupt);
    }

    Ok((header, plaintext))
}

#[allow(clippy::too_many_arguments)]
fn decrypt_single_chunk_frame(
    container_bytes: &[u8],
    pos: usize,
    header: &Vgdb1Header,
    n_chunks: u64,
    chunk_idx: u64,
    keys: &ContainerKeys,
    header_hash: &[u8; 32],
    aad_buf: &mut Vec<u8>,
    scratch: &mut Zeroizing<Vec<u8>>,
    plaintext: &mut Zeroizing<Vec<u8>>,
) -> Result<(usize, u32), SealError> {
    let frame_prefix_end = pos
        .checked_add(CHUNK_FRAME_PREFIX_LEN)
        .ok_or(SealError::Truncated)?;
    if frame_prefix_end > container_bytes.len() {
        return Err(SealError::Truncated);
    }

    if be_u64(container_bytes, pos) != chunk_idx {
        return Err(SealError::Corrupt);
    }
    let is_final = container_bytes[pos + 8];
    if is_final != u8::from(chunk_idx == n_chunks - 1) {
        return Err(SealError::Corrupt);
    }

    let ct_len = be_u32(container_bytes, pos + 9);
    if is_final == 0 {
        if ct_len != header.chunk_size {
            return Err(SealError::Corrupt);
        }
    } else if header.plaintext_len == 0 {
        if ct_len != 0 {
            return Err(SealError::Corrupt);
        }
    } else if ct_len < 1 || ct_len > header.chunk_size {
        return Err(SealError::Corrupt);
    }

    let ct_len_usize = usize::try_from(ct_len).map_err(|_| SealError::Oversized)?;
    let nonce_len = header.cipher_suite.nonce_len();
    let tag_len = header.cipher_suite.tag_len();
    let nonce_end = frame_prefix_end
        .checked_add(nonce_len)
        .ok_or(SealError::Truncated)?;
    let ct_end = nonce_end
        .checked_add(ct_len_usize)
        .ok_or(SealError::Truncated)?;
    let tag_end = ct_end.checked_add(tag_len).ok_or(SealError::Truncated)?;
    if tag_end > container_bytes.len() {
        return Err(SealError::Truncated);
    }

    let frame_nonce = &container_bytes[frame_prefix_end..nonce_end];
    let expected_nonce = derive_chunk_nonce(header.cipher_suite, &keys.nonce_prefix, chunk_idx);
    if !bool::from(frame_nonce.ct_eq(&expected_nonce[..nonce_len])) {
        return Err(SealError::AuthenticationFailed);
    }

    build_chunk_aad(
        aad_buf,
        header_hash,
        chunk_idx,
        is_final,
        ct_len,
        frame_nonce,
    );
    decrypt_chunk_into(
        header.cipher_suite,
        keys,
        frame_nonce,
        aad_buf,
        &container_bytes[nonce_end..ct_end],
        &container_bytes[ct_end..tag_end],
        scratch,
        plaintext,
    )?;

    Ok((tag_end, ct_len))
}

struct ContainerKeys {
    header_mac_key: Zeroizing<[u8; 32]>,
    enc_key: Zeroizing<[u8; 32]>,
    mac_key: Zeroizing<[u8; 32]>,
    nonce_prefix: Zeroizing<[u8; 16]>,
}

fn derive_container_keys(
    file_salt: &[u8; 32],
    local_mk: &KeyBytes,
    format_version: u16,
    flags: u32,
    cipher_suite: Vgdb1CipherSuite,
    db_id: &[u8; 16],
) -> Result<ContainerKeys, SealError> {
    let mut info_ctx = [0u8; 23];
    info_ctx[0..2].copy_from_slice(&format_version.to_be_bytes());
    info_ctx[2..6].copy_from_slice(&flags.to_be_bytes());
    info_ctx[6] = cipher_suite as u8;
    info_ctx[7..23].copy_from_slice(db_id);

    let hk = Hkdf::<Sha256>::new(Some(file_salt), local_mk.expose());
    let header_mac_key =
        expand_with_ctx::<32>(&hk, b"vaelsguard:vgdb1:header-mac-v1\0", &info_ctx)?;
    let enc_key = expand_with_ctx::<32>(&hk, b"vaelsguard:vgdb1:chunk-enc-v1\0", &info_ctx)?;
    let mac_key = expand_with_ctx::<32>(&hk, b"vaelsguard:vgdb1:chunk-mac-v1\0", &info_ctx)?;
    let nonce_prefix =
        expand_with_ctx::<16>(&hk, b"vaelsguard:vgdb1:nonce-prefix-v1\0", &info_ctx)?;

    Ok(ContainerKeys {
        header_mac_key,
        enc_key,
        mac_key,
        nonce_prefix,
    })
}

fn expand_with_ctx<const N: usize>(
    hk: &Hkdf<Sha256>,
    domain: &[u8],
    info_ctx: &[u8; 23],
) -> Result<Zeroizing<[u8; N]>, SealError> {
    let mut info = Vec::with_capacity(domain.len() + info_ctx.len());
    info.extend_from_slice(domain);
    info.extend_from_slice(info_ctx);
    let mut out = Zeroizing::new([0u8; N]);
    hk.expand(&info, &mut *out)
        .map_err(|_| SealError::Corrupt)?;
    Ok(out)
}

fn derive_chunk_nonce(
    suite: Vgdb1CipherSuite,
    nonce_prefix: &[u8; 16],
    chunk_idx: u64,
) -> [u8; 24] {
    let mut out = [0u8; 24];
    match suite {
        Vgdb1CipherSuite::XChaCha20Poly1305 => {
            out[0..16].copy_from_slice(nonce_prefix);
            out[16..24].copy_from_slice(&chunk_idx.to_be_bytes());
        }
        Vgdb1CipherSuite::Aes256CtrHmacSha256 => {
            out[0..4].copy_from_slice(&nonce_prefix[0..4]);
            out[4..12].copy_from_slice(&chunk_idx.to_be_bytes());
            out[12..16].copy_from_slice(&0u32.to_be_bytes());
        }
        Vgdb1CipherSuite::Aes256Gcm => {
            out[0..4].copy_from_slice(&nonce_prefix[0..4]);
            out[4..12].copy_from_slice(&chunk_idx.to_be_bytes());
        }
    }
    out
}

fn build_chunk_aad(
    aad_buf: &mut Vec<u8>,
    header_hash: &[u8; 32],
    chunk_idx: u64,
    is_final: u8,
    ct_len: u32,
    nonce: &[u8],
) {
    aad_buf.clear();
    aad_buf.extend_from_slice(header_hash);
    aad_buf.extend_from_slice(&chunk_idx.to_be_bytes());
    aad_buf.push(is_final);
    aad_buf.extend_from_slice(&ct_len.to_be_bytes());
    aad_buf.extend_from_slice(nonce);
}

fn encrypt_chunk_in_place(
    suite: Vgdb1CipherSuite,
    keys: &ContainerKeys,
    nonce: &[u8],
    aad: &[u8],
    ct_buf: &mut [u8],
) -> Result<([u8; 32], usize), SealError> {
    let key_arr: &[u8; 32] = &keys.enc_key;
    let mut tag_out = [0u8; 32];
    match suite {
        Vgdb1CipherSuite::XChaCha20Poly1305 => {
            let nonce_arr: &[u8; 24] = nonce.try_into().map_err(|_| SealError::Corrupt)?;
            let instance = XChaCha20Poly1305::new(key_arr.into());
            let tag = instance
                .encrypt_inout_detached(nonce_arr.into(), aad, ct_buf.into())
                .map_err(|_| SealError::Corrupt)?;
            tag_out[..AEAD_TAG_LEN].copy_from_slice(&tag);
            Ok((tag_out, AEAD_TAG_LEN))
        }
        Vgdb1CipherSuite::Aes256CtrHmacSha256 => {
            let iv_arr: &[u8; 16] = nonce.try_into().map_err(|_| SealError::Corrupt)?;
            let mut cipher = Ctr128BE::<Aes256>::new(key_arr.into(), iv_arr.into());
            cipher.apply_keystream(ct_buf);
            let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(&*keys.mac_key)
                .map_err(|_| SealError::Corrupt)?;
            mac.update(aad);
            mac.update(ct_buf);
            let tag: [u8; 32] = mac.finalize().into_bytes().into();
            Ok((tag, 32))
        }
        Vgdb1CipherSuite::Aes256Gcm => {
            let nonce_arr: &[u8; 12] = nonce.try_into().map_err(|_| SealError::Corrupt)?;
            let instance = Aes256Gcm::new(key_arr.into());
            let tag = instance
                .encrypt_inout_detached(nonce_arr.into(), aad, ct_buf.into())
                .map_err(|_| SealError::Corrupt)?;
            tag_out[..AEAD_TAG_LEN].copy_from_slice(&tag);
            Ok((tag_out, AEAD_TAG_LEN))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn decrypt_chunk_into(
    suite: Vgdb1CipherSuite,
    keys: &ContainerKeys,
    nonce: &[u8],
    aad: &[u8],
    ct_slice: &[u8],
    tag_slice: &[u8],
    scratch: &mut Zeroizing<Vec<u8>>,
    plaintext: &mut Zeroizing<Vec<u8>>,
) -> Result<(), SealError> {
    let key_arr: &[u8; 32] = &keys.enc_key;
    match suite {
        Vgdb1CipherSuite::XChaCha20Poly1305 => {
            let nonce_arr: &[u8; 24] = nonce.try_into().map_err(|_| SealError::Corrupt)?;
            let tag_arr: &[u8; AEAD_TAG_LEN] =
                tag_slice.try_into().map_err(|_| SealError::Corrupt)?;
            scratch.zeroize();
            scratch.extend_from_slice(ct_slice);
            let instance = XChaCha20Poly1305::new(key_arr.into());
            if instance
                .decrypt_inout_detached(
                    nonce_arr.into(),
                    aad,
                    scratch.as_mut_slice().into(),
                    tag_arr.into(),
                )
                .is_err()
            {
                scratch.zeroize();
                return Err(SealError::AuthenticationFailed);
            }
            plaintext.extend_from_slice(scratch);
            scratch.zeroize();
        }
        Vgdb1CipherSuite::Aes256CtrHmacSha256 => {
            let iv_arr: &[u8; 16] = nonce.try_into().map_err(|_| SealError::Corrupt)?;
            let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(&*keys.mac_key)
                .map_err(|_| SealError::Corrupt)?;
            mac.update(aad);
            mac.update(ct_slice);
            // Constant-time EtM tag check BEFORE decrypting or copying into plaintext.
            mac.verify_slice(tag_slice)
                .map_err(|_| SealError::AuthenticationFailed)?;
            let out_start = plaintext.len();
            plaintext.extend_from_slice(ct_slice);
            let mut cipher = Ctr128BE::<Aes256>::new(key_arr.into(), iv_arr.into());
            cipher.apply_keystream(&mut plaintext[out_start..]);
        }
        Vgdb1CipherSuite::Aes256Gcm => {
            let nonce_arr: &[u8; 12] = nonce.try_into().map_err(|_| SealError::Corrupt)?;
            let tag_arr: &[u8; AEAD_TAG_LEN] =
                tag_slice.try_into().map_err(|_| SealError::Corrupt)?;
            scratch.zeroize();
            scratch.extend_from_slice(ct_slice);
            let instance = Aes256Gcm::new(key_arr.into());
            if instance
                .decrypt_inout_detached(
                    nonce_arr.into(),
                    aad,
                    scratch.as_mut_slice().into(),
                    tag_arr.into(),
                )
                .is_err()
            {
                scratch.zeroize();
                return Err(SealError::AuthenticationFailed);
            }
            plaintext.extend_from_slice(scratch);
            scratch.zeroize();
        }
    }
    Ok(())
}

fn chunk_count(plaintext_len: u64, chunk_size: u32) -> Result<u64, SealError> {
    if plaintext_len == 0 {
        return Ok(1);
    }
    let cs = u64::from(chunk_size);
    if cs == 0 {
        return Err(SealError::Corrupt);
    }
    Ok(plaintext_len.div_ceil(cs))
}

fn expected_container_len(
    header_len: usize,
    n_chunks: u64,
    suite: Vgdb1CipherSuite,
    plaintext_len: u64,
) -> Result<usize, SealError> {
    let per_chunk_overhead = CHUNK_FRAME_PREFIX_LEN
        .checked_add(suite.nonce_len())
        .and_then(|n| n.checked_add(suite.tag_len()))
        .ok_or(SealError::Oversized)?;
    let per_chunk_u64 = u64::try_from(per_chunk_overhead).map_err(|_| SealError::Oversized)?;
    let total_overhead = n_chunks
        .checked_mul(per_chunk_u64)
        .ok_or(SealError::Oversized)?;
    let total_u64 = u64::try_from(header_len)
        .map_err(|_| SealError::Oversized)?
        .checked_add(total_overhead)
        .and_then(|n| n.checked_add(plaintext_len))
        .ok_or(SealError::Oversized)?;
    usize::try_from(total_u64).map_err(|_| SealError::Oversized)
}

fn decode_slot(
    buf: &[u8],
    pos: &mut usize,
    slot_limits: &OpenLimits,
) -> Result<Vgdb1UnlockSlot, SealError> {
    let slot_id_bytes = read_exact_slice(buf, pos, 16)?;
    let arr: [u8; 16] = slot_id_bytes.try_into().map_err(|_| SealError::Corrupt)?;
    let slot_id = Id::from_bytes(arr);
    if !validate_uuid_v7(slot_id) {
        return Err(SealError::Corrupt);
    }

    let epoch_bytes = read_exact_slice(buf, pos, 4)?;
    let mk_epoch = u32::from_be_bytes([
        epoch_bytes[0],
        epoch_bytes[1],
        epoch_bytes[2],
        epoch_bytes[3],
    ]);
    if mk_epoch < 1 {
        return Err(SealError::Corrupt);
    }

    let status = read_exact_slice(buf, pos, 1)?[0];
    if status != VGDB1_SLOT_STATUS_ACTIVE {
        return Err(SealError::Corrupt);
    }

    let label_len = usize::from(read_u16_be(buf, pos)?);
    if !(1..=MAX_SLOT_LABEL_BYTES).contains(&label_len) {
        return Err(SealError::Corrupt);
    }
    let label_bytes = read_exact_slice(buf, pos, label_len)?;
    let slot_label = std::str::from_utf8(label_bytes)
        .map_err(|_| SealError::Corrupt)?
        .to_owned();
    validate_slot_label(&slot_label).map_err(|_| SealError::Corrupt)?;

    let manifest_len = usize::from(read_u16_be(buf, pos)?);
    if !(2..=MAX_SLOT_MANIFEST_BYTES).contains(&manifest_len) {
        return Err(SealError::Corrupt);
    }
    let manifest_bytes = read_exact_slice(buf, pos, manifest_len)?;
    let manifest = FactorManifest::decode(manifest_bytes, slot_limits)?;

    let wrapped_len = usize::from(read_u16_be(buf, pos)?);
    if !(MIN_SLOT_WRAPPED_BYTES..=MAX_SLOT_WRAPPED_BYTES).contains(&wrapped_len) {
        return Err(SealError::Corrupt);
    }
    let wrapped_bytes = read_exact_slice(buf, pos, wrapped_len)?;
    validate_wrapped_local_mk(slot_id, mk_epoch, wrapped_bytes, slot_limits)?;

    let hint_count = usize::from(read_exact_slice(buf, pos, 1)?[0]);
    if hint_count > MAX_SLOT_HINTS {
        return Err(SealError::Corrupt);
    }

    let mut factor_hints = Vec::with_capacity(hint_count);
    let mut prev_idx: Option<u8> = None;
    for _ in 0..hint_count {
        let factor_idx = read_exact_slice(buf, pos, 1)?[0];
        if let Some(prev) = prev_idx
            && factor_idx <= prev
        {
            return Err(SealError::Corrupt);
        }
        prev_idx = Some(factor_idx);

        let desc = manifest
            .descriptors
            .get(usize::from(factor_idx))
            .ok_or(SealError::Corrupt)?;

        let kind_byte = read_exact_slice(buf, pos, 1)?[0];
        let factor_kind = LocalFactorKind::from_byte(kind_byte).ok_or(SealError::Corrupt)?;
        if factor_kind != desc.kind()
            || !matches!(
                factor_kind,
                LocalFactorKind::Fido2HmacSecret
                    | LocalFactorKind::OsKeyring
                    | LocalFactorKind::YubiKeyChallenge
            )
        {
            return Err(SealError::Corrupt);
        }

        let hint_len = usize::from(read_u16_be(buf, pos)?);
        if !(MIN_HINT_JSON_BYTES..=MAX_HINT_JSON_BYTES).contains(&hint_len) {
            return Err(SealError::Corrupt);
        }
        let hint_bytes = read_exact_slice(buf, pos, hint_len)?;
        let hint_json = std::str::from_utf8(hint_bytes)
            .map_err(|_| SealError::Corrupt)?
            .to_owned();
        validate_local_factor_hint_json(factor_kind, &hint_json).map_err(|_| SealError::Corrupt)?;

        factor_hints.push(Vgdb1FactorHint {
            factor_idx,
            factor_kind,
            hint_json,
        });
    }

    Ok(Vgdb1UnlockSlot {
        slot_id,
        mk_epoch,
        status,
        slot_label,
        factor_manifest: manifest_bytes.to_vec(),
        wrapped_local_mk: wrapped_bytes.to_vec(),
        factor_hints,
    })
}

fn validate_and_encode_slot(
    slot: &Vgdb1UnlockSlot,
    slot_limits: &OpenLimits,
    out: &mut Vec<u8>,
) -> Result<(), SealError> {
    if !validate_uuid_v7(slot.slot_id)
        || slot.mk_epoch < 1
        || slot.status != VGDB1_SLOT_STATUS_ACTIVE
    {
        return Err(SealError::InvalidInput);
    }
    validate_slot_label(&slot.slot_label)?;

    if !(2..=MAX_SLOT_MANIFEST_BYTES).contains(&slot.factor_manifest.len()) {
        return Err(SealError::InvalidInput);
    }
    let manifest = FactorManifest::decode(&slot.factor_manifest, slot_limits)?;

    if !(MIN_SLOT_WRAPPED_BYTES..=MAX_SLOT_WRAPPED_BYTES).contains(&slot.wrapped_local_mk.len()) {
        return Err(SealError::InvalidInput);
    }
    validate_wrapped_local_mk(
        slot.slot_id,
        slot.mk_epoch,
        &slot.wrapped_local_mk,
        slot_limits,
    )?;

    if slot.factor_hints.len() > MAX_SLOT_HINTS {
        return Err(SealError::InvalidInput);
    }

    let label_len_u16 =
        u16::try_from(slot.slot_label.len()).map_err(|_| SealError::InvalidInput)?;
    let manifest_len_u16 =
        u16::try_from(slot.factor_manifest.len()).map_err(|_| SealError::InvalidInput)?;
    let wrapped_len_u16 =
        u16::try_from(slot.wrapped_local_mk.len()).map_err(|_| SealError::InvalidInput)?;
    let hint_count_u8 =
        u8::try_from(slot.factor_hints.len()).map_err(|_| SealError::InvalidInput)?;

    out.extend_from_slice(slot.slot_id.as_bytes());
    out.extend_from_slice(&slot.mk_epoch.to_be_bytes());
    out.push(slot.status);
    out.extend_from_slice(&label_len_u16.to_be_bytes());
    out.extend_from_slice(slot.slot_label.as_bytes());
    out.extend_from_slice(&manifest_len_u16.to_be_bytes());
    out.extend_from_slice(&slot.factor_manifest);
    out.extend_from_slice(&wrapped_len_u16.to_be_bytes());
    out.extend_from_slice(&slot.wrapped_local_mk);
    out.push(hint_count_u8);

    let mut prev_idx: Option<u8> = None;
    for hint in &slot.factor_hints {
        if let Some(prev) = prev_idx
            && hint.factor_idx <= prev
        {
            return Err(SealError::InvalidInput);
        }
        prev_idx = Some(hint.factor_idx);

        let desc = manifest
            .descriptors
            .get(usize::from(hint.factor_idx))
            .ok_or(SealError::InvalidInput)?;
        if hint.factor_kind != desc.kind()
            || !matches!(
                hint.factor_kind,
                LocalFactorKind::Fido2HmacSecret
                    | LocalFactorKind::OsKeyring
                    | LocalFactorKind::YubiKeyChallenge
            )
        {
            return Err(SealError::InvalidInput);
        }
        if !(MIN_HINT_JSON_BYTES..=MAX_HINT_JSON_BYTES).contains(&hint.hint_json.len()) {
            return Err(SealError::InvalidInput);
        }
        validate_local_factor_hint_json(hint.factor_kind, &hint.hint_json)
            .map_err(|_| SealError::InvalidInput)?;

        let hint_len_u16 =
            u16::try_from(hint.hint_json.len()).map_err(|_| SealError::InvalidInput)?;
        out.push(hint.factor_idx);
        out.push(hint.factor_kind.to_byte());
        out.extend_from_slice(&hint_len_u16.to_be_bytes());
        out.extend_from_slice(hint.hint_json.as_bytes());
    }

    Ok(())
}

fn validate_wrapped_local_mk(
    slot_id: Id,
    mk_epoch: u32,
    wrapped_local_mk: &[u8],
    slot_limits: &OpenLimits,
) -> Result<(), SealError> {
    let pre = parse_header(wrapped_local_mk, KeyKind::SymmetricKey, slot_limits)?;
    if pre.header_ext.slot_id != Some(slot_id)
        || pre.header_ext.dek_epoch != Some(mk_epoch)
        || pre.header_ext.kek_id.is_some()
        || pre.header_ext.dek_id.is_some()
        || pre.header_ext.recipient_key_id.is_some()
        || pre.ciphertext_len != WRAPPED_LOCAL_MK_PLAINTEXT_LEN
    {
        return Err(SealError::Corrupt);
    }
    Ok(())
}

fn read_exact_slice<'a>(buf: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], SealError> {
    let end = pos.checked_add(len).ok_or(SealError::Corrupt)?;
    if end > buf.len() {
        return Err(SealError::Corrupt);
    }
    let slice = &buf[*pos..end];
    *pos = end;
    Ok(slice)
}

fn read_u16_be(buf: &[u8], pos: &mut usize) -> Result<u16, SealError> {
    let s = read_exact_slice(buf, pos, 2)?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aead_suites_do_not_touch_plaintext_buffer_when_tag_fails() {
        let keys = ContainerKeys {
            header_mac_key: Zeroizing::new([0x11; 32]),
            enc_key: Zeroizing::new([0x22; 32]),
            mac_key: Zeroizing::new([0x33; 32]),
            nonce_prefix: Zeroizing::new([0x44; 16]),
        };
        let aad = b"vgdb1-test-aad";
        for suite in [
            Vgdb1CipherSuite::XChaCha20Poly1305,
            Vgdb1CipherSuite::Aes256Gcm,
        ] {
            let nonce = derive_chunk_nonce(suite, &keys.nonce_prefix, 0);
            let nonce_slice = &nonce[..suite.nonce_len()];
            let mut ct = b"sensitive-chunk-payload".to_vec();
            let (mut tag, tag_len) =
                encrypt_chunk_in_place(suite, &keys, nonce_slice, aad, &mut ct).expect("encrypt");
            tag[0] ^= 0xff; // Tamper tag

            let mut scratch = Zeroizing::new(Vec::with_capacity(64));
            let mut plaintext = Zeroizing::new(Vec::with_capacity(64));
            plaintext.extend_from_slice(b"verified-prefix:");
            let prefix_len = plaintext.len();

            let err = decrypt_chunk_into(
                suite,
                &keys,
                nonce_slice,
                aad,
                &ct,
                &tag[..tag_len],
                &mut scratch,
                &mut plaintext,
            )
            .expect_err("tampered tag must fail");
            assert!(matches!(err, SealError::AuthenticationFailed));
            assert_eq!(plaintext.as_slice(), b"verified-prefix:");
            assert_eq!(plaintext.len(), prefix_len);
            assert!(scratch.is_empty());
        }
    }
}
