//! Composite local single-user unlock combiner (`1..=8` AND-combined factors).
//!
//! Combines `Password` (Argon2id), `KeyFile` (streaming BLAKE3 + HKDF-SHA256 using a
//! `Zeroizing` 4 KiB chunk buffer), `Fido2HmacSecret` (32B PRF), `OsKeyring` (32B), and
//! `Recovery` (32B) with canonical binary factor descriptors and `HKDF-SHA256` into a
//! 32-byte `slot_kek`, then seals/opens `WrappedLocalMkBody` (`0x14`) in a `VG01` (`kdf_id = 0`)
//! envelope under `"vaelsguard-local-mk-v1"` AAD.

use std::fmt;
use std::fs::OpenOptions;
use std::io::Read;
use std::path::Path;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use hkdf::Hkdf;
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use vaelsguard_core::{
    Id, KeyBytes, LocalFactorKind, Payload, PayloadCodec, SecretBytes, WrappedLocalMkBody,
};
use zeroize::{Zeroize, Zeroizing};

use crate::aad::ContextAad;
use crate::envelope::{KeyMaterial, SealConfig, VgEnvelope};
use crate::error::SealError;
use crate::header::{CipherId, HeaderExt, KeyKind, OpenLimits};

/// Minimum number of factors required to unlock a local slot (`1`).
pub const MIN_LOCAL_FACTORS: usize = 1;
/// Maximum number of AND-combined factors per local unlock slot (`8`).
pub const MAX_LOCAL_FACTORS: usize = 8;
/// Streaming read chunk size for `KeyFile` hashing (`4 KiB`).
const KEYFILE_CHUNK_BYTES: usize = 4096;
/// Minimum password length on local unlock slot creation (`12` bytes).
const MIN_SEAL_PASSWORD_BYTES: usize = 12;
/// Minimum password length on local unlock (`1` byte).
const MIN_OPEN_PASSWORD_BYTES: usize = 1;
/// Maximum password length (`4096` bytes).
const MAX_PASSWORD_BYTES: usize = 4096;
/// Minimum keyfile byte length (`32` bytes).
const MIN_KEYFILE_BYTES: usize = 32;
/// Maximum keyfile byte length (`16 MiB`).
const MAX_KEYFILE_BYTES: usize = 16 * 1024 * 1024;
/// Expected plaintext length of `WrappedLocalMkBody` (`ver(1) + tag(1) + local_mk(32)`).
const WRAPPED_LOCAL_MK_PLAINTEXT_LEN: usize = 34;
/// Default PBKDF2-HMAC-SHA256 iteration count under `FIPS_MODE` (NIST SP 800-132).
pub const DEFAULT_FIPS_PBKDF2_ITERATIONS: u32 = 600_000;
/// `hash_alg` byte for `PasswordPbkdf2` (`1` = PBKDF2-HMAC-SHA256).
const PBKDF2_SHA256_ALG_ID: u8 = 1;
/// `hash_alg` byte for `KeyFileSha256` (`2` = SHA-256).
const KEYFILE_SHA256_ALG_ID: u8 = 2;

struct ZeroizingBlake3(blake3::Hasher);

impl ZeroizingBlake3 {
    fn new() -> Self {
        Self(blake3::Hasher::new())
    }
}

impl Drop for ZeroizingBlake3 {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

struct ZeroizingSha256(Sha256);

impl ZeroizingSha256 {
    fn new() -> Self {
        Self(Sha256::new())
    }
}

impl Drop for ZeroizingSha256 {
    fn drop(&mut self) {
        Digest::reset(&mut self.0);
    }
}

/// Argon2id parameters used when sealing a `Password` local factor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalPasswordParams {
    /// Memory cost in KiB (`>= 19_456`, default `65_536`).
    pub mem_kib: u32,
    /// Iteration count (`>= 1`, default `3`).
    pub time: u32,
    /// Parallelism lanes (`>= 1`, default `1`).
    pub parallelism: u32,
}

impl Default for LocalPasswordParams {
    fn default() -> Self {
        Self {
            mem_kib: 65_536,
            time: 3,
            parallelism: 1,
        }
    }
}

/// Borrowed authentication factor input supplied to the composite combiner.
pub enum LocalFactorInput<'a> {
    /// User passphrase derived via Argon2id.
    Password(&'a SecretBytes),
    /// Path to a keyfile hashed via streaming BLAKE3 inside a `Zeroizing` chunk buffer.
    KeyFilePath(&'a Path),
    /// In-memory keyfile bytes hashed via BLAKE3 + HKDF.
    KeyFileBytes(&'a SecretBytes),
    /// 32-byte FIDO2 `hmac-secret` PRF output.
    Fido2HmacSecret(&'a KeyBytes),
    /// 32-byte OS Keyring / Keychain secret.
    OsKeyring(&'a KeyBytes),
    /// 32-byte offline recovery key.
    Recovery(&'a KeyBytes),
    /// 20-byte `YubiKey` HMAC-SHA1 challenge-response output.
    YubiKeyResponse(&'a YubiKeyResponse),
}

/// Fixed 20-byte `YubiKey` HMAC-SHA1 challenge-response buffer with zeroization and redacted `Debug`.
pub struct YubiKeyResponse(Zeroizing<[u8; 20]>);

impl YubiKeyResponse {
    /// Wrap a 20-byte HMAC-SHA1 response in a zeroizing buffer.
    #[must_use]
    pub fn new(bytes: [u8; 20]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Copy an exact 20-byte slice into a zeroizing response buffer.
    #[must_use]
    pub fn from_slice(slice: &[u8]) -> Option<Self> {
        if slice.len() != 20 {
            return None;
        }
        let mut out = Self::zeroed();
        out.expose_mut().copy_from_slice(slice);
        Some(out)
    }

    /// Allocate a zero-initialized 20-byte response buffer.
    #[must_use]
    pub fn zeroed() -> Self {
        Self(Zeroizing::new([0u8; 20]))
    }

    /// Borrow the 20-byte response array.
    #[must_use]
    pub fn expose(&self) -> &[u8; 20] {
        &self.0
    }

    /// Mutably borrow the 20-byte response array in place.
    #[must_use]
    pub fn expose_mut(&mut self) -> &mut [u8; 20] {
        &mut self.0
    }
}

impl fmt::Debug for YubiKeyResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("YubiKeyResponse([redacted])")
    }
}

impl PartialEq for YubiKeyResponse {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_slice().ct_eq(other.0.as_slice()).into()
    }
}

impl Eq for YubiKeyResponse {}

/// Derive the 32-byte domain-bound `YubiKey` challenge sent to the hardware token for
/// `(db_id, slot_id, factor_idx, manifest_challenge)` to prevent cross-DB/cross-slot replay.
///
/// # Errors
/// Returns [`SealError::InvalidInput`] if `factor_idx` overflows `u16` or `manifest_challenge` is all zero.
pub fn yubikey_domain_challenge(
    db_id: &[u8; 16],
    slot_id: Id,
    factor_idx: usize,
    manifest_challenge: &[u8; 32],
) -> Result<[u8; 32], SealError> {
    if bool::from(manifest_challenge.ct_eq(&[0u8; 32])) {
        return Err(SealError::InvalidInput);
    }
    let idx_u16 = u16::try_from(factor_idx).map_err(|_| SealError::InvalidInput)?;
    let mut hasher = Sha256::new();
    hasher.update(b"vaelsguard-yk-chal-v1\0");
    hasher.update(db_id);
    hasher.update(slot_id.as_bytes());
    hasher.update(idx_u16.to_le_bytes());
    hasher.update(manifest_challenge);
    Ok(hasher.finalize().into())
}

impl LocalFactorInput<'_> {
    /// Return the [`LocalFactorKind`] for this input.
    #[must_use]
    pub const fn kind(&self) -> LocalFactorKind {
        match self {
            Self::Password(_) => LocalFactorKind::Password,
            Self::KeyFilePath(_) | Self::KeyFileBytes(_) => LocalFactorKind::KeyFile,
            Self::Fido2HmacSecret(_) => LocalFactorKind::Fido2HmacSecret,
            Self::OsKeyring(_) => LocalFactorKind::OsKeyring,
            Self::Recovery(_) => LocalFactorKind::Recovery,
            Self::YubiKeyResponse(_) => LocalFactorKind::YubiKeyChallenge,
        }
    }
}

impl fmt::Debug for LocalFactorInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password(_) => f.write_str("LocalFactorInput::Password([redacted])"),
            Self::KeyFilePath(_) => f.write_str("LocalFactorInput::KeyFilePath([redacted])"),
            Self::KeyFileBytes(_) => f.write_str("LocalFactorInput::KeyFileBytes([redacted])"),
            Self::Fido2HmacSecret(_) => {
                f.write_str("LocalFactorInput::Fido2HmacSecret([redacted])")
            }
            Self::OsKeyring(_) => f.write_str("LocalFactorInput::OsKeyring([redacted])"),
            Self::Recovery(_) => f.write_str("LocalFactorInput::Recovery([redacted])"),
            Self::YubiKeyResponse(_) => {
                f.write_str("LocalFactorInput::YubiKeyResponse([redacted])")
            }
        }
    }
}

/// Non-secret binary descriptor for a single factor in a [`FactorManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalFactorDescriptor {
    /// Argon2id cost parameters and 32-byte CSPRNG salt.
    Password {
        /// Memory cost in KiB.
        mem_kib: u32,
        /// Iteration count.
        time: u32,
        /// Parallelism lanes.
        parallelism: u32,
        /// 32-byte CSPRNG salt.
        salt: [u8; 32],
    },
    /// PBKDF2-HMAC-SHA256 cost parameters and 32-byte CSPRNG salt (`FIPS_MODE` compatible).
    PasswordPbkdf2 {
        /// PBKDF2-HMAC-SHA256 iteration count (`>= 310_000` standard, `>= 600_000` FIPS).
        iterations: u32,
        /// 32-byte CSPRNG salt.
        salt: [u8; 32],
    },
    /// Keyfile domain salt (streaming BLAKE3).
    KeyFile {
        /// 32-byte CSPRNG salt.
        salt: [u8; 32],
    },
    /// Keyfile domain salt (streaming SHA-256, `FIPS_MODE` compatible).
    KeyFileSha256 {
        /// 32-byte CSPRNG salt.
        salt: [u8; 32],
    },
    /// FIDO2 `hmac-secret` domain salt.
    Fido2HmacSecret {
        /// 32-byte CSPRNG salt.
        salt: [u8; 32],
    },
    /// OS Keyring domain salt.
    OsKeyring {
        /// 32-byte CSPRNG salt.
        salt: [u8; 32],
    },
    /// Recovery key domain salt.
    Recovery {
        /// 32-byte CSPRNG salt.
        salt: [u8; 32],
    },
    /// `YubiKey` HMAC-SHA1 challenge-response descriptor (`slot` in `{1, 2}`, non-zero `challenge`).
    YubiKeyChallenge {
        /// `YubiKey` configuration slot (`1` or `2`).
        slot: u8,
        /// 32-byte CSPRNG manifest challenge (non-zero).
        challenge: [u8; 32],
    },
}

impl LocalFactorDescriptor {
    /// Associated [`LocalFactorKind`].
    #[must_use]
    pub const fn kind(&self) -> LocalFactorKind {
        match self {
            Self::Password { .. } | Self::PasswordPbkdf2 { .. } => LocalFactorKind::Password,
            Self::KeyFile { .. } | Self::KeyFileSha256 { .. } => LocalFactorKind::KeyFile,
            Self::Fido2HmacSecret { .. } => LocalFactorKind::Fido2HmacSecret,
            Self::OsKeyring { .. } => LocalFactorKind::OsKeyring,
            Self::Recovery { .. } => LocalFactorKind::Recovery,
            Self::YubiKeyChallenge { .. } => LocalFactorKind::YubiKeyChallenge,
        }
    }

    fn validate_for_limits(&self, limits: &OpenLimits) -> Result<(), SealError> {
        match self {
            Self::Password {
                mem_kib,
                time,
                parallelism,
                salt,
            } => {
                if limits.fips_only() {
                    return Err(SealError::FipsDisallowed(
                        "Argon2id password factor is disallowed in FIPS mode",
                    ));
                }
                let Some(min_mem_for_p) = parallelism.checked_mul(8) else {
                    return Err(SealError::InvalidInput);
                };
                if *parallelism < 1
                    || *parallelism > limits.max_argon2_parallelism()
                    || *mem_kib < limits.min_argon2_mem_kib()
                    || *mem_kib > limits.max_argon2_mem_kib()
                    || *mem_kib < min_mem_for_p
                    || *time < limits.min_argon2_time()
                    || *time > limits.max_argon2_time()
                    || bool::from(salt.ct_eq(&[0u8; 32]))
                {
                    return Err(SealError::InvalidInput);
                }
            }
            Self::PasswordPbkdf2 { iterations, salt } => {
                if !limits.allow_pbkdf2() {
                    return Err(SealError::WrongKeyKind);
                }
                if limits.fips_only() && *iterations < 600_000 {
                    return Err(SealError::FipsDisallowed(
                        "PBKDF2 iterations below FIPS 600,000 minimum",
                    ));
                }
                if *iterations < limits.min_pbkdf2_sha256_iterations()
                    || *iterations > limits.max_pbkdf2_iterations()
                    || bool::from(salt.ct_eq(&[0u8; 32]))
                {
                    return Err(SealError::InvalidInput);
                }
            }
            Self::KeyFile { salt } => {
                if limits.fips_only() {
                    return Err(SealError::FipsDisallowed(
                        "BLAKE3 keyfile factor is disallowed in FIPS mode",
                    ));
                }
                if bool::from(salt.ct_eq(&[0u8; 32])) {
                    return Err(SealError::InvalidInput);
                }
            }
            Self::KeyFileSha256 { salt }
            | Self::Fido2HmacSecret { salt }
            | Self::OsKeyring { salt }
            | Self::Recovery { salt } => {
                if bool::from(salt.ct_eq(&[0u8; 32])) {
                    return Err(SealError::InvalidInput);
                }
            }
            Self::YubiKeyChallenge { slot, challenge } => {
                if limits.fips_only() {
                    return Err(SealError::FipsDisallowed(
                        "YubiKey HMAC-SHA1 factor is disallowed in FIPS mode",
                    ));
                }
                if !matches!(slot, 1 | 2) || bool::from(challenge.ct_eq(&[0u8; 32])) {
                    return Err(SealError::InvalidInput);
                }
            }
        }
        Ok(())
    }

    fn write_to(&self, out: &mut Vec<u8>) -> Result<(), SealError> {
        out.push(self.kind().to_byte());
        match self {
            Self::Password {
                mem_kib,
                time,
                parallelism,
                salt,
            } => {
                out.push(44); // descriptor byte length
                out.extend_from_slice(&mem_kib.to_le_bytes());
                out.extend_from_slice(&time.to_le_bytes());
                out.extend_from_slice(&parallelism.to_le_bytes());
                out.extend_from_slice(salt);
            }
            Self::PasswordPbkdf2 { iterations, salt } => {
                out.push(37); // descriptor byte length
                out.push(PBKDF2_SHA256_ALG_ID);
                out.extend_from_slice(&iterations.to_le_bytes());
                out.extend_from_slice(salt);
            }
            Self::KeyFile { salt }
            | Self::Fido2HmacSecret { salt }
            | Self::OsKeyring { salt }
            | Self::Recovery { salt } => {
                out.push(32);
                out.extend_from_slice(salt);
            }
            Self::KeyFileSha256 { salt } => {
                out.push(33);
                out.push(KEYFILE_SHA256_ALG_ID);
                out.extend_from_slice(salt);
            }
            Self::YubiKeyChallenge { slot, challenge } => {
                if !matches!(slot, 1 | 2) || bool::from(challenge.ct_eq(&[0u8; 32])) {
                    return Err(SealError::InvalidInput);
                }
                out.push(33);
                out.push(*slot);
                out.extend_from_slice(challenge);
            }
        }
        Ok(())
    }
}

/// Canonical binary descriptor list for a composite local unlock slot (`1..=8` factors).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactorManifest {
    /// Ordered non-secret descriptors for each required factor.
    pub descriptors: Vec<LocalFactorDescriptor>,
}

impl FactorManifest {
    /// Validate `self` against `limits` (factor count `1..=8`, `password_count <= 1`, and
    /// per-descriptor KDF/FIPS bounds).
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] or [`SealError::FipsDisallowed`] on policy or bound violation.
    pub fn validate_for_limits(&self, limits: &OpenLimits) -> Result<(), SealError> {
        if !(MIN_LOCAL_FACTORS..=MAX_LOCAL_FACTORS).contains(&self.descriptors.len()) {
            return Err(SealError::InvalidInput);
        }
        let mut password_count = 0usize;
        for d in &self.descriptors {
            if matches!(
                d,
                LocalFactorDescriptor::Password { .. }
                    | LocalFactorDescriptor::PasswordPbkdf2 { .. }
            ) {
                password_count += 1;
                if password_count > 1 {
                    return Err(SealError::InvalidInput);
                }
            }
            d.validate_for_limits(limits)?;
        }
        Ok(())
    }

    /// Serialize into canonical binary encoding (`ver=1 || count(1..=8) || descriptors...`).
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if factor count is outside `1..=8`, multiple
    /// `Password` / `PasswordPbkdf2` factors exist, KDF bounds fail [`OpenLimits::standard()`], or any
    /// 32-byte salt/challenge is all-zero.
    pub fn encode(&self) -> Result<Vec<u8>, SealError> {
        self.validate_for_limits(&OpenLimits::standard())?;
        let mut out = Vec::with_capacity(2 + self.descriptors.len() * 46);
        out.push(1); // manifest_ver = 1
        out.push(u8::try_from(self.descriptors.len()).map_err(|_| SealError::InvalidInput)?);
        for d in &self.descriptors {
            d.write_to(&mut out)?;
        }
        Ok(out)
    }

    /// Parse and validate a binary [`FactorManifest`] against `limits` before running any KDF.
    ///
    /// # Errors
    /// Returns [`SealError::Corrupt`] on invalid framing, unknown factor kind, out-of-bounds
    /// Argon2id parameters, or trailing bytes.
    pub fn decode(bytes: &[u8], limits: &OpenLimits) -> Result<Self, SealError> {
        if bytes.len() < 2 || bytes.len() > 4096 {
            return Err(SealError::Corrupt);
        }
        if bytes[0] != 1 {
            return Err(SealError::Corrupt);
        }
        let count = usize::from(bytes[1]);
        if !(MIN_LOCAL_FACTORS..=MAX_LOCAL_FACTORS).contains(&count) {
            return Err(SealError::Corrupt);
        }
        let mut pos = 2usize;
        let mut password_count = 0usize;
        let mut descriptors = Vec::with_capacity(count);
        for _ in 0..count {
            if bytes.len().checked_sub(pos).is_none_or(|rem| rem < 2) {
                return Err(SealError::Corrupt);
            }
            let kind = LocalFactorKind::from_byte(bytes[pos]).ok_or(SealError::Corrupt)?;
            let desc_len = usize::from(bytes[pos + 1]);
            pos = pos.checked_add(2).ok_or(SealError::Corrupt)?;
            if bytes
                .len()
                .checked_sub(pos)
                .is_none_or(|rem| rem < desc_len)
            {
                return Err(SealError::Corrupt);
            }
            let end = pos.checked_add(desc_len).ok_or(SealError::Corrupt)?;
            let slice = &bytes[pos..end];
            pos = end;

            let desc = decode_descriptor(kind, slice, limits, &mut password_count)?;
            descriptors.push(desc);
        }
        if pos != bytes.len() {
            return Err(SealError::Corrupt);
        }
        Ok(Self { descriptors })
    }
}

fn decode_non_zero_32(slice: &[u8]) -> Result<[u8; 32], SealError> {
    let bytes: [u8; 32] = slice.try_into().map_err(|_| SealError::Corrupt)?;
    if bool::from(bytes.ct_eq(&[0u8; 32])) {
        return Err(SealError::Corrupt);
    }
    Ok(bytes)
}

fn decode_descriptor(
    kind: LocalFactorKind,
    slice: &[u8],
    limits: &OpenLimits,
    password_count: &mut usize,
) -> Result<LocalFactorDescriptor, SealError> {
    let desc = match kind {
        LocalFactorKind::Password => {
            *password_count += 1;
            if *password_count > 1 {
                return Err(SealError::Corrupt);
            }
            if slice.len() == 44 {
                let mem_kib = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
                let time = u32::from_le_bytes([slice[4], slice[5], slice[6], slice[7]]);
                let parallelism = u32::from_le_bytes([slice[8], slice[9], slice[10], slice[11]]);
                let salt = decode_non_zero_32(&slice[12..44])?;
                LocalFactorDescriptor::Password {
                    mem_kib,
                    time,
                    parallelism,
                    salt,
                }
            } else if slice.len() == 37 {
                if slice[0] != PBKDF2_SHA256_ALG_ID {
                    return Err(SealError::Corrupt);
                }
                let iterations = u32::from_le_bytes([slice[1], slice[2], slice[3], slice[4]]);
                let salt = decode_non_zero_32(&slice[5..37])?;
                LocalFactorDescriptor::PasswordPbkdf2 { iterations, salt }
            } else {
                return Err(SealError::Corrupt);
            }
        }
        LocalFactorKind::KeyFile => {
            if slice.len() == 32 {
                LocalFactorDescriptor::KeyFile {
                    salt: decode_non_zero_32(slice)?,
                }
            } else if slice.len() == 33 {
                if slice[0] != KEYFILE_SHA256_ALG_ID {
                    return Err(SealError::Corrupt);
                }
                LocalFactorDescriptor::KeyFileSha256 {
                    salt: decode_non_zero_32(&slice[1..33])?,
                }
            } else {
                return Err(SealError::Corrupt);
            }
        }
        LocalFactorKind::Fido2HmacSecret => LocalFactorDescriptor::Fido2HmacSecret {
            salt: decode_non_zero_32(slice)?,
        },
        LocalFactorKind::OsKeyring => LocalFactorDescriptor::OsKeyring {
            salt: decode_non_zero_32(slice)?,
        },
        LocalFactorKind::Recovery => LocalFactorDescriptor::Recovery {
            salt: decode_non_zero_32(slice)?,
        },
        LocalFactorKind::YubiKeyChallenge => {
            if slice.len() != 33 {
                return Err(SealError::Corrupt);
            }
            LocalFactorDescriptor::YubiKeyChallenge {
                slot: slice[0],
                challenge: decode_non_zero_32(&slice[1..33])?,
            }
        }
    };
    desc.validate_for_limits(limits).map_err(|err| match err {
        SealError::FipsDisallowed(msg) => SealError::FipsDisallowed(msg),
        _ => SealError::Corrupt,
    })?;
    Ok(desc)
}

/// Combine `1..=8` [`LocalFactorInput`]s with fresh per-factor CSPRNG salts and wrap
/// `local_mk` into a self-contained `VG01` envelope (`kdf_id = 0`, `vaelsguard-local-unlock-v1` AAD).
///
/// Returns `(factor_manifest_bytes, wrapped_local_mk_envelope)`.
///
/// # Errors
/// Returns [`SealError`] if factor count is outside `1..=8`, duplicate/weak/zero inputs are
/// supplied, Argon2id config is out of bounds, keyfile reading fails, or OS CSPRNG fails.
pub fn combine_factors_and_seal_local_mk(
    db_id: &[u8; 16],
    slot_id: Id,
    epoch: u32,
    local_mk: &KeyBytes,
    factors: &[LocalFactorInput<'_>],
    password_params: LocalPasswordParams,
    cipher: CipherId,
) -> Result<(Vec<u8>, Vec<u8>), SealError> {
    if !(MIN_LOCAL_FACTORS..=MAX_LOCAL_FACTORS).contains(&factors.len()) || epoch < 1 {
        return Err(SealError::InvalidInput);
    }
    let Some(min_mem_for_p) = password_params.parallelism.checked_mul(8) else {
        return Err(SealError::InvalidConfig);
    };
    if !(1..=16).contains(&password_params.parallelism)
        || !(19_456..=262_144).contains(&password_params.mem_kib)
        || password_params.mem_kib < min_mem_for_p
        || !(1..=16).contains(&password_params.time)
    {
        return Err(SealError::InvalidConfig);
    }
    validate_factor_inputs(factors, true)?;

    let mut descriptors = Vec::with_capacity(factors.len());
    for factor in factors {
        let mut salt = [0u8; 32];
        getrandom::fill(&mut salt).map_err(|_| SealError::RngFailure)?;
        let desc = match factor {
            LocalFactorInput::Password(_) => LocalFactorDescriptor::Password {
                mem_kib: password_params.mem_kib,
                time: password_params.time,
                parallelism: password_params.parallelism,
                salt,
            },
            LocalFactorInput::KeyFilePath(_) | LocalFactorInput::KeyFileBytes(_) => {
                LocalFactorDescriptor::KeyFile { salt }
            }
            LocalFactorInput::Fido2HmacSecret(_) => LocalFactorDescriptor::Fido2HmacSecret { salt },
            LocalFactorInput::OsKeyring(_) => LocalFactorDescriptor::OsKeyring { salt },
            LocalFactorInput::Recovery(_) => LocalFactorDescriptor::Recovery { salt },
            LocalFactorInput::YubiKeyResponse(_) => return Err(SealError::InvalidInput),
        };
        descriptors.push(desc);
    }

    let manifest = FactorManifest { descriptors };
    seal_local_mk_with_manifest(db_id, slot_id, epoch, local_mk, &manifest, factors, cipher)
}

/// FIPS-compliant variant of [`combine_factors_and_seal_local_mk`].
///
/// Uses [`LocalFactorDescriptor::PasswordPbkdf2`] (`>= 600_000` PBKDF2-HMAC-SHA256 iterations),
/// [`LocalFactorDescriptor::KeyFileSha256`] (streaming SHA-256), and wraps `local_mk` with
/// [`SealConfig::symmetric_fips()`] (`Aes256Gcm`). Rejects `YubiKeyResponse`.
///
/// # Errors
/// Returns [`SealError::FipsDisallowed`] on disallowed factors or `< 600_000` iterations, or
/// [`SealError`] on invalid inputs, keyfile I/O failure, or OS CSPRNG failure.
pub fn combine_factors_and_seal_local_mk_fips(
    db_id: &[u8; 16],
    slot_id: Id,
    epoch: u32,
    local_mk: &KeyBytes,
    factors: &[LocalFactorInput<'_>],
    pbkdf2_iterations: u32,
) -> Result<(Vec<u8>, Vec<u8>), SealError> {
    if !(MIN_LOCAL_FACTORS..=MAX_LOCAL_FACTORS).contains(&factors.len()) || epoch < 1 {
        return Err(SealError::InvalidInput);
    }
    if pbkdf2_iterations < DEFAULT_FIPS_PBKDF2_ITERATIONS {
        return Err(SealError::FipsDisallowed(
            "PBKDF2 iterations below FIPS 600,000 minimum",
        ));
    }
    if pbkdf2_iterations > OpenLimits::fips().max_pbkdf2_iterations() {
        return Err(SealError::InvalidConfig);
    }
    validate_factor_inputs(factors, true)?;

    let mut descriptors = Vec::with_capacity(factors.len());
    for factor in factors {
        let mut salt = [0u8; 32];
        getrandom::fill(&mut salt).map_err(|_| SealError::RngFailure)?;
        let desc = match factor {
            LocalFactorInput::Password(_) => LocalFactorDescriptor::PasswordPbkdf2 {
                iterations: pbkdf2_iterations,
                salt,
            },
            LocalFactorInput::KeyFilePath(_) | LocalFactorInput::KeyFileBytes(_) => {
                LocalFactorDescriptor::KeyFileSha256 { salt }
            }
            LocalFactorInput::Fido2HmacSecret(_) => LocalFactorDescriptor::Fido2HmacSecret { salt },
            LocalFactorInput::OsKeyring(_) => LocalFactorDescriptor::OsKeyring { salt },
            LocalFactorInput::Recovery(_) => LocalFactorDescriptor::Recovery { salt },
            LocalFactorInput::YubiKeyResponse(_) => {
                return Err(SealError::FipsDisallowed(
                    "YubiKey HMAC-SHA1 factor is disallowed in FIPS mode",
                ));
            }
        };
        descriptors.push(desc);
    }

    let manifest = FactorManifest { descriptors };
    seal_local_mk_with_manifest_fips(db_id, slot_id, epoch, local_mk, &manifest, factors)
}

/// Seal `local_mk` using a caller-constructed [`FactorManifest`] (required when enrolling a
/// [`LocalFactorDescriptor::YubiKeyChallenge`] factor so the caller can compute
/// [`yubikey_domain_challenge`] first).
///
/// # Errors
/// Returns [`SealError`] on manifest/factor mismatch, weak/duplicate inputs, or CSPRNG failure.
pub fn seal_local_mk_with_manifest(
    db_id: &[u8; 16],
    slot_id: Id,
    epoch: u32,
    local_mk: &KeyBytes,
    manifest: &FactorManifest,
    factors: &[LocalFactorInput<'_>],
    cipher: CipherId,
) -> Result<(Vec<u8>, Vec<u8>), SealError> {
    let seal_cfg = if cipher == CipherId::Aes256Gcm
        && manifest.validate_for_limits(&OpenLimits::fips()).is_ok()
    {
        SealConfig::symmetric_fips()
    } else {
        let mut cfg = SealConfig::symmetric_default();
        cfg.cipher = cipher;
        cfg
    };
    seal_local_mk_with_manifest_config(
        db_id, slot_id, epoch, local_mk, manifest, factors, &seal_cfg,
    )
}

/// FIPS-strict variant of [`seal_local_mk_with_manifest`].
///
/// Enforces [`OpenLimits::fips()`] on `manifest` and wraps `local_mk` with
/// [`SealConfig::symmetric_fips()`] (`Aes256Gcm`).
///
/// # Errors
/// Returns [`SealError::FipsDisallowed`] if `manifest` contains non-FIPS factors or weak
/// PBKDF2 iterations, or [`SealError`] on input/RNG/sealing errors.
pub fn seal_local_mk_with_manifest_fips(
    db_id: &[u8; 16],
    slot_id: Id,
    epoch: u32,
    local_mk: &KeyBytes,
    manifest: &FactorManifest,
    factors: &[LocalFactorInput<'_>],
) -> Result<(Vec<u8>, Vec<u8>), SealError> {
    manifest.validate_for_limits(&OpenLimits::fips())?;
    seal_local_mk_with_manifest_config(
        db_id,
        slot_id,
        epoch,
        local_mk,
        manifest,
        factors,
        &SealConfig::symmetric_fips(),
    )
}

fn seal_local_mk_with_manifest_config(
    db_id: &[u8; 16],
    slot_id: Id,
    epoch: u32,
    local_mk: &KeyBytes,
    manifest: &FactorManifest,
    factors: &[LocalFactorInput<'_>],
    seal_cfg: &SealConfig,
) -> Result<(Vec<u8>, Vec<u8>), SealError> {
    if !(MIN_LOCAL_FACTORS..=MAX_LOCAL_FACTORS).contains(&factors.len())
        || factors.len() != manifest.descriptors.len()
        || epoch < 1
    {
        return Err(SealError::InvalidInput);
    }
    for (desc, input) in manifest.descriptors.iter().zip(factors.iter()) {
        if desc.kind() != input.kind() {
            return Err(SealError::InvalidInput);
        }
    }
    validate_factor_inputs(factors, true)?;

    let manifest_bytes = manifest.encode()?;
    let manifest_sha256: [u8; 32] = Sha256::digest(&manifest_bytes).into();

    let slot_kek = derive_slot_kek(
        db_id,
        slot_id,
        manifest,
        &manifest_bytes,
        &manifest_sha256,
        factors,
    )?;

    let body = PayloadCodec::encode(&Payload::WrappedLocalMk(WrappedLocalMkBody {
        local_mk: KeyBytes::new(*local_mk.expose()),
    }))
    .map_err(|_| SealError::Corrupt)?;

    let ext = HeaderExt {
        dek_epoch: Some(epoch),
        slot_id: Some(slot_id),
        ..HeaderExt::default()
    };
    let aad = ContextAad::local_mk(db_id, slot_id, &manifest_sha256, epoch)?;
    let wrapped = VgEnvelope::seal(
        seal_cfg,
        KeyMaterial::Symmetric(&slot_kek),
        &ext,
        &aad,
        body.expose(),
    )?;

    Ok((manifest_bytes, wrapped))
}

/// Derive `slot_kek` from `factors` + `manifest_bytes` and unwrap `local_mk` (`KeyBytes`).
///
/// Validates the `wrapped_local_mk` `VG01` header, `slot_id`, `mk_epoch`, TLV restrictions,
/// and exact ciphertext length **before** decoding the manifest or invoking any KDF.
///
/// # Errors
/// Returns [`SealError`] on header/manifest corruption, factor mismatch, pre-KDF limit violation,
/// or AEAD authentication failure.
pub fn unlock_local_mk(
    db_id: &[u8; 16],
    slot_id: Id,
    epoch: u32,
    manifest_bytes: &[u8],
    wrapped_local_mk: &[u8],
    factors: &[LocalFactorInput<'_>],
    limits: &OpenLimits,
) -> Result<KeyBytes, SealError> {
    if epoch < 1 {
        return Err(SealError::Corrupt);
    }
    // Pre-KDF structural check BEFORE manifest decode or Argon2id/HKDF execution.
    let pre_header = VgEnvelope::parse_header(wrapped_local_mk, KeyKind::SymmetricKey, limits)?;
    if pre_header.header_ext.slot_id != Some(slot_id)
        || pre_header.header_ext.dek_epoch != Some(epoch)
        || pre_header.header_ext.kek_id.is_some()
        || pre_header.header_ext.dek_id.is_some()
        || pre_header.header_ext.recipient_key_id.is_some()
        || pre_header.ciphertext_len != WRAPPED_LOCAL_MK_PLAINTEXT_LEN
    {
        return Err(SealError::Corrupt);
    }

    let manifest = FactorManifest::decode(manifest_bytes, limits)?;
    if factors.len() != manifest.descriptors.len() {
        return Err(SealError::InvalidInput);
    }
    for (desc, input) in manifest.descriptors.iter().zip(factors.iter()) {
        if desc.kind() != input.kind() {
            return Err(SealError::InvalidInput);
        }
    }
    validate_factor_inputs(factors, false)?;

    let manifest_sha256: [u8; 32] = Sha256::digest(manifest_bytes).into();
    let slot_kek = derive_slot_kek(
        db_id,
        slot_id,
        &manifest,
        manifest_bytes,
        &manifest_sha256,
        factors,
    )?;

    let aad = ContextAad::local_mk(db_id, slot_id, &manifest_sha256, epoch)?;
    let (_header, plaintext) = VgEnvelope::open(
        KeyMaterial::Symmetric(&slot_kek),
        KeyKind::SymmetricKey,
        limits,
        &aad,
        wrapped_local_mk,
    )?;
    match PayloadCodec::decode(plaintext.expose()).map_err(|_| SealError::Corrupt)? {
        Payload::WrappedLocalMk(body) => Ok(body.local_mk),
        _ => Err(SealError::Corrupt),
    }
}

fn validate_factor_inputs(
    factors: &[LocalFactorInput<'_>],
    is_seal: bool,
) -> Result<(), SealError> {
    let min_pw = if is_seal {
        MIN_SEAL_PASSWORD_BYTES
    } else {
        MIN_OPEN_PASSWORD_BYTES
    };
    let mut password_count = 0usize;
    let mut key_32_inputs: Vec<&[u8; 32]> = Vec::with_capacity(factors.len());
    let mut yk_20_inputs: Vec<&[u8; 20]> = Vec::with_capacity(factors.len());
    let mut keyfile_paths: Vec<&Path> = Vec::with_capacity(factors.len());

    for factor in factors {
        match factor {
            LocalFactorInput::Password(pwd) => {
                password_count += 1;
                if password_count > 1 || !(min_pw..=MAX_PASSWORD_BYTES).contains(&pwd.len()) {
                    return Err(SealError::InvalidInput);
                }
            }
            LocalFactorInput::KeyFilePath(path) => {
                if keyfile_paths.contains(path) {
                    return Err(SealError::InvalidInput);
                }
                keyfile_paths.push(path);
            }
            LocalFactorInput::KeyFileBytes(bytes) => {
                if !(MIN_KEYFILE_BYTES..=MAX_KEYFILE_BYTES).contains(&bytes.len()) {
                    return Err(SealError::InvalidInput);
                }
            }
            LocalFactorInput::Fido2HmacSecret(key)
            | LocalFactorInput::OsKeyring(key)
            | LocalFactorInput::Recovery(key) => {
                let raw = key.expose();
                if bool::from(raw.ct_eq(&[0u8; 32])) {
                    return Err(SealError::InvalidInput);
                }
                if key_32_inputs.iter().any(|prev| bool::from(prev.ct_eq(raw))) {
                    return Err(SealError::InvalidInput);
                }
                key_32_inputs.push(raw);
            }
            LocalFactorInput::YubiKeyResponse(resp) => {
                let raw = resp.expose();
                if bool::from(raw.ct_eq(&[0u8; 20])) {
                    return Err(SealError::InvalidInput);
                }
                if yk_20_inputs.iter().any(|prev| bool::from(prev.ct_eq(raw))) {
                    return Err(SealError::InvalidInput);
                }
                yk_20_inputs.push(raw);
            }
        }
    }
    Ok(())
}

fn derive_slot_kek(
    db_id: &[u8; 16],
    slot_id: Id,
    manifest: &FactorManifest,
    manifest_bytes: &[u8],
    manifest_sha256: &[u8; 32],
    factors: &[LocalFactorInput<'_>],
) -> Result<KeyBytes, SealError> {
    const DOMAIN: &[u8] = b"vaelsguard-local-unlock-v1\0";
    let mut shares = Zeroizing::new(vec![0u8; manifest.descriptors.len() * 32]);
    let mut keyfile_hashes: Vec<Zeroizing<[u8; 32]>> = Vec::with_capacity(factors.len());

    for (idx, (desc, input)) in manifest.descriptors.iter().zip(factors.iter()).enumerate() {
        if desc.kind() != input.kind() {
            return Err(SealError::InvalidInput);
        }
        let share_out = &mut shares[idx * 32..(idx + 1) * 32];
        if let Some(kf_hash) = derive_single_factor_share(slot_id, idx, desc, input, share_out)? {
            if keyfile_hashes
                .iter()
                .any(|prev| bool::from(prev.ct_eq(&*kf_hash)))
            {
                return Err(SealError::InvalidInput);
            }
            keyfile_hashes.push(kf_hash);
        }
    }

    let mut info = Vec::with_capacity(DOMAIN.len() + 32 + manifest_bytes.len());
    info.extend_from_slice(DOMAIN);
    info.extend_from_slice(manifest_sha256);
    info.extend_from_slice(manifest_bytes);

    let mut hk_salt = [0u8; 32];
    hk_salt[..16].copy_from_slice(db_id);
    hk_salt[16..].copy_from_slice(slot_id.as_bytes());
    let hk = Hkdf::<Sha256>::new(Some(&hk_salt), &shares);
    let mut slot_kek = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *slot_kek)
        .map_err(|_| SealError::Corrupt)?;
    Ok(KeyBytes::from_zeroizing(slot_kek))
}

fn derive_password_factor_share(
    slot_id: Id,
    idx: usize,
    argon: (u32, u32, u32, &[u8; 32]),
    pwd: &SecretBytes,
    out: &mut [u8],
) -> Result<(), SealError> {
    let (mem_kib, time, parallelism, salt) = argon;
    let params =
        Params::new(mem_kib, time, parallelism, Some(32)).map_err(|_| SealError::Corrupt)?;
    let mut blocks = Zeroizing::new(vec![Block::new(); params.block_count()]);
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut raw_pw = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into_with_memory(pwd.expose(), salt, &mut *raw_pw, &mut *blocks)
        .map_err(|_| SealError::Corrupt)?;
    expand_factor_share(
        salt,
        b"vaelsguard-local-password-v1\0",
        slot_id,
        idx,
        &*raw_pw,
        out,
    )
}

fn derive_pbkdf2_password_factor_share(
    slot_id: Id,
    idx: usize,
    iterations: u32,
    salt: &[u8; 32],
    pwd: &SecretBytes,
    out: &mut [u8],
) -> Result<(), SealError> {
    let mut raw_pw = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha256>(pwd.expose(), salt, iterations, &mut *raw_pw);
    expand_factor_share(
        salt,
        b"vaelsguard-local-password-pbkdf2-v1\0",
        slot_id,
        idx,
        &*raw_pw,
        out,
    )
}

fn derive_keyfile_factor_share(
    slot_id: Id,
    idx: usize,
    salt: &[u8; 32],
    hash_kind: KeyfileHashKind,
    domain: &[u8],
    input: &LocalFactorInput<'_>,
    out: &mut [u8],
) -> Result<Zeroizing<[u8; 32]>, SealError> {
    let file_hash = match input {
        LocalFactorInput::KeyFilePath(path) => hash_keyfile_streaming(path, hash_kind)?,
        LocalFactorInput::KeyFileBytes(bytes) => match hash_kind {
            KeyfileHashKind::Blake3 => {
                let mut hasher = ZeroizingBlake3::new();
                hasher.0.update(bytes.expose());
                let finalized = Zeroizing::new(hasher.0.finalize());
                let mut digest = Zeroizing::new([0u8; 32]);
                digest.copy_from_slice(finalized.as_bytes());
                digest
            }
            KeyfileHashKind::Sha256 => {
                let mut hasher = ZeroizingSha256::new();
                hasher.0.update(bytes.expose());
                let mut digest = Zeroizing::new([0u8; 32]);
                Digest::finalize_into_reset(&mut hasher.0, (&mut *digest).into());
                digest
            }
        },
        _ => return Err(SealError::InvalidInput),
    };
    expand_factor_share(salt, domain, slot_id, idx, &*file_hash, out)?;
    Ok(file_hash)
}

fn derive_single_factor_share(
    slot_id: Id,
    idx: usize,
    desc: &LocalFactorDescriptor,
    input: &LocalFactorInput<'_>,
    out: &mut [u8],
) -> Result<Option<Zeroizing<[u8; 32]>>, SealError> {
    match (desc, input) {
        (
            LocalFactorDescriptor::Password {
                mem_kib,
                time,
                parallelism,
                salt,
            },
            LocalFactorInput::Password(pwd),
        ) => {
            derive_password_factor_share(
                slot_id,
                idx,
                (*mem_kib, *time, *parallelism, salt),
                pwd,
                out,
            )?;
            Ok(None)
        }
        (
            LocalFactorDescriptor::PasswordPbkdf2 { iterations, salt },
            LocalFactorInput::Password(pwd),
        ) => {
            derive_pbkdf2_password_factor_share(slot_id, idx, *iterations, salt, pwd, out)?;
            Ok(None)
        }
        (
            LocalFactorDescriptor::KeyFile { salt },
            LocalFactorInput::KeyFilePath(_) | LocalFactorInput::KeyFileBytes(_),
        ) => Ok(Some(derive_keyfile_factor_share(
            slot_id,
            idx,
            salt,
            KeyfileHashKind::Blake3,
            b"vaelsguard-local-keyfile-v1\0",
            input,
            out,
        )?)),
        (
            LocalFactorDescriptor::KeyFileSha256 { salt },
            LocalFactorInput::KeyFilePath(_) | LocalFactorInput::KeyFileBytes(_),
        ) => Ok(Some(derive_keyfile_factor_share(
            slot_id,
            idx,
            salt,
            KeyfileHashKind::Sha256,
            b"vaelsguard-local-keyfile-sha256-v1\0",
            input,
            out,
        )?)),
        _ => {
            let (salt, label, ikm): (&[u8; 32], &[u8], &[u8]) = match (desc, input) {
                (
                    LocalFactorDescriptor::Fido2HmacSecret { salt },
                    LocalFactorInput::Fido2HmacSecret(key),
                ) => (salt, b"vaelsguard-local-fido2-v1\0", key.expose()),
                (LocalFactorDescriptor::OsKeyring { salt }, LocalFactorInput::OsKeyring(key)) => {
                    (salt, b"vaelsguard-local-keyring-v1\0", key.expose())
                }
                (LocalFactorDescriptor::Recovery { salt }, LocalFactorInput::Recovery(key)) => {
                    (salt, b"vaelsguard-local-recovery-v1\0", key.expose())
                }
                (
                    LocalFactorDescriptor::YubiKeyChallenge { slot: _, challenge },
                    LocalFactorInput::YubiKeyResponse(resp),
                ) => (challenge, b"vaelsguard-local-yubikey-v1\0", resp.expose()),
                _ => return Err(SealError::InvalidInput),
            };
            expand_factor_share(salt, label, slot_id, idx, ikm, out)?;
            Ok(None)
        }
    }
}

fn expand_factor_share(
    salt: &[u8; 32],
    domain: &[u8],
    slot_id: Id,
    idx: usize,
    ikm: &[u8],
    out: &mut [u8],
) -> Result<(), SealError> {
    let idx_u16 = u16::try_from(idx).map_err(|_| SealError::InvalidInput)?;
    let mut info = Vec::with_capacity(domain.len() + 16 + 2);
    info.extend_from_slice(domain);
    info.extend_from_slice(slot_id.as_bytes());
    info.extend_from_slice(&idx_u16.to_le_bytes());
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    hk.expand(&info, out).map_err(|_| SealError::Corrupt)
}

fn check_no_symlinks_on_path_and_ancestors(path: &Path) -> Result<(), SealError> {
    let mut cur = Some(path);
    while let Some(p) = cur {
        if p.as_os_str().is_empty() {
            break;
        }
        let meta = std::fs::symlink_metadata(p).map_err(|_| SealError::InvalidInput)?;
        if meta.file_type().is_symlink() {
            return Err(SealError::InvalidInput);
        }
        cur = p.parent();
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum KeyfileHashKind {
    Blake3,
    Sha256,
}

fn hash_keyfile_streaming(
    path: &Path,
    hash_kind: KeyfileHashKind,
) -> Result<Zeroizing<[u8; 32]>, SealError> {
    check_no_symlinks_on_path_and_ancestors(path)?;
    let sym_meta = std::fs::symlink_metadata(path).map_err(|_| SealError::InvalidInput)?;
    if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
        return Err(SealError::InvalidInput);
    }
    if sym_meta.len() < MIN_KEYFILE_BYTES as u64 || sym_meta.len() > MAX_KEYFILE_BYTES as u64 {
        return Err(SealError::InvalidInput);
    }

    let mut file = {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        opts.open(path).map_err(|_| SealError::InvalidInput)?
    };
    let fd_meta = file.metadata().map_err(|_| SealError::InvalidInput)?;
    if !fd_meta.is_file() {
        return Err(SealError::InvalidInput);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if sym_meta.dev() != fd_meta.dev() || sym_meta.ino() != fd_meta.ino() {
            return Err(SealError::InvalidInput);
        }
    }

    let mut blake3_hasher = matches!(hash_kind, KeyfileHashKind::Blake3).then(ZeroizingBlake3::new);
    let mut sha256_hasher = matches!(hash_kind, KeyfileHashKind::Sha256).then(ZeroizingSha256::new);
    let mut chunk = Zeroizing::new([0u8; KEYFILE_CHUNK_BYTES]);
    let mut total_read = 0usize;
    loop {
        let n = match file.read(&mut *chunk) {
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                return Err(SealError::InvalidInput);
            }
            Err(_) => return Err(SealError::InvalidInput),
        };
        if n == 0 {
            break;
        }
        total_read = total_read.checked_add(n).ok_or(SealError::InvalidInput)?;
        if total_read > MAX_KEYFILE_BYTES {
            return Err(SealError::InvalidInput);
        }
        if let Some(h) = blake3_hasher.as_mut() {
            h.0.update(&chunk[..n]);
        }
        if let Some(h) = sha256_hasher.as_mut() {
            h.0.update(&chunk[..n]);
        }
    }
    if !(MIN_KEYFILE_BYTES..=MAX_KEYFILE_BYTES).contains(&total_read) {
        return Err(SealError::InvalidInput);
    }
    let mut digest = Zeroizing::new([0u8; 32]);
    if let Some(h) = blake3_hasher {
        let finalized = Zeroizing::new(h.0.finalize());
        digest.copy_from_slice(finalized.as_bytes());
    } else if let Some(mut h) = sha256_hasher {
        Digest::finalize_into_reset(&mut h.0, (&mut *digest).into());
    }
    Ok(digest)
}
