//! Composite local single-user unlock combiner (`1..=8` AND-combined factors).
//!
//! Combines `Password` (Argon2id), `KeyFile` (streaming BLAKE3 + HKDF-SHA256 using a
//! `Zeroizing` 4 KiB chunk buffer), `Fido2HmacSecret` (32B PRF), `OsKeyring` (32B), and
//! `Recovery` (32B) with canonical binary factor descriptors and `HKDF-SHA256` into a
//! 32-byte `slot_kek`, then seals/opens `WrappedLocalMkBody` (`0x14`) in a `VG01` (`kdf_id = 0`)
//! envelope under `"vaelsguard-local-mk-v1"` AAD.

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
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
    /// Keyfile domain salt.
    KeyFile {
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
}

impl LocalFactorDescriptor {
    /// Associated [`LocalFactorKind`].
    #[must_use]
    pub const fn kind(&self) -> LocalFactorKind {
        match self {
            Self::Password { .. } => LocalFactorKind::Password,
            Self::KeyFile { .. } => LocalFactorKind::KeyFile,
            Self::Fido2HmacSecret { .. } => LocalFactorKind::Fido2HmacSecret,
            Self::OsKeyring { .. } => LocalFactorKind::OsKeyring,
            Self::Recovery { .. } => LocalFactorKind::Recovery,
        }
    }

    fn write_to(&self, out: &mut Vec<u8>) {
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
            Self::KeyFile { salt }
            | Self::Fido2HmacSecret { salt }
            | Self::OsKeyring { salt }
            | Self::Recovery { salt } => {
                out.push(32);
                out.extend_from_slice(salt);
            }
        }
    }
}

/// Canonical binary descriptor list for a composite local unlock slot (`1..=8` factors).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactorManifest {
    /// Ordered non-secret descriptors for each required factor.
    pub descriptors: Vec<LocalFactorDescriptor>,
}

impl FactorManifest {
    /// Serialize into canonical binary encoding (`ver=1 || count(1..=8) || descriptors...`).
    ///
    /// # Errors
    /// Returns [`SealError::InvalidInput`] if factor count is outside `1..=8`.
    pub fn encode(&self) -> Result<Vec<u8>, SealError> {
        if !(MIN_LOCAL_FACTORS..=MAX_LOCAL_FACTORS).contains(&self.descriptors.len()) {
            return Err(SealError::InvalidInput);
        }
        let mut out = Vec::with_capacity(2 + self.descriptors.len() * 46);
        out.push(1); // manifest_ver = 1
        out.push(u8::try_from(self.descriptors.len()).map_err(|_| SealError::InvalidInput)?);
        for d in &self.descriptors {
            d.write_to(&mut out);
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
        let mut descriptors = Vec::with_capacity(count);
        for _ in 0..count {
            if bytes.len() - pos < 2 {
                return Err(SealError::Corrupt);
            }
            let kind = LocalFactorKind::from_byte(bytes[pos]).ok_or(SealError::Corrupt)?;
            let desc_len = usize::from(bytes[pos + 1]);
            pos += 2;
            if bytes.len() - pos < desc_len {
                return Err(SealError::Corrupt);
            }
            let slice = &bytes[pos..pos + desc_len];
            pos += desc_len;

            let desc = match kind {
                LocalFactorKind::Password => {
                    if slice.len() != 44 {
                        return Err(SealError::Corrupt);
                    }
                    let mem_kib = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
                    let time = u32::from_le_bytes([slice[4], slice[5], slice[6], slice[7]]);
                    let parallelism =
                        u32::from_le_bytes([slice[8], slice[9], slice[10], slice[11]]);
                    if parallelism < 1
                        || parallelism > limits.max_argon2_parallelism
                        || mem_kib < limits.min_argon2_mem_kib
                        || mem_kib > limits.max_argon2_mem_kib
                        || mem_kib < parallelism.saturating_mul(8)
                        || time < limits.min_argon2_time
                        || time > limits.max_argon2_time
                    {
                        return Err(SealError::Corrupt);
                    }
                    let salt: [u8; 32] =
                        slice[12..44].try_into().map_err(|_| SealError::Corrupt)?;
                    LocalFactorDescriptor::Password {
                        mem_kib,
                        time,
                        parallelism,
                        salt,
                    }
                }
                LocalFactorKind::KeyFile => LocalFactorDescriptor::KeyFile {
                    salt: slice.try_into().map_err(|_| SealError::Corrupt)?,
                },
                LocalFactorKind::Fido2HmacSecret => LocalFactorDescriptor::Fido2HmacSecret {
                    salt: slice.try_into().map_err(|_| SealError::Corrupt)?,
                },
                LocalFactorKind::OsKeyring => LocalFactorDescriptor::OsKeyring {
                    salt: slice.try_into().map_err(|_| SealError::Corrupt)?,
                },
                LocalFactorKind::Recovery => LocalFactorDescriptor::Recovery {
                    salt: slice.try_into().map_err(|_| SealError::Corrupt)?,
                },
            };
            descriptors.push(desc);
        }
        if pos != bytes.len() {
            return Err(SealError::Corrupt);
        }
        Ok(Self { descriptors })
    }
}

/// Combine `1..=8` [`LocalFactorInput`]s with fresh per-factor CSPRNG salts and wrap
/// `local_mk` into a self-contained `VG01` envelope (`kdf_id = 0`, `vaelsguard-local-mk-v1` AAD).
///
/// Returns `(factor_manifest_bytes, wrapped_local_mk_envelope)`.
///
/// # Errors
/// Returns [`SealError`] if factor count is outside `1..=8`, Argon2id config is out of bounds,
/// keyfile reading fails, or OS CSPRNG fails.
pub fn combine_factors_and_seal_local_mk(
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
    if !(1..=16).contains(&password_params.parallelism)
        || !(19_456..=262_144).contains(&password_params.mem_kib)
        || password_params.mem_kib < password_params.parallelism.saturating_mul(8)
        || !(1..=16).contains(&password_params.time)
    {
        return Err(SealError::InvalidConfig);
    }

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
        };
        descriptors.push(desc);
    }

    let manifest = FactorManifest { descriptors };
    let manifest_bytes = manifest.encode()?;
    let manifest_sha256: [u8; 32] = Sha256::digest(&manifest_bytes).into();

    let slot_kek = derive_slot_kek(
        slot_id,
        &manifest,
        &manifest_bytes,
        &manifest_sha256,
        factors,
    )?;

    let body = PayloadCodec::encode(&Payload::WrappedLocalMk(WrappedLocalMkBody {
        local_mk: KeyBytes::new(*local_mk.expose()),
    }))
    .map_err(|_| SealError::Corrupt)?;

    let mut seal_cfg = SealConfig::symmetric_default();
    seal_cfg.cipher = cipher;
    let ext = HeaderExt {
        dek_epoch: Some(epoch),
        slot_id: Some(slot_id),
        ..HeaderExt::default()
    };
    let aad = ContextAad::local_mk(slot_id, &manifest_sha256, epoch)?;
    let wrapped = VgEnvelope::seal(
        &seal_cfg,
        KeyMaterial::Symmetric(&slot_kek),
        &ext,
        &aad,
        body.expose(),
    )?;

    Ok((manifest_bytes, wrapped))
}

/// Derive `slot_kek` from `factors` + `manifest_bytes` and unwrap `local_mk` (`KeyBytes`).
///
/// Supports single-factor or any multi-factor AND-combination (`1..=8` factors). All factors
/// must match the manifest kinds and order; any mismatch fails authentication cleanly.
///
/// # Errors
/// Returns [`SealError`] on manifest corruption, factor mismatch, pre-KDF limit violation,
/// or AEAD authentication failure.
pub fn unlock_local_mk(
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
    let manifest = FactorManifest::decode(manifest_bytes, limits)?;
    if factors.len() != manifest.descriptors.len() {
        return Err(SealError::InvalidInput);
    }
    let manifest_sha256: [u8; 32] = Sha256::digest(manifest_bytes).into();
    let slot_kek = derive_slot_kek(
        slot_id,
        &manifest,
        manifest_bytes,
        &manifest_sha256,
        factors,
    )?;

    let aad = ContextAad::local_mk(slot_id, &manifest_sha256, epoch)?;
    let (header, plaintext) = VgEnvelope::open(
        KeyMaterial::Symmetric(&slot_kek),
        KeyKind::SymmetricKey,
        limits,
        &aad,
        wrapped_local_mk,
    )?;
    if header.header_ext.slot_id != Some(slot_id) || header.header_ext.dek_epoch != Some(epoch) {
        return Err(SealError::Corrupt);
    }
    match PayloadCodec::decode(plaintext.expose()).map_err(|_| SealError::Corrupt)? {
        Payload::WrappedLocalMk(body) => Ok(body.local_mk),
        _ => Err(SealError::Corrupt),
    }
}

fn derive_slot_kek(
    slot_id: Id,
    manifest: &FactorManifest,
    manifest_bytes: &[u8],
    manifest_sha256: &[u8; 32],
    factors: &[LocalFactorInput<'_>],
) -> Result<KeyBytes, SealError> {
    let mut shares = Zeroizing::new(vec![0u8; manifest.descriptors.len() * 32]);
    for (idx, (desc, input)) in manifest.descriptors.iter().zip(factors.iter()).enumerate() {
        if desc.kind() != input.kind() {
            return Err(SealError::InvalidInput);
        }
        let share_out = &mut shares[idx * 32..(idx + 1) * 32];
        derive_single_factor_share(desc, input, share_out)?;
    }

    let mut info = Vec::with_capacity(24 + 32 + manifest_bytes.len());
    info.extend_from_slice(b"vaelsguard-local-unlock-v1\0");
    info.extend_from_slice(manifest_sha256);
    info.extend_from_slice(manifest_bytes);

    let hk = Hkdf::<Sha256>::new(Some(slot_id.as_bytes()), &shares);
    let mut slot_kek = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *slot_kek)
        .map_err(|_| SealError::Corrupt)?;
    Ok(KeyBytes::from_zeroizing(slot_kek))
}

fn derive_single_factor_share(
    desc: &LocalFactorDescriptor,
    input: &LocalFactorInput<'_>,
    out: &mut [u8],
) -> Result<(), SealError> {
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
            let params = Params::new(*mem_kib, *time, *parallelism, Some(32))
                .map_err(|_| SealError::Corrupt)?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            argon2
                .hash_password_into(pwd.expose(), salt, out)
                .map_err(|_| SealError::Corrupt)?;
            Ok(())
        }
        (LocalFactorDescriptor::KeyFile { salt }, LocalFactorInput::KeyFilePath(path)) => {
            let file_hash = hash_keyfile_streaming(path)?;
            expand_factor_share(salt, b"vaelsguard-local-keyfile-v1\0", &*file_hash, out)
        }
        (LocalFactorDescriptor::KeyFile { salt }, LocalFactorInput::KeyFileBytes(bytes)) => {
            let mut hasher = blake3::Hasher::new();
            hasher.update(bytes.expose());
            let mut file_hash = Zeroizing::new([0u8; 32]);
            file_hash.copy_from_slice(hasher.finalize().as_bytes());
            hasher.zeroize();
            expand_factor_share(salt, b"vaelsguard-local-keyfile-v1\0", &*file_hash, out)
        }
        (
            LocalFactorDescriptor::Fido2HmacSecret { salt },
            LocalFactorInput::Fido2HmacSecret(key),
        ) => expand_factor_share(salt, b"vaelsguard-local-fido2-v1\0", key.expose(), out),
        (LocalFactorDescriptor::OsKeyring { salt }, LocalFactorInput::OsKeyring(key)) => {
            expand_factor_share(salt, b"vaelsguard-local-keyring-v1\0", key.expose(), out)
        }
        (LocalFactorDescriptor::Recovery { salt }, LocalFactorInput::Recovery(key)) => {
            expand_factor_share(salt, b"vaelsguard-local-recovery-v1\0", key.expose(), out)
        }
        _ => Err(SealError::InvalidInput),
    }
}

fn expand_factor_share(
    salt: &[u8; 32],
    info: &[u8],
    ikm: &[u8],
    out: &mut [u8],
) -> Result<(), SealError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    hk.expand(info, out).map_err(|_| SealError::Corrupt)
}

fn hash_keyfile_streaming(path: &Path) -> Result<Zeroizing<[u8; 32]>, SealError> {
    let mut file = File::open(path).map_err(|_| SealError::InvalidInput)?;
    let mut hasher = blake3::Hasher::new();
    let mut chunk = Zeroizing::new([0u8; KEYFILE_CHUNK_BYTES]);
    let mut total_read = 0usize;
    loop {
        let n = file
            .read(&mut *chunk)
            .map_err(|_| SealError::InvalidInput)?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n);
        hasher.update(&chunk[..n]);
    }
    if total_read == 0 {
        hasher.zeroize();
        return Err(SealError::InvalidInput);
    }
    let mut digest = Zeroizing::new([0u8; 32]);
    digest.copy_from_slice(hasher.finalize().as_bytes());
    hasher.zeroize();
    Ok(digest)
}
