//! `VG01` self-describing authenticated binary envelope (`seal`, `open`, and `parse_header`).

use aes_gcm::{
    Aes256Gcm,
    aead::{AeadInOut, KeyInit},
};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::XChaCha20Poly1305;
use hkdf::Hkdf;
use pbkdf2::pbkdf2_hmac;
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;
use vaelsguard_core::{KeyBytes, SecretBytes};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::aad::{ContextAad, build_full_aad};
use crate::error::SealError;
use crate::header::{
    AEAD_TAG_LEN, CipherId, HeaderExt, KdfId, KdfParams, KeyKind, MAX_ATTACHMENT_ENVELOPE_BYTES,
    MAX_ATTACHMENT_PLAINTEXT_BYTES, MAX_DECODED_INNER_BYTES, MAX_DECODED_OUTER_BYTES,
    MAX_ENVELOPE_BYTES, OpenLimits, ParsedHeader, Pbkdf2Hash, parse_header,
};

/// Write-side KDF configuration (`SealConfig::kdf`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteKdfConfig {
    /// `kdf_id = 0`: `HKDF-SHA256` with fresh 32-byte CSPRNG salt.
    HkdfSha256,
    /// `kdf_id = 1`: `Argon2id` v0x13 with configurable costs and salt length (`16..=64`).
    Argon2id {
        /// Memory cost in KiB (`>= 19_456`, write default `65_536`).
        mem_kib: u32,
        /// Iterations (`>= 1`, write default `3`).
        time: u32,
        /// Lanes (`>= 1`, write default `1`).
        parallelism: u32,
        /// Salt length in bytes (`16..=64`, write default `32`).
        salt_len: u8,
    },
    /// `kdf_id = 2`: `PBKDF2-HMAC` compatibility profile.
    Pbkdf2Hmac {
        /// Underlying SHA-2 HMAC hash.
        hash: Pbkdf2Hash,
        /// Iteration count (`>= 310_000` for SHA-256, `>= 210_000` for SHA-512).
        iterations: u32,
        /// Salt length in bytes (`16..=64`, write default `16`).
        salt_len: u8,
    },
    /// `kdf_id = 3`: `X25519 + HKDF-SHA256` ephemeral-static key agreement.
    X25519HkdfSha256,
}

/// Write-side configuration controlling **encryption on write** only.
///
/// Decryption (`VgEnvelope::open`) is strictly driven by the authenticated `VG01` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealConfig {
    /// AEAD algorithm (`XChaCha20Poly1305` default).
    pub cipher: CipherId,
    /// KDF / key-agreement profile.
    pub kdf: WriteKdfConfig,
    /// Maximum plaintext size permitted on `seal`.
    pub max_plaintext_len: usize,
    /// Maximum total `VG01` envelope size permitted on `seal` (`<= MAX_ATTACHMENT_ENVELOPE_BYTES + 256`).
    pub max_envelope_bytes: usize,
    /// Enforce FIPS-approved cipher and KDF policies on `seal`.
    pub fips_only: bool,
}

impl SealConfig {
    /// Default write configuration for 32-byte symmetric keys (`XChaCha20-Poly1305` + `HKDF-SHA256`).
    #[must_use]
    pub const fn symmetric_default() -> Self {
        Self {
            cipher: CipherId::XChaCha20Poly1305,
            kdf: WriteKdfConfig::HkdfSha256,
            max_plaintext_len: MAX_DECODED_INNER_BYTES,
            max_envelope_bytes: MAX_ENVELOPE_BYTES,
            fips_only: false,
        }
    }

    /// Strict FIPS write configuration for 32-byte symmetric keys (`AES-256-GCM` + `HKDF-SHA256`).
    #[must_use]
    pub const fn symmetric_fips() -> Self {
        Self {
            cipher: CipherId::Aes256Gcm,
            kdf: WriteKdfConfig::HkdfSha256,
            max_plaintext_len: MAX_DECODED_INNER_BYTES,
            max_envelope_bytes: MAX_ENVELOPE_BYTES,
            fips_only: true,
        }
    }

    /// Default write configuration for outer at-rest `server_dek` wrapping (`client_e2ee_double`).
    #[must_use]
    pub const fn outer_default() -> Self {
        Self {
            cipher: CipherId::XChaCha20Poly1305,
            kdf: WriteKdfConfig::HkdfSha256,
            max_plaintext_len: MAX_DECODED_OUTER_BYTES,
            max_envelope_bytes: MAX_ENVELOPE_BYTES,
            fips_only: false,
        }
    }

    /// Strict FIPS write configuration for outer at-rest `server_dek` wrapping (`AES-256-GCM` + `HKDF-SHA256`).
    #[must_use]
    pub const fn outer_fips() -> Self {
        Self {
            cipher: CipherId::Aes256Gcm,
            kdf: WriteKdfConfig::HkdfSha256,
            max_plaintext_len: MAX_DECODED_OUTER_BYTES,
            max_envelope_bytes: MAX_ENVELOPE_BYTES,
            fips_only: true,
        }
    }

    /// Default write configuration for encrypted attachments (`<= 16 MiB` plaintext, `<= 16,779,400` B envelope).
    #[must_use]
    pub const fn attachment_default() -> Self {
        Self {
            cipher: CipherId::XChaCha20Poly1305,
            kdf: WriteKdfConfig::HkdfSha256,
            max_plaintext_len: MAX_ATTACHMENT_PLAINTEXT_BYTES,
            max_envelope_bytes: MAX_ATTACHMENT_ENVELOPE_BYTES,
            fips_only: false,
        }
    }

    /// Strict FIPS write configuration for encrypted attachments (`AES-256-GCM` + `HKDF-SHA256`).
    #[must_use]
    pub const fn attachment_fips() -> Self {
        Self {
            cipher: CipherId::Aes256Gcm,
            kdf: WriteKdfConfig::HkdfSha256,
            max_plaintext_len: MAX_ATTACHMENT_PLAINTEXT_BYTES,
            max_envelope_bytes: MAX_ATTACHMENT_ENVELOPE_BYTES,
            fips_only: true,
        }
    }

    /// Default write configuration for outer at-rest `server_dek` wrapping of `vault_attachments`
    /// (`<= 16 MiB` double-layer attachments).
    #[must_use]
    pub const fn outer_attachment_default() -> Self {
        Self {
            cipher: CipherId::XChaCha20Poly1305,
            kdf: WriteKdfConfig::HkdfSha256,
            max_plaintext_len: MAX_ATTACHMENT_PLAINTEXT_BYTES + 1280,
            max_envelope_bytes: MAX_ATTACHMENT_ENVELOPE_BYTES + 256,
            fips_only: false,
        }
    }

    /// Strict FIPS write configuration for outer at-rest `server_dek` wrapping of `vault_attachments`.
    #[must_use]
    pub const fn outer_attachment_fips() -> Self {
        Self {
            cipher: CipherId::Aes256Gcm,
            kdf: WriteKdfConfig::HkdfSha256,
            max_plaintext_len: MAX_ATTACHMENT_PLAINTEXT_BYTES + 1280,
            max_envelope_bytes: MAX_ATTACHMENT_ENVELOPE_BYTES + 256,
            fips_only: true,
        }
    }

    /// Default write configuration for passphrases (`XChaCha20-Poly1305` + `Argon2id` 64 MiB, t=3, p=1).
    #[must_use]
    pub const fn passphrase_default() -> Self {
        Self {
            cipher: CipherId::XChaCha20Poly1305,
            kdf: WriteKdfConfig::Argon2id {
                mem_kib: 65_536,
                time: 3,
                parallelism: 1,
                salt_len: 32,
            },
            max_plaintext_len: MAX_DECODED_INNER_BYTES,
            max_envelope_bytes: MAX_ENVELOPE_BYTES,
            fips_only: false,
        }
    }

    /// Strict FIPS write configuration for passphrases (`AES-256-GCM` + `PBKDF2-HMAC-SHA256`, 600,000 iterations).
    #[must_use]
    pub const fn passphrase_fips() -> Self {
        Self {
            cipher: CipherId::Aes256Gcm,
            kdf: WriteKdfConfig::Pbkdf2Hmac {
                hash: Pbkdf2Hash::Sha256,
                iterations: 600_000,
                salt_len: 32,
            },
            max_plaintext_len: MAX_DECODED_INNER_BYTES,
            max_envelope_bytes: MAX_ENVELOPE_BYTES,
            fips_only: true,
        }
    }

    /// Default write configuration for `X25519` asymmetric key slots (`XChaCha20-Poly1305` + `X25519`).
    #[must_use]
    pub const fn x25519_default() -> Self {
        Self {
            cipher: CipherId::XChaCha20Poly1305,
            kdf: WriteKdfConfig::X25519HkdfSha256,
            max_plaintext_len: MAX_DECODED_INNER_BYTES,
            max_envelope_bytes: MAX_ENVELOPE_BYTES,
            fips_only: false,
        }
    }
}

/// Borrowed cryptographic input passed to [`VgEnvelope::seal`] or [`VgEnvelope::open`].
pub enum KeyMaterial<'a> {
    /// 32-byte symmetric DEK or KEK (`kdf_id = 0`).
    Symmetric(&'a KeyBytes),
    /// User passphrase bytes (`kdf_id IN {1, 2}`).
    Passphrase(&'a SecretBytes),
    /// Recipient X25519 public key for `seal` (`kdf_id = 3`).
    X25519RecipientPub(&'a [u8; 32]),
    /// Recipient X25519 static secret scalar for `open` (`kdf_id = 3`).
    X25519RecipientSk(&'a KeyBytes),
}

impl std::fmt::Debug for KeyMaterial<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Symmetric(_) => f.write_str("KeyMaterial::Symmetric([redacted])"),
            Self::Passphrase(_) => f.write_str("KeyMaterial::Passphrase([redacted])"),
            Self::X25519RecipientPub(_) => {
                f.write_str("KeyMaterial::X25519RecipientPub([redacted])")
            }
            Self::X25519RecipientSk(_) => f.write_str("KeyMaterial::X25519RecipientSk([redacted])"),
        }
    }
}

/// Self-describing `VG01` envelope operations.
pub struct VgEnvelope;

impl VgEnvelope {
    /// Parse and validate an untrusted `VG01` envelope header BEFORE allocating payload buffers
    /// or invoking any KDF.
    ///
    /// # Errors
    /// Returns [`SealError`] on truncation, oversized input, wrong `KeyKind`, unsupported
    /// version/cipher/KDF/critical TLV, or out-of-bounds KDF cost parameters.
    pub fn parse_header(
        bytes: &[u8],
        key_kind: KeyKind,
        limits: &OpenLimits,
    ) -> Result<ParsedHeader, SealError> {
        parse_header(bytes, key_kind, limits)
    }

    /// Seal `plaintext` into a self-contained `VG01` envelope using `config` and `header_ext`.
    ///
    /// Samples fresh CSPRNG `salt` and `nonce` bytes via `getrandom::fill` (failing closed on RNG
    /// failure) and uses `AeadInOut::encrypt_inout_detached` directly into a pre-sized output buffer.
    ///
    /// # Errors
    /// Returns [`SealError`] on oversized plaintext, invalid config/key mismatch, CSPRNG failure,
    /// invalid `header_ext` TLVs, or non-contributory X25519 public key / shared secret.
    pub fn seal(
        config: &SealConfig,
        key: KeyMaterial<'_>,
        header_ext: &HeaderExt,
        context_aad: &ContextAad,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SealError> {
        if config.fips_only {
            validate_seal_config_fips(config)?;
        }
        if plaintext.len() > config.max_plaintext_len {
            return Err(SealError::Oversized);
        }

        let (kdf_id, kdf_params, aead_key) = derive_for_seal(config, key, context_aad)?;

        let mut nonce = vec![0u8; config.cipher.nonce_len()];
        getrandom::fill(&mut nonce).map_err(|_| SealError::RngFailure)?;

        let header = ParsedHeader {
            cipher_id: config.cipher,
            kdf_id,
            kdf_params,
            header_ext: header_ext.clone(),
            nonce: nonce.clone(),
            nonce_end: 0,
            ciphertext_len: plaintext.len(),
        };
        let header_prefix = header.encode_header_prefix()?;
        let full_aad = build_full_aad(&header_prefix, context_aad)?;

        let total_len = header_prefix
            .len()
            .checked_add(plaintext.len())
            .and_then(|n| n.checked_add(AEAD_TAG_LEN))
            .ok_or(SealError::Oversized)?;
        if total_len > config.max_envelope_bytes || total_len > MAX_ATTACHMENT_ENVELOPE_BYTES + 256
        {
            return Err(SealError::Oversized);
        }

        let mut out = Zeroizing::new(vec![0u8; total_len]);
        out[..header_prefix.len()].copy_from_slice(&header_prefix);
        let ct_start = header_prefix.len();
        let ct_end = ct_start + plaintext.len();
        out[ct_start..ct_end].copy_from_slice(plaintext);

        let tag = encrypt_detached(
            config.cipher,
            &aead_key,
            &nonce,
            &full_aad,
            &mut out[ct_start..ct_end],
        )?;
        out[ct_end..].copy_from_slice(&tag);
        Ok(std::mem::take(&mut *out))
    }

    /// Structurally validate `inner_bytes` as a `VG01` symmetric inner envelope before wrapping
    /// it under `outer_key` for double-layer `client_e2ee_double` server storage.
    ///
    /// # Errors
    /// Returns [`SealError`] if `inner_bytes` fails pre-KDF `VG01` header validation, `config` is
    /// not symmetric HKDF, or outer sealing fails.
    pub fn seal_outer_envelope(
        config: &SealConfig,
        outer_key: &KeyBytes,
        header_ext: &HeaderExt,
        context_aad: &ContextAad,
        inner_bytes: &[u8],
    ) -> Result<Vec<u8>, SealError> {
        if config.kdf != WriteKdfConfig::HkdfSha256 {
            return Err(SealError::InvalidConfig);
        }
        let base_limits = if config.max_plaintext_len <= MAX_DECODED_OUTER_BYTES {
            OpenLimits::standard()
        } else {
            OpenLimits::for_attachment()
        };
        let inner_limits = base_limits.with_tightened(
            Some(config.max_plaintext_len),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(config.fips_only),
        );
        Self::parse_header(inner_bytes, KeyKind::SymmetricKey, &inner_limits)?;
        Self::seal(
            config,
            KeyMaterial::Symmetric(outer_key),
            header_ext,
            context_aad,
            inner_bytes,
        )
    }

    /// Parse, validate, authenticate, and decrypt a `VG01` envelope using parameters from its
    /// authenticated binary header.
    ///
    /// Executes pre-KDF structural, `KeyKind`, and `OpenLimits` validation BEFORE allocating
    /// plaintext buffers or invoking any KDF.
    ///
    /// # Errors
    /// Returns [`SealError`] on header validation failure, key kind mismatch, X25519
    /// non-contributory shared secret, or AEAD authentication failure.
    pub fn open(
        key: KeyMaterial<'_>,
        key_kind: KeyKind,
        limits: &OpenLimits,
        context_aad: &ContextAad,
        envelope_bytes: &[u8],
    ) -> Result<(ParsedHeader, SecretBytes), SealError> {
        let key_matches_kind = matches!(
            (&key, key_kind),
            (KeyMaterial::Symmetric(_), KeyKind::SymmetricKey)
                | (KeyMaterial::Passphrase(_), KeyKind::Passphrase)
                | (KeyMaterial::X25519RecipientSk(_), KeyKind::X25519)
        );
        if !key_matches_kind {
            return Err(SealError::InvalidConfig);
        }
        if limits.fips_only() && key_kind == KeyKind::X25519 {
            return Err(SealError::FipsDisallowed(
                "X25519 is disallowed in FIPS mode",
            ));
        }

        let header = Self::parse_header(envelope_bytes, key_kind, limits)?;
        let aead_key = derive_for_open(&header, key, context_aad)?;

        let header_prefix = &envelope_bytes[..header.nonce_end];
        let full_aad = build_full_aad(header_prefix, context_aad)?;

        let ct_start = header.nonce_end;
        let ct_end = ct_start + header.ciphertext_len;
        let ct_slice = &envelope_bytes[ct_start..ct_end];
        let tag_slice: &[u8; AEAD_TAG_LEN] = envelope_bytes[ct_end..]
            .try_into()
            .map_err(|_| SealError::Truncated)?;

        let mut plaintext = Zeroizing::new(vec![0u8; header.ciphertext_len]);
        plaintext.copy_from_slice(ct_slice);
        decrypt_detached(
            header.cipher_id,
            &aead_key,
            &header.nonce,
            &full_aad,
            &mut plaintext,
            tag_slice,
        )?;

        Ok((header, SecretBytes::from_zeroizing(plaintext)))
    }
}

fn validate_seal_config_fips(config: &SealConfig) -> Result<(), SealError> {
    if config.cipher != CipherId::Aes256Gcm {
        return Err(SealError::FipsDisallowed(
            "only AES-256-GCM is allowed in FIPS mode",
        ));
    }
    match config.kdf {
        WriteKdfConfig::HkdfSha256 => Ok(()),
        WriteKdfConfig::Pbkdf2Hmac { iterations, .. } => {
            if iterations < 600_000 {
                return Err(SealError::FipsDisallowed(
                    "PBKDF2 iterations below FIPS 600,000 minimum",
                ));
            }
            Ok(())
        }
        WriteKdfConfig::Argon2id { .. } => Err(SealError::FipsDisallowed(
            "Argon2id is disallowed in FIPS mode",
        )),
        WriteKdfConfig::X25519HkdfSha256 => Err(SealError::FipsDisallowed(
            "X25519 is disallowed in FIPS mode",
        )),
    }
}

fn derive_for_seal(
    config: &SealConfig,
    key: KeyMaterial<'_>,
    context_aad: &ContextAad,
) -> Result<(KdfId, KdfParams, Zeroizing<[u8; 32]>), SealError> {
    match (config.kdf, key) {
        (WriteKdfConfig::HkdfSha256, KeyMaterial::Symmetric(sym)) => {
            let mut salt = [0u8; 32];
            getrandom::fill(&mut salt).map_err(|_| SealError::RngFailure)?;
            let aead_key = derive_hkdf_key(sym.expose(), &salt, config.cipher, context_aad)?;
            Ok((KdfId::HkdfSha256, KdfParams::HkdfSha256 { salt }, aead_key))
        }
        (
            WriteKdfConfig::Argon2id {
                mem_kib,
                time,
                parallelism,
                salt_len,
            },
            KeyMaterial::Passphrase(pwd),
        ) => derive_argon2_for_seal(
            pwd,
            mem_kib,
            time,
            parallelism,
            salt_len,
            config.cipher,
            context_aad,
        ),
        (
            WriteKdfConfig::Pbkdf2Hmac {
                hash,
                iterations,
                salt_len,
            },
            KeyMaterial::Passphrase(pwd),
        ) => derive_pbkdf2_for_seal(pwd, hash, iterations, salt_len, config.cipher, context_aad),
        (WriteKdfConfig::X25519HkdfSha256, KeyMaterial::X25519RecipientPub(recipient_pub)) => {
            derive_x25519_for_seal(recipient_pub, config.cipher, context_aad)
        }
        _ => Err(SealError::InvalidConfig),
    }
}

fn derive_argon2_for_seal(
    pwd: &SecretBytes,
    mem_kib: u32,
    time: u32,
    parallelism: u32,
    salt_len: u8,
    cipher: CipherId,
    context_aad: &ContextAad,
) -> Result<(KdfId, KdfParams, Zeroizing<[u8; 32]>), SealError> {
    let sl = usize::from(salt_len);
    let Some(min_mem_for_p) = parallelism.checked_mul(8) else {
        return Err(SealError::InvalidConfig);
    };
    if !(16..=64).contains(&sl)
        || !(19_456..=262_144).contains(&mem_kib)
        || !(1..=16).contains(&parallelism)
        || mem_kib < min_mem_for_p
        || !(1..=16).contains(&time)
    {
        return Err(SealError::InvalidConfig);
    }
    let mut salt = vec![0u8; sl];
    getrandom::fill(&mut salt).map_err(|_| SealError::RngFailure)?;
    let aead_key = derive_argon2id_key(
        pwd.expose(),
        &salt,
        mem_kib,
        time,
        parallelism,
        cipher,
        context_aad,
    )?;
    Ok((
        KdfId::Argon2id,
        KdfParams::Argon2id {
            mem_kib,
            time,
            parallelism,
            salt,
        },
        aead_key,
    ))
}

fn derive_pbkdf2_for_seal(
    pwd: &SecretBytes,
    hash: Pbkdf2Hash,
    iterations: u32,
    salt_len: u8,
    cipher: CipherId,
    context_aad: &ContextAad,
) -> Result<(KdfId, KdfParams, Zeroizing<[u8; 32]>), SealError> {
    let sl = usize::from(salt_len);
    let min_iters = match hash {
        Pbkdf2Hash::Sha256 => 310_000,
        Pbkdf2Hash::Sha512 => 210_000,
    };
    if !(16..=64).contains(&sl) || iterations < min_iters || iterations > 5_000_000 {
        return Err(SealError::InvalidConfig);
    }
    let mut salt = vec![0u8; sl];
    getrandom::fill(&mut salt).map_err(|_| SealError::RngFailure)?;
    let aead_key = derive_pbkdf2_key(pwd.expose(), &salt, hash, iterations, cipher, context_aad)?;
    Ok((
        KdfId::Pbkdf2Hmac,
        KdfParams::Pbkdf2Hmac {
            hash,
            iterations,
            salt,
        },
        aead_key,
    ))
}

fn derive_x25519_for_seal(
    recipient_pub: &[u8; 32],
    cipher: CipherId,
    context_aad: &ContextAad,
) -> Result<(KdfId, KdfParams, Zeroizing<[u8; 32]>), SealError> {
    if bool::from(recipient_pub.ct_eq(&[0u8; 32])) {
        return Err(SealError::Corrupt);
    }
    let mut ephem_sk = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *ephem_sk).map_err(|_| SealError::RngFailure)?;
    let ephem_secret = StaticSecret::from(*ephem_sk);
    let ephem_pub = PublicKey::from(&ephem_secret).to_bytes();
    let recipient_pk = PublicKey::from(*recipient_pub);
    let shared_secret = ephem_secret.diffie_hellman(&recipient_pk);
    if bool::from(ephem_pub.ct_eq(&[0u8; 32])) || !shared_secret.was_contributory() {
        return Err(SealError::Corrupt);
    }
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|_| SealError::RngFailure)?;
    let aead_key = derive_x25519_key(
        shared_secret.as_bytes(),
        &salt,
        &ephem_pub,
        recipient_pub,
        cipher,
        context_aad,
    )?;
    Ok((
        KdfId::X25519HkdfSha256,
        KdfParams::X25519HkdfSha256 { ephem_pub, salt },
        aead_key,
    ))
}

fn derive_for_open(
    header: &ParsedHeader,
    key: KeyMaterial<'_>,
    context_aad: &ContextAad,
) -> Result<Zeroizing<[u8; 32]>, SealError> {
    match (&header.kdf_params, key) {
        (KdfParams::HkdfSha256 { salt }, KeyMaterial::Symmetric(sym)) => {
            derive_hkdf_key(sym.expose(), salt, header.cipher_id, context_aad)
        }
        (
            KdfParams::Argon2id {
                mem_kib,
                time,
                parallelism,
                salt,
            },
            KeyMaterial::Passphrase(pwd),
        ) => derive_argon2id_key(
            pwd.expose(),
            salt,
            *mem_kib,
            *time,
            *parallelism,
            header.cipher_id,
            context_aad,
        ),
        (
            KdfParams::Pbkdf2Hmac {
                hash,
                iterations,
                salt,
            },
            KeyMaterial::Passphrase(pwd),
        ) => derive_pbkdf2_key(
            pwd.expose(),
            salt,
            *hash,
            *iterations,
            header.cipher_id,
            context_aad,
        ),
        (
            KdfParams::X25519HkdfSha256 { ephem_pub, salt },
            KeyMaterial::X25519RecipientSk(recipient_sk),
        ) => {
            let recipient_secret = StaticSecret::from(*recipient_sk.expose());
            let recipient_pub = PublicKey::from(&recipient_secret).to_bytes();
            let ephem_pk = PublicKey::from(*ephem_pub);
            let shared_secret = recipient_secret.diffie_hellman(&ephem_pk);
            if bool::from(ephem_pub.ct_eq(&[0u8; 32])) || !shared_secret.was_contributory() {
                return Err(SealError::Corrupt);
            }
            derive_x25519_key(
                shared_secret.as_bytes(),
                salt,
                ephem_pub,
                &recipient_pub,
                header.cipher_id,
                context_aad,
            )
        }
        _ => Err(SealError::InvalidConfig),
    }
}

fn build_kdf_info(
    domain: &[u8],
    cipher: CipherId,
    context_aad: &ContextAad,
) -> Result<Vec<u8>, SealError> {
    let ctx_len = u32::try_from(context_aad.as_bytes().len()).map_err(|_| SealError::Oversized)?;
    let mut info = Vec::with_capacity(domain.len() + 1 + 4 + context_aad.as_bytes().len());
    info.extend_from_slice(domain);
    info.push(cipher as u8);
    info.extend_from_slice(&ctx_len.to_le_bytes());
    info.extend_from_slice(context_aad.as_bytes());
    Ok(info)
}

fn derive_hkdf_key(
    ikm: &[u8; 32],
    salt: &[u8; 32],
    cipher: CipherId,
    context_aad: &ContextAad,
) -> Result<Zeroizing<[u8; 32]>, SealError> {
    let info = build_kdf_info(b"vaelsguard-hkdf-v1\0", cipher, context_aad)?;
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *out)
        .map_err(|_| SealError::Corrupt)?;
    Ok(out)
}

fn derive_argon2id_key(
    passphrase: &[u8],
    salt: &[u8],
    mem_kib: u32,
    time: u32,
    parallelism: u32,
    cipher: CipherId,
    context_aad: &ContextAad,
) -> Result<Zeroizing<[u8; 32]>, SealError> {
    let params =
        Params::new(mem_kib, time, parallelism, Some(32)).map_err(|_| SealError::Corrupt)?;
    let mut blocks = Zeroizing::new(vec![Block::new(); params.block_count()]);
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut raw_kdf = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into_with_memory(passphrase, salt, &mut *raw_kdf, &mut *blocks)
        .map_err(|_| SealError::Corrupt)?;
    let info = build_kdf_info(b"vaelsguard-argon2id-v1\0", cipher, context_aad)?;
    let hk = Hkdf::<Sha256>::new(None, &*raw_kdf);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *out)
        .map_err(|_| SealError::Corrupt)?;
    Ok(out)
}

fn derive_pbkdf2_key(
    passphrase: &[u8],
    salt: &[u8],
    hash: Pbkdf2Hash,
    iterations: u32,
    cipher: CipherId,
    context_aad: &ContextAad,
) -> Result<Zeroizing<[u8; 32]>, SealError> {
    let mut raw_kdf = Zeroizing::new([0u8; 32]);
    match hash {
        Pbkdf2Hash::Sha256 => pbkdf2_hmac::<Sha256>(passphrase, salt, iterations, &mut *raw_kdf),
        Pbkdf2Hash::Sha512 => pbkdf2_hmac::<Sha512>(passphrase, salt, iterations, &mut *raw_kdf),
    }
    let info = build_kdf_info(b"vaelsguard-pbkdf2-v1\0", cipher, context_aad)?;
    let hk = Hkdf::<Sha256>::new(None, &*raw_kdf);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *out)
        .map_err(|_| SealError::Corrupt)?;
    Ok(out)
}

fn derive_x25519_key(
    shared_secret: &[u8; 32],
    salt: &[u8; 32],
    ephem_pub: &[u8; 32],
    recipient_pub: &[u8; 32],
    cipher: CipherId,
    context_aad: &ContextAad,
) -> Result<Zeroizing<[u8; 32]>, SealError> {
    let ctx_len = u32::try_from(context_aad.as_bytes().len()).map_err(|_| SealError::Oversized)?;
    let domain = b"vaelsguard-x25519-v1\0";
    let mut info =
        Vec::with_capacity(domain.len() + 1 + 32 + 32 + 4 + context_aad.as_bytes().len());
    info.extend_from_slice(domain);
    info.push(cipher as u8);
    info.extend_from_slice(ephem_pub);
    info.extend_from_slice(recipient_pub);
    info.extend_from_slice(&ctx_len.to_le_bytes());
    info.extend_from_slice(context_aad.as_bytes());
    let hk = Hkdf::<Sha256>::new(Some(salt), shared_secret);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *out)
        .map_err(|_| SealError::Corrupt)?;
    Ok(out)
}

fn encrypt_detached(
    cipher: CipherId,
    key: &Zeroizing<[u8; 32]>,
    nonce: &[u8],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; AEAD_TAG_LEN], SealError> {
    let key_arr: &[u8; 32] = key;
    match cipher {
        CipherId::XChaCha20Poly1305 => {
            let nonce_arr: &[u8; 24] = nonce.try_into().map_err(|_| SealError::Corrupt)?;
            let instance = XChaCha20Poly1305::new(key_arr.into());
            let tag = instance
                .encrypt_inout_detached(nonce_arr.into(), aad, buffer.into())
                .map_err(|_| SealError::Corrupt)?;
            Ok(tag.into())
        }
        CipherId::Aes256Gcm => {
            let nonce_arr: &[u8; 12] = nonce.try_into().map_err(|_| SealError::Corrupt)?;
            let instance = Aes256Gcm::new(key_arr.into());
            let tag = instance
                .encrypt_inout_detached(nonce_arr.into(), aad, buffer.into())
                .map_err(|_| SealError::Corrupt)?;
            Ok(tag.into())
        }
    }
}

fn decrypt_detached(
    cipher: CipherId,
    key: &Zeroizing<[u8; 32]>,
    nonce: &[u8],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; AEAD_TAG_LEN],
) -> Result<(), SealError> {
    let key_arr: &[u8; 32] = key;
    match cipher {
        CipherId::XChaCha20Poly1305 => {
            let nonce_arr: &[u8; 24] = nonce.try_into().map_err(|_| SealError::Corrupt)?;
            let instance = XChaCha20Poly1305::new(key_arr.into());
            instance
                .decrypt_inout_detached(nonce_arr.into(), aad, buffer.into(), tag.into())
                .map_err(|_| SealError::AuthenticationFailed)
        }
        CipherId::Aes256Gcm => {
            let nonce_arr: &[u8; 12] = nonce.try_into().map_err(|_| SealError::Corrupt)?;
            let instance = Aes256Gcm::new(key_arr.into());
            instance
                .decrypt_inout_detached(nonce_arr.into(), aad, buffer.into(), tag.into())
                .map_err(|_| SealError::AuthenticationFailed)
        }
    }
}
