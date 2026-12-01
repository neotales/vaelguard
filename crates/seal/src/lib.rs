//! Self-describing `VG01` authenticated binary envelope, double-layer E2EE AAD builders,
//! pre-KDF `DoS` bounds, and composite local unlock combiner for `vaelsguard`.
//!
//! # Example
//! ```
//! use vaelsguard_core::{Id, KeyBytes, VaultSecretKind};
//! use vaelsguard_seal::{
//!     ContextAad, HeaderExt, KeyKind, KeyMaterial, OpenLimits, SealConfig, VgEnvelope,
//! };
//!
//! let dek = KeyBytes::new([0x42; 32]);
//! let aad = ContextAad::secret_version(
//!     Id::now_v7(),
//!     Id::now_v7(),
//!     VaultSecretKind::Secret,
//!     Id::now_v7(),
//!     Id::now_v7(),
//!     1,
//!     Id::now_v7(),
//!     1,
//! )
//! .unwrap();
//! let sealed = VgEnvelope::seal(
//!     &SealConfig::symmetric_default(),
//!     KeyMaterial::Symmetric(&dek),
//!     &HeaderExt::default(),
//!     &aad,
//!     b"plaintext",
//! )
//! .unwrap();
//! let (_hdr, pt) = VgEnvelope::open(
//!     KeyMaterial::Symmetric(&dek),
//!     KeyKind::SymmetricKey,
//!     &OpenLimits::standard(),
//!     &aad,
//!     &sealed,
//! )
//! .unwrap();
//! assert_eq!(pt.expose(), b"plaintext");
//! ```

pub mod aad;
pub mod breach;
pub mod envelope;
pub mod error;
pub mod header;
pub mod otp;
pub mod pwgen;
pub mod unlock;
pub mod vgdb1;

pub use aad::{ContextAad, build_full_aad};
#[cfg(any(test, feature = "fuzzing"))]
pub use breach::parse_hex40_count_line;
pub use breach::{
    BreachHashSplit, BreachResult, MAX_HIBP_RANGE_BODY_BYTES, check_password_offline,
    check_password_offline_fips, ensure_breach_check_allowed, parse_hibp_range_response,
    sha1_prefix_and_suffix, sha1_prefix_and_suffix_fips,
};
pub use envelope::{KeyMaterial, SealConfig, VgEnvelope, WriteKdfConfig};
pub use error::SealError;
pub use header::{
    AEAD_TAG_LEN, CipherId, FIXED_HEADER_LEN, HeaderExt, KdfId, KdfParams, KeyKind,
    MAX_ATTACHMENT_ENVELOPE_BYTES, MAX_ATTACHMENT_PLAINTEXT_BYTES, MAX_DECODED_INNER_BYTES,
    MAX_DECODED_OUTER_BYTES, MAX_ENVELOPE_BYTES, MAX_HEADER_EXT_BYTES, MAX_KDF_PARAMS_BYTES,
    MIN_ENVELOPE_BYTES, OpenLimits, ParsedHeader, Pbkdf2Hash, TLV_CRITICAL_BIT, TLV_DEK_EPOCH,
    TLV_DEK_ID, TLV_KEK_ID, TLV_KEY_HINT, TLV_RECIPIENT_KEY_ID, TLV_SLOT_ID, VG01_FORMAT_VER,
    VG01_MAGIC, parse_header,
};
pub use otp::{
    MAX_OTP_SECRET_BYTES, MAX_OTPAUTH_URI_BYTES, MIN_OTP_SECRET_BYTES, OtpAlgorithm, OtpAuthUri,
    OtpKind, TotpCode, compute_hotp, compute_hotp_fips, compute_totp, compute_totp_fips,
    validate_otp_fips, validate_totp_alg_fips,
};
pub use pwgen::{
    GeneratedSecret, PassphraseGenConfig, PasswordGenConfig, WORDLIST, generate_passphrase,
    generate_password,
};
pub use unlock::{
    DEFAULT_FIPS_PBKDF2_ITERATIONS, FactorManifest, LocalFactorDescriptor, LocalFactorInput,
    LocalPasswordParams, MAX_LOCAL_FACTORS, MIN_LOCAL_FACTORS, YubiKeyResponse,
    combine_factors_and_seal_local_mk, combine_factors_and_seal_local_mk_fips,
    seal_local_mk_with_manifest, seal_local_mk_with_manifest_fips, unlock_local_mk,
    yubikey_domain_challenge,
};
pub use vgdb1::{
    DEFAULT_VGDB1_CHUNK_SIZE, MAX_VGDB1_CHUNK_SIZE, MAX_VGDB1_HEADER_BYTES,
    MAX_VGDB1_PLAINTEXT_BYTES, MAX_VGDB1_SLOTS, MIN_VGDB1_CHUNK_SIZE, MIN_VGDB1_HEADER_BYTES,
    MIN_VGDB1_SLOTS, SQLITE3_MAGIC, VGDB1_FIXED_HEADER_LEN, VGDB1_FLAG_FIPS_MODE,
    VGDB1_FORMAT_VERSION, VGDB1_HEADER_MAC_LEN, VGDB1_MAGIC, VGDB1_SLOT_STATUS_ACTIVE,
    Vgdb1CipherSuite, Vgdb1FactorHint, Vgdb1Header, Vgdb1HeaderSummary, Vgdb1KdfPolicy,
    Vgdb1SealParams, Vgdb1UnlockSlot, is_sqlite3_magic, is_vgdb1_magic, open_vgdb1_container,
    seal_vgdb1_container, seal_vgdb1_container_with_salt, validate_slot_label,
    verify_vgdb1_header_only,
};
