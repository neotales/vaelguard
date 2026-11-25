//! Self-describing `VG01` authenticated binary envelope, double-layer E2EE AAD builders,
//! pre-KDF `DoS` bounds, and composite local unlock combiner for `vaelsguard`.
//!
//! # Example
//! ```
//! use vaelsguard_core::{Id, KeyBytes, VaultItemKind};
//! use vaelsguard_seal::{
//!     ContextAad, HeaderExt, KeyKind, KeyMaterial, OpenLimits, SealConfig, VgEnvelope,
//! };
//!
//! let dek = KeyBytes::new([0x42; 32]);
//! let aad = ContextAad::item_version(
//!     Id::now_v7(),
//!     Id::now_v7(),
//!     VaultItemKind::Secret,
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
pub mod envelope;
pub mod error;
pub mod header;
pub mod unlock;

pub use aad::{ContextAad, build_full_aad};
pub use envelope::{KeyMaterial, SealConfig, VgEnvelope, WriteKdfConfig};
pub use error::SealError;
pub use header::{
    AEAD_TAG_LEN, CipherId, FIXED_HEADER_LEN, HeaderExt, KdfId, KdfParams, KeyKind,
    MAX_DECODED_INNER_BYTES, MAX_DECODED_OUTER_BYTES, MAX_ENVELOPE_BYTES, MAX_HEADER_EXT_BYTES,
    MAX_KDF_PARAMS_BYTES, MIN_ENVELOPE_BYTES, OpenLimits, ParsedHeader, Pbkdf2Hash,
    TLV_CRITICAL_BIT, TLV_DEK_EPOCH, TLV_DEK_ID, TLV_KEK_ID, TLV_KEY_HINT, TLV_RECIPIENT_KEY_ID,
    TLV_SLOT_ID, VG01_FORMAT_VER, VG01_MAGIC, parse_header,
};
pub use unlock::{
    FactorManifest, LocalFactorDescriptor, LocalFactorInput, LocalPasswordParams,
    MAX_LOCAL_FACTORS, MIN_LOCAL_FACTORS, combine_factors_and_seal_local_mk, unlock_local_mk,
};
