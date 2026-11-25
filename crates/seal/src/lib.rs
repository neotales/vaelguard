//! Self-describing `NAV1` authenticated binary envelope, double-layer E2EE AAD builders,
//! pre-KDF `DoS` bounds, and composite local unlock combiner for `neo-air-vault`.

pub mod aad;
pub mod envelope;
pub mod error;
pub mod header;
pub mod unlock;

pub use aad::{ContextAad, build_full_aad};
pub use envelope::{KeyMaterial, NavEnvelope, SealConfig, WriteKdfConfig};
pub use error::SealError;
pub use header::{
    AEAD_TAG_LEN, CipherId, FIXED_HEADER_LEN, HeaderExt, KdfId, KdfParams, KeyKind,
    MAX_DECODED_INNER_BYTES, MAX_DECODED_OUTER_BYTES, MAX_ENVELOPE_BYTES, MAX_HEADER_EXT_BYTES,
    MAX_KDF_PARAMS_BYTES, MIN_ENVELOPE_BYTES, NAV1_FORMAT_VER, NAV1_MAGIC, OpenLimits,
    ParsedHeader, Pbkdf2Hash, TLV_CRITICAL_BIT, TLV_DEK_EPOCH, TLV_DEK_ID, TLV_KEK_ID,
    TLV_KEY_HINT, TLV_RECIPIENT_KEY_ID, TLV_SLOT_ID, parse_header,
};
pub use unlock::{
    FactorManifest, LocalFactorDescriptor, LocalFactorInput, LocalPasswordParams,
    MAX_LOCAL_FACTORS, MIN_LOCAL_FACTORS, combine_factors_and_seal_local_mk, unlock_local_mk,
};
