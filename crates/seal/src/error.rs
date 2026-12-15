//! Sanitized cryptographic envelope and key-derivation errors.

use std::fmt;

/// Sanitized error returned by `vaelguard-seal` operations.
///
/// Never includes secret material, keys, passphrases, or decrypted bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealError {
    /// Input envelope is shorter than the fixed header, declared lengths, or minimum AEAD tag.
    Truncated,
    /// Input envelope or decoded payload exceeds configured or specification size caps.
    Oversized,
    /// Magic bytes, KDF parameters, TLV canonicality, `UUIDv7`, or X25519 point checks failed.
    Corrupt,
    /// Header `kdf_id` is not permitted for the caller's [`crate::KeyKind`].
    WrongKeyKind,
    /// Unsupported `VG01` envelope `format_ver`.
    UnsupportedFormat,
    /// Unknown or unsupported `cipher_id`.
    UnsupportedCipher,
    /// Unknown or unsupported `kdf_id`.
    UnsupportedKdf,
    /// Unknown critical TLV tag (`tag & 0x8000 != 0`) in `header_ext`.
    UnsupportedHeaderExtension,
    /// Key algorithm is not supported for the requested operation (e.g. SSH signing).
    UnsupportedAlgorithm,
    /// AEAD tag verification failed (tampered envelope, wrong key, or AAD context mismatch).
    AuthenticationFailed,
    /// Operating-system CSPRNG (`getrandom`) failed; write aborted fail-closed.
    RngFailure,
    /// Invalid seal configuration or key material variant mismatch.
    InvalidConfig,
    /// Composite unlock factor count, order, kind, or I/O input is invalid.
    InvalidInput,
    /// Algorithm, cipher, KDF, or container policy is disallowed under `FIPS_MODE`.
    FipsDisallowed(&'static str),
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated VG01 envelope"),
            Self::Oversized => f.write_str("VG01 envelope exceeds size bounds"),
            Self::Corrupt => f.write_str("corrupt VG01 envelope header or parameters"),
            Self::WrongKeyKind => f.write_str("VG01 KDF does not match caller KeyKind"),
            Self::UnsupportedFormat => f.write_str("unsupported VG01 format version"),
            Self::UnsupportedCipher => f.write_str("unsupported VG01 cipher identifier"),
            Self::UnsupportedKdf => f.write_str("unsupported VG01 KDF identifier"),
            Self::UnsupportedHeaderExtension => {
                f.write_str("unsupported critical VG01 header extension")
            }
            Self::UnsupportedAlgorithm => f.write_str("unsupported algorithm"),
            Self::AuthenticationFailed => f.write_str("VG01 AEAD authentication failed"),
            Self::RngFailure => f.write_str("system CSPRNG failure"),
            Self::InvalidConfig => f.write_str("invalid VG01 seal configuration or key material"),
            Self::InvalidInput => f.write_str("invalid composite unlock input"),
            Self::FipsDisallowed(reason) => write!(f, "disallowed in FIPS mode: {reason}"),
        }
    }
}

impl std::error::Error for SealError {}
