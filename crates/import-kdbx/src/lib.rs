//! Bounded `KeePass` KDBX import, in-memory edit, and export.
//!
//! This crate is the shared `KeePass` adapter for CLI import/export and for
//! mounted `kdbx_disk` / `kdbx_db` / `kdbx_object` backends. It does not open a
//! database, speak HTTP, or choose a vault cipher. Callers persist the bundle.
//!
//! # Mark 2 mapping
//!
//! `KeePass` entries map to Mark 2 secret template types via
//! [`KdbxEntry::secret_type`] (`login`, `api_key`, `ssh`, `wifi`, `database`,
//! `credit_card`, `bank_account`, `ssn`; default `login`). Raw `KeePass` tags
//! stay verbatim on [`KdbxEntry::tags`] for lossless KDBX round-trip, while
//! [`KdbxEntry::mark2_tags`] / [`convert_tags_to_mark2`] produce strict Mark 2
//! `key=value` tags: valid pairs convert cleanly, legacy bare tags map
//! explicitly to `kdbx=<tag>` and are listed separately, and invalid or
//! over-cap tags are reported instead of silently corrupting
//! `vault_secret_tag`. Custom fields preserve their `KeePass` `protected`
//! flag (Mark 2 `encrypted`/`sealed` when `true`).
//!
//! Secret fields are `Zeroizing` buffers. Their `Debug` output is
//! [`REDACTED`]. [`KdbxImportError`] is a closed category enum and never
//! forwards `KeePass` diagnostic text.
//!
//! # Example
//!
//! ```
//! use vaelguard_import_kdbx::{KdbxCredentialsInput, REDACTED, server_limits};
//! use zeroize::Zeroizing;
//!
//! let creds = KdbxCredentialsInput::password_only(b"example-not-a-credential");
//! let shown = format!("{creds:?}");
//! assert!(shown.contains(REDACTED));
//! assert!(!shown.contains("example-not-a-credential"));
//! assert!(server_limits().validate().is_ok());
//! ```

#![forbid(unsafe_code)]

mod export;
mod import;
mod limits;
mod map;

pub use limits::{
    MAX_ARGON2_MEMORY_KIB, MAX_ARGON2_TIME, MAX_KDBX_INPUT_BYTES, MAX_XML_DEPTH, server_limits,
};
pub use map::{
    KdbxAttachment, KdbxBundle, KdbxCustomField, KdbxEntry, KdbxFieldValue, KdbxGroup,
    KdbxItemKind, KdbxItemMeta, KdbxMark2Tag, KdbxOtp, KdbxOtpAlgorithm, KdbxOtpKind,
    KdbxSecretType, KdbxTagConversion, MARK2_LEGACY_TAG_KEY, MAX_MARK2_TAG_KEY_BYTES,
    MAX_MARK2_TAG_VALUE_BYTES, MAX_MARK2_TAGS_PER_SECRET, SecretBytes, SecretText,
    convert_tags_to_mark2, kdbx_tags_from_mark2, validate_mark2_tag_key, validate_mark2_tag_value,
};
pub use neotales_keepass::KdbxReadLimits;

use std::fmt;

use neotales_keepass::{KdbxCredentials, KdbxError, KdbxFailureKind, KdbxKeyFile};
use zeroize::Zeroizing;

/// Debug token used for every secret-holding value in this crate.
pub const REDACTED: &str = "[redacted]";

/// Failure category for KDBX import, edit, and export.
///
/// `Display` is the variant name only. It never includes a password, key file,
/// path from the `KeePass` library, or secret field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KdbxImportError {
    /// The input is truncated or structurally invalid.
    Malformed,
    /// A recognized KDBX feature is not supported.
    Unsupported,
    /// A caller or server resource limit was exceeded.
    Limits,
    /// Authentication or integrity verification failed.
    Crypto,
    /// The operation was cancelled at a library checkpoint.
    Cancelled,
    /// No item exists at the requested path or id.
    NotFound,
    /// The credentials, path, or bundle is not usable.
    Invalid,
}

impl KdbxImportError {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "Malformed",
            Self::Unsupported => "Unsupported",
            Self::Limits => "Limits",
            Self::Crypto => "Crypto",
            Self::Cancelled => "Cancelled",
            Self::NotFound => "NotFound",
            Self::Invalid => "Invalid",
        }
    }
}

impl fmt::Display for KdbxImportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl std::error::Error for KdbxImportError {}

pub(crate) fn map_kdbx_error(error: KdbxError) -> KdbxImportError {
    let kind = error.kind;
    // Drop the library diagnostic here so its text cannot be forwarded.
    drop(error);
    match kind {
        KdbxFailureKind::Truncated | KdbxFailureKind::Malformed | KdbxFailureKind::Io => {
            KdbxImportError::Malformed
        }
        KdbxFailureKind::Unsupported => KdbxImportError::Unsupported,
        KdbxFailureKind::ResourceLimit => KdbxImportError::Limits,
        KdbxFailureKind::Authentication => KdbxImportError::Crypto,
        KdbxFailureKind::InvalidArgument => KdbxImportError::Invalid,
        KdbxFailureKind::Cancelled => KdbxImportError::Cancelled,
        _ => KdbxImportError::Malformed,
    }
}

/// Password and optional key-file bytes for opening or writing a KDBX file.
///
/// The fields are `Option<Zeroizing<Vec<u8>>>` and are not public, so a derived
/// `Debug` of [`zeroize::Zeroizing`] cannot print them. [`Debug`](fmt::Debug)
/// is always [`REDACTED`].
pub struct KdbxCredentialsInput {
    password: Option<Zeroizing<Vec<u8>>>,
    keyfile: Option<Zeroizing<Vec<u8>>>,
}

impl KdbxCredentialsInput {
    /// Builds credentials from already-zeroizing buffers.
    ///
    /// Empty buffers are rejected later by import and export, not here, so
    /// callers can assemble the value before validating.
    #[must_use]
    pub fn new(password: Option<Zeroizing<Vec<u8>>>, keyfile: Option<Zeroizing<Vec<u8>>>) -> Self {
        Self { password, keyfile }
    }

    /// Password-only credentials. The bytes are copied into a zeroizing buffer.
    #[must_use]
    pub fn password_only(password: impl AsRef<[u8]>) -> Self {
        Self {
            password: Some(zeroizing_bytes(password.as_ref())),
            keyfile: None,
        }
    }

    /// Password plus key-file credentials. Both inputs are copied.
    #[must_use]
    pub fn with_keyfile(password: impl AsRef<[u8]>, keyfile: impl AsRef<[u8]>) -> Self {
        Self {
            password: Some(zeroizing_bytes(password.as_ref())),
            keyfile: Some(zeroizing_bytes(keyfile.as_ref())),
        }
    }

    /// Borrows the master password, if one was supplied.
    #[must_use]
    pub fn password(&self) -> Option<&[u8]> {
        self.password.as_ref().map(|bytes| bytes.as_slice())
    }

    /// Borrows the key-file bytes, if one was supplied.
    #[must_use]
    pub fn keyfile(&self) -> Option<&[u8]> {
        self.keyfile.as_ref().map(|bytes| bytes.as_slice())
    }
}

impl fmt::Debug for KdbxCredentialsInput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KdbxCredentialsInput")
            .field("password", &REDACTED)
            .field("keyfile", &REDACTED)
            .finish()
    }
}

fn zeroizing_bytes(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(vec![0_u8; bytes.len()]);
    out.copy_from_slice(bytes);
    out
}

pub(crate) fn to_kdbx_credentials(
    creds: &KdbxCredentialsInput,
) -> Result<KdbxCredentials, KdbxImportError> {
    let password = match &creds.password {
        Some(bytes) if bytes.is_empty() => return Err(KdbxImportError::Invalid),
        Some(bytes) => Some(bytes.as_slice()),
        None => None,
    };
    let keyfile = match &creds.keyfile {
        Some(bytes) if bytes.is_empty() => return Err(KdbxImportError::Invalid),
        Some(bytes) => Some(bytes.as_slice()),
        None => None,
    };
    match (password, keyfile) {
        (None, None) => Err(KdbxImportError::Invalid),
        (Some(password), None) => KdbxCredentials::password(password).map_err(map_kdbx_error),
        (None, Some(keyfile)) => KdbxCredentials::key_file(keyfile).map_err(map_kdbx_error),
        (Some(password), Some(keyfile)) => {
            let provider = KdbxKeyFile::parse(keyfile).map_err(map_kdbx_error)?;
            KdbxCredentials::from_parts(Some(password), vec![Box::new(provider)])
                .map_err(map_kdbx_error)
        }
    }
}

/// Loads a KDBX 3 or 4 file into an editable bundle.
///
/// `limits` should be [`server_limits`] for untrusted input. A local caller may
/// pass a higher validated policy. The input length is rejected before the KDF
/// when it exceeds `limits.max_input_bytes`.
///
/// # Errors
///
/// Returns a closed [`KdbxImportError`]. Wrong passwords are [`KdbxImportError::Crypto`].
/// Oversized input is [`KdbxImportError::Limits`]. `KeePass` diagnostic text is dropped.
pub fn import_bytes(
    bytes: &[u8],
    creds: &KdbxCredentialsInput,
    limits: &KdbxReadLimits,
) -> Result<KdbxBundle, KdbxImportError> {
    import::import_bytes(bytes, creds, limits)
}

/// Writes `bundle` as KDBX 4.1 bytes.
///
/// The writer uses Argon2id, AES-256, and gzip ([`neotales_keepass::KdbxWriteOptions::recommended`]),
/// which fits inside [`server_limits`]. Password, notes, custom fields, OTP, and
/// attachment payloads are inner-stream protected. Group hierarchy is preserved.
///
/// # Errors
///
/// Returns [`KdbxImportError::Invalid`] for empty credentials or a bundle that
/// cannot be represented, and [`KdbxImportError::Limits`] when the document
/// exceeds [`server_limits`].
pub fn export_bytes(
    bundle: &KdbxBundle,
    creds: &KdbxCredentialsInput,
) -> Result<Vec<u8>, KdbxImportError> {
    export::export_bytes(bundle, creds)
}
