//! Unified SDK errors for remote, local, and sync operations.

use std::fmt;

use vaelguard_core::{CodecError, StoreError, UriError};
use vaelguard_seal::SealError;
use vaelguard_store::sqlite::OpenError;

/// Sanitized client SDK error; never echoes secrets, keys, or passphrases.
#[derive(Debug)]
pub enum ClientError {
    /// Invalid caller-supplied URL, URI, path, or input parameters.
    InvalidInput(&'static str),
    /// Local vault is currently locked (`local_mk` wiped).
    Locked,
    /// Authentication failed (`401` / wrong unlock factors).
    AuthFailed,
    /// Operation denied (`403 Forbidden`).
    Forbidden,
    /// Resource not found (`404`).
    NotFound,
    /// Resource conflict (`409` or duplicate/optimistic concurrency mismatch).
    Conflict,
    /// Key item is revoked (`410 Gone`).
    KeyRevoked,
    /// Server is currently locked (`503 Service Unavailable`).
    VaultLocked,
    /// Server returned an unexpected HTTP status code.
    HttpStatus(u16),
    /// Network or HTTP transport failure.
    Transport,
    /// Response JSON decoding failure.
    Decode,
    /// Binary payload codec error.
    Codec(CodecError),
    /// Envelope or KDF seal/open error.
    Seal(SealError),
    /// Local SQLite store error.
    Store(StoreError),
    /// Local SQLite open/migration error.
    Open(OpenError),
    /// `vg://` URI or path validation error.
    Uri(UriError),
    /// Sanitized local filesystem or IPC I/O failure.
    Io(&'static str),
    /// Requested hardware/OS provider is unavailable in this environment.
    Unavailable(&'static str),
    /// Provider or network operation timed out.
    Timeout(&'static str),
    /// `age` archive encryption or decryption failure.
    Age(&'static str),
    /// Operation, cipher, KDF, key algorithm, or container policy is disallowed under `FIPS_MODE`.
    FipsDisallowed(&'static str),
    /// A passphrase is required to decrypt an encrypted key/bundle or encrypt an exported artifact.
    PassphraseRequired,
    /// Operation is not supported by this client/store mode (e.g. a remote
    /// `~<mount>` URI addressed to a local singleton vault).
    Unsupported(&'static str),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::Locked => f.write_str("local vault is locked"),
            Self::AuthFailed => f.write_str("authentication failed"),
            Self::Forbidden => f.write_str("operation forbidden"),
            Self::NotFound => f.write_str("resource not found"),
            Self::Conflict => f.write_str("state conflict"),
            Self::KeyRevoked => f.write_str("key has been revoked"),
            Self::VaultLocked => f.write_str("remote vault is locked"),
            Self::HttpStatus(code) => write!(f, "unexpected HTTP status {code}"),
            Self::Transport => f.write_str("HTTP transport error"),
            Self::Decode => f.write_str("response decoding error"),
            Self::Codec(e) => write!(f, "codec error: {e}"),
            Self::Seal(e) => write!(f, "seal error: {e}"),
            Self::Store(e) => write!(f, "store error: {e}"),
            Self::Open(e) => write!(f, "database open error: {e}"),
            Self::Uri(e) => write!(f, "URI error: {e}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
            Self::Unavailable(msg) => write!(f, "provider unavailable: {msg}"),
            Self::Timeout(msg) => write!(f, "operation timed out: {msg}"),
            Self::Age(msg) => write!(f, "age archive error: {msg}"),
            Self::FipsDisallowed(msg) => write!(f, "disallowed in FIPS mode: {msg}"),
            Self::PassphraseRequired => {
                f.write_str("passphrase required for encrypted key or bundle")
            }
            Self::Unsupported(msg) => write!(f, "unsupported operation: {msg}"),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<CodecError> for ClientError {
    fn from(err: CodecError) -> Self {
        Self::Codec(err)
    }
}

impl From<SealError> for ClientError {
    fn from(err: SealError) -> Self {
        match err {
            SealError::FipsDisallowed(msg) => Self::FipsDisallowed(msg),
            other => Self::Seal(other),
        }
    }
}

impl From<StoreError> for ClientError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl From<OpenError> for ClientError {
    fn from(err: OpenError) -> Self {
        // Mark 2 store-mode/schema mismatches surface as the canonical
        // `StoreError` categories so local clients fail closed uniformly
        // (`remote_server` DBs and pre-Mark-2 schemas are never reinterpreted).
        match err {
            OpenError::StoreModeMismatch => Self::Store(StoreError::StoreModeMismatch),
            OpenError::CorruptSchema => Self::Store(StoreError::CorruptSchema),
            OpenError::UnsupportedSchemaVersion {
                schema_version,
                min_reader_version,
            } => Self::Store(StoreError::UnsupportedSchemaVersion {
                schema_version,
                min_reader_version,
            }),
            other => Self::Open(other),
        }
    }
}

impl From<UriError> for ClientError {
    fn from(err: UriError) -> Self {
        Self::Uri(err)
    }
}
