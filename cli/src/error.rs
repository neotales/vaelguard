//! Sanitized CLI error types that never expose secret material.

use std::fmt;

use vaelsguard_client::ClientError;
use vaelsguard_core::{CodecError, StoreError, UriError};
use vaelsguard_daemon::DaemonError;
use vaelsguard_seal::SealError;
use vaelsguard_store_sqlite::OpenError;

/// Unified error type returned by CLI command handlers.
#[derive(Debug)]
pub enum CliError {
    /// Invalid CLI arguments or missing required flags.
    InvalidArgs(String),
    /// Referenced environment variable is missing or non-Unicode.
    EnvVar(String),
    /// I/O error (never includes secret contents).
    Io(String),
    /// Client SDK error.
    Client(ClientError),
    /// Local daemon IPC error.
    Daemon(DaemonError),
    /// Direct SQLite store error.
    Store(StoreError),
    /// SQLite open/migration error.
    Open(OpenError),
    /// Seal/envelope error.
    Seal(SealError),
    /// Binary payload codec error.
    Codec(CodecError),
    /// URI or path validation error.
    Uri(UriError),
    /// JSON serialization/deserialization error.
    Json(String),
    /// Child process exited with a non-zero exit code (`vaelsguard run`).
    ChildExit(i32),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgs(msg) => write!(f, "invalid arguments: {msg}"),
            Self::EnvVar(msg) => write!(f, "environment error: {msg}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
            Self::Client(err) => write!(f, "{err}"),
            Self::Daemon(err) => write!(f, "{err}"),
            Self::Store(err) => write!(f, "{err}"),
            Self::Open(err) => write!(f, "{err}"),
            Self::Seal(err) => write!(f, "{err}"),
            Self::Codec(err) => write!(f, "{err}"),
            Self::Uri(err) => write!(f, "{err}"),
            Self::Json(msg) => write!(f, "JSON error: {msg}"),
            Self::ChildExit(code) => write!(f, "child exited with status {code}"),
        }
    }
}

impl std::error::Error for CliError {}

impl From<ClientError> for CliError {
    fn from(err: ClientError) -> Self {
        Self::Client(err)
    }
}

impl From<DaemonError> for CliError {
    fn from(err: DaemonError) -> Self {
        Self::Daemon(err)
    }
}

impl From<StoreError> for CliError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl From<OpenError> for CliError {
    fn from(err: OpenError) -> Self {
        Self::Open(err)
    }
}

impl From<SealError> for CliError {
    fn from(err: SealError) -> Self {
        Self::Seal(err)
    }
}

impl From<CodecError> for CliError {
    fn from(err: CodecError) -> Self {
        Self::Codec(err)
    }
}

impl From<UriError> for CliError {
    fn from(err: UriError) -> Self {
        Self::Uri(err)
    }
}
