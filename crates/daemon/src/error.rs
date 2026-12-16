//! Sanitized daemon errors (never expose secret bytes, tokens, or internal paths).

use std::fmt;

use vaelguard_client::ClientError;
use vaelguard_core::{CodecError, StoreError, UriError};

/// Sanitized error returned by `vaelguard-daemon` IPC, session keeper, and `AgentExec`.
#[derive(Debug)]
pub enum DaemonError {
    /// Invalid request parameter or path.
    InvalidInput(&'static str),
    /// Malformed `VGDA1` frame or payload.
    Protocol(&'static str),
    /// Missing or invalid `daemon.token`, `peer_cred`, or `vgc_*` token.
    Unauthorized(&'static str),
    /// Operation forbidden on this socket or by agent policy.
    Forbidden(&'static str),
    /// Operation or cryptographic primitive disallowed in strict `FIPS_MODE`.
    FipsDisallowed(&'static str),
    /// Requested database, vault, or item was not found or is locked.
    NotFound(&'static str),
    /// Another daemon instance already holds `daemon.lock`.
    AlreadyRunning,
    /// Resource or vault/DB is currently locked.
    Locked(&'static str),
    /// Daemon socket or backend service is unavailable.
    Unavailable(&'static str),
    /// Resource conflict (e.g. optimistic `row_version` mismatch).
    Conflict,
    /// Target key item has been permanently revoked.
    KeyRevoked,
    /// Child process or IPC operation timed out.
    Timeout(&'static str),
    /// Sanitized local I/O failure.
    Io(&'static str),
    /// Client SDK error.
    Client(ClientError),
}

impl DaemonError {
    /// Stable numeric error code transmitted in `ResponseErr` frames.
    #[must_use]
    pub const fn code(&self) -> u16 {
        match self {
            Self::InvalidInput(_)
            | Self::Client(
                ClientError::InvalidInput(_)
                | ClientError::Uri(_)
                | ClientError::Codec(_)
                | ClientError::Decode
                | ClientError::Store(StoreError::Invalid | StoreError::PolicyViolation),
            ) => 400,
            Self::Protocol(_) => 502,
            Self::Unauthorized(_) | Self::Client(ClientError::AuthFailed) => 401,
            Self::Forbidden(_)
            | Self::Client(
                ClientError::Forbidden
                | ClientError::Store(StoreError::Denied | StoreError::Revoked),
            ) => 403,
            Self::FipsDisallowed(_) | Self::Client(ClientError::FipsDisallowed(_)) => 451,
            Self::NotFound(_)
            | Self::Client(ClientError::NotFound | ClientError::Store(StoreError::NotFound)) => 404,
            Self::Timeout(_) => 408,
            Self::AlreadyRunning
            | Self::Conflict
            | Self::Client(ClientError::Conflict | ClientError::Store(StoreError::Conflict)) => 409,
            Self::KeyRevoked | Self::Client(ClientError::KeyRevoked) => 410,
            Self::Client(ClientError::Store(StoreError::PreconditionFailed)) => 412,
            Self::Locked(_) | Self::Client(ClientError::Locked) => 423,
            Self::Client(
                ClientError::Unsupported(_) | ClientError::Store(StoreError::Unsupported),
            ) => 501,
            Self::Unavailable(_) | Self::Client(ClientError::VaultLocked) => 503,
            Self::Io(_) | Self::Client(_) => 500,
        }
    }
}

impl fmt::Display for DaemonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m) => write!(f, "invalid input: {m}"),
            Self::Protocol(m) => write!(f, "protocol error: {m}"),
            Self::Unauthorized(m) => write!(f, "unauthorized: {m}"),
            Self::Forbidden(m) => write!(f, "forbidden: {m}"),
            Self::FipsDisallowed(m) => write!(f, "disallowed in FIPS mode: {m}"),
            Self::NotFound(m) => write!(f, "not found: {m}"),
            Self::AlreadyRunning => f.write_str("daemon already running"),
            Self::Locked(m) => write!(f, "locked: {m}"),
            Self::Unavailable(m) => write!(f, "unavailable: {m}"),
            Self::Conflict => f.write_str("state conflict"),
            Self::KeyRevoked => f.write_str("key item permanently revoked"),
            Self::Timeout(m) => write!(f, "timed out: {m}"),
            Self::Io(m) => write!(f, "I/O error: {m}"),
            Self::Client(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for DaemonError {}

impl From<ClientError> for DaemonError {
    fn from(e: ClientError) -> Self {
        Self::Client(e)
    }
}

impl From<CodecError> for DaemonError {
    fn from(e: CodecError) -> Self {
        Self::Client(ClientError::Codec(e))
    }
}

impl From<StoreError> for DaemonError {
    fn from(e: StoreError) -> Self {
        Self::Client(ClientError::Store(e))
    }
}

impl From<UriError> for DaemonError {
    fn from(e: UriError) -> Self {
        Self::Client(ClientError::Uri(e))
    }
}
