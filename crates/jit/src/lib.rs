//! Standalone, bounded just-in-time credential drivers.
//!
//! Authorization and durable lease orchestration belong to the caller.
#![forbid(unsafe_code)]

pub mod cloud;
pub mod db;
/// Redacted credentials, generation, and lease metadata.
pub mod lease;
/// Validated target domain types.
pub mod types;
pub mod vm;
pub use lease::*;
pub use types::*;
/// Access checks required by the integrating application before driver calls.
pub use vaelguard_access::{AccessCapability, AccessKind, EmptyPolicy};

/// Category-only failures; no upstream errors or response bodies are retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JitError {
    /// Malformed or unsupported target configuration.
    InvalidConfig,
    /// Requested access exceeds a configured restriction.
    PolicyDenied,
    /// Invalid lifetime or arithmetic overflow.
    InvalidTtl,
    /// Entropy or signing failure.
    Crypto,
    /// Database operation failed; compensation may need retrying.
    Database,
    /// Upstream service or transport unavailable.
    Unavailable,
    /// Malformed, oversized, or expired upstream credential.
    InvalidResponse,
    /// Missing or invalid runtime environment credential.
    MissingCredential,
    /// The pinned pool provider cannot safely perform credential provisioning.
    UnsupportedProvider,
}
impl std::fmt::Display for JitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidConfig => "invalid JIT configuration",
            Self::PolicyDenied => "JIT policy denied",
            Self::InvalidTtl => "invalid JIT lifetime",
            Self::Crypto => "JIT cryptographic operation failed",
            Self::Database => "JIT database operation failed",
            Self::Unavailable => "JIT provider unavailable",
            Self::InvalidResponse => "invalid JIT provider response",
            Self::MissingCredential => "JIT runtime credential unavailable",
            Self::UnsupportedProvider => "JIT pool provider provisioning unsupported",
        })
    }
}
impl std::error::Error for JitError {}
