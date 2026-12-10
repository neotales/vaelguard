use crate::JitError;
use base64::Engine;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Secret text with deliberately redacted diagnostics.
pub struct SecretText(Zeroizing<String>);
impl SecretText {
    /// Take ownership of a zeroizing allocation.
    #[must_use]
    pub fn new(value: Zeroizing<String>) -> Self {
        Self(value)
    }
    /// Deliberate exposure at a provider or client boundary.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}
impl std::fmt::Debug for SecretText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretText([redacted])")
    }
}
impl<'de> serde::Deserialize<'de> for SecretText {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        // Deserialize directly into the zeroizing owner, without a domain String.
        String::deserialize(d).map(|s| Self(Zeroizing::new(s)))
    }
}

/// One-time issued credential; no serialization or cloning by default.
pub struct JitCredential {
    /// Non-secret external account name.
    pub username: String,
    /// Password or primary access token.
    pub secret: Option<SecretText>,
    /// AWS secret access key.
    pub secret_access_key: Option<SecretText>,
    /// AWS session token.
    pub session_token: Option<SecretText>,
    /// OpenSSH wire certificate.
    pub certificate: Option<Zeroizing<Vec<u8>>>,
    /// AWS access key identifier (also redacted).
    pub access_key_id: Option<SecretText>,
    /// SHA-256 correlation digest of the issued secret, not a replayable credential.
    pub credential_hash: [u8; 32],
    /// Unix expiry, never later than the clamped request.
    pub expires_at: u64,
    /// SSH certificate serial for KRL revocation.
    pub serial: Option<u64>,
}
impl std::fmt::Debug for JitCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JitCredential")
            .field("material", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .field("serial", &self.serial)
            .finish_non_exhaustive()
    }
}
impl JitCredential {
    pub(crate) fn token(secret: SecretText, expires_at: u64) -> Self {
        Self {
            credential_hash: credential_hash(secret.expose().as_bytes()),
            username: String::new(),
            secret: Some(secret),
            secret_access_key: None,
            session_token: None,
            certificate: None,
            access_key_id: None,
            expires_at,
            serial: None,
        }
    }
}
/// Audit correlation only; never store the plaintext.
#[must_use]
pub fn credential_hash(secret: &[u8]) -> [u8; 32] {
    Sha256::digest(secret).into()
}

/// Generate a 96-bit random, SQL-safe ephemeral username (exactly 31 chars).
///
/// # Errors
/// Returns a category-only entropy failure.
pub fn generate_username() -> Result<String, JitError> {
    let mut bytes = [0u8; 12];
    getrandom::fill(&mut bytes).map_err(|_| JitError::Crypto)?;
    Ok(format!("vg_jit_{}", hex(&bytes)))
}
/// Generate a CSPRNG 32-byte base64url password, without padding.
///
/// # Errors
/// Returns a category-only entropy failure.
pub fn generate_password() -> Result<SecretText, JitError> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut()).map_err(|_| JitError::Crypto)?;
    Ok(SecretText::new(Zeroizing::new(
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(*bytes),
    )))
}
pub(crate) fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|b| {
            [
                char::from(HEX[usize::from(b >> 4)]),
                char::from(HEX[usize::from(b & 15)]),
            ]
        })
        .collect()
}
/// Non-secret lease metadata, suitable for durable storage by Part 2.
#[derive(Debug, Clone)]
pub struct JitLease {
    /// Generated database principal (empty for stateless tokens).
    pub username: String,
    /// Expiration timestamp.
    pub expires_at: u64,
    /// Optional SSH serial.
    pub serial: Option<u64>,
    /// Logical revocation marker; stateless tokens remain provider-valid until expiry.
    pub revoked: bool,
}
impl JitLease {
    /// Idempotent logical revocation (cloud tokens cannot be individually invalidated).
    pub fn revoke_logically(&mut self) {
        self.revoked = true;
    }
}
