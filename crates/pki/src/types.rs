use std::fmt;
use zeroize::Zeroizing;

/// PKI errors do not contain user input or key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkiError {
    /// Malformed or inconsistent input.
    InvalidInput,
    /// Invalid or mismatched private key.
    InvalidKey,
    /// Malformed certificate.
    InvalidCertificate,
    /// Malformed or incorrectly signed CSR.
    InvalidCsr,
    /// A role or CA constraint was violated.
    PolicyDenied,
    /// The algorithm is not allowed in this operation.
    UnsupportedAlgorithm,
    /// Entropy or cryptographic operation failed.
    Crypto,
    /// The input or output exceeds its limit.
    Oversized,
    /// Signature verification failed.
    InvalidSignature,
    /// Envelope authentication or sealing failed.
    Seal,
}
impl fmt::Display for PkiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PKI error: {self:?}")
    }
}
impl std::error::Error for PkiError {}
/// Private key bytes, zeroized on drop and redacted in diagnostics.
pub struct KeyBytes(pub(crate) Zeroizing<Vec<u8>>);
impl fmt::Debug for KeyBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyBytes([redacted])")
    }
}
impl KeyBytes {
    /// Take ownership of private bytes that will be zeroized on drop.
    #[must_use]
    pub fn new(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }

    /// Borrow key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
/// CA signing algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CaAlgorithm {
    /// Ed25519 (not allowed in FIPS mode).
    #[default]
    Ed25519,
    /// ECDSA over NIST P-256 with SHA-256.
    EcP256,
}
/// CA creation parameters.
#[derive(Debug, Clone)]
pub struct CaSpec {
    /// Subject common name.
    pub common_name: String,
    /// Maximum subordinate CA depth; `None` means unconstrained.
    pub path_len: Option<u8>,
    /// Subject key algorithm.
    pub algorithm: CaAlgorithm,
}
/// Generated CA certificate and private PKCS#8 key.
pub struct GeneratedCa {
    /// Signed certificate DER.
    pub certificate_der: Vec<u8>,
    /// Public certificate PEM.
    pub certificate_pem: String,
    /// Zeroizing private PKCS#8 DER.
    pub private_key_pkcs8: KeyBytes,
}
impl fmt::Debug for GeneratedCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedCa")
            .field("certificate_der_len", &self.certificate_der.len())
            .field("private_key_pkcs8", &"[redacted]")
            .finish_non_exhaustive()
    }
}
/// Constraints for issued leaves.
#[derive(Debug, Clone)]
pub struct PkiRolePolicy {
    /// Default lifetime, in seconds.
    pub ttl_secs: u64,
    /// Maximum lifetime, never more than 365 days.
    pub max_ttl_secs: u64,
    /// DNS suffixes, matched only on label boundaries.
    pub allowed_domains: Vec<String>,
    /// Permit any syntactically valid DNS name.
    pub allow_any_name: bool,
    /// Include server authentication EKU.
    pub server_flag: bool,
    /// Include client authentication EKU.
    pub client_flag: bool,
    /// Nonempty subject algorithm allowlist.
    pub algorithms: Vec<CaAlgorithm>,
}
impl PkiRolePolicy {
    /// Validate lifetime, algorithm, and domain restrictions.
    ///
    /// # Errors
    /// Returns [`PkiError::PolicyDenied`] for invalid or unbounded policies.
    pub fn validate(&self) -> Result<(), PkiError> {
        if self.ttl_secs == 0
            || self.ttl_secs > self.max_ttl_secs
            || self.max_ttl_secs > 31_536_000
            || self.algorithms.is_empty()
            || self.algorithms.len() > 2
            || (self.algorithms.len() == 2 && self.algorithms[0] == self.algorithms[1])
            || self.allowed_domains.len() > 64
            || self.allowed_domains.iter().any(|s| !valid_dns(s))
            || (!self.allow_any_name && self.allowed_domains.is_empty())
        {
            return Err(PkiError::PolicyDenied);
        }
        Ok(())
    }
}
/// Leaf issuance request.
#[derive(Debug, Clone)]
pub struct IssueRequest {
    /// Exact subject common name (a DNS name).
    pub common_name: String,
    /// DNS subject alternative names.
    pub sans: Vec<String>,
    /// Requested lifetime in seconds; must not exceed the role maximum.
    pub ttl_secs: u64,
}
/// Issued certificate and optional generated subject key.
pub struct IssuedCert {
    /// Signed certificate DER.
    pub certificate_der: Vec<u8>,
    /// Public certificate PEM.
    pub certificate_pem: String,
    /// Present only for server-generated keys, never for CSR issuance.
    pub private_key_pkcs8: Option<KeyBytes>,
}
impl fmt::Debug for IssuedCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedCert")
            .field("certificate_der_len", &self.certificate_der.len())
            .field("private_key_pkcs8", &"[redacted]")
            .finish_non_exhaustive()
    }
}
pub(crate) fn domain_allowed(name: &str, suffixes: &[String], any: bool) -> bool {
    valid_dns(name)
        && (any
            || suffixes.iter().any(|s| {
                let name = name.to_ascii_lowercase();
                let s = s.to_ascii_lowercase();
                name == s
                    || name
                        .strip_suffix(&s)
                        .is_some_and(|p| p.ends_with('.') && p.len() > 1)
            }))
}

fn valid_dns(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.is_ascii()
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
