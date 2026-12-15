use crate::{CaAlgorithm, KeyBytes, PkiError, crypto::Key};
use base64::Engine;
use neotales_x509::ssh_cert::{self, CertificateType, VerificationPolicy};
use rcgen::PublicKeyData;

const MAX_SSH: usize = 16_384;
const ED: &str = "ssh-ed25519";
const EC: &str = "ecdsa-sha2-nistp256";

/// OpenSSH certificate role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshCertType {
    /// User authentication (at most 24 hours).
    User,
    /// Host authentication (at most 168 hours).
    Host,
}
impl SshCertType {
    fn verified_type(self) -> CertificateType {
        match self {
            Self::User => CertificateType::User,
            Self::Host => CertificateType::Host,
        }
    }
}
/// OpenSSH role restrictions.
#[derive(Debug, Clone)]
pub struct SshRolePolicy {
    /// User or host certificate.
    pub cert_type: SshCertType,
    /// Default and issuance ceiling lifetime in seconds.
    pub ttl_secs: u64,
    /// Administrative maximum lifetime in seconds.
    pub max_ttl_secs: u64,
    /// Exact, case-sensitive principal allowlist; empty is invalid.
    pub allowed_principals: Vec<String>,
    /// Closed set of permitted extensions.
    pub allowed_extensions: Vec<String>,
    /// Mandatory command, encoded as a critical option.
    pub force_command: Option<String>,
    /// Mandatory comma-separated IP/CIDR source restriction.
    pub source_address: Option<String>,
}
impl SshRolePolicy {
    /// Validate role limits and critical options.
    ///
    /// # Errors
    /// Rejects invalid lifetimes, principals, extensions, or source networks.
    pub fn validate(&self) -> Result<(), PkiError> {
        let cap = match self.cert_type {
            SshCertType::User => 86_400,
            SshCertType::Host => 604_800,
        };
        if self.ttl_secs == 0
            || self.ttl_secs > self.max_ttl_secs
            || self.max_ttl_secs > cap
            || !principals_valid(&self.allowed_principals)
            || self.allowed_extensions.len() > 3
            || self.allowed_extensions.iter().any(|e| {
                !matches!(
                    e.as_str(),
                    "permit-pty" | "permit-port-forwarding" | "permit-user-rc"
                )
            })
            || duplicates(&self.allowed_extensions)
            || self
                .force_command
                .as_ref()
                .is_some_and(|s| !text_valid(s, 1024))
            || self
                .source_address
                .as_ref()
                .is_some_and(|s| !source_valid(s))
            || (self.cert_type == SshCertType::Host
                && (self.force_command.is_some() || self.source_address.is_some()))
        {
            return Err(PkiError::PolicyDenied);
        }
        Ok(())
    }
}
/// SSH certificate signing request constraints.
#[derive(Debug, Clone)]
pub struct SshSignRequest {
    /// OpenSSH public-key line or binary public-key wire blob, at most 16 KiB.
    pub public_key: Vec<u8>,
    /// Nonempty subset of the role's principal allowlist.
    pub principals: Vec<String>,
    /// Requested lifetime; clamped to the role lifetime.
    pub ttl_secs: u64,
}
/// Signed and self-verified OpenSSH certificate.
#[derive(Debug, Clone)]
pub struct SignedSshCert {
    /// OpenSSH certificate wire blob.
    pub blob: Vec<u8>,
}
/// Sync SSH CA signer interface for downstream ephemeral certificate issuance.
pub trait SshCaSigner: Send + Sync {
    /// Sign an SSH subject key under a role, after authenticating the caller externally.
    ///
    /// # Errors
    /// Returns a category-only error on key, policy, or signing failure.
    fn sign(
        &self,
        role: &SshRolePolicy,
        req: &SshSignRequest,
        serial: u64,
        now: u64,
    ) -> Result<SignedSshCert, PkiError>;

    /// Sign a user-only ephemeral certificate for JIT callers.
    ///
    /// # Errors
    /// Rejects host roles and propagates signing errors.
    fn sign_user(
        &self,
        role: &SshRolePolicy,
        req: &SshSignRequest,
        serial: u64,
        now: u64,
    ) -> Result<SignedSshCert, PkiError> {
        if role.cert_type != SshCertType::User {
            return Err(PkiError::PolicyDenied);
        }
        self.sign(role, req, serial, now)
    }
}
/// SSH CA material. Private bytes are zeroized and omitted from diagnostics.
pub struct GeneratedSshCa {
    /// Signing algorithm.
    pub algorithm: CaAlgorithm,
    /// Zeroizing private PKCS#8 DER.
    pub private_key_pkcs8: KeyBytes,
    /// OpenSSH binary public-key wire blob.
    pub public_key: Vec<u8>,
    /// OpenSSH public-key line.
    pub public_key_line: String,
}
impl std::fmt::Debug for GeneratedSshCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedSshCa")
            .field("algorithm", &self.algorithm)
            .field("private_key_pkcs8", &"[redacted]")
            .finish_non_exhaustive()
    }
}

fn alg_name(alg: CaAlgorithm) -> &'static str {
    match alg {
        CaAlgorithm::Ed25519 => ED,
        CaAlgorithm::EcP256 => EC,
    }
}

fn public_wire(key: &Key) -> Result<Vec<u8>, PkiError> {
    let mut out = Vec::new();
    string(&mut out, alg_name(key.alg()).as_bytes())?;
    if key.alg() == CaAlgorithm::EcP256 {
        string(&mut out, b"nistp256")?;
    }
    string(&mut out, key.der_bytes())?;
    Ok(out)
}

/// Generate an Ed25519 or P-256 OpenSSH CA.
///
/// # Errors
/// Rejects Ed25519 under FIPS and propagates entropy/encoding errors.
pub fn create_ssh_ca(algorithm: CaAlgorithm, fips_mode: bool) -> Result<GeneratedSshCa, PkiError> {
    let key = Key::generate(algorithm, fips_mode)?;
    let public_key = public_wire(&key)?;
    let public_key_line = format!(
        "{} {}",
        alg_name(algorithm),
        base64::engine::general_purpose::STANDARD.encode(&public_key)
    );
    Ok(GeneratedSshCa {
        algorithm,
        private_key_pkcs8: key.export()?,
        public_key,
        public_key_line,
    })
}

/// Validate an untrusted public-key line or wire blob without signing.
///
/// # Errors
/// Rejects oversized inputs, trailing wire bytes, unsupported algorithms, and invalid points.
pub fn validate_ssh_public_key(bytes: &[u8]) -> Result<(), PkiError> {
    parse_public(bytes).map(|_| ())
}

struct Public {
    alg: CaAlgorithm,
    fields: Vec<u8>,
}

fn parse_public(input: &[u8]) -> Result<Public, PkiError> {
    if input.len() > MAX_SSH {
        return Err(PkiError::Oversized);
    }
    let mut declared = None;
    let decoded;
    let wire = if input.starts_with(b"ssh-") || input.starts_with(b"ecdsa-") {
        let line = std::str::from_utf8(input).map_err(|_| PkiError::InvalidInput)?;
        if line.trim_end_matches(['\r', '\n']).contains(['\r', '\n']) {
            return Err(PkiError::InvalidInput);
        }
        let mut parts = line.split_ascii_whitespace();
        declared = parts.next();
        decoded = base64::engine::general_purpose::STANDARD
            .decode(parts.next().ok_or(PkiError::InvalidInput)?)
            .map_err(|_| PkiError::InvalidInput)?;
        decoded.as_slice()
    } else {
        input
    };
    let mut remaining = wire;
    let name = read_string(&mut remaining)?;
    let alg = match name {
        b"ssh-ed25519" => CaAlgorithm::Ed25519,
        b"ecdsa-sha2-nistp256" => CaAlgorithm::EcP256,
        _ => return Err(PkiError::UnsupportedAlgorithm),
    };
    if declared.is_some_and(|s| s.as_bytes() != name) {
        return Err(PkiError::InvalidInput);
    }
    let fields = remaining.to_vec();
    if alg == CaAlgorithm::EcP256 && read_string(&mut remaining)? != b"nistp256" {
        return Err(PkiError::InvalidInput);
    }
    let point = read_string(&mut remaining)?;
    if !remaining.is_empty() {
        return Err(PkiError::InvalidInput);
    }
    match alg {
        CaAlgorithm::Ed25519 => {
            let bytes = point.try_into().map_err(|_| PkiError::InvalidKey)?;
            let key =
                ed25519_dalek::VerifyingKey::from_bytes(bytes).map_err(|_| PkiError::InvalidKey)?;
            if key.is_weak() {
                return Err(PkiError::InvalidKey);
            }
        }
        CaAlgorithm::EcP256 => {
            if point.len() != 65 || point.first() != Some(&4) {
                return Err(PkiError::InvalidKey);
            }
            p256::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(|_| PkiError::InvalidKey)?;
        }
    }
    Ok(Public { alg, fields })
}

/// Issue an OpenSSH v01 certificate, verifying it against the CA before returning.
///
/// # Errors
/// Rejects invalid keys, widening principals, malformed policy, forbidden algorithms,
/// oversized outputs, timestamp overflow, and any failed self-verification.
#[allow(clippy::too_many_lines)]
pub fn sign_ssh_certificate(
    ca_key_pkcs8: &[u8],
    ca_alg: CaAlgorithm,
    role: &SshRolePolicy,
    req: &SshSignRequest,
    serial: u64,
    now: u64,
    fips_mode: bool,
) -> Result<SignedSshCert, PkiError> {
    let subject = parse_public(&req.public_key)?;
    role.validate()?;
    crate::crypto::check_algorithm(subject.alg, fips_mode)?;
    if !principals_valid(&req.principals)
        || req.ttl_secs == 0
        || req
            .principals
            .iter()
            .any(|p| !role.allowed_principals.contains(p))
    {
        return Err(PkiError::PolicyDenied);
    }
    let key = Key::load(ca_key_pkcs8, fips_mode)?;
    if key.alg() != ca_alg {
        return Err(PkiError::InvalidKey);
    }
    let ca_wire = public_wire(&key)?;
    let mut out = Vec::new();
    let cert_alg = match subject.alg {
        CaAlgorithm::Ed25519 => ssh_cert::SSH_ED25519_CERT_V01,
        CaAlgorithm::EcP256 => ssh_cert::SSH_ECDSA_SHA2_NISTP256_CERT_V01,
    };
    string(&mut out, cert_alg.as_bytes())?;
    let mut nonce = [0_u8; 32];
    getrandom::fill(&mut nonce).map_err(|_| PkiError::Crypto)?;
    string(&mut out, &nonce)?;
    out.extend_from_slice(&subject.fields);
    out.extend_from_slice(&serial.to_be_bytes());
    out.extend_from_slice(
        &(match role.cert_type {
            SshCertType::User => 1_u32,
            SshCertType::Host => 2,
        })
        .to_be_bytes(),
    );
    string(&mut out, format!("vaelguard-{serial}").as_bytes())?;
    let mut principals = Vec::new();
    for p in &req.principals {
        string(&mut principals, p.as_bytes())?;
    }
    string(&mut out, &principals)?;
    out.extend_from_slice(&now.to_be_bytes());
    let end = now
        .checked_add(req.ttl_secs.min(role.ttl_secs))
        .ok_or(PkiError::InvalidInput)?;
    out.extend_from_slice(&end.to_be_bytes());
    let mut critical = Vec::new();
    for (name, value) in [
        ("force-command", &role.force_command),
        ("source-address", &role.source_address),
    ] {
        if let Some(value) = value {
            string(&mut critical, name.as_bytes())?;
            let mut nested = Vec::new();
            string(&mut nested, value.as_bytes())?;
            string(&mut critical, &nested)?;
        }
    }
    string(&mut out, &critical)?;
    let mut extensions = Vec::new();
    let mut sorted = role.allowed_extensions.clone();
    sorted.sort();
    for ext in sorted {
        string(&mut extensions, ext.as_bytes())?;
        string(&mut extensions, b"")?;
    }
    string(&mut out, &extensions)?;
    string(&mut out, b"")?;
    string(&mut out, &ca_wire)?;
    let mut sig = Vec::new();
    string(&mut sig, alg_name(ca_alg).as_bytes())?;
    string(&mut sig, &key.ssh_signature(&out)?)?;
    string(&mut out, &sig)?;
    if out.len() > MAX_SSH {
        return Err(PkiError::Oversized);
    }
    let parsed = ssh_cert::parse_certificate(&out).map_err(|_| PkiError::InvalidCertificate)?;
    if parsed.force_command() != role.force_command.as_deref().map(str::as_bytes)
        || parsed.source_address() != role.source_address.as_deref().map(str::as_bytes)
    {
        return Err(PkiError::InvalidCertificate);
    }
    for principal in &req.principals {
        let policy =
            VerificationPolicy::new(&ca_wire, role.cert_type.verified_type(), principal, now)
                .allow_force_command_for_caller_enforcement(role.force_command.is_some());
        let policy = if let Some(source_address) = &role.source_address {
            let address = source_address
                .split(',')
                .next()
                .and_then(|cidr| cidr.split('/').next())
                .and_then(|ip| ip.parse().ok())
                .ok_or(PkiError::PolicyDenied)?;
            policy.client_ip(address)
        } else {
            policy
        };
        ssh_cert::verify_certificate_with_policy(&out, &policy)
            .map_err(|_| PkiError::InvalidSignature)?;
    }
    Ok(SignedSshCert { blob: out })
}

/// Build an OpenSSH KRL v1 with CA-scoped serial-list revocations.
///
/// Uses the actual OpenSSH magic `SSHKRL\n\0`, not the textual abbreviation `KRL`.
///
/// # Errors
/// Rejects invalid CA public keys, duplicate serials, and output over 1 MiB.
pub fn build_ssh_krl(
    krl_version: u64,
    generated_date: u64,
    ca_public_key_wire: &[u8],
    revoked_serials: &[u64],
) -> Result<Vec<u8>, PkiError> {
    parse_public(ca_public_key_wire)?;
    if ca_public_key_wire.first() != Some(&0) {
        return Err(PkiError::InvalidInput);
    }
    if revoked_serials.len() > 120_000 {
        return Err(PkiError::Oversized);
    }
    let serials: std::collections::BTreeSet<_> = revoked_serials.iter().copied().collect();
    if serials.len() != revoked_serials.len() {
        return Err(PkiError::InvalidInput);
    }
    let mut out = b"SSHKRL\n\0".to_vec();
    out.extend_from_slice(&1_u32.to_be_bytes());
    out.extend_from_slice(&krl_version.to_be_bytes());
    out.extend_from_slice(&generated_date.to_be_bytes());
    out.extend_from_slice(&0_u64.to_be_bytes());
    string(&mut out, b"")?;
    string(&mut out, b"")?;
    let mut section = Vec::new();
    string(&mut section, ca_public_key_wire)?;
    string(&mut section, b"")?;
    section.push(0x20); // KRL_SECTION_CERT_SERIAL_LIST
    let mut list = Vec::with_capacity(serials.len() * 8);
    for serial in serials {
        list.extend_from_slice(&serial.to_be_bytes());
    }
    string(&mut section, &list)?;
    out.push(1); // KRL_SECTION_CERTIFICATES
    string(&mut out, &section)?;
    if out.len() > 1_048_576 {
        return Err(PkiError::Oversized);
    }
    Ok(out)
}

pub(crate) fn string(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), PkiError> {
    let len = u32::try_from(bytes.len()).map_err(|_| PkiError::Oversized)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn read_string<'a>(remaining: &mut &'a [u8]) -> Result<&'a [u8], PkiError> {
    let header: [u8; 4] = remaining
        .get(..4)
        .ok_or(PkiError::InvalidInput)?
        .try_into()
        .map_err(|_| PkiError::InvalidInput)?;
    let n = usize::try_from(u32::from_be_bytes(header)).map_err(|_| PkiError::Oversized)?;
    let end = 4_usize.checked_add(n).ok_or(PkiError::Oversized)?;
    let value = remaining.get(4..end).ok_or(PkiError::InvalidInput)?;
    *remaining = remaining.get(end..).ok_or(PkiError::InvalidInput)?;
    Ok(value)
}

fn text_valid(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}
fn duplicates(values: &[String]) -> bool {
    values
        .iter()
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        != values.len()
}
fn principals_valid(values: &[String]) -> bool {
    !values.is_empty()
        && values.len() <= 64
        && !duplicates(values)
        && values
            .iter()
            .all(|s| text_valid(s, 256) && !s.chars().any(char::is_whitespace))
}
fn source_valid(s: &str) -> bool {
    if !text_valid(s, 256) {
        return false;
    }
    s.split(',').all(|net| {
        let (addr, prefix) = net
            .split_once('/')
            .map_or((net, None), |(a, p)| (a, Some(p)));
        let Ok(ip) = addr.parse::<std::net::IpAddr>() else {
            return false;
        };
        prefix.is_none_or(|p| {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            let Ok(n) = p.parse::<u8>() else {
                return false;
            };
            n <= if ip.is_ipv4() { 32 } else { 128 } && cidr_has_zero_host_bits(ip, n)
        })
    })
}

fn cidr_has_zero_host_bits(ip: std::net::IpAddr, prefix: u8) -> bool {
    match ip {
        std::net::IpAddr::V4(addr) => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            u32::from(addr) & !mask == 0
        }
        std::net::IpAddr::V6(addr) => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            u128::from(addr) & !mask == 0
        }
    }
}
