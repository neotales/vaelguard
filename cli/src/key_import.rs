//! Parsers for certificate (`PEM` / `DER` / `OpenSSH`) and key (`SSH` / `generic`) imports.
//!
//! Mark 2 removed the Mark 1 `CertificatePayloadDto` / `KeyPayloadDto` wire types;
//! imports now produce the parsed components needed to build the top-level
//! [`CreateCertDto`] / [`CreateKeyDto`] requests accepted by both the local
//! singleton client and the remote `/api/v1` client.

use std::fmt;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::SigningKey;
use vaelguard_client::KeyOrCertExportFormat;
use vaelguard_core::api::{Base64Bytes, CreateCertDto, CreateKeyDto, WireSecretBytes};
use vaelguard_core::{
    CertEncoding, KeyBytes, KeyKind, KeyUsage, KeyVisibility, SecretBytes, SshKeyAlg,
    SshPrivateKey, format_rfc3339_micros,
};
use zeroize::Zeroizing;

use crate::error::CliError;
use crate::fs_safe::read_bounded_regular_file;

/// Maximum certificate file size accepted by `cert import` (`2 MiB`, covers leaf + up to 16 chain certs).
pub const MAX_CERT_FILE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum key / public-key file size accepted by `key import` (`1 MiB`).
pub const MAX_KEY_FILE_BYTES: usize = 1024 * 1024;

/// Parse `--encoding` value for `cert import`.
///
/// # Errors
/// Returns [`CliError::InvalidArgs`] if `raw` is not a recognized certificate encoding.
pub fn parse_cert_encoding(raw: &str) -> Result<CertEncoding, CliError> {
    match raw.to_ascii_lowercase().as_str() {
        "pem" | "x509_pem" => Ok(CertEncoding::Pem),
        "der" | "x509_der" => Ok(CertEncoding::Der),
        "openssh_cert" | "openssh" => Ok(CertEncoding::OpensshCert),
        _ => Err(CliError::InvalidArgs(format!(
            "unsupported certificate encoding '{raw}'; expected pem, x509_pem, der, or openssh_cert"
        ))),
    }
}

/// Parse `--usage` value for `key import`.
///
/// # Errors
/// Returns [`CliError::InvalidArgs`] if `raw` is not a recognized key usage.
pub fn parse_key_usage(raw: &str) -> Result<KeyUsage, CliError> {
    match raw.to_ascii_lowercase().as_str() {
        "ssh" | "ssh_auth" => Ok(KeyUsage::Ssh),
        "tls" | "tls_private" => Ok(KeyUsage::Tls),
        "signing" => Ok(KeyUsage::Signing),
        "generic" | "symmetric" => Ok(KeyUsage::Symmetric),
        "age" => Ok(KeyUsage::Age),
        "pgp" => Ok(KeyUsage::Pgp),
        _ => Err(CliError::InvalidArgs(format!(
            "unsupported key usage '{raw}'; expected ssh_auth, tls_private, signing, generic, age, or pgp"
        ))),
    }
}

/// Parse `--visibility` value for `key import`.
///
/// # Errors
/// Returns [`CliError::InvalidArgs`] if `raw` is not `public` or `private`.
pub fn parse_key_visibility(raw: &str) -> Result<KeyVisibility, CliError> {
    match raw.to_ascii_lowercase().as_str() {
        "public" => Ok(KeyVisibility::Public),
        "private" => Ok(KeyVisibility::Private),
        _ => Err(CliError::InvalidArgs(format!(
            "unsupported key visibility '{raw}'; expected public or private"
        ))),
    }
}

/// Parse `--key-kind` value for `key generate` / `key import`.
///
/// # Errors
/// Returns [`CliError::InvalidArgs`] if `raw` is not a supported [`KeyKind`].
pub fn parse_key_kind(raw: &str) -> Result<KeyKind, CliError> {
    match raw.to_ascii_lowercase().as_str() {
        "rsa-2048" | "rsa_2048" | "rsa2048" => Ok(KeyKind::Rsa2048),
        "rsa-3072" | "rsa_3072" | "rsa3072" => Ok(KeyKind::Rsa3072),
        "rsa-4096" | "rsa_4096" | "rsa4096" => Ok(KeyKind::Rsa4096),
        "ec-p256" | "ec_p256" | "p256" | "nistp256" => Ok(KeyKind::EcP256),
        "ec-p384" | "ec_p384" | "p384" | "nistp384" => Ok(KeyKind::EcP384),
        "ec-p521" | "ec_p521" | "p521" | "nistp521" => Ok(KeyKind::EcP521),
        "ed25519" => Ok(KeyKind::Ed25519),
        "x25519" => Ok(KeyKind::X25519),
        "symmetric-128" | "symmetric_128" | "sym128" | "aes128" => Ok(KeyKind::Symmetric128),
        "symmetric-192" | "symmetric_192" | "sym192" | "aes192" => Ok(KeyKind::Symmetric192),
        "symmetric-256" | "symmetric_256" | "sym256" | "aes256" => Ok(KeyKind::Symmetric256),
        _ => Err(CliError::InvalidArgs(format!(
            "unsupported key kind '{raw}'; expected rsa-2048, rsa-3072, rsa-4096, ec-p256, ec-p384, ec-p521, ed25519, x25519, symmetric-128, symmetric-192, or symmetric-256"
        ))),
    }
}

/// Parse `--format` value for `key export`.
///
/// # Errors
/// Returns [`CliError::InvalidArgs`] if `raw` is not a recognized key export format.
pub fn parse_key_export_format(raw: &str) -> Result<KeyOrCertExportFormat, CliError> {
    match raw.to_ascii_lowercase().as_str() {
        "pkcs8-encrypted-pem" | "pkcs8_encrypted_pem" | "pkcs8-enc" => {
            Ok(KeyOrCertExportFormat::Pkcs8EncryptedPem)
        }
        "pkcs8-plain-pem" | "pkcs8_plain_pem" | "pkcs8" | "pem" => {
            Ok(KeyOrCertExportFormat::Pkcs8PlainPem)
        }
        "openssh-encrypted-pem" | "openssh_encrypted_pem" | "openssh-enc" => {
            Ok(KeyOrCertExportFormat::OpenSshEncryptedPem)
        }
        "openssh-plain-pem" | "openssh_plain_pem" | "openssh" => {
            Ok(KeyOrCertExportFormat::OpenSshPlainPem)
        }
        "openssh-public" | "openssh_public" | "openssh-pub" | "pub" => {
            Ok(KeyOrCertExportFormat::OpenSshPublicLine)
        }
        "spki-public" | "spki_public" | "spki" => Ok(KeyOrCertExportFormat::SpkiPublicPem),
        "age-identity" | "age_identity" => Ok(KeyOrCertExportFormat::AgeIdentity),
        "age-recipient" | "age_recipient" => Ok(KeyOrCertExportFormat::AgeRecipient),
        _ => Err(CliError::InvalidArgs(format!(
            "unsupported key export format '{raw}'; expected pkcs8-encrypted-pem, pkcs8-plain-pem, openssh-encrypted-pem, openssh-plain-pem, openssh-public, spki-public, age-identity, or age-recipient"
        ))),
    }
}

/// Parse `--format` value for `cert export`.
///
/// # Errors
/// Returns [`CliError::InvalidArgs`] if `raw` is not a recognized certificate export format.
pub fn parse_cert_export_format(raw: &str) -> Result<KeyOrCertExportFormat, CliError> {
    match raw.to_ascii_lowercase().as_str() {
        "cert-pem" | "cert_pem" | "pem" => Ok(KeyOrCertExportFormat::CertPem),
        "cert-der" | "cert_der" | "der" => Ok(KeyOrCertExportFormat::CertDer),
        "openssh-cert" | "openssh_cert" | "openssh" => Ok(KeyOrCertExportFormat::OpenSshCertLine),
        "pfx" | "p12" | "pkcs12" | "pkcs12-pfx" | "pkcs12_pfx" => {
            Ok(KeyOrCertExportFormat::Pkcs12Pfx)
        }
        _ => Err(CliError::InvalidArgs(format!(
            "unsupported certificate export format '{raw}'; expected pem, der, openssh-cert, or pfx"
        ))),
    }
}

/// Infer default key export format from destination extension and passphrase presence.
#[must_use]
pub fn infer_key_export_format(
    dest: &Path,
    has_passphrase: bool,
    key_usage: Option<KeyUsage>,
) -> KeyOrCertExportFormat {
    let ext = dest
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("pub") => {
            if key_usage == Some(KeyUsage::Age) {
                KeyOrCertExportFormat::AgeRecipient
            } else if key_usage == Some(KeyUsage::Ssh) {
                KeyOrCertExportFormat::OpenSshPublicLine
            } else {
                KeyOrCertExportFormat::SpkiPublicPem
            }
        }
        Some("age") => KeyOrCertExportFormat::AgeIdentity,
        _ => {
            if key_usage == Some(KeyUsage::Age) {
                KeyOrCertExportFormat::AgeIdentity
            } else if key_usage == Some(KeyUsage::Ssh) {
                if has_passphrase {
                    KeyOrCertExportFormat::OpenSshEncryptedPem
                } else {
                    KeyOrCertExportFormat::OpenSshPlainPem
                }
            } else if has_passphrase {
                KeyOrCertExportFormat::Pkcs8EncryptedPem
            } else {
                KeyOrCertExportFormat::Pkcs8PlainPem
            }
        }
    }
}

/// Infer default certificate export format from destination extension.
#[must_use]
pub fn infer_cert_export_format(dest: &Path) -> KeyOrCertExportFormat {
    let ext = dest
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("pfx" | "p12") => KeyOrCertExportFormat::Pkcs12Pfx,
        Some("der" | "cer") => KeyOrCertExportFormat::CertDer,
        Some("pub") => KeyOrCertExportFormat::OpenSshCertLine,
        _ => KeyOrCertExportFormat::CertPem,
    }
}

/// Parsed certificate components ready to be assembled into a [`CreateCertDto`].
#[derive(Clone)]
pub struct ParsedCertificate {
    /// Certificate encoding (`pem`, `der`, or `openssh_cert`).
    pub encoding: CertEncoding,
    /// Leaf certificate bytes in the stored encoding.
    pub leaf: Vec<u8>,
    /// Chain certificate entries in the stored encoding.
    pub chain: Vec<Vec<u8>>,
    /// Lowercase SHA-256 hex fingerprint of the leaf.
    pub fingerprint: String,
    /// Certificate subject DN (or OpenSSH key ID).
    pub subject: String,
    /// Certificate issuer DN (or OpenSSH CA key fingerprint).
    pub issuer: String,
    /// Certificate serial in lowercase hex.
    pub serial: String,
    /// Validity start (RFC3339).
    pub not_before: String,
    /// Validity end (RFC3339).
    pub not_after: String,
}

impl ParsedCertificate {
    /// Assemble a [`CreateCertDto`] with `name` as the per-vault cert label.
    #[must_use]
    pub fn into_create_dto(self, name: String) -> CreateCertDto {
        CreateCertDto {
            id: None,
            name,
            description: None,
            encoding: self.encoding,
            fingerprint: Some(self.fingerprint),
            subject: self.subject,
            issuer: self.issuer,
            serial: self.serial,
            not_before: self.not_before,
            not_after: self.not_after,
            key_id: None,
            leaf: Some(Base64Bytes(self.leaf)),
            chain: self.chain.into_iter().map(Base64Bytes).collect(),
            cert_cipher: None,
            seal_id: None,
            key_id_dek: None,
            outer_key_id: None,
            disabled: false,
            expires_at: None,
        }
    }
}

/// Load a certificate file, splitting PEM chains if present and decoding text-line
/// OpenSSH certificates into SSH wire bytes, with metadata parsed from the leaf.
///
/// # Errors
/// Returns [`CliError`] if the file is missing/oversized/symlinked or fails certificate parsing.
pub fn load_certificate(
    file: &Path,
    encoding_opt: Option<CertEncoding>,
) -> Result<ParsedCertificate, CliError> {
    let raw = read_bounded_regular_file(file, MAX_CERT_FILE_BYTES, "certificate file")?;
    if raw.is_empty() {
        return Err(CliError::InvalidArgs(
            "certificate file is empty".to_owned(),
        ));
    }

    let encoding = encoding_opt.unwrap_or_else(|| detect_cert_encoding(&raw));
    let (leaf, chain) = match encoding {
        CertEncoding::Pem => {
            let text = std::str::from_utf8(&raw).map_err(|_| {
                CliError::InvalidArgs("PEM certificate file must be valid UTF-8".to_owned())
            })?;
            let blocks = split_pem_cert_blocks(text)?;
            let mut iter = blocks.into_iter();
            let leaf = iter.next().ok_or_else(|| {
                CliError::InvalidArgs("no CERTIFICATE PEM block found in file".to_owned())
            })?;
            (leaf, iter.collect::<Vec<Vec<u8>>>())
        }
        CertEncoding::Der => (raw.to_vec(), Vec::new()),
        CertEncoding::OpensshCert => (decode_openssh_cert_bytes(&raw)?, Vec::new()),
    };

    let meta = vaelguard_seal::parse_cert_metadata(&raw, Some(encoding))?;
    Ok(ParsedCertificate {
        encoding,
        leaf,
        chain,
        fingerprint: meta.fingerprint,
        subject: meta.subject,
        issuer: meta.issuer,
        serial: meta.serial,
        not_before: format_rfc3339_micros(meta.not_before)?,
        not_after: format_rfc3339_micros(meta.not_after)?,
    })
}

/// Infer certificate encoding (`PEM`, `OpenSSH`, or `DER`) from raw untrusted bytes.
#[must_use]
pub fn detect_cert_encoding(raw: &[u8]) -> CertEncoding {
    let trimmed = raw.trim_ascii();
    if trimmed.starts_with(b"-----BEGIN CERTIFICATE-----") {
        return CertEncoding::Pem;
    }
    if let Ok(text) = std::str::from_utf8(trimmed)
        && let Some(first_token) = text.split_whitespace().next()
        && first_token.ends_with("-cert-v01@openssh.com")
    {
        return CertEncoding::OpensshCert;
    }
    if raw.len() > 4 {
        let len = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
        if let Some(tag) = 4usize.checked_add(len).and_then(|end| raw.get(4..end))
            && tag.ends_with(b"-cert-v01@openssh.com")
        {
            return CertEncoding::OpensshCert;
        }
    }
    CertEncoding::Der
}

/// Split concatenated `-----BEGIN CERTIFICATE-----` PEM blocks into individual block byte slices.
///
/// # Errors
/// Returns [`CliError::InvalidArgs`] if any `BEGIN CERTIFICATE` block lacks a matching `END`.
pub fn split_pem_cert_blocks(text: &str) -> Result<Vec<Vec<u8>>, CliError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let after_start = &rest[start..];
        let end_rel = after_start.find(END).ok_or_else(|| {
            CliError::InvalidArgs("unterminated PEM CERTIFICATE block".to_owned())
        })?;
        let block_end = end_rel + END.len();
        out.push(after_start.as_bytes()[..block_end].to_vec());
        rest = &after_start[block_end..];
    }
    Ok(out)
}

/// Decode an OpenSSH certificate from either text `<alg>-cert-v01@openssh.com <b64>` format
/// or raw SSH wire bytes.
///
/// # Errors
/// Returns [`CliError::InvalidArgs`] if an OpenSSH text certificate is truncated or has invalid base64.
pub fn decode_openssh_cert_bytes(raw: &[u8]) -> Result<Vec<u8>, CliError> {
    let trimmed = raw.trim_ascii();
    if let Ok(text) = std::str::from_utf8(trimmed) {
        let mut parts = text.split_whitespace();
        if let Some(key_type) = parts.next()
            && key_type.ends_with("-cert-v01@openssh.com")
        {
            let b64_part = parts.next().ok_or_else(|| {
                CliError::InvalidArgs(
                    "truncated OpenSSH certificate: missing base64 payload".to_owned(),
                )
            })?;
            return B64.decode(b64_part).map_err(|_| {
                CliError::InvalidArgs("invalid base64 in OpenSSH certificate".to_owned())
            });
        }
    }
    Ok(raw.to_vec())
}

/// Parsed key components ready to be assembled into a [`CreateKeyDto`].
pub struct ParsedKey {
    /// Key usage classification.
    pub key_usage: KeyUsage,
    /// Public or private visibility.
    pub visibility: KeyVisibility,
    /// Algorithm label.
    pub algorithm: String,
    /// SSH wire public key blob, when known.
    pub public_blob: Option<Vec<u8>>,
    /// Non-secret key comment, when known.
    pub comment: Option<String>,
    /// Private/symmetric key bytes in importable form (`OpenSSH` PEM for SSH keys,
    /// raw file bytes otherwise); held in a zeroizing buffer.
    pub private_key: Option<SecretBytes>,
}

impl fmt::Debug for ParsedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedKey")
            .field("key_usage", &self.key_usage)
            .field("visibility", &self.visibility)
            .field("algorithm", &self.algorithm)
            .field("has_public_blob", &self.public_blob.is_some())
            .field("comment", &self.comment)
            .field("has_private_key", &self.private_key.is_some())
            .finish()
    }
}

impl ParsedKey {
    /// Assemble a [`CreateKeyDto`] with `name` as the per-vault key label.
    #[must_use]
    pub fn into_create_dto(self, name: String) -> CreateKeyDto {
        CreateKeyDto {
            id: None,
            name,
            description: None,
            key_usage: self.key_usage,
            key_kind: None,
            visibility: self.visibility,
            algorithm: self.algorithm,
            fingerprint: None,
            public_blob: self.public_blob.map(Base64Bytes),
            comment: self.comment,
            private_key: self.private_key.map(WireSecretBytes::new),
            private_cipher: None,
            seal_id: None,
            key_id_dek: None,
            outer_key_id: None,
            disabled: false,
            expires_at: None,
        }
    }
}

/// Load a key file (and optional public key file) into [`ParsedKey`] components.
///
/// SSH private keys must be unencrypted `OPENSSH PRIVATE KEY` PEM (validated here
/// and passed through verbatim) or a raw 32-byte Ed25519 seed / NIST P-256 scalar
/// (re-encoded as an unencrypted OpenSSH PEM, since Mark 2 stores unified key
/// material parsed from PEM/DER).
///
/// # Errors
/// Returns [`CliError`] if the file is missing/oversized/symlinked or fails key parsing.
pub fn load_key(
    file: &Path,
    public_file: Option<&Path>,
    usage: KeyUsage,
    visibility: KeyVisibility,
    algorithm: &str,
    comment_override: Option<&str>,
) -> Result<ParsedKey, CliError> {
    if usage != KeyUsage::Ssh {
        let secret = read_secret_file(file)?;
        if secret.is_empty() {
            return Err(CliError::InvalidArgs("key file is empty".to_owned()));
        }
        return Ok(ParsedKey {
            key_usage: usage,
            visibility,
            algorithm: algorithm.to_owned(),
            public_blob: None,
            comment: comment_override.map(str::to_owned),
            private_key: Some(secret),
        });
    }

    let alg = parse_ssh_alg(algorithm)?;
    match visibility {
        KeyVisibility::Public => {
            let pub_source = public_file.unwrap_or(file);
            let (pub_blob, file_comment) = load_openssh_public_blob(pub_source)?;
            let comment = comment_override.unwrap_or(&file_comment).to_owned();
            Ok(ParsedKey {
                key_usage: KeyUsage::Ssh,
                visibility: KeyVisibility::Public,
                algorithm: ssh_alg_name(alg).to_owned(),
                public_blob: Some(pub_blob),
                comment: Some(comment),
                private_key: None,
            })
        }
        KeyVisibility::Private => {
            let secret = read_secret_file(file)?;
            if secret.is_empty() {
                return Err(CliError::InvalidArgs("key file is empty".to_owned()));
            }
            load_ssh_private_key(&secret, public_file, alg, comment_override)
        }
    }
}

fn load_ssh_private_key(
    secret: &SecretBytes,
    public_file: Option<&Path>,
    alg: SshKeyAlg,
    comment_override: Option<&str>,
) -> Result<ParsedKey, CliError> {
    let trimmed = secret.expose().trim_ascii();
    if trimmed.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----") {
        let (parsed_alg, pub_blob, file_comment, _) = parse_openssh_private_key(trimmed)?;
        if parsed_alg != alg {
            return Err(CliError::InvalidArgs(
                "SSH private key algorithm does not match --algorithm".to_owned(),
            ));
        }
        let final_pub = if let Some(pub_path) = public_file {
            load_openssh_public_blob(pub_path)?.0
        } else {
            pub_blob
        };
        let comment = comment_override.unwrap_or(&file_comment).to_owned();
        return Ok(ParsedKey {
            key_usage: KeyUsage::Ssh,
            visibility: KeyVisibility::Private,
            algorithm: ssh_unified_algorithm_name(alg).to_owned(),
            public_blob: Some(final_pub),
            comment: Some(comment),
            private_key: Some(SecretBytes::from_slice(trimmed)),
        });
    }

    if alg == SshKeyAlg::Ed25519 && secret.len() == 32 {
        let seed_key = KeyBytes::from_slice(secret.expose())
            .ok_or_else(|| CliError::InvalidArgs("invalid Ed25519 seed".to_owned()))?;
        let (pub_blob, file_comment) = if let Some(pub_path) = public_file {
            load_openssh_public_blob(pub_path)?
        } else {
            (
                ed25519_pub_blob_from_seed(&seed_key),
                comment_override.unwrap_or("").to_owned(),
            )
        };
        let comment = comment_override.unwrap_or(&file_comment).to_owned();
        let pem = encode_openssh_ed25519_pem(&seed_key, &pub_blob, &comment)?;
        return Ok(ParsedKey {
            key_usage: KeyUsage::Ssh,
            visibility: KeyVisibility::Private,
            algorithm: ssh_unified_algorithm_name(alg).to_owned(),
            public_blob: Some(pub_blob),
            comment: Some(comment),
            private_key: Some(SecretBytes::from_zeroizing(pem)),
        });
    }

    if alg == SshKeyAlg::EcdsaNistP256 && secret.len() == 32 {
        let pub_path = public_file.ok_or_else(|| {
            CliError::InvalidArgs(
                "--public-file is required when importing raw NIST P-256 scalar".to_owned(),
            )
        })?;
        let (pub_blob, file_comment) = load_openssh_public_blob(pub_path)?;
        let scalar_key = KeyBytes::from_slice(secret.expose())
            .ok_or_else(|| CliError::InvalidArgs("invalid P-256 scalar".to_owned()))?;
        let comment = comment_override.unwrap_or(&file_comment).to_owned();
        let pem = encode_openssh_p256_pem(&scalar_key, &pub_blob, &comment)?;
        return Ok(ParsedKey {
            key_usage: KeyUsage::Ssh,
            visibility: KeyVisibility::Private,
            algorithm: ssh_unified_algorithm_name(alg).to_owned(),
            public_blob: Some(pub_blob),
            comment: Some(comment),
            private_key: Some(SecretBytes::from_zeroizing(pem)),
        });
    }

    Err(CliError::InvalidArgs(
        "SSH private key must be an unencrypted OPENSSH PRIVATE KEY PEM or 32-byte raw ed25519/nistp256 key"
            .to_owned(),
    ))
}

fn read_secret_file(path: &Path) -> Result<SecretBytes, CliError> {
    let raw = read_bounded_regular_file(path, MAX_KEY_FILE_BYTES, "key file")?;
    Ok(SecretBytes::from_zeroizing(raw))
}

fn parse_ssh_alg(raw: &str) -> Result<SshKeyAlg, CliError> {
    match raw.to_ascii_lowercase().as_str() {
        "ssh-ed25519" | "ed25519" => Ok(SshKeyAlg::Ed25519),
        "ecdsa-sha2-nistp256" | "nistp256" | "ecdsa-nistp256" => Ok(SshKeyAlg::EcdsaNistP256),
        "ssh-rsa" | "rsa" => Ok(SshKeyAlg::Rsa),
        _ => Err(CliError::InvalidArgs(format!(
            "unsupported SSH algorithm '{raw}'; expected ssh-ed25519, ecdsa-sha2-nistp256, or ssh-rsa"
        ))),
    }
}

/// Decode `OPENSSH PRIVATE KEY` PEM armor leniently (any line length).
fn decode_openssh_pem_armor(pem_bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let err = || CliError::InvalidArgs("invalid OPENSSH PRIVATE KEY PEM".to_owned());
    let text = std::str::from_utf8(pem_bytes).map_err(|_| err())?;
    let trimmed = text.trim();
    let rest = trimmed
        .strip_prefix("-----BEGIN OPENSSH PRIVATE KEY-----")
        .ok_or_else(err)?;
    let body = rest
        .strip_suffix("-----END OPENSSH PRIVATE KEY-----")
        .ok_or_else(err)?;
    // The compact base64 body is an encoding of private key material:
    // keep it in a pre-sized zeroizing buffer (exact `body` capacity, so
    // stripping whitespace can never reallocate an unzeroized copy).
    let mut compact = Zeroizing::new(String::with_capacity(body.len()));
    for c in body.chars() {
        if !c.is_whitespace() {
            compact.push(c);
        }
    }
    if compact.is_empty() {
        return Err(err());
    }
    // Decode into a pre-sized zeroizing buffer sized by the base64
    // length estimate (no reallocating bare `Vec<u8>` intermediate).
    let estimated = (compact.len() / 4) * 3 + 3;
    let mut decoded = Zeroizing::new(vec![0u8; estimated]);
    let written = B64
        .decode_slice(compact.as_bytes(), &mut decoded)
        .map_err(|_| err())?;
    decoded.truncate(written);
    Ok(decoded)
}

/// Canonical `KeyBody.algorithm` for a private SSH import.
///
/// Mark 2 stores private SSH keys as Unified bodies, whose VGPM2 validation
/// requires `algorithm == key_kind.as_str()` (`ed25519`, `ec-p256`, ...),
/// not the OpenSSH wire name (`ssh-ed25519`, `ecdsa-sha2-nistp256`).
/// RSA sizes cannot be derived from the wire name alone; keep `ssh-rsa`
/// (the client Unified path refuses it with a clear codec error).
const fn ssh_unified_algorithm_name(alg: SshKeyAlg) -> &'static str {
    match alg {
        SshKeyAlg::Ed25519 => "ed25519",
        SshKeyAlg::EcdsaNistP256 => "ec-p256",
        SshKeyAlg::Rsa => "ssh-rsa",
    }
}

const fn ssh_alg_name(alg: SshKeyAlg) -> &'static str {
    match alg {
        SshKeyAlg::Ed25519 => "ssh-ed25519",
        SshKeyAlg::EcdsaNistP256 => "ecdsa-sha2-nistp256",
        SshKeyAlg::Rsa => "ssh-rsa",
    }
}

fn ssh_string(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), CliError> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| CliError::InvalidArgs("SSH string exceeds bound".to_owned()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn openssh_pem_wrap(der: &[u8]) -> Zeroizing<Vec<u8>> {
    const HEADER: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\n";
    const FOOTER: &str = "-----END OPENSSH PRIVATE KEY-----\n";
    // Base64 of the DER (private key material) goes into a pre-sized
    // zeroizing string at its exact encoded length — never a bare,
    // reallocating `String` intermediate.
    let mut encoded = Zeroizing::new(String::with_capacity(der.len().div_ceil(3) * 4));
    B64.encode_string(der, &mut encoded);
    let newline_count = encoded.len().div_ceil(70);
    let mut out = Zeroizing::new(String::with_capacity(
        HEADER.len() + encoded.len() + newline_count + FOOTER.len(),
    ));
    out.push_str(HEADER);
    let mut idx = 0;
    while idx < encoded.len() {
        let end = (idx + 70).min(encoded.len());
        out.push_str(&encoded[idx..end]);
        out.push('\n');
        idx = end;
    }
    out.push_str(FOOTER);
    let inner = std::mem::take(&mut *out);
    Zeroizing::new(inner.into_bytes())
}

fn encode_openssh_ed25519_pem(
    seed: &KeyBytes,
    pub_blob: &[u8],
    comment: &str,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let vk = SigningKey::from_bytes(seed.expose()).verifying_key();
    let mut priv_key = Zeroizing::new(Vec::with_capacity(64));
    priv_key.extend_from_slice(seed.expose());
    priv_key.extend_from_slice(vk.as_bytes());
    // `section` embeds the private key: pre-size the zeroizing buffer to
    // its exact upper bound (checkints + alg + pubkey + privkey + comment
    // + padding) so it never reallocates.
    let mut section = Zeroizing::new(Vec::with_capacity(
        8 + (4 + b"ssh-ed25519".len()) + (4 + 32) + (4 + 64) + (4 + comment.len()) + 8,
    ));
    let mut check = Zeroizing::new([0u8; 4]);
    let _ = getrandom::fill(&mut *check);
    section.extend_from_slice(&*check);
    section.extend_from_slice(&*check);
    ssh_string(&mut section, b"ssh-ed25519")?;
    ssh_string(&mut section, vk.as_bytes())?;
    ssh_string(&mut section, &priv_key)?;
    ssh_string(&mut section, comment.as_bytes())?;
    finish_openssh_section(&mut section);
    openssh_wire_pem(pub_blob, &section)
}

fn encode_openssh_p256_pem(
    scalar: &KeyBytes,
    pub_blob: &[u8],
    comment: &str,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    // Extract the uncompressed point Q from the ecdsa-sha2-nistp256 wire blob.
    let mut reader = WireReader::new(pub_blob);
    let _alg = reader.read_str()?;
    let _curve = reader.read_str()?;
    let point = reader.read_bytes()?.to_vec();
    if point.len() != 65 || point.first() != Some(&0x04) {
        return Err(CliError::InvalidArgs(
            "invalid NIST P-256 public point in public key file".to_owned(),
        ));
    }
    let d = strip_leading_zero_bytes(scalar.expose());
    let mut mpint = Zeroizing::new(Vec::with_capacity(d.len() + 1));
    if d.first().is_some_and(|b| b & 0x80 != 0) {
        mpint.push(0);
    }
    mpint.extend_from_slice(d);

    // Pre-sized zeroizing `section` (embeds the scalar in `mpint`):
    // checkints + alg + curve + point + mpint + comment + padding.
    let mut section = Zeroizing::new(Vec::with_capacity(
        8 + (4 + b"ecdsa-sha2-nistp256".len())
            + (4 + b"nistp256".len())
            + (4 + point.len())
            + (4 + mpint.len())
            + (4 + comment.len())
            + 8,
    ));
    let mut check = Zeroizing::new([0u8; 4]);
    let _ = getrandom::fill(&mut *check);
    section.extend_from_slice(&*check);
    section.extend_from_slice(&*check);
    ssh_string(&mut section, b"ecdsa-sha2-nistp256")?;
    ssh_string(&mut section, b"nistp256")?;
    ssh_string(&mut section, &point)?;
    ssh_string(&mut section, &mpint)?;
    ssh_string(&mut section, comment.as_bytes())?;
    finish_openssh_section(&mut section);
    openssh_wire_pem(pub_blob, &section)
}

fn finish_openssh_section(section: &mut Vec<u8>) {
    let mut pad = 1u8;
    while !section.len().is_multiple_of(8) {
        section.push(pad);
        pad = pad.wrapping_add(1);
    }
}

fn openssh_wire_pem(pub_blob: &[u8], priv_section: &[u8]) -> Result<Zeroizing<Vec<u8>>, CliError> {
    // `wire` embeds the private section: pre-size the zeroizing buffer
    // exactly (magic + cipher/kdf/kdf_options strings + key count +
    // public blob string + private section string).
    let mut wire = Zeroizing::new(Vec::with_capacity(
        b"openssh-key-v1\0".len()
            + (4 + 4)
            + (4 + 4)
            + 4
            + 4
            + (4 + pub_blob.len())
            + (4 + priv_section.len()),
    ));
    wire.extend_from_slice(b"openssh-key-v1\0");
    ssh_string(&mut wire, b"none")?;
    ssh_string(&mut wire, b"none")?;
    ssh_string(&mut wire, b"")?;
    wire.extend_from_slice(&1u32.to_be_bytes());
    ssh_string(&mut wire, pub_blob)?;
    ssh_string(&mut wire, priv_section)?;
    Ok(openssh_pem_wrap(&wire))
}

fn ed25519_pub_blob_from_seed(seed: &KeyBytes) -> Vec<u8> {
    let vk = SigningKey::from_bytes(seed.expose()).verifying_key();
    let tag = b"ssh-ed25519";
    let tag_len = u32::try_from(tag.len()).expect("static tag fits u32");
    let mut out = Vec::with_capacity(4 + tag.len() + 4 + 32);
    out.extend_from_slice(&tag_len.to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(&32u32.to_be_bytes());
    out.extend_from_slice(vk.as_bytes());
    out
}

fn load_openssh_public_blob(path: &Path) -> Result<(Vec<u8>, String), CliError> {
    let raw = read_bounded_regular_file(path, MAX_KEY_FILE_BYTES, "public key file")?;
    if raw.is_empty() {
        return Err(CliError::InvalidArgs("public key file is empty".to_owned()));
    }
    parse_openssh_public_blob(&raw)
}

/// Parse an OpenSSH public key line (`<key_type> <base64> [comment]`) or raw wire blob.
///
/// # Errors
/// Returns [`CliError::InvalidArgs`] if an OpenSSH text public key has invalid base64.
pub fn parse_openssh_public_blob(raw: &[u8]) -> Result<(Vec<u8>, String), CliError> {
    let trimmed = raw.trim_ascii();
    if let Ok(text) = std::str::from_utf8(trimmed) {
        let mut parts = text.splitn(3, char::is_whitespace);
        if let (Some(kind), Some(b64)) = (parts.next(), parts.next())
            && matches!(kind, "ssh-ed25519" | "ecdsa-sha2-nistp256" | "ssh-rsa")
        {
            let blob = B64.decode(b64).map_err(|_| {
                CliError::InvalidArgs("invalid base64 in SSH public key".to_owned())
            })?;
            let comment = parts.next().unwrap_or("").trim().to_owned();
            return Ok((blob, comment));
        }
    }
    Ok((raw.to_vec(), String::new()))
}

struct WireReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], CliError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| CliError::InvalidArgs("truncated SSH key".to_owned()))?;
        if end > self.bytes.len() {
            return Err(CliError::InvalidArgs("truncated SSH key".to_owned()));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u32(&mut self) -> Result<u32, CliError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], CliError> {
        let len = self.read_u32()? as usize;
        self.take(len)
    }

    fn read_str(&mut self) -> Result<&'a str, CliError> {
        let b = self.read_bytes()?;
        std::str::from_utf8(b)
            .map_err(|_| CliError::InvalidArgs("non-UTF-8 string in SSH key".to_owned()))
    }
}

/// Parse an unencrypted `OPENSSH PRIVATE KEY` PEM into `(alg, pub_blob, comment, private_key)`.
///
/// # Errors
/// Returns [`CliError::InvalidArgs`] if the PEM is oversized, encrypted, malformed, or unsupported.
pub fn parse_openssh_private_key(
    pem_bytes: &[u8],
) -> Result<(SshKeyAlg, Vec<u8>, String, SshPrivateKey), CliError> {
    if pem_bytes.len() > MAX_KEY_FILE_BYTES {
        return Err(CliError::InvalidArgs(
            "OPENSSH PRIVATE KEY PEM exceeds 1 MiB limit".to_owned(),
        ));
    }
    // OpenSSH writes PEM armor with 70-character lines, which strict
    // RFC 7468 decoding (64-character lines) rejects. Decode leniently:
    // strip the armor lines and all whitespace, then base64-decode.
    let der = decode_openssh_pem_armor(pem_bytes)?;
    let der: &[u8] = &der;

    let mut r = WireReader::new(der);
    let magic = r.take(15)?;
    if magic != b"openssh-key-v1\0" {
        return Err(CliError::InvalidArgs(
            "invalid openssh-key-v1 magic".to_owned(),
        ));
    }
    let cipher = r.read_str()?;
    let kdf = r.read_str()?;
    let _kdf_opts = r.read_bytes()?;
    if cipher != "none" || kdf != "none" {
        return Err(CliError::InvalidArgs(
            "passphrase-encrypted OpenSSH private keys are not supported for direct import; decrypt first"
                .to_owned(),
        ));
    }
    let num_keys = r.read_u32()?;
    if num_keys != 1 {
        return Err(CliError::InvalidArgs(
            "OpenSSH private key file must contain exactly 1 key".to_owned(),
        ));
    }
    let pub_blob = r.read_bytes()?.to_vec();
    let priv_section = r.read_bytes()?;

    let mut pr = WireReader::new(priv_section);
    let check1 = pr.read_u32()?;
    let check2 = pr.read_u32()?;
    if check1 != check2 {
        return Err(CliError::InvalidArgs(
            "corrupt OpenSSH private key checkints".to_owned(),
        ));
    }
    let (alg, comment, priv_key) = parse_openssh_priv_section(&mut pr)?;
    Ok((alg, pub_blob, comment, priv_key))
}

fn parse_openssh_priv_section(
    pr: &mut WireReader<'_>,
) -> Result<(SshKeyAlg, String, SshPrivateKey), CliError> {
    let key_type = pr.read_str()?;
    match key_type {
        "ssh-ed25519" => {
            let _pk = pr.read_bytes()?;
            let sk = pr.read_bytes()?;
            if sk.len() != 64 {
                return Err(CliError::InvalidArgs(
                    "invalid OpenSSH Ed25519 private key length".to_owned(),
                ));
            }
            let comment = pr.read_str()?.to_owned();
            let seed = KeyBytes::from_slice(&sk[..32])
                .ok_or_else(|| CliError::InvalidArgs("invalid Ed25519 seed".to_owned()))?;
            Ok((SshKeyAlg::Ed25519, comment, SshPrivateKey::Ed25519 { seed }))
        }
        "ecdsa-sha2-nistp256" => {
            let _curve = pr.read_str()?;
            let _q = pr.read_bytes()?;
            let d = pr.read_bytes()?;
            let stripped = strip_leading_zero_bytes(d);
            if stripped.len() > 32 {
                return Err(CliError::InvalidArgs(
                    "invalid OpenSSH P-256 scalar length".to_owned(),
                ));
            }
            let mut scalar = KeyBytes::zeroed();
            let offset = 32 - stripped.len();
            scalar.expose_mut()[offset..].copy_from_slice(stripped);
            let comment = pr.read_str()?.to_owned();
            Ok((
                SshKeyAlg::EcdsaNistP256,
                comment,
                SshPrivateKey::EcdsaNistP256 { scalar },
            ))
        }
        "ssh-rsa" => {
            let _n = pr.read_bytes()?;
            let e = strip_leading_zero_bytes(pr.read_bytes()?);
            let _d = pr.read_bytes()?;
            let _iqmp = pr.read_bytes()?;
            let p = strip_leading_zero_bytes(pr.read_bytes()?);
            let q = strip_leading_zero_bytes(pr.read_bytes()?);
            let comment = pr.read_str()?.to_owned();
            Ok((
                SshKeyAlg::Rsa,
                comment,
                SshPrivateKey::Rsa {
                    e_be: SecretBytes::from_slice(e),
                    p_be: SecretBytes::from_slice(p),
                    q_be: SecretBytes::from_slice(q),
                },
            ))
        }
        _ => Err(CliError::InvalidArgs(format!(
            "unsupported OpenSSH private key type '{key_type}'"
        ))),
    }
}

fn strip_leading_zero_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some((&0, rest)) = bytes.split_first() {
        if rest.is_empty() {
            break;
        }
        bytes = rest;
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::{decode_openssh_cert_bytes, detect_cert_encoding};
    use vaelguard_core::CertEncoding;

    #[test]
    fn truncated_openssh_text_cert_is_rejected() {
        assert!(decode_openssh_cert_bytes(b"ssh-ed25519-cert-v01@openssh.com").is_err());
        assert!(decode_openssh_cert_bytes(b"ssh-ed25519-cert-v01@openssh.com   ").is_err());
    }

    #[test]
    fn detect_cert_encoding_handles_huge_length_prefix_without_overflow() {
        let mut buf = vec![0xFF, 0xFF, 0xFF, 0xFF];
        buf.extend_from_slice(b"ssh-ed25519-cert-v01@openssh.com");
        assert_eq!(detect_cert_encoding(&buf), CertEncoding::Der);
    }
}
