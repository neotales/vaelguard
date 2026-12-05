//! Parsers for certificate (`PEM` / `DER` / `OpenSSH`) and key (`SSH` / `generic`) imports.

use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::SigningKey;
use vaelguard_client::KeyOrCertExportFormat;
use vaelguard_core::api::{
    Base64Bytes, CertificatePayloadDto, KeyFormatDto, KeyPayloadDto, SshKeyAlgDto,
    SshPrivateKeyDto, WireKeyBytes, WireSecretBytes,
};
use vaelguard_core::{
    CertEncoding, KeyBytes, KeyKind, KeyUsage, KeyVisibility, SecretBytes, SecretLinkKind,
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

/// Parse a `SecretLinkKind` CLI string (`cert-key`, `login-ssh-key`, `rotates-with`, `passphrase`, `login-passkey`).
///
/// # Errors
/// Returns [`CliError::InvalidArgs`] if `raw` is not a recognized link kind.
pub fn parse_secret_link_kind(raw: &str) -> Result<SecretLinkKind, CliError> {
    match raw.to_ascii_lowercase().as_str() {
        "cert-key" | "cert_key" => Ok(SecretLinkKind::CertKey),
        "login-ssh-key" | "login_ssh_key" => Ok(SecretLinkKind::LoginSshKey),
        "rotates-with" | "rotates_with" => Ok(SecretLinkKind::RotatesWith),
        "passphrase" => Ok(SecretLinkKind::Passphrase),
        "login-passkey" | "login_passkey" => Ok(SecretLinkKind::LoginPasskey),
        _ => Err(CliError::InvalidArgs(format!(
            "unsupported link kind '{raw}'; expected cert-key, login-ssh-key, rotates-with, passphrase, or login-passkey"
        ))),
    }
}

/// Load a certificate file into a [`CertificatePayloadDto`], splitting PEM chains if present
/// and decoding text-line OpenSSH certificates into SSH wire bytes.
///
/// # Errors
/// Returns [`CliError`] if the file is missing/oversized/symlinked or fails certificate parsing.
pub fn load_certificate_payload(
    file: &Path,
    encoding_opt: Option<CertEncoding>,
) -> Result<CertificatePayloadDto, CliError> {
    let raw = read_bounded_regular_file(file, MAX_CERT_FILE_BYTES, "certificate file")?;
    if raw.is_empty() {
        return Err(CliError::InvalidArgs(
            "certificate file is empty".to_owned(),
        ));
    }

    let encoding = encoding_opt.unwrap_or_else(|| detect_cert_encoding(&raw));
    match encoding {
        CertEncoding::Pem => {
            let text = std::str::from_utf8(&raw).map_err(|_| {
                CliError::InvalidArgs("PEM certificate file must be valid UTF-8".to_owned())
            })?;
            let blocks = split_pem_cert_blocks(text)?;
            let mut iter = blocks.into_iter();
            let leaf = iter.next().ok_or_else(|| {
                CliError::InvalidArgs("no CERTIFICATE PEM block found in file".to_owned())
            })?;
            let chain = iter.map(Base64Bytes).collect();
            Ok(CertificatePayloadDto {
                encoding: CertEncoding::Pem,
                leaf: Base64Bytes(leaf),
                chain,
            })
        }
        CertEncoding::Der => Ok(CertificatePayloadDto {
            encoding: CertEncoding::Der,
            leaf: Base64Bytes(raw.to_vec()),
            chain: Vec::new(),
        }),
        CertEncoding::OpensshCert => {
            let wire = decode_openssh_cert_bytes(&raw)?;
            Ok(CertificatePayloadDto {
                encoding: CertEncoding::OpensshCert,
                leaf: Base64Bytes(wire),
                chain: Vec::new(),
            })
        }
    }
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

/// Load a key file (and optional public key file) into a [`KeyPayloadDto`].
///
/// # Errors
/// Returns [`CliError`] if the file is missing/oversized/symlinked or fails key parsing.
pub fn load_key_payload(
    file: &Path,
    public_file: Option<&Path>,
    usage: KeyUsage,
    visibility: KeyVisibility,
    algorithm: &str,
    comment_override: Option<&str>,
) -> Result<KeyPayloadDto, CliError> {
    if usage != KeyUsage::Ssh {
        let secret = read_secret_file(file)?;
        if secret.is_empty() {
            return Err(CliError::InvalidArgs("key file is empty".to_owned()));
        }
        return Ok(KeyPayloadDto {
            key_usage: usage,
            visibility,
            algorithm: algorithm.to_owned(),
            body: KeyFormatDto::GenericRaw {
                bytes: WireSecretBytes::new(secret),
            },
        });
    }

    let alg = parse_ssh_alg(algorithm)?;
    match visibility {
        KeyVisibility::Public => {
            let pub_source = public_file.unwrap_or(file);
            let (pub_blob, file_comment) = load_openssh_public_blob(pub_source)?;
            let comment = comment_override.unwrap_or(&file_comment).to_owned();
            Ok(KeyPayloadDto {
                key_usage: KeyUsage::Ssh,
                visibility: KeyVisibility::Public,
                algorithm: ssh_alg_name(alg).to_owned(),
                body: KeyFormatDto::SshParsed {
                    alg,
                    pub_blob: Base64Bytes(pub_blob),
                    comment,
                    private: None,
                },
            })
        }
        KeyVisibility::Private => {
            let secret = read_secret_file(file)?;
            if secret.is_empty() {
                return Err(CliError::InvalidArgs("key file is empty".to_owned()));
            }
            load_ssh_private_payload(&secret, public_file, alg, comment_override)
        }
    }
}

fn load_ssh_private_payload(
    secret: &SecretBytes,
    public_file: Option<&Path>,
    alg: SshKeyAlgDto,
    comment_override: Option<&str>,
) -> Result<KeyPayloadDto, CliError> {
    let trimmed = secret.expose().trim_ascii();
    if trimmed.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----") {
        let (parsed_alg, pub_blob, file_comment, priv_dto) = parse_openssh_private_key(trimmed)?;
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
        return Ok(KeyPayloadDto {
            key_usage: KeyUsage::Ssh,
            visibility: KeyVisibility::Private,
            algorithm: ssh_alg_name(alg).to_owned(),
            body: KeyFormatDto::SshParsed {
                alg,
                pub_blob: Base64Bytes(final_pub),
                comment,
                private: Some(priv_dto),
            },
        });
    }

    if alg == SshKeyAlgDto::Ed25519 && secret.len() == 32 {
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
        return Ok(KeyPayloadDto {
            key_usage: KeyUsage::Ssh,
            visibility: KeyVisibility::Private,
            algorithm: ssh_alg_name(alg).to_owned(),
            body: KeyFormatDto::SshParsed {
                alg,
                pub_blob: Base64Bytes(pub_blob),
                comment,
                private: Some(SshPrivateKeyDto::Ed25519 {
                    seed: WireKeyBytes::new(seed_key),
                }),
            },
        });
    }

    if alg == SshKeyAlgDto::EcdsaNistP256 && secret.len() == 32 {
        let pub_path = public_file.ok_or_else(|| {
            CliError::InvalidArgs(
                "--public-file is required when importing raw NIST P-256 scalar".to_owned(),
            )
        })?;
        let (pub_blob, file_comment) = load_openssh_public_blob(pub_path)?;
        let scalar_key = KeyBytes::from_slice(secret.expose())
            .ok_or_else(|| CliError::InvalidArgs("invalid P-256 scalar".to_owned()))?;
        let comment = comment_override.unwrap_or(&file_comment).to_owned();
        return Ok(KeyPayloadDto {
            key_usage: KeyUsage::Ssh,
            visibility: KeyVisibility::Private,
            algorithm: ssh_alg_name(alg).to_owned(),
            body: KeyFormatDto::SshParsed {
                alg,
                pub_blob: Base64Bytes(pub_blob),
                comment,
                private: Some(SshPrivateKeyDto::EcdsaNistP256 {
                    scalar: WireKeyBytes::new(scalar_key),
                }),
            },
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

fn parse_ssh_alg(raw: &str) -> Result<SshKeyAlgDto, CliError> {
    match raw.to_ascii_lowercase().as_str() {
        "ssh-ed25519" | "ed25519" => Ok(SshKeyAlgDto::Ed25519),
        "ecdsa-sha2-nistp256" | "nistp256" | "ecdsa-nistp256" => Ok(SshKeyAlgDto::EcdsaNistP256),
        "ssh-rsa" | "rsa" => Ok(SshKeyAlgDto::Rsa),
        _ => Err(CliError::InvalidArgs(format!(
            "unsupported SSH algorithm '{raw}'; expected ssh-ed25519, ecdsa-sha2-nistp256, or ssh-rsa"
        ))),
    }
}

const fn ssh_alg_name(alg: SshKeyAlgDto) -> &'static str {
    match alg {
        SshKeyAlgDto::Ed25519 => "ssh-ed25519",
        SshKeyAlgDto::EcdsaNistP256 => "ecdsa-sha2-nistp256",
        SshKeyAlgDto::Rsa => "ssh-rsa",
    }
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

/// Parse an unencrypted `OPENSSH PRIVATE KEY` PEM into `(alg, pub_blob, comment, private_dto)`.
///
/// # Errors
/// Returns [`CliError::InvalidArgs`] if the PEM is oversized, encrypted, malformed, or unsupported.
pub fn parse_openssh_private_key(
    pem_bytes: &[u8],
) -> Result<(SshKeyAlgDto, Vec<u8>, String, SshPrivateKeyDto), CliError> {
    if pem_bytes.len() > MAX_KEY_FILE_BYTES {
        return Err(CliError::InvalidArgs(
            "OPENSSH PRIVATE KEY PEM exceeds 1 MiB limit".to_owned(),
        ));
    }
    let mut der_buf = Zeroizing::new(vec![0u8; pem_bytes.len()]);
    let (label, der) = pem_rfc7468::decode(pem_bytes, &mut der_buf)
        .map_err(|_| CliError::InvalidArgs("invalid OPENSSH PRIVATE KEY PEM".to_owned()))?;
    if label != "OPENSSH PRIVATE KEY" {
        return Err(CliError::InvalidArgs(
            "expected OPENSSH PRIVATE KEY PEM block".to_owned(),
        ));
    }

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
    let (alg, comment, priv_dto) = parse_openssh_priv_section(&mut pr)?;
    Ok((alg, pub_blob, comment, priv_dto))
}

fn parse_openssh_priv_section(
    pr: &mut WireReader<'_>,
) -> Result<(SshKeyAlgDto, String, SshPrivateKeyDto), CliError> {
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
            Ok((
                SshKeyAlgDto::Ed25519,
                comment,
                SshPrivateKeyDto::Ed25519 {
                    seed: WireKeyBytes::new(seed),
                },
            ))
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
                SshKeyAlgDto::EcdsaNistP256,
                comment,
                SshPrivateKeyDto::EcdsaNistP256 {
                    scalar: WireKeyBytes::new(scalar),
                },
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
                SshKeyAlgDto::Rsa,
                comment,
                SshPrivateKeyDto::Rsa {
                    e_be: WireSecretBytes::new(SecretBytes::from_slice(e)),
                    p_be: WireSecretBytes::new(SecretBytes::from_slice(p)),
                    q_be: WireSecretBytes::new(SecretBytes::from_slice(q)),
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
