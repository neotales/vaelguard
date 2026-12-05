//! Bounded X.509 PEM/DER and OpenSSH certificate metadata inspector and SPKI matcher.

use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use const_oid::ObjectIdentifier;
use der::{Decode, asn1::OctetStringRef};
use ed25519_dalek::SigningKey;
use p256::{PublicKey as P256PublicKey, SecretKey as P256SecretKey};
use p384::{PublicKey as P384PublicKey, SecretKey as P384SecretKey};
use p521::{PublicKey as P521PublicKey, SecretKey as P521SecretKey};
use pkcs8::{DecodePrivateKey, DecodePublicKey, PrivateKeyInfoRef};
use rsa::{PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey, traits::PublicKeyParts};
use sec1::EcPrivateKey;
use sha2::{Digest, Sha256};
use spki::SubjectPublicKeyInfoRef;
use subtle::ConstantTimeEq;
use vaelguard_core::{CertEncoding, Timestamp, floor_micros};
use x509_parser::{certificate::X509Certificate, extensions::GeneralName, prelude::FromDer as _};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::error::SealError;
use crate::pkcs12::MAX_CRYPTO_FILE_BYTES;

const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_SECP521R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const OID_X25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.110");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

/// Parsed non-secret metadata from an X.509 PEM/DER or OpenSSH certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCertMetadata {
    /// Detected or supplied certificate encoding.
    pub encoding: CertEncoding,
    /// Lowercase 64-hex SHA-256 fingerprint of the leaf certificate bytes.
    pub fingerprint: String,
    /// Subject DN (or OpenSSH key ID, truncated to <= 512 UTF-8 bytes).
    pub subject: String,
    /// Issuer DN (or OpenSSH CA key fingerprint, truncated to <= 512 UTF-8 bytes).
    pub issuer: String,
    /// Serial number in lowercase hex (`1..=128` chars).
    pub serial: String,
    /// Validity start timestamp (UTC, floored to microseconds).
    pub not_before: Timestamp,
    /// Validity expiry timestamp (UTC, floored to microseconds).
    pub not_after: Timestamp,
    /// Subject Alternative Names (or OpenSSH principals).
    pub sans: Vec<String>,
}

/// Detect certificate encoding (`Pem`, `OpensshCert`, or `Der`) from untrusted bytes.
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

/// Parse non-secret metadata from an X.509 PEM/DER or OpenSSH certificate (`<= 2 MiB`).
///
/// # Errors
/// Returns [`SealError::Oversized`] if input exceeds 2 MiB, [`SealError::InvalidInput`] if
/// empty or containing private-key markers, or [`SealError::Corrupt`] on malformed ASN.1/wire bytes.
pub fn parse_cert_metadata(
    cert_bytes: &[u8],
    encoding_hint: Option<CertEncoding>,
) -> Result<ParsedCertMetadata, SealError> {
    if cert_bytes.is_empty() {
        return Err(SealError::InvalidInput);
    }
    if cert_bytes.len() > MAX_CRYPTO_FILE_BYTES {
        return Err(SealError::Oversized);
    }
    if contains_private_key_markers(cert_bytes) {
        return Err(SealError::InvalidInput);
    }

    let encoding = encoding_hint.unwrap_or_else(|| detect_cert_encoding(cert_bytes));
    match encoding {
        CertEncoding::Pem => {
            let der = decode_first_cert_pem(cert_bytes)?;
            parse_x509_der_metadata(CertEncoding::Pem, &der)
        }
        CertEncoding::Der => parse_x509_der_metadata(CertEncoding::Der, cert_bytes),
        CertEncoding::OpensshCert => parse_openssh_cert_metadata(cert_bytes),
    }
}

/// Extract the leaf X.509 `SubjectPublicKeyInfo` DER bytes from a PEM or DER certificate (`<= 2 MiB`).
///
/// # Errors
/// Returns [`SealError::Oversized`] if input exceeds 2 MiB, [`SealError::InvalidInput`] for
/// OpenSSH certs or empty/private-key input, or [`SealError::Corrupt`] on malformed X.509 DER/PEM.
pub fn extract_leaf_spki_der(
    cert_bytes: &[u8],
    encoding_hint: Option<CertEncoding>,
) -> Result<Vec<u8>, SealError> {
    if cert_bytes.is_empty() {
        return Err(SealError::InvalidInput);
    }
    if cert_bytes.len() > MAX_CRYPTO_FILE_BYTES {
        return Err(SealError::Oversized);
    }
    if contains_private_key_markers(cert_bytes) {
        return Err(SealError::InvalidInput);
    }

    let encoding = encoding_hint.unwrap_or_else(|| detect_cert_encoding(cert_bytes));
    let der = match encoding {
        CertEncoding::Pem => decode_first_cert_pem(cert_bytes)?,
        CertEncoding::Der => cert_bytes.to_vec(),
        CertEncoding::OpensshCert => return Err(SealError::InvalidInput),
    };
    let (rem, cert) = X509Certificate::from_der(&der).map_err(|_| SealError::Corrupt)?;
    if !rem.is_empty() {
        return Err(SealError::Corrupt);
    }
    Ok(cert.tbs_certificate.subject_pki.raw.to_vec())
}

/// Verify in constant time that `cert_spki_der` matches the public key derived from
/// `private_key_pkcs8_der` (supporting RSA, P-256, P-384, P-521, Ed25519, and X25519).
///
/// # Errors
/// Returns [`SealError::Corrupt`] if either DER structure is malformed or uses an unsupported
/// key algorithm.
pub fn spki_matches_private_key_der(
    cert_spki_der: &[u8],
    private_key_pkcs8_der: &[u8],
) -> Result<bool, SealError> {
    let cert_spki =
        SubjectPublicKeyInfoRef::from_der(cert_spki_der).map_err(|_| SealError::Corrupt)?;
    let priv_pki =
        PrivateKeyInfoRef::from_der(private_key_pkcs8_der).map_err(|_| SealError::Corrupt)?;

    if cert_spki.subject_public_key.unused_bits() != 0 {
        return Err(SealError::Corrupt);
    }

    match priv_pki.algorithm.oid {
        o if o == pkcs1::ALGORITHM_OID => {
            if cert_spki.algorithm.oid != pkcs1::ALGORITHM_OID {
                return Ok(false);
            }
            let rsa_priv = pkcs1::RsaPrivateKeyRef::from_der(priv_pki.private_key.as_bytes())
                .map_err(|_| SealError::Corrupt)?;
            let priv_bits = unsigned_be_bit_width(rsa_priv.modulus.as_bytes());
            if priv_bits == 0
                || priv_bits > 8192
                || rsa_priv.public_exponent.as_bytes().is_empty()
                || rsa_priv.public_exponent.as_bytes().len() > 8
                || rsa_priv.private_exponent.as_bytes().len() > 1024
                || rsa_priv.prime1.as_bytes().len() > 1024
                || rsa_priv.prime2.as_bytes().len() > 1024
            {
                return Err(SealError::Corrupt);
            }
            let rsa_pub =
                pkcs1::RsaPublicKeyRef::from_der(cert_spki.subject_public_key.raw_bytes())
                    .map_err(|_| SealError::Corrupt)?;
            let pub_bits = unsigned_be_bit_width(rsa_pub.modulus.as_bytes());
            if pub_bits == 0
                || pub_bits > 8192
                || rsa_pub.public_exponent.as_bytes().is_empty()
                || rsa_pub.public_exponent.as_bytes().len() > 8
            {
                return Err(SealError::Corrupt);
            }
            if priv_bits != pub_bits {
                return Ok(false);
            }
            let sk = RsaPrivateKey::from_pkcs8_der(private_key_pkcs8_der)
                .map_err(|_| SealError::Corrupt)?;
            let derived = sk.to_public_key();
            let cert_pk =
                RsaPublicKey::from_public_key_der(cert_spki_der).map_err(|_| SealError::Corrupt)?;
            let dn = derived.n_bytes();
            let de = derived.e_bytes();
            let cn = cert_pk.n_bytes();
            let ce = cert_pk.e_bytes();
            Ok(dn.len() == cn.len()
                && de.len() == ce.len()
                && bool::from(dn.ct_eq(&cn))
                && bool::from(de.ct_eq(&ce)))
        }
        o if o == OID_EC_PUBLIC_KEY => ec_spki_matches_private_key(&cert_spki, &priv_pki),
        o if o == OID_ED25519 => {
            if cert_spki.algorithm.oid != OID_ED25519 || cert_spki.algorithm.parameters.is_some() {
                return Ok(false);
            }
            let seed_octets = <&OctetStringRef>::from_der(priv_pki.private_key.as_bytes())
                .map_err(|_| SealError::Corrupt)?;
            if seed_octets.as_bytes().len() != 32 {
                return Err(SealError::Corrupt);
            }
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(seed_octets.as_bytes());
            let sk = SigningKey::from_bytes(&seed);
            let cert_pub: [u8; 32] = cert_spki
                .subject_public_key
                .raw_bytes()
                .try_into()
                .map_err(|_| SealError::Corrupt)?;
            Ok(bool::from(sk.verifying_key().as_bytes().ct_eq(&cert_pub)))
        }
        o if o == OID_X25519 => {
            if cert_spki.algorithm.oid != OID_X25519 || cert_spki.algorithm.parameters.is_some() {
                return Ok(false);
            }
            let sk_octets = <&OctetStringRef>::from_der(priv_pki.private_key.as_bytes())
                .map_err(|_| SealError::Corrupt)?;
            if sk_octets.as_bytes().len() != 32 {
                return Err(SealError::Corrupt);
            }
            let mut sk_arr = Zeroizing::new([0u8; 32]);
            sk_arr.copy_from_slice(sk_octets.as_bytes());
            let derived = X25519PublicKey::from(&X25519StaticSecret::from(*sk_arr));
            let cert_pub: [u8; 32] = cert_spki
                .subject_public_key
                .raw_bytes()
                .try_into()
                .map_err(|_| SealError::Corrupt)?;
            Ok(bool::from(derived.as_bytes().ct_eq(&cert_pub)))
        }
        _ => Err(SealError::Corrupt),
    }
}

fn ec_spki_matches_private_key(
    cert_spki: &SubjectPublicKeyInfoRef<'_>,
    priv_pki: &PrivateKeyInfoRef<'_>,
) -> Result<bool, SealError> {
    if cert_spki.algorithm.oid != OID_EC_PUBLIC_KEY {
        return Ok(false);
    }
    let priv_curve = priv_pki
        .algorithm
        .parameters_oid()
        .map_err(|_| SealError::Corrupt)?;
    let cert_curve = cert_spki
        .algorithm
        .parameters_oid()
        .map_err(|_| SealError::Corrupt)?;
    if priv_curve != cert_curve {
        return Ok(false);
    }
    let ec_priv =
        EcPrivateKey::from_der(priv_pki.private_key.as_bytes()).map_err(|_| SealError::Corrupt)?;
    let cert_raw = cert_spki.subject_public_key.raw_bytes();
    match priv_curve {
        c if c == OID_SECP256R1 => {
            let sk =
                P256SecretKey::from_slice(ec_priv.private_key).map_err(|_| SealError::Corrupt)?;
            let cert_pk =
                P256PublicKey::from_sec1_bytes(cert_raw).map_err(|_| SealError::Corrupt)?;
            Ok(bool::from(
                sk.public_key()
                    .to_sec1_bytes()
                    .ct_eq(&cert_pk.to_sec1_bytes()),
            ))
        }
        c if c == OID_SECP384R1 => {
            let sk =
                P384SecretKey::from_slice(ec_priv.private_key).map_err(|_| SealError::Corrupt)?;
            let cert_pk =
                P384PublicKey::from_sec1_bytes(cert_raw).map_err(|_| SealError::Corrupt)?;
            Ok(bool::from(
                sk.public_key()
                    .to_sec1_bytes()
                    .ct_eq(&cert_pk.to_sec1_bytes()),
            ))
        }
        c if c == OID_SECP521R1 => {
            let sk =
                P521SecretKey::from_slice(ec_priv.private_key).map_err(|_| SealError::Corrupt)?;
            let cert_pk =
                P521PublicKey::from_sec1_bytes(cert_raw).map_err(|_| SealError::Corrupt)?;
            Ok(bool::from(
                sk.public_key()
                    .to_sec1_bytes()
                    .ct_eq(&cert_pk.to_sec1_bytes()),
            ))
        }
        _ => Err(SealError::Corrupt),
    }
}

fn contains_private_key_markers(bytes: &[u8]) -> bool {
    const MARKERS: [&[u8]; 3] = [b"PRIVATE KEY", b"openssh-key-v1", b"OPENSSH PRIVATE KEY"];
    MARKERS
        .iter()
        .any(|marker| bytes.windows(marker.len()).any(|w| w == *marker))
}

fn decode_first_cert_pem(pem_bytes: &[u8]) -> Result<Vec<u8>, SealError> {
    let text = std::str::from_utf8(pem_bytes).map_err(|_| SealError::Corrupt)?;
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    let start = text.find(begin).ok_or(SealError::Corrupt)?;
    let rest = &text[start..];
    let end_rel = rest.find(end).ok_or(SealError::Corrupt)?;
    let block = &rest[..end_rel + end.len()];
    let (label, der) = pem_rfc7468::decode_vec(block.as_bytes()).map_err(|_| SealError::Corrupt)?;
    if label != "CERTIFICATE" {
        return Err(SealError::Corrupt);
    }
    Ok(der)
}

/// Decode the first `CERTIFICATE` PEM block into DER bytes (`<= 2 MiB`).
///
/// # Errors
/// Returns [`SealError::InvalidInput`], [`SealError::Oversized`], or [`SealError::Corrupt`].
pub fn decode_cert_pem_to_der(pem_bytes: &[u8]) -> Result<Vec<u8>, SealError> {
    if pem_bytes.is_empty() {
        return Err(SealError::InvalidInput);
    }
    if pem_bytes.len() > MAX_CRYPTO_FILE_BYTES {
        return Err(SealError::Oversized);
    }
    if contains_private_key_markers(pem_bytes) {
        return Err(SealError::InvalidInput);
    }
    let der = decode_first_cert_pem(pem_bytes)?;
    let (rem, _) = X509Certificate::from_der(&der).map_err(|_| SealError::Corrupt)?;
    if !rem.is_empty() {
        return Err(SealError::Corrupt);
    }
    Ok(der)
}

/// Extract leaf and up to `16` chain X.509 DER certificates from a PEM bundle (`<= 2 MiB`).
///
/// # Errors
/// Returns [`SealError::InvalidInput`], [`SealError::Oversized`], or [`SealError::Corrupt`].
pub fn extract_pem_cert_chain(pem_bytes: &[u8]) -> Result<(Vec<u8>, Vec<Vec<u8>>), SealError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";

    if pem_bytes.is_empty() {
        return Err(SealError::InvalidInput);
    }
    if pem_bytes.len() > MAX_CRYPTO_FILE_BYTES {
        return Err(SealError::Oversized);
    }
    if contains_private_key_markers(pem_bytes) {
        return Err(SealError::InvalidInput);
    }
    let text = std::str::from_utf8(pem_bytes).map_err(|_| SealError::Corrupt)?;

    let mut rest = text;
    let mut certs = Vec::new();
    while let Some(start) = rest.find(BEGIN) {
        let after_begin = &rest[start..];
        let end_rel = after_begin.find(END).ok_or(SealError::Corrupt)?;
        let block = &after_begin[..end_rel + END.len()];
        let (label, der) =
            pem_rfc7468::decode_vec(block.as_bytes()).map_err(|_| SealError::Corrupt)?;
        if label != "CERTIFICATE" {
            return Err(SealError::Corrupt);
        }
        let (rem, _) = X509Certificate::from_der(&der).map_err(|_| SealError::Corrupt)?;
        if !rem.is_empty() {
            return Err(SealError::Corrupt);
        }
        if certs.len() >= 17 {
            return Err(SealError::Oversized);
        }
        certs.push(der);
        rest = &after_begin[end_rel + END.len()..];
    }
    if certs.is_empty() {
        return Err(SealError::Corrupt);
    }
    let mut iter = certs.into_iter();
    let leaf = iter.next().ok_or(SealError::Corrupt)?;
    let chain = iter.collect();
    Ok((leaf, chain))
}

/// Encode a leaf X.509 DER certificate and optional chain DER certificates as concatenated PEM.
///
/// # Errors
/// Returns [`SealError::InvalidInput`], [`SealError::Oversized`], or [`SealError::Corrupt`].
pub fn encode_cert_pem_bundle(leaf_der: &[u8], chain_der: &[Vec<u8>]) -> Result<String, SealError> {
    if leaf_der.is_empty() || chain_der.len() > 16 {
        return Err(SealError::InvalidInput);
    }
    let (rem, _) = X509Certificate::from_der(leaf_der).map_err(|_| SealError::Corrupt)?;
    if !rem.is_empty() {
        return Err(SealError::Corrupt);
    }
    let mut out = pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, leaf_der)
        .map_err(|_| SealError::Corrupt)?;
    for cert_der in chain_der {
        let (rem, _) = X509Certificate::from_der(cert_der).map_err(|_| SealError::Corrupt)?;
        if !rem.is_empty() {
            return Err(SealError::Corrupt);
        }
        let block =
            pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, cert_der)
                .map_err(|_| SealError::Corrupt)?;
        out.push_str(&block);
    }
    if out.len() > MAX_CRYPTO_FILE_BYTES {
        return Err(SealError::Oversized);
    }
    Ok(out)
}

fn parse_x509_der_metadata(
    encoding: CertEncoding,
    der: &[u8],
) -> Result<ParsedCertMetadata, SealError> {
    let (rem, cert) = X509Certificate::from_der(der).map_err(|_| SealError::Corrupt)?;
    if !rem.is_empty() {
        return Err(SealError::Corrupt);
    }

    let fingerprint = sha256_hex_lower(der);
    let subject = sanitize_metadata_text(&cert.subject().to_string(), 512);
    let issuer = sanitize_metadata_text(&cert.issuer().to_string(), 512);
    let raw_serial = cert.tbs_certificate.raw_serial();
    let serial = if raw_serial.is_empty() {
        "00".to_owned()
    } else {
        let mut s = String::with_capacity(raw_serial.len() * 2);
        for &b in raw_serial {
            let _ = write!(&mut s, "{b:02x}");
        }
        truncate_utf8(&s, 128)
    };

    let not_before =
        floor_micros(cert.validity().not_before.to_datetime()).map_err(|_| SealError::Corrupt)?;
    let not_after =
        floor_micros(cert.validity().not_after.to_datetime()).map_err(|_| SealError::Corrupt)?;

    let mut sans = Vec::new();
    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            if sans.len() >= 128 {
                break;
            }
            match name {
                GeneralName::DNSName(s) | GeneralName::RFC822Name(s) | GeneralName::URI(s) => {
                    sans.push(sanitize_metadata_text(s, 512));
                }
                GeneralName::IPAddress(bytes) => {
                    if let Ok(arr) = <[u8; 4]>::try_from(*bytes) {
                        sans.push(Ipv4Addr::from(arr).to_string());
                    } else if let Ok(arr) = <[u8; 16]>::try_from(*bytes) {
                        sans.push(Ipv6Addr::from(arr).to_string());
                    }
                }
                _ => {}
            }
        }
    }

    Ok(ParsedCertMetadata {
        encoding,
        fingerprint,
        subject,
        issuer,
        serial,
        not_before,
        not_after,
        sans,
    })
}

fn parse_openssh_cert_metadata(raw: &[u8]) -> Result<ParsedCertMetadata, SealError> {
    let trimmed = raw.trim_ascii();
    let wire_owned: Vec<u8>;
    let wire: &[u8] = if let Ok(text) = std::str::from_utf8(trimmed)
        && let Some(first) = text.split_whitespace().next()
        && first.ends_with("-cert-v01@openssh.com")
    {
        let b64 = text.split_whitespace().nth(1).ok_or(SealError::Corrupt)?;
        wire_owned = B64.decode(b64).map_err(|_| SealError::Corrupt)?;
        &wire_owned
    } else {
        raw
    };

    let mut r = WireCursor::new(wire);
    let key_type = r.read_utf8()?;
    if !key_type.ends_with("-cert-v01@openssh.com") {
        return Err(SealError::Corrupt);
    }
    let nonce = r.read_bytes()?;
    if nonce.is_empty() || nonce.len() > 256 {
        return Err(SealError::Corrupt);
    }

    skip_openssh_cert_pubkey(key_type, &mut r)?;

    let serial_num = r.read_u64()?;
    let cert_type = r.read_u32()?;
    if !matches!(cert_type, 1 | 2) {
        return Err(SealError::Corrupt);
    }
    let key_id = r.read_utf8()?;
    let valid_principals_raw = r.read_bytes()?;
    let valid_after = r.read_u64()?;
    let valid_before = r.read_u64()?;
    let _critical_options = r.read_bytes()?;
    let _extensions = r.read_bytes()?;
    let _reserved = r.read_bytes()?;
    let signature_key = r.read_bytes()?;
    let signature = r.read_bytes()?;
    if signature_key.is_empty() || signature.is_empty() || r.remaining() != 0 {
        return Err(SealError::Corrupt);
    }

    let mut principals = Vec::new();
    let mut pr = WireCursor::new(valid_principals_raw);
    while pr.remaining() > 0 {
        if principals.len() >= 128 {
            break;
        }
        principals.push(sanitize_metadata_text(pr.read_utf8()?, 512));
    }

    let subject = if key_id.is_empty() {
        sanitize_metadata_text(key_type, 512)
    } else {
        sanitize_metadata_text(key_id, 512)
    };
    let ca_fp = sha256_hex_lower(signature_key);
    let issuer = format!("openssh-ca:{}", &ca_fp[..16]);

    Ok(ParsedCertMetadata {
        encoding: CertEncoding::OpensshCert,
        fingerprint: sha256_hex_lower(wire),
        subject,
        issuer,
        serial: format!("{serial_num:016x}"),
        not_before: unix_secs_to_clamped_timestamp(valid_after)?,
        not_after: unix_secs_to_clamped_timestamp(valid_before)?,
        sans: principals,
    })
}

fn skip_openssh_cert_pubkey(key_type: &str, r: &mut WireCursor<'_>) -> Result<(), SealError> {
    match key_type {
        "ssh-ed25519-cert-v01@openssh.com" => {
            if r.read_bytes()?.len() != 32 {
                return Err(SealError::Corrupt);
            }
        }
        "sk-ssh-ed25519-cert-v01@openssh.com" => {
            if r.read_bytes()?.len() != 32 || r.read_utf8()?.is_empty() {
                return Err(SealError::Corrupt);
            }
        }
        "ecdsa-sha2-nistp256-cert-v01@openssh.com" => {
            if r.read_utf8()? != "nistp256" {
                return Err(SealError::Corrupt);
            }
            let q = r.read_bytes()?;
            if q.len() != 65 || q[0] != 0x04 {
                return Err(SealError::Corrupt);
            }
        }
        "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com" => {
            if r.read_utf8()? != "nistp256" {
                return Err(SealError::Corrupt);
            }
            let q = r.read_bytes()?;
            if q.len() != 65 || q[0] != 0x04 || r.read_utf8()?.is_empty() {
                return Err(SealError::Corrupt);
            }
        }
        "ecdsa-sha2-nistp384-cert-v01@openssh.com" => {
            if r.read_utf8()? != "nistp384" {
                return Err(SealError::Corrupt);
            }
            let q = r.read_bytes()?;
            if q.len() != 97 || q[0] != 0x04 {
                return Err(SealError::Corrupt);
            }
        }
        "ecdsa-sha2-nistp521-cert-v01@openssh.com" => {
            if r.read_utf8()? != "nistp521" {
                return Err(SealError::Corrupt);
            }
            let q = r.read_bytes()?;
            if q.len() != 133 || q[0] != 0x04 {
                return Err(SealError::Corrupt);
            }
        }
        "ssh-rsa-cert-v01@openssh.com" => {
            let e = r.read_bytes()?;
            let n = r.read_bytes()?;
            if e.is_empty() || n.is_empty() {
                return Err(SealError::Corrupt);
            }
        }
        _ => return Err(SealError::Corrupt),
    }
    Ok(())
}

fn unix_secs_to_clamped_timestamp(secs: u64) -> Result<Timestamp, SealError> {
    // OpenSSH uses u64::MAX for "forever"; clamp to 9999-12-31T23:59:59Z so RFC3339 formatting succeeds.
    const MAX_RFC3339_UNIX: i64 = 253_402_300_799;
    let clamped = i64::try_from(secs)
        .unwrap_or(MAX_RFC3339_UNIX)
        .min(MAX_RFC3339_UNIX);
    let dt = Timestamp::from_unix_timestamp(clamped).map_err(|_| SealError::Corrupt)?;
    floor_micros(dt).map_err(|_| SealError::Corrupt)
}

fn unsigned_be_bit_width(mut bytes: &[u8]) -> usize {
    while let Some((&0, rest)) = bytes.split_first() {
        bytes = rest;
    }
    if bytes.is_empty() {
        return 0;
    }
    (bytes.len() - 1) * 8 + (8 - bytes[0].leading_zeros() as usize)
}

fn sanitize_metadata_text(s: &str, max_bytes: usize) -> String {
    let cleaned: String = s
        .chars()
        .filter(|&c| !c.is_control() && (c as u32) >= 0x20 && (c as u32) != 0x7F)
        .collect();
    truncate_utf8(&cleaned, max_bytes)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s[..cut].to_owned()
}

fn sha256_hex_lower(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

struct WireCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> WireCursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], SealError> {
        let end = self.pos.checked_add(len).ok_or(SealError::Corrupt)?;
        if end > self.bytes.len() {
            return Err(SealError::Corrupt);
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u32(&mut self) -> Result<u32, SealError> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, SealError> {
        let s = self.take(8)?;
        Ok(u64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], SealError> {
        let len = usize::try_from(self.read_u32()?).map_err(|_| SealError::Corrupt)?;
        self.take(len)
    }

    fn read_utf8(&mut self) -> Result<&'a str, SealError> {
        std::str::from_utf8(self.read_bytes()?).map_err(|_| SealError::Corrupt)
    }
}
