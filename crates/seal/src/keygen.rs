//! Unified CSPRNG key generation for all 11 [`vaelguard_core::KeyKind`] variants.

use std::fmt;

use const_oid::ObjectIdentifier;
use der::{
    Decode, Encode,
    asn1::{BitStringRef, OctetStringRef},
};
use ed25519_dalek::SigningKey;
use p256::{SecretKey as P256SecretKey, elliptic_curve::Generate};
use p384::SecretKey as P384SecretKey;
use p521::SecretKey as P521SecretKey;
use pkcs1::DecodeRsaPrivateKey as _;
use pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, PrivateKeyInfoRef};
use rsa::{
    PrivateKey as RsaPrivateKey,
    rand_core::{TryCryptoRng, TryRng},
    traits::PublicKeyParts,
};
use sec1::{EcParameters, EcPrivateKey};
use spki::{AlgorithmIdentifier, SubjectPublicKeyInfoRef};
use subtle::ConstantTimeEq as _;
use vaelguard_core::{
    KeyBody, KeyBodyFormat, KeyKind, KeyUsage, KeyVisibility, SecretBytes, UnifiedKeyMaterial,
};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::error::SealError;
use crate::openssh_key::{ensure_openssh_pub_blob, openssh_pub_to_spki};
use crate::pkcs12::{MAX_CRYPTO_FILE_BYTES, validate_pkcs8_fips};

const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_SECP521R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const OID_X25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.110");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

struct OsTryRng;

#[derive(Debug)]
struct OsRngError;

impl fmt::Display for OsRngError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OS CSPRNG failure")
    }
}

impl std::error::Error for OsRngError {}

impl TryRng for OsTryRng {
    type Error = OsRngError;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        getrandom::fill(&mut buf).map_err(|_| OsRngError)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        getrandom::fill(&mut buf).map_err(|_| OsRngError)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(dst).map_err(|_| OsRngError)
    }
}

impl TryCryptoRng for OsTryRng {}

/// Generate a new key or keypair in [`KeyBodyFormat::Unified`] format using the OS CSPRNG.
///
/// Strictly enforces `fips_mode` before invoking the CSPRNG, stores all private key
/// intermediates inside [`Zeroizing`] buffers, and returns a validated [`KeyBody`].
///
/// # Errors
/// Returns:
/// - [`SealError::FipsDisallowed`] if `fips_mode` is `true` and the `key_kind` or `key_usage`
///   is disallowed under FIPS policy (`Ed25519`, `X25519`, `KeyUsage::Age`).
/// - [`SealError::InvalidInput`] if `comment` exceeds 256 bytes, contains NUL/control characters,
///   or `key_kind` is incompatible with `key_usage`.
/// - [`SealError::RngFailure`] if OS CSPRNG (`getrandom`) fails.
pub fn generate_key(
    key_kind: KeyKind,
    key_usage: KeyUsage,
    comment: &str,
    fips_mode: bool,
) -> Result<KeyBody, SealError> {
    if comment.len() > 256
        || comment.bytes().any(|b| b < 0x20 || b == 0x7F)
        || comment.chars().any(char::is_control)
    {
        return Err(SealError::InvalidInput);
    }

    if fips_mode && (!key_kind.is_fips_allowed() || key_usage == KeyUsage::Age) {
        return Err(SealError::FipsDisallowed(
            "key algorithm or usage is disallowed in FIPS mode",
        ));
    }

    key_kind
        .validate_for_usage(key_usage, fips_mode)
        .map_err(|_| SealError::InvalidInput)?;

    let (public_key, private_key) = match key_kind {
        KeyKind::Symmetric128 | KeyKind::Symmetric192 | KeyKind::Symmetric256 => {
            let byte_len = key_kind
                .symmetric_byte_len()
                .ok_or(SealError::InvalidConfig)?;
            let mut raw = Zeroizing::new(vec![0u8; byte_len]);
            getrandom::fill(&mut raw).map_err(|_| SealError::RngFailure)?;
            (None, SecretBytes::from_zeroizing(raw))
        }
        KeyKind::Ed25519 => generate_ed25519(key_usage)?,
        KeyKind::X25519 => generate_x25519(key_usage)?,
        KeyKind::EcP256 => generate_p256(key_usage)?,
        KeyKind::EcP384 => generate_p384(key_usage)?,
        KeyKind::EcP521 => generate_p521(key_usage)?,
        KeyKind::Rsa2048 => generate_rsa(2048, key_usage)?,
        KeyKind::Rsa3072 => generate_rsa(3072, key_usage)?,
        KeyKind::Rsa4096 => generate_rsa(4096, key_usage)?,
    };

    Ok(KeyBody {
        key_usage,
        visibility: KeyVisibility::Private,
        algorithm: key_kind.as_str().to_owned(),
        format: KeyBodyFormat::Unified(UnifiedKeyMaterial {
            key_kind,
            public_key,
            private_key: Some(private_key),
            comment: comment.to_owned(),
        }),
    })
}

fn generate_ed25519(key_usage: KeyUsage) -> Result<(Option<Vec<u8>>, SecretBytes), SealError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).map_err(|_| SealError::RngFailure)?;
    let sk = SigningKey::from_bytes(&seed);
    let vk_bytes = sk.verifying_key().to_bytes();

    let priv_der = encode_rfc8410_pkcs8(OID_ED25519, &seed)?;
    let pub_bytes = if key_usage == KeyUsage::Ssh {
        let mut blob = Vec::with_capacity(4 + 11 + 4 + 32);
        push_ssh_string(&mut blob, b"ssh-ed25519")?;
        push_ssh_string(&mut blob, &vk_bytes)?;
        blob
    } else {
        encode_rfc8410_spki(OID_ED25519, &vk_bytes)?
    };

    Ok((Some(pub_bytes), SecretBytes::from_zeroizing(priv_der)))
}

fn generate_x25519(key_usage: KeyUsage) -> Result<(Option<Vec<u8>>, SecretBytes), SealError> {
    let mut raw_sk = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *raw_sk).map_err(|_| SealError::RngFailure)?;
    let sk = X25519StaticSecret::from(*raw_sk);
    let pk = X25519PublicKey::from(&sk);

    if key_usage == KeyUsage::Age {
        let pub_hrp = bech32::Hrp::parse_unchecked("age");
        let priv_hrp = bech32::Hrp::parse_unchecked("age-secret-key-");
        let pub_str = bech32::encode::<bech32::Bech32>(pub_hrp, pk.as_bytes())
            .map_err(|_| SealError::Corrupt)?;
        let priv_lower = Zeroizing::new(
            bech32::encode::<bech32::Bech32>(priv_hrp, sk.as_bytes())
                .map_err(|_| SealError::Corrupt)?,
        );
        let priv_upper = Zeroizing::new(priv_lower.to_ascii_uppercase().into_bytes());
        Ok((
            Some(pub_str.into_bytes()),
            SecretBytes::from_zeroizing(priv_upper),
        ))
    } else {
        let priv_der = encode_rfc8410_pkcs8(OID_X25519, sk.as_bytes())?;
        let pub_der = encode_rfc8410_spki(OID_X25519, pk.as_bytes())?;
        Ok((Some(pub_der), SecretBytes::from_zeroizing(priv_der)))
    }
}

fn generate_p256(key_usage: KeyUsage) -> Result<(Option<Vec<u8>>, SecretBytes), SealError> {
    let mut rng = OsTryRng;
    let sk = P256SecretKey::try_generate_from_rng(&mut rng).map_err(|_| SealError::RngFailure)?;
    let pk = sk.public_key();
    let pkcs8_doc = sk.to_pkcs8_der().map_err(|_| SealError::Corrupt)?;
    let priv_der = Zeroizing::new(pkcs8_doc.as_bytes().to_vec());

    let pub_bytes = if key_usage == KeyUsage::Ssh {
        let sec1 = pk.to_sec1_bytes();
        let mut blob = Vec::with_capacity(4 + 19 + 4 + 8 + 4 + sec1.len());
        push_ssh_string(&mut blob, b"ecdsa-sha2-nistp256")?;
        push_ssh_string(&mut blob, b"nistp256")?;
        push_ssh_string(&mut blob, &sec1)?;
        blob
    } else {
        pk.to_public_key_der()
            .map_err(|_| SealError::Corrupt)?
            .as_bytes()
            .to_vec()
    };

    Ok((Some(pub_bytes), SecretBytes::from_zeroizing(priv_der)))
}

fn generate_p384(key_usage: KeyUsage) -> Result<(Option<Vec<u8>>, SecretBytes), SealError> {
    let mut rng = OsTryRng;
    let sk = P384SecretKey::try_generate_from_rng(&mut rng).map_err(|_| SealError::RngFailure)?;
    let pk = sk.public_key();
    let sec1_pub = pk.to_sec1_bytes();
    let sk_bytes = Zeroizing::new(sk.to_bytes());
    let priv_der = encode_sec1_pkcs8(OID_SECP384R1, sk_bytes.as_slice(), &sec1_pub)?;

    let pub_bytes = if key_usage == KeyUsage::Ssh {
        let mut blob = Vec::with_capacity(4 + 19 + 4 + 8 + 4 + sec1_pub.len());
        push_ssh_string(&mut blob, b"ecdsa-sha2-nistp384")?;
        push_ssh_string(&mut blob, b"nistp384")?;
        push_ssh_string(&mut blob, &sec1_pub)?;
        blob
    } else {
        encode_ec_spki(OID_SECP384R1, &sec1_pub)?
    };

    Ok((Some(pub_bytes), SecretBytes::from_zeroizing(priv_der)))
}

fn generate_p521(key_usage: KeyUsage) -> Result<(Option<Vec<u8>>, SecretBytes), SealError> {
    let mut rng = OsTryRng;
    let sk = P521SecretKey::try_generate_from_rng(&mut rng).map_err(|_| SealError::RngFailure)?;
    let pk = sk.public_key();
    let sec1_pub = pk.to_sec1_bytes();
    let sk_bytes = Zeroizing::new(sk.to_bytes());
    let priv_der = encode_sec1_pkcs8(OID_SECP521R1, sk_bytes.as_slice(), &sec1_pub)?;

    let pub_bytes = if key_usage == KeyUsage::Ssh {
        let mut blob = Vec::with_capacity(4 + 19 + 4 + 8 + 4 + sec1_pub.len());
        push_ssh_string(&mut blob, b"ecdsa-sha2-nistp521")?;
        push_ssh_string(&mut blob, b"nistp521")?;
        push_ssh_string(&mut blob, &sec1_pub)?;
        blob
    } else {
        encode_ec_spki(OID_SECP521R1, &sec1_pub)?
    };

    Ok((Some(pub_bytes), SecretBytes::from_zeroizing(priv_der)))
}

fn generate_rsa(
    bits: usize,
    key_usage: KeyUsage,
) -> Result<(Option<Vec<u8>>, SecretBytes), SealError> {
    let mut rng = OsTryRng;
    let sk = RsaPrivateKey::new(&mut rng, bits).map_err(|_| SealError::RngFailure)?;
    let pk = sk.to_public_key();
    let pkcs8_doc = sk.to_pkcs8_der().map_err(|_| SealError::Corrupt)?;
    let priv_der = Zeroizing::new(pkcs8_doc.as_bytes().to_vec());

    let pub_bytes = if key_usage == KeyUsage::Ssh {
        let e = pk.e_bytes();
        let n = pk.n_bytes();
        let mut blob = Vec::with_capacity(4 + 7 + 8 + e.len() + n.len() + 2);
        push_ssh_string(&mut blob, b"ssh-rsa")?;
        push_ssh_mpint(&mut blob, &e)?;
        push_ssh_mpint(&mut blob, &n)?;
        blob
    } else {
        pk.to_public_key_der()
            .map_err(|_| SealError::Corrupt)?
            .as_bytes()
            .to_vec()
    };

    Ok((Some(pub_bytes), SecretBytes::from_zeroizing(priv_der)))
}

pub(crate) fn encode_rfc8410_pkcs8(
    oid: ObjectIdentifier,
    raw_secret: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let inner = OctetStringRef::new(raw_secret).map_err(|_| SealError::Corrupt)?;
    let inner_der = Zeroizing::new(inner.to_der().map_err(|_| SealError::Corrupt)?);
    let pki = PrivateKeyInfoRef::new(
        AlgorithmIdentifier {
            oid,
            parameters: None,
        },
        OctetStringRef::new(&inner_der).map_err(|_| SealError::Corrupt)?,
    );
    Ok(Zeroizing::new(
        pki.to_der().map_err(|_| SealError::Corrupt)?,
    ))
}

pub(crate) fn encode_rfc8410_spki(
    oid: ObjectIdentifier,
    raw_pub: &[u8; 32],
) -> Result<Vec<u8>, SealError> {
    let spki = SubjectPublicKeyInfoRef {
        algorithm: AlgorithmIdentifier {
            oid,
            parameters: None,
        },
        subject_public_key: BitStringRef::new(0, raw_pub).map_err(|_| SealError::Corrupt)?,
    };
    spki.to_der().map_err(|_| SealError::Corrupt)
}

pub(crate) fn encode_sec1_pkcs8(
    curve_oid: ObjectIdentifier,
    private_key_bytes: &[u8],
    public_key_sec1: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let ec_priv = EcPrivateKey {
        private_key: private_key_bytes,
        parameters: None,
        public_key: Some(public_key_sec1),
    };
    let sec1_der = Zeroizing::new(ec_priv.to_der().map_err(|_| SealError::Corrupt)?);
    encode_ec_pkcs8(curve_oid, &sec1_der)
}

pub(crate) fn encode_ec_pkcs8(
    curve_oid: ObjectIdentifier,
    sec1_priv_der: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let param_any = der::AnyRef::from(&curve_oid);
    let pki = PrivateKeyInfoRef::new(
        AlgorithmIdentifier {
            oid: OID_EC_PUBLIC_KEY,
            parameters: Some(param_any),
        },
        OctetStringRef::new(sec1_priv_der).map_err(|_| SealError::Corrupt)?,
    );
    Ok(Zeroizing::new(
        pki.to_der().map_err(|_| SealError::Corrupt)?,
    ))
}

pub(crate) fn encode_ec_spki(
    curve_oid: ObjectIdentifier,
    sec1_pub_bytes: &[u8],
) -> Result<Vec<u8>, SealError> {
    let param_any = der::AnyRef::from(&curve_oid);
    let spki = SubjectPublicKeyInfoRef {
        algorithm: AlgorithmIdentifier {
            oid: OID_EC_PUBLIC_KEY,
            parameters: Some(param_any),
        },
        subject_public_key: BitStringRef::new(0, sec1_pub_bytes).map_err(|_| SealError::Corrupt)?,
    };
    spki.to_der().map_err(|_| SealError::Corrupt)
}

pub(crate) fn push_ssh_string(buf: &mut Vec<u8>, data: &[u8]) -> Result<(), SealError> {
    let len = u32::try_from(data.len()).map_err(|_| SealError::Oversized)?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(data);
    Ok(())
}

pub(crate) fn push_ssh_mpint(buf: &mut Vec<u8>, unsigned_be: &[u8]) -> Result<(), SealError> {
    let mut trimmed = unsigned_be;
    while let Some((&0, rest)) = trimmed.split_first() {
        trimmed = rest;
    }
    if trimmed.is_empty() {
        buf.extend_from_slice(&0u32.to_be_bytes());
        return Ok(());
    }
    let needs_pad = (trimmed[0] & 0x80) != 0;
    let total = trimmed.len() + usize::from(needs_pad);
    let len = u32::try_from(total).map_err(|_| SealError::Oversized)?;
    buf.extend_from_slice(&len.to_be_bytes());
    if needs_pad {
        buf.push(0x00);
    }
    buf.extend_from_slice(trimmed);
    Ok(())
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

fn validate_rsa_pkcs1_bounds(rsa_priv_der: &[u8], fips_mode: bool) -> Result<(), SealError> {
    let rsa_priv =
        pkcs1::RsaPrivateKeyRef::from_der(rsa_priv_der).map_err(|_| SealError::Corrupt)?;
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
    if fips_mode && priv_bits < 2048 {
        return Err(SealError::FipsDisallowed(
            "RSA key under 2048 bits is disallowed in FIPS mode",
        ));
    }
    if !matches!(priv_bits, 2048 | 3072 | 4096) {
        return Err(SealError::UnsupportedFormat);
    }
    Ok(())
}

/// Convert PKCS#8 `PrivateKeyInfo` DER into validated [`UnifiedKeyMaterial`] for `key_usage`.
///
/// Enforces `fips_mode`, checks RSA bit widths (`2048`/`3072`/`4096`), validates non-zero X25519
/// points, derives canonical public key bytes (`SPKI DER` for `Tls`/`Signing`/`Pgp`, OpenSSH
/// wire blob for `Ssh`, or `age1...` + `AGE-SECRET-KEY-1...` for `Age`).
///
/// # Errors
/// Returns [`SealError::Oversized`], [`SealError::InvalidInput`], [`SealError::FipsDisallowed`],
/// [`SealError::UnsupportedFormat`], or [`SealError::Corrupt`].
#[allow(clippy::too_many_lines)]
pub fn unified_key_from_pkcs8_der(
    pkcs8_der: &[u8],
    key_usage: KeyUsage,
    comment: &str,
    fips_mode: bool,
) -> Result<UnifiedKeyMaterial, SealError> {
    if pkcs8_der.is_empty() {
        return Err(SealError::InvalidInput);
    }
    if pkcs8_der.len() > MAX_CRYPTO_FILE_BYTES {
        return Err(SealError::Oversized);
    }
    if comment.len() > 256
        || comment.bytes().any(|b| b < 0x20 || b == 0x7F)
        || comment.chars().any(char::is_control)
    {
        return Err(SealError::InvalidInput);
    }

    let pki = PrivateKeyInfoRef::from_der(pkcs8_der).map_err(|_| SealError::Corrupt)?;
    if fips_mode {
        validate_pkcs8_fips(pkcs8_der)?;
    }
    let (key_kind, spki_der, canonical_priv) = match pki.algorithm.oid {
        o if o == pkcs1::ALGORITHM_OID => {
            validate_rsa_pkcs1_bounds(pki.private_key.as_bytes(), fips_mode)?;
            let sk = RsaPrivateKey::from_pkcs8_der(pkcs8_der).map_err(|_| SealError::Corrupt)?;
            let bits = sk.n().bit_width() as usize;
            let kind = match bits {
                2048 => KeyKind::Rsa2048,
                3072 => KeyKind::Rsa3072,
                4096 => KeyKind::Rsa4096,
                b if fips_mode && b < 2048 => {
                    return Err(SealError::FipsDisallowed(
                        "RSA key under 2048 bits is disallowed in FIPS mode",
                    ));
                }
                _ => return Err(SealError::UnsupportedFormat),
            };
            let spki = sk
                .to_public_key()
                .to_public_key_der()
                .map_err(|_| SealError::Corrupt)?
                .as_bytes()
                .to_vec();
            (kind, spki, Zeroizing::new(pkcs8_der.to_vec()))
        }
        o if o == OID_EC_PUBLIC_KEY => {
            let curve = pki
                .algorithm
                .parameters_oid()
                .map_err(|_| SealError::Corrupt)?;
            let ec_priv = EcPrivateKey::from_der(pki.private_key.as_bytes())
                .map_err(|_| SealError::Corrupt)?;
            match curve {
                c if c == OID_SECP256R1 => {
                    let sk = P256SecretKey::from_slice(ec_priv.private_key)
                        .map_err(|_| SealError::Corrupt)?;
                    let spki = sk
                        .public_key()
                        .to_public_key_der()
                        .map_err(|_| SealError::Corrupt)?
                        .as_bytes()
                        .to_vec();
                    let doc = sk.to_pkcs8_der().map_err(|_| SealError::Corrupt)?;
                    (
                        KeyKind::EcP256,
                        spki,
                        Zeroizing::new(doc.as_bytes().to_vec()),
                    )
                }
                c if c == OID_SECP384R1 => {
                    let sk = P384SecretKey::from_slice(ec_priv.private_key)
                        .map_err(|_| SealError::Corrupt)?;
                    let sec1_pub = sk.public_key().to_sec1_bytes();
                    let spki = encode_ec_spki(OID_SECP384R1, &sec1_pub)?;
                    let sk_bytes = Zeroizing::new(sk.to_bytes());
                    let der = encode_sec1_pkcs8(OID_SECP384R1, sk_bytes.as_slice(), &sec1_pub)?;
                    (KeyKind::EcP384, spki, der)
                }
                c if c == OID_SECP521R1 => {
                    let sk = P521SecretKey::from_slice(ec_priv.private_key)
                        .map_err(|_| SealError::Corrupt)?;
                    let sec1_pub = sk.public_key().to_sec1_bytes();
                    let spki = encode_ec_spki(OID_SECP521R1, &sec1_pub)?;
                    let sk_bytes = Zeroizing::new(sk.to_bytes());
                    let der = encode_sec1_pkcs8(OID_SECP521R1, sk_bytes.as_slice(), &sec1_pub)?;
                    (KeyKind::EcP521, spki, der)
                }
                _ => return Err(SealError::UnsupportedFormat),
            }
        }
        o if o == OID_ED25519 => {
            if pki.algorithm.parameters.is_some() {
                return Err(SealError::Corrupt);
            }
            let octets = <&OctetStringRef>::from_der(pki.private_key.as_bytes())
                .map_err(|_| SealError::Corrupt)?;
            if octets.as_bytes().len() != 32 {
                return Err(SealError::Corrupt);
            }
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(octets.as_bytes());
            let sk = SigningKey::from_bytes(&seed);
            let vk_bytes = sk.verifying_key().to_bytes();
            let spki = encode_rfc8410_spki(OID_ED25519, &vk_bytes)?;
            let der = encode_rfc8410_pkcs8(OID_ED25519, &seed)?;
            (KeyKind::Ed25519, spki, der)
        }
        o if o == OID_X25519 => {
            if pki.algorithm.parameters.is_some() {
                return Err(SealError::Corrupt);
            }
            let octets = <&OctetStringRef>::from_der(pki.private_key.as_bytes())
                .map_err(|_| SealError::Corrupt)?;
            if octets.as_bytes().len() != 32 {
                return Err(SealError::Corrupt);
            }
            let mut raw_sk = Zeroizing::new([0u8; 32]);
            raw_sk.copy_from_slice(octets.as_bytes());
            let sk = X25519StaticSecret::from(*raw_sk);
            let pk = X25519PublicKey::from(&sk);
            if bool::from(pk.as_bytes().ct_eq(&[0u8; 32])) {
                return Err(SealError::Corrupt);
            }
            if key_usage == KeyUsage::Age {
                if fips_mode {
                    return Err(SealError::FipsDisallowed(
                        "age keys are disallowed in FIPS mode",
                    ));
                }
                let pub_hrp = bech32::Hrp::parse_unchecked("age");
                let priv_hrp = bech32::Hrp::parse_unchecked("age-secret-key-");
                let pub_str = bech32::encode::<bech32::Bech32>(pub_hrp, pk.as_bytes())
                    .map_err(|_| SealError::Corrupt)?;
                let priv_lower = Zeroizing::new(
                    bech32::encode::<bech32::Bech32>(priv_hrp, sk.as_bytes())
                        .map_err(|_| SealError::Corrupt)?,
                );
                let priv_upper = Zeroizing::new(priv_lower.to_ascii_uppercase().into_bytes());
                return Ok(UnifiedKeyMaterial {
                    key_kind: KeyKind::X25519,
                    public_key: Some(pub_str.into_bytes()),
                    private_key: Some(SecretBytes::from_zeroizing(priv_upper)),
                    comment: comment.to_owned(),
                });
            }
            let spki = encode_rfc8410_spki(OID_X25519, pk.as_bytes())?;
            let der = encode_rfc8410_pkcs8(OID_X25519, sk.as_bytes())?;
            (KeyKind::X25519, spki, der)
        }
        _ => return Err(SealError::UnsupportedFormat),
    };

    if fips_mode && (!key_kind.is_fips_allowed() || key_usage == KeyUsage::Age) {
        return Err(SealError::FipsDisallowed(
            "key algorithm or usage is disallowed in FIPS mode",
        ));
    }
    key_kind
        .validate_for_usage(key_usage, fips_mode)
        .map_err(|_| SealError::InvalidInput)?;

    let public_key = if key_usage == KeyUsage::Ssh {
        let (_kt, wire) = ensure_openssh_pub_blob(key_kind, &spki_der)?;
        wire
    } else {
        spki_der
    };

    Ok(UnifiedKeyMaterial {
        key_kind,
        public_key: Some(public_key),
        private_key: Some(SecretBytes::from_zeroizing(canonical_priv)),
        comment: comment.to_owned(),
    })
}

/// Normalize [`UnifiedKeyMaterial::public_key`] to match `key_usage` (OpenSSH wire blob for `Ssh`,
/// SPKI DER for `Tls`/`Signing`/`Pgp`).
///
/// # Errors
/// Returns [`SealError::InvalidInput`], [`SealError::FipsDisallowed`], or [`SealError::Corrupt`].
pub fn convert_unified_public_key_for_usage(
    material: &mut UnifiedKeyMaterial,
    key_usage: KeyUsage,
    fips_mode: bool,
) -> Result<(), SealError> {
    if fips_mode && (!material.key_kind.is_fips_allowed() || key_usage == KeyUsage::Age) {
        return Err(SealError::FipsDisallowed(
            "key algorithm or usage is disallowed in FIPS mode",
        ));
    }
    material
        .key_kind
        .validate_for_usage(key_usage, fips_mode)
        .map_err(|_| SealError::InvalidInput)?;

    if material.key_kind.is_symmetric() || key_usage == KeyUsage::Age {
        return Ok(());
    }

    let raw_pub = material
        .public_key
        .as_deref()
        .ok_or(SealError::InvalidInput)?;
    let normalized = if key_usage == KeyUsage::Ssh {
        let (_kt, wire) = ensure_openssh_pub_blob(material.key_kind, raw_pub)?;
        wire
    } else {
        openssh_pub_to_spki(material.key_kind, raw_pub)?
    };
    material.public_key = Some(normalized);
    Ok(())
}

/// Decode an unencrypted PEM private key (`PRIVATE KEY`, `RSA PRIVATE KEY`, or `EC PRIVATE KEY`)
/// into canonical PKCS#8 `PrivateKeyInfo` DER inside [`Zeroizing`].
///
/// # Errors
/// Returns [`SealError::InvalidInput`], [`SealError::Oversized`], [`SealError::FipsDisallowed`],
/// [`SealError::UnsupportedFormat`], or [`SealError::Corrupt`].
pub fn decode_plain_private_key_pem(
    pem_bytes: &[u8],
    fips_mode: bool,
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    if pem_bytes.is_empty() {
        return Err(SealError::InvalidInput);
    }
    if pem_bytes.len() > MAX_CRYPTO_FILE_BYTES {
        return Err(SealError::Oversized);
    }
    let mut der_buf = Zeroizing::new(vec![0u8; pem_bytes.len()]);
    let (label, der) =
        pem_rfc7468::decode(pem_bytes, &mut der_buf).map_err(|_| SealError::Corrupt)?;
    let pkcs8_der = match label {
        "PRIVATE KEY" => {
            PrivateKeyInfoRef::from_der(der).map_err(|_| SealError::Corrupt)?;
            Zeroizing::new(der.to_vec())
        }
        "RSA PRIVATE KEY" => {
            validate_rsa_pkcs1_bounds(der, fips_mode)?;
            let sk = RsaPrivateKey::from_pkcs1_der(der).map_err(|_| SealError::Corrupt)?;
            let doc = sk.to_pkcs8_der().map_err(|_| SealError::Corrupt)?;
            Zeroizing::new(doc.as_bytes().to_vec())
        }
        "EC PRIVATE KEY" => {
            let ec_priv = EcPrivateKey::from_der(der).map_err(|_| SealError::Corrupt)?;
            let Some(EcParameters::NamedCurve(curve_oid)) = ec_priv.parameters else {
                return Err(SealError::UnsupportedFormat);
            };
            let stripped_ec = EcPrivateKey {
                private_key: ec_priv.private_key,
                parameters: None,
                public_key: ec_priv.public_key,
            };
            let sec1_der = Zeroizing::new(stripped_ec.to_der().map_err(|_| SealError::Corrupt)?);
            encode_ec_pkcs8(curve_oid, &sec1_der)?
        }
        _ => return Err(SealError::Corrupt),
    };
    if fips_mode {
        validate_pkcs8_fips(&pkcs8_der)?;
    }
    Ok(pkcs8_der)
}

/// Encode PKCS#8 `PrivateKeyInfo` DER as an unencrypted `PRIVATE KEY` PEM inside [`Zeroizing`].
///
/// Enforces [`validate_pkcs8_fips`] when `fips_mode == true`.
///
/// # Errors
/// Returns [`SealError::InvalidInput`], [`SealError::Oversized`], [`SealError::FipsDisallowed`],
/// or [`SealError::Corrupt`].
pub fn encode_pkcs8_plain_pem(
    pkcs8_der: &[u8],
    fips_mode: bool,
) -> Result<Zeroizing<String>, SealError> {
    if pkcs8_der.is_empty() {
        return Err(SealError::InvalidInput);
    }
    if pkcs8_der.len() > MAX_CRYPTO_FILE_BYTES {
        return Err(SealError::Oversized);
    }
    PrivateKeyInfoRef::from_der(pkcs8_der).map_err(|_| SealError::Corrupt)?;
    if fips_mode {
        validate_pkcs8_fips(pkcs8_der)?;
    }
    let pem = pem_rfc7468::encode_string("PRIVATE KEY", pem_rfc7468::LineEnding::LF, pkcs8_der)
        .map_err(|_| SealError::Corrupt)?;
    Ok(Zeroizing::new(pem))
}

/// Encode an asymmetric [`UnifiedKeyMaterial`]'s public key as an X.509 `PUBLIC KEY` (SPKI) PEM.
///
/// # Errors
/// Returns [`SealError::InvalidInput`] for symmetric/missing keys, or [`SealError::Corrupt`].
pub fn encode_spki_public_pem(material: &UnifiedKeyMaterial) -> Result<String, SealError> {
    if material.key_kind.is_symmetric() {
        return Err(SealError::InvalidInput);
    }
    let raw_pub = material
        .public_key
        .as_deref()
        .ok_or(SealError::InvalidInput)?;
    let spki_der = if material.key_kind == KeyKind::X25519
        && raw_pub.starts_with(b"age1")
        && let Ok(text) = std::str::from_utf8(raw_pub)
        && let Ok((hrp, data)) = bech32::decode(text)
        && hrp.as_str() == "age"
        && data.len() == 32
    {
        let arr: [u8; 32] = data.try_into().map_err(|_| SealError::Corrupt)?;
        encode_rfc8410_spki(OID_X25519, &arr)?
    } else {
        openssh_pub_to_spki(material.key_kind, raw_pub)?
    };
    pem_rfc7468::encode_string("PUBLIC KEY", pem_rfc7468::LineEnding::LF, &spki_der)
        .map_err(|_| SealError::Corrupt)
}

/// Parse an `age` secret key (`AGE-SECRET-KEY-1...`, optionally preceded by `#` comment lines)
/// into [`UnifiedKeyMaterial`], rejecting non-contributory/zero public keys and `fips_mode`.
///
/// # Errors
/// Returns [`SealError::FipsDisallowed`], [`SealError::InvalidInput`], [`SealError::Oversized`],
/// or [`SealError::Corrupt`].
pub fn parse_age_secret_key(raw: &[u8], fips_mode: bool) -> Result<UnifiedKeyMaterial, SealError> {
    if fips_mode {
        return Err(SealError::FipsDisallowed(
            "age keys are disallowed in FIPS mode",
        ));
    }
    if raw.is_empty() {
        return Err(SealError::InvalidInput);
    }
    if raw.len() > MAX_CRYPTO_FILE_BYTES {
        return Err(SealError::Oversized);
    }
    let text = Zeroizing::new(
        std::str::from_utf8(raw)
            .map_err(|_| SealError::Corrupt)?
            .to_owned(),
    );
    let mut key_line: Option<&str> = None;
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if key_line.is_some() {
            return Err(SealError::Corrupt);
        }
        key_line = Some(t);
    }
    let line = key_line.ok_or(SealError::Corrupt)?;
    let (hrp, data) = bech32::decode(line).map_err(|_| SealError::Corrupt)?;
    if hrp.as_str() != "age-secret-key-" || data.len() != 32 {
        return Err(SealError::Corrupt);
    }
    let raw_arr: [u8; 32] = Zeroizing::new(data)
        .as_slice()
        .try_into()
        .map_err(|_| SealError::Corrupt)?;
    let raw_sk = Zeroizing::new(raw_arr);
    let sk = X25519StaticSecret::from(*raw_sk);
    let pk = X25519PublicKey::from(&sk);
    if bool::from(pk.as_bytes().ct_eq(&[0u8; 32])) {
        return Err(SealError::Corrupt);
    }

    let pub_hrp = bech32::Hrp::parse_unchecked("age");
    let priv_hrp = bech32::Hrp::parse_unchecked("age-secret-key-");
    let pub_str =
        bech32::encode::<bech32::Bech32>(pub_hrp, pk.as_bytes()).map_err(|_| SealError::Corrupt)?;
    let priv_lower = Zeroizing::new(
        bech32::encode::<bech32::Bech32>(priv_hrp, sk.as_bytes())
            .map_err(|_| SealError::Corrupt)?,
    );
    let priv_upper = Zeroizing::new(priv_lower.to_ascii_uppercase().into_bytes());

    Ok(UnifiedKeyMaterial {
        key_kind: KeyKind::X25519,
        public_key: Some(pub_str.into_bytes()),
        private_key: Some(SecretBytes::from_zeroizing(priv_upper)),
        comment: String::new(),
    })
}
