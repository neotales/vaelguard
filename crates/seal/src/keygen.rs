//! Unified CSPRNG key generation for all 11 [`vaelguard_core::KeyKind`] variants.

use std::fmt;

use const_oid::ObjectIdentifier;
use der::{
    Encode,
    asn1::{BitStringRef, OctetStringRef},
};
use ed25519_dalek::SigningKey;
use p256::{SecretKey as P256SecretKey, elliptic_curve::Generate};
use p384::SecretKey as P384SecretKey;
use p521::SecretKey as P521SecretKey;
use pkcs8::{EncodePrivateKey, EncodePublicKey, PrivateKeyInfoRef};
use rsa::{
    PrivateKey as RsaPrivateKey,
    rand_core::{TryCryptoRng, TryRng},
    traits::PublicKeyParts,
};
use sec1::EcPrivateKey;
use spki::{AlgorithmIdentifier, SubjectPublicKeyInfoRef};
use vaelguard_core::{
    KeyBody, KeyBodyFormat, KeyKind, KeyUsage, KeyVisibility, SecretBytes, UnifiedKeyMaterial,
};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::error::SealError;

const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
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
