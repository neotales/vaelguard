//! Bounded, zeroizing pure-Rust PKCS#8 encrypted PEM (PBES2) and RFC 7292 PKCS#12/PFX codec.

use std::fmt;

use aes::{
    Aes128, Aes192, Aes256,
    cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7},
};
use aes_gcm::{Aes256Gcm, KeyInit as AeadKeyInit, aead::Aead};
use const_oid::ObjectIdentifier;
use der::{
    Decode, DecodeValue, Encode, EncodeValue, Header, Length, Reader, Sequence, SliceReader,
    TagMode, TagNumber, Writer,
    asn1::{
        AnyRef, ContextSpecific, ContextSpecificRef, Null, OctetString, OctetStringRef, UintRef,
    },
};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use pbkdf2::pbkdf2_hmac;
use pkcs8::PrivateKeyInfoRef;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::cert::{extract_leaf_spki_der, spki_matches_private_key_der};
use crate::error::SealError;

/// Maximum untrusted PKCS#8 / PKCS#12 / OpenSSH / X.509 input size (`2 MiB`).
pub const MAX_CRYPTO_FILE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum number of `SafeBag` entries allowed in a single PKCS#12 container.
pub const MAX_SAFE_BAGS: usize = 32;
/// Maximum pre-KDF PBKDF2 / PKCS#12 iteration count (`5_000_000`).
pub const MAX_PBKDF2_ITERATIONS: u32 = 5_000_000;
/// Maximum KDF salt byte length (`64`).
pub const MAX_KDF_SALT_BYTES: usize = 64;
/// Default FIPS-compliant PBKDF2 iteration count (`600_000`) for PKCS#8 and PKCS#12 export.
pub const DEFAULT_PKCS8_PBKDF2_ITERATIONS: u32 = 600_000;

const OID_PBES2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.13");
const OID_PBKDF2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.12");
const OID_HMAC_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.7");
const OID_HMAC_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.9");
const OID_HMAC_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.10");
const OID_HMAC_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.11");

const OID_AES_128_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.2");
const OID_AES_192_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.22");
const OID_AES_256_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.42");
const OID_AES_256_GCM: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.46");

const OID_PKCS7_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
const OID_PKCS7_ENCRYPTED_DATA: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.6");
const OID_PKCS12_KEY_BAG: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.1");
const OID_PKCS12_SHROUDED_KEY_BAG: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.2");
const OID_PKCS12_CERT_BAG: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.3");
const OID_PKCS9_X509_CERT: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.22.1");

const OID_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const OID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const OID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const OID_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");

const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_SECP521R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const OID_X25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.110");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

/// Decrypted contents extracted from an RFC 7292 PKCS#12 / PFX container.
pub struct PfxContents {
    /// Decrypted private key in PKCS#8 `PrivateKeyInfo` DER format (if present).
    pub private_key_der: Option<Zeroizing<Vec<u8>>>,
    /// Leaf X.509 certificate in DER format (if present).
    pub leaf_cert_der: Option<Vec<u8>>,
    /// Additional CA or intermediate certificates in X.509 DER format.
    pub chain_certs_der: Vec<Vec<u8>>,
}

impl fmt::Debug for PfxContents {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PfxContents")
            .field("has_private_key", &self.private_key_der.is_some())
            .field("has_leaf_cert", &self.leaf_cert_der.is_some())
            .field("chain_len", &self.chain_certs_der.len())
            .finish()
    }
}

#[derive(Clone, Copy)]
enum PrfKind {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Clone, Copy)]
enum CipherScheme<'a> {
    Aes128Cbc(&'a [u8; 16]),
    Aes192Cbc(&'a [u8; 16]),
    Aes256Cbc(&'a [u8; 16]),
    Aes256Gcm(&'a [u8; 12]),
}

impl CipherScheme<'_> {
    const fn key_len(self) -> usize {
        match self {
            Self::Aes128Cbc(_) => 16,
            Self::Aes192Cbc(_) => 24,
            Self::Aes256Cbc(_) | Self::Aes256Gcm(_) => 32,
        }
    }
}

/// Decrypt an `ENCRYPTED PRIVATE KEY` PEM block using bounded PBES2 (`<= 2 MiB`, `iter <= 5_000_000`).
///
/// # Errors
/// Returns [`SealError::Oversized`], [`SealError::FipsDisallowed`], [`SealError::Corrupt`],
/// [`SealError::UnsupportedCipher`], or [`SealError::AuthenticationFailed`].
pub fn decrypt_pkcs8_encrypted_pem(
    pem_bytes: &[u8],
    passphrase: &[u8],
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
    if label != "ENCRYPTED PRIVATE KEY" {
        return Err(SealError::Corrupt);
    }
    decrypt_pkcs8_encrypted_der(der, passphrase, fips_mode)
}

/// Validate that a DER-encoded PKCS#8 `PrivateKeyInfo` uses a FIPS-approved algorithm and key size.
///
/// Rejects `Ed25519`, `X25519`, unknown/non-FIPS key OIDs, non-FIPS EC curves (only P-256, P-384,
/// and P-521 are permitted), and RSA keys with modulus bit-width `< 2048` (or `> 8192`).
///
/// # Errors
/// Returns [`SealError::Corrupt`] on malformed DER/PKCS#1 structure, [`SealError::Oversized`] for
/// RSA modulus bit-width `> 8192`, or [`SealError::FipsDisallowed`] for disallowed algorithms or
/// RSA keys under 2048 bits.
pub fn validate_pkcs8_fips(pkcs8_der: &[u8]) -> Result<(), SealError> {
    let pki = PrivateKeyInfoRef::from_der(pkcs8_der).map_err(|_| SealError::Corrupt)?;
    match pki.algorithm.oid {
        o if o == OID_ED25519 => Err(SealError::FipsDisallowed(
            "Ed25519 is disallowed in FIPS mode",
        )),
        o if o == OID_X25519 => Err(SealError::FipsDisallowed(
            "X25519 is disallowed in FIPS mode",
        )),
        o if o == pkcs1::ALGORITHM_OID => {
            let rsa_priv = pkcs1::RsaPrivateKeyRef::from_der(pki.private_key.as_bytes())
                .map_err(|_| SealError::Corrupt)?;
            let mod_bits = unsigned_be_bit_width(rsa_priv.modulus.as_bytes());
            if mod_bits == 0 || rsa_priv.public_exponent.as_bytes().len() > 8 {
                return Err(SealError::Corrupt);
            }
            if mod_bits < 2048 {
                return Err(SealError::FipsDisallowed(
                    "RSA key under 2048 bits is disallowed in FIPS mode",
                ));
            }
            if mod_bits > 8192 {
                return Err(SealError::Oversized);
            }
            Ok(())
        }
        o if o == OID_EC_PUBLIC_KEY => {
            let curve = pki.algorithm.parameters_oid().map_err(|_| {
                SealError::FipsDisallowed("non-FIPS elliptic curve is disallowed in FIPS mode")
            })?;
            if curve == OID_SECP256R1 || curve == OID_SECP384R1 || curve == OID_SECP521R1 {
                Ok(())
            } else {
                Err(SealError::FipsDisallowed(
                    "non-FIPS elliptic curve is disallowed in FIPS mode",
                ))
            }
        }
        _ => Err(SealError::FipsDisallowed(
            "non-FIPS key algorithm is disallowed in FIPS mode",
        )),
    }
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

/// Decrypt an ASN.1 DER `EncryptedPrivateKeyInfo` into validated PKCS#8 `PrivateKeyInfo` DER.
///
/// # Errors
/// Returns [`SealError::Oversized`], [`SealError::FipsDisallowed`], [`SealError::Corrupt`],
/// [`SealError::UnsupportedCipher`], or [`SealError::AuthenticationFailed`].
pub fn decrypt_pkcs8_encrypted_der(
    der_bytes: &[u8],
    passphrase: &[u8],
    fips_mode: bool,
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let mut kdf_budget = u64::from(MAX_PBKDF2_ITERATIONS);
    decrypt_pkcs8_encrypted_der_with_budget(der_bytes, passphrase, fips_mode, &mut kdf_budget)
}

fn decrypt_pkcs8_encrypted_der_with_budget(
    der_bytes: &[u8],
    passphrase: &[u8],
    fips_mode: bool,
    kdf_budget: &mut u64,
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    if der_bytes.is_empty() {
        return Err(SealError::InvalidInput);
    }
    if der_bytes.len() > MAX_CRYPTO_FILE_BYTES {
        return Err(SealError::Oversized);
    }
    let epki = EncryptedPrivateKeyInfoRef::from_der(der_bytes).map_err(|_| SealError::Corrupt)?;
    let pt = decrypt_pbes2_alg_and_data(
        &epki.encryption_algorithm,
        epki.encrypted_data,
        passphrase,
        fips_mode,
        kdf_budget,
    )?;
    PrivateKeyInfoRef::from_der(&pt).map_err(|_| SealError::AuthenticationFailed)?;
    if fips_mode {
        validate_pkcs8_fips(&pt)?;
    }
    Ok(pt)
}

/// Encrypt a PKCS#8 `PrivateKeyInfo` DER key into a FIPS-compliant PBES2 `ENCRYPTED PRIVATE KEY` PEM
/// (`PBKDF2-HMAC-SHA256`, `600_000` iterations, `AES-256-CBC`).
///
/// # Errors
/// Returns [`SealError::InvalidInput`], [`SealError::Corrupt`], or [`SealError::RngFailure`].
pub fn encrypt_pkcs8_pem(
    pkcs8_der: &[u8],
    passphrase: &[u8],
    fips_mode: bool,
) -> Result<Zeroizing<String>, SealError> {
    encrypt_pkcs8_pem_with_iterations(
        pkcs8_der,
        passphrase,
        DEFAULT_PKCS8_PBKDF2_ITERATIONS,
        fips_mode,
    )
}

/// Encrypt a PKCS#8 `PrivateKeyInfo` DER key into a PBES2 `ENCRYPTED PRIVATE KEY` PEM with an
/// explicit PBKDF2 iteration count (`1..=5_000_000`).
///
/// # Errors
/// Returns [`SealError::InvalidInput`], [`SealError::Oversized`], [`SealError::FipsDisallowed`],
/// [`SealError::Corrupt`], or [`SealError::RngFailure`].
pub fn encrypt_pkcs8_pem_with_iterations(
    pkcs8_der: &[u8],
    passphrase: &[u8],
    iterations: u32,
    fips_mode: bool,
) -> Result<Zeroizing<String>, SealError> {
    if pkcs8_der.is_empty()
        || passphrase.is_empty()
        || iterations == 0
        || iterations > MAX_PBKDF2_ITERATIONS
    {
        return Err(SealError::InvalidInput);
    }
    if pkcs8_der.len() > MAX_CRYPTO_FILE_BYTES {
        return Err(SealError::Oversized);
    }
    PrivateKeyInfoRef::from_der(pkcs8_der).map_err(|_| SealError::Corrupt)?;
    if fips_mode {
        validate_pkcs8_fips(pkcs8_der)?;
    }

    let der = Zeroizing::new(encrypt_pbes2_epki_der(pkcs8_der, passphrase, iterations)?);
    let pem =
        pem_rfc7468::encode_string("ENCRYPTED PRIVATE KEY", pem_rfc7468::LineEnding::LF, &der)
            .map_err(|_| SealError::Corrupt)?;
    Ok(Zeroizing::new(pem))
}

/// Return `true` if `bytes` parses as a bounded (`<= 2 MiB`) version-3 PKCS#12 / PFX structure.
#[must_use]
pub fn is_pfx_der(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_CRYPTO_FILE_BYTES {
        return false;
    }
    matches!(
        PfxRef::from_der(bytes),
        Ok(pfx) if pfx.version == 3 && pfx.auth_safe.content_type == OID_PKCS7_DATA
    )
}

/// Parse and verify an RFC 7292 PKCS#12 / PFX container (`<= 2 MiB`, `<= 32` bags).
///
/// Enforces pre-KDF `DoS` bounds (`iter in 1..=5_000_000`, `salt <= 64` bytes), rejects PBES1 /
/// SHA-1 MAC when `fips_mode == true`, and verifies the HMAC MAC in constant time **before**
/// decrypting any bags.
///
/// # Errors
/// Returns [`SealError::Oversized`], [`SealError::FipsDisallowed`],
/// [`SealError::AuthenticationFailed`], [`SealError::UnsupportedCipher`], or [`SealError::Corrupt`].
pub fn open_pfx(
    pfx_bytes: &[u8],
    passphrase: &[u8],
    fips_mode: bool,
) -> Result<PfxContents, SealError> {
    if pfx_bytes.is_empty() {
        return Err(SealError::InvalidInput);
    }
    if pfx_bytes.len() > MAX_CRYPTO_FILE_BYTES {
        return Err(SealError::Oversized);
    }

    let pfx = PfxRef::from_der(pfx_bytes).map_err(|_| SealError::Corrupt)?;
    if pfx.version != 3 {
        return Err(SealError::UnsupportedFormat);
    }
    if pfx.auth_safe.content_type != OID_PKCS7_DATA {
        return Err(SealError::Corrupt);
    }
    let auth_safe_octets = pfx
        .auth_safe
        .content
        .decode_as::<&OctetStringRef>()
        .map_err(|_| SealError::Corrupt)?;
    let auth_safe_bytes = auth_safe_octets.as_bytes();

    let mac_data = pfx.mac_data.ok_or(SealError::AuthenticationFailed)?;
    verify_pfx_mac(&mac_data, auth_safe_bytes, passphrase, fips_mode)?;

    let mut auth_reader = SliceReader::new(auth_safe_bytes).map_err(|_| SealError::Corrupt)?;
    let infos: Vec<ContentInfoRef<'_>> = auth_reader.decode().map_err(|_| SealError::Corrupt)?;
    auth_reader.finish().map_err(|_| SealError::Corrupt)?;
    if infos.len() > MAX_SAFE_BAGS {
        return Err(SealError::Oversized);
    }

    let mut total_bags = 0usize;
    let mut kdf_budget = u64::from(MAX_PBKDF2_ITERATIONS);
    let mut private_key_der: Option<Zeroizing<Vec<u8>>> = None;
    let mut certs: Vec<Vec<u8>> = Vec::new();

    for ci in infos {
        if ci.content_type == OID_PKCS7_DATA {
            let octets = ci
                .content
                .decode_as::<&OctetStringRef>()
                .map_err(|_| SealError::Corrupt)?;
            parse_safe_contents(
                octets.as_bytes(),
                passphrase,
                fips_mode,
                &mut total_bags,
                &mut kdf_budget,
                &mut private_key_der,
                &mut certs,
            )?;
        } else if ci.content_type == OID_PKCS7_ENCRYPTED_DATA {
            let enc_data = ci
                .content
                .decode_as::<EncryptedDataRef<'_>>()
                .map_err(|_| SealError::Corrupt)?;
            if enc_data.version != 0
                || enc_data.encrypted_content_info.content_type != OID_PKCS7_DATA
            {
                return Err(SealError::Corrupt);
            }
            let pt = decrypt_pbes2_alg_and_data(
                &enc_data.encrypted_content_info.content_encryption_algorithm,
                enc_data.encrypted_content_info.encrypted_content,
                passphrase,
                fips_mode,
                &mut kdf_budget,
            )?;
            parse_safe_contents(
                &pt,
                passphrase,
                fips_mode,
                &mut total_bags,
                &mut kdf_budget,
                &mut private_key_der,
                &mut certs,
            )?;
        } else {
            return Err(SealError::UnsupportedFormat);
        }
    }

    let (leaf_cert_der, chain_certs_der) =
        select_leaf_and_chain(certs, private_key_der.as_deref().map(Vec::as_slice));

    Ok(PfxContents {
        private_key_der,
        leaf_cert_der,
        chain_certs_der,
    })
}

/// Create a FIPS-approved PKCS#12 / PFX bundle (`PBES2` `PBKDF2-HMAC-SHA256`, `600_000` iters,
/// `AES-256-CBC` + `HMAC-SHA256` MAC).
///
/// Verifies that the leaf certificate SPKI matches `private_key_pkcs8_der` in constant time
/// before sealing.
///
/// # Errors
/// Returns [`SealError::InvalidInput`], [`SealError::Corrupt`], or [`SealError::RngFailure`].
pub fn create_pfx(
    private_key_pkcs8_der: &[u8],
    leaf_cert_der: &[u8],
    chain_certs_der: &[Vec<u8>],
    passphrase: &[u8],
    fips_mode: bool,
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    create_pfx_with_iterations(
        private_key_pkcs8_der,
        leaf_cert_der,
        chain_certs_der,
        passphrase,
        DEFAULT_PKCS8_PBKDF2_ITERATIONS,
        fips_mode,
    )
}

/// Create a PKCS#12 / PFX bundle with an explicit PBKDF2 / MAC iteration count (`1..=5_000_000`).
///
/// # Errors
/// Returns [`SealError::InvalidInput`], [`SealError::Oversized`], [`SealError::FipsDisallowed`],
/// [`SealError::Corrupt`], or [`SealError::RngFailure`].
pub fn create_pfx_with_iterations(
    private_key_pkcs8_der: &[u8],
    leaf_cert_der: &[u8],
    chain_certs_der: &[Vec<u8>],
    passphrase: &[u8],
    iterations: u32,
    fips_mode: bool,
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    if private_key_pkcs8_der.is_empty()
        || leaf_cert_der.is_empty()
        || passphrase.is_empty()
        || iterations == 0
        || iterations > MAX_PBKDF2_ITERATIONS
        || chain_certs_der.len() + 2 > MAX_SAFE_BAGS
    {
        return Err(SealError::InvalidInput);
    }

    let mut total_input_bytes = private_key_pkcs8_der
        .len()
        .saturating_add(leaf_cert_der.len());
    for cert in chain_certs_der {
        if cert.is_empty() {
            return Err(SealError::InvalidInput);
        }
        total_input_bytes = total_input_bytes.saturating_add(cert.len());
    }
    if total_input_bytes > MAX_CRYPTO_FILE_BYTES {
        return Err(SealError::Oversized);
    }

    PrivateKeyInfoRef::from_der(private_key_pkcs8_der).map_err(|_| SealError::Corrupt)?;
    if fips_mode {
        validate_pkcs8_fips(private_key_pkcs8_der)?;
    }
    let leaf_spki = extract_leaf_spki_der(leaf_cert_der, Some(vaelguard_core::CertEncoding::Der))?;
    if !spki_matches_private_key_der(&leaf_spki, private_key_pkcs8_der)? {
        return Err(SealError::InvalidInput);
    }

    // 1. Build ShroudedKeyBag SafeContents inside an id-data ContentInfo
    let epki_der = Zeroizing::new(encrypt_pbes2_epki_der(
        private_key_pkcs8_der,
        passphrase,
        iterations,
    )?);
    let key_bag = SafeBagOwned {
        bag_id: OID_PKCS12_SHROUDED_KEY_BAG,
        bag_value: epki_der.to_vec(),
    };
    let key_safe_contents = encode_safe_contents(&[key_bag])?;
    let key_ci_inner = OctetStringRef::new(&key_safe_contents)
        .map_err(|_| SealError::Corrupt)?
        .to_der()
        .map_err(|_| SealError::Corrupt)?;

    // 2. Build CertBags SafeContents inside an id-encryptedData ContentInfo (PBES2 AES-256-CBC)
    let mut cert_bags = Vec::with_capacity(1 + chain_certs_der.len());
    cert_bags.push(encode_cert_bag(leaf_cert_der)?);
    for c in chain_certs_der {
        cert_bags.push(encode_cert_bag(c)?);
    }
    let cert_safe_contents = encode_safe_contents(&cert_bags)?;
    let (alg_der, enc_certs) =
        encrypt_pbes2_aes256_cbc(&cert_safe_contents, passphrase, iterations)?;
    let enc_data_der = encode_encrypted_data(&alg_der, &enc_certs)?;

    let ci_key = ContentInfoOwned {
        content_type: OID_PKCS7_DATA,
        content: key_ci_inner,
    };
    let ci_certs = ContentInfoOwned {
        content_type: OID_PKCS7_ENCRYPTED_DATA,
        content: enc_data_der,
    };
    let auth_safe_bytes = vec![ci_key, ci_certs]
        .to_der()
        .map_err(|_| SealError::Corrupt)?;

    // 3. Compute RFC 7292 HMAC-SHA256 MAC over auth_safe_bytes
    let mut mac_salt = [0u8; 16];
    getrandom::fill(&mut mac_salt).map_err(|_| SealError::RngFailure)?;
    let bmp_pass = encode_bmp_password(passphrase);
    let mut mac_key = Zeroizing::new([0u8; 32]);
    derive_pkcs12_key(
        PrfKind::Sha256,
        3,
        &bmp_pass,
        &mac_salt,
        iterations,
        &mut *mac_key,
    );
    let mut hmac =
        <Hmac<Sha256> as HmacKeyInit>::new_from_slice(&*mac_key).map_err(|_| SealError::Corrupt)?;
    hmac.update(&auth_safe_bytes);
    let mac_digest: [u8; 32] = hmac.finalize().into_bytes().into();

    let auth_safe_octets = OctetStringRef::new(&auth_safe_bytes)
        .map_err(|_| SealError::Corrupt)?
        .to_der()
        .map_err(|_| SealError::Corrupt)?;
    let pfx_bytes = encode_pfx_der(&auth_safe_octets, &mac_digest, &mac_salt, iterations)?;
    if pfx_bytes.len() > MAX_CRYPTO_FILE_BYTES {
        return Err(SealError::Oversized);
    }
    Ok(Zeroizing::new(pfx_bytes))
}

type LeafAndChainCerts = (Option<Vec<u8>>, Vec<Vec<u8>>);

fn select_leaf_and_chain(certs: Vec<Vec<u8>>, private_key_der: Option<&[u8]>) -> LeafAndChainCerts {
    if certs.is_empty() {
        return (None, Vec::new());
    }
    if certs.len() == 1 {
        let mut iter = certs.into_iter();
        return (iter.next(), Vec::new());
    }
    if let Some(priv_der) = private_key_der {
        let mut matched_idx = None;
        for (idx, cert) in certs.iter().enumerate() {
            if let Ok(spki) = extract_leaf_spki_der(cert, Some(vaelguard_core::CertEncoding::Der))
                && spki_matches_private_key_der(&spki, priv_der).unwrap_or(false)
            {
                matched_idx = Some(idx);
                break;
            }
        }
        if let Some(idx) = matched_idx {
            let mut leaf = None;
            let mut chain = Vec::with_capacity(certs.len() - 1);
            for (i, c) in certs.into_iter().enumerate() {
                if i == idx {
                    leaf = Some(c);
                } else {
                    chain.push(c);
                }
            }
            return (leaf, chain);
        }
    }
    let mut iter = certs.into_iter();
    let leaf = iter.next();
    let chain = iter.collect();
    (leaf, chain)
}

fn parse_safe_contents(
    bytes: &[u8],
    passphrase: &[u8],
    fips_mode: bool,
    total_bags: &mut usize,
    kdf_budget: &mut u64,
    private_key_der: &mut Option<Zeroizing<Vec<u8>>>,
    certs: &mut Vec<Vec<u8>>,
) -> Result<(), SealError> {
    let bags: Vec<SafeBagRef> = Vec::from_der(bytes).map_err(|_| SealError::Corrupt)?;
    for bag in bags {
        *total_bags = total_bags.saturating_add(1);
        if *total_bags > MAX_SAFE_BAGS {
            return Err(SealError::Oversized);
        }
        if bag.bag_id == OID_PKCS12_KEY_BAG {
            PrivateKeyInfoRef::from_der(&bag.bag_value_der).map_err(|_| SealError::Corrupt)?;
            if fips_mode {
                validate_pkcs8_fips(&bag.bag_value_der)?;
            }
            if private_key_der.is_none() {
                *private_key_der = Some(bag.bag_value_der);
            }
        } else if bag.bag_id == OID_PKCS12_SHROUDED_KEY_BAG {
            let decrypted = decrypt_pkcs8_encrypted_der_with_budget(
                &bag.bag_value_der,
                passphrase,
                fips_mode,
                kdf_budget,
            )?;
            if private_key_der.is_none() {
                *private_key_der = Some(decrypted);
            }
        } else if bag.bag_id == OID_PKCS12_CERT_BAG {
            let cert_bag =
                CertBagRef::from_der(&bag.bag_value_der).map_err(|_| SealError::Corrupt)?;
            if cert_bag.cert_id == OID_PKCS9_X509_CERT {
                let (rem, _) = x509_parser::parse_x509_certificate(cert_bag.cert_value)
                    .map_err(|_| SealError::Corrupt)?;
                if !rem.is_empty() {
                    return Err(SealError::Corrupt);
                }
                certs.push(cert_bag.cert_value.to_vec());
            }
        }
    }
    Ok(())
}

fn decrypt_pbes2_alg_and_data(
    alg: &AlgIdRef<'_>,
    ciphertext: &[u8],
    passphrase: &[u8],
    fips_mode: bool,
    kdf_budget: &mut u64,
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    if alg.oid != OID_PBES2 {
        if fips_mode {
            return Err(SealError::FipsDisallowed(
                "PBES1 or legacy PBE algorithm is disallowed in FIPS mode",
            ));
        }
        return Err(SealError::UnsupportedCipher);
    }
    let params_any = alg.parameters.ok_or(SealError::Corrupt)?;
    let pbes2: Pbes2ParamsRef<'_> = params_any.decode_as().map_err(|_| SealError::Corrupt)?;

    if pbes2.kdf.oid != OID_PBKDF2 {
        return Err(SealError::UnsupportedKdf);
    }
    let kdf_params_der = pbes2
        .kdf
        .parameters
        .ok_or(SealError::Corrupt)?
        .to_der()
        .map_err(|_| SealError::Corrupt)?;
    let pbkdf2_params =
        Pbkdf2ParamsRef::from_der(&kdf_params_der).map_err(|_| SealError::Corrupt)?;

    if pbkdf2_params.salt.is_empty() || pbkdf2_params.salt.len() > MAX_KDF_SALT_BYTES {
        return Err(SealError::Oversized);
    }
    if pbkdf2_params.iteration_count == 0 || pbkdf2_params.iteration_count > MAX_PBKDF2_ITERATIONS {
        return Err(SealError::Oversized);
    }

    let prf = match pbkdf2_params.prf {
        None => PrfKind::Sha1,
        Some(prf_alg) => match prf_alg.oid {
            o if o == OID_HMAC_SHA1 => PrfKind::Sha1,
            o if o == OID_HMAC_SHA256 => PrfKind::Sha256,
            o if o == OID_HMAC_SHA384 => PrfKind::Sha384,
            o if o == OID_HMAC_SHA512 => PrfKind::Sha512,
            _ => return Err(SealError::UnsupportedKdf),
        },
    };
    if fips_mode && matches!(prf, PrfKind::Sha1) {
        return Err(SealError::FipsDisallowed(
            "PBKDF2-HMAC-SHA1 is disallowed in FIPS mode",
        ));
    }

    let scheme_params_der = pbes2
        .encryption_scheme
        .parameters
        .ok_or(SealError::Corrupt)?
        .to_der()
        .map_err(|_| SealError::Corrupt)?;
    let iv16: [u8; 16];
    let gcm_nonce: [u8; 12];
    let scheme = match pbes2.encryption_scheme.oid {
        o if o == OID_AES_128_CBC => {
            let oct =
                <&OctetStringRef>::from_der(&scheme_params_der).map_err(|_| SealError::Corrupt)?;
            iv16 = oct.as_bytes().try_into().map_err(|_| SealError::Corrupt)?;
            CipherScheme::Aes128Cbc(&iv16)
        }
        o if o == OID_AES_192_CBC => {
            let oct =
                <&OctetStringRef>::from_der(&scheme_params_der).map_err(|_| SealError::Corrupt)?;
            iv16 = oct.as_bytes().try_into().map_err(|_| SealError::Corrupt)?;
            CipherScheme::Aes192Cbc(&iv16)
        }
        o if o == OID_AES_256_CBC => {
            let oct =
                <&OctetStringRef>::from_der(&scheme_params_der).map_err(|_| SealError::Corrupt)?;
            iv16 = oct.as_bytes().try_into().map_err(|_| SealError::Corrupt)?;
            CipherScheme::Aes256Cbc(&iv16)
        }
        o if o == OID_AES_256_GCM => {
            let gcm = GcmParamsRef::from_der(&scheme_params_der).map_err(|_| SealError::Corrupt)?;
            if gcm.icv_len != 16 {
                return Err(SealError::UnsupportedCipher);
            }
            gcm_nonce = gcm.nonce.try_into().map_err(|_| SealError::Corrupt)?;
            CipherScheme::Aes256Gcm(&gcm_nonce)
        }
        _ => return Err(SealError::UnsupportedCipher),
    };

    let key_len = scheme.key_len();
    if let Some(decl_len) = pbkdf2_params.key_length
        && decl_len as usize != key_len
    {
        return Err(SealError::Corrupt);
    }

    let iter_cost = u64::from(pbkdf2_params.iteration_count);
    if iter_cost > *kdf_budget {
        return Err(SealError::Oversized);
    }
    *kdf_budget -= iter_cost;

    let key = derive_pbkdf2_key(
        prf,
        passphrase,
        pbkdf2_params.salt,
        pbkdf2_params.iteration_count,
        key_len,
    );
    decrypt_pbes2_cipher(scheme, &key, ciphertext)
}

fn derive_pbkdf2_key(
    prf: PrfKind,
    passphrase: &[u8],
    salt: &[u8],
    iterations: u32,
    key_len: usize,
) -> Zeroizing<Vec<u8>> {
    let mut key = Zeroizing::new(vec![0u8; key_len]);
    match prf {
        PrfKind::Sha1 => {
            pbkdf2_hmac::<Sha1>(passphrase, salt, iterations, &mut key);
        }
        PrfKind::Sha256 => {
            pbkdf2_hmac::<Sha256>(passphrase, salt, iterations, &mut key);
        }
        PrfKind::Sha384 => {
            pbkdf2_hmac::<Sha384>(passphrase, salt, iterations, &mut key);
        }
        PrfKind::Sha512 => {
            pbkdf2_hmac::<Sha512>(passphrase, salt, iterations, &mut key);
        }
    }
    key
}

fn decrypt_pbes2_cipher(
    scheme: CipherScheme<'_>,
    key: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    match scheme {
        CipherScheme::Aes128Cbc(iv) => {
            let k: &[u8; 16] = key.try_into().map_err(|_| SealError::Corrupt)?;
            let dec = cbc::Decryptor::<Aes128>::new(k.into(), iv.into());
            let mut buf = Zeroizing::new(ciphertext.to_vec());
            let pt_len = dec
                .decrypt_padded::<Pkcs7>(&mut buf)
                .map_err(|_| SealError::AuthenticationFailed)?
                .len();
            buf.truncate(pt_len);
            Ok(buf)
        }
        CipherScheme::Aes192Cbc(iv) => {
            let k: &[u8; 24] = key.try_into().map_err(|_| SealError::Corrupt)?;
            let dec = cbc::Decryptor::<Aes192>::new(k.into(), iv.into());
            let mut buf = Zeroizing::new(ciphertext.to_vec());
            let pt_len = dec
                .decrypt_padded::<Pkcs7>(&mut buf)
                .map_err(|_| SealError::AuthenticationFailed)?
                .len();
            buf.truncate(pt_len);
            Ok(buf)
        }
        CipherScheme::Aes256Cbc(iv) => {
            let k: &[u8; 32] = key.try_into().map_err(|_| SealError::Corrupt)?;
            let dec = cbc::Decryptor::<Aes256>::new(k.into(), iv.into());
            let mut buf = Zeroizing::new(ciphertext.to_vec());
            let pt_len = dec
                .decrypt_padded::<Pkcs7>(&mut buf)
                .map_err(|_| SealError::AuthenticationFailed)?
                .len();
            buf.truncate(pt_len);
            Ok(buf)
        }
        CipherScheme::Aes256Gcm(nonce) => {
            let k: &[u8; 32] = key.try_into().map_err(|_| SealError::Corrupt)?;
            let aead = <Aes256Gcm as AeadKeyInit>::new(k.into());
            let pt = aead
                .decrypt(nonce.into(), ciphertext)
                .map_err(|_| SealError::AuthenticationFailed)?;
            Ok(Zeroizing::new(pt))
        }
    }
}

fn encrypt_pbes2_aes256_cbc(
    plaintext: &[u8],
    passphrase: &[u8],
    iterations: u32,
) -> Result<(Vec<u8>, Vec<u8>), SealError> {
    let mut salt = [0u8; 16];
    let mut iv = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|_| SealError::RngFailure)?;
    getrandom::fill(&mut iv).map_err(|_| SealError::RngFailure)?;

    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha256>(passphrase, &salt, iterations, &mut *key);

    let enc = cbc::Encryptor::<Aes256>::new((&*key).into(), (&iv).into());
    let ciphertext = enc.encrypt_padded_vec::<Pkcs7>(plaintext);

    let alg_der = encode_pbes2_alg_der(&salt, iterations, &iv)?;
    Ok((alg_der, ciphertext))
}

fn encrypt_pbes2_epki_der(
    pkcs8_der: &[u8],
    passphrase: &[u8],
    iterations: u32,
) -> Result<Vec<u8>, SealError> {
    let (alg_der, ciphertext) = encrypt_pbes2_aes256_cbc(pkcs8_der, passphrase, iterations)?;
    let alg_any = AnyRef::from_der(&alg_der).map_err(|_| SealError::Corrupt)?;
    let epki = EncryptedPrivateKeyInfoOwned {
        alg_any,
        ciphertext,
    };
    epki.to_der().map_err(|_| SealError::Corrupt)
}

fn verify_pfx_mac(
    mac: &MacDataRef<'_>,
    auth_safe_bytes: &[u8],
    passphrase: &[u8],
    fips_mode: bool,
) -> Result<(), SealError> {
    if mac.mac_salt.is_empty() || mac.mac_salt.len() > MAX_KDF_SALT_BYTES {
        return Err(SealError::Oversized);
    }
    if mac.iterations == 0 || mac.iterations > MAX_PBKDF2_ITERATIONS {
        return Err(SealError::Oversized);
    }

    let hash_kind = match mac.mac.digest_algorithm.oid {
        o if o == OID_SHA1 => PrfKind::Sha1,
        o if o == OID_SHA256 => PrfKind::Sha256,
        o if o == OID_SHA384 => PrfKind::Sha384,
        o if o == OID_SHA512 => PrfKind::Sha512,
        _ => return Err(SealError::UnsupportedKdf),
    };
    if fips_mode && matches!(hash_kind, PrfKind::Sha1) {
        return Err(SealError::FipsDisallowed(
            "PKCS#12 SHA-1 MAC is disallowed in FIPS mode",
        ));
    }

    let bmp_pass = if passphrase.is_empty() {
        Zeroizing::new(Vec::new())
    } else {
        encode_bmp_password(passphrase)
    };

    let expected_mac_len = match hash_kind {
        PrfKind::Sha1 => 20,
        PrfKind::Sha256 => 32,
        PrfKind::Sha384 => 48,
        PrfKind::Sha512 => 64,
    };
    let mut mac_key = Zeroizing::new(vec![0u8; expected_mac_len]);
    derive_pkcs12_key(
        hash_kind,
        3,
        &bmp_pass,
        mac.mac_salt,
        mac.iterations,
        &mut mac_key,
    );

    let computed: Vec<u8> = match hash_kind {
        PrfKind::Sha1 => {
            let mut h = <Hmac<Sha1> as HmacKeyInit>::new_from_slice(&mac_key)
                .map_err(|_| SealError::Corrupt)?;
            h.update(auth_safe_bytes);
            h.finalize().into_bytes().to_vec()
        }
        PrfKind::Sha256 => {
            let mut h = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(&mac_key)
                .map_err(|_| SealError::Corrupt)?;
            h.update(auth_safe_bytes);
            h.finalize().into_bytes().to_vec()
        }
        PrfKind::Sha384 => {
            let mut h = <Hmac<Sha384> as HmacKeyInit>::new_from_slice(&mac_key)
                .map_err(|_| SealError::Corrupt)?;
            h.update(auth_safe_bytes);
            h.finalize().into_bytes().to_vec()
        }
        PrfKind::Sha512 => {
            let mut h = <Hmac<Sha512> as HmacKeyInit>::new_from_slice(&mac_key)
                .map_err(|_| SealError::Corrupt)?;
            h.update(auth_safe_bytes);
            h.finalize().into_bytes().to_vec()
        }
    };

    if computed.len() != mac.mac.digest.len() || !bool::from(computed.ct_eq(mac.mac.digest)) {
        return Err(SealError::AuthenticationFailed);
    }
    Ok(())
}

fn encode_bmp_password(passphrase: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(passphrase.len() * 2 + 2));
    for chunk in passphrase.utf8_chunks() {
        for unit in chunk.valid().encode_utf16() {
            out.extend_from_slice(&unit.to_be_bytes());
        }
        if !chunk.invalid().is_empty() {
            out.extend_from_slice(&0xFFFDu16.to_be_bytes());
        }
    }
    out.extend_from_slice(&[0x00, 0x00]);
    out
}

/// RFC 7292 Appendix B.2 key derivation function.
fn derive_pkcs12_key(
    hash: PrfKind,
    id_byte: u8,
    bmp_pass: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) {
    let (u, v) = match hash {
        PrfKind::Sha1 => (20usize, 64usize),
        PrfKind::Sha256 => (32usize, 64usize),
        PrfKind::Sha384 => (48usize, 128usize),
        PrfKind::Sha512 => (64usize, 128usize),
    };
    if out.is_empty() {
        return;
    }

    let diversifier = vec![id_byte; v];
    let s_len = if salt.is_empty() {
        0
    } else {
        salt.len().div_ceil(v) * v
    };
    let p_len = if bmp_pass.is_empty() {
        0
    } else {
        bmp_pass.len().div_ceil(v) * v
    };
    let mut i_buf = Zeroizing::new(Vec::with_capacity(s_len + p_len));
    for idx in 0..s_len {
        i_buf.push(salt[idx % salt.len()]);
    }
    for idx in 0..p_len {
        i_buf.push(bmp_pass[idx % bmp_pass.len()]);
    }

    let mut written = 0usize;
    let mut a = Zeroizing::new(vec![0u8; u]);
    let mut b_buf = Zeroizing::new(vec![0u8; v]);

    while written < out.len() {
        hash_once(hash, &[&diversifier, &i_buf], &mut a);
        for _ in 1..iterations {
            hash_in_place(hash, &mut a);
        }

        let take = (out.len() - written).min(u);
        out[written..written + take].copy_from_slice(&a[..take]);
        written += take;

        if written < out.len() {
            for (idx, byte) in b_buf.iter_mut().enumerate() {
                *byte = a[idx % u];
            }
            for chunk in i_buf.chunks_exact_mut(v) {
                add_be_mod_2v_plus_1(chunk, &b_buf);
            }
        }
    }
}

fn add_be_mod_2v_plus_1(target: &mut [u8], b: &[u8]) {
    let mut carry: u16 = 1;
    for (t_byte, &b_byte) in target.iter_mut().rev().zip(b.iter().rev()) {
        let sum = u16::from(*t_byte) + u16::from(b_byte) + carry;
        *t_byte = (sum & 0xFF) as u8;
        carry = sum >> 8;
    }
}

fn hash_once(hash: PrfKind, parts: &[&[u8]], out: &mut [u8]) {
    match hash {
        PrfKind::Sha1 => {
            let mut h = Sha1::new();
            for p in parts {
                h.update(p);
            }
            out.copy_from_slice(&h.finalize());
        }
        PrfKind::Sha256 => {
            let mut h = Sha256::new();
            for p in parts {
                h.update(p);
            }
            out.copy_from_slice(&h.finalize());
        }
        PrfKind::Sha384 => {
            let mut h = Sha384::new();
            for p in parts {
                h.update(p);
            }
            out.copy_from_slice(&h.finalize());
        }
        PrfKind::Sha512 => {
            let mut h = Sha512::new();
            for p in parts {
                h.update(p);
            }
            out.copy_from_slice(&h.finalize());
        }
    }
}

fn hash_in_place(hash: PrfKind, buf: &mut [u8]) {
    match hash {
        PrfKind::Sha1 => {
            let d = Sha1::digest(&*buf);
            buf.copy_from_slice(&d);
        }
        PrfKind::Sha256 => {
            let d = Sha256::digest(&*buf);
            buf.copy_from_slice(&d);
        }
        PrfKind::Sha384 => {
            let d = Sha384::digest(&*buf);
            buf.copy_from_slice(&d);
        }
        PrfKind::Sha512 => {
            let d = Sha512::digest(&*buf);
            buf.copy_from_slice(&d);
        }
    }
}

// ============================================================================
// ASN.1 DER Structures (PKCS#8 PBES2 + RFC 7292 PKCS#12)
// ============================================================================

#[derive(Copy, Clone)]
struct AlgIdRef<'a> {
    oid: ObjectIdentifier,
    parameters: Option<AnyRef<'a>>,
}

impl<'a> DecodeValue<'a> for AlgIdRef<'a> {
    type Error = der::Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, _header: Header) -> der::Result<Self> {
        let oid = reader.decode()?;
        let parameters = reader.decode()?;
        Ok(Self { oid, parameters })
    }
}

impl EncodeValue for AlgIdRef<'_> {
    fn value_len(&self) -> der::Result<Length> {
        self.oid.encoded_len()? + self.parameters.encoded_len()?
    }

    fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
        self.oid.encode(writer)?;
        self.parameters.encode(writer)?;
        Ok(())
    }
}

impl<'a> Sequence<'a> for AlgIdRef<'a> {}

struct EncryptedPrivateKeyInfoRef<'a> {
    encryption_algorithm: AlgIdRef<'a>,
    encrypted_data: &'a [u8],
}

impl<'a> DecodeValue<'a> for EncryptedPrivateKeyInfoRef<'a> {
    type Error = der::Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, _header: Header) -> der::Result<Self> {
        let encryption_algorithm = reader.decode()?;
        let oct: &OctetStringRef = reader.decode()?;
        Ok(Self {
            encryption_algorithm,
            encrypted_data: oct.as_bytes(),
        })
    }
}

impl<'a> Sequence<'a> for EncryptedPrivateKeyInfoRef<'a> {}

struct EncryptedPrivateKeyInfoOwned<'a> {
    alg_any: AnyRef<'a>,
    ciphertext: Vec<u8>,
}

impl EncodeValue for EncryptedPrivateKeyInfoOwned<'_> {
    fn value_len(&self) -> der::Result<Length> {
        self.alg_any.encoded_len()? + OctetStringRef::new(&self.ciphertext)?.encoded_len()?
    }

    fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
        self.alg_any.encode(writer)?;
        OctetStringRef::new(&self.ciphertext)?.encode(writer)?;
        Ok(())
    }
}

impl<'a> Sequence<'a> for EncryptedPrivateKeyInfoOwned<'a> {}

struct Pbes2ParamsRef<'a> {
    kdf: AlgIdRef<'a>,
    encryption_scheme: AlgIdRef<'a>,
}

impl<'a> DecodeValue<'a> for Pbes2ParamsRef<'a> {
    type Error = der::Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, _header: Header) -> der::Result<Self> {
        let kdf = reader.decode()?;
        let encryption_scheme = reader.decode()?;
        Ok(Self {
            kdf,
            encryption_scheme,
        })
    }
}

impl<'a> Sequence<'a> for Pbes2ParamsRef<'a> {}

struct Pbkdf2ParamsRef<'a> {
    salt: &'a [u8],
    iteration_count: u32,
    key_length: Option<u32>,
    prf: Option<AlgIdRef<'a>>,
}

impl<'a> DecodeValue<'a> for Pbkdf2ParamsRef<'a> {
    type Error = der::Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, _header: Header) -> der::Result<Self> {
        let salt_oct: &OctetStringRef = reader.decode()?;
        let iteration_count: u32 = reader.decode()?;
        let key_length: Option<u32> = reader.decode()?;
        let prf: Option<AlgIdRef<'a>> = reader.decode()?;
        Ok(Self {
            salt: salt_oct.as_bytes(),
            iteration_count,
            key_length,
            prf,
        })
    }
}

impl<'a> Sequence<'a> for Pbkdf2ParamsRef<'a> {}

struct GcmParamsRef<'a> {
    nonce: &'a [u8],
    icv_len: u8,
}

impl<'a> DecodeValue<'a> for GcmParamsRef<'a> {
    type Error = der::Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, _header: Header) -> der::Result<Self> {
        let nonce_oct: &OctetStringRef = reader.decode()?;
        let icv_len: Option<u8> = reader.decode()?;
        Ok(Self {
            nonce: nonce_oct.as_bytes(),
            icv_len: icv_len.unwrap_or(12),
        })
    }
}

impl<'a> Sequence<'a> for GcmParamsRef<'a> {}

struct PfxRef<'a> {
    version: u8,
    auth_safe: ContentInfoRef<'a>,
    mac_data: Option<MacDataRef<'a>>,
}

impl<'a> DecodeValue<'a> for PfxRef<'a> {
    type Error = der::Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, _header: Header) -> der::Result<Self> {
        let version: u8 = reader.decode()?;
        let auth_safe = reader.decode()?;
        let mac_data = reader.decode()?;
        Ok(Self {
            version,
            auth_safe,
            mac_data,
        })
    }
}

impl<'a> Sequence<'a> for PfxRef<'a> {}

struct ContentInfoRef<'a> {
    content_type: ObjectIdentifier,
    content: AnyRef<'a>,
}

impl<'a> DecodeValue<'a> for ContentInfoRef<'a> {
    type Error = der::Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, _header: Header) -> der::Result<Self> {
        let content_type = reader.decode()?;
        let ctx = ContextSpecific::<AnyRef<'a>>::decode_explicit(reader, TagNumber(0))?.ok_or(
            der::ErrorKind::TagUnexpected {
                expected: None,
                actual: der::Tag::ContextSpecific {
                    constructed: true,
                    number: TagNumber(0),
                },
            },
        )?;
        Ok(Self {
            content_type,
            content: ctx.value,
        })
    }
}

impl<'a> Sequence<'a> for ContentInfoRef<'a> {}

struct ContentInfoOwned {
    content_type: ObjectIdentifier,
    content: Vec<u8>,
}

impl EncodeValue for ContentInfoOwned {
    fn value_len(&self) -> der::Result<Length> {
        let content_any = AnyRef::from_der(&self.content)?;
        let ctx = ContextSpecificRef {
            tag_number: TagNumber(0),
            tag_mode: TagMode::Explicit,
            value: &content_any,
        };
        self.content_type.encoded_len()? + ctx.encoded_len()?
    }

    fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
        let content_any = AnyRef::from_der(&self.content)?;
        let ctx = ContextSpecificRef {
            tag_number: TagNumber(0),
            tag_mode: TagMode::Explicit,
            value: &content_any,
        };
        self.content_type.encode(writer)?;
        ctx.encode(writer)?;
        Ok(())
    }
}

impl Sequence<'_> for ContentInfoOwned {}

struct DigestInfoRef<'a> {
    digest_algorithm: AlgIdRef<'a>,
    digest: &'a [u8],
}

impl<'a> DecodeValue<'a> for DigestInfoRef<'a> {
    type Error = der::Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, _header: Header) -> der::Result<Self> {
        let digest_algorithm = reader.decode()?;
        let oct: &OctetStringRef = reader.decode()?;
        Ok(Self {
            digest_algorithm,
            digest: oct.as_bytes(),
        })
    }
}

impl<'a> Sequence<'a> for DigestInfoRef<'a> {}

struct MacDataRef<'a> {
    mac: DigestInfoRef<'a>,
    mac_salt: &'a [u8],
    iterations: u32,
}

impl<'a> DecodeValue<'a> for MacDataRef<'a> {
    type Error = der::Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, _header: Header) -> der::Result<Self> {
        let mac = reader.decode()?;
        let salt_oct: &OctetStringRef = reader.decode()?;
        let iterations: Option<u32> = reader.decode()?;
        Ok(Self {
            mac,
            mac_salt: salt_oct.as_bytes(),
            iterations: iterations.unwrap_or(1),
        })
    }
}

impl<'a> Sequence<'a> for MacDataRef<'a> {}

struct EncryptedDataRef<'a> {
    version: u8,
    encrypted_content_info: EncryptedContentInfoRef<'a>,
}

impl<'a> DecodeValue<'a> for EncryptedDataRef<'a> {
    type Error = der::Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, _header: Header) -> der::Result<Self> {
        let version: u8 = reader.decode()?;
        let encrypted_content_info = reader.decode()?;
        Ok(Self {
            version,
            encrypted_content_info,
        })
    }
}

impl<'a> Sequence<'a> for EncryptedDataRef<'a> {}

struct EncryptedContentInfoRef<'a> {
    content_type: ObjectIdentifier,
    content_encryption_algorithm: AlgIdRef<'a>,
    encrypted_content: &'a [u8],
}

impl<'a> DecodeValue<'a> for EncryptedContentInfoRef<'a> {
    type Error = der::Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, _header: Header) -> der::Result<Self> {
        let content_type = reader.decode()?;
        let content_encryption_algorithm = reader.decode()?;
        let ctx = ContextSpecific::<&OctetStringRef>::decode_implicit(reader, TagNumber(0))?
            .ok_or(der::ErrorKind::TagUnexpected {
                expected: None,
                actual: der::Tag::ContextSpecific {
                    constructed: false,
                    number: TagNumber(0),
                },
            })?;
        Ok(Self {
            content_type,
            content_encryption_algorithm,
            encrypted_content: ctx.value.as_bytes(),
        })
    }
}

impl<'a> Sequence<'a> for EncryptedContentInfoRef<'a> {}

struct SafeBagRef {
    bag_id: ObjectIdentifier,
    bag_value_der: Zeroizing<Vec<u8>>,
}

impl<'a> DecodeValue<'a> for SafeBagRef {
    type Error = der::Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, _header: Header) -> der::Result<Self> {
        let bag_id = reader.decode()?;
        let ctx = ContextSpecific::<AnyRef<'a>>::decode_explicit(reader, TagNumber(0))?.ok_or(
            der::ErrorKind::TagUnexpected {
                expected: None,
                actual: der::Tag::ContextSpecific {
                    constructed: true,
                    number: TagNumber(0),
                },
            },
        )?;
        // Optional bagAttributes SET OF PKCS12Attribute
        let _attrs: Option<AnyRef<'a>> = reader.decode()?;
        Ok(Self {
            bag_id,
            bag_value_der: Zeroizing::new(ctx.value.to_der()?),
        })
    }
}

impl Sequence<'_> for SafeBagRef {}

struct SafeBagOwned {
    bag_id: ObjectIdentifier,
    bag_value: Vec<u8>,
}

impl EncodeValue for SafeBagOwned {
    fn value_len(&self) -> der::Result<Length> {
        let val_any = AnyRef::from_der(&self.bag_value)?;
        let ctx = ContextSpecificRef {
            tag_number: TagNumber(0),
            tag_mode: TagMode::Explicit,
            value: &val_any,
        };
        self.bag_id.encoded_len()? + ctx.encoded_len()?
    }

    fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
        let val_any = AnyRef::from_der(&self.bag_value)?;
        let ctx = ContextSpecificRef {
            tag_number: TagNumber(0),
            tag_mode: TagMode::Explicit,
            value: &val_any,
        };
        self.bag_id.encode(writer)?;
        ctx.encode(writer)?;
        Ok(())
    }
}

impl Sequence<'_> for SafeBagOwned {}

struct CertBagRef<'a> {
    cert_id: ObjectIdentifier,
    cert_value: &'a [u8],
}

impl<'a> DecodeValue<'a> for CertBagRef<'a> {
    type Error = der::Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, _header: Header) -> der::Result<Self> {
        let cert_id = reader.decode()?;
        let ctx = ContextSpecific::<&OctetStringRef>::decode_explicit(reader, TagNumber(0))?
            .ok_or(der::ErrorKind::TagUnexpected {
                expected: None,
                actual: der::Tag::ContextSpecific {
                    constructed: true,
                    number: TagNumber(0),
                },
            })?;
        Ok(Self {
            cert_id,
            cert_value: ctx.value.as_bytes(),
        })
    }
}

impl<'a> Sequence<'a> for CertBagRef<'a> {}

fn encode_pbes2_alg_der(
    salt: &[u8; 16],
    iterations: u32,
    iv: &[u8; 16],
) -> Result<Vec<u8>, SealError> {
    struct PrfSeq;
    impl EncodeValue for PrfSeq {
        fn value_len(&self) -> der::Result<Length> {
            OID_HMAC_SHA256.encoded_len()? + Null.encoded_len()?
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            OID_HMAC_SHA256.encode(writer)?;
            Null.encode(writer)
        }
    }
    impl Sequence<'_> for PrfSeq {}

    struct Pbkdf2ParamsOwned<'a> {
        salt: &'a [u8; 16],
        iterations: u32,
    }
    impl EncodeValue for Pbkdf2ParamsOwned<'_> {
        fn value_len(&self) -> der::Result<Length> {
            OctetStringRef::new(self.salt)?.encoded_len()?
                + self.iterations.encoded_len()?
                + PrfSeq.encoded_len()?
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            OctetStringRef::new(self.salt)?.encode(writer)?;
            self.iterations.encode(writer)?;
            PrfSeq.encode(writer)
        }
    }
    impl Sequence<'_> for Pbkdf2ParamsOwned<'_> {}

    struct KdfSeq<'a> {
        params: Pbkdf2ParamsOwned<'a>,
    }
    impl EncodeValue for KdfSeq<'_> {
        fn value_len(&self) -> der::Result<Length> {
            OID_PBKDF2.encoded_len()? + self.params.encoded_len()?
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            OID_PBKDF2.encode(writer)?;
            self.params.encode(writer)
        }
    }
    impl Sequence<'_> for KdfSeq<'_> {}

    struct SchemeSeq<'a> {
        iv: &'a [u8; 16],
    }
    impl EncodeValue for SchemeSeq<'_> {
        fn value_len(&self) -> der::Result<Length> {
            OID_AES_256_CBC.encoded_len()? + OctetStringRef::new(self.iv)?.encoded_len()?
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            OID_AES_256_CBC.encode(writer)?;
            OctetStringRef::new(self.iv)?.encode(writer)
        }
    }
    impl Sequence<'_> for SchemeSeq<'_> {}

    struct Pbes2ParamsOwned<'a> {
        kdf: KdfSeq<'a>,
        scheme: SchemeSeq<'a>,
    }
    impl EncodeValue for Pbes2ParamsOwned<'_> {
        fn value_len(&self) -> der::Result<Length> {
            self.kdf.encoded_len()? + self.scheme.encoded_len()?
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            self.kdf.encode(writer)?;
            self.scheme.encode(writer)
        }
    }
    impl Sequence<'_> for Pbes2ParamsOwned<'_> {}

    struct Pbes2AlgOwned<'a> {
        params: Pbes2ParamsOwned<'a>,
    }
    impl EncodeValue for Pbes2AlgOwned<'_> {
        fn value_len(&self) -> der::Result<Length> {
            OID_PBES2.encoded_len()? + self.params.encoded_len()?
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            OID_PBES2.encode(writer)?;
            self.params.encode(writer)
        }
    }
    impl Sequence<'_> for Pbes2AlgOwned<'_> {}

    Pbes2AlgOwned {
        params: Pbes2ParamsOwned {
            kdf: KdfSeq {
                params: Pbkdf2ParamsOwned { salt, iterations },
            },
            scheme: SchemeSeq { iv },
        },
    }
    .to_der()
    .map_err(|_| SealError::Corrupt)
}

fn encode_cert_bag(cert_der: &[u8]) -> Result<SafeBagOwned, SealError> {
    struct CertBagOwned {
        cert_oct: OctetString,
    }
    impl EncodeValue for CertBagOwned {
        fn value_len(&self) -> der::Result<Length> {
            let ctx = ContextSpecificRef {
                tag_number: TagNumber(0),
                tag_mode: TagMode::Explicit,
                value: &self.cert_oct,
            };
            OID_PKCS9_X509_CERT.encoded_len()? + ctx.encoded_len()?
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            let ctx = ContextSpecificRef {
                tag_number: TagNumber(0),
                tag_mode: TagMode::Explicit,
                value: &self.cert_oct,
            };
            OID_PKCS9_X509_CERT.encode(writer)?;
            ctx.encode(writer)
        }
    }
    impl Sequence<'_> for CertBagOwned {}

    let cert_oct = OctetString::new(cert_der).map_err(|_| SealError::Corrupt)?;
    let bag_value = CertBagOwned { cert_oct }
        .to_der()
        .map_err(|_| SealError::Corrupt)?;
    Ok(SafeBagOwned {
        bag_id: OID_PKCS12_CERT_BAG,
        bag_value,
    })
}

fn encode_safe_contents(bags: &[SafeBagOwned]) -> Result<Vec<u8>, SealError> {
    struct SafeContentsOwned<'a>(&'a [SafeBagOwned]);
    impl EncodeValue for SafeContentsOwned<'_> {
        fn value_len(&self) -> der::Result<Length> {
            let mut total = Length::ZERO;
            for b in self.0 {
                total = (total + b.encoded_len()?)?;
            }
            Ok(total)
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            for b in self.0 {
                b.encode(writer)?;
            }
            Ok(())
        }
    }
    impl Sequence<'_> for SafeContentsOwned<'_> {}

    SafeContentsOwned(bags)
        .to_der()
        .map_err(|_| SealError::Corrupt)
}

fn encode_encrypted_data(alg_der: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, SealError> {
    struct EncContentInfoOwned<'a> {
        alg: AnyRef<'a>,
        ct: OctetString,
    }
    impl EncodeValue for EncContentInfoOwned<'_> {
        fn value_len(&self) -> der::Result<Length> {
            let ctx = ContextSpecificRef {
                tag_number: TagNumber(0),
                tag_mode: TagMode::Implicit,
                value: &self.ct,
            };
            OID_PKCS7_DATA.encoded_len()? + self.alg.encoded_len()? + ctx.encoded_len()?
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            let ctx = ContextSpecificRef {
                tag_number: TagNumber(0),
                tag_mode: TagMode::Implicit,
                value: &self.ct,
            };
            OID_PKCS7_DATA.encode(writer)?;
            self.alg.encode(writer)?;
            ctx.encode(writer)
        }
    }
    impl Sequence<'_> for EncContentInfoOwned<'_> {}

    struct EncDataOwned<'a> {
        eci: EncContentInfoOwned<'a>,
    }
    impl EncodeValue for EncDataOwned<'_> {
        fn value_len(&self) -> der::Result<Length> {
            0u8.encoded_len()? + self.eci.encoded_len()?
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            0u8.encode(writer)?;
            self.eci.encode(writer)
        }
    }
    impl Sequence<'_> for EncDataOwned<'_> {}

    let alg = AnyRef::from_der(alg_der).map_err(|_| SealError::Corrupt)?;
    let ct = OctetString::new(ciphertext).map_err(|_| SealError::Corrupt)?;
    EncDataOwned {
        eci: EncContentInfoOwned { alg, ct },
    }
    .to_der()
    .map_err(|_| SealError::Corrupt)
}

fn encode_pfx_der(
    auth_safe_content_der: &[u8],
    mac_digest: &[u8; 32],
    mac_salt: &[u8; 16],
    iterations: u32,
) -> Result<Vec<u8>, SealError> {
    struct Sha256AlgSeq;
    impl EncodeValue for Sha256AlgSeq {
        fn value_len(&self) -> der::Result<Length> {
            OID_SHA256.encoded_len()? + Null.encoded_len()?
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            OID_SHA256.encode(writer)?;
            Null.encode(writer)
        }
    }
    impl Sequence<'_> for Sha256AlgSeq {}

    struct DigestInfoOwned<'a> {
        digest: &'a [u8; 32],
    }
    impl EncodeValue for DigestInfoOwned<'_> {
        fn value_len(&self) -> der::Result<Length> {
            Sha256AlgSeq.encoded_len()? + OctetStringRef::new(self.digest)?.encoded_len()?
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            Sha256AlgSeq.encode(writer)?;
            OctetStringRef::new(self.digest)?.encode(writer)
        }
    }
    impl Sequence<'_> for DigestInfoOwned<'_> {}

    struct MacDataOwned<'a> {
        mac: DigestInfoOwned<'a>,
        salt: &'a [u8; 16],
        iterations: u32,
    }
    impl EncodeValue for MacDataOwned<'_> {
        fn value_len(&self) -> der::Result<Length> {
            self.mac.encoded_len()?
                + OctetStringRef::new(self.salt)?.encoded_len()?
                + self.iterations.encoded_len()?
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            self.mac.encode(writer)?;
            OctetStringRef::new(self.salt)?.encode(writer)?;
            self.iterations.encode(writer)
        }
    }
    impl Sequence<'_> for MacDataOwned<'_> {}

    struct PfxOwned<'a> {
        auth_safe: ContentInfoOwned,
        mac_data: MacDataOwned<'a>,
    }
    impl EncodeValue for PfxOwned<'_> {
        fn value_len(&self) -> der::Result<Length> {
            3u8.encoded_len()? + self.auth_safe.encoded_len()? + self.mac_data.encoded_len()?
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            3u8.encode(writer)?;
            self.auth_safe.encode(writer)?;
            self.mac_data.encode(writer)
        }
    }
    impl Sequence<'_> for PfxOwned<'_> {}

    // Ensure UintRef is imported cleanly if used; currently u32 encodes directly.
    let _ = core::mem::size_of::<UintRef<'_>>();

    PfxOwned {
        auth_safe: ContentInfoOwned {
            content_type: OID_PKCS7_DATA,
            content: auth_safe_content_der.to_vec(),
        },
        mac_data: MacDataOwned {
            mac: DigestInfoOwned { digest: mac_digest },
            salt: mac_salt,
            iterations,
        },
    }
    .to_der()
    .map_err(|_| SealError::Corrupt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bmp_password_non_utf8_matches_utf16_be_lossy() {
        let raw = b"pw-\xff-test-\x80";
        let bmp = encode_bmp_password(raw);
        let lossy = String::from_utf8_lossy(raw);
        let mut expected = Vec::new();
        for u in lossy.encode_utf16() {
            expected.extend_from_slice(&u.to_be_bytes());
        }
        expected.extend_from_slice(&[0x00, 0x00]);
        assert_eq!(bmp.as_slice(), expected.as_slice());
    }
}
