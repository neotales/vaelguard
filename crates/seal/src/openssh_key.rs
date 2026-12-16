//! Bounded, zeroizing pure-Rust `openssh-key-v1` parser, decryptor, encryptor, and formatter.

use aes::{
    Aes256,
    cipher::{BlockModeDecrypt, KeyIvInit, StreamCipher, block_padding::NoPadding},
};
use aes_gcm::{Aes256Gcm, KeyInit as AeadKeyInit, aead::Aead};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use bcrypt_pbkdf::bcrypt_pbkdf;
use chacha20::ChaCha20;
use const_oid::ObjectIdentifier;
use ctr::Ctr128BE;
use der::{Decode, asn1::OctetStringRef};
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use p256::{PublicKey as P256PublicKey, SecretKey as P256SecretKey};
use p384::{PublicKey as P384PublicKey, SecretKey as P384SecretKey};
use p521::{PublicKey as P521PublicKey, SecretKey as P521SecretKey};
use pkcs8::{
    DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, PrivateKeyInfoRef,
};
use poly1305::Poly1305;
use rsa::{
    PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey,
    traits::{PrivateKeyParts, PublicKeyParts},
};
use sec1::EcPrivateKey;
use spki::SubjectPublicKeyInfoRef;
use subtle::ConstantTimeEq;
use vaelguard_core::{KeyKind, KeyUsage, SecretBytes, UnifiedKeyMaterial};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::error::SealError;
use crate::keygen::{
    decode_plain_private_key_pem, encode_ec_spki, encode_rfc8410_pkcs8, encode_rfc8410_spki,
    encode_sec1_pkcs8, push_ssh_mpint, push_ssh_string, unified_key_from_pkcs8_der,
};
use crate::pkcs12::{MAX_CRYPTO_FILE_BYTES, MAX_KDF_SALT_BYTES};

/// Maximum pre-KDF `bcrypt_pbkdf` rounds allowed on untrusted OpenSSH private keys (`1024`).
pub const MAX_OPENSSH_BCRYPT_ROUNDS: u32 = 1024;
/// Default `bcrypt_pbkdf` rounds for OpenSSH private key encryption (`16`).
pub const DEFAULT_OPENSSH_BCRYPT_ROUNDS: u32 = 16;
/// Maximum number of message bytes accepted by [`sign_ssh_message`] (`64` KiB).
///
/// This bounds untrusted sign input before any key decryption or signing work runs.
pub const MAX_SSH_SIGN_DATA_BYTES: usize = 64 * 1024;
/// Maximum byte length of a caller-supplied OpenSSH comment (`1024`).
///
/// Validated before any key processing in [`derive_openssh_public_key_line`].
pub const MAX_OPENSSH_COMMENT_BYTES: usize = 1024;
/// Maximum byte length of an OpenSSH key passphrase (`4096`).
///
/// Validated before any `bcrypt_pbkdf` / key decryption work.
pub const MAX_OPENSSH_PASSPHRASE_BYTES: usize = 4096;

/// Reject an over-long OpenSSH passphrase before any KDF or decryption work.
///
/// # Errors
/// Returns [`SealError::Oversized`] when `passphrase` exceeds
/// [`MAX_OPENSSH_PASSPHRASE_BYTES`].
fn validate_openssh_passphrase(passphrase: Option<&[u8]>) -> Result<(), SealError> {
    if passphrase.is_some_and(|pw| pw.len() > MAX_OPENSSH_PASSPHRASE_BYTES) {
        return Err(SealError::Oversized);
    }
    Ok(())
}

/// Reject an over-long or control-bearing OpenSSH comment before any key work.
///
/// # Errors
/// Returns [`SealError::Oversized`] when `comment` exceeds
/// [`MAX_OPENSSH_COMMENT_BYTES`], or [`SealError::InvalidInput`] when it
/// contains ASCII or Unicode control characters (including `\r` and `\n`).
fn validate_openssh_comment(comment: &str) -> Result<(), SealError> {
    if comment.len() > MAX_OPENSSH_COMMENT_BYTES {
        return Err(SealError::Oversized);
    }
    if comment.bytes().any(|b| b < 0x20 || b == 0x7F) || comment.chars().any(char::is_control) {
        return Err(SealError::InvalidInput);
    }
    Ok(())
}

/// Maximum byte length of an OpenSSH public key line accepted by
/// [`openssh_public_key_matches`] (`8192`).
const MAX_OPENSSH_PUBLIC_LINE_BYTES: usize = 8192;

/// OpenSSH wire signature produced by [`sign_ssh_message`], with its public key material.
///
/// The `signature` field is the standard OpenSSH wire signature blob
/// (`string(alg_name) || string(sig_blob)` per RFC 4253 / RFC 5656 / RFC 8332 / RFC 8709).
/// It never contains private key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSignatureOutput {
    /// OpenSSH wire signature blob: `string(alg_name) || string(sig_blob)`.
    pub signature: Vec<u8>,
    /// Canonical OpenSSH wire public key blob for the signing key.
    pub public_key: Vec<u8>,
    /// Canonical SSH signature algorithm name (e.g. `"ssh-ed25519"`).
    pub algorithm: &'static str,
}

const OPENSSH_MAGIC: &[u8; 15] = b"openssh-key-v1\0";
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_SECP521R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const OID_X25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.110");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

/// Return `true` if an `OPENSSH PRIVATE KEY` PEM uses a cipher other than `"none"`.
///
/// Enforces `<= 2 MiB` bounds and header framing without running any KDF.
///
/// # Errors
/// Returns [`SealError::InvalidInput`], [`SealError::Oversized`], or [`SealError::Corrupt`].
pub fn is_openssh_private_key_encrypted(pem_bytes: &[u8]) -> Result<bool, SealError> {
    if pem_bytes.is_empty() {
        return Err(SealError::InvalidInput);
    }
    if pem_bytes.len() > MAX_CRYPTO_FILE_BYTES {
        return Err(SealError::Oversized);
    }
    let der = decode_openssh_pem_armor(pem_bytes)?;
    let mut r = SshCursor::new(&der);
    if r.take(OPENSSH_MAGIC.len())? != OPENSSH_MAGIC {
        return Err(SealError::Corrupt);
    }
    let ciphername = r.read_utf8()?;
    Ok(ciphername != "none")
}

/// Parse and (if encrypted) decrypt an `OPENSSH PRIVATE KEY` PEM into [`UnifiedKeyMaterial`].
///
/// Enforces size (`<= 2 MiB`) and pre-KDF `bcrypt_pbkdf` rounds (`<= 1024`) bounds, supports
/// `none`, `aes256-ctr`, `aes256-cbc`, `aes256-gcm@openssh.com`, and
/// `chacha20-poly1305@openssh.com`, and converts the decrypted key into canonical PKCS#8 DER +
/// OpenSSH wire public key blob.
///
/// # Errors
/// Returns [`SealError::Oversized`], [`SealError::FipsDisallowed`],
/// [`SealError::AuthenticationFailed`], [`SealError::UnsupportedCipher`], or [`SealError::Corrupt`].
pub fn decrypt_openssh_private_key(
    pem_bytes: &[u8],
    passphrase: Option<&[u8]>,
    fips_mode: bool,
) -> Result<UnifiedKeyMaterial, SealError> {
    validate_openssh_passphrase(passphrase)?;
    if pem_bytes.is_empty() {
        return Err(SealError::InvalidInput);
    }
    if pem_bytes.len() > MAX_CRYPTO_FILE_BYTES {
        return Err(SealError::Oversized);
    }

    let der = decode_openssh_pem_armor(pem_bytes)?;
    let mut r = SshCursor::new(&der);
    if r.take(OPENSSH_MAGIC.len())? != OPENSSH_MAGIC {
        return Err(SealError::Corrupt);
    }

    let ciphername = r.read_utf8()?;
    let kdfname = r.read_utf8()?;
    let kdfoptions = r.read_bytes()?;
    let num_keys = r.read_u32()?;
    if num_keys != 1 {
        return Err(SealError::UnsupportedFormat);
    }
    let pub_blob = r.read_bytes()?.to_vec();
    let encrypted = r.read_bytes()?;
    let trailing = r.take_remaining();

    if fips_mode && ciphername == "chacha20-poly1305@openssh.com" {
        return Err(SealError::FipsDisallowed(
            "chacha20-poly1305@openssh.com is disallowed in FIPS mode",
        ));
    }

    let plaintext = decrypt_openssh_section(
        ciphername, kdfname, kdfoptions, encrypted, trailing, passphrase,
    )?;

    let block_size = match ciphername {
        "none" | "chacha20-poly1305@openssh.com" => 8usize,
        "aes256-ctr" | "aes256-cbc" | "aes256-gcm@openssh.com" => 16usize,
        _ => return Err(SealError::UnsupportedCipher),
    };

    let mut pr = SshCursor::new(&plaintext);
    let check1 = pr.read_u32_bytes()?;
    let check2 = pr.read_u32_bytes()?;
    if !bool::from(check1.ct_eq(&check2)) {
        return Err(SealError::AuthenticationFailed);
    }

    let key_type = pr.read_utf8()?;
    let (key_kind, pkcs8_der, comment) =
        parse_private_key_fields(key_type, &mut pr, &pub_blob, fips_mode)?;
    validate_openssh_comment(&comment)?;

    // Strictly verify OpenSSH padding bytes (1, 2, 3, ..., k).
    let pad = pr.take_remaining();
    if pad.len() >= block_size {
        return Err(SealError::Corrupt);
    }
    for (idx, &b) in pad.iter().enumerate() {
        let expected = u8::try_from(idx + 1).map_err(|_| SealError::Corrupt)?;
        if b != expected {
            return Err(SealError::Corrupt);
        }
    }

    Ok(UnifiedKeyMaterial {
        key_kind,
        public_key: Some(pub_blob),
        private_key: Some(SecretBytes::from_zeroizing(pkcs8_der)),
        comment,
    })
}

/// Encrypt (or serialize unencrypted if `passphrase` is `None`) [`UnifiedKeyMaterial`] into an
/// `OPENSSH PRIVATE KEY` PEM string.
///
/// Uses `aes256-gcm@openssh.com` + `bcrypt` (`16` rounds) when `passphrase` is `Some`.
///
/// # Errors
/// Returns [`SealError::FipsDisallowed`] when `fips_mode == true` and either a non-FIPS key
/// algorithm or encrypted `bcrypt` export is requested, or [`SealError::InvalidInput`] /
/// [`SealError::Corrupt`].
pub fn encrypt_openssh_private_key(
    material: &UnifiedKeyMaterial,
    passphrase: Option<&[u8]>,
    fips_mode: bool,
) -> Result<Zeroizing<String>, SealError> {
    encrypt_openssh_private_key_with_rounds(
        material,
        passphrase,
        DEFAULT_OPENSSH_BCRYPT_ROUNDS,
        fips_mode,
    )
}

/// Encrypt (or serialize unencrypted if `passphrase` is `None`) [`UnifiedKeyMaterial`] into an
/// `OPENSSH PRIVATE KEY` PEM string with explicit `bcrypt_pbkdf` rounds (`1..=1024`).
///
/// # Errors
/// Returns [`SealError::FipsDisallowed`], [`SealError::InvalidInput`], [`SealError::Corrupt`],
/// or [`SealError::RngFailure`].
pub fn encrypt_openssh_private_key_with_rounds(
    material: &UnifiedKeyMaterial,
    passphrase: Option<&[u8]>,
    rounds: u32,
    fips_mode: bool,
) -> Result<Zeroizing<String>, SealError> {
    if fips_mode && !material.key_kind.is_fips_allowed() {
        return Err(SealError::FipsDisallowed(
            "non-FIPS key algorithm cannot be exported in FIPS mode",
        ));
    }
    if fips_mode && passphrase.is_some() {
        return Err(SealError::FipsDisallowed(
            "bcrypt-pbkdf encrypted OpenSSH export is disallowed in FIPS mode",
        ));
    }
    if material.comment.len() > 256 || material.comment.bytes().any(|b| b == 0) {
        return Err(SealError::InvalidInput);
    }
    let priv_bytes = material
        .private_key
        .as_ref()
        .ok_or(SealError::InvalidInput)?;

    let (pub_blob, mut priv_section) = build_openssh_blobs_from_pkcs8(
        material.key_kind,
        priv_bytes.expose(),
        &material.comment,
        fips_mode,
    )?;

    let (ciphername, kdfname, kdfoptions, encrypted_section, tag_opt) = match passphrase {
        None => {
            apply_openssh_padding(&mut priv_section, 8);
            (
                "none",
                "none",
                Vec::new(),
                std::mem::take(&mut *priv_section),
                None,
            )
        }
        Some(pw) => {
            if pw.is_empty() || rounds == 0 || rounds > MAX_OPENSSH_BCRYPT_ROUNDS {
                return Err(SealError::InvalidInput);
            }
            apply_openssh_padding(&mut priv_section, 16);
            let mut salt = [0u8; 16];
            getrandom::fill(&mut salt).map_err(|_| SealError::RngFailure)?;
            let mut kdf_opts = Vec::with_capacity(4 + 16 + 4);
            push_ssh_string(&mut kdf_opts, &salt)?;
            kdf_opts.extend_from_slice(&rounds.to_be_bytes());

            let mut derived = Zeroizing::new([0u8; 44]);
            bcrypt_pbkdf(pw, &salt, rounds, &mut *derived).map_err(|_| SealError::Corrupt)?;
            let key: &[u8; 32] = derived[..32].try_into().map_err(|_| SealError::Corrupt)?;
            let iv: &[u8; 12] = derived[32..44].try_into().map_err(|_| SealError::Corrupt)?;
            let aead = <Aes256Gcm as AeadKeyInit>::new(key.into());
            let ct_and_tag = aead
                .encrypt(iv.into(), priv_section.as_slice())
                .map_err(|_| SealError::Corrupt)?;
            if ct_and_tag.len() < 16 {
                return Err(SealError::Corrupt);
            }
            let split = ct_and_tag.len() - 16;
            let ct = ct_and_tag[..split].to_vec();
            let mut tag = [0u8; 16];
            tag.copy_from_slice(&ct_and_tag[split..]);
            ("aes256-gcm@openssh.com", "bcrypt", kdf_opts, ct, Some(tag))
        }
    };

    let mut out = Zeroizing::new(Vec::with_capacity(256 + encrypted_section.len()));
    out.extend_from_slice(OPENSSH_MAGIC);
    push_ssh_string(&mut out, ciphername.as_bytes())?;
    push_ssh_string(&mut out, kdfname.as_bytes())?;
    push_ssh_string(&mut out, &kdfoptions)?;
    out.extend_from_slice(&1u32.to_be_bytes());
    push_ssh_string(&mut out, &pub_blob)?;
    push_ssh_string(&mut out, &encrypted_section)?;
    if let Some(tag) = tag_opt {
        out.extend_from_slice(&tag);
    }

    let pem = pem_rfc7468::encode_string("OPENSSH PRIVATE KEY", pem_rfc7468::LineEnding::LF, &out)
        .map_err(|_| SealError::Corrupt)?;
    Ok(Zeroizing::new(pem))
}

/// Format an OpenSSH public key line (`<key-type> <base64>[ <comment>]`) from [`UnifiedKeyMaterial`].
///
/// Accepts either OpenSSH wire public blobs or X.509 SPKI DER public keys inside `material.public_key`.
///
/// # Errors
/// Returns [`SealError::InvalidInput`] if `public_key` is missing or symmetric, or
/// [`SealError::Corrupt`] if the public key encoding is invalid.
pub fn format_openssh_public_key(material: &UnifiedKeyMaterial) -> Result<String, SealError> {
    if material.key_kind.is_symmetric() || matches!(material.key_kind, KeyKind::X25519) {
        return Err(SealError::InvalidInput);
    }
    if material.comment.len() > 256
        || material.comment.bytes().any(|b| b < 0x20 || b == 0x7F)
        || material.comment.chars().any(char::is_control)
    {
        return Err(SealError::InvalidInput);
    }
    let raw_pub = material
        .public_key
        .as_deref()
        .ok_or(SealError::InvalidInput)?;
    let (key_type, wire_blob) = ensure_openssh_pub_blob(material.key_kind, raw_pub)?;
    let b64 = B64.encode(&wire_blob);
    if material.comment.is_empty() {
        Ok(format!("{key_type} {b64}"))
    } else {
        Ok(format!("{key_type} {b64} {}", material.comment))
    }
}

/// Derive the canonical single-line OpenSSH public key for a PEM private key.
///
/// Parses/decrypts an `OPENSSH PRIVATE KEY` PEM via [`decrypt_openssh_private_key`], or an
/// unencrypted PKCS#8/SEC1 PEM via `decode_plain_private_key_pem` +
/// `unified_key_from_pkcs8_der` when `passphrase` is `None`. All temporary key buffers are
/// held in zeroizing storage and wiped on drop.
///
/// `comment`, when `Some`, replaces any comment stored in (or alongside) the private key;
/// when `None`, the private key's own comment (if any) is used.
///
/// # Errors
/// Returns [`SealError::InvalidInput`] for empty input, a passphrase supplied for a plain
/// PEM, or an invalid comment; [`SealError::Oversized`] for oversized input;
/// [`SealError::FipsDisallowed`] when `fips` disallows the key algorithm; or the errors of
/// the underlying OpenSSH/PKCS#8 parsers (including [`SealError::AuthenticationFailed`]
/// for a wrong passphrase).
pub fn derive_openssh_public_key_line(
    private_key_pem: &[u8],
    passphrase: Option<&[u8]>,
    comment: Option<&str>,
    fips: bool,
) -> Result<String, SealError> {
    validate_openssh_passphrase(passphrase)?;
    if let Some(comment) = comment {
        validate_openssh_comment(comment)?;
    }
    let mut material = load_private_key_material(private_key_pem, passphrase, fips)?;
    if let Some(comment) = comment {
        comment.clone_into(&mut material.comment);
    }
    format_openssh_public_key(&material)
}

/// Check whether an OpenSSH public key line matches a wire public key blob.
///
/// Parses `expected_pub_line` as `<alg> <base64>[ <comment>]` (bounded length, no control
/// characters), verifies the algorithm token matches the wire blob's leading SSH string,
/// and compares the decoded bytes against `wire_public_blob` in constant time.
///
/// # Errors
/// Returns [`SealError::InvalidInput`] for an empty, control-bearing, or malformed line,
/// [`SealError::Oversized`] for an over-long line, or [`SealError::Corrupt`] if the wire
/// blob's leading SSH string cannot be read. A well-formed line that simply does not match
/// yields `Ok(false)`.
pub fn openssh_public_key_matches(
    expected_pub_line: &str,
    wire_public_blob: &[u8],
) -> Result<bool, SealError> {
    let (alg_token, b64_token) = parse_expected_public_line(expected_pub_line)?;
    if wire_public_blob.is_empty() {
        return Err(SealError::Corrupt);
    }
    if wire_public_blob.len() > MAX_CRYPTO_FILE_BYTES {
        return Err(SealError::Oversized);
    }
    let wire_alg = SshCursor::new(wire_public_blob).read_utf8()?;

    if alg_token != wire_alg {
        return Ok(false);
    }
    let decoded = B64
        .decode(&b64_token)
        .map_err(|_| SealError::InvalidInput)?;
    if decoded.len() > MAX_CRYPTO_FILE_BYTES {
        return Err(SealError::Oversized);
    }
    Ok(bool::from(decoded.as_slice().ct_eq(wire_public_blob)))
}

/// Split an expected public key line into its algorithm and base64 tokens,
/// validating the optional comment portion with [`validate_openssh_comment`].
fn parse_expected_public_line(expected_pub_line: &str) -> Result<(String, String), SealError> {
    if expected_pub_line.is_empty() {
        return Err(SealError::InvalidInput);
    }
    if expected_pub_line.len() > MAX_OPENSSH_PUBLIC_LINE_BYTES {
        return Err(SealError::Oversized);
    }
    if expected_pub_line.bytes().any(|b| b < 0x20 || b == 0x7F)
        || expected_pub_line.chars().any(char::is_control)
    {
        return Err(SealError::InvalidInput);
    }
    if expected_pub_line.starts_with(' ') {
        return Err(SealError::InvalidInput);
    }
    let (alg_token, rest) = expected_pub_line
        .split_once(' ')
        .ok_or(SealError::InvalidInput)?;
    if alg_token.is_empty() || rest.is_empty() {
        return Err(SealError::InvalidInput);
    }
    let rest_after_alg = rest.trim_start_matches(' ');
    let (b64_token, comment) = match rest_after_alg.split_once(' ') {
        Some((b64_token, raw_comment)) => (b64_token, Some(raw_comment)),
        None => (rest_after_alg, None),
    };
    if b64_token.is_empty() {
        return Err(SealError::InvalidInput);
    }
    if let Some(raw_comment) = comment {
        validate_openssh_comment(raw_comment)?;
    }
    Ok((alg_token.to_owned(), b64_token.to_owned()))
}

/// Fully validate an expected public key line before any key processing:
/// bounded length, `<alg> <base64>[ <comment>]` shape, a decodable base64
/// wire blob whose leading SSH algorithm string matches the algorithm
/// token, and a legal comment.
fn validate_expected_public_key(expected_public_key: &str, fips: bool) -> Result<(), SealError> {
    let (alg_token, b64_token) = parse_expected_public_line(expected_public_key)?;
    let decoded = B64
        .decode(&b64_token)
        .map_err(|_| SealError::InvalidInput)?;
    if decoded.is_empty() {
        return Err(SealError::InvalidInput);
    }
    if decoded.len() > MAX_CRYPTO_FILE_BYTES {
        return Err(SealError::Oversized);
    }
    let mut cursor = SshCursor::new(&decoded);
    let wire_alg = cursor.read_utf8().map_err(|_| SealError::InvalidInput)?;
    if alg_token != wire_alg {
        return Err(SealError::InvalidInput);
    }
    match wire_alg {
        "ssh-ed25519" => {
            let key_bytes = cursor.read_bytes().map_err(|_| SealError::InvalidInput)?;
            if cursor.remaining() != 0 {
                return Err(SealError::InvalidInput);
            }
            let key_arr: [u8; 32] = key_bytes.try_into().map_err(|_| SealError::InvalidInput)?;
            let vk = VerifyingKey::from_bytes(&key_arr).map_err(|_| SealError::InvalidInput)?;
            if VerifyingKey::from(vk.to_edwards()).to_bytes() != key_arr {
                return Err(SealError::InvalidInput);
            }
            if fips {
                return Err(SealError::FipsDisallowed(
                    "Ed25519 is disallowed in FIPS mode",
                ));
            }
        }
        "ecdsa-sha2-nistp256" => {
            let curve = cursor.read_utf8().map_err(|_| SealError::InvalidInput)?;
            if curve != "nistp256" {
                return Err(SealError::InvalidInput);
            }
            let point = cursor.read_bytes().map_err(|_| SealError::InvalidInput)?;
            if cursor.remaining() != 0 {
                return Err(SealError::InvalidInput);
            }
            P256PublicKey::from_sec1_bytes(point).map_err(|_| SealError::InvalidInput)?;
        }
        _ => return Err(SealError::UnsupportedAlgorithm),
    }
    Ok(())
}

/// Sign a bounded message with an OpenSSH or plain PKCS#8 PEM private key.
///
/// Rejects empty `data` and `data` longer than [`MAX_SSH_SIGN_DATA_BYTES`] before any key
/// work. Decrypts/parses the private key strictly inside zeroizing buffers, enforcing
/// `fips` (disallowing Ed25519 and other non-FIPS algorithms when `fips == true`, matching
/// existing `vaelguard-seal` FIPS policy). `expected_public_key` is required: the
/// derived OpenSSH public key is verified against it with
/// [`openssh_public_key_matches`] *before* signing; an empty or mismatched
/// value fails closed.
///
/// Ed25519 (`"ssh-ed25519"`) and ECDSA P-256 (`"ecdsa-sha2-nistp256"`) signing are
/// supported. Other key kinds (including RSA, because the `rsa` crate's `pkcs1v15`
/// signing feature is not enabled by this crate's existing dependencies, and
/// ECDSA P-384/P-521) return [`SealError::UnsupportedAlgorithm`]. Private key material is
/// never returned or formatted in errors or `Debug` output.
///
/// # Errors
/// Returns [`SealError::InvalidInput`] for empty `data` or a public key mismatch,
/// [`SealError::Oversized`] for over-long `data`, [`SealError::FipsDisallowed`] when
/// `fips` disallows the key algorithm, [`SealError::UnsupportedAlgorithm`] for unsupported
/// key kinds, or the errors of the underlying parsers (including
/// [`SealError::AuthenticationFailed`] for a wrong passphrase).
pub fn sign_ssh_message(
    private_key_pem: &[u8],
    passphrase: Option<&[u8]>,
    expected_public_key: &str,
    data: &[u8],
    fips: bool,
) -> Result<SshSignatureOutput, SealError> {
    validate_openssh_passphrase(passphrase)?;
    // Validate the expected public key (shape, base64 wire blob, comment)
    // before any key parsing or `bcrypt_pbkdf` work can run.
    validate_expected_public_key(expected_public_key, fips)?;
    if data.is_empty() {
        return Err(SealError::InvalidInput);
    }
    if data.len() > MAX_SSH_SIGN_DATA_BYTES {
        return Err(SealError::Oversized);
    }

    let material = load_private_key_material(private_key_pem, passphrase, fips)?;
    let raw_pub = material
        .public_key
        .as_deref()
        .ok_or(SealError::InvalidInput)?;
    let (_key_type, ssh_public_blob) = ensure_openssh_pub_blob(material.key_kind, raw_pub)?;

    if !openssh_public_key_matches(expected_public_key, &ssh_public_blob)? {
        return Err(SealError::InvalidInput);
    }

    let data_zeroizing = Zeroizing::new(data.to_vec());
    let priv_der = material
        .private_key
        .as_ref()
        .ok_or(SealError::InvalidInput)?;
    match material.key_kind {
        KeyKind::Ed25519 => {
            if fips {
                return Err(SealError::FipsDisallowed(
                    "Ed25519 is disallowed in FIPS mode",
                ));
            }
            sign_ssh_ed25519(
                priv_der.expose(),
                data_zeroizing.as_slice(),
                ssh_public_blob,
            )
        }
        KeyKind::EcP256 => sign_ssh_ecdsa_p256(
            priv_der.expose(),
            data_zeroizing.as_slice(),
            ssh_public_blob,
        ),
        _ => Err(SealError::UnsupportedAlgorithm),
    }
}

fn load_private_key_material(
    private_key_pem: &[u8],
    passphrase: Option<&[u8]>,
    fips: bool,
) -> Result<UnifiedKeyMaterial, SealError> {
    validate_openssh_passphrase(passphrase)?;
    if private_key_pem.is_empty() {
        return Err(SealError::InvalidInput);
    }
    if private_key_pem.len() > MAX_CRYPTO_FILE_BYTES {
        return Err(SealError::Oversized);
    }
    if is_openssh_private_key_pem(private_key_pem) {
        return decrypt_openssh_private_key(private_key_pem, passphrase, fips);
    }
    if passphrase.is_some() {
        return Err(SealError::InvalidInput);
    }
    let pkcs8_der = decode_plain_private_key_pem(private_key_pem, fips)?;
    unified_key_from_pkcs8_der(&pkcs8_der, KeyUsage::Ssh, "", fips)
}

fn is_openssh_private_key_pem(pem_bytes: &[u8]) -> bool {
    std::str::from_utf8(pem_bytes).is_ok_and(|text| {
        text.trim_start()
            .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
    })
}

fn make_ssh_signature_output(
    algorithm: &'static str,
    sig_blob: &[u8],
    ssh_public_blob: Vec<u8>,
) -> Result<SshSignatureOutput, SealError> {
    let mut signature = Vec::with_capacity(4 + algorithm.len() + 4 + sig_blob.len());
    push_ssh_string(&mut signature, algorithm.as_bytes())?;
    push_ssh_string(&mut signature, sig_blob)?;
    Ok(SshSignatureOutput {
        signature,
        public_key: ssh_public_blob,
        algorithm,
    })
}

fn sign_ssh_ed25519(
    pkcs8_der: &[u8],
    data: &[u8],
    ssh_public_blob: Vec<u8>,
) -> Result<SshSignatureOutput, SealError> {
    let seed = extract_ed25519_seed(pkcs8_der)?;
    let signing_key = SigningKey::from_bytes(&seed);
    let sig = signing_key.sign(data);
    make_ssh_signature_output("ssh-ed25519", &sig.to_bytes(), ssh_public_blob)
}

fn extract_ed25519_seed(pkcs8_der: &[u8]) -> Result<Zeroizing<[u8; 32]>, SealError> {
    let pki = PrivateKeyInfoRef::from_der(pkcs8_der).map_err(|_| SealError::Corrupt)?;
    if pki.algorithm.oid != OID_ED25519 || pki.algorithm.parameters.is_some() {
        return Err(SealError::Corrupt);
    }
    let octets =
        <&OctetStringRef>::from_der(pki.private_key.as_bytes()).map_err(|_| SealError::Corrupt)?;
    if octets.as_bytes().len() != 32 {
        return Err(SealError::Corrupt);
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(octets.as_bytes());
    Ok(seed)
}

fn sign_ssh_ecdsa_p256(
    pkcs8_der: &[u8],
    data: &[u8],
    ssh_public_blob: Vec<u8>,
) -> Result<SshSignatureOutput, SealError> {
    let secret = P256SecretKey::from_pkcs8_der(pkcs8_der).map_err(|_| SealError::Corrupt)?;
    let scalar = Zeroizing::new(secret.to_bytes());
    let signing_key =
        p256::ecdsa::SigningKey::from_slice(&scalar).map_err(|_| SealError::Corrupt)?;
    let sig: p256::ecdsa::Signature = signing_key.try_sign(data).map_err(|_| SealError::Corrupt)?;
    let mut sig_blob = Vec::with_capacity(4 + 33 + 4 + 33);
    push_ssh_mpint(&mut sig_blob, &sig.r().to_bytes())?;
    push_ssh_mpint(&mut sig_blob, &sig.s().to_bytes())?;
    make_ssh_signature_output("ecdsa-sha2-nistp256", &sig_blob, ssh_public_blob)
}

fn decrypt_openssh_section(
    ciphername: &str,
    kdfname: &str,
    kdfoptions: &[u8],
    encrypted: &[u8],
    trailing: &[u8],
    passphrase: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    if ciphername == "none" {
        if kdfname != "none" || !kdfoptions.is_empty() || !trailing.is_empty() {
            return Err(SealError::Corrupt);
        }
        return Ok(Zeroizing::new(encrypted.to_vec()));
    }

    if kdfname != "bcrypt" {
        return Err(SealError::UnsupportedKdf);
    }
    let mut kr = SshCursor::new(kdfoptions);
    let salt = kr.read_bytes()?;
    let rounds = kr.read_u32()?;
    if kr.remaining() != 0 {
        return Err(SealError::Corrupt);
    }
    if salt.is_empty()
        || salt.len() > MAX_KDF_SALT_BYTES
        || rounds == 0
        || rounds > MAX_OPENSSH_BCRYPT_ROUNDS
    {
        return Err(SealError::Oversized);
    }
    let pw = passphrase.ok_or(SealError::AuthenticationFailed)?;
    if pw.is_empty() {
        return Err(SealError::AuthenticationFailed);
    }

    match ciphername {
        "aes256-ctr" => {
            if !trailing.is_empty() || encrypted.is_empty() || !encrypted.len().is_multiple_of(16) {
                return Err(SealError::Corrupt);
            }
            let mut derived = Zeroizing::new([0u8; 48]);
            bcrypt_pbkdf(pw, salt, rounds, &mut *derived).map_err(|_| SealError::Corrupt)?;
            let key: &[u8; 32] = derived[..32].try_into().map_err(|_| SealError::Corrupt)?;
            let iv: &[u8; 16] = derived[32..48].try_into().map_err(|_| SealError::Corrupt)?;
            let mut buf = Zeroizing::new(encrypted.to_vec());
            let mut cipher = Ctr128BE::<Aes256>::new(key.into(), iv.into());
            cipher.apply_keystream(&mut buf);
            Ok(buf)
        }
        "aes256-cbc" => {
            if !trailing.is_empty() || encrypted.is_empty() || !encrypted.len().is_multiple_of(16) {
                return Err(SealError::Corrupt);
            }
            let mut derived = Zeroizing::new([0u8; 48]);
            bcrypt_pbkdf(pw, salt, rounds, &mut *derived).map_err(|_| SealError::Corrupt)?;
            let key: &[u8; 32] = derived[..32].try_into().map_err(|_| SealError::Corrupt)?;
            let iv: &[u8; 16] = derived[32..48].try_into().map_err(|_| SealError::Corrupt)?;
            let mut buf = Zeroizing::new(encrypted.to_vec());
            let dec = cbc::Decryptor::<Aes256>::new(key.into(), iv.into());
            dec.decrypt_padded::<NoPadding>(&mut buf)
                .map_err(|_| SealError::AuthenticationFailed)?;
            Ok(buf)
        }
        "aes256-gcm@openssh.com" => {
            if trailing.len() != 16 || encrypted.is_empty() || !encrypted.len().is_multiple_of(16) {
                return Err(SealError::Corrupt);
            }
            let mut derived = Zeroizing::new([0u8; 44]);
            bcrypt_pbkdf(pw, salt, rounds, &mut *derived).map_err(|_| SealError::Corrupt)?;
            let key: &[u8; 32] = derived[..32].try_into().map_err(|_| SealError::Corrupt)?;
            let iv: &[u8; 12] = derived[32..44].try_into().map_err(|_| SealError::Corrupt)?;
            let mut combined = Zeroizing::new(Vec::with_capacity(encrypted.len() + 16));
            combined.extend_from_slice(encrypted);
            combined.extend_from_slice(trailing);
            let aead = <Aes256Gcm as AeadKeyInit>::new(key.into());
            let pt = aead
                .decrypt(iv.into(), combined.as_slice())
                .map_err(|_| SealError::AuthenticationFailed)?;
            Ok(Zeroizing::new(pt))
        }
        "chacha20-poly1305@openssh.com" => {
            if trailing.len() != 16 || encrypted.is_empty() || !encrypted.len().is_multiple_of(8) {
                return Err(SealError::Corrupt);
            }
            let mut derived = Zeroizing::new([0u8; 64]);
            bcrypt_pbkdf(pw, salt, rounds, &mut *derived).map_err(|_| SealError::Corrupt)?;
            let key1: &[u8; 32] = derived[..32].try_into().map_err(|_| SealError::Corrupt)?;
            let mut cipher = ChaCha20::new(key1.into(), &[0u8; 12].into());
            let mut poly_key_block = Zeroizing::new([0u8; 64]);
            cipher.apply_keystream(&mut *poly_key_block);
            let poly_key: &[u8; 32] = poly_key_block[..32]
                .try_into()
                .map_err(|_| SealError::Corrupt)?;
            let computed_tag = Poly1305::new(poly_key.into()).compute_unpadded(encrypted);
            if !bool::from(computed_tag.as_slice().ct_eq(trailing)) {
                return Err(SealError::AuthenticationFailed);
            }
            let mut buf = Zeroizing::new(encrypted.to_vec());
            cipher.apply_keystream(&mut buf);
            Ok(buf)
        }
        _ => Err(SealError::UnsupportedCipher),
    }
}

fn parse_private_key_fields(
    key_type: &str,
    pr: &mut SshCursor<'_>,
    outer_pub_blob: &[u8],
    fips_mode: bool,
) -> Result<(KeyKind, Zeroizing<Vec<u8>>, String), SealError> {
    match key_type {
        "ssh-ed25519" => parse_openssh_ed25519_fields(pr, outer_pub_blob, fips_mode),
        "ecdsa-sha2-nistp256" => {
            let curve = pr.read_utf8()?;
            let q = pr.read_bytes()?;
            let d = pr.read_bytes()?;
            if curve != "nistp256" || q.len() != 65 || q[0] != 0x04 {
                return Err(SealError::Corrupt);
            }
            let comment = pr.read_utf8()?.to_owned();
            validate_openssh_comment(&comment)?;
            let scalar = left_pad_scalar::<32>(d)?;
            let sk = P256SecretKey::from_slice(&*scalar).map_err(|_| SealError::Corrupt)?;
            let sec1 = sk.public_key().to_sec1_bytes();
            if !bool::from(sec1.ct_eq(q)) {
                return Err(SealError::Corrupt);
            }
            let mut expected_pub = Vec::with_capacity(4 + 19 + 4 + 8 + 4 + 65);
            push_ssh_string(&mut expected_pub, b"ecdsa-sha2-nistp256")?;
            push_ssh_string(&mut expected_pub, b"nistp256")?;
            push_ssh_string(&mut expected_pub, &sec1)?;
            if expected_pub.len() != outer_pub_blob.len()
                || !bool::from(expected_pub.ct_eq(outer_pub_blob))
            {
                return Err(SealError::Corrupt);
            }
            let pkcs8_doc = sk.to_pkcs8_der().map_err(|_| SealError::Corrupt)?;
            Ok((
                KeyKind::EcP256,
                Zeroizing::new(pkcs8_doc.as_bytes().to_vec()),
                comment,
            ))
        }
        "ecdsa-sha2-nistp384" => {
            let curve = pr.read_utf8()?;
            let q = pr.read_bytes()?;
            let d = pr.read_bytes()?;
            if curve != "nistp384" || q.len() != 97 || q[0] != 0x04 {
                return Err(SealError::Corrupt);
            }
            let comment = pr.read_utf8()?.to_owned();
            validate_openssh_comment(&comment)?;
            let scalar = left_pad_scalar::<48>(d)?;
            let sk = P384SecretKey::from_slice(&*scalar).map_err(|_| SealError::Corrupt)?;
            let sec1 = sk.public_key().to_sec1_bytes();
            if !bool::from(sec1.ct_eq(q)) {
                return Err(SealError::Corrupt);
            }
            let mut expected_pub = Vec::with_capacity(4 + 19 + 4 + 8 + 4 + 97);
            push_ssh_string(&mut expected_pub, b"ecdsa-sha2-nistp384")?;
            push_ssh_string(&mut expected_pub, b"nistp384")?;
            push_ssh_string(&mut expected_pub, &sec1)?;
            if expected_pub.len() != outer_pub_blob.len()
                || !bool::from(expected_pub.ct_eq(outer_pub_blob))
            {
                return Err(SealError::Corrupt);
            }
            let sk_bytes = Zeroizing::new(sk.to_bytes());
            let pkcs8_der = encode_sec1_pkcs8(OID_SECP384R1, sk_bytes.as_slice(), &sec1)?;
            Ok((KeyKind::EcP384, pkcs8_der, comment))
        }
        "ecdsa-sha2-nistp521" => {
            let curve = pr.read_utf8()?;
            let q = pr.read_bytes()?;
            let d = pr.read_bytes()?;
            if curve != "nistp521" || q.len() != 133 || q[0] != 0x04 {
                return Err(SealError::Corrupt);
            }
            let comment = pr.read_utf8()?.to_owned();
            validate_openssh_comment(&comment)?;
            let scalar = left_pad_scalar::<66>(d)?;
            let sk = P521SecretKey::from_slice(&*scalar).map_err(|_| SealError::Corrupt)?;
            let sec1 = sk.public_key().to_sec1_bytes();
            if !bool::from(sec1.ct_eq(q)) {
                return Err(SealError::Corrupt);
            }
            let mut expected_pub = Vec::with_capacity(4 + 19 + 4 + 8 + 4 + 133);
            push_ssh_string(&mut expected_pub, b"ecdsa-sha2-nistp521")?;
            push_ssh_string(&mut expected_pub, b"nistp521")?;
            push_ssh_string(&mut expected_pub, &sec1)?;
            if expected_pub.len() != outer_pub_blob.len()
                || !bool::from(expected_pub.ct_eq(outer_pub_blob))
            {
                return Err(SealError::Corrupt);
            }
            let sk_bytes = Zeroizing::new(sk.to_bytes());
            let pkcs8_der = encode_sec1_pkcs8(OID_SECP521R1, sk_bytes.as_slice(), &sec1)?;
            Ok((KeyKind::EcP521, pkcs8_der, comment))
        }
        "ssh-rsa" => parse_openssh_rsa_fields(pr, outer_pub_blob, fips_mode),
        _ => Err(SealError::UnsupportedFormat),
    }
}

fn parse_openssh_ed25519_fields(
    pr: &mut SshCursor<'_>,
    outer_pub_blob: &[u8],
    fips_mode: bool,
) -> Result<(KeyKind, Zeroizing<Vec<u8>>, String), SealError> {
    if fips_mode {
        return Err(SealError::FipsDisallowed(
            "Ed25519 is disallowed in FIPS mode",
        ));
    }
    let pk_bytes = pr.read_bytes()?;
    let sk_64 = pr.read_bytes()?;
    if pk_bytes.len() != 32 || sk_64.len() != 64 {
        return Err(SealError::Corrupt);
    }
    let comment = pr.read_utf8()?.to_owned();
    validate_openssh_comment(&comment)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&sk_64[..32]);
    let derived = SigningKey::from_bytes(&seed).verifying_key();
    if !bool::from(derived.as_bytes().ct_eq(pk_bytes))
        || !bool::from(derived.as_bytes().ct_eq(&sk_64[32..64]))
    {
        return Err(SealError::Corrupt);
    }
    let mut expected_pub = Vec::with_capacity(4 + 11 + 4 + 32);
    push_ssh_string(&mut expected_pub, b"ssh-ed25519")?;
    push_ssh_string(&mut expected_pub, derived.as_bytes())?;
    if expected_pub.len() != outer_pub_blob.len() || !bool::from(expected_pub.ct_eq(outer_pub_blob))
    {
        return Err(SealError::Corrupt);
    }
    let pkcs8_der = encode_rfc8410_pkcs8(OID_ED25519, &seed)?;
    Ok((KeyKind::Ed25519, pkcs8_der, comment))
}

fn parse_openssh_rsa_fields(
    pr: &mut SshCursor<'_>,
    outer_pub_blob: &[u8],
    fips_mode: bool,
) -> Result<(KeyKind, Zeroizing<Vec<u8>>, String), SealError> {
    let n_be = strip_leading_zero_bytes(pr.read_bytes()?);
    let e_be = strip_leading_zero_bytes(pr.read_bytes()?);
    let d_be = Zeroizing::new(strip_leading_zero_bytes(pr.read_bytes()?).to_vec());
    let _iqmp = pr.read_bytes()?;
    let p_be = Zeroizing::new(strip_leading_zero_bytes(pr.read_bytes()?).to_vec());
    let q_be = Zeroizing::new(strip_leading_zero_bytes(pr.read_bytes()?).to_vec());
    let comment = pr.read_utf8()?.to_owned();
    validate_openssh_comment(&comment)?;

    if n_be.is_empty() || e_be.is_empty() || d_be.is_empty() || p_be.is_empty() || q_be.is_empty() {
        return Err(SealError::Corrupt);
    }
    let pre_bits = unsigned_be_bit_width(n_be);
    if pre_bits == 0 {
        return Err(SealError::Corrupt);
    }
    if fips_mode && pre_bits < 2048 {
        return Err(SealError::FipsDisallowed(
            "RSA key under 2048 bits is disallowed in FIPS mode",
        ));
    }
    if !matches!(pre_bits, 2048 | 3072 | 4096) || e_be.len() > 8 {
        return Err(SealError::UnsupportedFormat);
    }
    if d_be.len() > 512 || p_be.len() > 512 || q_be.len() > 512 {
        return Err(SealError::Corrupt);
    }

    let bits_u32 = u32::try_from(n_be.len())
        .ok()
        .and_then(|l| l.checked_mul(8))
        .ok_or(SealError::Corrupt)?;
    let e_bits = u32::try_from(e_be.len())
        .ok()
        .and_then(|l| l.checked_mul(8))
        .ok_or(SealError::Corrupt)?;
    if bits_u32 == 0 || e_bits == 0 {
        return Err(SealError::Corrupt);
    }
    let mod_n = rsa::BoxedUint::from_be_slice(n_be, bits_u32).map_err(|_| SealError::Corrupt)?;
    let exp_e = rsa::BoxedUint::from_be_slice(e_be, e_bits).map_err(|_| SealError::Corrupt)?;
    let exp_d = rsa::BoxedUint::from_be_slice(&d_be, bits_u32).map_err(|_| SealError::Corrupt)?;
    let prime_p = rsa::BoxedUint::from_be_slice(&p_be, bits_u32).map_err(|_| SealError::Corrupt)?;
    let prime_q = rsa::BoxedUint::from_be_slice(&q_be, bits_u32).map_err(|_| SealError::Corrupt)?;

    let sk = RsaPrivateKey::from_components(mod_n, exp_e, exp_d, vec![prime_p, prime_q])
        .map_err(|_| SealError::Corrupt)?;
    let mod_bits = sk.n().bit_width() as usize;
    let key_kind = match mod_bits {
        2048 => KeyKind::Rsa2048,
        3072 => KeyKind::Rsa3072,
        4096 => KeyKind::Rsa4096,
        _ => return Err(SealError::UnsupportedFormat),
    };
    let pk = sk.to_public_key();
    let mut expected_pub = Vec::with_capacity(4 + 7 + 8 + e_be.len() + n_be.len() + 2);
    push_ssh_string(&mut expected_pub, b"ssh-rsa")?;
    push_ssh_mpint(&mut expected_pub, &pk.e_bytes())?;
    push_ssh_mpint(&mut expected_pub, &pk.n_bytes())?;
    if expected_pub.len() != outer_pub_blob.len() || !bool::from(expected_pub.ct_eq(outer_pub_blob))
    {
        return Err(SealError::Corrupt);
    }
    let pkcs8_doc = sk.to_pkcs8_der().map_err(|_| SealError::Corrupt)?;
    Ok((
        key_kind,
        Zeroizing::new(pkcs8_doc.as_bytes().to_vec()),
        comment,
    ))
}

fn build_openssh_blobs_from_pkcs8(
    key_kind: KeyKind,
    pkcs8_der: &[u8],
    comment: &str,
    fips_mode: bool,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), SealError> {
    let mut check = [0u8; 4];
    getrandom::fill(&mut check).map_err(|_| SealError::RngFailure)?;

    let mut priv_sec = Zeroizing::new(Vec::with_capacity(256));
    priv_sec.extend_from_slice(&check);
    priv_sec.extend_from_slice(&check);

    let mut pub_blob = Vec::new();
    match key_kind {
        KeyKind::Ed25519 => {
            let pki = PrivateKeyInfoRef::from_der(pkcs8_der).map_err(|_| SealError::Corrupt)?;
            if pki.algorithm.oid != OID_ED25519 || pki.algorithm.parameters.is_some() {
                return Err(SealError::Corrupt);
            }
            let seed_octets = <&OctetStringRef>::from_der(pki.private_key.as_bytes())
                .map_err(|_| SealError::Corrupt)?;
            if seed_octets.as_bytes().len() != 32 {
                return Err(SealError::Corrupt);
            }
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(seed_octets.as_bytes());
            let vk = SigningKey::from_bytes(&seed).verifying_key();
            let vk_bytes = vk.to_bytes();

            push_ssh_string(&mut pub_blob, b"ssh-ed25519")?;
            push_ssh_string(&mut pub_blob, &vk_bytes)?;

            let mut sk_64 = Zeroizing::new([0u8; 64]);
            sk_64[..32].copy_from_slice(&*seed);
            sk_64[32..64].copy_from_slice(&vk_bytes);

            push_ssh_string(&mut priv_sec, b"ssh-ed25519")?;
            push_ssh_string(&mut priv_sec, &vk_bytes)?;
            push_ssh_string(&mut priv_sec, &*sk_64)?;
            push_ssh_string(&mut priv_sec, comment.as_bytes())?;
        }
        KeyKind::EcP256 | KeyKind::EcP384 | KeyKind::EcP521 => {
            build_openssh_ec_blobs(key_kind, pkcs8_der, comment, &mut pub_blob, &mut priv_sec)?;
        }
        KeyKind::Rsa2048 | KeyKind::Rsa3072 | KeyKind::Rsa4096 => {
            build_openssh_rsa_blobs(
                key_kind,
                fips_mode,
                pkcs8_der,
                comment,
                &mut pub_blob,
                &mut priv_sec,
            )?;
        }
        _ => return Err(SealError::InvalidInput),
    }

    Ok((pub_blob, priv_sec))
}

fn build_openssh_ec_blobs(
    key_kind: KeyKind,
    pkcs8_der: &[u8],
    comment: &str,
    pub_blob: &mut Vec<u8>,
    priv_sec: &mut Zeroizing<Vec<u8>>,
) -> Result<(), SealError> {
    match key_kind {
        KeyKind::EcP256 => {
            let sk = P256SecretKey::from_pkcs8_der(pkcs8_der).map_err(|_| SealError::Corrupt)?;
            let sec1 = sk.public_key().to_sec1_bytes();
            let d = Zeroizing::new(sk.to_bytes());
            push_openssh_ec_blobs(
                b"ecdsa-sha2-nistp256",
                b"nistp256",
                &sec1,
                d.as_slice(),
                comment,
                pub_blob,
                priv_sec,
            )
        }
        KeyKind::EcP384 => {
            let pki = PrivateKeyInfoRef::from_der(pkcs8_der).map_err(|_| SealError::Corrupt)?;
            if pki.algorithm.oid != OID_EC_PUBLIC_KEY
                || pki.algorithm.parameters_oid() != Ok(OID_SECP384R1)
            {
                return Err(SealError::Corrupt);
            }
            let ec_priv = EcPrivateKey::from_der(pki.private_key.as_bytes())
                .map_err(|_| SealError::Corrupt)?;
            let sk =
                P384SecretKey::from_slice(ec_priv.private_key).map_err(|_| SealError::Corrupt)?;
            let sec1 = sk.public_key().to_sec1_bytes();
            let d = Zeroizing::new(sk.to_bytes());
            push_openssh_ec_blobs(
                b"ecdsa-sha2-nistp384",
                b"nistp384",
                &sec1,
                d.as_slice(),
                comment,
                pub_blob,
                priv_sec,
            )
        }
        KeyKind::EcP521 => {
            let pki = PrivateKeyInfoRef::from_der(pkcs8_der).map_err(|_| SealError::Corrupt)?;
            if pki.algorithm.oid != OID_EC_PUBLIC_KEY
                || pki.algorithm.parameters_oid() != Ok(OID_SECP521R1)
            {
                return Err(SealError::Corrupt);
            }
            let ec_priv = EcPrivateKey::from_der(pki.private_key.as_bytes())
                .map_err(|_| SealError::Corrupt)?;
            let sk =
                P521SecretKey::from_slice(ec_priv.private_key).map_err(|_| SealError::Corrupt)?;
            let sec1 = sk.public_key().to_sec1_bytes();
            let d = Zeroizing::new(sk.to_bytes());
            push_openssh_ec_blobs(
                b"ecdsa-sha2-nistp521",
                b"nistp521",
                &sec1,
                d.as_slice(),
                comment,
                pub_blob,
                priv_sec,
            )
        }
        _ => Err(SealError::InvalidInput),
    }
}

fn push_openssh_ec_blobs(
    key_type: &[u8],
    curve_name: &[u8],
    sec1: &[u8],
    scalar: &[u8],
    comment: &str,
    pub_blob: &mut Vec<u8>,
    priv_sec: &mut Zeroizing<Vec<u8>>,
) -> Result<(), SealError> {
    push_ssh_string(pub_blob, key_type)?;
    push_ssh_string(pub_blob, curve_name)?;
    push_ssh_string(pub_blob, sec1)?;

    push_ssh_string(priv_sec, key_type)?;
    push_ssh_string(priv_sec, curve_name)?;
    push_ssh_string(priv_sec, sec1)?;
    push_ssh_mpint(priv_sec, scalar)?;
    push_ssh_string(priv_sec, comment.as_bytes())?;
    Ok(())
}

const fn expected_rsa_bits(kind: KeyKind) -> Option<usize> {
    match kind {
        KeyKind::Rsa2048 => Some(2048),
        KeyKind::Rsa3072 => Some(3072),
        KeyKind::Rsa4096 => Some(4096),
        _ => None,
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

fn build_openssh_rsa_blobs(
    key_kind: KeyKind,
    fips_mode: bool,
    pkcs8_der: &[u8],
    comment: &str,
    pub_blob: &mut Vec<u8>,
    priv_sec: &mut Zeroizing<Vec<u8>>,
) -> Result<(), SealError> {
    let expected_bits = expected_rsa_bits(key_kind).ok_or(SealError::InvalidInput)?;
    let pki = PrivateKeyInfoRef::from_der(pkcs8_der).map_err(|_| SealError::Corrupt)?;
    if pki.algorithm.oid != pkcs1::ALGORITHM_OID {
        return Err(SealError::Corrupt);
    }
    let rsa_priv = pkcs1::RsaPrivateKeyRef::from_der(pki.private_key.as_bytes())
        .map_err(|_| SealError::Corrupt)?;
    let mod_bits = unsigned_be_bit_width(rsa_priv.modulus.as_bytes());
    if mod_bits == 0 || rsa_priv.public_exponent.as_bytes().len() > 8 {
        return Err(SealError::Corrupt);
    }
    if mod_bits != expected_bits {
        if fips_mode && mod_bits < 2048 {
            return Err(SealError::FipsDisallowed(
                "RSA key under 2048 bits is disallowed in FIPS mode",
            ));
        }
        return Err(SealError::InvalidInput);
    }
    if rsa_priv.private_exponent.as_bytes().len() > 512
        || rsa_priv.prime1.as_bytes().len() > 512
        || rsa_priv.prime2.as_bytes().len() > 512
    {
        return Err(SealError::Corrupt);
    }

    let sk = RsaPrivateKey::from_pkcs8_der(pkcs8_der).map_err(|_| SealError::Corrupt)?;
    if sk.n().bit_width() as usize != expected_bits {
        return Err(SealError::InvalidInput);
    }
    let pk = sk.to_public_key();
    let mod_n = pk.n_bytes();
    let exp_e = pk.e_bytes();
    let exp_d = Zeroizing::new(sk.d().to_be_bytes_trimmed_vartime());
    let primes = sk.primes();
    if primes.len() != 2 {
        return Err(SealError::Corrupt);
    }
    let prime_p = Zeroizing::new(primes[0].to_be_bytes_trimmed_vartime());
    let prime_q = Zeroizing::new(primes[1].to_be_bytes_trimmed_vartime());
    let iqmp = Zeroizing::new(
        sk.crt_coefficient()
            .ok_or(SealError::Corrupt)?
            .to_be_bytes_trimmed_vartime(),
    );

    push_ssh_string(pub_blob, b"ssh-rsa")?;
    push_ssh_mpint(pub_blob, &exp_e)?;
    push_ssh_mpint(pub_blob, &mod_n)?;

    push_ssh_string(priv_sec, b"ssh-rsa")?;
    push_ssh_mpint(priv_sec, &mod_n)?;
    push_ssh_mpint(priv_sec, &exp_e)?;
    push_ssh_mpint(priv_sec, &exp_d)?;
    push_ssh_mpint(priv_sec, &iqmp)?;
    push_ssh_mpint(priv_sec, &prime_p)?;
    push_ssh_mpint(priv_sec, &prime_q)?;
    push_ssh_string(priv_sec, comment.as_bytes())?;
    Ok(())
}

fn validate_openssh_pub_wire(key_kind: KeyKind, raw_pub: &[u8]) -> Result<&'static str, SealError> {
    let mut r = SshCursor::new(raw_pub);
    let key_type = r.read_utf8()?;
    let expected = match key_kind {
        KeyKind::Ed25519 => {
            if key_type != "ssh-ed25519" {
                return Err(SealError::Corrupt);
            }
            let pk = r.read_bytes()?;
            if pk.len() != 32 {
                return Err(SealError::Corrupt);
            }
            "ssh-ed25519"
        }
        KeyKind::EcP256 => {
            if key_type != "ecdsa-sha2-nistp256" || r.read_utf8()? != "nistp256" {
                return Err(SealError::Corrupt);
            }
            let q = r.read_bytes()?;
            if q.len() != 65 || q[0] != 0x04 {
                return Err(SealError::Corrupt);
            }
            P256PublicKey::from_sec1_bytes(q).map_err(|_| SealError::Corrupt)?;
            "ecdsa-sha2-nistp256"
        }
        KeyKind::EcP384 => {
            if key_type != "ecdsa-sha2-nistp384" || r.read_utf8()? != "nistp384" {
                return Err(SealError::Corrupt);
            }
            let q = r.read_bytes()?;
            if q.len() != 97 || q[0] != 0x04 {
                return Err(SealError::Corrupt);
            }
            P384PublicKey::from_sec1_bytes(q).map_err(|_| SealError::Corrupt)?;
            "ecdsa-sha2-nistp384"
        }
        KeyKind::EcP521 => {
            if key_type != "ecdsa-sha2-nistp521" || r.read_utf8()? != "nistp521" {
                return Err(SealError::Corrupt);
            }
            let q = r.read_bytes()?;
            if q.len() != 133 || q[0] != 0x04 {
                return Err(SealError::Corrupt);
            }
            P521PublicKey::from_sec1_bytes(q).map_err(|_| SealError::Corrupt)?;
            "ecdsa-sha2-nistp521"
        }
        KeyKind::Rsa2048 | KeyKind::Rsa3072 | KeyKind::Rsa4096 => {
            if key_type != "ssh-rsa" {
                return Err(SealError::Corrupt);
            }
            let expected_bits = expected_rsa_bits(key_kind).ok_or(SealError::InvalidInput)?;
            let e = r.read_bytes()?;
            let n = r.read_bytes()?;
            if e.is_empty()
                || (e[0] & 0x80) != 0
                || strip_leading_zero_bytes(e).len() > 8
                || n.is_empty()
                || (n[0] & 0x80) != 0
                || unsigned_be_bit_width(n) != expected_bits
            {
                return Err(SealError::Corrupt);
            }
            "ssh-rsa"
        }
        _ => return Err(SealError::InvalidInput),
    };
    if r.remaining() != 0 {
        return Err(SealError::Corrupt);
    }
    Ok(expected)
}

pub(crate) fn ensure_openssh_pub_blob(
    key_kind: KeyKind,
    raw_pub: &[u8],
) -> Result<(&'static str, Vec<u8>), SealError> {
    if let Ok(mut cur) = SshCursor::new(raw_pub).read_utf8_advance() {
        let expected = match key_kind {
            KeyKind::Ed25519 => "ssh-ed25519",
            KeyKind::EcP256 => "ecdsa-sha2-nistp256",
            KeyKind::EcP384 => "ecdsa-sha2-nistp384",
            KeyKind::EcP521 => "ecdsa-sha2-nistp521",
            KeyKind::Rsa2048 | KeyKind::Rsa3072 | KeyKind::Rsa4096 => "ssh-rsa",
            _ => return Err(SealError::InvalidInput),
        };
        if cur == expected {
            validate_openssh_pub_wire(key_kind, raw_pub)?;
            return Ok((expected, raw_pub.to_vec()));
        }
        let _ = &mut cur;
    }

    let mut out = Vec::new();
    match key_kind {
        KeyKind::Ed25519 => {
            validate_spki_for_key_kind(key_kind, raw_pub)?;
            let spki =
                SubjectPublicKeyInfoRef::from_der(raw_pub).map_err(|_| SealError::Corrupt)?;
            push_ssh_string(&mut out, b"ssh-ed25519")?;
            push_ssh_string(&mut out, spki.subject_public_key.raw_bytes())?;
            Ok(("ssh-ed25519", out))
        }
        KeyKind::EcP256 => {
            validate_spki_for_key_kind(key_kind, raw_pub)?;
            let pk = P256PublicKey::from_public_key_der(raw_pub).map_err(|_| SealError::Corrupt)?;
            push_ssh_string(&mut out, b"ecdsa-sha2-nistp256")?;
            push_ssh_string(&mut out, b"nistp256")?;
            push_ssh_string(&mut out, &pk.to_sec1_bytes())?;
            Ok(("ecdsa-sha2-nistp256", out))
        }
        KeyKind::EcP384 => {
            validate_spki_for_key_kind(key_kind, raw_pub)?;
            let spki =
                SubjectPublicKeyInfoRef::from_der(raw_pub).map_err(|_| SealError::Corrupt)?;
            let pk = P384PublicKey::from_sec1_bytes(spki.subject_public_key.raw_bytes())
                .map_err(|_| SealError::Corrupt)?;
            push_ssh_string(&mut out, b"ecdsa-sha2-nistp384")?;
            push_ssh_string(&mut out, b"nistp384")?;
            push_ssh_string(&mut out, &pk.to_sec1_bytes())?;
            Ok(("ecdsa-sha2-nistp384", out))
        }
        KeyKind::EcP521 => {
            validate_spki_for_key_kind(key_kind, raw_pub)?;
            let spki =
                SubjectPublicKeyInfoRef::from_der(raw_pub).map_err(|_| SealError::Corrupt)?;
            let pk = P521PublicKey::from_sec1_bytes(spki.subject_public_key.raw_bytes())
                .map_err(|_| SealError::Corrupt)?;
            push_ssh_string(&mut out, b"ecdsa-sha2-nistp521")?;
            push_ssh_string(&mut out, b"nistp521")?;
            push_ssh_string(&mut out, &pk.to_sec1_bytes())?;
            Ok(("ecdsa-sha2-nistp521", out))
        }
        KeyKind::Rsa2048 | KeyKind::Rsa3072 | KeyKind::Rsa4096 => {
            validate_spki_for_key_kind(key_kind, raw_pub)?;
            let pk = RsaPublicKey::from_public_key_der(raw_pub).map_err(|_| SealError::Corrupt)?;
            push_ssh_string(&mut out, b"ssh-rsa")?;
            push_ssh_mpint(&mut out, &pk.e_bytes())?;
            push_ssh_mpint(&mut out, &pk.n_bytes())?;
            Ok(("ssh-rsa", out))
        }
        _ => Err(SealError::InvalidInput),
    }
}

fn validate_spki_for_key_kind(key_kind: KeyKind, spki_der: &[u8]) -> Result<(), SealError> {
    let spki = SubjectPublicKeyInfoRef::from_der(spki_der).map_err(|_| SealError::Corrupt)?;
    if spki.subject_public_key.unused_bits() != 0 {
        return Err(SealError::Corrupt);
    }
    match key_kind {
        KeyKind::Ed25519 => {
            if spki.algorithm.oid != OID_ED25519 || spki.algorithm.parameters.is_some() {
                return Err(SealError::Corrupt);
            }
            let raw: [u8; 32] = spki
                .subject_public_key
                .raw_bytes()
                .try_into()
                .map_err(|_| SealError::Corrupt)?;
            VerifyingKey::from_bytes(&raw).map_err(|_| SealError::Corrupt)?;
            Ok(())
        }
        KeyKind::X25519 => {
            if spki.algorithm.oid != OID_X25519 || spki.algorithm.parameters.is_some() {
                return Err(SealError::Corrupt);
            }
            let raw: [u8; 32] = spki
                .subject_public_key
                .raw_bytes()
                .try_into()
                .map_err(|_| SealError::Corrupt)?;
            if bool::from(raw.ct_eq(&[0u8; 32])) {
                return Err(SealError::Corrupt);
            }
            let probe = X25519StaticSecret::from([0x09; 32]);
            if !probe
                .diffie_hellman(&X25519PublicKey::from(raw))
                .was_contributory()
            {
                return Err(SealError::Corrupt);
            }
            Ok(())
        }
        KeyKind::EcP256 => {
            if spki.algorithm.oid != OID_EC_PUBLIC_KEY
                || spki.algorithm.parameters_oid() != Ok(OID_SECP256R1)
            {
                return Err(SealError::Corrupt);
            }
            P256PublicKey::from_sec1_bytes(spki.subject_public_key.raw_bytes())
                .map_err(|_| SealError::Corrupt)?;
            Ok(())
        }
        KeyKind::EcP384 => {
            if spki.algorithm.oid != OID_EC_PUBLIC_KEY
                || spki.algorithm.parameters_oid() != Ok(OID_SECP384R1)
            {
                return Err(SealError::Corrupt);
            }
            P384PublicKey::from_sec1_bytes(spki.subject_public_key.raw_bytes())
                .map_err(|_| SealError::Corrupt)?;
            Ok(())
        }
        KeyKind::EcP521 => {
            if spki.algorithm.oid != OID_EC_PUBLIC_KEY
                || spki.algorithm.parameters_oid() != Ok(OID_SECP521R1)
            {
                return Err(SealError::Corrupt);
            }
            P521PublicKey::from_sec1_bytes(spki.subject_public_key.raw_bytes())
                .map_err(|_| SealError::Corrupt)?;
            Ok(())
        }
        KeyKind::Rsa2048 | KeyKind::Rsa3072 | KeyKind::Rsa4096 => {
            let expected_bits = expected_rsa_bits(key_kind).ok_or(SealError::InvalidInput)?;
            if spki.algorithm.oid != pkcs1::ALGORITHM_OID {
                return Err(SealError::Corrupt);
            }
            let rsa_pub = pkcs1::RsaPublicKeyRef::from_der(spki.subject_public_key.raw_bytes())
                .map_err(|_| SealError::Corrupt)?;
            if unsigned_be_bit_width(rsa_pub.modulus.as_bytes()) != expected_bits
                || rsa_pub.public_exponent.as_bytes().is_empty()
                || rsa_pub.public_exponent.as_bytes().len() > 8
            {
                return Err(SealError::Corrupt);
            }
            RsaPublicKey::from_public_key_der(spki_der).map_err(|_| SealError::Corrupt)?;
            Ok(())
        }
        _ => Err(SealError::InvalidInput),
    }
}

/// Convert an OpenSSH wire public key blob (or validate and pass through existing SPKI DER) to
/// X.509 SPKI DER for `key_kind`.
///
/// # Errors
/// Returns [`SealError::InvalidInput`], [`SealError::Oversized`], or [`SealError::Corrupt`].
pub fn openssh_pub_to_spki(key_kind: KeyKind, raw_pub: &[u8]) -> Result<Vec<u8>, SealError> {
    if raw_pub.is_empty() {
        return Err(SealError::InvalidInput);
    }
    if raw_pub.len() > MAX_CRYPTO_FILE_BYTES {
        return Err(SealError::Oversized);
    }
    if SubjectPublicKeyInfoRef::from_der(raw_pub).is_ok() {
        validate_spki_for_key_kind(key_kind, raw_pub)?;
        return Ok(raw_pub.to_vec());
    }
    validate_openssh_pub_wire(key_kind, raw_pub)?;
    let mut r = SshCursor::new(raw_pub);
    let key_type = r.read_utf8()?;
    match (key_kind, key_type) {
        (KeyKind::Ed25519, "ssh-ed25519") => {
            let vk: [u8; 32] = r.read_bytes()?.try_into().map_err(|_| SealError::Corrupt)?;
            if r.remaining() != 0 {
                return Err(SealError::Corrupt);
            }
            encode_rfc8410_spki(OID_ED25519, &vk)
        }
        (KeyKind::EcP256, "ecdsa-sha2-nistp256") => {
            if r.read_utf8()? != "nistp256" {
                return Err(SealError::Corrupt);
            }
            let sec1 = r.read_bytes()?;
            if r.remaining() != 0 {
                return Err(SealError::Corrupt);
            }
            let pk = P256PublicKey::from_sec1_bytes(sec1).map_err(|_| SealError::Corrupt)?;
            Ok(pk
                .to_public_key_der()
                .map_err(|_| SealError::Corrupt)?
                .as_bytes()
                .to_vec())
        }
        (KeyKind::EcP384, "ecdsa-sha2-nistp384") => {
            if r.read_utf8()? != "nistp384" {
                return Err(SealError::Corrupt);
            }
            let sec1 = r.read_bytes()?;
            if r.remaining() != 0 {
                return Err(SealError::Corrupt);
            }
            let pk = P384PublicKey::from_sec1_bytes(sec1).map_err(|_| SealError::Corrupt)?;
            encode_ec_spki(OID_SECP384R1, &pk.to_sec1_bytes())
        }
        (KeyKind::EcP521, "ecdsa-sha2-nistp521") => {
            if r.read_utf8()? != "nistp521" {
                return Err(SealError::Corrupt);
            }
            let sec1 = r.read_bytes()?;
            if r.remaining() != 0 {
                return Err(SealError::Corrupt);
            }
            let pk = P521PublicKey::from_sec1_bytes(sec1).map_err(|_| SealError::Corrupt)?;
            encode_ec_spki(OID_SECP521R1, &pk.to_sec1_bytes())
        }
        (KeyKind::Rsa2048 | KeyKind::Rsa3072 | KeyKind::Rsa4096, "ssh-rsa") => {
            let e_be = strip_leading_zero_bytes(r.read_bytes()?);
            let n_be = strip_leading_zero_bytes(r.read_bytes()?);
            if r.remaining() != 0 || e_be.is_empty() || n_be.is_empty() {
                return Err(SealError::Corrupt);
            }
            let n_bits = u32::try_from(n_be.len())
                .ok()
                .and_then(|l| l.checked_mul(8))
                .ok_or(SealError::Corrupt)?;
            let e_bits = u32::try_from(e_be.len())
                .ok()
                .and_then(|l| l.checked_mul(8))
                .ok_or(SealError::Corrupt)?;
            let n = rsa::BoxedUint::from_be_slice(n_be, n_bits).map_err(|_| SealError::Corrupt)?;
            let e = rsa::BoxedUint::from_be_slice(e_be, e_bits).map_err(|_| SealError::Corrupt)?;
            let pk = RsaPublicKey::new(n, e).map_err(|_| SealError::Corrupt)?;
            Ok(pk
                .to_public_key_der()
                .map_err(|_| SealError::Corrupt)?
                .as_bytes()
                .to_vec())
        }
        _ => Err(SealError::Corrupt),
    }
}

fn apply_openssh_padding(buf: &mut Zeroizing<Vec<u8>>, block_size: usize) {
    let rem = buf.len() % block_size;
    let pad_len = if rem == 0 { 0 } else { block_size - rem };
    for i in 1..=pad_len {
        buf.push(u8::try_from(i).unwrap_or(0));
    }
}

fn left_pad_scalar<const N: usize>(bytes: &[u8]) -> Result<Zeroizing<[u8; N]>, SealError> {
    let stripped = strip_leading_zero_bytes(bytes);
    if stripped.len() > N {
        return Err(SealError::Corrupt);
    }
    let mut out = Zeroizing::new([0u8; N]);
    out[N - stripped.len()..].copy_from_slice(stripped);
    Ok(out)
}

fn decode_openssh_pem_armor(pem_bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, SealError> {
    const BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
    const END: &str = "-----END OPENSSH PRIVATE KEY-----";

    let text = std::str::from_utf8(pem_bytes).map_err(|_| SealError::Corrupt)?;
    let trimmed = text.trim();
    let rest = trimmed.strip_prefix(BEGIN).ok_or(SealError::Corrupt)?;
    let body = rest.strip_suffix(END).ok_or(SealError::Corrupt)?;
    if !(body.starts_with('\n') || body.starts_with("\r\n")) {
        return Err(SealError::Corrupt);
    }
    let mut compact = Zeroizing::new(Vec::with_capacity(body.len()));
    for b in body.bytes() {
        if b == b'\r' || b == b'\n' {
            continue;
        }
        compact.push(b);
    }
    if compact.is_empty() {
        return Err(SealError::Corrupt);
    }
    let decoded = B64.decode(&*compact).map_err(|_| SealError::Corrupt)?;
    Ok(Zeroizing::new(decoded))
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

struct SshCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SshCursor<'a> {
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
        let s = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn take_remaining(&mut self) -> &'a [u8] {
        let s = &self.bytes[self.pos..];
        self.pos = self.bytes.len();
        s
    }

    fn read_u32(&mut self) -> Result<u32, SealError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u32_bytes(&mut self) -> Result<[u8; 4], SealError> {
        let b = self.take(4)?;
        Ok([b[0], b[1], b[2], b[3]])
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], SealError> {
        let len = usize::try_from(self.read_u32()?).map_err(|_| SealError::Corrupt)?;
        self.take(len)
    }

    fn read_utf8(&mut self) -> Result<&'a str, SealError> {
        std::str::from_utf8(self.read_bytes()?).map_err(|_| SealError::Corrupt)
    }

    fn read_utf8_advance(&mut self) -> Result<&'a str, SealError> {
        self.read_utf8()
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signature as EdSignature, Verifier as _};
    use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
    use vaelguard_core::{KeyBodyFormat, KeyUsage};

    use super::*;
    use crate::keygen::{encode_pkcs8_plain_pem, generate_key};

    const TEST_PASS: &[u8] = b"correct horse battery staple";
    const MESSAGE: &[u8] = b"vaelguard openssh signing test message";

    fn unified_ssh_key(kind: KeyKind) -> UnifiedKeyMaterial {
        let kb = generate_key(kind, KeyUsage::Ssh, "test@host", false).expect("keygen");
        match kb.format {
            KeyBodyFormat::Unified(u) => u,
            other => panic!("expected unified key body, got {other:?}"),
        }
    }

    fn openssh_pem(material: &UnifiedKeyMaterial, passphrase: Option<&[u8]>) -> Vec<u8> {
        encrypt_openssh_private_key_with_rounds(material, passphrase, 4, false)
            .expect("openssh pem")
            .as_bytes()
            .to_vec()
    }

    fn mpint_to_32(bytes: &[u8]) -> [u8; 32] {
        let trimmed = strip_leading_zero_bytes(bytes);
        assert!(trimmed.len() <= 32);
        let mut out = [0u8; 32];
        out[32 - trimmed.len()..].copy_from_slice(trimmed);
        out
    }

    fn assert_ed25519_signature_verifies(output: &SshSignatureOutput, data: &[u8]) {
        assert_eq!(output.algorithm, "ssh-ed25519");
        let mut sig_cursor = SshCursor::new(&output.signature);
        assert_eq!(sig_cursor.read_utf8().expect("sig alg"), "ssh-ed25519");
        let sig_bytes: [u8; 64] = sig_cursor
            .read_bytes()
            .expect("sig blob")
            .try_into()
            .expect("64-byte signature");
        assert_eq!(sig_cursor.remaining(), 0);

        let mut pub_cursor = SshCursor::new(&output.public_key);
        assert_eq!(pub_cursor.read_utf8().expect("pub alg"), "ssh-ed25519");
        let pk: [u8; 32] = pub_cursor
            .read_bytes()
            .expect("pubkey")
            .try_into()
            .expect("32-byte pubkey");
        assert_eq!(pub_cursor.remaining(), 0);

        let verifying = VerifyingKey::from_bytes(&pk).expect("verifying key");
        let signature = EdSignature::try_from(sig_bytes.as_slice()).expect("signature bytes");
        verifying
            .verify(data, &signature)
            .expect("ed25519 signature must verify");
    }

    fn assert_p256_signature_verifies(output: &SshSignatureOutput, data: &[u8]) {
        assert_eq!(output.algorithm, "ecdsa-sha2-nistp256");
        let mut sig_cursor = SshCursor::new(&output.signature);
        assert_eq!(
            sig_cursor.read_utf8().expect("sig alg"),
            "ecdsa-sha2-nistp256"
        );
        let sig_blob = sig_cursor.read_bytes().expect("sig blob").to_vec();
        assert_eq!(sig_cursor.remaining(), 0);

        let mut blob_cursor = SshCursor::new(&sig_blob);
        let r = mpint_to_32(blob_cursor.read_bytes().expect("r mpint"));
        let s = mpint_to_32(blob_cursor.read_bytes().expect("s mpint"));
        assert_eq!(blob_cursor.remaining(), 0);
        let mut raw = [0u8; 64];
        raw[..32].copy_from_slice(&r);
        raw[32..].copy_from_slice(&s);

        let mut pub_cursor = SshCursor::new(&output.public_key);
        assert_eq!(
            pub_cursor.read_utf8().expect("pub alg"),
            "ecdsa-sha2-nistp256"
        );
        assert_eq!(pub_cursor.read_utf8().expect("curve"), "nistp256");
        let sec1 = pub_cursor.read_bytes().expect("sec1 point").to_vec();
        assert_eq!(pub_cursor.remaining(), 0);

        let verifying = P256VerifyingKey::from_sec1_bytes(&sec1).expect("verifying key");
        let signature = P256Signature::from_bytes((&raw).into()).expect("signature bytes");
        verifying
            .verify(data, &signature)
            .expect("ecdsa p256 signature must verify");
    }

    #[test]
    fn ed25519_unencrypted_openssh_derive_match_sign_and_verify() {
        let material = unified_ssh_key(KeyKind::Ed25519);
        let pem = openssh_pem(&material, None);

        let line = derive_openssh_public_key_line(&pem, None, None, false).expect("derive");
        assert!(line.starts_with("ssh-ed25519 "));
        assert!(line.ends_with(" test@host"));
        assert_eq!(format_openssh_public_key(&material).expect("format"), line);
        let wire = material.public_key.as_deref().expect("wire blob");
        assert!(openssh_public_key_matches(&line, wire).expect("matches"));

        let out = sign_ssh_message(&pem, None, &line, MESSAGE, false).expect("sign");
        assert_eq!(out.public_key, wire);
        assert_ed25519_signature_verifies(&out, MESSAGE);
    }

    #[test]
    fn ed25519_encrypted_openssh_derive_match_sign_and_verify() {
        let material = unified_ssh_key(KeyKind::Ed25519);
        let pem = openssh_pem(&material, Some(TEST_PASS));

        let line = derive_openssh_public_key_line(&pem, Some(TEST_PASS), Some("enc@host"), false)
            .expect("derive");
        assert!(line.starts_with("ssh-ed25519 "));
        assert!(line.ends_with(" enc@host"));
        let wire = material.public_key.as_deref().expect("wire blob");
        assert!(openssh_public_key_matches(&line, wire).expect("matches"));

        let out = sign_ssh_message(&pem, Some(TEST_PASS), &line, MESSAGE, false).expect("sign");
        assert_eq!(out.public_key, wire);
        assert_ed25519_signature_verifies(&out, MESSAGE);
    }

    #[test]
    fn ecdsa_p256_unencrypted_openssh_derive_match_sign_and_verify() {
        let material = unified_ssh_key(KeyKind::EcP256);
        let pem = openssh_pem(&material, None);

        let line = derive_openssh_public_key_line(&pem, None, None, false).expect("derive");
        assert!(line.starts_with("ecdsa-sha2-nistp256 "));
        assert!(line.ends_with(" test@host"));
        assert_eq!(format_openssh_public_key(&material).expect("format"), line);
        let wire = material.public_key.as_deref().expect("wire blob");
        assert!(openssh_public_key_matches(&line, wire).expect("matches"));

        let out = sign_ssh_message(&pem, None, &line, MESSAGE, false).expect("sign");
        assert_eq!(out.public_key, wire);
        assert_eq!(out.algorithm, "ecdsa-sha2-nistp256");
        assert_p256_signature_verifies(&out, MESSAGE);
    }

    #[test]
    fn ecdsa_p256_encrypted_openssh_derive_match_sign_and_verify() {
        let material = unified_ssh_key(KeyKind::EcP256);
        let pem = openssh_pem(&material, Some(TEST_PASS));

        let line = derive_openssh_public_key_line(&pem, Some(TEST_PASS), Some("enc@host"), false)
            .expect("derive");
        assert!(line.starts_with("ecdsa-sha2-nistp256 "));
        assert!(line.ends_with(" enc@host"));
        let wire = material.public_key.as_deref().expect("wire blob");
        assert!(openssh_public_key_matches(&line, wire).expect("matches"));

        let out = sign_ssh_message(&pem, Some(TEST_PASS), &line, MESSAGE, false).expect("sign");
        assert_eq!(out.public_key, wire);
        assert_p256_signature_verifies(&out, MESSAGE);
    }

    #[test]
    fn plain_pkcs8_pem_derive_match_sign_and_verify() {
        for kind in [KeyKind::Ed25519, KeyKind::EcP256] {
            let material = unified_ssh_key(kind);
            let priv_der = material.private_key.as_ref().expect("private der");
            let pem = encode_pkcs8_plain_pem(priv_der.expose(), false)
                .expect("plain pkcs8 pem")
                .as_bytes()
                .to_vec();

            let line = derive_openssh_public_key_line(&pem, None, Some("plain@host"), false)
                .expect("derive");
            assert!(line.ends_with(" plain@host"));
            let wire = material.public_key.as_deref().expect("wire blob");
            assert!(openssh_public_key_matches(&line, wire).expect("matches"));

            let out = sign_ssh_message(&pem, None, &line, MESSAGE, false).expect("sign");
            assert_eq!(out.public_key, wire);
            if kind == KeyKind::Ed25519 {
                assert_ed25519_signature_verifies(&out, MESSAGE);
            } else {
                assert_p256_signature_verifies(&out, MESSAGE);
            }
        }
    }

    #[test]
    fn public_key_mismatch_fails_closed_before_signing() {
        let material = unified_ssh_key(KeyKind::Ed25519);
        let other = unified_ssh_key(KeyKind::Ed25519);
        let pem = openssh_pem(&material, None);
        let other_line = format_openssh_public_key(&other).expect("other line");
        let wire = material.public_key.as_deref().expect("wire blob");
        assert!(!openssh_public_key_matches(&other_line, wire).expect("matches"));
        assert_eq!(
            sign_ssh_message(&pem, None, &other_line, MESSAGE, false).unwrap_err(),
            SealError::InvalidInput
        );
        // Mandatory expected-key parity: an empty expected key also fails
        // closed before signing.
        assert_eq!(
            sign_ssh_message(&pem, None, "", MESSAGE, false).unwrap_err(),
            SealError::InvalidInput
        );
    }

    #[test]
    fn empty_and_oversized_sign_data_fail_closed() {
        let material = unified_ssh_key(KeyKind::Ed25519);
        let pem = openssh_pem(&material, None);
        let line = derive_openssh_public_key_line(&pem, None, None, false).expect("derive");
        assert_eq!(
            sign_ssh_message(&pem, None, &line, b"", false).unwrap_err(),
            SealError::InvalidInput
        );
        let oversized = vec![0xABu8; MAX_SSH_SIGN_DATA_BYTES + 1];
        assert_eq!(
            sign_ssh_message(&pem, None, &line, &oversized, false).unwrap_err(),
            SealError::Oversized
        );
        let boundary = vec![0xCDu8; MAX_SSH_SIGN_DATA_BYTES];
        let out = sign_ssh_message(&pem, None, &line, &boundary, false).expect("sign");
        assert_ed25519_signature_verifies(&out, &boundary);
    }

    #[test]
    fn fips_rejects_ed25519_and_accepts_ecdsa_p256() {
        let ed_material = unified_ssh_key(KeyKind::Ed25519);
        let ed_pem = openssh_pem(&ed_material, None);
        assert!(matches!(
            derive_openssh_public_key_line(&ed_pem, None, None, true),
            Err(SealError::FipsDisallowed(_))
        ));
        let ed_line =
            derive_openssh_public_key_line(&ed_pem, None, None, false).expect("non-fips derive");
        assert!(matches!(
            sign_ssh_message(&ed_pem, None, &ed_line, MESSAGE, true),
            Err(SealError::FipsDisallowed(_))
        ));

        let p256_material = unified_ssh_key(KeyKind::EcP256);
        let p256_pem = openssh_pem(&p256_material, None);
        let line =
            derive_openssh_public_key_line(&p256_pem, None, None, true).expect("fips derive");
        assert!(line.starts_with("ecdsa-sha2-nistp256 "));
        let out = sign_ssh_message(&p256_pem, None, &line, MESSAGE, true).expect("fips sign");
        assert_p256_signature_verifies(&out, MESSAGE);
    }

    #[test]
    fn wrong_passphrase_fails_closed() {
        for kind in [KeyKind::Ed25519, KeyKind::EcP256] {
            let material = unified_ssh_key(kind);
            let pem = openssh_pem(&material, Some(TEST_PASS));
            let line = format_openssh_public_key(&material).expect("line");
            assert_eq!(
                derive_openssh_public_key_line(&pem, Some(b"wrong-pass"), None, false).unwrap_err(),
                SealError::AuthenticationFailed
            );
            assert_eq!(
                sign_ssh_message(&pem, Some(b"wrong-pass"), &line, MESSAGE, false).unwrap_err(),
                SealError::AuthenticationFailed
            );
            assert_eq!(
                sign_ssh_message(&pem, None, &line, MESSAGE, false).unwrap_err(),
                SealError::AuthenticationFailed
            );
        }
    }

    #[test]
    fn openssh_public_key_matches_rejects_malformed_lines() {
        let material = unified_ssh_key(KeyKind::Ed25519);
        let wire = material.public_key.as_deref().expect("wire blob");
        let line = format_openssh_public_key(&material).expect("line");
        assert!(openssh_public_key_matches(&line, wire).expect("matches"));

        let mismatched_alg = line.replacen("ssh-ed25519", "ssh-rsa", 1);
        assert!(!openssh_public_key_matches(&mismatched_alg, wire).expect("matches"));

        let with_control = format!("{line}\nssh-ed25519 AAAA");
        assert_eq!(
            openssh_public_key_matches(&with_control, wire).unwrap_err(),
            SealError::InvalidInput
        );
        assert_eq!(
            openssh_public_key_matches("ssh-ed25519 !!!not-base64!!!", wire).unwrap_err(),
            SealError::InvalidInput
        );
        assert_eq!(
            openssh_public_key_matches("ssh-ed25519", wire).unwrap_err(),
            SealError::InvalidInput
        );
        let long_line = format!("ssh-ed25519 {} comment", "A".repeat(9000));
        assert_eq!(
            openssh_public_key_matches(&long_line, wire).unwrap_err(),
            SealError::Oversized
        );
        assert_eq!(
            openssh_public_key_matches(&line, &[]).unwrap_err(),
            SealError::Corrupt
        );
    }

    #[test]
    fn derive_rejects_oversized_and_control_comment_before_key_processing() {
        // Garbage key bytes would fail parsing; the comment errors must win,
        // proving validation runs before any key processing or allocation.
        let garbage = b"not a pem";
        let oversized = "x".repeat(MAX_OPENSSH_COMMENT_BYTES + 1);
        assert_eq!(
            derive_openssh_public_key_line(garbage, None, Some(&oversized), false).unwrap_err(),
            SealError::Oversized
        );
        for bad in [
            "bad\ncomment",
            "bad\rcomment",
            "bad\r\ncomment",
            "bad\tcomment",
            "bad\u{85}comment",
            "bad\u{7f}comment",
        ] {
            assert_eq!(
                derive_openssh_public_key_line(garbage, None, Some(bad), false).unwrap_err(),
                SealError::InvalidInput,
                "{bad:?}"
            );
        }
        // Boundary: exactly MAX bytes passes comment validation, so the
        // garbage key (not the comment) is what fails.
        let boundary = "x".repeat(MAX_OPENSSH_COMMENT_BYTES);
        assert_ne!(
            derive_openssh_public_key_line(garbage, None, Some(&boundary), false).unwrap_err(),
            SealError::Oversized
        );
    }

    #[test]
    fn public_key_matches_rejects_oversized_and_control_comments() {
        let material = unified_ssh_key(KeyKind::Ed25519);
        let wire = material.public_key.as_deref().expect("wire blob");
        let line = format_openssh_public_key(&material).expect("line");
        let oversized = format!("{line} {}", "x".repeat(MAX_OPENSSH_COMMENT_BYTES + 1));
        assert_eq!(
            openssh_public_key_matches(&oversized, wire).unwrap_err(),
            SealError::Oversized
        );
        for bad in ["bad\tcomment", "bad\u{85}comment", "bad\u{7f}comment"] {
            let with_control = format!("{line} {bad}");
            assert_eq!(
                openssh_public_key_matches(&with_control, wire).unwrap_err(),
                SealError::InvalidInput,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn sign_rejects_bad_expected_public_key_comment_before_key_processing() {
        let material = unified_ssh_key(KeyKind::Ed25519);
        let pem = openssh_pem(&material, Some(TEST_PASS));
        let line = format_openssh_public_key(&material).expect("line");
        // Oversized comment: the error must win over key decryption, proving
        // validation runs before `load_private_key_material` / `bcrypt_pbkdf`.
        let oversized = format!("{line} {}", "x".repeat(MAX_OPENSSH_COMMENT_BYTES + 1));
        assert_eq!(
            sign_ssh_message(&pem, Some(TEST_PASS), &oversized, MESSAGE, false).unwrap_err(),
            SealError::Oversized
        );
        assert_eq!(
            sign_ssh_message(b"not a pem", None, &oversized, MESSAGE, false).unwrap_err(),
            SealError::Oversized
        );
        let with_control = format!("{line} bad\tcomment");
        assert_eq!(
            sign_ssh_message(b"not a pem", None, &with_control, MESSAGE, false).unwrap_err(),
            SealError::InvalidInput
        );
        // A base64 blob whose leading SSH string disagrees with the algorithm
        // token is likewise rejected before any key work.
        let mismatched = format!("ssh-rsa {}", line.split_whitespace().nth(1).unwrap());
        assert_eq!(
            sign_ssh_message(b"not a pem", None, &mismatched, MESSAGE, false).unwrap_err(),
            SealError::InvalidInput
        );
    }

    fn expected_line_for_wire(alg: &str, wire: &[u8]) -> String {
        use base64::Engine as _;
        format!("{alg} {}", B64.encode(wire))
    }

    fn ssh_wire(parts: &[&[u8]]) -> Vec<u8> {
        let mut wire = Vec::new();
        for part in parts {
            crate::keygen::push_ssh_string(&mut wire, part).expect("ssh wire string");
        }
        wire
    }

    #[test]
    fn sign_and_matches_reject_uncollapsed_multispace_comment_before_key_processing() {
        let material = unified_ssh_key(KeyKind::Ed25519);
        let wire = material.public_key.as_deref().expect("wire blob");
        let line = format_openssh_public_key(&material).expect("line");
        let oversized = format!("{line} a{}b", " ".repeat(MAX_OPENSSH_COMMENT_BYTES));
        assert_eq!(
            openssh_public_key_matches(&oversized, wire).unwrap_err(),
            SealError::Oversized
        );
        assert_eq!(
            sign_ssh_message(b"not a pem", None, &oversized, MESSAGE, false).unwrap_err(),
            SealError::Oversized
        );
    }

    #[test]
    fn sign_rejects_trailing_bytes_in_expected_wire_before_kdf() {
        for (kind, alg) in [
            (KeyKind::Ed25519, "ssh-ed25519"),
            (KeyKind::EcP256, "ecdsa-sha2-nistp256"),
        ] {
            let material = unified_ssh_key(kind);
            let wire = material.public_key.as_deref().expect("wire blob");
            let mut trailing = wire.to_vec();
            trailing.push(0xAA);
            let line = expected_line_for_wire(alg, &trailing);
            assert_eq!(
                sign_ssh_message(b"not a pem", None, &line, MESSAGE, false).unwrap_err(),
                SealError::InvalidInput,
                "{kind:?}"
            );
        }
    }

    #[test]
    fn sign_rejects_malformed_expected_wire_before_kdf() {
        for non_canonical in [
            {
                let mut bytes = [0xffu8; 32];
                bytes[0] = 0xee;
                bytes[31] = 0x7f;
                bytes
            },
            {
                let mut bytes = [0u8; 32];
                bytes[0] = 0x01;
                bytes[31] = 0x80;
                bytes
            },
        ] {
            let vk = VerifyingKey::from_bytes(&non_canonical)
                .expect("ed25519-dalek accepts non-canonical encoding");
            assert_ne!(
                VerifyingKey::from(vk.to_edwards()).to_bytes(),
                non_canonical
            );
            let wire = ssh_wire(&[b"ssh-ed25519", &non_canonical]);
            assert_eq!(
                sign_ssh_message(
                    b"not a pem",
                    None,
                    &expected_line_for_wire("ssh-ed25519", &wire),
                    MESSAGE,
                    false,
                )
                .unwrap_err(),
                SealError::InvalidInput
            );
        }

        let truncated = ssh_wire(&[b"ssh-ed25519", &[1, 2, 3]]);
        assert_eq!(
            sign_ssh_message(
                b"not a pem",
                None,
                &expected_line_for_wire("ssh-ed25519", &truncated),
                MESSAGE,
                false,
            )
            .unwrap_err(),
            SealError::InvalidInput
        );
        let wrong_curve = ssh_wire(&[b"ecdsa-sha2-nistp256", b"nistp384", &[0x04u8; 65]]);
        assert_eq!(
            sign_ssh_message(
                b"not a pem",
                None,
                &expected_line_for_wire("ecdsa-sha2-nistp256", &wrong_curve),
                MESSAGE,
                false,
            )
            .unwrap_err(),
            SealError::InvalidInput
        );
        let invalid_point = ssh_wire(&[b"ecdsa-sha2-nistp256", b"nistp256", &[0xFFu8; 65]]);
        assert_eq!(
            sign_ssh_message(
                b"not a pem",
                None,
                &expected_line_for_wire("ecdsa-sha2-nistp256", &invalid_point),
                MESSAGE,
                false,
            )
            .unwrap_err(),
            SealError::InvalidInput
        );
    }

    #[test]
    fn sign_rejects_unsupported_expected_wire_algorithm_before_kdf() {
        let rsa_wire = ssh_wire(&[b"ssh-rsa", &[1, 0, 1], &[0xA0u8; 128]]);
        let p384_wire = ssh_wire(&[b"ecdsa-sha2-nistp384", b"nistp384", &[0x04u8; 97]]);
        for (alg, wire) in [("ssh-rsa", &rsa_wire), ("ecdsa-sha2-nistp384", &p384_wire)] {
            assert_eq!(
                sign_ssh_message(
                    b"not a pem",
                    None,
                    &expected_line_for_wire(alg, wire),
                    MESSAGE,
                    false,
                )
                .unwrap_err(),
                SealError::UnsupportedAlgorithm,
                "{alg}"
            );
        }
    }

    #[test]
    fn sign_rejects_ed25519_expected_wire_in_fips_mode_before_kdf() {
        let material = unified_ssh_key(KeyKind::Ed25519);
        let line = format_openssh_public_key(&material).expect("line");
        assert!(matches!(
            sign_ssh_message(b"not a pem", None, &line, MESSAGE, true).unwrap_err(),
            SealError::FipsDisallowed(_)
        ));
    }

    #[test]
    fn decrypt_rejects_embedded_control_comment() {
        let mut material = unified_ssh_key(KeyKind::Ed25519);
        material.comment = "bad\ncomment".to_owned();
        let pem = openssh_pem(&material, None);
        assert_eq!(
            decrypt_openssh_private_key(&pem, None, false).unwrap_err(),
            SealError::InvalidInput
        );
    }

    #[test]
    fn oversized_passphrase_rejected_before_kdf_in_all_entry_points() {
        let material = unified_ssh_key(KeyKind::Ed25519);
        let pem = openssh_pem(&material, Some(TEST_PASS));
        let line = format_openssh_public_key(&material).expect("line");
        let oversized = vec![b'x'; MAX_OPENSSH_PASSPHRASE_BYTES + 1];
        assert_eq!(
            decrypt_openssh_private_key(&pem, Some(&oversized), false).unwrap_err(),
            SealError::Oversized
        );
        assert_eq!(
            derive_openssh_public_key_line(&pem, Some(&oversized), None, false).unwrap_err(),
            SealError::Oversized
        );
        assert_eq!(
            sign_ssh_message(&pem, Some(&oversized), &line, MESSAGE, false).unwrap_err(),
            SealError::Oversized
        );
        // Pre-KDF: even garbage key bytes report the passphrase bound first.
        assert_eq!(
            decrypt_openssh_private_key(b"garbage", Some(&oversized), false).unwrap_err(),
            SealError::Oversized
        );
    }

    #[test]
    fn unsupported_key_kind_signing_fails_closed() {
        let material = unified_ssh_key(KeyKind::EcP384);
        let pem = openssh_pem(&material, None);
        let line = derive_openssh_public_key_line(&pem, None, None, false).expect("derive");
        assert!(line.starts_with("ecdsa-sha2-nistp384 "));
        assert_eq!(
            sign_ssh_message(&pem, None, &line, MESSAGE, false).unwrap_err(),
            SealError::UnsupportedAlgorithm
        );
    }
}
