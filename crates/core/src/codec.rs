//! Mark 2 `VKPM2` framed secret payload codec plus Cert/Key body validation.
//!
//! Mark 2 replaces the pre-Mark-2 `v1`/`v2`/`v3` content profiles (which carried logins, notes,
//! passkeys, metadata, and attachment manifests inside one payload) with a single fixed frame:
//!
//! ```text
//! +---------+------------+-------------+-----------------+--------------------+
//! | "VKPM2" | version u8 | body_tag u8 | body_len u32_le | body_bytes[len]    |
//! |   5 B   |    (1)     |   (1..=5)   |                 |                    |
//! +---------+------------+-------------+-----------------+--------------------+
//! ```
//!
//! `body_tag` `1` is primary secret bytes, `2` is notes UTF-8, `3` is one custom field UTF-8
//! (clamped by its `type_hint`), `4` is a [`CertificateBody`] (`vault_cert`), and `5` is a
//! [`KeyBody`] (`vault_key`). Attachments use the raw `VK01` attachment envelope without `VKPM2`
//! framing.
//!
//! The decoder bounds `body_len` against the per-tag cap and the remaining slice length **before**
//! allocating a zeroizing buffer, rejects pre-Mark-2 leading version bytes (`0x01..=0x03`), unknown
//! versions/tags, invalid UTF-8, and trailing bytes, and copies text strictly into
//! [`SecretText`]/[`SecretBytes`]/[`KeyBytes`] (never a bare `String`).

#![forbid(unsafe_code)]

use std::fmt;

use const_oid::ObjectIdentifier;
use der::{Decode, asn1::OctetStringRef};
use ed25519_dalek::{SigningKey, VerifyingKey};
use p256::{PublicKey as P256PublicKey, SecretKey as P256SecretKey};
use p384::{PublicKey as P384PublicKey, SecretKey as P384SecretKey};
use p521::{PublicKey as P521PublicKey, SecretKey as P521SecretKey};
use pkcs8::{DecodePrivateKey, DecodePublicKey, PrivateKeyInfoRef};
use rsa::{PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey, traits::PublicKeyParts};
use sec1::EcPrivateKey;
use spki::SubjectPublicKeyInfoRef;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::secret::{KeyBytes, SecretBytes, SecretText};
use crate::types::{CertEncoding, KeyKind, KeyUsage, KeyVisibility};

/// `VKPM2` 5-byte frame magic (`0x56 0x4B 0x50 0x4D 0x32`).
pub const VKPM2_MAGIC: [u8; 5] = *b"VKPM2";
/// Supported `VKPM2` frame version (`1`).
pub const VKPM2_VERSION: u8 = 1;
/// Maximum body byte length for any tag (`64 KiB`).
pub const MAX_PAYLOAD_BYTES: usize = 65_536;
/// Maximum UTF-8 byte length of a standard custom field body (`16 KiB`).
pub const MAX_FIELD_BYTES_STANDARD: usize = 16_384;
/// Maximum UTF-8 byte length of an extended custom field body (`32 KiB`).
pub const MAX_FIELD_BYTES_EXTENDED: usize = 32_768;
/// Maximum aggregate plaintext bytes across all fields on one secret (`256 KiB`).
pub const MAX_AGGREGATE_FIELDS_BYTES: usize = 262_144;
/// Maximum attachment plaintext size (`16 MiB`, enforced by the attachment envelope).
pub const MAX_ATTACHMENT_BYTES: u64 = 16_777_216;
/// Maximum combined byte length of RSA private components (`e_be`, `p_be`, `q_be`).
pub const MAX_RSA_PRIVATE_BYTES: usize = 8192;

/// Fixed `VKPM2` frame header length: magic (5) + version (1) + tag (1) + `body_len` (4).
const VKPM2_HEADER_LEN: usize = 11;

/// `VKPM2` body tag identifiers.
pub mod vkpm2_tag {
    /// Primary secret bytes (`<= 64 KiB`).
    pub const VALUE: u8 = 1;
    /// Notes UTF-8 (`<= 64 KiB`).
    pub const NOTES: u8 = 2;
    /// One custom field UTF-8 (`<= 32 KiB`, clamped by `type_hint`).
    pub const FIELD: u8 = 3;
    /// `CertificateBody` (`vault_cert`).
    pub const CERTIFICATE: u8 = 4;
    /// `KeyBody` (`vault_key`).
    pub const KEY: u8 = 5;
}

/// Sanitized error returned by [`Vkpm2Codec`] and the key/cert body codecs.
///
/// Never embeds decoded payload bytes or secret values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    /// Body or encoded frame exceeds the per-tag or structural size bound.
    TooLarge,
    /// Input ended unexpectedly before finishing the frame or a body field.
    Truncated,
    /// Extra bytes remained after the frame `body_len` or a body field.
    TrailingBytes,
    /// Missing `VKPM2` magic (including pre-Mark-2 `0x01..=0x03`), unknown version, or unknown tag.
    UnsupportedVersionOrTag,
    /// Payload violates structural, UTF-8, uniqueness, SSH, key, or certificate rules.
    Refused,
    /// Decoded `body_tag` does not match the caller's expected tag.
    KindMismatch,
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("payload exceeds size or structural bounds"),
            Self::Truncated => f.write_str("truncated VKPM2 payload"),
            Self::TrailingBytes => f.write_str("trailing bytes in VKPM2 payload"),
            Self::UnsupportedVersionOrTag => {
                f.write_str("unsupported VKPM2 magic, version, or body tag")
            }
            Self::Refused => f.write_str("invalid or refused payload structure"),
            Self::KindMismatch => f.write_str("payload body tag does not match the expected tag"),
        }
    }
}

impl std::error::Error for CodecError {}

/// One decoded `VKPM2` frame body.
pub enum Vkpm2Payload {
    /// Tag `1`: primary secret bytes (`<= 64 KiB`).
    Value(SecretBytes),
    /// Tag `2`: notes UTF-8 (`<= 64 KiB`).
    Notes(SecretText),
    /// Tag `3`: one custom field UTF-8 (`<= 32 KiB`; the caller enforces the `type_hint` cap).
    Field(SecretText),
    /// Tag `4`: public certificate material (leaf plus optional chain).
    Certificate(CertificateBody),
    /// Tag `5`: key material (public, private, or symmetric).
    Key(KeyBody),
}

impl Vkpm2Payload {
    /// Return the `body_tag` byte for this payload.
    #[must_use]
    pub const fn tag(&self) -> u8 {
        match self {
            Self::Value(_) => vkpm2_tag::VALUE,
            Self::Notes(_) => vkpm2_tag::NOTES,
            Self::Field(_) => vkpm2_tag::FIELD,
            Self::Certificate(_) => vkpm2_tag::CERTIFICATE,
            Self::Key(_) => vkpm2_tag::KEY,
        }
    }
}

impl fmt::Debug for Vkpm2Payload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Value(_) => f.write_str("Vkpm2Payload::Value([redacted])"),
            Self::Notes(_) => f.write_str("Vkpm2Payload::Notes([redacted])"),
            Self::Field(_) => f.write_str("Vkpm2Payload::Field([redacted])"),
            Self::Certificate(body) => f
                .debug_tuple("Vkpm2Payload::Certificate")
                .field(body)
                .finish(),
            Self::Key(body) => f.debug_tuple("Vkpm2Payload::Key").field(body).finish(),
        }
    }
}

/// `VKPM2` frame encoder and decoder.
pub struct Vkpm2Codec;

impl Vkpm2Codec {
    /// Validate and encode `payload` into one pre-sized [`SecretBytes`] buffer.
    ///
    /// # Errors
    /// Returns [`CodecError::TooLarge`] when the body exceeds its tag cap or
    /// [`MAX_PAYLOAD_BYTES`], and [`CodecError::Refused`] when any body field violates domain
    /// invariants (certificate structure, key usage/visibility, RSA/SEC1 parameters, UTF-8).
    pub fn encode(payload: &Vkpm2Payload) -> Result<SecretBytes, CodecError> {
        let body_len = measure_body(payload)?;
        if body_len > MAX_PAYLOAD_BYTES {
            return Err(CodecError::TooLarge);
        }
        let total = VKPM2_HEADER_LEN
            .checked_add(body_len)
            .ok_or(CodecError::TooLarge)?;
        let mut frame = Zeroizing::new(vec![0u8; total]);
        let mut pos = 0usize;
        write_slice(&mut frame, &mut pos, &VKPM2_MAGIC)?;
        write_u8(&mut frame, &mut pos, VKPM2_VERSION)?;
        write_u8(&mut frame, &mut pos, payload.tag())?;
        write_u32(
            &mut frame,
            &mut pos,
            u32::try_from(body_len).map_err(|_| CodecError::TooLarge)?,
        )?;
        write_body(payload, &mut frame, &mut pos)?;
        debug_assert_eq!(pos, total);
        Ok(SecretBytes::from_zeroizing(frame))
    }

    /// Decode and strictly validate one `VKPM2` frame.
    ///
    /// # Errors
    /// Returns [`CodecError::UnsupportedVersionOrTag`] for a missing magic (including pre-Mark-2
    /// `0x01..=0x03` leading version bytes), unknown version, or unknown tag;
    /// [`CodecError::TooLarge`] when `body_len` exceeds the tag cap; [`CodecError::Truncated`] or
    /// [`CodecError::TrailingBytes`] for frame length mismatches; and [`CodecError::Refused`] for
    /// invalid UTF-8 or invalid certificate/key bodies.
    pub fn decode(bytes: &[u8]) -> Result<Vkpm2Payload, CodecError> {
        if bytes.len() < VKPM2_MAGIC.len() {
            return Err(CodecError::Truncated);
        }
        if bytes[..VKPM2_MAGIC.len()] != VKPM2_MAGIC {
            return Err(CodecError::UnsupportedVersionOrTag);
        }
        if bytes.len() < VKPM2_HEADER_LEN {
            return Err(CodecError::Truncated);
        }
        if bytes[VKPM2_MAGIC.len()] != VKPM2_VERSION {
            return Err(CodecError::UnsupportedVersionOrTag);
        }
        let tag = bytes[VKPM2_MAGIC.len() + 1];
        let cap = tag_cap(tag).ok_or(CodecError::UnsupportedVersionOrTag)?;
        let len_bytes: [u8; 4] = bytes[VKPM2_MAGIC.len() + 2..VKPM2_HEADER_LEN]
            .try_into()
            .map_err(|_| CodecError::Truncated)?;
        let body_len =
            usize::try_from(u32::from_le_bytes(len_bytes)).map_err(|_| CodecError::TooLarge)?;
        if body_len > cap {
            return Err(CodecError::TooLarge);
        }
        let available = bytes.len() - VKPM2_HEADER_LEN;
        if available < body_len {
            return Err(CodecError::Truncated);
        }
        if available > body_len {
            return Err(CodecError::TrailingBytes);
        }
        let mut body = Zeroizing::new(vec![0u8; body_len]);
        body.copy_from_slice(&bytes[VKPM2_HEADER_LEN..]);
        decode_body(tag, body)
    }

    /// Decode `bytes` and require its `body_tag` to equal `expected_tag`.
    ///
    /// # Errors
    /// Returns any [`Vkpm2Codec::decode`] error, or [`CodecError::KindMismatch`] when the frame is a
    /// different but valid tag.
    pub fn decode_expected(bytes: &[u8], expected_tag: u8) -> Result<Vkpm2Payload, CodecError> {
        let payload = Self::decode(bytes)?;
        if payload.tag() != expected_tag {
            return Err(CodecError::KindMismatch);
        }
        Ok(payload)
    }
}

/// Return the `body_len` cap for `tag`, or `None` for an unknown tag.
const fn tag_cap(tag: u8) -> Option<usize> {
    match tag {
        vkpm2_tag::VALUE | vkpm2_tag::NOTES | vkpm2_tag::CERTIFICATE | vkpm2_tag::KEY => {
            Some(MAX_PAYLOAD_BYTES)
        }
        vkpm2_tag::FIELD => Some(MAX_FIELD_BYTES_EXTENDED),
        _ => None,
    }
}

fn measure_body(payload: &Vkpm2Payload) -> Result<usize, CodecError> {
    match payload {
        Vkpm2Payload::Value(bytes) => {
            if bytes.len() > MAX_PAYLOAD_BYTES {
                return Err(CodecError::TooLarge);
            }
            Ok(bytes.len())
        }
        Vkpm2Payload::Notes(text) => measure_text(text, MAX_PAYLOAD_BYTES),
        Vkpm2Payload::Field(text) => measure_text(text, MAX_FIELD_BYTES_EXTENDED),
        Vkpm2Payload::Certificate(body) => measure_certificate(body),
        Vkpm2Payload::Key(body) => measure_key(body),
    }
}

fn measure_text(text: &SecretText, cap: usize) -> Result<usize, CodecError> {
    if text.len() > cap {
        return Err(CodecError::TooLarge);
    }
    Ok(text.len())
}

fn write_body(payload: &Vkpm2Payload, frame: &mut [u8], pos: &mut usize) -> Result<(), CodecError> {
    match payload {
        Vkpm2Payload::Value(bytes) => write_slice(frame, pos, bytes.expose()),
        Vkpm2Payload::Notes(text) | Vkpm2Payload::Field(text) => {
            write_slice(frame, pos, text.as_bytes())
        }
        Vkpm2Payload::Certificate(body) => write_certificate(body, frame, pos),
        Vkpm2Payload::Key(body) => write_key(body, frame, pos),
    }
}

fn decode_body(tag: u8, body: Zeroizing<Vec<u8>>) -> Result<Vkpm2Payload, CodecError> {
    match tag {
        vkpm2_tag::VALUE => Ok(Vkpm2Payload::Value(SecretBytes::from_zeroizing(body))),
        vkpm2_tag::NOTES => {
            let text = SecretText::from_utf8(&body).map_err(|_| CodecError::Refused)?;
            Ok(Vkpm2Payload::Notes(text))
        }
        vkpm2_tag::FIELD => {
            let text = SecretText::from_utf8(&body).map_err(|_| CodecError::Refused)?;
            Ok(Vkpm2Payload::Field(text))
        }
        vkpm2_tag::CERTIFICATE => {
            let mut reader = Reader::new(&body);
            let certificate = decode_certificate(&mut reader)?;
            if reader.remaining() != 0 {
                return Err(CodecError::TrailingBytes);
            }
            Ok(Vkpm2Payload::Certificate(certificate))
        }
        vkpm2_tag::KEY => {
            let mut reader = Reader::new(&body);
            let key = decode_key(&mut reader)?;
            if reader.remaining() != 0 {
                return Err(CodecError::TrailingBytes);
            }
            Ok(Vkpm2Payload::Key(key))
        }
        _ => Err(CodecError::UnsupportedVersionOrTag),
    }
}

/// TOTP hash algorithm (`TotpConfig`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpAlg {
    /// HMAC-SHA1 (`1`).
    Sha1 = 1,
    /// HMAC-SHA256 (`2`).
    Sha256 = 2,
    /// HMAC-SHA512 (`3`).
    Sha512 = 3,
}

impl TotpAlg {
    /// Decode from the persisted algorithm byte.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Sha1),
            2 => Some(Self::Sha256),
            3 => Some(Self::Sha512),
            _ => None,
        }
    }

    /// Persisted algorithm byte.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self as u8
    }
}

/// TOTP seed parameters (`type_hint = totp`).
pub struct TotpConfig {
    /// Hash algorithm.
    pub alg: TotpAlg,
    /// Code digits (`6` or `8`).
    pub digits: u8,
    /// Step period in seconds (`15..=300`).
    pub period_secs: u16,
    /// Raw TOTP secret bytes (`1..=128`).
    pub secret: SecretBytes,
}

impl fmt::Debug for TotpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpConfig")
            .field("alg", &self.alg)
            .field("digits", &self.digits)
            .field("period_secs", &self.period_secs)
            .field("secret", &"[redacted]")
            .finish()
    }
}

/// RFC 4226 HOTP parameters (`type_hint = hotp`); consumption advances `counter` under CAS.
pub struct HotpConfig {
    /// Hash algorithm.
    pub alg: TotpAlg,
    /// Code digits (`6` or `8`).
    pub digits: u8,
    /// Next counter value.
    pub counter: u64,
    /// Raw HOTP secret bytes (`1..=128`).
    pub secret: SecretBytes,
}

impl fmt::Debug for HotpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HotpConfig")
            .field("alg", &self.alg)
            .field("digits", &self.digits)
            .field("counter", &self.counter)
            .field("secret", &"[redacted]")
            .finish()
    }
}

/// Certificate payload (`body_tag = 4`, public leaf plus chain only, never private keys).
#[derive(PartialEq, Eq)]
pub struct CertificateBody {
    /// Wire/text encoding.
    pub encoding: CertEncoding,
    /// Leaf certificate bytes (`1..=65520`).
    pub leaf: Vec<u8>,
    /// Intermediate/root chain entries (`0..=16`, each `1..=65520`).
    pub chain: Vec<Vec<u8>>,
}

impl fmt::Debug for CertificateBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificateBody")
            .field("encoding", &self.encoding)
            .field("leaf_len", &self.leaf.len())
            .field("chain_len", &self.chain.len())
            .finish()
    }
}

/// Supported SSH key algorithms inside [`KeyBodyFormat::SshParsed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshKeyAlg {
    /// `ssh-ed25519` (`1`).
    Ed25519 = 1,
    /// `ecdsa-sha2-nistp256` (`2`).
    EcdsaNistP256 = 2,
    /// `ssh-rsa` (`3`).
    Rsa = 3,
}

impl SshKeyAlg {
    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Ed25519),
            2 => Some(Self::EcdsaNistP256),
            3 => Some(Self::Rsa),
            _ => None,
        }
    }
}

/// Parsed SSH private key components (`body_format = 0x02`).
pub enum SshPrivateKey {
    /// 32-byte Ed25519 seed.
    Ed25519 {
        /// 32-byte seed.
        seed: KeyBytes,
    },
    /// 32-byte NIST P-256 scalar.
    EcdsaNistP256 {
        /// 32-byte scalar.
        scalar: KeyBytes,
    },
    /// Canonical unsigned big-endian RSA components (`e`, `p`, `q`, combined `<= 8192` bytes).
    Rsa {
        /// Canonical big-endian public exponent (`e >= 3`, odd, no leading `0x00`).
        e_be: SecretBytes,
        /// Canonical big-endian prime `p` (`> 1`, odd, no leading `0x00`).
        p_be: SecretBytes,
        /// Canonical big-endian prime `q` (`> 1`, odd, no leading `0x00`).
        q_be: SecretBytes,
    },
}

impl fmt::Debug for SshPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ed25519 { .. } => f.write_str("SshPrivateKey::Ed25519([redacted])"),
            Self::EcdsaNistP256 { .. } => f.write_str("SshPrivateKey::EcdsaNistP256([redacted])"),
            Self::Rsa { .. } => f.write_str("SshPrivateKey::Rsa([redacted])"),
        }
    }
}

/// Unified explicit public plus private key material (`body_format = 0x03`).
pub struct UnifiedKeyMaterial {
    /// Concrete algorithm and bit-width (`1..=11`).
    pub key_kind: KeyKind,
    /// Canonical public key bytes (`1..=8192` bytes when `Some`; `None` for symmetric keys).
    pub public_key: Option<Vec<u8>>,
    /// Canonical unencrypted private or symmetric key material (`1..=32_768` bytes when `Some`).
    pub private_key: Option<SecretBytes>,
    /// Optional non-secret UTF-8 comment (`0..=256` bytes, no NUL).
    pub comment: String,
}

impl fmt::Debug for UnifiedKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnifiedKeyMaterial")
            .field("key_kind", &self.key_kind)
            .field("public_key_len", &self.public_key.as_ref().map(Vec::len))
            .field("private_key", &"[redacted]")
            .field("comment", &"[redacted]")
            .finish()
    }
}

/// Key material representation inside [`KeyBody`].
pub enum KeyBodyFormat {
    /// Generic raw key bytes (`0x01`; forbidden when `key_usage == KeyUsage::Ssh`).
    GenericRaw(SecretBytes),
    /// Parsed SSH key components (`0x02`; requires `key_usage == KeyUsage::Ssh`).
    SshParsed {
        /// SSH algorithm.
        alg: SshKeyAlg,
        /// Wire-format SSH public key blob (`1..=4096` bytes).
        pub_blob: Vec<u8>,
        /// UTF-8 comment (`0..=256` bytes).
        comment: String,
        /// Private component (`Some` iff `visibility == KeyVisibility::Private`).
        private: Option<SshPrivateKey>,
    },
    /// Unified explicit public plus private key material (`0x03`).
    Unified(UnifiedKeyMaterial),
}

impl fmt::Debug for KeyBodyFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GenericRaw(_) => f.write_str("KeyBodyFormat::GenericRaw([redacted])"),
            Self::SshParsed {
                alg,
                pub_blob,
                comment: _,
                private,
            } => f
                .debug_struct("KeyBodyFormat::SshParsed")
                .field("alg", alg)
                .field("pub_blob_len", &pub_blob.len())
                .field("comment", &"[redacted]")
                .field("has_private", &private.is_some())
                .finish(),
            Self::Unified(material) => f
                .debug_tuple("KeyBodyFormat::Unified")
                .field(material)
                .finish(),
        }
    }
}

/// Key payload (`body_tag = 5`).
pub struct KeyBody {
    /// Key usage category.
    pub key_usage: KeyUsage,
    /// Public or private visibility.
    pub visibility: KeyVisibility,
    /// Algorithm label (`1..=64` UTF-8 bytes, no NUL/control).
    pub algorithm: String,
    /// Payload body format.
    pub format: KeyBodyFormat,
}

impl fmt::Debug for KeyBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyBody")
            .field("key_usage", &self.key_usage)
            .field("visibility", &self.visibility)
            .field("algorithm", &self.algorithm)
            .field("format", &"[redacted]")
            .finish()
    }
}

/// Wrapped 32-byte DEK payload (persisted in `vault_key_slot.wrapped_key`).
pub struct WrappedDekBody {
    /// Exact 32-byte DEK.
    pub dek: KeyBytes,
}

impl WrappedDekBody {
    /// Encode the exact 32-byte sealed plaintext.
    #[must_use]
    pub fn encode(&self) -> SecretBytes {
        SecretBytes::from_slice(self.dek.expose())
    }

    /// Decode an exact 32-byte sealed plaintext.
    ///
    /// # Errors
    /// Returns [`CodecError::Truncated`], [`CodecError::TrailingBytes`], or [`CodecError::Refused`]
    /// when the length is not exactly `32`.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        Ok(Self {
            dek: exact_key_bytes::<32>(bytes)?,
        })
    }
}

impl fmt::Debug for WrappedDekBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WrappedDekBody([redacted])")
    }
}

/// User-only principal keypair backup payload (`identity_sk` plus `encryption_sk`).
pub struct PrincipalKeyBackupBody {
    /// 32-byte Ed25519 identity secret seed.
    pub identity_sk: KeyBytes,
    /// 32-byte X25519 encryption secret scalar.
    pub encryption_sk: KeyBytes,
}

impl PrincipalKeyBackupBody {
    /// Encode the exact 64-byte sealed plaintext (`identity_sk || encryption_sk`).
    #[must_use]
    pub fn encode(&self) -> SecretBytes {
        let mut plaintext = Zeroizing::new(vec![0u8; 64]);
        plaintext[..32].copy_from_slice(self.identity_sk.expose());
        plaintext[32..].copy_from_slice(self.encryption_sk.expose());
        SecretBytes::from_zeroizing(plaintext)
    }

    /// Decode an exact 64-byte sealed plaintext.
    ///
    /// # Errors
    /// Returns [`CodecError::Truncated`], [`CodecError::TrailingBytes`], or [`CodecError::Refused`]
    /// when the length is not exactly `64`.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        if bytes.len() < 64 {
            return Err(CodecError::Truncated);
        }
        if bytes.len() > 64 {
            return Err(CodecError::TrailingBytes);
        }
        Ok(Self {
            identity_sk: exact_key_bytes::<32>(&bytes[..32])?,
            encryption_sk: exact_key_bytes::<32>(&bytes[32..])?,
        })
    }
}

impl fmt::Debug for PrincipalKeyBackupBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrincipalKeyBackupBody([redacted])")
    }
}

/// Wrapped 32-byte local master key payload (composite local unlock slots).
pub struct WrappedLocalMkBody {
    /// Exact 32-byte `local_mk`.
    pub local_mk: KeyBytes,
}

impl WrappedLocalMkBody {
    /// Encode a borrowed 32-byte local master key as the exact sealed plaintext.
    ///
    /// Borrows `local_mk` directly with no stack `[u8; 32]` copy, so the live master
    /// key is never copied by value onto the stack.
    ///
    /// # Errors
    /// Returns [`CodecError::Refused`] if encoding would fail (currently infallible
    /// for a well-formed 32-byte [`KeyBytes`], retained for the fallible API shape).
    pub fn encode_key(local_mk: &KeyBytes) -> Result<SecretBytes, CodecError> {
        Ok(SecretBytes::from_slice(local_mk.expose()))
    }

    /// Encode the exact 32-byte sealed plaintext.
    #[must_use]
    pub fn encode(&self) -> SecretBytes {
        SecretBytes::from_slice(self.local_mk.expose())
    }

    /// Decode an exact 32-byte sealed plaintext.
    ///
    /// # Errors
    /// Returns [`CodecError::Truncated`], [`CodecError::TrailingBytes`], or [`CodecError::Refused`]
    /// when the length is not exactly `32`.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        Ok(Self {
            local_mk: exact_key_bytes::<32>(bytes)?,
        })
    }
}

impl fmt::Debug for WrappedLocalMkBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WrappedLocalMkBody([redacted])")
    }
}

/// Copy an exactly `N`-byte slice into a zeroizing [`KeyBytes`] buffer.
fn exact_key_bytes<const N: usize>(bytes: &[u8]) -> Result<KeyBytes, CodecError> {
    if bytes.len() < N {
        return Err(CodecError::Truncated);
    }
    if bytes.len() > N {
        return Err(CodecError::TrailingBytes);
    }
    KeyBytes::from_slice(bytes).ok_or(CodecError::Refused)
}

fn validate_rsa_component(bytes: &[u8], min_gt_one: bool) -> Result<(), CodecError> {
    if bytes.is_empty() || bytes[0] == 0 {
        return Err(CodecError::Refused);
    }
    // Must be odd (least significant bit == 1).
    if (bytes[bytes.len() - 1] & 1) == 0 {
        return Err(CodecError::Refused);
    }
    if min_gt_one && bytes.len() == 1 && bytes[0] <= 1 {
        return Err(CodecError::Refused);
    }
    Ok(())
}

fn contains_private_key_markers(bytes: &[u8]) -> bool {
    const PRIVATE_KEY_MARKER: &[u8] = b"PRIVATE KEY";
    const OPENSSH_V1_MARKER: &[u8] = b"openssh-key-v1";
    bytes
        .windows(PRIVATE_KEY_MARKER.len())
        .any(|window| window.eq_ignore_ascii_case(PRIVATE_KEY_MARKER))
        || bytes
            .windows(OPENSSH_V1_MARKER.len())
            .any(|window| window == OPENSSH_V1_MARKER)
}

fn contains_openpgp_secret_packet_header(bytes: &[u8]) -> bool {
    // OpenPGP Secret-Key (tag 5) and Secret-Subkey (tag 7) packet headers:
    // - Old format (bit 7 = 1, bit 6 = 0): (tag << 2) | len_type => 0x94..=0x97, 0x9C..=0x9F
    // - New format (bit 7 = 1, bit 6 = 1): 0xC0 | tag => 0xC5, 0xC7
    matches!(bytes.first(), Some(0x94..=0x97 | 0x9C..=0x9F | 0xC5 | 0xC7))
}

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), CodecError> {
    let (&tag, rest) = input.split_first().ok_or(CodecError::Refused)?;
    let (&len_byte, rest) = rest.split_first().ok_or(CodecError::Refused)?;
    let (len, body_and_tail) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), rest)
    } else {
        let num_octets = usize::from(len_byte & 0x7F);
        if num_octets == 0 || num_octets > 4 || rest.len() < num_octets {
            return Err(CodecError::Refused);
        }
        let (len_bytes, tail) = rest.split_at(num_octets);
        // DER requires shortest length encoding and forbids leading zero octets.
        if len_bytes[0] == 0 {
            return Err(CodecError::Refused);
        }
        let mut len = 0usize;
        for &byte in len_bytes {
            len = (len << 8) | usize::from(byte);
        }
        if len < 128 {
            return Err(CodecError::Refused);
        }
        (len, tail)
    };
    if body_and_tail.len() < len {
        return Err(CodecError::Refused);
    }
    let (content, rem) = body_and_tail.split_at(len);
    Ok((tag, content, rem))
}

/// Structural check that `der` is an X.509 Certificate (`SEQUENCE { SEQUENCE, SEQUENCE, BIT STRING }`),
/// which excludes PKCS#8 `PrivateKeyInfo` (`SEQUENCE { INTEGER, ... }`), `EncryptedPrivateKeyInfo`
/// (`SEQUENCE { SEQUENCE, OCTET STRING }`), `RSAPrivateKey`, and `ECPrivateKey`.
fn validate_x509_der_structure(der: &[u8]) -> Result<(), CodecError> {
    if contains_private_key_markers(der) {
        return Err(CodecError::Refused);
    }
    let (outer_tag, outer_body, outer_rem) = read_der_tlv(der)?;
    if outer_tag != 0x30 || !outer_rem.is_empty() {
        return Err(CodecError::Refused);
    }
    let (tbs_tag, tbs_body, after_tbs) = read_der_tlv(outer_body)?;
    if tbs_tag != 0x30 || tbs_body.is_empty() {
        return Err(CodecError::Refused);
    }
    let (alg_tag, alg_body, after_alg) = read_der_tlv(after_tbs)?;
    if alg_tag != 0x30 || alg_body.is_empty() {
        return Err(CodecError::Refused);
    }
    let (sig_tag, sig_body, after_sig) = read_der_tlv(after_alg)?;
    if sig_tag != 0x03 || sig_body.is_empty() || !after_sig.is_empty() {
        return Err(CodecError::Refused);
    }
    Ok(())
}

struct SshWireReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SshWireReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], CodecError> {
        let end = self.pos.checked_add(len).ok_or(CodecError::Refused)?;
        if end > self.bytes.len() {
            return Err(CodecError::Refused);
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u32_be(&mut self) -> Result<u32, CodecError> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_u64_be(&mut self) -> Result<u64, CodecError> {
        let bytes = self.take(8)?;
        Ok(u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    fn read_string(&mut self) -> Result<&'a [u8], CodecError> {
        let len = usize::try_from(self.read_u32_be()?).map_err(|_| CodecError::Refused)?;
        self.take(len)
    }

    fn read_utf8_string(&mut self) -> Result<&'a str, CodecError> {
        let bytes = self.read_string()?;
        std::str::from_utf8(bytes).map_err(|_| CodecError::Refused)
    }
}

fn validate_positive_ssh_mpint(bytes: &[u8]) -> Result<&[u8], CodecError> {
    if bytes.is_empty() || (bytes[0] & 0x80) != 0 {
        return Err(CodecError::Refused);
    }
    if bytes[0] == 0 {
        if bytes.len() == 1 || (bytes[1] & 0x80) == 0 {
            return Err(CodecError::Refused);
        }
        Ok(&bytes[1..])
    } else {
        Ok(bytes)
    }
}

fn validate_openssh_cert_wire(bytes: &[u8]) -> Result<(), CodecError> {
    let mut reader = SshWireReader::new(bytes);
    let key_type = reader.read_utf8_string()?;
    if !key_type.ends_with("-cert-v01@openssh.com") {
        return Err(CodecError::Refused);
    }
    let nonce = reader.read_string()?;
    if nonce.is_empty() || nonce.len() > 256 {
        return Err(CodecError::Refused);
    }

    match key_type {
        "ssh-ed25519-cert-v01@openssh.com" => {
            if reader.read_string()?.len() != 32 {
                return Err(CodecError::Refused);
            }
        }
        "sk-ssh-ed25519-cert-v01@openssh.com" => {
            if reader.read_string()?.len() != 32 {
                return Err(CodecError::Refused);
            }
            if reader.read_utf8_string()?.is_empty() {
                return Err(CodecError::Refused);
            }
        }
        "ecdsa-sha2-nistp256-cert-v01@openssh.com"
        | "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com" => {
            if reader.read_utf8_string()? != "nistp256" {
                return Err(CodecError::Refused);
            }
            let point = reader.read_string()?;
            if point.len() != 65 || point[0] != 0x04 {
                return Err(CodecError::Refused);
            }
            if key_type.starts_with("sk-") && reader.read_utf8_string()?.is_empty() {
                return Err(CodecError::Refused);
            }
        }
        "ecdsa-sha2-nistp384-cert-v01@openssh.com" => {
            if reader.read_utf8_string()? != "nistp384" {
                return Err(CodecError::Refused);
            }
            let point = reader.read_string()?;
            if point.len() != 97 || point[0] != 0x04 {
                return Err(CodecError::Refused);
            }
        }
        "ecdsa-sha2-nistp521-cert-v01@openssh.com" => {
            if reader.read_utf8_string()? != "nistp521" {
                return Err(CodecError::Refused);
            }
            let point = reader.read_string()?;
            if point.len() != 133 || point[0] != 0x04 {
                return Err(CodecError::Refused);
            }
        }
        "ssh-rsa-cert-v01@openssh.com" => {
            validate_positive_ssh_mpint(reader.read_string()?)?;
            validate_positive_ssh_mpint(reader.read_string()?)?;
        }
        _ => return Err(CodecError::Refused),
    }

    let _serial = reader.read_u64_be()?;
    let cert_type = reader.read_u32_be()?;
    if !matches!(cert_type, 1 | 2) {
        return Err(CodecError::Refused);
    }
    let _key_id = reader.read_string()?;
    let _valid_principals = reader.read_string()?;
    let _valid_after = reader.read_u64_be()?;
    let _valid_before = reader.read_u64_be()?;
    let _critical_options = reader.read_string()?;
    let _extensions = reader.read_string()?;
    let _reserved = reader.read_string()?;
    let signature_key = reader.read_string()?;
    let signature = reader.read_string()?;
    if signature_key.is_empty() || signature.is_empty() || reader.remaining() != 0 {
        return Err(CodecError::Refused);
    }
    Ok(())
}

fn validate_cert_entry(encoding: CertEncoding, bytes: &[u8]) -> Result<(), CodecError> {
    if bytes.is_empty() || bytes.len() > 65_520 || contains_private_key_markers(bytes) {
        return Err(CodecError::Refused);
    }
    match encoding {
        CertEncoding::Pem => {
            let trimmed = bytes.trim_ascii();
            if !trimmed.starts_with(b"-----BEGIN CERTIFICATE-----")
                || !trimmed.ends_with(b"-----END CERTIFICATE-----")
            {
                return Err(CodecError::Refused);
            }
            // Reject multiple PEM headers inside a single cert entry.
            if trimmed[27..]
                .windows(b"-----BEGIN ".len())
                .any(|window| window == b"-----BEGIN ")
            {
                return Err(CodecError::Refused);
            }
            let (label, der) = pem_rfc7468::decode_vec(trimmed).map_err(|_| CodecError::Refused)?;
            if label != "CERTIFICATE" {
                return Err(CodecError::Refused);
            }
            validate_x509_der_structure(&der)
        }
        CertEncoding::Der => validate_x509_der_structure(bytes),
        CertEncoding::OpensshCert => validate_openssh_cert_wire(bytes),
    }
}

fn measure_certificate(body: &CertificateBody) -> Result<usize, CodecError> {
    if body.chain.len() > 16 {
        return Err(CodecError::TooLarge);
    }
    validate_cert_entry(body.encoding, &body.leaf)?;
    let mut len = 1 + 4 + body.leaf.len() + 1;
    for cert in &body.chain {
        validate_cert_entry(body.encoding, cert)?;
        len = len
            .checked_add(4 + cert.len())
            .ok_or(CodecError::TooLarge)?;
    }
    Ok(len)
}

fn write_certificate(
    body: &CertificateBody,
    frame: &mut [u8],
    pos: &mut usize,
) -> Result<(), CodecError> {
    write_u8(frame, pos, body.encoding.to_byte())?;
    write_u32_bytes(frame, pos, &body.leaf)?;
    write_u8(
        frame,
        pos,
        u8::try_from(body.chain.len()).map_err(|_| CodecError::TooLarge)?,
    )?;
    for cert in &body.chain {
        write_u32_bytes(frame, pos, cert)?;
    }
    Ok(())
}

fn decode_certificate(reader: &mut Reader<'_>) -> Result<CertificateBody, CodecError> {
    let encoding = CertEncoding::from_byte(reader.read_u8()?).ok_or(CodecError::Refused)?;
    let leaf_len = usize::try_from(reader.read_u32()?).map_err(|_| CodecError::TooLarge)?;
    if leaf_len == 0 || leaf_len > 65_520 {
        return Err(CodecError::Refused);
    }
    let leaf = reader.take(leaf_len)?.to_vec();
    validate_cert_entry(encoding, &leaf)?;

    let chain_count = usize::from(reader.read_u8()?);
    if chain_count > 16 {
        return Err(CodecError::TooLarge);
    }
    let mut chain = Vec::with_capacity(chain_count);
    for _ in 0..chain_count {
        let cert_len = usize::try_from(reader.read_u32()?).map_err(|_| CodecError::TooLarge)?;
        if cert_len == 0 || cert_len > 65_520 {
            return Err(CodecError::Refused);
        }
        let cert = reader.take(cert_len)?.to_vec();
        validate_cert_entry(encoding, &cert)?;
        chain.push(cert);
    }
    Ok(CertificateBody {
        encoding,
        leaf,
        chain,
    })
}

fn validate_ssh_parsed(
    alg: SshKeyAlg,
    pub_blob: &[u8],
    visibility: KeyVisibility,
    private: Option<&SshPrivateKey>,
) -> Result<(), CodecError> {
    if pub_blob.is_empty() || pub_blob.len() > 4096 {
        return Err(CodecError::Refused);
    }
    let mut reader = SshWireReader::new(pub_blob);
    let key_type = reader.read_utf8_string()?;

    match (alg, visibility, private) {
        (SshKeyAlg::Ed25519, KeyVisibility::Public, None)
        | (SshKeyAlg::Ed25519, KeyVisibility::Private, Some(SshPrivateKey::Ed25519 { .. })) => {
            if key_type != "ssh-ed25519" {
                return Err(CodecError::Refused);
            }
            let public_key = reader.read_string()?;
            if public_key.len() != 32 || reader.remaining() != 0 {
                return Err(CodecError::Refused);
            }
            if let Some(SshPrivateKey::Ed25519 { seed }) = private {
                let derived = SigningKey::from_bytes(seed.expose()).verifying_key();
                if !bool::from(derived.as_bytes().ct_eq(public_key)) {
                    return Err(CodecError::Refused);
                }
            }
            Ok(())
        }
        (SshKeyAlg::EcdsaNistP256, KeyVisibility::Public, None)
        | (
            SshKeyAlg::EcdsaNistP256,
            KeyVisibility::Private,
            Some(SshPrivateKey::EcdsaNistP256 { .. }),
        ) => {
            if key_type != "ecdsa-sha2-nistp256" || reader.read_utf8_string()? != "nistp256" {
                return Err(CodecError::Refused);
            }
            let point = reader.read_string()?;
            if point.len() != 65 || point[0] != 0x04 || reader.remaining() != 0 {
                return Err(CodecError::Refused);
            }
            if let Some(SshPrivateKey::EcdsaNistP256 { scalar }) = private
                && bool::from(scalar.expose().ct_eq(&[0u8; 32]))
            {
                return Err(CodecError::Refused);
            }
            Ok(())
        }
        (SshKeyAlg::Rsa, KeyVisibility::Public, None)
        | (SshKeyAlg::Rsa, KeyVisibility::Private, Some(SshPrivateKey::Rsa { .. })) => {
            if key_type != "ssh-rsa" {
                return Err(CodecError::Refused);
            }
            let pub_e = validate_positive_ssh_mpint(reader.read_string()?)?;
            let _pub_n = validate_positive_ssh_mpint(reader.read_string()?)?;
            if reader.remaining() != 0 {
                return Err(CodecError::Refused);
            }
            if let Some(SshPrivateKey::Rsa { e_be, p_be, q_be }) = private {
                validate_rsa_component(e_be.expose(), true)?;
                if e_be.len() == 1 && e_be.expose()[0] < 3 {
                    return Err(CodecError::Refused);
                }
                if pub_e != e_be.expose() {
                    return Err(CodecError::Refused);
                }
                validate_rsa_component(p_be.expose(), true)?;
                validate_rsa_component(q_be.expose(), true)?;
                let priv_total = e_be.len() + p_be.len() + q_be.len();
                if priv_total > MAX_RSA_PRIVATE_BYTES {
                    return Err(CodecError::TooLarge);
                }
            }
            Ok(())
        }
        _ => Err(CodecError::Refused),
    }
}

const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_SECP521R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

fn unsigned_be_bit_width(mut bytes: &[u8]) -> usize {
    while let Some((&0, rest)) = bytes.split_first() {
        bytes = rest;
    }
    if bytes.is_empty() {
        return 0;
    }
    (bytes.len() - 1) * 8 + (8 - bytes[0].leading_zeros() as usize)
}

fn ssh_mpint_bit_width(trimmed_positive: &[u8]) -> usize {
    if trimmed_positive.is_empty() || trimmed_positive[0] == 0 {
        return 0;
    }
    (trimmed_positive.len() - 1) * 8 + (8 - trimmed_positive[0].leading_zeros() as usize)
}

const fn expected_rsa_bits(kind: KeyKind) -> Option<usize> {
    match kind {
        KeyKind::Rsa2048 => Some(2048),
        KeyKind::Rsa3072 => Some(3072),
        KeyKind::Rsa4096 => Some(4096),
        _ => None,
    }
}

enum ParsedPublicKey {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    EcSec1(Vec<u8>),
    Ed25519([u8; 32]),
}

fn parse_spki_public_key(kind: KeyKind, spki_der: &[u8]) -> Result<ParsedPublicKey, CodecError> {
    match kind {
        KeyKind::Rsa2048 | KeyKind::Rsa3072 | KeyKind::Rsa4096 => {
            let expected = expected_rsa_bits(kind).ok_or(CodecError::Refused)?;
            let spki =
                SubjectPublicKeyInfoRef::from_der(spki_der).map_err(|_| CodecError::Refused)?;
            if spki.algorithm.oid != pkcs1::ALGORITHM_OID
                || spki.subject_public_key.unused_bits() != 0
            {
                return Err(CodecError::Refused);
            }
            let rsa_pub = pkcs1::RsaPublicKeyRef::from_der(spki.subject_public_key.raw_bytes())
                .map_err(|_| CodecError::Refused)?;
            if unsigned_be_bit_width(rsa_pub.modulus.as_bytes()) != expected
                || rsa_pub.public_exponent.as_bytes().is_empty()
                || rsa_pub.public_exponent.as_bytes().len() > 8
            {
                return Err(CodecError::Refused);
            }
            let public_key =
                RsaPublicKey::from_public_key_der(spki_der).map_err(|_| CodecError::Refused)?;
            if public_key.n().bit_width() as usize != expected {
                return Err(CodecError::Refused);
            }
            Ok(ParsedPublicKey::Rsa {
                n: public_key.n_bytes().into_vec(),
                e: public_key.e_bytes().into_vec(),
            })
        }
        KeyKind::EcP256 => {
            let public_key =
                P256PublicKey::from_public_key_der(spki_der).map_err(|_| CodecError::Refused)?;
            Ok(ParsedPublicKey::EcSec1(
                public_key.to_sec1_bytes().into_vec(),
            ))
        }
        KeyKind::EcP384 => {
            let spki =
                SubjectPublicKeyInfoRef::from_der(spki_der).map_err(|_| CodecError::Refused)?;
            if spki.algorithm.oid != OID_EC_PUBLIC_KEY
                || spki.algorithm.parameters_oid() != Ok(OID_SECP384R1)
                || spki.subject_public_key.unused_bits() != 0
            {
                return Err(CodecError::Refused);
            }
            let public_key = P384PublicKey::from_sec1_bytes(spki.subject_public_key.raw_bytes())
                .map_err(|_| CodecError::Refused)?;
            Ok(ParsedPublicKey::EcSec1(
                public_key.to_sec1_bytes().into_vec(),
            ))
        }
        KeyKind::EcP521 => {
            let spki =
                SubjectPublicKeyInfoRef::from_der(spki_der).map_err(|_| CodecError::Refused)?;
            if spki.algorithm.oid != OID_EC_PUBLIC_KEY
                || spki.algorithm.parameters_oid() != Ok(OID_SECP521R1)
                || spki.subject_public_key.unused_bits() != 0
            {
                return Err(CodecError::Refused);
            }
            let public_key = P521PublicKey::from_sec1_bytes(spki.subject_public_key.raw_bytes())
                .map_err(|_| CodecError::Refused)?;
            Ok(ParsedPublicKey::EcSec1(
                public_key.to_sec1_bytes().into_vec(),
            ))
        }
        KeyKind::Ed25519 => {
            let spki =
                SubjectPublicKeyInfoRef::from_der(spki_der).map_err(|_| CodecError::Refused)?;
            if spki.algorithm.oid != OID_ED25519
                || spki.algorithm.parameters.is_some()
                || spki.subject_public_key.unused_bits() != 0
            {
                return Err(CodecError::Refused);
            }
            let raw: [u8; 32] = spki
                .subject_public_key
                .raw_bytes()
                .try_into()
                .map_err(|_| CodecError::Refused)?;
            let verifying = VerifyingKey::from_bytes(&raw).map_err(|_| CodecError::Refused)?;
            Ok(ParsedPublicKey::Ed25519(verifying.to_bytes()))
        }
        _ => Err(CodecError::Refused),
    }
}

fn parse_ssh_wire_public_key(
    kind: KeyKind,
    pub_blob: &[u8],
) -> Result<ParsedPublicKey, CodecError> {
    let mut reader = SshWireReader::new(pub_blob);
    let key_type = reader.read_utf8_string()?;
    let parsed = match kind {
        KeyKind::Ed25519 => {
            if key_type != "ssh-ed25519" {
                return Err(CodecError::Refused);
            }
            let raw: [u8; 32] = reader
                .read_string()?
                .try_into()
                .map_err(|_| CodecError::Refused)?;
            let verifying = VerifyingKey::from_bytes(&raw).map_err(|_| CodecError::Refused)?;
            ParsedPublicKey::Ed25519(verifying.to_bytes())
        }
        KeyKind::EcP256 => {
            if key_type != "ecdsa-sha2-nistp256" || reader.read_utf8_string()? != "nistp256" {
                return Err(CodecError::Refused);
            }
            let point = reader.read_string()?;
            if point.len() != 65 || point[0] != 0x04 {
                return Err(CodecError::Refused);
            }
            let public_key =
                P256PublicKey::from_sec1_bytes(point).map_err(|_| CodecError::Refused)?;
            ParsedPublicKey::EcSec1(public_key.to_sec1_bytes().into_vec())
        }
        KeyKind::EcP384 => {
            if key_type != "ecdsa-sha2-nistp384" || reader.read_utf8_string()? != "nistp384" {
                return Err(CodecError::Refused);
            }
            let point = reader.read_string()?;
            if point.len() != 97 || point[0] != 0x04 {
                return Err(CodecError::Refused);
            }
            let public_key =
                P384PublicKey::from_sec1_bytes(point).map_err(|_| CodecError::Refused)?;
            ParsedPublicKey::EcSec1(public_key.to_sec1_bytes().into_vec())
        }
        KeyKind::EcP521 => {
            if key_type != "ecdsa-sha2-nistp521" || reader.read_utf8_string()? != "nistp521" {
                return Err(CodecError::Refused);
            }
            let point = reader.read_string()?;
            if point.len() != 133 || point[0] != 0x04 {
                return Err(CodecError::Refused);
            }
            let public_key =
                P521PublicKey::from_sec1_bytes(point).map_err(|_| CodecError::Refused)?;
            ParsedPublicKey::EcSec1(public_key.to_sec1_bytes().into_vec())
        }
        KeyKind::Rsa2048 | KeyKind::Rsa3072 | KeyKind::Rsa4096 => {
            if key_type != "ssh-rsa" {
                return Err(CodecError::Refused);
            }
            let expected = expected_rsa_bits(kind).ok_or(CodecError::Refused)?;
            let pub_e = validate_positive_ssh_mpint(reader.read_string()?)?;
            let pub_n = validate_positive_ssh_mpint(reader.read_string()?)?;
            if pub_e.len() > 8 || ssh_mpint_bit_width(pub_n) != expected {
                return Err(CodecError::Refused);
            }
            ParsedPublicKey::Rsa {
                n: pub_n.to_vec(),
                e: pub_e.to_vec(),
            }
        }
        _ => return Err(CodecError::Refused),
    };
    if reader.remaining() != 0 {
        return Err(CodecError::Refused);
    }
    Ok(parsed)
}

fn derive_public_from_pkcs8(kind: KeyKind, priv_der: &[u8]) -> Result<ParsedPublicKey, CodecError> {
    match kind {
        KeyKind::Rsa2048 | KeyKind::Rsa3072 | KeyKind::Rsa4096 => {
            let expected = expected_rsa_bits(kind).ok_or(CodecError::Refused)?;
            let pki = PrivateKeyInfoRef::from_der(priv_der).map_err(|_| CodecError::Refused)?;
            if pki.algorithm.oid != pkcs1::ALGORITHM_OID {
                return Err(CodecError::Refused);
            }
            let rsa_priv = pkcs1::RsaPrivateKeyRef::from_der(pki.private_key.as_bytes())
                .map_err(|_| CodecError::Refused)?;
            if unsigned_be_bit_width(rsa_priv.modulus.as_bytes()) != expected
                || rsa_priv.public_exponent.as_bytes().is_empty()
                || rsa_priv.public_exponent.as_bytes().len() > 8
                || rsa_priv.private_exponent.as_bytes().len() > 512
                || rsa_priv.prime1.as_bytes().len() > 512
                || rsa_priv.prime2.as_bytes().len() > 512
            {
                return Err(CodecError::Refused);
            }
            let secret =
                RsaPrivateKey::from_pkcs8_der(priv_der).map_err(|_| CodecError::Refused)?;
            if secret.n().bit_width() as usize != expected {
                return Err(CodecError::Refused);
            }
            let public_key = secret.to_public_key();
            Ok(ParsedPublicKey::Rsa {
                n: public_key.n_bytes().into_vec(),
                e: public_key.e_bytes().into_vec(),
            })
        }
        KeyKind::EcP256 => {
            let secret =
                P256SecretKey::from_pkcs8_der(priv_der).map_err(|_| CodecError::Refused)?;
            Ok(ParsedPublicKey::EcSec1(
                secret.public_key().to_sec1_bytes().into_vec(),
            ))
        }
        KeyKind::EcP384 => {
            let pki = PrivateKeyInfoRef::from_der(priv_der).map_err(|_| CodecError::Refused)?;
            if pki.algorithm.oid != OID_EC_PUBLIC_KEY
                || pki.algorithm.parameters_oid() != Ok(OID_SECP384R1)
            {
                return Err(CodecError::Refused);
            }
            let ec_priv = EcPrivateKey::from_der(pki.private_key.as_bytes())
                .map_err(|_| CodecError::Refused)?;
            if let Some(params) = ec_priv.parameters
                && params.named_curve() != Some(OID_SECP384R1)
            {
                return Err(CodecError::Refused);
            }
            let secret =
                P384SecretKey::from_slice(ec_priv.private_key).map_err(|_| CodecError::Refused)?;
            Ok(ParsedPublicKey::EcSec1(
                secret.public_key().to_sec1_bytes().into_vec(),
            ))
        }
        KeyKind::EcP521 => {
            let pki = PrivateKeyInfoRef::from_der(priv_der).map_err(|_| CodecError::Refused)?;
            if pki.algorithm.oid != OID_EC_PUBLIC_KEY
                || pki.algorithm.parameters_oid() != Ok(OID_SECP521R1)
            {
                return Err(CodecError::Refused);
            }
            let ec_priv = EcPrivateKey::from_der(pki.private_key.as_bytes())
                .map_err(|_| CodecError::Refused)?;
            if let Some(params) = ec_priv.parameters
                && params.named_curve() != Some(OID_SECP521R1)
            {
                return Err(CodecError::Refused);
            }
            let secret =
                P521SecretKey::from_slice(ec_priv.private_key).map_err(|_| CodecError::Refused)?;
            Ok(ParsedPublicKey::EcSec1(
                secret.public_key().to_sec1_bytes().into_vec(),
            ))
        }
        KeyKind::Ed25519 => {
            let pki = PrivateKeyInfoRef::from_der(priv_der).map_err(|_| CodecError::Refused)?;
            if pki.algorithm.oid != OID_ED25519 || pki.algorithm.parameters.is_some() {
                return Err(CodecError::Refused);
            }
            let seed_octets = <&OctetStringRef>::from_der(pki.private_key.as_bytes())
                .map_err(|_| CodecError::Refused)?;
            if seed_octets.as_bytes().len() != 32 {
                return Err(CodecError::Refused);
            }
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(seed_octets.as_bytes());
            let signing = SigningKey::from_bytes(&seed);
            Ok(ParsedPublicKey::Ed25519(signing.verifying_key().to_bytes()))
        }
        _ => Err(CodecError::Refused),
    }
}

fn public_keys_ct_eq(left: &ParsedPublicKey, right: &ParsedPublicKey) -> bool {
    match (left, right) {
        (ParsedPublicKey::Rsa { n: n1, e: e1 }, ParsedPublicKey::Rsa { n: n2, e: e2 }) => {
            n1.len() == n2.len()
                && e1.len() == e2.len()
                && bool::from(n1.ct_eq(n2))
                && bool::from(e1.ct_eq(e2))
        }
        (ParsedPublicKey::EcSec1(p1), ParsedPublicKey::EcSec1(p2)) => {
            p1.len() == p2.len() && bool::from(p1.ct_eq(p2))
        }
        (ParsedPublicKey::Ed25519(k1), ParsedPublicKey::Ed25519(k2)) => bool::from(k1.ct_eq(k2)),
        _ => false,
    }
}

fn validate_age_unified(material: &UnifiedKeyMaterial) -> Result<(), CodecError> {
    let pub_bytes = material.public_key.as_deref().ok_or(CodecError::Refused)?;
    let pub_str = std::str::from_utf8(pub_bytes).map_err(|_| CodecError::Refused)?;
    if !pub_str.starts_with("age1")
        || !pub_str
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(CodecError::Refused);
    }
    let (hrp, data) = bech32::decode(pub_str).map_err(|_| CodecError::Refused)?;
    if hrp.as_str() != "age" || data.len() != 32 {
        return Err(CodecError::Refused);
    }
    let pub_arr: [u8; 32] = data.try_into().map_err(|_| CodecError::Refused)?;
    if bool::from(pub_arr.ct_eq(&[0u8; 32])) {
        return Err(CodecError::Refused);
    }
    let probe = X25519StaticSecret::from([0x09; 32]);
    if !probe
        .diffie_hellman(&X25519PublicKey::from(pub_arr))
        .was_contributory()
    {
        return Err(CodecError::Refused);
    }

    if let Some(priv_bytes) = &material.private_key {
        let priv_str = std::str::from_utf8(priv_bytes.expose()).map_err(|_| CodecError::Refused)?;
        if !priv_str.starts_with("AGE-SECRET-KEY-1")
            || !priv_str
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(CodecError::Refused);
        }
        let (sk_hrp, sk_data_raw) = bech32::decode(priv_str).map_err(|_| CodecError::Refused)?;
        let sk_data = Zeroizing::new(sk_data_raw);
        if sk_hrp.as_str() != "AGE-SECRET-KEY-" || sk_data.len() != 32 {
            return Err(CodecError::Refused);
        }
        let mut sk_arr = Zeroizing::new([0u8; 32]);
        sk_arr.copy_from_slice(&sk_data);
        let derived = X25519PublicKey::from(&X25519StaticSecret::from(*sk_arr));
        if !bool::from(derived.as_bytes().ct_eq(&pub_arr)) {
            return Err(CodecError::Refused);
        }
    }
    Ok(())
}

fn validate_unified_key(
    key_usage: KeyUsage,
    visibility: KeyVisibility,
    material: &UnifiedKeyMaterial,
) -> Result<(), CodecError> {
    material.key_kind.validate_for_usage(key_usage, false)?;
    if material.comment.len() > 256 || material.comment.bytes().any(|b| b == 0) {
        return Err(CodecError::Refused);
    }
    if (visibility == KeyVisibility::Private) != material.private_key.is_some() {
        return Err(CodecError::Refused);
    }
    if let Some(pub_bytes) = &material.public_key
        && (pub_bytes.is_empty() || pub_bytes.len() > 8192)
    {
        return Err(CodecError::Refused);
    }
    if let Some(priv_bytes) = &material.private_key
        && (priv_bytes.is_empty() || priv_bytes.len() > 32_768)
    {
        return Err(CodecError::Refused);
    }

    if let Some(sym_len) = material.key_kind.symmetric_byte_len() {
        if material.public_key.is_some() {
            return Err(CodecError::Refused);
        }
        let priv_bytes = material.private_key.as_ref().ok_or(CodecError::Refused)?;
        if priv_bytes.len() != sym_len {
            return Err(CodecError::Refused);
        }
        return Ok(());
    }

    match key_usage {
        KeyUsage::Symmetric => Err(CodecError::Refused),
        KeyUsage::Age => validate_age_unified(material),
        KeyUsage::Pgp => {
            if visibility == KeyVisibility::Public && material.public_key.is_none() {
                return Err(CodecError::Refused);
            }
            if let Some(pub_bytes) = material.public_key.as_deref()
                && (contains_private_key_markers(pub_bytes)
                    || contains_openpgp_secret_packet_header(pub_bytes))
            {
                return Err(CodecError::Refused);
            }
            Ok(())
        }
        KeyUsage::Tls | KeyUsage::Signing => {
            let pub_bytes = material.public_key.as_deref().ok_or(CodecError::Refused)?;
            let parsed_pub = parse_spki_public_key(material.key_kind, pub_bytes)?;
            if let Some(priv_bytes) = &material.private_key {
                let derived_pub = derive_public_from_pkcs8(material.key_kind, priv_bytes.expose())?;
                if !public_keys_ct_eq(&parsed_pub, &derived_pub) {
                    return Err(CodecError::Refused);
                }
            }
            Ok(())
        }
        KeyUsage::Ssh => {
            let pub_bytes = material.public_key.as_deref().ok_or(CodecError::Refused)?;
            let parsed_pub = parse_ssh_wire_public_key(material.key_kind, pub_bytes)?;
            if let Some(priv_bytes) = &material.private_key {
                let derived_pub = derive_public_from_pkcs8(material.key_kind, priv_bytes.expose())?;
                if !public_keys_ct_eq(&parsed_pub, &derived_pub) {
                    return Err(CodecError::Refused);
                }
            }
            Ok(())
        }
    }
}

fn measure_key(body: &KeyBody) -> Result<usize, CodecError> {
    if body.algorithm.is_empty()
        || body.algorithm.len() > 64
        || body.algorithm.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(CodecError::Refused);
    }
    let mut len = 1 + 1 + 1 + body.algorithm.len() + 1;
    match &body.format {
        KeyBodyFormat::GenericRaw(bytes) => {
            if body.key_usage == KeyUsage::Ssh || bytes.is_empty() || bytes.len() > 65_460 {
                return Err(CodecError::Refused);
            }
            len.checked_add(4 + bytes.len()).ok_or(CodecError::TooLarge)
        }
        KeyBodyFormat::SshParsed {
            alg,
            pub_blob,
            comment,
            private,
        } => {
            if body.key_usage != KeyUsage::Ssh
                || comment.len() > 256
                || comment.bytes().any(|b| b == 0)
            {
                return Err(CodecError::Refused);
            }
            validate_ssh_parsed(*alg, pub_blob, body.visibility, private.as_ref())?;
            len += 1 + 2 + pub_blob.len() + 2 + comment.len();
            match private {
                None => Ok(len),
                Some(SshPrivateKey::Ed25519 { .. } | SshPrivateKey::EcdsaNistP256 { .. }) => {
                    Ok(len + 2 + 32)
                }
                Some(SshPrivateKey::Rsa { e_be, p_be, q_be }) => len
                    .checked_add(2 + e_be.len() + 2 + p_be.len() + 2 + q_be.len())
                    .ok_or(CodecError::TooLarge),
            }
        }
        KeyBodyFormat::Unified(material) => {
            if body.algorithm != material.key_kind.as_str() {
                return Err(CodecError::Refused);
            }
            validate_unified_key(body.key_usage, body.visibility, material)?;
            len = len
                .checked_add(
                    1 + 1
                        + material.public_key.as_ref().map_or(0, |p| 2 + p.len())
                        + 1
                        + material.private_key.as_ref().map_or(0, |s| 2 + s.len())
                        + 2
                        + material.comment.len(),
                )
                .ok_or(CodecError::TooLarge)?;
            Ok(len)
        }
    }
}

fn write_key(body: &KeyBody, frame: &mut [u8], pos: &mut usize) -> Result<(), CodecError> {
    write_u8(frame, pos, body.key_usage.to_byte())?;
    write_u8(frame, pos, body.visibility.to_byte())?;
    write_u8_bytes(frame, pos, body.algorithm.as_bytes())?;
    match &body.format {
        KeyBodyFormat::GenericRaw(bytes) => {
            write_u8(frame, pos, 0x01)?;
            write_u32_bytes(frame, pos, bytes.expose())
        }
        KeyBodyFormat::SshParsed {
            alg,
            pub_blob,
            comment,
            private,
        } => {
            write_u8(frame, pos, 0x02)?;
            write_u8(frame, pos, *alg as u8)?;
            write_u16_bytes(frame, pos, pub_blob)?;
            write_u16_bytes(frame, pos, comment.as_bytes())?;
            if let Some(private_key) = private {
                match private_key {
                    SshPrivateKey::Ed25519 { seed } => {
                        write_u16_bytes(frame, pos, seed.expose())?;
                    }
                    SshPrivateKey::EcdsaNistP256 { scalar } => {
                        write_u16_bytes(frame, pos, scalar.expose())?;
                    }
                    SshPrivateKey::Rsa { e_be, p_be, q_be } => {
                        write_u16_bytes(frame, pos, e_be.expose())?;
                        write_u16_bytes(frame, pos, p_be.expose())?;
                        write_u16_bytes(frame, pos, q_be.expose())?;
                    }
                }
            }
            Ok(())
        }
        KeyBodyFormat::Unified(material) => {
            write_u8(frame, pos, 0x03)?;
            write_u8(frame, pos, material.key_kind.to_byte())?;
            if let Some(public_key) = &material.public_key {
                write_u8(frame, pos, 1)?;
                write_u16_bytes(frame, pos, public_key)?;
            } else {
                write_u8(frame, pos, 0)?;
            }
            if let Some(private_key) = &material.private_key {
                write_u8(frame, pos, 1)?;
                write_u16_bytes(frame, pos, private_key.expose())?;
            } else {
                write_u8(frame, pos, 0)?;
            }
            write_u16_bytes(frame, pos, material.comment.as_bytes())
        }
    }
}

fn decode_key(reader: &mut Reader<'_>) -> Result<KeyBody, CodecError> {
    let key_usage = KeyUsage::from_byte(reader.read_u8()?).ok_or(CodecError::Refused)?;
    let visibility = KeyVisibility::from_byte(reader.read_u8()?).ok_or(CodecError::Refused)?;
    let algorithm = reader.read_u8_str(1, 64)?;
    if algorithm.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(CodecError::Refused);
    }
    let body_format = reader.read_u8()?;
    let format = match body_format {
        0x01 => {
            if key_usage == KeyUsage::Ssh {
                return Err(CodecError::Refused);
            }
            KeyBodyFormat::GenericRaw(reader.read_u32_secret(1, 65_460)?)
        }
        0x02 => {
            if key_usage != KeyUsage::Ssh {
                return Err(CodecError::Refused);
            }
            let alg = SshKeyAlg::from_byte(reader.read_u8()?).ok_or(CodecError::Refused)?;
            let pub_len = usize::from(reader.read_u16()?);
            if pub_len == 0 || pub_len > 4096 {
                return Err(CodecError::Refused);
            }
            let pub_blob = reader.take(pub_len)?.to_vec();
            let comment = reader.read_u16_str(0, 256)?;
            if comment.bytes().any(|b| b == 0) {
                return Err(CodecError::Refused);
            }
            let private = if visibility == KeyVisibility::Private {
                decode_ssh_private(reader, alg)?
            } else {
                None
            };
            validate_ssh_parsed(alg, &pub_blob, visibility, private.as_ref())?;
            KeyBodyFormat::SshParsed {
                alg,
                pub_blob,
                comment,
                private,
            }
        }
        0x03 => {
            let format = decode_unified_key(reader, key_usage, visibility)?;
            if let KeyBodyFormat::Unified(ref material) = format
                && algorithm != material.key_kind.as_str()
            {
                return Err(CodecError::Refused);
            }
            format
        }
        _ => return Err(CodecError::UnsupportedVersionOrTag),
    };
    Ok(KeyBody {
        key_usage,
        visibility,
        algorithm,
        format,
    })
}

fn decode_ssh_private(
    reader: &mut Reader<'_>,
    alg: SshKeyAlg,
) -> Result<Option<SshPrivateKey>, CodecError> {
    let private = match alg {
        SshKeyAlg::Ed25519 => {
            if usize::from(reader.read_u16()?) != 32 {
                return Err(CodecError::Refused);
            }
            let seed = KeyBytes::from_slice(reader.take(32)?).ok_or(CodecError::Refused)?;
            SshPrivateKey::Ed25519 { seed }
        }
        SshKeyAlg::EcdsaNistP256 => {
            if usize::from(reader.read_u16()?) != 32 {
                return Err(CodecError::Refused);
            }
            let scalar = KeyBytes::from_slice(reader.take(32)?).ok_or(CodecError::Refused)?;
            SshPrivateKey::EcdsaNistP256 { scalar }
        }
        SshKeyAlg::Rsa => {
            let e_be = reader.read_u16_secret(1, MAX_RSA_PRIVATE_BYTES)?;
            let p_be = reader.read_u16_secret(1, MAX_RSA_PRIVATE_BYTES)?;
            let q_be = reader.read_u16_secret(1, MAX_RSA_PRIVATE_BYTES)?;
            validate_rsa_component(e_be.expose(), true)?;
            if e_be.len() == 1 && e_be.expose()[0] < 3 {
                return Err(CodecError::Refused);
            }
            validate_rsa_component(p_be.expose(), true)?;
            validate_rsa_component(q_be.expose(), true)?;
            if e_be.len() + p_be.len() + q_be.len() > MAX_RSA_PRIVATE_BYTES {
                return Err(CodecError::TooLarge);
            }
            SshPrivateKey::Rsa { e_be, p_be, q_be }
        }
    };
    Ok(Some(private))
}

fn decode_unified_key(
    reader: &mut Reader<'_>,
    key_usage: KeyUsage,
    visibility: KeyVisibility,
) -> Result<KeyBodyFormat, CodecError> {
    let key_kind = KeyKind::from_byte(reader.read_u8()?).ok_or(CodecError::Refused)?;
    let public_key = match reader.read_u8()? {
        0 => None,
        1 => {
            let pub_len = usize::from(reader.read_u16()?);
            if pub_len == 0 || pub_len > 8192 {
                return Err(CodecError::Refused);
            }
            Some(reader.take(pub_len)?.to_vec())
        }
        _ => return Err(CodecError::Refused),
    };
    let private_key = match reader.read_u8()? {
        0 => None,
        1 => Some(reader.read_u16_secret(1, 32_768)?),
        _ => return Err(CodecError::Refused),
    };
    let comment = reader.read_u16_str(0, 256)?;
    let unified = UnifiedKeyMaterial {
        key_kind,
        public_key,
        private_key,
        comment,
    };
    validate_unified_key(key_usage, visibility, &unified)?;
    Ok(KeyBodyFormat::Unified(unified))
}

fn write_u8(buf: &mut [u8], pos: &mut usize, value: u8) -> Result<(), CodecError> {
    if *pos >= buf.len() {
        return Err(CodecError::TooLarge);
    }
    buf[*pos] = value;
    *pos += 1;
    Ok(())
}

fn write_u16(buf: &mut [u8], pos: &mut usize, value: u16) -> Result<(), CodecError> {
    write_slice(buf, pos, &value.to_le_bytes())
}

fn write_u32(buf: &mut [u8], pos: &mut usize, value: u32) -> Result<(), CodecError> {
    write_slice(buf, pos, &value.to_le_bytes())
}

fn write_slice(buf: &mut [u8], pos: &mut usize, data: &[u8]) -> Result<(), CodecError> {
    let end = pos.checked_add(data.len()).ok_or(CodecError::TooLarge)?;
    if end > buf.len() {
        return Err(CodecError::TooLarge);
    }
    buf[*pos..end].copy_from_slice(data);
    *pos = end;
    Ok(())
}

fn write_u8_bytes(buf: &mut [u8], pos: &mut usize, data: &[u8]) -> Result<(), CodecError> {
    let len = u8::try_from(data.len()).map_err(|_| CodecError::TooLarge)?;
    write_u8(buf, pos, len)?;
    write_slice(buf, pos, data)
}

fn write_u16_bytes(buf: &mut [u8], pos: &mut usize, data: &[u8]) -> Result<(), CodecError> {
    let len = u16::try_from(data.len()).map_err(|_| CodecError::TooLarge)?;
    write_u16(buf, pos, len)?;
    write_slice(buf, pos, data)
}

fn write_u32_bytes(buf: &mut [u8], pos: &mut usize, data: &[u8]) -> Result<(), CodecError> {
    let len = u32::try_from(data.len()).map_err(|_| CodecError::TooLarge)?;
    write_u32(buf, pos, len)?;
    write_slice(buf, pos, data)
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], CodecError> {
        let end = self.pos.checked_add(len).ok_or(CodecError::Truncated)?;
        if end > self.bytes.len() {
            return Err(CodecError::Truncated);
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.take(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, CodecError> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, CodecError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_u8_str(&mut self, min: usize, max: usize) -> Result<String, CodecError> {
        let len = usize::from(self.read_u8()?);
        self.read_bounded_str(len, min, max)
    }

    fn read_u16_str(&mut self, min: usize, max: usize) -> Result<String, CodecError> {
        let len = usize::from(self.read_u16()?);
        self.read_bounded_str(len, min, max)
    }

    fn read_bounded_str(
        &mut self,
        len: usize,
        min: usize,
        max: usize,
    ) -> Result<String, CodecError> {
        if len < min || len > max {
            return Err(CodecError::Refused);
        }
        let slice = self.take(len)?;
        let text = std::str::from_utf8(slice).map_err(|_| CodecError::Refused)?;
        Ok(text.to_owned())
    }

    fn read_u16_secret(&mut self, min: usize, max: usize) -> Result<SecretBytes, CodecError> {
        let len = usize::from(self.read_u16()?);
        self.read_bounded_secret(len, min, max)
    }

    fn read_u32_secret(&mut self, min: usize, max: usize) -> Result<SecretBytes, CodecError> {
        let len = usize::try_from(self.read_u32()?).map_err(|_| CodecError::TooLarge)?;
        self.read_bounded_secret(len, min, max)
    }

    fn read_bounded_secret(
        &mut self,
        len: usize,
        min: usize,
        max: usize,
    ) -> Result<SecretBytes, CodecError> {
        if len < min || len > max {
            return Err(CodecError::Refused);
        }
        Ok(SecretBytes::from_slice(self.take(len)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Structurally valid X.509-looking DER: `SEQUENCE { SEQUENCE, SEQUENCE, BIT STRING }`.
    fn minimal_cert_der() -> Vec<u8> {
        vec![
            0x30, 0x0E, 0x30, 0x03, 0x02, 0x01, 0x01, 0x30, 0x03, 0x06, 0x01, 0x2B, 0x03, 0x02,
            0x00, 0x01,
        ]
    }

    fn cert_payload() -> Vkpm2Payload {
        Vkpm2Payload::Certificate(CertificateBody {
            encoding: CertEncoding::Der,
            leaf: minimal_cert_der(),
            chain: Vec::new(),
        })
    }

    fn raw_key_body() -> KeyBody {
        KeyBody {
            key_usage: KeyUsage::Tls,
            visibility: KeyVisibility::Private,
            algorithm: "raw".to_owned(),
            format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(b"private-material")),
        }
    }

    fn frame(tag: u8, body: &[u8], declared_len: u32) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(VKPM2_HEADER_LEN + body.len());
        bytes.extend_from_slice(&VKPM2_MAGIC);
        bytes.push(VKPM2_VERSION);
        bytes.push(tag);
        bytes.extend_from_slice(&declared_len.to_le_bytes());
        bytes.extend_from_slice(body);
        bytes
    }

    fn sample_payloads() -> Vec<Vkpm2Payload> {
        vec![
            Vkpm2Payload::Value(SecretBytes::from_slice(b"correct horse battery staple")),
            Vkpm2Payload::Notes(SecretText::new("notes\ntext")),
            Vkpm2Payload::Field(SecretText::new("field-value")),
            cert_payload(),
            Vkpm2Payload::Key(raw_key_body()),
        ]
    }

    #[test]
    fn round_trips_every_body_tag() {
        let payloads = sample_payloads();
        let mut tags = Vec::new();
        for payload in &payloads {
            let encoded = Vkpm2Codec::encode(payload).expect("encode");
            let decoded = Vkpm2Codec::decode(encoded.expose()).expect("decode");
            assert_eq!(decoded.tag(), payload.tag());
            tags.push(payload.tag());
            match (&decoded, payload) {
                (Vkpm2Payload::Value(left), Vkpm2Payload::Value(right)) => assert_eq!(left, right),
                (Vkpm2Payload::Notes(left), Vkpm2Payload::Notes(right))
                | (Vkpm2Payload::Field(left), Vkpm2Payload::Field(right)) => {
                    assert_eq!(left.as_str(), right.as_str());
                }
                (Vkpm2Payload::Certificate(left), Vkpm2Payload::Certificate(right)) => {
                    assert_eq!(left, right);
                }
                (Vkpm2Payload::Key(left), Vkpm2Payload::Key(right)) => {
                    assert_eq!(left.key_usage, right.key_usage);
                    assert_eq!(left.visibility, right.visibility);
                    assert_eq!(left.algorithm, right.algorithm);
                    assert!(matches!(left.format, KeyBodyFormat::GenericRaw(_)));
                }
                _ => panic!("tag mismatch"),
            }
        }
        assert_eq!(
            tags,
            vec![
                vkpm2_tag::VALUE,
                vkpm2_tag::NOTES,
                vkpm2_tag::FIELD,
                vkpm2_tag::CERTIFICATE,
                vkpm2_tag::KEY
            ]
        );
    }

    #[test]
    fn round_trips_empty_and_maximum_value_bodies() {
        let empty = Vkpm2Payload::Value(SecretBytes::new(Vec::new()));
        let encoded = Vkpm2Codec::encode(&empty).expect("encode empty");
        assert_eq!(encoded.len(), VKPM2_HEADER_LEN);
        assert!(matches!(
            Vkpm2Codec::decode(encoded.expose()),
            Ok(Vkpm2Payload::Value(bytes)) if bytes.is_empty()
        ));

        let max = Vkpm2Payload::Value(SecretBytes::from_slice(&vec![7u8; MAX_PAYLOAD_BYTES]));
        let encoded = Vkpm2Codec::encode(&max).expect("encode max");
        assert_eq!(encoded.len(), VKPM2_HEADER_LEN + MAX_PAYLOAD_BYTES);
        assert!(Vkpm2Codec::decode(encoded.expose()).is_ok());

        let over = Vkpm2Payload::Value(SecretBytes::from_slice(&vec![7u8; MAX_PAYLOAD_BYTES + 1]));
        assert_eq!(Vkpm2Codec::encode(&over), Err(CodecError::TooLarge));
    }

    #[test]
    fn field_body_cap_and_notes_body_cap() {
        let max_field = Vkpm2Payload::Field(SecretText::new("a".repeat(MAX_FIELD_BYTES_EXTENDED)));
        assert!(Vkpm2Codec::encode(&max_field).is_ok());
        let over_field =
            Vkpm2Payload::Field(SecretText::new("a".repeat(MAX_FIELD_BYTES_EXTENDED + 1)));
        assert_eq!(Vkpm2Codec::encode(&over_field), Err(CodecError::TooLarge));

        let max_notes = Vkpm2Payload::Notes(SecretText::new("a".repeat(MAX_PAYLOAD_BYTES)));
        assert!(Vkpm2Codec::encode(&max_notes).is_ok());
    }

    #[test]
    fn rejects_pre_mark2_leading_version_bytes() {
        for legacy in [0x01u8, 0x02, 0x03] {
            let bytes = vec![legacy, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00];
            assert_eq!(
                Vkpm2Codec::decode(&bytes).err(),
                Some(CodecError::UnsupportedVersionOrTag),
                "pre-Mark-2 leading byte {legacy:#04x} must fail closed"
            );
        }
        let mut wrong_magic = frame(vkpm2_tag::VALUE, b"x", 1);
        wrong_magic[4] = b'3';
        assert_eq!(
            Vkpm2Codec::decode(&wrong_magic).err(),
            Some(CodecError::UnsupportedVersionOrTag)
        );
    }

    #[test]
    fn rejects_unknown_versions_and_tags() {
        let mut bad_version = frame(vkpm2_tag::VALUE, b"x", 1);
        bad_version[5] = 2;
        assert_eq!(
            Vkpm2Codec::decode(&bad_version).err(),
            Some(CodecError::UnsupportedVersionOrTag)
        );
        for tag in [0u8, 6, 7, 0xFF] {
            assert_eq!(
                Vkpm2Codec::decode(&frame(tag, b"", 0)).err(),
                Some(CodecError::UnsupportedVersionOrTag),
                "tag {tag} must be rejected"
            );
        }
    }

    #[test]
    fn rejects_oversized_declared_body_len_before_allocation() {
        let field_over = u32::try_from(MAX_FIELD_BYTES_EXTENDED).expect("fits") + 1;
        assert_eq!(
            Vkpm2Codec::decode(&frame(vkpm2_tag::FIELD, b"", field_over)).err(),
            Some(CodecError::TooLarge)
        );
        let value_over = u32::try_from(MAX_PAYLOAD_BYTES).expect("fits") + 1;
        assert_eq!(
            Vkpm2Codec::decode(&frame(vkpm2_tag::VALUE, b"", value_over)).err(),
            Some(CodecError::TooLarge)
        );
        assert_eq!(
            Vkpm2Codec::decode(&frame(vkpm2_tag::NOTES, b"", u32::MAX)).err(),
            Some(CodecError::TooLarge)
        );
        assert_eq!(
            Vkpm2Codec::decode(&frame(vkpm2_tag::CERTIFICATE, b"", u32::MAX)).err(),
            Some(CodecError::TooLarge)
        );
    }

    #[test]
    fn rejects_truncated_and_trailing_frames() {
        assert_eq!(Vkpm2Codec::decode(&[]).err(), Some(CodecError::Truncated));
        assert_eq!(
            Vkpm2Codec::decode(&VKPM2_MAGIC).err(),
            Some(CodecError::Truncated)
        );
        assert_eq!(
            Vkpm2Codec::decode(&frame(vkpm2_tag::VALUE, b"abc", 10)).err(),
            Some(CodecError::Truncated)
        );
        assert_eq!(
            Vkpm2Codec::decode(&frame(vkpm2_tag::VALUE, b"abc", 2)).err(),
            Some(CodecError::TrailingBytes)
        );
        let mut trailing = Vkpm2Codec::encode(&Vkpm2Payload::Notes(SecretText::new("ok")))
            .expect("encode")
            .expose()
            .to_vec();
        trailing.push(0);
        assert_eq!(
            Vkpm2Codec::decode(&trailing).err(),
            Some(CodecError::TrailingBytes)
        );
    }

    #[test]
    fn rejects_invalid_utf8_on_text_tags() {
        for tag in [vkpm2_tag::NOTES, vkpm2_tag::FIELD] {
            let body = [0xFF, 0xFE, 0xFD];
            assert_eq!(
                Vkpm2Codec::decode(&frame(tag, &body, 3)).err(),
                Some(CodecError::Refused)
            );
            let truncated_char = [0xE2, 0x82];
            assert_eq!(
                Vkpm2Codec::decode(&frame(tag, &truncated_char, 2)).err(),
                Some(CodecError::Refused)
            );
        }
        // Value bytes are opaque and must accept arbitrary bytes.
        let body = [0xFF, 0xFE, 0xFD];
        assert!(matches!(
            Vkpm2Codec::decode(&frame(vkpm2_tag::VALUE, &body, 3)),
            Ok(Vkpm2Payload::Value(_))
        ));
    }

    #[test]
    fn decode_expected_enforces_the_tag() {
        let encoded =
            Vkpm2Codec::encode(&Vkpm2Payload::Notes(SecretText::new("notes"))).expect("encode");
        assert!(Vkpm2Codec::decode_expected(encoded.expose(), vkpm2_tag::NOTES).is_ok());
        assert_eq!(
            Vkpm2Codec::decode_expected(encoded.expose(), vkpm2_tag::VALUE).err(),
            Some(CodecError::KindMismatch)
        );
    }

    #[test]
    fn certificate_bodies_are_validated() {
        let body = CertificateBody {
            encoding: CertEncoding::Der,
            leaf: minimal_cert_der(),
            chain: vec![minimal_cert_der()],
        };
        let encoded = Vkpm2Codec::encode(&Vkpm2Payload::Certificate(body)).expect("encode");
        match Vkpm2Codec::decode(encoded.expose()).expect("decode") {
            Vkpm2Payload::Certificate(decoded) => assert_eq!(decoded.chain.len(), 1),
            other => panic!("unexpected payload {other:?}"),
        }

        let private_marker = CertificateBody {
            encoding: CertEncoding::Der,
            leaf: b"-----BEGIN PRIVATE KEY-----".to_vec(),
            chain: Vec::new(),
        };
        assert_eq!(
            Vkpm2Codec::encode(&Vkpm2Payload::Certificate(private_marker)),
            Err(CodecError::Refused)
        );

        let not_x509 = CertificateBody {
            encoding: CertEncoding::Der,
            leaf: vec![0x30, 0x03, 0x02, 0x01, 0x01],
            chain: Vec::new(),
        };
        assert_eq!(
            Vkpm2Codec::encode(&Vkpm2Payload::Certificate(not_x509)),
            Err(CodecError::Refused)
        );

        let bad_pem = CertificateBody {
            encoding: CertEncoding::Pem,
            leaf: b"-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----".to_vec(),
            chain: Vec::new(),
        };
        assert_eq!(
            Vkpm2Codec::encode(&Vkpm2Payload::Certificate(bad_pem)),
            Err(CodecError::Refused)
        );

        let too_many_chain = CertificateBody {
            encoding: CertEncoding::Der,
            leaf: minimal_cert_der(),
            chain: vec![minimal_cert_der(); 17],
        };
        assert_eq!(
            Vkpm2Codec::encode(&Vkpm2Payload::Certificate(too_many_chain)),
            Err(CodecError::TooLarge)
        );

        let empty_leaf = CertificateBody {
            encoding: CertEncoding::Der,
            leaf: Vec::new(),
            chain: Vec::new(),
        };
        assert_eq!(
            Vkpm2Codec::encode(&Vkpm2Payload::Certificate(empty_leaf)),
            Err(CodecError::Refused)
        );
    }

    #[test]
    fn key_bodies_are_validated() {
        let encoded = Vkpm2Codec::encode(&Vkpm2Payload::Key(raw_key_body())).expect("encode");
        assert!(matches!(
            Vkpm2Codec::decode_expected(encoded.expose(), vkpm2_tag::KEY),
            Ok(Vkpm2Payload::Key(_))
        ));

        let ssh_raw = KeyBody {
            key_usage: KeyUsage::Ssh,
            visibility: KeyVisibility::Private,
            algorithm: "raw".to_owned(),
            format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(b"raw")),
        };
        assert_eq!(
            Vkpm2Codec::encode(&Vkpm2Payload::Key(ssh_raw)),
            Err(CodecError::Refused)
        );

        let empty_raw = KeyBody {
            key_usage: KeyUsage::Tls,
            visibility: KeyVisibility::Private,
            algorithm: "raw".to_owned(),
            format: KeyBodyFormat::GenericRaw(SecretBytes::new(Vec::new())),
        };
        assert_eq!(
            Vkpm2Codec::encode(&Vkpm2Payload::Key(empty_raw)),
            Err(CodecError::Refused)
        );

        let bad_algorithm = KeyBody {
            key_usage: KeyUsage::Tls,
            visibility: KeyVisibility::Private,
            algorithm: "raw\u{0}".to_owned(),
            format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(b"raw")),
        };
        assert_eq!(
            Vkpm2Codec::encode(&Vkpm2Payload::Key(bad_algorithm)),
            Err(CodecError::Refused)
        );
    }

    #[test]
    fn unified_symmetric_keys_round_trip_and_enforce_lengths() {
        let key = KeyBody {
            key_usage: KeyUsage::Symmetric,
            visibility: KeyVisibility::Private,
            algorithm: "symmetric-256".to_owned(),
            format: KeyBodyFormat::Unified(UnifiedKeyMaterial {
                key_kind: KeyKind::Symmetric256,
                public_key: None,
                private_key: Some(SecretBytes::from_slice(&[9u8; 32])),
                comment: "backup".to_owned(),
            }),
        };
        let encoded = Vkpm2Codec::encode(&Vkpm2Payload::Key(key)).expect("encode");
        match Vkpm2Codec::decode(encoded.expose()).expect("decode") {
            Vkpm2Payload::Key(decoded) => {
                assert_eq!(decoded.algorithm, "symmetric-256");
                assert!(matches!(decoded.format, KeyBodyFormat::Unified(_)));
            }
            other => panic!("unexpected payload {other:?}"),
        }

        let wrong_length = KeyBody {
            key_usage: KeyUsage::Symmetric,
            visibility: KeyVisibility::Private,
            algorithm: "symmetric-256".to_owned(),
            format: KeyBodyFormat::Unified(UnifiedKeyMaterial {
                key_kind: KeyKind::Symmetric256,
                public_key: None,
                private_key: Some(SecretBytes::from_slice(&[9u8; 16])),
                comment: String::new(),
            }),
        };
        assert_eq!(
            Vkpm2Codec::encode(&Vkpm2Payload::Key(wrong_length)),
            Err(CodecError::Refused)
        );

        let public_with_private = KeyBody {
            key_usage: KeyUsage::Symmetric,
            visibility: KeyVisibility::Public,
            algorithm: "symmetric-256".to_owned(),
            format: KeyBodyFormat::Unified(UnifiedKeyMaterial {
                key_kind: KeyKind::Symmetric256,
                public_key: None,
                private_key: Some(SecretBytes::from_slice(&[9u8; 32])),
                comment: String::new(),
            }),
        };
        assert_eq!(
            Vkpm2Codec::encode(&Vkpm2Payload::Key(public_with_private)),
            Err(CodecError::Refused)
        );
    }

    #[test]
    fn key_wrapping_bodies_encode_and_decode_exactly() {
        let dek = WrappedDekBody {
            dek: KeyBytes::new([3u8; 32]),
        };
        let encoded = dek.encode();
        assert_eq!(encoded.len(), 32);
        let decoded = WrappedDekBody::decode(encoded.expose()).expect("decode dek");
        assert_eq!(decoded.dek.expose(), dek.dek.expose());
        assert_eq!(
            WrappedDekBody::decode(&[0u8; 31]).err(),
            Some(CodecError::Truncated)
        );
        assert_eq!(
            WrappedDekBody::decode(&[0u8; 33]).err(),
            Some(CodecError::TrailingBytes)
        );

        let local_mk = WrappedLocalMkBody {
            local_mk: KeyBytes::new([4u8; 32]),
        };
        let encoded = local_mk.encode();
        assert_eq!(
            WrappedLocalMkBody::decode(encoded.expose())
                .expect("decode mk")
                .local_mk
                .expose(),
            local_mk.local_mk.expose()
        );

        let backup = PrincipalKeyBackupBody {
            identity_sk: KeyBytes::new([5u8; 32]),
            encryption_sk: KeyBytes::new([6u8; 32]),
        };
        let encoded = backup.encode();
        assert_eq!(encoded.len(), 64);
        let decoded = PrincipalKeyBackupBody::decode(encoded.expose()).expect("decode backup");
        assert_eq!(decoded.identity_sk.expose(), backup.identity_sk.expose());
        assert_eq!(
            decoded.encryption_sk.expose(),
            backup.encryption_sk.expose()
        );
        assert_eq!(
            PrincipalKeyBackupBody::decode(&[0u8; 63]).err(),
            Some(CodecError::Truncated)
        );
        assert_eq!(
            PrincipalKeyBackupBody::decode(&[0u8; 65]).err(),
            Some(CodecError::TrailingBytes)
        );
    }

    #[test]
    fn totp_and_hotp_algorithms_decode_from_bytes() {
        assert_eq!(TotpAlg::from_byte(1), Some(TotpAlg::Sha1));
        assert_eq!(TotpAlg::from_byte(2), Some(TotpAlg::Sha256));
        assert_eq!(TotpAlg::from_byte(3), Some(TotpAlg::Sha512));
        assert_eq!(TotpAlg::from_byte(4), None);
        assert_eq!(TotpAlg::Sha512.to_byte(), 3);
    }

    #[test]
    fn debug_output_never_leaks_secret_material() {
        let payload = Vkpm2Payload::Value(SecretBytes::from_slice(b"super-secret"));
        assert!(!format!("{payload:?}").contains("super-secret"));
        let key = Vkpm2Payload::Key(raw_key_body());
        assert!(!format!("{key:?}").contains("private-material"));
        let notes = Vkpm2Payload::Field(SecretText::new("field-secret"));
        assert!(!format!("{notes:?}").contains("field-secret"));
    }

    #[test]
    fn error_display_is_static() {
        for error in [
            CodecError::TooLarge,
            CodecError::Truncated,
            CodecError::TrailingBytes,
            CodecError::UnsupportedVersionOrTag,
            CodecError::Refused,
            CodecError::KindMismatch,
        ] {
            let rendered = error.to_string();
            assert_ne!(rendered, "");
            assert!(!rendered.contains('\n'));
        }
    }
}
