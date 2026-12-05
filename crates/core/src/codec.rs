//! Versioned, length-prefixed binary payload codec (`0x01`..=`0x06`, `0x10`..=`0x15`, `v1`, `v2`, & `v3`).
//!
//! All integers are unsigned little-endian. Encoders compute exact output size up front and
//! allocate a single pre-sized [`Zeroizing<Vec<u8>>`] buffer without `Vec` reallocations.
//! JSON and `serde` are strictly excluded from the binary payload format.

use std::collections::HashSet;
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
use crate::types::{
    CertEncoding, Id, KeyKind, KeyUsage, KeyVisibility, VaultSecretKind, validate_rp_id,
};
use crate::uri::VaultPath;

/// Binary codec format version 1.
pub const CODEC_VERSION: u8 = 1;
/// Binary codec format version 2 (`Payload::Extended` for custom fields on Secret/Certificate/Key
/// and HOTP on Login).
pub const CODEC_VERSION_V2: u8 = 2;
/// Binary codec format version 3 (`Payload::Extended` carrying `urls` and/or `notes` on `Secret`).
pub const CODEC_VERSION_V3: u8 = 3;
/// Hard 64 KiB plaintext ceiling across all payload profiles.
pub const MAX_PAYLOAD_BYTES: usize = 65_536;
/// Maximum number of KV fields, URLs, recovery codes, custom fields, or tags per body.
pub const MAX_COLLECTION_ITEMS: usize = 32;
/// Maximum byte length of any field name.
pub const MAX_FIELD_NAME_BYTES: usize = 128;
/// Maximum combined byte length of RSA private components (`e_be`, `p_be`, `q_be`).
pub const MAX_RSA_PRIVATE_BYTES: usize = 8192;
/// Maximum attachment plaintext size (`16 MiB`).
pub const MAX_ATTACHMENT_BYTES: u64 = 16_777_216;

/// Profile tag identifiers.
pub mod profile_tag {
    /// `SecretBody` (`0x01`).
    pub const SECRET: u8 = 0x01;
    /// `LoginBody` (`0x02`).
    pub const LOGIN: u8 = 0x02;
    /// `CertificateBody` (`0x03`).
    pub const CERTIFICATE: u8 = 0x03;
    /// `KeyBody` (`0x04`).
    pub const KEY: u8 = 0x04;
    /// `NoteBody` (`0x05`).
    pub const NOTE: u8 = 0x05;
    /// `PasskeyBody` (`0x06`).
    pub const PASSKEY: u8 = 0x06;
    /// `SecretMetadataBody` (`0x10`).
    pub const SECRET_METADATA: u8 = 0x10;
    /// `FolderLabelBody` (`0x11`).
    pub const FOLDER_LABEL: u8 = 0x11;
    /// `WrappedDekBody` (`0x12`).
    pub const WRAPPED_DEK: u8 = 0x12;
    /// `PrincipalKeyBackupBody` (`0x13`).
    pub const PRINCIPAL_KEY_BACKUP: u8 = 0x13;
    /// `WrappedLocalMkBody` (`0x14`).
    pub const WRAPPED_LOCAL_MK: u8 = 0x14;
    /// `AttachmentMetaBody` (`0x15`).
    pub const ATTACHMENT_META: u8 = 0x15;
}

/// Sanitized error returned by [`PayloadCodec::encode`] and [`PayloadCodec::decode`].
///
/// Never embeds decoded payload bytes or secret values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    /// Input or encoded output exceeds the 64 KiB payload ceiling or a field bound.
    TooLarge,
    /// Input ended unexpectedly before finishing a field.
    Truncated,
    /// Extra trailing bytes remained after decoding the payload body.
    TrailingBytes,
    /// Unknown `codec_ver`, `profile_tag`, or discriminant byte.
    UnsupportedVersionOrTag,
    /// Payload violates structural, UTF-8, uniqueness, SSH, or certificate rules.
    Refused,
    /// Decoded `profile_tag` does not match the expected [`VaultSecretKind`].
    KindMismatch,
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("payload exceeds size or collection bounds"),
            Self::Truncated => f.write_str("truncated binary payload"),
            Self::TrailingBytes => f.write_str("trailing bytes in binary payload"),
            Self::UnsupportedVersionOrTag => {
                f.write_str("unsupported codec version or profile tag")
            }
            Self::Refused => f.write_str("invalid or refused payload structure"),
            Self::KindMismatch => f.write_str("payload profile tag does not match secret kind"),
        }
    }
}

impl std::error::Error for CodecError {}

/// Named secret key-value field in a [`SecretBody::KvFields`] payload.
pub struct SecretField {
    /// Unique UTF-8 field name (`1..=128` bytes, no NUL).
    pub name: String,
    /// Secret field value.
    pub value: SecretBytes,
}

impl fmt::Debug for SecretField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretField")
            .field("name", &"[redacted]")
            .field("value", &"[redacted]")
            .finish()
    }
}

/// Secret payload (`profile_tag = 0x01`).
pub enum SecretBody {
    /// Opaque secret bytes (`mode = 0x00`).
    Opaque(SecretBytes),
    /// Named key-value fields (`mode = 0x01`, `1..=32` unique fields).
    KvFields(Vec<SecretField>),
}

impl fmt::Debug for SecretBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Opaque(_) => f.write_str("SecretBody::Opaque([redacted])"),
            Self::KvFields(fields) => f
                .debug_struct("SecretBody::KvFields")
                .field("count", &fields.len())
                .field("fields", &"[redacted]")
                .finish(),
        }
    }
}

/// TOTP hash algorithm (`LoginBody`).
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
    const fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Sha1),
            2 => Some(Self::Sha256),
            3 => Some(Self::Sha512),
            _ => None,
        }
    }
}

/// Optional TOTP seed parameters in [`LoginBody`].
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

/// Custom field display hint (`LoginBody` / `NoteBody`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustomFieldKind {
    /// Plaintext custom field (`0`).
    Text = 0,
    /// Hidden/secret custom field (`1`).
    Hidden = 1,
}

impl CustomFieldKind {
    const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Text),
            1 => Some(Self::Hidden),
            _ => None,
        }
    }
}

/// Custom field entry in [`LoginBody`] or [`NoteBody`].
pub struct CustomField {
    /// Unique UTF-8 field name (`1..=128` bytes, no NUL).
    pub name: String,
    /// Display hint.
    pub kind: CustomFieldKind,
    /// Value bytes (held in zeroizing buffer).
    pub value: SecretBytes,
}

impl fmt::Debug for CustomField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomField")
            .field("name", &"[redacted]")
            .field("kind", &self.kind)
            .field("value", &"[redacted]")
            .finish()
    }
}

/// Login credential payload (`profile_tag = 0x02`).
pub struct LoginBody {
    /// Non-empty UTF-8 username (`1..=1024` bytes).
    pub username: SecretBytes,
    /// Password bytes (`0..=16384` bytes).
    pub password: SecretBytes,
    /// Optional TOTP configuration.
    pub totp: Option<TotpConfig>,
    /// Associated URLs (`0..=32`, each `1..=2048` UTF-8 bytes; zeroized on drop).
    pub urls: Vec<SecretText>,
    /// Recovery codes (`0..=32`, each `1..=256` bytes).
    pub recovery_codes: Vec<SecretBytes>,
    /// Custom fields (`0..=32`).
    pub custom_fields: Vec<CustomField>,
    /// UTF-8 notes.
    pub notes: SecretBytes,
}

impl fmt::Debug for LoginBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginBody")
            .field("username", &"[redacted]")
            .field("password", &"[redacted]")
            .field("has_totp", &self.totp.is_some())
            .field("url_count", &self.urls.len())
            .field("recovery_count", &self.recovery_codes.len())
            .field("custom_count", &self.custom_fields.len())
            .field("notes", &"[redacted]")
            .finish()
    }
}

/// Certificate payload (`profile_tag = 0x03`, public leaf + chain only, never private keys).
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
    const fn from_byte(b: u8) -> Option<Self> {
        match b {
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

/// Unified explicit public + private key material (`body_format = 0x03`).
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
    /// Unified explicit public + private key material (`0x03`).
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
            Self::Unified(u) => f.debug_tuple("KeyBodyFormat::Unified").field(u).finish(),
        }
    }
}

/// Key payload (`profile_tag = 0x04`).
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

/// Secure note payload (`profile_tag = 0x05`).
pub struct NoteBody {
    /// UTF-8 note text.
    pub body: SecretBytes,
    /// Tags (`0..=32`, each `1..=64` UTF-8 bytes; zeroized on drop).
    pub tags: Vec<SecretText>,
    /// Custom fields (`0..=32`).
    pub custom_fields: Vec<CustomField>,
}

impl fmt::Debug for NoteBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoteBody")
            .field("body", &"[redacted]")
            .field("tag_count", &self.tags.len())
            .field("custom_count", &self.custom_fields.len())
            .finish()
    }
}

/// Encrypted secret metadata payload (`profile_tag = 0x10`), stored in `vault_secrets.metadata_cipher`.
pub struct SecretMetadataBody {
    /// Mirrors `vault_secrets.path`; verified on open.
    pub path: VaultPath,
    /// Mirrors `vault_secrets.folder_id`; verified on open.
    pub folder_id: Option<Id>,
    /// Encrypted title (`0..=256` UTF-8 bytes; zeroized on drop).
    pub title: SecretText,
    /// Tags (`0..=32`, each `1..=64` UTF-8 bytes; zeroized on drop).
    pub tags: Vec<SecretText>,
    /// Summary (`0..=1024` UTF-8 bytes; zeroized on drop).
    pub summary: SecretText,
}

impl fmt::Debug for SecretMetadataBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretMetadataBody")
            .field("path", &"[redacted]")
            .field("has_folder_id", &self.folder_id.is_some())
            .field("title", &"[redacted]")
            .field("tag_count", &self.tags.len())
            .field("summary", &"[redacted]")
            .finish()
    }
}

/// Encrypted folder label payload (`profile_tag = 0x11`), stored in `vault_folder.label_cipher`.
pub struct FolderLabelBody {
    /// Folder display name (`1..=128` UTF-8 bytes; zeroized on drop).
    pub name: SecretText,
    /// Optional icon identifier (`0..=64` UTF-8 bytes; zeroized on drop).
    pub icon: SecretText,
    /// Optional notes (`0..=512` UTF-8 bytes; zeroized on drop).
    pub notes: SecretText,
}

impl fmt::Debug for FolderLabelBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FolderLabelBody")
            .field("name", &"[redacted]")
            .field("icon", &"[redacted]")
            .field("notes", &"[redacted]")
            .finish()
    }
}

/// Wrapped 32-byte DEK payload (`profile_tag = 0x12`), stored in `vault_key_slot.wrapped_dek`.
pub struct WrappedDekBody {
    /// Exact 32-byte DEK.
    pub dek: KeyBytes,
}

impl fmt::Debug for WrappedDekBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WrappedDekBody([redacted])")
    }
}

/// User-only principal keypair backup payload (`profile_tag = 0x13`).
pub struct PrincipalKeyBackupBody {
    /// 32-byte Ed25519 identity secret seed.
    pub identity_sk: KeyBytes,
    /// 32-byte X25519 encryption secret scalar.
    pub encryption_sk: KeyBytes,
}

impl fmt::Debug for PrincipalKeyBackupBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrincipalKeyBackupBody([redacted])")
    }
}

/// Wrapped 32-byte local master key payload (`profile_tag = 0x14`).
pub struct WrappedLocalMkBody {
    /// Exact 32-byte `local_mk`.
    pub local_mk: KeyBytes,
}

impl fmt::Debug for WrappedLocalMkBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WrappedLocalMkBody([redacted])")
    }
}

/// Supported WebAuthn / FIDO2 passkey algorithms inside [`PasskeyBody`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyAlg {
    /// ECDSA NIST P-256 with SHA-256 (`COSE alg = -7`, binary tag `1`).
    Es256 = 1,
    /// Ed25519 (`COSE alg = -8`, binary tag `2`).
    Ed25519 = 2,
}

impl PasskeyAlg {
    const fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Es256),
            2 => Some(Self::Ed25519),
            _ => None,
        }
    }
}

/// WebAuthn / FIDO2 passkey credential payload (`profile_tag = 0x06`).
pub struct PasskeyBody {
    /// Canonical Relying Party domain (`1..=253` ASCII bytes).
    pub rp_id: SecretText,
    /// Relying Party display name (`0..=128` UTF-8 bytes, no NUL/control).
    pub rp_name: SecretText,
    /// Account user name (`0..=256` UTF-8 bytes, no NUL).
    pub user_name: SecretText,
    /// Opaque user handle (`1..=64` bytes).
    pub user_handle: SecretBytes,
    /// Credential identifier (`1..=1024` bytes).
    pub credential_id: SecretBytes,
    /// Signing algorithm (`Es256` or `Ed25519`).
    pub alg: PasskeyAlg,
    /// 32-byte non-zero private scalar (`Es256`) or seed (`Ed25519`).
    pub private_key: KeyBytes,
    /// Raw public key (`65`-byte SEC1 / `32`-byte Ed25519) or canonical `COSE_Key` (`1..=512` bytes),
    /// verified against `private_key` on both encode and decode.
    pub public_key: Vec<u8>,
    /// Signature counter.
    pub sign_count: u32,
    /// Backup eligibility flag (`BE`).
    pub backup_eligible: bool,
    /// Current backup state flag (`BS`).
    pub backup_state: bool,
    /// Custom fields (`0..=32`).
    pub custom_fields: Vec<CustomField>,
}

impl fmt::Debug for PasskeyBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyBody")
            .field("rp_id", &"[redacted]")
            .field("rp_name", &"[redacted]")
            .field("user_name", &"[redacted]")
            .field("user_handle", &"[redacted]")
            .field("credential_id_len", &self.credential_id.len())
            .field("alg", &self.alg)
            .field("private_key", &"[redacted]")
            .field("public_key_len", &self.public_key.len())
            .field("sign_count", &self.sign_count)
            .field("backup_eligible", &self.backup_eligible)
            .field("backup_state", &self.backup_state)
            .field("custom_count", &self.custom_fields.len())
            .finish()
    }
}

/// Encrypted attachment metadata payload (`profile_tag = 0x15`).
pub struct AttachmentMetaBody {
    /// Original filename (`1..=256` UTF-8 bytes; rejects `\`, `/`, `:`, `.`, `..`, NUL, control).
    pub filename: SecretText,
    /// MIME content type (`1..=128` UTF-8 bytes, no NUL/control).
    pub content_type: String,
    /// Unencrypted attachment byte length (`0..=16_777_216`).
    pub byte_len: u64,
    /// SHA-256 digest of plaintext attachment bytes.
    pub sha256: [u8; 32],
}

impl fmt::Debug for AttachmentMetaBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentMetaBody")
            .field("filename", &"[redacted]")
            .field("content_type", &self.content_type)
            .field("byte_len", &self.byte_len)
            .field("sha256", &"[redacted]")
            .finish()
    }
}

/// Optional RFC 4226 HOTP parameters encoded inside `CODEC_VERSION = 2` [`Payload::Extended`]
/// for [`VaultSecretKind::Login`].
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

/// Tagged binary payload union encoded and decoded by [`PayloadCodec`].
pub enum Payload {
    /// `0x01` secret body.
    Secret(SecretBody),
    /// `0x02` login body.
    Login(LoginBody),
    /// `0x03` certificate body.
    Certificate(CertificateBody),
    /// `0x04` key body.
    Key(KeyBody),
    /// `0x05` note body.
    Note(NoteBody),
    /// `0x06` passkey body.
    Passkey(PasskeyBody),
    /// `0x10` secret metadata body.
    SecretMetadata(SecretMetadataBody),
    /// `0x11` folder label body.
    FolderLabel(FolderLabelBody),
    /// `0x12` wrapped DEK body.
    WrappedDek(WrappedDekBody),
    /// `0x13` principal key backup body.
    PrincipalKeyBackup(PrincipalKeyBackupBody),
    /// `0x14` wrapped local MK body.
    WrappedLocalMk(WrappedLocalMkBody),
    /// `0x15` attachment metadata body.
    AttachmentMeta(AttachmentMetaBody),
    /// `CODEC_VERSION = 2` / `CODEC_VERSION_V3 = 3` extension wrapper for custom fields,
    /// `HotpConfig` on `Login`, and `urls`/`notes` on `Secret`.
    Extended {
        /// Inner v1 payload (`Secret`, `Certificate`, `Key`, or `Login`).
        inner: Box<Payload>,
        /// Encrypted custom fields (`0..=32`; `1..=32` in v2 for `Secret`/`Certificate`/`Key`, empty for `Login`).
        custom_fields: Vec<CustomField>,
        /// Optional HOTP configuration (`Some` for `Login` only).
        hotp: Option<HotpConfig>,
        /// Optional associated URLs (`0..=32`, each `1..=2048` UTF-8 bytes, `Secret` only -> triggers v3).
        urls: Vec<SecretText>,
        /// Optional UTF-8 notes (`0..=MAX_PAYLOAD_BYTES`, `Secret` only -> triggers v3).
        notes: SecretBytes,
    },
}

impl Payload {
    /// Return the `profile_tag` byte for this payload variant.
    #[must_use]
    pub const fn profile_tag(&self) -> u8 {
        match self {
            Self::Secret(_) => profile_tag::SECRET,
            Self::Login(_) => profile_tag::LOGIN,
            Self::Certificate(_) => profile_tag::CERTIFICATE,
            Self::Key(_) => profile_tag::KEY,
            Self::Note(_) => profile_tag::NOTE,
            Self::Passkey(_) => profile_tag::PASSKEY,
            Self::SecretMetadata(_) => profile_tag::SECRET_METADATA,
            Self::FolderLabel(_) => profile_tag::FOLDER_LABEL,
            Self::WrappedDek(_) => profile_tag::WRAPPED_DEK,
            Self::PrincipalKeyBackup(_) => profile_tag::PRINCIPAL_KEY_BACKUP,
            Self::WrappedLocalMk(_) => profile_tag::WRAPPED_LOCAL_MK,
            Self::AttachmentMeta(_) => profile_tag::ATTACHMENT_META,
            Self::Extended { inner, .. } => inner.profile_tag(),
        }
    }
}

impl fmt::Debug for Payload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Secret(b) => f.debug_tuple("Payload::Secret").field(b).finish(),
            Self::Login(b) => f.debug_tuple("Payload::Login").field(b).finish(),
            Self::Certificate(b) => f.debug_tuple("Payload::Certificate").field(b).finish(),
            Self::Key(b) => f.debug_tuple("Payload::Key").field(b).finish(),
            Self::Note(b) => f.debug_tuple("Payload::Note").field(b).finish(),
            Self::Passkey(b) => f.debug_tuple("Payload::Passkey").field(b).finish(),
            Self::SecretMetadata(b) => f.debug_tuple("Payload::SecretMetadata").field(b).finish(),
            Self::FolderLabel(b) => f.debug_tuple("Payload::FolderLabel").field(b).finish(),
            Self::WrappedDek(b) => f.debug_tuple("Payload::WrappedDek").field(b).finish(),
            Self::PrincipalKeyBackup(b) => f
                .debug_tuple("Payload::PrincipalKeyBackup")
                .field(b)
                .finish(),
            Self::WrappedLocalMk(b) => f.debug_tuple("Payload::WrappedLocalMk").field(b).finish(),
            Self::AttachmentMeta(b) => f.debug_tuple("Payload::AttachmentMeta").field(b).finish(),
            Self::Extended {
                inner,
                custom_fields,
                hotp,
                urls,
                notes: _,
            } => f
                .debug_struct("Payload::Extended")
                .field("inner", inner)
                .field("custom_count", &custom_fields.len())
                .field("has_hotp", &hotp.is_some())
                .field("url_count", &urls.len())
                .field("notes", &"[redacted]")
                .finish(),
        }
    }
}

/// Compact versioned binary payload encoder and decoder.
pub struct PayloadCodec;

impl PayloadCodec {
    /// Validate and encode `payload` into a single pre-sized [`SecretBytes`] buffer (`<= 65,536` B).
    ///
    /// # Errors
    /// Returns [`CodecError::TooLarge`] if the encoded size exceeds [`MAX_PAYLOAD_BYTES`],
    /// or [`CodecError::Refused`] if any field violates structural/domain invariants.
    pub fn encode(payload: &Payload) -> Result<SecretBytes, CodecError> {
        let len = validate_and_measure(payload)?;
        if len > MAX_PAYLOAD_BYTES {
            return Err(CodecError::TooLarge);
        }
        let mut buf = Zeroizing::new(vec![0u8; len]);
        let mut cursor = 0usize;
        write_payload(payload, &mut buf, &mut cursor)?;
        debug_assert_eq!(cursor, len);
        Ok(SecretBytes::from_zeroizing(buf))
    }

    /// Decode and strictly validate `bytes` into a [`Payload`].
    ///
    /// Rejects oversized inputs (`> 65,536` B), trailing bytes, invalid UTF-8, duplicate field
    /// names, private keys inside `CertificateBody`, `generic_raw` on SSH keys, non-canonical
    /// RSA private parameters, invalid passkeys, unsafe attachment filenames, and invalid `v2`
    /// `Extended` combinations.
    ///
    /// # Errors
    /// Returns [`CodecError`] on any structural or validation failure.
    pub fn decode(bytes: &[u8]) -> Result<Payload, CodecError> {
        if bytes.len() > MAX_PAYLOAD_BYTES {
            return Err(CodecError::TooLarge);
        }
        let mut r = Reader::new(bytes);
        let ver = r.read_u8()?;
        let payload = match ver {
            CODEC_VERSION => {
                let tag = r.read_u8()?;
                decode_v1_tag(tag, &mut r)?
            }
            CODEC_VERSION_V2 => decode_extended(&mut r)?,
            CODEC_VERSION_V3 => decode_v3(&mut r)?,
            _ => return Err(CodecError::UnsupportedVersionOrTag),
        };
        if r.remaining() != 0 {
            return Err(CodecError::TrailingBytes);
        }
        Ok(payload)
    }

    /// Decode `bytes` and assert that its `profile_tag` matches `expected_kind`.
    ///
    /// # Errors
    /// Returns [`CodecError::KindMismatch`] if the decoded profile does not match `expected_kind`.
    pub fn decode_for_secret_kind(
        bytes: &[u8],
        expected_kind: VaultSecretKind,
    ) -> Result<Payload, CodecError> {
        let payload = Self::decode(bytes)?;
        if payload.profile_tag() != expected_kind.profile_tag() {
            return Err(CodecError::KindMismatch);
        }
        Ok(payload)
    }
}

fn decode_v1_tag(tag: u8, r: &mut Reader<'_>) -> Result<Payload, CodecError> {
    match tag {
        profile_tag::SECRET => Ok(Payload::Secret(decode_secret(r)?)),
        profile_tag::LOGIN => Ok(Payload::Login(decode_login(r)?)),
        profile_tag::CERTIFICATE => Ok(Payload::Certificate(decode_certificate(r)?)),
        profile_tag::KEY => Ok(Payload::Key(decode_key(r)?)),
        profile_tag::NOTE => Ok(Payload::Note(decode_note(r)?)),
        profile_tag::PASSKEY => Ok(Payload::Passkey(decode_passkey(r)?)),
        profile_tag::SECRET_METADATA => Ok(Payload::SecretMetadata(decode_secret_metadata(r)?)),
        profile_tag::FOLDER_LABEL => Ok(Payload::FolderLabel(decode_folder_label(r)?)),
        profile_tag::WRAPPED_DEK => Ok(Payload::WrappedDek(decode_wrapped_dek(r)?)),
        profile_tag::PRINCIPAL_KEY_BACKUP => {
            Ok(Payload::PrincipalKeyBackup(decode_principal_key_backup(r)?))
        }
        profile_tag::WRAPPED_LOCAL_MK => Ok(Payload::WrappedLocalMk(decode_wrapped_local_mk(r)?)),
        profile_tag::ATTACHMENT_META => Ok(Payload::AttachmentMeta(decode_attachment_meta(r)?)),
        _ => Err(CodecError::UnsupportedVersionOrTag),
    }
}

fn validate_field_name<'a>(name: &'a str, seen: &mut HashSet<&'a str>) -> Result<(), CodecError> {
    if name.is_empty()
        || name.len() > MAX_FIELD_NAME_BYTES
        || name.bytes().any(|b| b == 0)
        || !seen.insert(name)
    {
        return Err(CodecError::Refused);
    }
    Ok(())
}

fn validate_tag_str(tag: &str) -> Result<(), CodecError> {
    if tag.is_empty() || tag.len() > 64 || tag.bytes().any(|b| b == 0) {
        return Err(CodecError::Refused);
    }
    Ok(())
}

fn validate_custom_fields(fields: &[CustomField]) -> Result<usize, CodecError> {
    if fields.len() > MAX_COLLECTION_ITEMS {
        return Err(CodecError::TooLarge);
    }
    let mut seen = HashSet::with_capacity(fields.len());
    let mut total = 1usize; // custom_count: u8
    for field in fields {
        validate_field_name(&field.name, &mut seen)?;
        total = total
            .checked_add(1 + field.name.len() + 1 + 4 + field.value.len())
            .ok_or(CodecError::TooLarge)?;
    }
    Ok(total)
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
        .any(|w| w.eq_ignore_ascii_case(PRIVATE_KEY_MARKER))
        || bytes
            .windows(OPENSSH_V1_MARKER.len())
            .any(|w| w == OPENSSH_V1_MARKER)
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
        for &b in len_bytes {
            len = (len << 8) | usize::from(b);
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
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64_be(&mut self) -> Result<u64, CodecError> {
        let s = self.take(8)?;
        Ok(u64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_string(&mut self) -> Result<&'a [u8], CodecError> {
        let len = usize::try_from(self.read_u32_be()?).map_err(|_| CodecError::Refused)?;
        self.take(len)
    }

    fn read_utf8_string(&mut self) -> Result<&'a str, CodecError> {
        let s = self.read_string()?;
        std::str::from_utf8(s).map_err(|_| CodecError::Refused)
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
    let mut r = SshWireReader::new(bytes);
    let key_type = r.read_utf8_string()?;
    if !key_type.ends_with("-cert-v01@openssh.com") {
        return Err(CodecError::Refused);
    }
    let nonce = r.read_string()?;
    if nonce.is_empty() || nonce.len() > 256 {
        return Err(CodecError::Refused);
    }

    match key_type {
        "ssh-ed25519-cert-v01@openssh.com" => {
            let pk = r.read_string()?;
            if pk.len() != 32 {
                return Err(CodecError::Refused);
            }
        }
        "sk-ssh-ed25519-cert-v01@openssh.com" => {
            let pk = r.read_string()?;
            if pk.len() != 32 {
                return Err(CodecError::Refused);
            }
            let app = r.read_utf8_string()?;
            if app.is_empty() {
                return Err(CodecError::Refused);
            }
        }
        "ecdsa-sha2-nistp256-cert-v01@openssh.com" => {
            if r.read_utf8_string()? != "nistp256" {
                return Err(CodecError::Refused);
            }
            let q = r.read_string()?;
            if q.len() != 65 || q[0] != 0x04 {
                return Err(CodecError::Refused);
            }
        }
        "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com" => {
            if r.read_utf8_string()? != "nistp256" {
                return Err(CodecError::Refused);
            }
            let q = r.read_string()?;
            if q.len() != 65 || q[0] != 0x04 {
                return Err(CodecError::Refused);
            }
            let app = r.read_utf8_string()?;
            if app.is_empty() {
                return Err(CodecError::Refused);
            }
        }
        "ecdsa-sha2-nistp384-cert-v01@openssh.com" => {
            if r.read_utf8_string()? != "nistp384" {
                return Err(CodecError::Refused);
            }
            let q = r.read_string()?;
            if q.len() != 97 || q[0] != 0x04 {
                return Err(CodecError::Refused);
            }
        }
        "ecdsa-sha2-nistp521-cert-v01@openssh.com" => {
            if r.read_utf8_string()? != "nistp521" {
                return Err(CodecError::Refused);
            }
            let q = r.read_string()?;
            if q.len() != 133 || q[0] != 0x04 {
                return Err(CodecError::Refused);
            }
        }
        "ssh-rsa-cert-v01@openssh.com" => {
            validate_positive_ssh_mpint(r.read_string()?)?;
            validate_positive_ssh_mpint(r.read_string()?)?;
        }
        _ => return Err(CodecError::Refused),
    }

    let _serial = r.read_u64_be()?;
    let cert_type = r.read_u32_be()?;
    if !matches!(cert_type, 1 | 2) {
        return Err(CodecError::Refused);
    }
    let _key_id = r.read_string()?;
    let _valid_principals = r.read_string()?;
    let _valid_after = r.read_u64_be()?;
    let _valid_before = r.read_u64_be()?;
    let _critical_options = r.read_string()?;
    let _extensions = r.read_string()?;
    let _reserved = r.read_string()?;
    let signature_key = r.read_string()?;
    let signature = r.read_string()?;
    if signature_key.is_empty() || signature.is_empty() || r.remaining() != 0 {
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
                .any(|w| w == b"-----BEGIN ")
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

fn validate_and_measure(payload: &Payload) -> Result<usize, CodecError> {
    let body_len = match payload {
        Payload::Secret(body) => measure_secret(body)?,
        Payload::Login(body) => measure_login(body)?,
        Payload::Certificate(body) => measure_certificate(body)?,
        Payload::Key(body) => measure_key(body)?,
        Payload::Note(body) => measure_note(body)?,
        Payload::Passkey(body) => measure_passkey(body)?,
        Payload::SecretMetadata(body) => measure_secret_metadata(body)?,
        Payload::FolderLabel(body) => measure_folder_label(body)?,
        Payload::WrappedDek(_) | Payload::WrappedLocalMk(_) => 32,
        Payload::PrincipalKeyBackup(_) => 64,
        Payload::AttachmentMeta(body) => measure_attachment_meta(body)?,
        Payload::Extended {
            inner,
            custom_fields,
            hotp,
            urls,
            notes,
        } => measure_extended(inner, custom_fields, hotp.as_ref(), urls, notes)?,
    };
    2usize.checked_add(body_len).ok_or(CodecError::TooLarge)
}

fn measure_secret(body: &SecretBody) -> Result<usize, CodecError> {
    match body {
        SecretBody::Opaque(bytes) => {
            if bytes.len() > 65_529 {
                return Err(CodecError::TooLarge);
            }
            Ok(1 + 4 + bytes.len())
        }
        SecretBody::KvFields(fields) => {
            if fields.is_empty() || fields.len() > MAX_COLLECTION_ITEMS {
                return Err(CodecError::Refused);
            }
            let mut seen = HashSet::with_capacity(fields.len());
            let mut len = 2usize;
            for field in fields {
                validate_field_name(&field.name, &mut seen)?;
                len = len
                    .checked_add(1 + field.name.len() + 4 + field.value.len())
                    .ok_or(CodecError::TooLarge)?;
            }
            Ok(len)
        }
    }
}

fn measure_login(body: &LoginBody) -> Result<usize, CodecError> {
    if std::str::from_utf8(body.username.expose()).is_err()
        || std::str::from_utf8(body.notes.expose()).is_err()
        || body.username.is_empty()
        || body.username.len() > 1024
        || body.password.len() > 16_384
        || body.urls.len() > MAX_COLLECTION_ITEMS
        || body.recovery_codes.len() > MAX_COLLECTION_ITEMS
    {
        return Err(CodecError::Refused);
    }
    let mut len = 2 + body.username.len() + 2 + body.password.len() + 1;
    if let Some(totp) = &body.totp {
        if !matches!(totp.digits, 6 | 8)
            || !(15..=300).contains(&totp.period_secs)
            || totp.secret.is_empty()
            || totp.secret.len() > 128
        {
            return Err(CodecError::Refused);
        }
        len += 1 + 1 + 2 + 2 + totp.secret.len();
    }
    len += 1;
    for u in &body.urls {
        if u.is_empty() || u.len() > 2048 || u.as_bytes().contains(&0) {
            return Err(CodecError::Refused);
        }
        len = len.checked_add(2 + u.len()).ok_or(CodecError::TooLarge)?;
    }
    len += 1;
    for code in &body.recovery_codes {
        if code.is_empty() || code.len() > 256 {
            return Err(CodecError::Refused);
        }
        len = len
            .checked_add(2 + code.len())
            .ok_or(CodecError::TooLarge)?;
    }
    len = len
        .checked_add(validate_custom_fields(&body.custom_fields)?)
        .ok_or(CodecError::TooLarge)?;
    len.checked_add(4 + body.notes.len())
        .ok_or(CodecError::TooLarge)
}

fn measure_certificate(body: &CertificateBody) -> Result<usize, CodecError> {
    if body.chain.len() > 16 {
        return Err(CodecError::TooLarge);
    }
    validate_cert_entry(body.encoding, &body.leaf)?;
    let mut len = 1 + 4 + body.leaf.len() + 1;
    for c in &body.chain {
        validate_cert_entry(body.encoding, c)?;
        len = len.checked_add(4 + c.len()).ok_or(CodecError::TooLarge)?;
    }
    Ok(len)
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
    let mut r = SshWireReader::new(pub_blob);
    let key_type = r.read_utf8_string()?;

    match (alg, visibility, private) {
        (SshKeyAlg::Ed25519, KeyVisibility::Public, None)
        | (SshKeyAlg::Ed25519, KeyVisibility::Private, Some(SshPrivateKey::Ed25519 { .. })) => {
            if key_type != "ssh-ed25519" {
                return Err(CodecError::Refused);
            }
            let pk = r.read_string()?;
            if pk.len() != 32 || r.remaining() != 0 {
                return Err(CodecError::Refused);
            }
            if let Some(SshPrivateKey::Ed25519 { seed }) = private {
                let derived = SigningKey::from_bytes(seed.expose()).verifying_key();
                if !bool::from(derived.as_bytes().ct_eq(pk)) {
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
            if key_type != "ecdsa-sha2-nistp256" || r.read_utf8_string()? != "nistp256" {
                return Err(CodecError::Refused);
            }
            let q = r.read_string()?;
            if q.len() != 65 || q[0] != 0x04 || r.remaining() != 0 {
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
            let pub_e = validate_positive_ssh_mpint(r.read_string()?)?;
            let _pub_n = validate_positive_ssh_mpint(r.read_string()?)?;
            if r.remaining() != 0 {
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
            let pk =
                RsaPublicKey::from_public_key_der(spki_der).map_err(|_| CodecError::Refused)?;
            if pk.n().bit_width() as usize != expected {
                return Err(CodecError::Refused);
            }
            Ok(ParsedPublicKey::Rsa {
                n: pk.n_bytes().into_vec(),
                e: pk.e_bytes().into_vec(),
            })
        }
        KeyKind::EcP256 => {
            let pk =
                P256PublicKey::from_public_key_der(spki_der).map_err(|_| CodecError::Refused)?;
            Ok(ParsedPublicKey::EcSec1(pk.to_sec1_bytes().into_vec()))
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
            let pk = P384PublicKey::from_sec1_bytes(spki.subject_public_key.raw_bytes())
                .map_err(|_| CodecError::Refused)?;
            Ok(ParsedPublicKey::EcSec1(pk.to_sec1_bytes().into_vec()))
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
            let pk = P521PublicKey::from_sec1_bytes(spki.subject_public_key.raw_bytes())
                .map_err(|_| CodecError::Refused)?;
            Ok(ParsedPublicKey::EcSec1(pk.to_sec1_bytes().into_vec()))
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
            let vk = VerifyingKey::from_bytes(&raw).map_err(|_| CodecError::Refused)?;
            Ok(ParsedPublicKey::Ed25519(vk.to_bytes()))
        }
        _ => Err(CodecError::Refused),
    }
}

fn parse_ssh_wire_public_key(
    kind: KeyKind,
    pub_blob: &[u8],
) -> Result<ParsedPublicKey, CodecError> {
    let mut r = SshWireReader::new(pub_blob);
    let key_type = r.read_utf8_string()?;
    let parsed = match kind {
        KeyKind::Ed25519 => {
            if key_type != "ssh-ed25519" {
                return Err(CodecError::Refused);
            }
            let raw: [u8; 32] = r
                .read_string()?
                .try_into()
                .map_err(|_| CodecError::Refused)?;
            let vk = VerifyingKey::from_bytes(&raw).map_err(|_| CodecError::Refused)?;
            ParsedPublicKey::Ed25519(vk.to_bytes())
        }
        KeyKind::EcP256 => {
            if key_type != "ecdsa-sha2-nistp256" || r.read_utf8_string()? != "nistp256" {
                return Err(CodecError::Refused);
            }
            let q = r.read_string()?;
            if q.len() != 65 || q[0] != 0x04 {
                return Err(CodecError::Refused);
            }
            let pk = P256PublicKey::from_sec1_bytes(q).map_err(|_| CodecError::Refused)?;
            ParsedPublicKey::EcSec1(pk.to_sec1_bytes().into_vec())
        }
        KeyKind::EcP384 => {
            if key_type != "ecdsa-sha2-nistp384" || r.read_utf8_string()? != "nistp384" {
                return Err(CodecError::Refused);
            }
            let q = r.read_string()?;
            if q.len() != 97 || q[0] != 0x04 {
                return Err(CodecError::Refused);
            }
            let pk = P384PublicKey::from_sec1_bytes(q).map_err(|_| CodecError::Refused)?;
            ParsedPublicKey::EcSec1(pk.to_sec1_bytes().into_vec())
        }
        KeyKind::EcP521 => {
            if key_type != "ecdsa-sha2-nistp521" || r.read_utf8_string()? != "nistp521" {
                return Err(CodecError::Refused);
            }
            let q = r.read_string()?;
            if q.len() != 133 || q[0] != 0x04 {
                return Err(CodecError::Refused);
            }
            let pk = P521PublicKey::from_sec1_bytes(q).map_err(|_| CodecError::Refused)?;
            ParsedPublicKey::EcSec1(pk.to_sec1_bytes().into_vec())
        }
        KeyKind::Rsa2048 | KeyKind::Rsa3072 | KeyKind::Rsa4096 => {
            if key_type != "ssh-rsa" {
                return Err(CodecError::Refused);
            }
            let expected = expected_rsa_bits(kind).ok_or(CodecError::Refused)?;
            let pub_e = validate_positive_ssh_mpint(r.read_string()?)?;
            let pub_n = validate_positive_ssh_mpint(r.read_string()?)?;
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
    if r.remaining() != 0 {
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
            let sk = RsaPrivateKey::from_pkcs8_der(priv_der).map_err(|_| CodecError::Refused)?;
            if sk.n().bit_width() as usize != expected {
                return Err(CodecError::Refused);
            }
            let pk = sk.to_public_key();
            Ok(ParsedPublicKey::Rsa {
                n: pk.n_bytes().into_vec(),
                e: pk.e_bytes().into_vec(),
            })
        }
        KeyKind::EcP256 => {
            let sk = P256SecretKey::from_pkcs8_der(priv_der).map_err(|_| CodecError::Refused)?;
            Ok(ParsedPublicKey::EcSec1(
                sk.public_key().to_sec1_bytes().into_vec(),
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
            let sk =
                P384SecretKey::from_slice(ec_priv.private_key).map_err(|_| CodecError::Refused)?;
            Ok(ParsedPublicKey::EcSec1(
                sk.public_key().to_sec1_bytes().into_vec(),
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
            let sk =
                P521SecretKey::from_slice(ec_priv.private_key).map_err(|_| CodecError::Refused)?;
            Ok(ParsedPublicKey::EcSec1(
                sk.public_key().to_sec1_bytes().into_vec(),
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
            let sk = SigningKey::from_bytes(&seed);
            Ok(ParsedPublicKey::Ed25519(sk.verifying_key().to_bytes()))
        }
        _ => Err(CodecError::Refused),
    }
}

fn public_keys_ct_eq(a: &ParsedPublicKey, b: &ParsedPublicKey) -> bool {
    match (a, b) {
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

fn validate_age_unified(u: &UnifiedKeyMaterial) -> Result<(), CodecError> {
    let pub_bytes = u.public_key.as_deref().ok_or(CodecError::Refused)?;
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

    if let Some(priv_bytes) = &u.private_key {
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
    u: &UnifiedKeyMaterial,
) -> Result<(), CodecError> {
    u.key_kind.validate_for_usage(key_usage, false)?;
    if u.comment.len() > 256 || u.comment.bytes().any(|b| b == 0) {
        return Err(CodecError::Refused);
    }
    if (visibility == KeyVisibility::Private) != u.private_key.is_some() {
        return Err(CodecError::Refused);
    }
    if let Some(pub_bytes) = &u.public_key
        && (pub_bytes.is_empty() || pub_bytes.len() > 8192)
    {
        return Err(CodecError::Refused);
    }
    if let Some(priv_bytes) = &u.private_key
        && (priv_bytes.is_empty() || priv_bytes.len() > 32_768)
    {
        return Err(CodecError::Refused);
    }

    if let Some(sym_len) = u.key_kind.symmetric_byte_len() {
        if u.public_key.is_some() {
            return Err(CodecError::Refused);
        }
        let priv_bytes = u.private_key.as_ref().ok_or(CodecError::Refused)?;
        if priv_bytes.len() != sym_len {
            return Err(CodecError::Refused);
        }
        return Ok(());
    }

    match key_usage {
        KeyUsage::Symmetric => Err(CodecError::Refused),
        KeyUsage::Age => validate_age_unified(u),
        KeyUsage::Pgp => {
            if visibility == KeyVisibility::Public && u.public_key.is_none() {
                return Err(CodecError::Refused);
            }
            if let Some(pub_bytes) = u.public_key.as_deref()
                && (contains_private_key_markers(pub_bytes)
                    || contains_openpgp_secret_packet_header(pub_bytes))
            {
                return Err(CodecError::Refused);
            }
            Ok(())
        }
        KeyUsage::Tls | KeyUsage::Signing => {
            let pub_bytes = u.public_key.as_deref().ok_or(CodecError::Refused)?;
            let parsed_pub = parse_spki_public_key(u.key_kind, pub_bytes)?;
            if let Some(priv_bytes) = &u.private_key {
                let derived_pub = derive_public_from_pkcs8(u.key_kind, priv_bytes.expose())?;
                if !public_keys_ct_eq(&parsed_pub, &derived_pub) {
                    return Err(CodecError::Refused);
                }
            }
            Ok(())
        }
        KeyUsage::Ssh => {
            let pub_bytes = u.public_key.as_deref().ok_or(CodecError::Refused)?;
            let parsed_pub = parse_ssh_wire_public_key(u.key_kind, pub_bytes)?;
            if let Some(priv_bytes) = &u.private_key {
                let derived_pub = derive_public_from_pkcs8(u.key_kind, priv_bytes.expose())?;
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
        KeyBodyFormat::Unified(u) => {
            if body.algorithm != u.key_kind.as_str() {
                return Err(CodecError::Refused);
            }
            validate_unified_key(body.key_usage, body.visibility, u)?;
            len = len
                .checked_add(
                    1 + 1
                        + u.public_key.as_ref().map_or(0, |p| 2 + p.len())
                        + 1
                        + u.private_key.as_ref().map_or(0, |s| 2 + s.len())
                        + 2
                        + u.comment.len(),
                )
                .ok_or(CodecError::TooLarge)?;
            Ok(len)
        }
    }
}

fn measure_note(body: &NoteBody) -> Result<usize, CodecError> {
    if std::str::from_utf8(body.body.expose()).is_err() || body.tags.len() > MAX_COLLECTION_ITEMS {
        return Err(CodecError::Refused);
    }
    let mut len = 4 + body.body.len() + 1;
    for tag in &body.tags {
        validate_tag_str(tag.as_str())?;
        len = len.checked_add(1 + tag.len()).ok_or(CodecError::TooLarge)?;
    }
    len.checked_add(validate_custom_fields(&body.custom_fields)?)
        .ok_or(CodecError::TooLarge)
}

fn measure_secret_metadata(body: &SecretMetadataBody) -> Result<usize, CodecError> {
    if body.title.len() > 256 || body.tags.len() > MAX_COLLECTION_ITEMS || body.summary.len() > 1024
    {
        return Err(CodecError::Refused);
    }
    let mut len = 2 + body.path.as_str().len() + 1 + usize::from(body.folder_id.is_some()) * 16;
    len += 2 + body.title.len() + 1;
    for tag in &body.tags {
        validate_tag_str(tag.as_str())?;
        len += 1 + tag.len();
    }
    Ok(len + 2 + body.summary.len())
}

fn measure_folder_label(body: &FolderLabelBody) -> Result<usize, CodecError> {
    if body.name.is_empty()
        || body.name.len() > 128
        || body.icon.len() > 64
        || body.notes.len() > 512
    {
        return Err(CodecError::Refused);
    }
    Ok(2 + body.name.len() + 1 + body.icon.len() + 2 + body.notes.len())
}

fn write_payload(payload: &Payload, buf: &mut [u8], pos: &mut usize) -> Result<(), CodecError> {
    if let Payload::Extended {
        inner,
        custom_fields,
        hotp,
        urls,
        notes,
    } = payload
    {
        if !urls.is_empty() || !notes.is_empty() {
            write_u8(buf, pos, CODEC_VERSION_V3)?;
            write_u8(buf, pos, profile_tag::SECRET)?;
            write_inner_body(inner, buf, pos)?;
            write_custom_fields(buf, pos, custom_fields)?;
            write_u8(
                buf,
                pos,
                u8::try_from(urls.len()).map_err(|_| CodecError::TooLarge)?,
            )?;
            for u in urls {
                write_u16_bytes(buf, pos, u.as_bytes())?;
            }
            return write_u32_bytes(buf, pos, notes.expose());
        }
        write_u8(buf, pos, CODEC_VERSION_V2)?;
        write_u8(buf, pos, inner.profile_tag())?;
        write_inner_body(inner, buf, pos)?;
        write_custom_fields(buf, pos, custom_fields)?;
        if let Some(h) = hotp {
            write_u8(buf, pos, 1)?;
            write_u8(buf, pos, h.alg as u8)?;
            write_u8(buf, pos, h.digits)?;
            write_slice(buf, pos, &h.counter.to_le_bytes())?;
            write_u16_bytes(buf, pos, h.secret.expose())?;
        } else {
            write_u8(buf, pos, 0)?;
        }
        return Ok(());
    }

    write_u8(buf, pos, CODEC_VERSION)?;
    write_u8(buf, pos, payload.profile_tag())?;
    write_inner_body(payload, buf, pos)
}

fn write_inner_body(payload: &Payload, buf: &mut [u8], pos: &mut usize) -> Result<(), CodecError> {
    match payload {
        Payload::Secret(body) => write_secret(body, buf, pos),
        Payload::Login(body) => write_login(body, buf, pos),
        Payload::Certificate(body) => {
            write_u8(buf, pos, body.encoding.to_byte())?;
            write_u32_bytes(buf, pos, &body.leaf)?;
            write_u8(
                buf,
                pos,
                u8::try_from(body.chain.len()).map_err(|_| CodecError::TooLarge)?,
            )?;
            for c in &body.chain {
                write_u32_bytes(buf, pos, c)?;
            }
            Ok(())
        }
        Payload::Key(body) => write_key(body, buf, pos),
        Payload::Note(body) => {
            write_u32_bytes(buf, pos, body.body.expose())?;
            write_u8(
                buf,
                pos,
                u8::try_from(body.tags.len()).map_err(|_| CodecError::TooLarge)?,
            )?;
            for t in &body.tags {
                write_u8_bytes(buf, pos, t.as_bytes())?;
            }
            write_custom_fields(buf, pos, &body.custom_fields)
        }
        Payload::Passkey(body) => write_passkey(body, buf, pos),
        Payload::SecretMetadata(body) => {
            write_u16_bytes(buf, pos, body.path.as_str().as_bytes())?;
            if let Some(id) = body.folder_id {
                write_u8(buf, pos, 1)?;
                write_slice(buf, pos, id.as_bytes())?;
            } else {
                write_u8(buf, pos, 0)?;
            }
            write_u16_bytes(buf, pos, body.title.as_bytes())?;
            write_u8(
                buf,
                pos,
                u8::try_from(body.tags.len()).map_err(|_| CodecError::TooLarge)?,
            )?;
            for t in &body.tags {
                write_u8_bytes(buf, pos, t.as_bytes())?;
            }
            write_u16_bytes(buf, pos, body.summary.as_bytes())
        }
        Payload::FolderLabel(body) => {
            write_u16_bytes(buf, pos, body.name.as_bytes())?;
            write_u8_bytes(buf, pos, body.icon.as_bytes())?;
            write_u16_bytes(buf, pos, body.notes.as_bytes())
        }
        Payload::WrappedDek(body) => write_slice(buf, pos, body.dek.expose()),
        Payload::PrincipalKeyBackup(body) => {
            write_slice(buf, pos, body.identity_sk.expose())?;
            write_slice(buf, pos, body.encryption_sk.expose())
        }
        Payload::WrappedLocalMk(body) => write_slice(buf, pos, body.local_mk.expose()),
        Payload::AttachmentMeta(body) => write_attachment_meta(body, buf, pos),
        Payload::Extended { .. } => Err(CodecError::Refused),
    }
}

fn write_secret(body: &SecretBody, buf: &mut [u8], pos: &mut usize) -> Result<(), CodecError> {
    match body {
        SecretBody::Opaque(bytes) => {
            write_u8(buf, pos, 0x00)?;
            write_u32_bytes(buf, pos, bytes.expose())
        }
        SecretBody::KvFields(fields) => {
            write_u8(buf, pos, 0x01)?;
            write_u8(
                buf,
                pos,
                u8::try_from(fields.len()).map_err(|_| CodecError::TooLarge)?,
            )?;
            for f in fields {
                write_u8_bytes(buf, pos, f.name.as_bytes())?;
                write_u32_bytes(buf, pos, f.value.expose())?;
            }
            Ok(())
        }
    }
}

fn write_login(body: &LoginBody, buf: &mut [u8], pos: &mut usize) -> Result<(), CodecError> {
    write_u16_bytes(buf, pos, body.username.expose())?;
    write_u16_bytes(buf, pos, body.password.expose())?;
    if let Some(totp) = &body.totp {
        write_u8(buf, pos, 1)?;
        write_u8(buf, pos, totp.alg as u8)?;
        write_u8(buf, pos, totp.digits)?;
        write_u16(buf, pos, totp.period_secs)?;
        write_u16_bytes(buf, pos, totp.secret.expose())?;
    } else {
        write_u8(buf, pos, 0)?;
    }
    write_u8(
        buf,
        pos,
        u8::try_from(body.urls.len()).map_err(|_| CodecError::TooLarge)?,
    )?;
    for u in &body.urls {
        write_u16_bytes(buf, pos, u.as_bytes())?;
    }
    write_u8(
        buf,
        pos,
        u8::try_from(body.recovery_codes.len()).map_err(|_| CodecError::TooLarge)?,
    )?;
    for code in &body.recovery_codes {
        write_u16_bytes(buf, pos, code.expose())?;
    }
    write_custom_fields(buf, pos, &body.custom_fields)?;
    write_u32_bytes(buf, pos, body.notes.expose())
}

fn write_key(body: &KeyBody, buf: &mut [u8], pos: &mut usize) -> Result<(), CodecError> {
    write_u8(buf, pos, body.key_usage.to_byte())?;
    write_u8(buf, pos, body.visibility.to_byte())?;
    write_u8_bytes(buf, pos, body.algorithm.as_bytes())?;
    match &body.format {
        KeyBodyFormat::GenericRaw(bytes) => {
            write_u8(buf, pos, 0x01)?;
            write_u32_bytes(buf, pos, bytes.expose())
        }
        KeyBodyFormat::SshParsed {
            alg,
            pub_blob,
            comment,
            private,
        } => {
            write_u8(buf, pos, 0x02)?;
            write_u8(buf, pos, *alg as u8)?;
            write_u16_bytes(buf, pos, pub_blob)?;
            write_u16_bytes(buf, pos, comment.as_bytes())?;
            if let Some(priv_key) = private {
                match priv_key {
                    SshPrivateKey::Ed25519 { seed } => write_u16_bytes(buf, pos, seed.expose())?,
                    SshPrivateKey::EcdsaNistP256 { scalar } => {
                        write_u16_bytes(buf, pos, scalar.expose())?;
                    }
                    SshPrivateKey::Rsa { e_be, p_be, q_be } => {
                        write_u16_bytes(buf, pos, e_be.expose())?;
                        write_u16_bytes(buf, pos, p_be.expose())?;
                        write_u16_bytes(buf, pos, q_be.expose())?;
                    }
                }
            }
            Ok(())
        }
        KeyBodyFormat::Unified(u) => {
            write_u8(buf, pos, 0x03)?;
            write_u8(buf, pos, u.key_kind.to_byte())?;
            if let Some(pk) = &u.public_key {
                write_u8(buf, pos, 1)?;
                write_u16_bytes(buf, pos, pk)?;
            } else {
                write_u8(buf, pos, 0)?;
            }
            if let Some(sk) = &u.private_key {
                write_u8(buf, pos, 1)?;
                write_u16_bytes(buf, pos, sk.expose())?;
            } else {
                write_u8(buf, pos, 0)?;
            }
            write_u16_bytes(buf, pos, u.comment.as_bytes())
        }
    }
}

fn write_custom_fields(
    buf: &mut [u8],
    pos: &mut usize,
    fields: &[CustomField],
) -> Result<(), CodecError> {
    write_u8(
        buf,
        pos,
        u8::try_from(fields.len()).map_err(|_| CodecError::TooLarge)?,
    )?;
    for f in fields {
        write_u8_bytes(buf, pos, f.name.as_bytes())?;
        write_u8(buf, pos, f.kind as u8)?;
        write_u32_bytes(buf, pos, f.value.expose())?;
    }
    Ok(())
}

fn write_u8(buf: &mut [u8], pos: &mut usize, v: u8) -> Result<(), CodecError> {
    if *pos >= buf.len() {
        return Err(CodecError::TooLarge);
    }
    buf[*pos] = v;
    *pos += 1;
    Ok(())
}

fn write_u16(buf: &mut [u8], pos: &mut usize, v: u16) -> Result<(), CodecError> {
    write_slice(buf, pos, &v.to_le_bytes())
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
    write_slice(buf, pos, &len.to_le_bytes())?;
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
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, CodecError> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u8_str(&mut self, min: usize, max: usize) -> Result<String, CodecError> {
        let len = usize::from(self.read_u8()?);
        if len < min || len > max {
            return Err(CodecError::Refused);
        }
        let slice = self.take(len)?;
        let s = std::str::from_utf8(slice).map_err(|_| CodecError::Refused)?;
        Ok(s.to_owned())
    }

    fn read_u16_str(&mut self, min: usize, max: usize) -> Result<String, CodecError> {
        let len = usize::from(self.read_u16()?);
        if len < min || len > max {
            return Err(CodecError::Refused);
        }
        let slice = self.take(len)?;
        let s = std::str::from_utf8(slice).map_err(|_| CodecError::Refused)?;
        Ok(s.to_owned())
    }

    fn read_u8_secret_text(&mut self, min: usize, max: usize) -> Result<SecretText, CodecError> {
        let len = usize::from(self.read_u8()?);
        if len < min || len > max {
            return Err(CodecError::Refused);
        }
        SecretText::from_utf8(self.take(len)?).map_err(|_| CodecError::Refused)
    }

    fn read_u16_secret_text(&mut self, min: usize, max: usize) -> Result<SecretText, CodecError> {
        let len = usize::from(self.read_u16()?);
        if len < min || len > max {
            return Err(CodecError::Refused);
        }
        SecretText::from_utf8(self.take(len)?).map_err(|_| CodecError::Refused)
    }

    fn read_u16_secret(&mut self, min: usize, max: usize) -> Result<SecretBytes, CodecError> {
        let len = usize::from(self.read_u16()?);
        if len < min || len > max {
            return Err(CodecError::Refused);
        }
        Ok(SecretBytes::from_slice(self.take(len)?))
    }

    fn read_u32_secret(&mut self, min: usize, max: usize) -> Result<SecretBytes, CodecError> {
        let len = usize::try_from(self.read_u32()?).map_err(|_| CodecError::TooLarge)?;
        if len < min || len > max {
            return Err(CodecError::Refused);
        }
        Ok(SecretBytes::from_slice(self.take(len)?))
    }
}

fn decode_secret(r: &mut Reader<'_>) -> Result<SecretBody, CodecError> {
    let mode = r.read_u8()?;
    match mode {
        0x00 => Ok(SecretBody::Opaque(r.read_u32_secret(0, 65_529)?)),
        0x01 => {
            let count = usize::from(r.read_u8()?);
            if count == 0 || count > MAX_COLLECTION_ITEMS {
                return Err(CodecError::Refused);
            }
            let mut seen = HashSet::with_capacity(count);
            let mut fields = Vec::with_capacity(count);
            for _ in 0..count {
                let name = r.read_u8_str(1, MAX_FIELD_NAME_BYTES)?;
                if name.bytes().any(|b| b == 0) || !seen.insert(name.clone()) {
                    return Err(CodecError::Refused);
                }
                let value = r.read_u32_secret(0, MAX_PAYLOAD_BYTES)?;
                fields.push(SecretField { name, value });
            }
            Ok(SecretBody::KvFields(fields))
        }
        _ => Err(CodecError::UnsupportedVersionOrTag),
    }
}

fn decode_custom_fields(r: &mut Reader<'_>) -> Result<Vec<CustomField>, CodecError> {
    let count = usize::from(r.read_u8()?);
    if count > MAX_COLLECTION_ITEMS {
        return Err(CodecError::TooLarge);
    }
    let mut seen = HashSet::with_capacity(count);
    let mut fields = Vec::with_capacity(count);
    for _ in 0..count {
        let name = r.read_u8_str(1, MAX_FIELD_NAME_BYTES)?;
        if name.bytes().any(|b| b == 0) || !seen.insert(name.clone()) {
            return Err(CodecError::Refused);
        }
        let kind = CustomFieldKind::from_byte(r.read_u8()?).ok_or(CodecError::Refused)?;
        let value = r.read_u32_secret(0, MAX_PAYLOAD_BYTES)?;
        fields.push(CustomField { name, kind, value });
    }
    Ok(fields)
}

fn decode_login(r: &mut Reader<'_>) -> Result<LoginBody, CodecError> {
    let username = r.read_u16_secret(1, 1024)?;
    if std::str::from_utf8(username.expose()).is_err() {
        return Err(CodecError::Refused);
    }
    let password = r.read_u16_secret(0, 16_384)?;
    let totp = match r.read_u8()? {
        0 => None,
        1 => {
            let alg = TotpAlg::from_byte(r.read_u8()?).ok_or(CodecError::Refused)?;
            let digits = r.read_u8()?;
            if !matches!(digits, 6 | 8) {
                return Err(CodecError::Refused);
            }
            let period_secs = r.read_u16()?;
            if !(15..=300).contains(&period_secs) {
                return Err(CodecError::Refused);
            }
            let secret = r.read_u16_secret(1, 128)?;
            Some(TotpConfig {
                alg,
                digits,
                period_secs,
                secret,
            })
        }
        _ => return Err(CodecError::Refused),
    };
    let url_count = usize::from(r.read_u8()?);
    if url_count > MAX_COLLECTION_ITEMS {
        return Err(CodecError::TooLarge);
    }
    let mut urls = Vec::with_capacity(url_count);
    for _ in 0..url_count {
        let u = r.read_u16_secret_text(1, 2048)?;
        if u.as_bytes().contains(&0) {
            return Err(CodecError::Refused);
        }
        urls.push(u);
    }
    let rec_count = usize::from(r.read_u8()?);
    if rec_count > MAX_COLLECTION_ITEMS {
        return Err(CodecError::TooLarge);
    }
    let mut recovery_codes = Vec::with_capacity(rec_count);
    for _ in 0..rec_count {
        recovery_codes.push(r.read_u16_secret(1, 256)?);
    }
    let custom_fields = decode_custom_fields(r)?;
    let notes = r.read_u32_secret(0, MAX_PAYLOAD_BYTES)?;
    if std::str::from_utf8(notes.expose()).is_err() {
        return Err(CodecError::Refused);
    }
    Ok(LoginBody {
        username,
        password,
        totp,
        urls,
        recovery_codes,
        custom_fields,
        notes,
    })
}

fn decode_certificate(r: &mut Reader<'_>) -> Result<CertificateBody, CodecError> {
    let encoding = CertEncoding::from_byte(r.read_u8()?).ok_or(CodecError::Refused)?;
    let leaf_len = usize::try_from(r.read_u32()?).map_err(|_| CodecError::TooLarge)?;
    if leaf_len == 0 || leaf_len > 65_520 {
        return Err(CodecError::Refused);
    }
    let leaf = r.take(leaf_len)?.to_vec();
    validate_cert_entry(encoding, &leaf)?;

    let chain_count = usize::from(r.read_u8()?);
    if chain_count > 16 {
        return Err(CodecError::TooLarge);
    }
    let mut chain = Vec::with_capacity(chain_count);
    for _ in 0..chain_count {
        let cert_len = usize::try_from(r.read_u32()?).map_err(|_| CodecError::TooLarge)?;
        if cert_len == 0 || cert_len > 65_520 {
            return Err(CodecError::Refused);
        }
        let cert = r.take(cert_len)?.to_vec();
        validate_cert_entry(encoding, &cert)?;
        chain.push(cert);
    }
    Ok(CertificateBody {
        encoding,
        leaf,
        chain,
    })
}

fn decode_key(r: &mut Reader<'_>) -> Result<KeyBody, CodecError> {
    let key_usage = KeyUsage::from_byte(r.read_u8()?).ok_or(CodecError::Refused)?;
    let visibility = KeyVisibility::from_byte(r.read_u8()?).ok_or(CodecError::Refused)?;
    let algorithm = r.read_u8_str(1, 64)?;
    if algorithm.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(CodecError::Refused);
    }
    let body_format = r.read_u8()?;
    let format = match body_format {
        0x01 => {
            if key_usage == KeyUsage::Ssh {
                return Err(CodecError::Refused);
            }
            let bytes = r.read_u32_secret(1, 65_460)?;
            KeyBodyFormat::GenericRaw(bytes)
        }
        0x02 => {
            if key_usage != KeyUsage::Ssh {
                return Err(CodecError::Refused);
            }
            let alg = SshKeyAlg::from_byte(r.read_u8()?).ok_or(CodecError::Refused)?;
            let pub_len = usize::from(r.read_u16()?);
            if pub_len == 0 || pub_len > 4096 {
                return Err(CodecError::Refused);
            }
            let pub_blob = r.take(pub_len)?.to_vec();
            let comment = r.read_u16_str(0, 256)?;
            if comment.bytes().any(|b| b == 0) {
                return Err(CodecError::Refused);
            }
            let private = if visibility == KeyVisibility::Private {
                match alg {
                    SshKeyAlg::Ed25519 => {
                        let seed_len = usize::from(r.read_u16()?);
                        if seed_len != 32 {
                            return Err(CodecError::Refused);
                        }
                        let seed = KeyBytes::from_slice(r.take(32)?).ok_or(CodecError::Refused)?;
                        Some(SshPrivateKey::Ed25519 { seed })
                    }
                    SshKeyAlg::EcdsaNistP256 => {
                        let scalar_len = usize::from(r.read_u16()?);
                        if scalar_len != 32 {
                            return Err(CodecError::Refused);
                        }
                        let scalar =
                            KeyBytes::from_slice(r.take(32)?).ok_or(CodecError::Refused)?;
                        Some(SshPrivateKey::EcdsaNistP256 { scalar })
                    }
                    SshKeyAlg::Rsa => {
                        let e_be = r.read_u16_secret(1, MAX_RSA_PRIVATE_BYTES)?;
                        let p_be = r.read_u16_secret(1, MAX_RSA_PRIVATE_BYTES)?;
                        let q_be = r.read_u16_secret(1, MAX_RSA_PRIVATE_BYTES)?;
                        validate_rsa_component(e_be.expose(), true)?;
                        if e_be.len() == 1 && e_be.expose()[0] < 3 {
                            return Err(CodecError::Refused);
                        }
                        validate_rsa_component(p_be.expose(), true)?;
                        validate_rsa_component(q_be.expose(), true)?;
                        if e_be.len() + p_be.len() + q_be.len() > MAX_RSA_PRIVATE_BYTES {
                            return Err(CodecError::TooLarge);
                        }
                        Some(SshPrivateKey::Rsa { e_be, p_be, q_be })
                    }
                }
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
            let fmt = decode_unified_key(r, key_usage, visibility)?;
            if let KeyBodyFormat::Unified(ref u) = fmt
                && algorithm != u.key_kind.as_str()
            {
                return Err(CodecError::Refused);
            }
            fmt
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

fn decode_unified_key(
    r: &mut Reader<'_>,
    key_usage: KeyUsage,
    visibility: KeyVisibility,
) -> Result<KeyBodyFormat, CodecError> {
    let key_kind = KeyKind::from_byte(r.read_u8()?).ok_or(CodecError::Refused)?;
    let public_key = match r.read_u8()? {
        0 => None,
        1 => {
            let pub_len = usize::from(r.read_u16()?);
            if pub_len == 0 || pub_len > 8192 {
                return Err(CodecError::Refused);
            }
            Some(r.take(pub_len)?.to_vec())
        }
        _ => return Err(CodecError::Refused),
    };
    let private_key = match r.read_u8()? {
        0 => None,
        1 => Some(r.read_u16_secret(1, 32_768)?),
        _ => return Err(CodecError::Refused),
    };
    let comment = r.read_u16_str(0, 256)?;
    let unified = UnifiedKeyMaterial {
        key_kind,
        public_key,
        private_key,
        comment,
    };
    validate_unified_key(key_usage, visibility, &unified)?;
    Ok(KeyBodyFormat::Unified(unified))
}

fn decode_note(r: &mut Reader<'_>) -> Result<NoteBody, CodecError> {
    let body = r.read_u32_secret(0, MAX_PAYLOAD_BYTES)?;
    if std::str::from_utf8(body.expose()).is_err() {
        return Err(CodecError::Refused);
    }
    let tag_count = usize::from(r.read_u8()?);
    if tag_count > MAX_COLLECTION_ITEMS {
        return Err(CodecError::TooLarge);
    }
    let mut tags = Vec::with_capacity(tag_count);
    for _ in 0..tag_count {
        let tag = r.read_u8_secret_text(1, 64)?;
        validate_tag_str(tag.as_str())?;
        tags.push(tag);
    }
    let custom_fields = decode_custom_fields(r)?;
    Ok(NoteBody {
        body,
        tags,
        custom_fields,
    })
}

fn decode_secret_metadata(r: &mut Reader<'_>) -> Result<SecretMetadataBody, CodecError> {
    let path_str = r.read_u16_str(1, 1024)?;
    let path = VaultPath::parse(&path_str).map_err(|_| CodecError::Refused)?;
    let folder_id = match r.read_u8()? {
        0 => None,
        1 => {
            let bytes: [u8; 16] = r.take(16)?.try_into().map_err(|_| CodecError::Truncated)?;
            Some(Id::from_bytes(bytes))
        }
        _ => return Err(CodecError::Refused),
    };
    let title = r.read_u16_secret_text(0, 256)?;
    let tag_count = usize::from(r.read_u8()?);
    if tag_count > MAX_COLLECTION_ITEMS {
        return Err(CodecError::TooLarge);
    }
    let mut tags = Vec::with_capacity(tag_count);
    for _ in 0..tag_count {
        let tag = r.read_u8_secret_text(1, 64)?;
        validate_tag_str(tag.as_str())?;
        tags.push(tag);
    }
    let summary = r.read_u16_secret_text(0, 1024)?;
    Ok(SecretMetadataBody {
        path,
        folder_id,
        title,
        tags,
        summary,
    })
}

fn decode_folder_label(r: &mut Reader<'_>) -> Result<FolderLabelBody, CodecError> {
    let name = r.read_u16_secret_text(1, 128)?;
    let icon = r.read_u8_secret_text(0, 64)?;
    let notes = r.read_u16_secret_text(0, 512)?;
    Ok(FolderLabelBody { name, icon, notes })
}

fn decode_wrapped_dek(r: &mut Reader<'_>) -> Result<WrappedDekBody, CodecError> {
    let dek = KeyBytes::from_slice(r.take(32)?).ok_or(CodecError::Truncated)?;
    Ok(WrappedDekBody { dek })
}

fn decode_principal_key_backup(r: &mut Reader<'_>) -> Result<PrincipalKeyBackupBody, CodecError> {
    let identity_sk = KeyBytes::from_slice(r.take(32)?).ok_or(CodecError::Truncated)?;
    let encryption_sk = KeyBytes::from_slice(r.take(32)?).ok_or(CodecError::Truncated)?;
    Ok(PrincipalKeyBackupBody {
        identity_sk,
        encryption_sk,
    })
}

fn decode_wrapped_local_mk(r: &mut Reader<'_>) -> Result<WrappedLocalMkBody, CodecError> {
    let local_mk = KeyBytes::from_slice(r.take(32)?).ok_or(CodecError::Truncated)?;
    Ok(WrappedLocalMkBody { local_mk })
}

fn validate_passkey_keypair(
    alg: PasskeyAlg,
    private_key: &KeyBytes,
    public_key: &[u8],
) -> Result<(), CodecError> {
    if public_key.is_empty() || public_key.len() > 512 {
        return Err(CodecError::Refused);
    }
    if bool::from(private_key.expose().ct_eq(&[0u8; 32])) {
        return Err(CodecError::Refused);
    }
    match alg {
        PasskeyAlg::Es256 => {
            let sk =
                P256SecretKey::from_slice(private_key.expose()).map_err(|_| CodecError::Refused)?;
            let sec1 = sk.public_key().to_sec1_bytes();
            if sec1.len() != 65 || sec1[0] != 0x04 {
                return Err(CodecError::Refused);
            }
            let mut cose = [0u8; 77];
            cose[..10]
                .copy_from_slice(&[0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
            cose[10..42].copy_from_slice(&sec1[1..33]);
            cose[42..45].copy_from_slice(&[0x22, 0x58, 0x20]);
            cose[45..77].copy_from_slice(&sec1[33..65]);
            let matches_raw = public_key.len() == sec1.len() && bool::from(public_key.ct_eq(&sec1));
            let matches_cose =
                public_key.len() == cose.len() && bool::from(public_key.ct_eq(&cose));
            if !matches_raw && !matches_cose {
                return Err(CodecError::Refused);
            }
            Ok(())
        }
        PasskeyAlg::Ed25519 => {
            let sk = SigningKey::from_bytes(private_key.expose());
            let vk = sk.verifying_key();
            let vk_bytes = vk.as_bytes();
            let mut cose = [0u8; 42];
            cose[..10]
                .copy_from_slice(&[0xA4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20]);
            cose[10..42].copy_from_slice(vk_bytes);
            let matches_raw =
                public_key.len() == vk_bytes.len() && bool::from(public_key.ct_eq(vk_bytes));
            let matches_cose =
                public_key.len() == cose.len() && bool::from(public_key.ct_eq(&cose));
            if !matches_raw && !matches_cose {
                return Err(CodecError::Refused);
            }
            Ok(())
        }
    }
}

fn validate_passkey_body(body: &PasskeyBody) -> Result<(), CodecError> {
    validate_rp_id(body.rp_id.as_str()).map_err(|_| CodecError::Refused)?;
    if body.rp_name.len() > 128
        || body
            .rp_name
            .as_bytes()
            .iter()
            .any(|&b| b < 0x20 || b == 0x7F)
        || body.rp_name.as_str().chars().any(char::is_control)
        || body.user_name.len() > 256
        || body.user_name.as_bytes().contains(&0)
        || body.user_handle.is_empty()
        || body.user_handle.len() > 64
        || body.credential_id.is_empty()
        || body.credential_id.len() > 1024
    {
        return Err(CodecError::Refused);
    }
    validate_passkey_keypair(body.alg, &body.private_key, &body.public_key)?;
    Ok(())
}

fn measure_passkey(body: &PasskeyBody) -> Result<usize, CodecError> {
    validate_passkey_body(body)?;
    let base = 2
        + body.rp_id.len()
        + 2
        + body.rp_name.len()
        + 2
        + body.user_name.len()
        + 1
        + body.user_handle.len()
        + 2
        + body.credential_id.len()
        + 1
        + 2
        + 32
        + 2
        + body.public_key.len()
        + 4
        + 1
        + 1;
    base.checked_add(validate_custom_fields(&body.custom_fields)?)
        .ok_or(CodecError::TooLarge)
}

fn write_passkey(body: &PasskeyBody, buf: &mut [u8], pos: &mut usize) -> Result<(), CodecError> {
    write_u16_bytes(buf, pos, body.rp_id.as_bytes())?;
    write_u16_bytes(buf, pos, body.rp_name.as_bytes())?;
    write_u16_bytes(buf, pos, body.user_name.as_bytes())?;
    write_u8_bytes(buf, pos, body.user_handle.expose())?;
    write_u16_bytes(buf, pos, body.credential_id.expose())?;
    write_u8(buf, pos, body.alg as u8)?;
    write_u16_bytes(buf, pos, body.private_key.expose())?;
    write_u16_bytes(buf, pos, &body.public_key)?;
    write_slice(buf, pos, &body.sign_count.to_le_bytes())?;
    write_u8(buf, pos, u8::from(body.backup_eligible))?;
    write_u8(buf, pos, u8::from(body.backup_state))?;
    write_custom_fields(buf, pos, &body.custom_fields)
}

fn decode_passkey(r: &mut Reader<'_>) -> Result<PasskeyBody, CodecError> {
    let rp_id = r.read_u16_secret_text(1, 253)?;
    let rp_name = r.read_u16_secret_text(0, 128)?;
    let user_name = r.read_u16_secret_text(0, 256)?;
    let uh_len = usize::from(r.read_u8()?);
    if uh_len == 0 || uh_len > 64 {
        return Err(CodecError::Refused);
    }
    let user_handle = SecretBytes::from_slice(r.take(uh_len)?);
    let cred_len = usize::from(r.read_u16()?);
    if cred_len == 0 || cred_len > 1024 {
        return Err(CodecError::Refused);
    }
    let credential_id = SecretBytes::from_slice(r.take(cred_len)?);
    let alg = PasskeyAlg::from_byte(r.read_u8()?).ok_or(CodecError::Refused)?;
    let priv_len = usize::from(r.read_u16()?);
    if priv_len != 32 {
        return Err(CodecError::Refused);
    }
    let private_key = KeyBytes::from_slice(r.take(32)?).ok_or(CodecError::Refused)?;
    let pub_len = usize::from(r.read_u16()?);
    if pub_len == 0 || pub_len > 512 {
        return Err(CodecError::Refused);
    }
    let public_key = r.take(pub_len)?.to_vec();
    let sign_count = r.read_u32()?;
    let backup_eligible = match r.read_u8()? {
        0 => false,
        1 => true,
        _ => return Err(CodecError::Refused),
    };
    let backup_state = match r.read_u8()? {
        0 => false,
        1 => true,
        _ => return Err(CodecError::Refused),
    };
    let custom_fields = decode_custom_fields(r)?;
    let body = PasskeyBody {
        rp_id,
        rp_name,
        user_name,
        user_handle,
        credential_id,
        alg,
        private_key,
        public_key,
        sign_count,
        backup_eligible,
        backup_state,
        custom_fields,
    };
    validate_passkey_body(&body)?;
    Ok(body)
}

fn validate_attachment_filename(name: &str) -> Result<(), CodecError> {
    if name.is_empty()
        || name.len() > 256
        || name == "."
        || name == ".."
        || name
            .bytes()
            .any(|b| b < 0x20 || b == 0x7F || matches!(b, b'/' | b'\\' | b':'))
        || name.chars().any(char::is_control)
    {
        return Err(CodecError::Refused);
    }
    Ok(())
}

fn validate_attachment_meta(body: &AttachmentMetaBody) -> Result<(), CodecError> {
    validate_attachment_filename(body.filename.as_str())?;
    if body.content_type.is_empty()
        || body.content_type.len() > 128
        || body.content_type.bytes().any(|b| b < 0x20 || b == 0x7F)
        || body.content_type.chars().any(char::is_control)
        || body.byte_len > MAX_ATTACHMENT_BYTES
    {
        return Err(CodecError::Refused);
    }
    Ok(())
}

fn measure_attachment_meta(body: &AttachmentMetaBody) -> Result<usize, CodecError> {
    validate_attachment_meta(body)?;
    Ok(2 + body.filename.len() + 1 + body.content_type.len() + 8 + 32)
}

fn write_attachment_meta(
    body: &AttachmentMetaBody,
    buf: &mut [u8],
    pos: &mut usize,
) -> Result<(), CodecError> {
    write_u16_bytes(buf, pos, body.filename.as_bytes())?;
    write_u8_bytes(buf, pos, body.content_type.as_bytes())?;
    write_slice(buf, pos, &body.byte_len.to_le_bytes())?;
    write_slice(buf, pos, &body.sha256)
}

fn decode_attachment_meta(r: &mut Reader<'_>) -> Result<AttachmentMetaBody, CodecError> {
    let filename = r.read_u16_secret_text(1, 256)?;
    let content_type = r.read_u8_str(1, 128)?;
    let len_bytes = r.take(8)?;
    let byte_len = u64::from_le_bytes(len_bytes.try_into().map_err(|_| CodecError::Truncated)?);
    let sha256: [u8; 32] = r.take(32)?.try_into().map_err(|_| CodecError::Truncated)?;
    let body = AttachmentMetaBody {
        filename,
        content_type,
        byte_len,
        sha256,
    };
    validate_attachment_meta(&body)?;
    Ok(body)
}

fn validate_hotp_config(hotp: &HotpConfig) -> Result<usize, CodecError> {
    if !matches!(hotp.digits, 6 | 8) || hotp.secret.is_empty() || hotp.secret.len() > 128 {
        return Err(CodecError::Refused);
    }
    Ok(1 + 1 + 8 + 2 + hotp.secret.len())
}

fn validate_extended_combination(
    inner: &Payload,
    custom_fields: &[CustomField],
    hotp: Option<&HotpConfig>,
) -> Result<(), CodecError> {
    match inner {
        Payload::Secret(_) | Payload::Certificate(_) | Payload::Key(_) => {
            if custom_fields.is_empty()
                || custom_fields.len() > MAX_COLLECTION_ITEMS
                || hotp.is_some()
            {
                return Err(CodecError::Refused);
            }
            Ok(())
        }
        Payload::Login(_) => {
            if !custom_fields.is_empty() || hotp.is_none() {
                return Err(CodecError::Refused);
            }
            Ok(())
        }
        Payload::Note(_)
        | Payload::Passkey(_)
        | Payload::SecretMetadata(_)
        | Payload::FolderLabel(_)
        | Payload::WrappedDek(_)
        | Payload::PrincipalKeyBackup(_)
        | Payload::WrappedLocalMk(_)
        | Payload::AttachmentMeta(_)
        | Payload::Extended { .. } => Err(CodecError::Refused),
    }
}

fn measure_extended(
    inner: &Payload,
    custom_fields: &[CustomField],
    hotp: Option<&HotpConfig>,
    urls: &[SecretText],
    notes: &SecretBytes,
) -> Result<usize, CodecError> {
    if urls.is_empty() && notes.is_empty() {
        validate_extended_combination(inner, custom_fields, hotp)?;
        let inner_body_len = match inner {
            Payload::Secret(b) => measure_secret(b)?,
            Payload::Certificate(b) => measure_certificate(b)?,
            Payload::Key(b) => measure_key(b)?,
            Payload::Login(b) => measure_login(b)?,
            _ => return Err(CodecError::Refused),
        };
        let cf_len = validate_custom_fields(custom_fields)?;
        let hotp_len = match hotp {
            Some(h) => 1 + validate_hotp_config(h)?,
            None => 1,
        };
        return inner_body_len
            .checked_add(cf_len)
            .and_then(|n| n.checked_add(hotp_len))
            .ok_or(CodecError::TooLarge);
    }

    let Payload::Secret(secret_body) = inner else {
        return Err(CodecError::Refused);
    };
    if hotp.is_some()
        || urls.len() > MAX_COLLECTION_ITEMS
        || std::str::from_utf8(notes.expose()).is_err()
        || notes.len() > MAX_PAYLOAD_BYTES
    {
        return Err(CodecError::Refused);
    }
    let inner_body_len = measure_secret(secret_body)?;
    let cf_len = validate_custom_fields(custom_fields)?;
    let mut url_bytes = 1usize;
    for u in urls {
        if u.is_empty() || u.len() > 2048 || u.as_bytes().contains(&0) {
            return Err(CodecError::Refused);
        }
        url_bytes = url_bytes
            .checked_add(2 + u.len())
            .ok_or(CodecError::TooLarge)?;
    }
    inner_body_len
        .checked_add(cf_len)
        .and_then(|n| n.checked_add(url_bytes))
        .and_then(|n| n.checked_add(4 + notes.len()))
        .ok_or(CodecError::TooLarge)
}

fn decode_extended(r: &mut Reader<'_>) -> Result<Payload, CodecError> {
    let inner_tag = r.read_u8()?;
    let inner = match inner_tag {
        profile_tag::SECRET => Payload::Secret(decode_secret(r)?),
        profile_tag::LOGIN => Payload::Login(decode_login(r)?),
        profile_tag::CERTIFICATE => Payload::Certificate(decode_certificate(r)?),
        profile_tag::KEY => Payload::Key(decode_key(r)?),
        profile_tag::NOTE
        | profile_tag::PASSKEY
        | profile_tag::SECRET_METADATA
        | profile_tag::FOLDER_LABEL
        | profile_tag::WRAPPED_DEK
        | profile_tag::PRINCIPAL_KEY_BACKUP
        | profile_tag::WRAPPED_LOCAL_MK
        | profile_tag::ATTACHMENT_META => return Err(CodecError::Refused),
        _ => return Err(CodecError::UnsupportedVersionOrTag),
    };
    let custom_fields = decode_custom_fields(r)?;
    let hotp = match r.read_u8()? {
        0 => None,
        1 => {
            let alg = TotpAlg::from_byte(r.read_u8()?).ok_or(CodecError::Refused)?;
            let digits = r.read_u8()?;
            let counter_bytes: [u8; 8] =
                r.take(8)?.try_into().map_err(|_| CodecError::Truncated)?;
            let counter = u64::from_le_bytes(counter_bytes);
            let secret = r.read_u16_secret(1, 128)?;
            let cfg = HotpConfig {
                alg,
                digits,
                counter,
                secret,
            };
            validate_hotp_config(&cfg)?;
            Some(cfg)
        }
        _ => return Err(CodecError::Refused),
    };
    validate_extended_combination(&inner, &custom_fields, hotp.as_ref())?;
    Ok(Payload::Extended {
        inner: Box::new(inner),
        custom_fields,
        hotp,
        urls: Vec::new(),
        notes: SecretBytes::new(Vec::new()),
    })
}

fn decode_v3(r: &mut Reader<'_>) -> Result<Payload, CodecError> {
    let inner_tag = r.read_u8()?;
    let secret = match inner_tag {
        profile_tag::SECRET => decode_secret(r)?,
        profile_tag::LOGIN
        | profile_tag::CERTIFICATE
        | profile_tag::KEY
        | profile_tag::NOTE
        | profile_tag::PASSKEY
        | profile_tag::SECRET_METADATA
        | profile_tag::FOLDER_LABEL
        | profile_tag::WRAPPED_DEK
        | profile_tag::PRINCIPAL_KEY_BACKUP
        | profile_tag::WRAPPED_LOCAL_MK
        | profile_tag::ATTACHMENT_META => return Err(CodecError::Refused),
        _ => return Err(CodecError::UnsupportedVersionOrTag),
    };
    let custom_fields = decode_custom_fields(r)?;
    let url_count = usize::from(r.read_u8()?);
    if url_count > MAX_COLLECTION_ITEMS {
        return Err(CodecError::TooLarge);
    }
    let mut urls = Vec::with_capacity(url_count);
    for _ in 0..url_count {
        let u = r.read_u16_secret_text(1, 2048)?;
        if u.as_bytes().contains(&0) {
            return Err(CodecError::Refused);
        }
        urls.push(u);
    }
    let notes = r.read_u32_secret(0, MAX_PAYLOAD_BYTES)?;
    if std::str::from_utf8(notes.expose()).is_err() {
        return Err(CodecError::Refused);
    }
    if urls.is_empty() && notes.is_empty() {
        return Err(CodecError::Refused);
    }
    Ok(Payload::Extended {
        inner: Box::new(Payload::Secret(secret)),
        custom_fields,
        hotp: None,
        urls,
        notes,
    })
}
