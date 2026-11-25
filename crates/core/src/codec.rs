//! Versioned, length-prefixed binary payload codec (`0x01`..=`0x05`, `0x10`..=`0x14`).
//!
//! All integers are unsigned little-endian. Encoders compute exact output size up front and
//! allocate a single pre-sized [`Zeroizing<Vec<u8>>`] buffer without `Vec` reallocations.
//! JSON and `serde` are strictly excluded from the binary payload format.

use std::collections::HashSet;
use std::fmt;

use zeroize::Zeroizing;

use crate::secret::{KeyBytes, SecretBytes};
use crate::types::{CertEncoding, Id, KeyUsage, KeyVisibility, VaultItemKind};
use crate::uri::VaultPath;

/// Binary codec format version.
pub const CODEC_VERSION: u8 = 1;
/// Hard 64 KiB plaintext ceiling across all payload profiles.
pub const MAX_PAYLOAD_BYTES: usize = 65_536;
/// Maximum number of KV fields, URLs, recovery codes, custom fields, or tags per body.
pub const MAX_COLLECTION_ITEMS: usize = 32;
/// Maximum byte length of any field name.
pub const MAX_FIELD_NAME_BYTES: usize = 128;
/// Maximum combined byte length of RSA private components (`e_be`, `p_be`, `q_be`).
pub const MAX_RSA_PRIVATE_BYTES: usize = 8192;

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
    /// `ItemMetadataBody` (`0x10`).
    pub const ITEM_METADATA: u8 = 0x10;
    /// `FolderLabelBody` (`0x11`).
    pub const FOLDER_LABEL: u8 = 0x11;
    /// `WrappedDekBody` (`0x12`).
    pub const WRAPPED_DEK: u8 = 0x12;
    /// `PrincipalKeyBackupBody` (`0x13`).
    pub const PRINCIPAL_KEY_BACKUP: u8 = 0x13;
    /// `WrappedLocalMkBody` (`0x14`).
    pub const WRAPPED_LOCAL_MK: u8 = 0x14;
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
    /// Decoded `profile_tag` does not match the expected [`VaultItemKind`].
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
            Self::KindMismatch => f.write_str("payload profile tag does not match item kind"),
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
            .field("name", &self.name)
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
                .debug_tuple("SecretBody::KvFields")
                .field(&fields.len())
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
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("value", &"[redacted]")
            .finish()
    }
}

/// Login credential payload (`profile_tag = 0x02`).
pub struct LoginBody {
    /// UTF-8 username (`0..=1024` bytes).
    pub username: SecretBytes,
    /// Password bytes (`0..=16384` bytes).
    pub password: SecretBytes,
    /// Optional TOTP configuration.
    pub totp: Option<TotpConfig>,
    /// Associated URLs (`0..=32`, each `1..=2048` UTF-8 bytes).
    pub urls: Vec<String>,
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
}

impl fmt::Debug for KeyBodyFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GenericRaw(_) => f.write_str("KeyBodyFormat::GenericRaw([redacted])"),
            Self::SshParsed {
                alg,
                pub_blob,
                comment,
                private,
            } => f
                .debug_struct("KeyBodyFormat::SshParsed")
                .field("alg", alg)
                .field("pub_blob_len", &pub_blob.len())
                .field("comment", comment)
                .field("has_private", &private.is_some())
                .finish(),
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
    /// Tags (`0..=32`, each `1..=64` UTF-8 bytes).
    pub tags: Vec<String>,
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

/// Encrypted item metadata payload (`profile_tag = 0x10`), stored in `vault_item.metadata_cipher`.
pub struct ItemMetadataBody {
    /// Mirrors `vault_item.path`; verified on open.
    pub path: VaultPath,
    /// Mirrors `vault_item.folder_id`; verified on open.
    pub folder_id: Option<Id>,
    /// Encrypted title (`0..=256` UTF-8 bytes).
    pub title: String,
    /// Tags (`0..=32`, each `1..=64` UTF-8 bytes).
    pub tags: Vec<String>,
    /// Summary (`0..=1024` UTF-8 bytes).
    pub summary: String,
}

impl fmt::Debug for ItemMetadataBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemMetadataBody")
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
    /// Folder display name (`1..=128` UTF-8 bytes).
    pub name: String,
    /// Optional icon identifier (`0..=64` UTF-8 bytes).
    pub icon: String,
    /// Optional notes (`0..=512` UTF-8 bytes).
    pub notes: String,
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
    /// `0x10` item metadata body.
    ItemMetadata(ItemMetadataBody),
    /// `0x11` folder label body.
    FolderLabel(FolderLabelBody),
    /// `0x12` wrapped DEK body.
    WrappedDek(WrappedDekBody),
    /// `0x13` principal key backup body.
    PrincipalKeyBackup(PrincipalKeyBackupBody),
    /// `0x14` wrapped local MK body.
    WrappedLocalMk(WrappedLocalMkBody),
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
            Self::ItemMetadata(_) => profile_tag::ITEM_METADATA,
            Self::FolderLabel(_) => profile_tag::FOLDER_LABEL,
            Self::WrappedDek(_) => profile_tag::WRAPPED_DEK,
            Self::PrincipalKeyBackup(_) => profile_tag::PRINCIPAL_KEY_BACKUP,
            Self::WrappedLocalMk(_) => profile_tag::WRAPPED_LOCAL_MK,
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
            Self::ItemMetadata(b) => f.debug_tuple("Payload::ItemMetadata").field(b).finish(),
            Self::FolderLabel(b) => f.debug_tuple("Payload::FolderLabel").field(b).finish(),
            Self::WrappedDek(b) => f.debug_tuple("Payload::WrappedDek").field(b).finish(),
            Self::PrincipalKeyBackup(b) => f
                .debug_tuple("Payload::PrincipalKeyBackup")
                .field(b)
                .finish(),
            Self::WrappedLocalMk(b) => f.debug_tuple("Payload::WrappedLocalMk").field(b).finish(),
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
    /// names, private keys inside `CertificateBody`, `generic_raw` on SSH keys, and non-canonical
    /// RSA private parameters.
    ///
    /// # Errors
    /// Returns [`CodecError`] on any structural or validation failure.
    pub fn decode(bytes: &[u8]) -> Result<Payload, CodecError> {
        if bytes.len() > MAX_PAYLOAD_BYTES {
            return Err(CodecError::TooLarge);
        }
        let mut r = Reader::new(bytes);
        let ver = r.read_u8()?;
        if ver != CODEC_VERSION {
            return Err(CodecError::UnsupportedVersionOrTag);
        }
        let tag = r.read_u8()?;
        let payload = match tag {
            profile_tag::SECRET => Payload::Secret(decode_secret(&mut r)?),
            profile_tag::LOGIN => Payload::Login(decode_login(&mut r)?),
            profile_tag::CERTIFICATE => Payload::Certificate(decode_certificate(&mut r)?),
            profile_tag::KEY => Payload::Key(decode_key(&mut r)?),
            profile_tag::NOTE => Payload::Note(decode_note(&mut r)?),
            profile_tag::ITEM_METADATA => Payload::ItemMetadata(decode_item_metadata(&mut r)?),
            profile_tag::FOLDER_LABEL => Payload::FolderLabel(decode_folder_label(&mut r)?),
            profile_tag::WRAPPED_DEK => Payload::WrappedDek(decode_wrapped_dek(&mut r)?),
            profile_tag::PRINCIPAL_KEY_BACKUP => {
                Payload::PrincipalKeyBackup(decode_principal_key_backup(&mut r)?)
            }
            profile_tag::WRAPPED_LOCAL_MK => {
                Payload::WrappedLocalMk(decode_wrapped_local_mk(&mut r)?)
            }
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
    pub fn decode_for_item_kind(
        bytes: &[u8],
        expected_kind: VaultItemKind,
    ) -> Result<Payload, CodecError> {
        let payload = Self::decode(bytes)?;
        if payload.profile_tag() != expected_kind.profile_tag() {
            return Err(CodecError::KindMismatch);
        }
        Ok(payload)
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
    const MARKERS: [&[u8]; 3] = [b"PRIVATE KEY", b"openssh-key-v1", b"OPENSSH PRIVATE KEY"];
    MARKERS
        .iter()
        .any(|marker| bytes.windows(marker.len()).any(|w| w == *marker))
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
        CertEncoding::OpensshCert => {
            if let Ok(text) = std::str::from_utf8(bytes) {
                let first_tok = text.trim().split_ascii_whitespace().next().unwrap_or("");
                if first_tok.ends_with("-cert-v01@openssh.com") {
                    return Ok(());
                }
            }
            // Also accept binary SSH certificate wire format: u32_be(len) || "*-cert-v01@openssh.com"
            if bytes.len() >= 4 {
                let type_len =
                    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
                if type_len > 0
                    && type_len <= 128
                    && bytes.len() >= 4 + type_len
                    && let Ok(key_type) = std::str::from_utf8(&bytes[4..4 + type_len])
                    && key_type.ends_with("-cert-v01@openssh.com")
                {
                    return Ok(());
                }
            }
            Err(CodecError::Refused)
        }
    }
}

fn validate_and_measure(payload: &Payload) -> Result<usize, CodecError> {
    let body_len = match payload {
        Payload::Secret(body) => measure_secret(body)?,
        Payload::Login(body) => measure_login(body)?,
        Payload::Certificate(body) => measure_certificate(body)?,
        Payload::Key(body) => measure_key(body)?,
        Payload::Note(body) => measure_note(body)?,
        Payload::ItemMetadata(body) => measure_item_metadata(body)?,
        Payload::FolderLabel(body) => measure_folder_label(body)?,
        Payload::WrappedDek(_) | Payload::WrappedLocalMk(_) => 32,
        Payload::PrincipalKeyBackup(_) => 64,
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
        if u.is_empty() || u.len() > 2048 || u.bytes().any(|b| b == 0) {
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
                || pub_blob.is_empty()
                || pub_blob.len() > 4096
                || comment.len() > 256
                || comment.bytes().any(|b| b == 0)
            {
                return Err(CodecError::Refused);
            }
            len += 1 + 2 + pub_blob.len() + 2 + comment.len();
            match (body.visibility, private) {
                (KeyVisibility::Public, None) => Ok(len),
                (KeyVisibility::Private, Some(priv_key)) => match (alg, priv_key) {
                    (SshKeyAlg::Ed25519, SshPrivateKey::Ed25519 { .. })
                    | (SshKeyAlg::EcdsaNistP256, SshPrivateKey::EcdsaNistP256 { .. }) => {
                        Ok(len + 2 + 32)
                    }
                    (SshKeyAlg::Rsa, SshPrivateKey::Rsa { e_be, p_be, q_be }) => {
                        validate_rsa_component(e_be.expose(), true)?;
                        if e_be.len() == 1 && e_be.expose()[0] < 3 {
                            return Err(CodecError::Refused);
                        }
                        validate_rsa_component(p_be.expose(), true)?;
                        validate_rsa_component(q_be.expose(), true)?;
                        let priv_total = e_be.len() + p_be.len() + q_be.len();
                        if priv_total > MAX_RSA_PRIVATE_BYTES {
                            return Err(CodecError::TooLarge);
                        }
                        len.checked_add(2 + e_be.len() + 2 + p_be.len() + 2 + q_be.len())
                            .ok_or(CodecError::TooLarge)
                    }
                    _ => Err(CodecError::Refused),
                },
                _ => Err(CodecError::Refused),
            }
        }
    }
}

fn measure_note(body: &NoteBody) -> Result<usize, CodecError> {
    if std::str::from_utf8(body.body.expose()).is_err() || body.tags.len() > MAX_COLLECTION_ITEMS {
        return Err(CodecError::Refused);
    }
    let mut len = 4 + body.body.len() + 1;
    for tag in &body.tags {
        validate_tag_str(tag)?;
        len = len.checked_add(1 + tag.len()).ok_or(CodecError::TooLarge)?;
    }
    len.checked_add(validate_custom_fields(&body.custom_fields)?)
        .ok_or(CodecError::TooLarge)
}

fn measure_item_metadata(body: &ItemMetadataBody) -> Result<usize, CodecError> {
    if body.title.len() > 256 || body.tags.len() > MAX_COLLECTION_ITEMS || body.summary.len() > 1024
    {
        return Err(CodecError::Refused);
    }
    let mut len = 2 + body.path.as_str().len() + 1 + usize::from(body.folder_id.is_some()) * 16;
    len += 2 + body.title.len() + 1;
    for tag in &body.tags {
        validate_tag_str(tag)?;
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
    write_u8(buf, pos, CODEC_VERSION)?;
    write_u8(buf, pos, payload.profile_tag())?;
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
        Payload::ItemMetadata(body) => {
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
    let username = r.read_u16_secret(0, 1024)?;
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
        let u = r.read_u16_str(1, 2048)?;
        if u.bytes().any(|b| b == 0) {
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
            KeyBodyFormat::SshParsed {
                alg,
                pub_blob,
                comment,
                private,
            }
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
        let tag = r.read_u8_str(1, 64)?;
        validate_tag_str(&tag)?;
        tags.push(tag);
    }
    let custom_fields = decode_custom_fields(r)?;
    Ok(NoteBody {
        body,
        tags,
        custom_fields,
    })
}

fn decode_item_metadata(r: &mut Reader<'_>) -> Result<ItemMetadataBody, CodecError> {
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
    let title = r.read_u16_str(0, 256)?;
    let tag_count = usize::from(r.read_u8()?);
    if tag_count > MAX_COLLECTION_ITEMS {
        return Err(CodecError::TooLarge);
    }
    let mut tags = Vec::with_capacity(tag_count);
    for _ in 0..tag_count {
        let tag = r.read_u8_str(1, 64)?;
        validate_tag_str(&tag)?;
        tags.push(tag);
    }
    let summary = r.read_u16_str(0, 1024)?;
    Ok(ItemMetadataBody {
        path,
        folder_id,
        title,
        tags,
        summary,
    })
}

fn decode_folder_label(r: &mut Reader<'_>) -> Result<FolderLabelBody, CodecError> {
    let name = r.read_u16_str(1, 128)?;
    let icon = r.read_u8_str(0, 64)?;
    let notes = r.read_u16_str(0, 512)?;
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
