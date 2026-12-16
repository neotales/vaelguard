//! `VGA2` binary portable vault archive format and `neotales-age` encrypted import/export.
//!
//! `VGA2` is a clean-slate Mark 2 format: the magic header is `"VGA2"` and
//! pre-Mark-2 `VGA1` archives fail closed with [`ClientError::Decode`] instead
//! of being misparsed. Supports:
//! - Native `age` X25519 recipients/identities (`age1...` / `AGE-SECRET-KEY-1...`)
//! - SSH recipients/identities (`ssh-ed25519` / `ssh-rsa`)
//! - Scrypt passphrase encryption/decryption (work factor strictly capped `<= 20` against `DoS`)
//! - Direct streaming encryption to `0600` temp file + `fsync` + atomic rename (zero plaintext temp files)
//!
//! The archive is built from (and merged into) the singleton
//! [`LocalVaultClient`] vault.

use std::collections::HashSet;
use std::fmt;
use std::fs::OpenOptions;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};

use neotales_age::{
    AgeArmor, AgeDecryptReader, AgeEncryptWriter, AgeIdentity, AgeReadOptions, AgeRecipient,
};
use sha2::{Digest, Sha256};
use vaelguard_core::api::TemplateDto;
use vaelguard_core::{
    AttachmentKey, CertEncoding, FieldKey, FieldTypeHint, GroupPrefix, Id, KeyBody, KeyKind,
    KeyUsage, KeyVisibility, MAX_ATTACHMENT_BYTES, MAX_PAYLOAD_BYTES, PathSegment, SecretBytes,
    SecretKey, SecretText, Timestamp, VaultIconKind, VaultKind, VaultSlug, Vgpm2Codec,
    Vgpm2Payload, floor_micros, timestamp_to_unix_micros, validate_and_normalize_icon,
    validate_display_name, validate_domain_name, validate_icon_id, vgpm2_tag,
};
use zeroize::Zeroizing;

#[cfg(unix)]
use crate::config::current_uid;
use crate::config::validate_config_path;
use crate::error::ClientError;
use crate::local::LocalVaultClient;
use crate::merge::{MergeReport, MergeStrategy, merge_vga2_archive};

/// 4-byte `VGA2` binary archive magic header (clean-slate Mark 2 magic).
pub const VGA2_MAGIC: [u8; 4] = *b"VGA2";
/// Supported `VGA2` binary archive format version (`2`).
pub const VGA2_VERSION: u8 = 2;
/// Maximum uncompressed `VGA2` archive byte length (`64 MiB`).
pub const MAX_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum number of items permitted in a `VGA2` archive (`10_000`).
pub const MAX_ARCHIVE_ITEMS: usize = 10_000;
/// Maximum single `VGA2` record body length (`17 MiB`).
pub const MAX_ARCHIVE_RECORD_BYTES: usize = 17 * 1024 * 1024;
/// Maximum accepted scrypt work factor (`log2(N) = 20`, 1 GiB RAM anti-DoS cap).
pub const MAX_SCRYPT_WORK_FACTOR: u8 = 20;
/// Maximum SSH identity file size read into memory (`64 KiB`).
const MAX_SSH_IDENTITY_FILE_BYTES: usize = 64 * 1024;
/// Maximum number of icon records in one archive.
const MAX_ARCHIVE_ICONS: usize = 512;
/// Maximum template JSON bytes in one record.
const MAX_TEMPLATE_JSON_BYTES: usize = 4 * 1024 * 1024;

const REC_VAULT_HEADER: u8 = 0x01;
const REC_ICON: u8 = 0x02;
const REC_GROUP: u8 = 0x03;
const REC_SECRET: u8 = 0x04;
const REC_ATTACHMENT: u8 = 0x05;
const REC_CERT: u8 = 0x06;
const REC_KEY: u8 = 0x07;
const REC_TEMPLATE: u8 = 0x08;
const REC_END_OF_ARCHIVE: u8 = 0xFF;

/// Export encryption target for [`export_vault_age`] / [`encrypt_age_bytes`].
#[derive(Clone)]
pub enum AgeExportTarget {
    /// One or more native `age1...` X25519 recipients.
    X25519Recipients(Vec<String>),
    /// One or more SSH public keys (`ssh-ed25519 ...` or `ssh-rsa ...`).
    SshRecipients(Vec<String>),
    /// Passphrase encrypted via `age::scrypt` (`log_n <= 20`).
    Passphrase(SecretText),
}

impl fmt::Debug for AgeExportTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::X25519Recipients(r) => f
                .debug_tuple("AgeExportTarget::X25519Recipients")
                .field(&r.len())
                .finish(),
            Self::SshRecipients(r) => f
                .debug_tuple("AgeExportTarget::SshRecipients")
                .field(&r.len())
                .finish(),
            Self::Passphrase(_) => f.write_str("AgeExportTarget::Passphrase([redacted])"),
        }
    }
}

/// Decryption identity for [`import_vault_age`] / [`decrypt_age_bytes`].
#[derive(Clone)]
pub enum AgeImportIdentity {
    /// Native `AGE-SECRET-KEY-1...` X25519 secret key.
    X25519Identity(SecretText),
    /// Filesystem path to an OpenSSH private key (`O_NOFOLLOW | O_NONBLOCK`, `<= 64 KiB` into `Zeroizing`).
    SshIdentityFile(PathBuf),
    /// In-memory OpenSSH private key PEM text.
    SshIdentityText(SecretText),
    /// Scrypt passphrase (`max_work_factor(20)` anti-DoS cap).
    Passphrase(SecretText),
}

impl fmt::Debug for AgeImportIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::X25519Identity(_) => f.write_str("AgeImportIdentity::X25519Identity([redacted])"),
            Self::SshIdentityFile(_) => {
                f.write_str("AgeImportIdentity::SshIdentityFile([redacted])")
            }
            Self::SshIdentityText(_) => {
                f.write_str("AgeImportIdentity::SshIdentityText([redacted])")
            }
            Self::Passphrase(_) => f.write_str("AgeImportIdentity::Passphrase([redacted])"),
        }
    }
}

/// `0x01` vault header record inside a `VGA2` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vga2VaultHeader {
    /// Validated vault slug.
    pub slug: VaultSlug,
    /// Vault display name.
    pub name: String,
    /// Vault classification.
    pub kind: VaultKind,
    /// Optional vault description.
    pub description: Option<String>,
}

/// `0x02` icon record inside a `VGA2` archive.
#[derive(Clone, PartialEq, Eq)]
pub struct Vga2IconRecord {
    /// Built-in slug or `UUIDv7` string.
    pub id: String,
    /// Built-in or custom PNG.
    pub kind: VaultIconKind,
    /// Validated canonical PNG bytes (`None` for built-in).
    pub png_bytes: Option<Vec<u8>>,
    /// Creation timestamp.
    pub created_at: Timestamp,
}

impl fmt::Debug for Vga2IconRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vga2IconRecord")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("png_bytes_len", &self.png_bytes.as_ref().map(Vec::len))
            .finish_non_exhaustive()
    }
}

/// `0x03` group record inside a `VGA2` archive.
///
/// Group names and slugs are plaintext metadata in Mark 2 (never sealed), so
/// this record carries no secret material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vga2GroupRecord {
    /// Source group ID.
    pub id: Id,
    /// Optional parent group ID.
    pub parent_id: Option<Id>,
    /// Optional icon ID.
    pub icon_id: Option<String>,
    /// Human display label.
    pub name: String,
    /// Validated path segment.
    pub slug: String,
    /// Canonical joined group prefix.
    pub full_prefix: String,
    /// Sibling ordering position.
    pub sort_order: i64,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Optimistic concurrency version at export time.
    pub row_version: u64,
}

/// Exported strict `key=value` tag pair inside a [`Vga2SecretRecord`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vga2Tag {
    /// Tag key (`[a-z0-9][a-z0-9._-]{0,63}`).
    pub key: String,
    /// Tag value (`1..=128` NFC bytes).
    pub value: String,
}

impl Vga2Tag {
    /// Tag key.
    #[must_use]
    pub fn tag_key(&self) -> &str {
        &self.key
    }

    /// Tag value.
    #[must_use]
    pub fn tag_value(&self) -> &str {
        &self.value
    }

    /// Convert into the wire [`vaelguard_core::api::SecretTagDto`].
    #[must_use]
    pub fn to_dto(&self) -> vaelguard_core::api::SecretTagDto {
        vaelguard_core::api::SecretTagDto {
            key: self.key.clone(),
            value: self.value.clone(),
        }
    }
}

/// Exported custom-field record inside a [`Vga2SecretRecord`] (value held zeroized).
#[derive(Clone, PartialEq, Eq)]
pub struct Vga2FieldRecord {
    /// Immutable field identifier.
    pub field_id: Id,
    /// Immutable field key (`[a-z][a-z0-9_]{0,63}`).
    pub name: String,
    /// Optional display label.
    pub label: Option<String>,
    /// Value type hint.
    pub type_hint: FieldTypeHint,
    /// Whether the field is stored sealed in the vault.
    pub encrypted: bool,
    /// Ordering position.
    pub sort_order: i64,
    /// Decrypted field value (zeroized on drop).
    pub value: SecretText,
}

impl fmt::Debug for Vga2FieldRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vga2FieldRecord")
            .field("field_id", &self.field_id)
            .field("name", &self.name)
            .field("label", &self.label)
            .field("type_hint", &self.type_hint)
            .field("encrypted", &self.encrypted)
            .field("sort_order", &self.sort_order)
            .field("value", &"[redacted]")
            .finish()
    }
}

/// `0x04` secret record inside a `VGA2` archive (value/notes/fields zeroized).
pub struct Vga2SecretRecord {
    /// Source secret ID.
    pub id: Id,
    /// Optional source group ID.
    pub group_id: Option<Id>,
    /// Full canonical secret key (`group_prefix/leaf_key` or the leaf at root).
    pub key: SecretKey,
    /// Template identifier (`login`, `ssh`, ..., or `custom_<32 lowercase hex>`).
    pub secret_type: String,
    /// Pinned template revision.
    pub template_revision: i64,
    /// Plaintext URL, when set.
    pub url: Option<String>,
    /// Plaintext username, when set.
    pub username: Option<String>,
    /// Optional icon ID.
    pub icon_id: Option<String>,
    /// Sibling ordering position.
    pub sort_order: i64,
    /// Whether the secret is administratively disabled.
    pub disabled: bool,
    /// Optional expiry timestamp.
    pub expires_at: Option<Timestamp>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp (used by `PreferNewer` merges).
    pub updated_at: Timestamp,
    /// Optimistic concurrency version at export time.
    pub row_version: u64,
    /// Primary plaintext value bytes (zeroizing).
    pub value: SecretBytes,
    /// Plaintext notes, when present (zeroizing).
    pub notes: Option<SecretText>,
    /// Custom fields with decrypted values (zeroizing).
    pub fields: Vec<Vga2FieldRecord>,
    /// Strict `key=value` tags.
    pub tags: Vec<Vga2Tag>,
}

impl fmt::Debug for Vga2SecretRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vga2SecretRecord")
            .field("id", &self.id)
            .field("group_id", &self.group_id)
            .field("key", &self.key)
            .field("secret_type", &self.secret_type)
            .field("icon_id", &self.icon_id)
            .field("updated_at", &self.updated_at)
            .field("disabled", &self.disabled)
            .field("value", &"[redacted]")
            .field("has_notes", &self.notes.is_some())
            .field("field_count", &self.fields.len())
            .field("tag_count", &self.tags.len())
            .finish_non_exhaustive()
    }
}

/// `0x05` attachment record inside a `VGA2` archive (data held zeroized).
pub struct Vga2AttachmentRecord {
    /// Source attachment ID.
    pub id: Id,
    /// Owning source secret ID.
    pub secret_id: Id,
    /// Stable selector name (`#attachment:<name>`).
    pub name: String,
    /// Optional sanitized download basename.
    pub filename: Option<String>,
    /// Advisory media type.
    pub media_type: Option<String>,
    /// Ordering position.
    pub sort_order: i64,
    /// Plaintext SHA-256 digest (verified against `data` on decode).
    pub sha256: [u8; 32],
    /// Plaintext attachment bytes (`<= 16 MiB`, zeroizing).
    pub data: SecretBytes,
}

impl fmt::Debug for Vga2AttachmentRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vga2AttachmentRecord")
            .field("id", &self.id)
            .field("secret_id", &self.secret_id)
            .field("name", &self.name)
            .field("sort_order", &self.sort_order)
            .field("data_len", &self.data.len())
            .finish_non_exhaustive()
    }
}

/// `0x06` standalone certificate record inside a `VGA2` archive (public material only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vga2CertRecord {
    /// Source cert ID.
    pub id: Id,
    /// Per-vault cert label.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Certificate encoding.
    pub encoding: CertEncoding,
    /// SHA-256 hex fingerprint.
    pub fingerprint: String,
    /// Certificate subject.
    pub subject: String,
    /// Certificate issuer.
    pub issuer: String,
    /// Certificate serial.
    pub serial: String,
    /// Validity start.
    pub not_before: Timestamp,
    /// Validity end.
    pub not_after: Timestamp,
    /// Optional paired standalone key ID (source-vault identifier).
    pub key_id: Option<Id>,
    /// Whether the cert is administratively disabled.
    pub disabled: bool,
    /// Optional expiry timestamp.
    pub expires_at: Option<Timestamp>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Optimistic concurrency version at export time.
    pub row_version: u64,
    /// Public leaf certificate bytes.
    pub leaf: Vec<u8>,
    /// Public intermediate/root chain entries.
    pub chain: Vec<Vec<u8>>,
}

/// `0x07` standalone key record inside a `VGA2` archive.
///
/// `body_bytes` is the `VGPM2` tag-`5` encoded [`KeyBody`] (zeroizing); it is
/// `None` for public keys and for revoked private keys whose material can no
/// longer be revealed (the monotonic `revoked_at` is still preserved).
pub struct Vga2KeyRecord {
    /// Source key ID.
    pub id: Id,
    /// Per-vault key label.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Key usage classification.
    pub key_usage: KeyUsage,
    /// Optional concrete key algorithm kind.
    pub key_kind: Option<KeyKind>,
    /// Visibility (`public` or `private`).
    pub visibility: KeyVisibility,
    /// Algorithm label.
    pub algorithm: String,
    /// SHA-256 hex fingerprint.
    pub fingerprint: String,
    /// Optional public key blob.
    pub public_blob: Option<Vec<u8>>,
    /// Optional non-secret comment.
    pub comment: Option<String>,
    /// Whether the key is administratively disabled.
    pub disabled: bool,
    /// Monotonic revocation timestamp (`Some` means permanently revoked).
    pub revoked_at: Option<Timestamp>,
    /// Optional expiry timestamp.
    pub expires_at: Option<Timestamp>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Optimistic concurrency version at export time.
    pub row_version: u64,
    /// `VGPM2`-encoded key body (zeroizing, redacted in `Debug`).
    pub body_bytes: Option<SecretBytes>,
}

impl fmt::Debug for Vga2KeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vga2KeyRecord")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("key_usage", &self.key_usage)
            .field("visibility", &self.visibility)
            .field("algorithm", &self.algorithm)
            .field("fingerprint", &self.fingerprint)
            .field("revoked_at", &self.revoked_at)
            .field("has_body", &self.body_bytes.is_some())
            .finish_non_exhaustive()
    }
}

/// `0x08` template record inside a `VGA2` archive (wire DTO, JSON-encoded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vga2TemplateRecord {
    /// Template revision DTO (no secret material).
    pub dto: TemplateDto,
}

/// Decoded `VGA2` vault archive (redacted `Debug`).
pub struct Vga2Archive {
    /// Export timestamp.
    pub exported_at: Timestamp,
    /// Vault metadata header.
    pub vault: Vga2VaultHeader,
    /// Icons referenced by groups/secrets.
    pub icons: Vec<Vga2IconRecord>,
    /// Groups in the exported vault.
    pub groups: Vec<Vga2GroupRecord>,
    /// Secret entries in the exported vault.
    pub secrets: Vec<Vga2SecretRecord>,
    /// Attachment plaintexts (re-sealed on import).
    pub attachments: Vec<Vga2AttachmentRecord>,
    /// Standalone certificates.
    pub certs: Vec<Vga2CertRecord>,
    /// Standalone keys.
    pub keys: Vec<Vga2KeyRecord>,
    /// Secret template revisions.
    pub templates: Vec<Vga2TemplateRecord>,
}

impl fmt::Debug for Vga2Archive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vga2Archive")
            .field("exported_at", &self.exported_at)
            .field("vault", &self.vault)
            .field("icons_len", &self.icons.len())
            .field("groups_len", &self.groups.len())
            .field("secrets_len", &self.secrets.len())
            .field("attachments_len", &self.attachments.len())
            .field("certs_len", &self.certs.len())
            .field("keys_len", &self.keys.len())
            .field("templates_len", &self.templates.len())
            .finish()
    }
}

impl Vga2Archive {
    /// Total number of records across all collections (bounded by [`MAX_ARCHIVE_ITEMS`]).
    #[must_use]
    pub fn item_count(&self) -> usize {
        self.icons.len()
            + self.groups.len()
            + self.secrets.len()
            + self.attachments.len()
            + self.certs.len()
            + self.keys.len()
            + self.templates.len()
    }
}

/// Extract the singleton vault into an in-memory [`Vga2Archive`] ready for `VGA2` + `age` encoding.
///
/// # Errors
/// Returns [`ClientError`] on lock, decryption failure, or DB failure, and
/// [`ClientError::InvalidInput`] when the vault exceeds the archive bounds.
#[allow(clippy::too_many_lines)]
pub async fn build_vga2_archive_from_vault(
    client: &LocalVaultClient,
) -> Result<Vga2Archive, ClientError> {
    let vault = client.vault().await?;
    let exported_at = floor_micros(Timestamp::now_utc())?;

    let mut running_bytes: usize = 15 + 5 + 256; // header + EndOfArchive + vault header headroom
    let mut icons = Vec::new();
    for ic in client.list_icons().await? {
        let icon_bytes_len = ic.png_bytes.as_ref().map_or(0, Vec::len);
        running_bytes = running_bytes
            .checked_add(48 + ic.id.len() + icon_bytes_len)
            .filter(|&b| b <= MAX_ARCHIVE_BYTES)
            .ok_or(ClientError::InvalidInput("archive exceeds 64 MiB limit"))?;
        icons.push(Vga2IconRecord {
            id: ic.id,
            kind: ic.kind,
            png_bytes: ic.png_bytes,
            created_at: ic.created_at,
        });
    }

    let mut groups = Vec::new();
    for g in client.list_groups().await? {
        running_bytes = running_bytes
            .checked_add(96 + g.name.len() + g.full_prefix.as_str().len())
            .filter(|&b| b <= MAX_ARCHIVE_BYTES)
            .ok_or(ClientError::InvalidInput("archive exceeds 64 MiB limit"))?;
        groups.push(Vga2GroupRecord {
            id: g.id,
            parent_id: g.parent_id,
            icon_id: g.icon_id,
            name: g.name,
            slug: g.slug.as_str().to_owned(),
            full_prefix: g.full_prefix.as_str().to_owned(),
            sort_order: g.sort_order,
            created_at: g.created_at,
            updated_at: g.updated_at,
            row_version: g.row_version,
        });
    }

    let secrets_raw = client.list_secrets(false).await?;
    if secrets_raw.len() > MAX_ARCHIVE_ITEMS {
        return Err(ClientError::InvalidInput("vault exceeds max archive items"));
    }
    let prefixes = client.group_prefix_map().await?;
    let mut secrets = Vec::with_capacity(secrets_raw.len());
    let mut attachments = Vec::new();
    for secret in secrets_raw {
        let key = LocalVaultClient::secret_key_for(&secret, &prefixes)
            .ok_or(ClientError::Store(vaelguard_core::StoreError::Corrupt))?;
        let revealed = client.reveal_secret(secret.id).await?;
        let mut fields = Vec::new();
        for row in client.list_secret_fields(secret.id).await? {
            let text = client.field_text(secret.id, &row).await?;
            fields.push(Vga2FieldRecord {
                field_id: row.field_id,
                name: row.field_key.as_str().to_owned(),
                label: row.label.clone(),
                type_hint: row.type_hint,
                encrypted: row.storage == vaelguard_core::FieldStorage::Sealed,
                sort_order: row.sort_order,
                value: text,
            });
        }
        let tags = client
            .list_secret_tags(secret.id)
            .await?
            .into_iter()
            .map(|t| Vga2Tag {
                key: t.tag_key,
                value: t.tag_value,
            })
            .collect();
        for meta in client.list_secret_attachments(secret.id).await? {
            let data = client
                .reveal_secret_attachment(secret.id, meta.attachment_id)
                .await?;
            running_bytes = running_bytes
                .checked_add(128 + data.len())
                .filter(|&b| b <= MAX_ARCHIVE_BYTES)
                .ok_or(ClientError::InvalidInput("archive exceeds 64 MiB limit"))?;
            let sha256: [u8; 32] = Sha256::digest(data.expose()).into();
            attachments.push(Vga2AttachmentRecord {
                id: meta.attachment_id,
                secret_id: meta.secret_id,
                name: meta.name.as_str().to_owned(),
                filename: meta.filename,
                media_type: meta.media_type,
                sort_order: meta.sort_order,
                sha256,
                data,
            });
        }
        running_bytes = running_bytes
            .checked_add(
                128 + key.as_str().len()
                    + revealed.value.len()
                    + revealed.notes.as_ref().map_or(0, |n| n.as_bytes().len()),
            )
            .filter(|&b| b <= MAX_ARCHIVE_BYTES)
            .ok_or(ClientError::InvalidInput("archive exceeds 64 MiB limit"))?;
        secrets.push(Vga2SecretRecord {
            id: secret.id,
            group_id: secret.group_id,
            key,
            secret_type: secret.secret_type,
            template_revision: secret.template_revision,
            url: secret.url,
            username: secret.username,
            icon_id: secret.icon_id,
            sort_order: secret.sort_order,
            disabled: secret.disabled,
            expires_at: secret.expires_at,
            created_at: secret.created_at,
            updated_at: secret.updated_at,
            row_version: secret.row_version,
            value: revealed.value,
            notes: revealed.notes,
            fields,
            tags,
        });
    }

    let mut certs = Vec::new();
    for meta in client.list_certs(false).await? {
        let body = client.reveal_cert(meta.id).await?;
        running_bytes = running_bytes
            .checked_add(256 + body.leaf.len() + body.chain.iter().map(Vec::len).sum::<usize>())
            .filter(|&b| b <= MAX_ARCHIVE_BYTES)
            .ok_or(ClientError::InvalidInput("archive exceeds 64 MiB limit"))?;
        certs.push(Vga2CertRecord {
            id: meta.id,
            name: meta.name,
            description: meta.description,
            encoding: meta.encoding,
            fingerprint: meta.fingerprint,
            subject: meta.subject,
            issuer: meta.issuer,
            serial: meta.serial,
            not_before: meta.not_before,
            not_after: meta.not_after,
            key_id: meta.key_id,
            disabled: meta.disabled,
            expires_at: meta.expires_at,
            created_at: meta.created_at,
            updated_at: meta.updated_at,
            row_version: meta.row_version,
            leaf: body.leaf,
            chain: body.chain,
        });
    }

    let mut keys = Vec::new();
    for meta in client.list_keys(false).await? {
        // Revoked private keys cannot be revealed; preserve the monotonic
        // `revoked_at` with no body instead of failing the whole export.
        let body_bytes = if meta.visibility == KeyVisibility::Private && meta.revoked_at.is_none() {
            let body: KeyBody = client.reveal_key(meta.id).await?;
            Some(Vgpm2Codec::encode(&Vgpm2Payload::Key(body))?)
        } else {
            None
        };
        running_bytes = running_bytes
            .checked_add(
                256 + body_bytes.as_ref().map_or(0, SecretBytes::len)
                    + meta.public_blob.as_ref().map_or(0, Vec::len),
            )
            .filter(|&b| b <= MAX_ARCHIVE_BYTES)
            .ok_or(ClientError::InvalidInput("archive exceeds 64 MiB limit"))?;
        keys.push(Vga2KeyRecord {
            id: meta.id,
            name: meta.name,
            description: meta.description,
            key_usage: meta.key_usage,
            key_kind: meta.key_kind,
            visibility: meta.visibility,
            algorithm: meta.algorithm,
            fingerprint: meta.fingerprint,
            public_blob: meta.public_blob,
            comment: meta.comment,
            disabled: meta.disabled,
            revoked_at: meta.revoked_at,
            expires_at: meta.expires_at,
            created_at: meta.created_at,
            updated_at: meta.updated_at,
            row_version: meta.row_version,
            body_bytes,
        });
    }

    let mut templates = Vec::new();
    for manifest in client.list_templates(false).await? {
        templates.push(Vga2TemplateRecord {
            dto: TemplateDto::from_manifest(&manifest),
        });
    }

    let archive = Vga2Archive {
        exported_at,
        vault: Vga2VaultHeader {
            slug: vault.slug,
            name: vault.name,
            kind: vault.vault_kind,
            description: vault.description,
        },
        icons,
        groups,
        secrets,
        attachments,
        certs,
        keys,
        templates,
    };
    if archive.item_count() > MAX_ARCHIVE_ITEMS {
        return Err(ClientError::InvalidInput("vault exceeds max archive items"));
    }
    Ok(archive)
}

/// Encode a [`Vga2Archive`] into a single zeroizing `VGA2` binary buffer (`<= 64 MiB`).
///
/// # Errors
/// Returns [`ClientError`] on oversized archive or invalid fields.
pub fn encode_vga2_archive(archive: &Vga2Archive) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    if archive.item_count() > MAX_ARCHIVE_ITEMS {
        return Err(ClientError::InvalidInput("archive item limit exceeded"));
    }
    let exported_at_micros = timestamp_to_unix_micros(archive.exported_at)?;

    let mut records: Vec<(u8, Zeroizing<Vec<u8>>)> = Vec::new();
    let vault_rec = encode_vault_header_record(archive)?;
    records.push((REC_VAULT_HEADER, vault_rec));
    for ic in &archive.icons {
        records.push((REC_ICON, encode_icon_record(ic)?));
    }
    for g in &archive.groups {
        records.push((REC_GROUP, encode_group_record(g)?));
    }
    for s in &archive.secrets {
        records.push((REC_SECRET, encode_secret_record(s)?));
    }
    for a in &archive.attachments {
        records.push((REC_ATTACHMENT, encode_attachment_record(a)?));
    }
    for c in &archive.certs {
        records.push((REC_CERT, encode_cert_record(c)?));
    }
    for k in &archive.keys {
        records.push((REC_KEY, encode_key_record(k)?));
    }
    for t in &archive.templates {
        records.push((REC_TEMPLATE, encode_template_record(t)?));
    }

    let mut total_len: usize = 15 + 5; // header + EndOfArchive
    for (_tag, body) in &records {
        total_len = total_len
            .checked_add(5 + body.len())
            .filter(|&n| n <= MAX_ARCHIVE_BYTES)
            .ok_or(ClientError::InvalidInput("archive exceeds 64 MiB limit"))?;
    }

    let mut out = Zeroizing::new(Vec::with_capacity(total_len));
    out.extend_from_slice(&VGA2_MAGIC);
    out.push(VGA2_VERSION);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&exported_at_micros.to_le_bytes());
    for (tag, body) in &records {
        push_record_header(&mut out, *tag, body.len())?;
        out.extend_from_slice(body);
    }
    push_record_header(&mut out, REC_END_OF_ARCHIVE, 0)?;
    debug_assert_eq!(out.len(), total_len);
    Ok(out)
}

fn encode_vault_header_record(archive: &Vga2Archive) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    let mut out = Zeroizing::new(Vec::new());
    push_u16_str(&mut out, archive.vault.slug.as_str())?;
    push_u16_str(&mut out, &archive.vault.name)?;
    push_u16_str(&mut out, archive.vault.kind.as_str())?;
    push_opt_u16_str(&mut out, archive.vault.description.as_deref())?;
    Ok(out)
}

fn encode_icon_record(ic: &Vga2IconRecord) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    let mut out = Zeroizing::new(Vec::new());
    push_u16_str(&mut out, &ic.id)?;
    out.push(match ic.kind {
        VaultIconKind::BuiltIn => 0,
        VaultIconKind::CustomPng => 1,
    });
    push_u32_bytes(&mut out, ic.png_bytes.as_deref().unwrap_or(&[]))?;
    out.extend_from_slice(&timestamp_to_unix_micros(ic.created_at)?.to_le_bytes());
    Ok(out)
}

fn encode_group_record(g: &Vga2GroupRecord) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    let mut out = Zeroizing::new(Vec::new());
    out.extend_from_slice(g.id.as_bytes());
    push_opt_id(&mut out, g.parent_id);
    push_opt_u16_str(&mut out, g.icon_id.as_deref())?;
    push_u16_str(&mut out, &g.name)?;
    push_u16_str(&mut out, &g.slug)?;
    push_u16_str(&mut out, &g.full_prefix)?;
    out.extend_from_slice(&g.sort_order.to_le_bytes());
    out.extend_from_slice(&timestamp_to_unix_micros(g.created_at)?.to_le_bytes());
    out.extend_from_slice(&timestamp_to_unix_micros(g.updated_at)?.to_le_bytes());
    out.extend_from_slice(&g.row_version.to_le_bytes());
    Ok(out)
}

fn encode_secret_record(s: &Vga2SecretRecord) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    let mut out = Zeroizing::new(Vec::new());
    out.extend_from_slice(s.id.as_bytes());
    push_opt_id(&mut out, s.group_id);
    push_u16_str(&mut out, s.key.as_str())?;
    push_u16_str(&mut out, &s.secret_type)?;
    out.extend_from_slice(&s.template_revision.to_le_bytes());
    push_opt_u16_str(&mut out, s.url.as_deref())?;
    push_opt_u16_str(&mut out, s.username.as_deref())?;
    push_opt_u16_str(&mut out, s.icon_id.as_deref())?;
    out.extend_from_slice(&s.sort_order.to_le_bytes());
    out.push(u8::from(s.disabled));
    push_opt_ts(&mut out, s.expires_at)?;
    out.extend_from_slice(&timestamp_to_unix_micros(s.created_at)?.to_le_bytes());
    out.extend_from_slice(&timestamp_to_unix_micros(s.updated_at)?.to_le_bytes());
    out.extend_from_slice(&s.row_version.to_le_bytes());
    push_u32_bytes(&mut out, s.value.expose())?;
    match &s.notes {
        Some(notes) => {
            out.push(1);
            push_u32_bytes(&mut out, notes.as_bytes())?;
        }
        None => out.push(0),
    }
    let field_cnt =
        u16::try_from(s.fields.len()).map_err(|_| ClientError::InvalidInput("too many fields"))?;
    out.extend_from_slice(&field_cnt.to_le_bytes());
    for f in &s.fields {
        out.extend_from_slice(f.field_id.as_bytes());
        push_u16_str(&mut out, &f.name)?;
        push_opt_u16_str(&mut out, f.label.as_deref())?;
        push_u16_str(&mut out, f.type_hint.as_str())?;
        out.push(u8::from(f.encrypted));
        out.extend_from_slice(&f.sort_order.to_le_bytes());
        push_u32_bytes(&mut out, f.value.as_bytes())?;
    }
    let tag_cnt =
        u16::try_from(s.tags.len()).map_err(|_| ClientError::InvalidInput("too many tags"))?;
    out.extend_from_slice(&tag_cnt.to_le_bytes());
    for t in &s.tags {
        push_u16_str(&mut out, &t.key)?;
        push_u16_str(&mut out, &t.value)?;
    }
    Ok(out)
}

fn encode_attachment_record(a: &Vga2AttachmentRecord) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    let actual: [u8; 32] = Sha256::digest(a.data.expose()).into();
    if actual != a.sha256 {
        return Err(ClientError::InvalidInput("attachment sha256 mismatch"));
    }
    let mut out = Zeroizing::new(Vec::new());
    out.extend_from_slice(a.id.as_bytes());
    out.extend_from_slice(a.secret_id.as_bytes());
    push_u16_str(&mut out, &a.name)?;
    push_opt_u16_str(&mut out, a.filename.as_deref())?;
    push_opt_u16_str(&mut out, a.media_type.as_deref())?;
    out.extend_from_slice(&a.sort_order.to_le_bytes());
    out.extend_from_slice(&a.sha256);
    push_u32_bytes(&mut out, a.data.expose())?;
    Ok(out)
}

fn encode_cert_record(c: &Vga2CertRecord) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    let mut out = Zeroizing::new(Vec::new());
    out.extend_from_slice(c.id.as_bytes());
    push_u16_str(&mut out, &c.name)?;
    push_opt_u16_str(&mut out, c.description.as_deref())?;
    push_u16_str(&mut out, c.encoding.as_str())?;
    push_u16_str(&mut out, &c.fingerprint)?;
    push_u16_str(&mut out, &c.subject)?;
    push_u16_str(&mut out, &c.issuer)?;
    push_u16_str(&mut out, &c.serial)?;
    out.extend_from_slice(&timestamp_to_unix_micros(c.not_before)?.to_le_bytes());
    out.extend_from_slice(&timestamp_to_unix_micros(c.not_after)?.to_le_bytes());
    push_opt_id(&mut out, c.key_id);
    out.push(u8::from(c.disabled));
    push_opt_ts(&mut out, c.expires_at)?;
    out.extend_from_slice(&timestamp_to_unix_micros(c.created_at)?.to_le_bytes());
    out.extend_from_slice(&timestamp_to_unix_micros(c.updated_at)?.to_le_bytes());
    out.extend_from_slice(&c.row_version.to_le_bytes());
    push_u32_bytes(&mut out, &c.leaf)?;
    let chain_cnt = u16::try_from(c.chain.len())
        .map_err(|_| ClientError::InvalidInput("cert chain too long"))?;
    out.extend_from_slice(&chain_cnt.to_le_bytes());
    for entry in &c.chain {
        push_u32_bytes(&mut out, entry)?;
    }
    Ok(out)
}

fn encode_key_record(k: &Vga2KeyRecord) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    let mut out = Zeroizing::new(Vec::new());
    out.extend_from_slice(k.id.as_bytes());
    push_u16_str(&mut out, &k.name)?;
    push_opt_u16_str(&mut out, k.description.as_deref())?;
    push_u16_str(&mut out, k.key_usage.as_str())?;
    match k.key_kind {
        Some(kind) => {
            out.push(1);
            push_u16_str(&mut out, kind.as_str())?;
        }
        None => out.push(0),
    }
    out.push(match k.visibility {
        KeyVisibility::Public => 0,
        KeyVisibility::Private => 1,
    });
    push_u16_str(&mut out, &k.algorithm)?;
    push_u16_str(&mut out, &k.fingerprint)?;
    match &k.public_blob {
        Some(blob) => {
            out.push(1);
            push_u32_bytes(&mut out, blob)?;
        }
        None => out.push(0),
    }
    push_opt_u16_str(&mut out, k.comment.as_deref())?;
    out.push(u8::from(k.disabled));
    push_opt_ts(&mut out, k.revoked_at)?;
    push_opt_ts(&mut out, k.expires_at)?;
    out.extend_from_slice(&timestamp_to_unix_micros(k.created_at)?.to_le_bytes());
    out.extend_from_slice(&timestamp_to_unix_micros(k.updated_at)?.to_le_bytes());
    out.extend_from_slice(&k.row_version.to_le_bytes());
    match &k.body_bytes {
        Some(body) => {
            out.push(1);
            push_u32_bytes(&mut out, body.expose())?;
        }
        None => out.push(0),
    }
    Ok(out)
}

fn encode_template_record(t: &Vga2TemplateRecord) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    let json = serde_json::to_vec(&t.dto)
        .map_err(|_| ClientError::InvalidInput("template encoding failed"))?;
    let mut out = Zeroizing::new(Vec::new());
    push_u32_bytes(&mut out, &json)?;
    Ok(out)
}

/// Pure, bounded decoder for `VGA2` archive byte streams (`<= 64 MiB`, `<= 10_000` items).
///
/// Pre-Mark-2 `VGA1` streams fail closed: the magic/version check rejects
/// them with [`ClientError::Decode`] before any record parsing. Every decoded
/// group, secret key, field, tag, icon, certificate, key body, and template
/// manifest is re-validated, and the `EndOfArchive` sentinel must terminate
/// the stream with zero trailing bytes.
///
/// # Errors
/// Returns [`ClientError`] on malformed framing, oversized records, invalid
/// payloads/manifests, or missing `EndOfArchive`.
#[allow(clippy::too_many_lines)]
pub fn decode_vga2_archive(bytes: &[u8]) -> Result<Vga2Archive, ClientError> {
    if bytes.len() < 15 || bytes.len() > MAX_ARCHIVE_BYTES {
        return Err(ClientError::Decode);
    }
    if bytes[..4] != VGA2_MAGIC || bytes[4] != VGA2_VERSION {
        return Err(ClientError::Decode);
    }
    let flags = u16::from_le_bytes([bytes[5], bytes[6]]);
    if flags != 0 {
        return Err(ClientError::Decode);
    }
    let exported_at = micros_to_timestamp(i64::from_le_bytes(
        bytes[7..15].try_into().map_err(|_| ClientError::Decode)?,
    ))?;

    let mut pos = 15usize;
    let mut vault: Option<Vga2VaultHeader> = None;
    let mut icons = Vec::new();
    let mut groups = Vec::new();
    let mut secrets = Vec::new();
    let mut attachments = Vec::new();
    let mut certs = Vec::new();
    let mut keys = Vec::new();
    let mut templates = Vec::new();
    let mut saw_end = false;

    while pos < bytes.len() {
        if bytes.len() - pos < 5 {
            return Err(ClientError::Decode);
        }
        let tag = bytes[pos];
        let rec_len = usize::try_from(u32::from_le_bytes([
            bytes[pos + 1],
            bytes[pos + 2],
            bytes[pos + 3],
            bytes[pos + 4],
        ]))
        .map_err(|_| ClientError::Decode)?;
        pos += 5;
        if rec_len > MAX_ARCHIVE_RECORD_BYTES || bytes.len() - pos < rec_len {
            return Err(ClientError::Decode);
        }
        let rec = &bytes[pos..pos + rec_len];
        pos += rec_len;

        match tag {
            REC_VAULT_HEADER => {
                if vault.is_some() {
                    return Err(ClientError::Decode);
                }
                let mut r = SliceReader::new(rec);
                let slug = VaultSlug::parse(&r.read_u16_str(1, 64)?)?;
                let name = r.read_u16_str(1, 512)?;
                let kind =
                    VaultKind::parse(&r.read_u16_str(1, 32)?).map_err(|_| ClientError::Decode)?;
                let description = r.read_opt_u16_str(0, 512)?;
                r.finish()?;
                vault = Some(Vga2VaultHeader {
                    slug,
                    name,
                    kind,
                    description,
                });
            }
            REC_ICON => {
                if icons.len() >= MAX_ARCHIVE_ICONS {
                    return Err(ClientError::Decode);
                }
                let mut r = SliceReader::new(rec);
                let id = r.read_u16_str(1, 64)?;
                validate_icon_id(&id).map_err(|_| ClientError::Decode)?;
                let kind = match r.read_u8()? {
                    0 => VaultIconKind::BuiltIn,
                    1 => VaultIconKind::CustomPng,
                    _ => return Err(ClientError::Decode),
                };
                let raw_bytes = r.read_u32_bytes(131_072)?;
                let created_at = micros_to_timestamp(r.read_i64()?)?;
                r.finish()?;
                let png_bytes = match kind {
                    VaultIconKind::BuiltIn => {
                        if !raw_bytes.is_empty() || !vaelguard_core::icon::is_builtin_icon(&id) {
                            return Err(ClientError::Decode);
                        }
                        None
                    }
                    VaultIconKind::CustomPng => {
                        let norm = validate_and_normalize_icon(&raw_bytes)
                            .map_err(|_| ClientError::Decode)?;
                        Some(norm.png_bytes)
                    }
                };
                icons.push(Vga2IconRecord {
                    id,
                    kind,
                    png_bytes,
                    created_at,
                });
            }
            REC_GROUP => {
                if groups.len() >= MAX_ARCHIVE_ITEMS {
                    return Err(ClientError::Decode);
                }
                let mut r = SliceReader::new(rec);
                let id = r.read_id()?;
                let parent_id = r.read_opt_id()?;
                let icon_id = r.read_opt_u16_str(1, 64)?;
                if let Some(ref ic) = icon_id {
                    validate_icon_id(ic).map_err(|_| ClientError::Decode)?;
                }
                let name = r.read_u16_str(1, 128)?;
                validate_display_name(&name).map_err(|_| ClientError::Decode)?;
                let slug_seg = PathSegment::parse(&r.read_u16_str(1, 128)?)
                    .map_err(|_| ClientError::Decode)?;
                let full_prefix = GroupPrefix::parse(&r.read_u16_str(1, 1024)?)
                    .map_err(|_| ClientError::Decode)?;
                if full_prefix.segments().last() != Some(&slug_seg) {
                    return Err(ClientError::Decode);
                }
                let sort_order = r.read_i64()?;
                let created_at = micros_to_timestamp(r.read_i64()?)?;
                let updated_at = micros_to_timestamp(r.read_i64()?)?;
                let row_version = r.read_u64()?;
                r.finish()?;
                groups.push(Vga2GroupRecord {
                    id,
                    parent_id,
                    icon_id,
                    name,
                    slug: slug_seg.as_str().to_owned(),
                    full_prefix: full_prefix.as_str().to_owned(),
                    sort_order,
                    created_at,
                    updated_at,
                    row_version,
                });
            }
            REC_SECRET => {
                if secrets.len() >= MAX_ARCHIVE_ITEMS {
                    return Err(ClientError::Decode);
                }
                let mut r = SliceReader::new(rec);
                let id = r.read_id()?;
                let group_id = r.read_opt_id()?;
                let key = SecretKey::parse(&r.read_u16_str(1, 1024)?)?;
                let secret_type = r.read_u16_str(1, 64)?;
                if !secret_type
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                {
                    return Err(ClientError::Decode);
                }
                let template_revision = r.read_i64()?;
                if template_revision < 1 {
                    return Err(ClientError::Decode);
                }
                let url = r.read_opt_u16_str(0, 2048)?;
                let username = r.read_opt_u16_str(0, 1024)?;
                let icon_id = r.read_opt_u16_str(1, 64)?;
                if let Some(ref ic) = icon_id {
                    validate_icon_id(ic).map_err(|_| ClientError::Decode)?;
                }
                let sort_order = r.read_i64()?;
                let disabled = match r.read_u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(ClientError::Decode),
                };
                let expires_at = r.read_opt_ts()?;
                let created_at = micros_to_timestamp(r.read_i64()?)?;
                let updated_at = micros_to_timestamp(r.read_i64()?)?;
                let row_version = r.read_u64()?;
                let max_payload = MAX_PAYLOAD_BYTES;
                let value = r.read_u32_secret_bytes(max_payload)?;
                let notes = match r.read_u8()? {
                    0 => None,
                    1 => {
                        let raw = r.read_u32_bytes(max_payload)?;
                        Some(SecretText::from_utf8(&raw).map_err(|_| ClientError::Decode)?)
                    }
                    _ => return Err(ClientError::Decode),
                };
                let field_cnt = usize::from(r.read_u16()?);
                if field_cnt > 64 {
                    return Err(ClientError::Decode);
                }
                let mut fields = Vec::with_capacity(field_cnt);
                let mut seen_fields: HashSet<String> = HashSet::new();
                for _ in 0..field_cnt {
                    let field_id = r.read_id()?;
                    let name = r.read_u16_str(1, 64)?;
                    FieldKey::parse(&name).map_err(|_| ClientError::Decode)?;
                    if !seen_fields.insert(name.clone()) {
                        return Err(ClientError::Decode);
                    }
                    let label = r.read_opt_u16_str(0, 1024)?;
                    let type_hint = FieldTypeHint::parse(&r.read_u16_str(1, 32)?)
                        .map_err(|_| ClientError::Decode)?;
                    let encrypted = match r.read_u8()? {
                        0 => false,
                        1 => true,
                        _ => return Err(ClientError::Decode),
                    };
                    if type_hint.must_be_sealed() && !encrypted {
                        return Err(ClientError::Decode);
                    }
                    let sort_order_f = r.read_i64()?;
                    let max_field = type_hint.max_value_bytes();
                    let raw_field = r.read_u32_bytes(max_field)?;
                    let text =
                        SecretText::from_utf8(&raw_field).map_err(|_| ClientError::Decode)?;
                    fields.push(Vga2FieldRecord {
                        field_id,
                        name,
                        label,
                        type_hint,
                        encrypted,
                        sort_order: sort_order_f,
                        value: text,
                    });
                }
                let tag_cnt = usize::from(r.read_u16()?);
                if tag_cnt > 32 {
                    return Err(ClientError::Decode);
                }
                let mut tags = Vec::with_capacity(tag_cnt);
                for _ in 0..tag_cnt {
                    let k = r.read_u16_str(1, 64)?;
                    let v = r.read_u16_str(1, 128)?;
                    vaelguard_core::api::SecretTagDto::parse_pair(&format!("{k}={v}"))
                        .map_err(|_| ClientError::Decode)?;
                    tags.push(Vga2Tag { key: k, value: v });
                }
                r.finish()?;
                secrets.push(Vga2SecretRecord {
                    id,
                    group_id,
                    key,
                    secret_type,
                    template_revision,
                    url,
                    username,
                    icon_id,
                    sort_order,
                    disabled,
                    expires_at,
                    created_at,
                    updated_at,
                    row_version,
                    value,
                    notes,
                    fields,
                    tags,
                });
            }
            REC_ATTACHMENT => {
                if attachments.len() >= MAX_ARCHIVE_ITEMS {
                    return Err(ClientError::Decode);
                }
                let mut r = SliceReader::new(rec);
                let id = r.read_id()?;
                let secret_id = r.read_id()?;
                let name = r.read_u16_str(1, 64)?;
                AttachmentKey::parse(&name).map_err(|_| ClientError::Decode)?;
                let filename = r.read_opt_u16_str(0, 255)?;
                let media_type = r.read_opt_u16_str(0, 255)?;
                let sort_order = r.read_i64()?;
                let sha256 = r.read_bytes32()?;
                let max_att =
                    usize::try_from(MAX_ATTACHMENT_BYTES).map_err(|_| ClientError::Decode)?;
                let data = r.read_u32_secret_bytes(max_att)?;
                r.finish()?;
                let actual: [u8; 32] = Sha256::digest(data.expose()).into();
                if actual != sha256 {
                    return Err(ClientError::Decode);
                }
                attachments.push(Vga2AttachmentRecord {
                    id,
                    secret_id,
                    name,
                    filename,
                    media_type,
                    sort_order,
                    sha256,
                    data,
                });
            }
            REC_CERT => {
                if certs.len() >= MAX_ARCHIVE_ITEMS {
                    return Err(ClientError::Decode);
                }
                let mut r = SliceReader::new(rec);
                let id = r.read_id()?;
                let name = r.read_u16_str(1, 128)?;
                validate_domain_name(&name).map_err(|_| ClientError::Decode)?;
                let description = r.read_opt_u16_str(0, 512)?;
                let encoding = CertEncoding::parse(&r.read_u16_str(1, 16)?)
                    .map_err(|_| ClientError::Decode)?;
                let fingerprint = r.read_u16_str(64, 64)?;
                if !valid_fingerprint(&fingerprint) {
                    return Err(ClientError::Decode);
                }
                let subject = r.read_u16_str(0, 512)?;
                let issuer = r.read_u16_str(0, 512)?;
                let serial = r.read_u16_str(0, 128)?;
                let not_before = micros_to_timestamp(r.read_i64()?)?;
                let not_after = micros_to_timestamp(r.read_i64()?)?;
                if not_after < not_before {
                    return Err(ClientError::Decode);
                }
                let key_id = r.read_opt_id()?;
                let disabled = match r.read_u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(ClientError::Decode),
                };
                let expires_at = r.read_opt_ts()?;
                let created_at = micros_to_timestamp(r.read_i64()?)?;
                let updated_at = micros_to_timestamp(r.read_i64()?)?;
                let row_version = r.read_u64()?;
                let leaf = r.read_u32_bytes(65_520)?;
                let chain_cnt = usize::from(r.read_u16()?);
                if chain_cnt > 16 {
                    return Err(ClientError::Decode);
                }
                let mut chain = Vec::with_capacity(chain_cnt);
                for _ in 0..chain_cnt {
                    chain.push(r.read_u32_bytes(65_520)?);
                }
                r.finish()?;
                certs.push(Vga2CertRecord {
                    id,
                    name,
                    description,
                    encoding,
                    fingerprint,
                    subject,
                    issuer,
                    serial,
                    not_before,
                    not_after,
                    key_id,
                    disabled,
                    expires_at,
                    created_at,
                    updated_at,
                    row_version,
                    leaf,
                    chain,
                });
            }
            REC_KEY => {
                if keys.len() >= MAX_ARCHIVE_ITEMS {
                    return Err(ClientError::Decode);
                }
                let mut r = SliceReader::new(rec);
                let id = r.read_id()?;
                let name = r.read_u16_str(1, 128)?;
                validate_domain_name(&name).map_err(|_| ClientError::Decode)?;
                let description = r.read_opt_u16_str(0, 512)?;
                let key_usage =
                    KeyUsage::parse(&r.read_u16_str(1, 16)?).map_err(|_| ClientError::Decode)?;
                let key_kind = match r.read_u8()? {
                    0 => None,
                    1 => Some(
                        KeyKind::parse(&r.read_u16_str(1, 32)?).map_err(|_| ClientError::Decode)?,
                    ),
                    _ => return Err(ClientError::Decode),
                };
                let visibility = match r.read_u8()? {
                    0 => KeyVisibility::Public,
                    1 => KeyVisibility::Private,
                    _ => return Err(ClientError::Decode),
                };
                let algorithm = r.read_u16_str(1, 64)?;
                let fingerprint = r.read_u16_str(64, 64)?;
                if !valid_fingerprint(&fingerprint) {
                    return Err(ClientError::Decode);
                }
                let public_blob = match r.read_u8()? {
                    0 => None,
                    1 => Some(r.read_u32_bytes(32_768)?),
                    _ => return Err(ClientError::Decode),
                };
                let comment = r.read_opt_u16_str(0, 256)?;
                let disabled = match r.read_u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(ClientError::Decode),
                };
                let revoked_at = r.read_opt_ts()?;
                let expires_at = r.read_opt_ts()?;
                let created_at = micros_to_timestamp(r.read_i64()?)?;
                let updated_at = micros_to_timestamp(r.read_i64()?)?;
                let row_version = r.read_u64()?;
                let body_bytes = match r.read_u8()? {
                    0 => None,
                    1 => {
                        let raw = r.read_u32_secret_bytes(65_536)?;
                        // The body must be a well-formed VGPM2 key payload whose
                        // usage/visibility agree with the record metadata.
                        match Vgpm2Codec::decode_expected(raw.expose(), vgpm2_tag::KEY) {
                            Ok(Vgpm2Payload::Key(body)) => {
                                if body.key_usage != key_usage || body.visibility != visibility {
                                    return Err(ClientError::Decode);
                                }
                            }
                            _ => return Err(ClientError::Decode),
                        }
                        Some(raw)
                    }
                    _ => return Err(ClientError::Decode),
                };
                r.finish()?;
                keys.push(Vga2KeyRecord {
                    id,
                    name,
                    description,
                    key_usage,
                    key_kind,
                    visibility,
                    algorithm,
                    fingerprint,
                    public_blob,
                    comment,
                    disabled,
                    revoked_at,
                    expires_at,
                    created_at,
                    updated_at,
                    row_version,
                    body_bytes,
                });
            }
            REC_TEMPLATE => {
                if templates.len() >= MAX_ARCHIVE_ITEMS {
                    return Err(ClientError::Decode);
                }
                let mut r = SliceReader::new(rec);
                let json = r.read_u32_bytes(MAX_TEMPLATE_JSON_BYTES)?;
                r.finish()?;
                let dto: TemplateDto =
                    serde_json::from_slice(&json).map_err(|_| ClientError::Decode)?;
                let manifest = dto.to_manifest().map_err(|_| ClientError::Decode)?;
                vaelguard_core::validate_template_manifest(&manifest)
                    .map_err(|_| ClientError::Decode)?;
                templates.push(Vga2TemplateRecord { dto });
            }
            REC_END_OF_ARCHIVE => {
                if rec_len != 0 || pos != bytes.len() {
                    return Err(ClientError::Decode);
                }
                saw_end = true;
                break;
            }
            _ => return Err(ClientError::Decode),
        }
    }

    if !saw_end {
        return Err(ClientError::Decode);
    }
    let vault = vault.ok_or(ClientError::Decode)?;
    let archive = Vga2Archive {
        exported_at,
        vault,
        icons,
        groups,
        secrets,
        attachments,
        certs,
        keys,
        templates,
    };
    if archive.item_count() > MAX_ARCHIVE_ITEMS {
        return Err(ClientError::Decode);
    }
    Ok(archive)
}

fn valid_fingerprint(fp: &str) -> bool {
    fp.len() == 64
        && fp
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Encrypt raw bytes with `age` (`X25519`, `SSH`, or `scrypt` passphrase with work factor `<= 20`).
///
/// # Errors
/// Returns [`ClientError::Age`] or [`ClientError::InvalidInput`] on invalid recipients or encryption failure.
pub fn encrypt_age_bytes(
    plaintext: &SecretBytes,
    target: &AgeExportTarget,
    armored: bool,
) -> Result<Vec<u8>, ClientError> {
    let mut out = Vec::new();
    write_encrypted_age_stream(plaintext.expose(), target, armored, &mut out)?;
    Ok(out)
}

fn write_encrypted_age_stream<W: Write>(
    plaintext: &[u8],
    target: &AgeExportTarget,
    armored: bool,
    mut sink: W,
) -> Result<W, ClientError> {
    let recipients = build_age_recipients(target)?;
    if armored {
        let mut stream_writer = AgeEncryptWriter::new(Vec::new(), &recipients)
            .map_err(|_| ClientError::Age("failed initializing age encryptor"))?;
        stream_writer
            .write_all(plaintext)
            .map_err(|_| ClientError::Age("failed writing age ciphertext stream"))?;
        let binary = stream_writer
            .finish_and_get()
            .map_err(|_| ClientError::Age("failed finishing age ciphertext stream"))?;
        let text = AgeArmor::encode(&binary);
        sink.write_all(text.as_bytes())
            .map_err(|_| ClientError::Age("failed writing age armor stream"))?;
        Ok(sink)
    } else {
        let mut stream_writer = AgeEncryptWriter::new(sink, &recipients)
            .map_err(|_| ClientError::Age("failed initializing age encryptor"))?;
        stream_writer
            .write_all(plaintext)
            .map_err(|_| ClientError::Age("failed writing age ciphertext stream"))?;
        stream_writer
            .finish_and_get()
            .map_err(|_| ClientError::Age("failed finishing age ciphertext stream"))
    }
}

fn build_age_recipients(target: &AgeExportTarget) -> Result<Vec<AgeRecipient>, ClientError> {
    match target {
        AgeExportTarget::X25519Recipients(recips) => {
            if recips.is_empty() || recips.len() > 64 {
                return Err(ClientError::InvalidInput("invalid recipient count"));
            }
            let mut parsed = Vec::with_capacity(recips.len());
            for s in recips {
                let r = AgeRecipient::from_public_key(s.trim())
                    .map_err(|_| ClientError::InvalidInput("invalid age X25519 recipient"))?;
                parsed.push(r);
            }
            Ok(parsed)
        }
        AgeExportTarget::SshRecipients(recips) => {
            if recips.is_empty() || recips.len() > 64 {
                return Err(ClientError::InvalidInput("invalid SSH recipient count"));
            }
            let mut parsed = Vec::with_capacity(recips.len());
            for s in recips {
                // Explicit user-selected SSH recipient export compatibility mode
                // (`neotales-age` deprecates SSH encryption in favor of PQ recipients).
                #[allow(deprecated)]
                let r = AgeRecipient::from_ssh_public_key(s.trim())
                    .map_err(|_| ClientError::InvalidInput("invalid age SSH recipient"))?;
                parsed.push(r);
            }
            Ok(parsed)
        }
        AgeExportTarget::Passphrase(pass) => {
            if pass.is_empty() {
                return Err(ClientError::InvalidInput("empty age passphrase"));
            }
            // Cap work factor at 16 for fast, DoS-safe portable exports (decryptor caps at 20).
            let recip = AgeRecipient::from_passphrase(pass.as_str(), 16)
                .map_err(|_| ClientError::Age("failed constructing passphrase age encryptor"))?;
            Ok(vec![recip])
        }
    }
}

/// Pure, bounded `age` decryptor (`<= 64 MiB` plaintext cap, `scrypt` `max_work_factor(20)`).
///
/// Exposed publicly for the `age_archive_import` `cargo-fuzz` target.
///
/// # Errors
/// Returns [`ClientError::Age`] if decryption, authentication, or bounds fail.
pub fn decrypt_age_bytes(
    encrypted: &[u8],
    identity: &AgeImportIdentity,
) -> Result<SecretBytes, ClientError> {
    decrypt_age_bytes_with_max_work_factor(encrypted, identity, MAX_SCRYPT_WORK_FACTOR)
}

/// Bounded `age` decryptor with configurable `scrypt` `max_work_factor` (for low-work-factor fuzzing).
///
/// # Errors
/// Returns [`ClientError::Age`] if decryption, authentication, or bounds fail.
#[doc(hidden)]
pub fn decrypt_age_bytes_with_max_work_factor(
    encrypted: &[u8],
    identity: &AgeImportIdentity,
    max_work_factor: u8,
) -> Result<SecretBytes, ClientError> {
    // Allow generous armor overhead over 64 MiB max archive.
    if encrypted.is_empty() || encrypted.len() > MAX_ARCHIVE_BYTES + 24 * 1024 * 1024 {
        return Err(ClientError::Age("encrypted age input empty or oversized"));
    }
    decrypt_age_reader(std::io::Cursor::new(encrypted), identity, max_work_factor)
}

fn decrypt_age_reader<R: Read>(
    mut raw_reader: R,
    identity: &AgeImportIdentity,
    max_work_factor: u8,
) -> Result<SecretBytes, ClientError> {
    const CHUNK_CAP: usize = 65_536;
    let max_enc = MAX_ARCHIVE_BYTES + 24 * 1024 * 1024;
    let mut raw = Vec::new();
    raw_reader
        .by_ref()
        .take((max_enc + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| ClientError::Age("failed reading encrypted age input"))?;
    if raw.is_empty() || raw.len() > max_enc {
        return Err(ClientError::Age("encrypted age input empty or oversized"));
    }

    let read_options = AgeReadOptions::new().with_max_payload_bytes(MAX_ARCHIVE_BYTES);
    let binary = if raw
        .trim_ascii_start()
        .starts_with(AgeArmor::BEGIN.as_bytes())
    {
        let text = std::str::from_utf8(&raw)
            .map_err(|_| ClientError::Age("invalid age header or armor"))?;
        AgeArmor::decode_with_options(text, read_options)
            .map_err(|_| ClientError::Age("invalid age header or armor"))?
    } else {
        raw
    };

    let age_id = match identity {
        AgeImportIdentity::X25519Identity(sec) => {
            AgeIdentity::from_private_key(sec.as_str().trim())
                .map_err(|_| ClientError::Age("invalid age X25519 identity"))?
        }
        AgeImportIdentity::Passphrase(pass) => AgeIdentity::from_passphrase(pass.as_str())
            .and_then(|id| {
                id.with_max_scrypt_work_factor(u32::from(
                    max_work_factor.min(MAX_SCRYPT_WORK_FACTOR),
                ))
            })
            .map_err(|_| ClientError::Age("age passphrase decryption failed"))?,
        AgeImportIdentity::SshIdentityText(pem) => parse_ssh_identity_str(pem.as_str())?,
        AgeImportIdentity::SshIdentityFile(path) => {
            let pem = read_bounded_ssh_identity_file(path)?;
            parse_ssh_identity_str(&pem)?
        }
    };

    let mut plain_reader =
        AgeDecryptReader::new_with_options(std::io::Cursor::new(binary), &[age_id], read_options)
            .map_err(|_| ClientError::Age("age decryption failed"))?;

    // Stage into fixed-capacity Zeroizing boxed chunks so no secret-bearing buffer ever reallocates,
    // then assemble into one exact-sized Zeroizing<Vec<u8>>.
    let mut chunks: Vec<(Zeroizing<Box<[u8]>>, usize)> = Vec::new();
    let mut total_len: usize = 0;
    loop {
        let mut buf = Zeroizing::new(vec![0u8; CHUNK_CAP].into_boxed_slice());
        let mut used = 0usize;
        while used < CHUNK_CAP {
            let n = plain_reader
                .read(&mut buf[used..])
                .map_err(|_| ClientError::Age("failed reading decrypted age stream"))?;
            if n == 0 {
                break;
            }
            used += n;
            total_len = total_len
                .checked_add(n)
                .filter(|&len| len <= MAX_ARCHIVE_BYTES)
                .ok_or(ClientError::Age("decrypted archive exceeds 64 MiB limit"))?;
        }
        if used > 0 {
            chunks.push((buf, used));
        }
        if used < CHUNK_CAP {
            break;
        }
    }
    let mut out = Zeroizing::new(Vec::with_capacity(total_len));
    for (buf, used) in chunks {
        out.extend_from_slice(&buf[..used]);
    }
    Ok(SecretBytes::from_zeroizing(out))
}

fn parse_ssh_identity_str(pem: &str) -> Result<AgeIdentity, ClientError> {
    if pem.len() > MAX_SSH_IDENTITY_FILE_BYTES {
        return Err(ClientError::InvalidInput("SSH identity exceeds 64 KiB"));
    }
    AgeIdentity::from_ssh_private_key(pem)
        .map_err(|_| ClientError::Age("invalid or unsupported SSH private key identity"))
}

fn read_bounded_ssh_identity_file(path: &Path) -> Result<Zeroizing<String>, ClientError> {
    validate_config_path(path)?;
    #[cfg(not(unix))]
    {
        let sym_meta = std::fs::symlink_metadata(path)
            .map_err(|_| ClientError::Io("failed stating SSH identity file"))?;
        if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
            return Err(ClientError::InvalidInput(
                "SSH identity is not a regular file",
            ));
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = opts
        .open(path)
        .map_err(|_| ClientError::Io("failed opening SSH identity file"))?;
    let meta = file
        .metadata()
        .map_err(|_| ClientError::Io("failed stating SSH identity file"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(ClientError::InvalidInput(
            "SSH identity is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != current_uid()? {
            return Err(ClientError::InvalidInput(
                "SSH identity file owner mismatch",
            ));
        }
    }
    if meta.len() > MAX_SSH_IDENTITY_FILE_BYTES as u64 {
        return Err(ClientError::InvalidInput(
            "SSH identity file exceeds 64 KiB",
        ));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_SSH_IDENTITY_FILE_BYTES + 1));
    std::io::Read::by_ref(&mut file)
        .take((MAX_SSH_IDENTITY_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| ClientError::Io("failed reading SSH identity file"))?;
    if buf.len() > MAX_SSH_IDENTITY_FILE_BYTES {
        return Err(ClientError::InvalidInput(
            "SSH identity file exceeds 64 KiB",
        ));
    }
    let s = std::str::from_utf8(&buf)
        .map_err(|_| ClientError::InvalidInput("SSH identity must be UTF-8"))?;
    let mut z = Zeroizing::new(String::with_capacity(s.len()));
    z.push_str(s);
    Ok(z)
}

fn verify_existing_dir(dir: &Path) -> Result<(), ClientError> {
    #[cfg(unix)]
    let uid = current_uid()?;

    let mut cur = Some(dir);
    #[cfg(unix)]
    let mut is_target_parent = true;
    while let Some(d) = cur {
        if d.as_os_str().is_empty() {
            break;
        }
        let pmeta = std::fs::symlink_metadata(d)
            .map_err(|_| ClientError::InvalidInput("export parent directory does not exist"))?;
        if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
            return Err(ClientError::InvalidInput(
                "refusing symlinked or non-directory export ancestor",
            ));
        }
        #[cfg(unix)]
        if is_target_parent {
            use std::os::unix::fs::MetadataExt;
            if pmeta.uid() != 0 && pmeta.uid() != uid {
                return Err(ClientError::InvalidInput("untrusted export parent owner"));
            }
        }
        #[cfg(unix)]
        {
            is_target_parent = false;
        }
        cur = d.parent();
    }
    Ok(())
}

/// Export the singleton vault as an `age`-encrypted `VGA2` archive written atomically
/// to `out_path` (`0600` temp file -> `sync_all` -> atomic rename, zero plaintext temp files).
///
/// # Errors
/// Returns [`ClientError`] on lock, encryption, invalid path, or I/O failure.
pub async fn export_vault_age(
    client: &LocalVaultClient,
    out_path: &Path,
    target: &AgeExportTarget,
    armored: bool,
) -> Result<(), ClientError> {
    if client.is_fips_mode() {
        return Err(ClientError::FipsDisallowed(
            "age archive export is disallowed in FIPS mode",
        ));
    }
    validate_config_path(out_path)?;
    let archive = build_vga2_archive_from_vault(client).await?;
    let out_owned = out_path.to_path_buf();
    let target_owned = target.clone();

    tokio::task::spawn_blocking(move || -> Result<(), ClientError> {
        let vga2_bytes = encode_vga2_archive(&archive)?;
        let parent = out_owned
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or(ClientError::InvalidInput(
                "export path has no parent directory",
            ))?;
        verify_existing_dir(parent)?;

        let mut rand_bytes = [0u8; 8];
        getrandom::fill(&mut rand_bytes).map_err(|_| ClientError::Io("rng failure"))?;
        let mut suffix = String::with_capacity(16);
        for b in rand_bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut suffix, "{b:02x}");
        }
        let file_name = out_owned
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(ClientError::InvalidInput("invalid export file name"))?;
        let tmp_path = parent.join(format!(".{file_name}.tmp-{suffix}"));

        let write_res = (|| -> Result<(), ClientError> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            let f = opts
                .open(&tmp_path)
                .map_err(|_| ClientError::Io("failed creating temp archive file"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                f.set_permissions(std::fs::Permissions::from_mode(0o600))
                    .map_err(|_| ClientError::Io("failed setting 0600 on temp archive file"))?;
            }
            let f = write_encrypted_age_stream(&vga2_bytes, &target_owned, armored, f)?;
            f.sync_all()
                .map_err(|_| ClientError::Io("failed syncing temp archive file"))?;
            Ok(())
        })();

        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }

        #[cfg(unix)]
        if let Ok(meta) = std::fs::symlink_metadata(&out_owned) {
            use std::os::unix::fs::MetadataExt;
            if meta.file_type().is_symlink()
                || !meta.file_type().is_file()
                || meta.uid() != current_uid()?
            {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(ClientError::InvalidInput(
                    "refusing symlinked or unowned export target",
                ));
            }
        }
        #[cfg(not(unix))]
        if let Ok(meta) = std::fs::symlink_metadata(&out_owned)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ClientError::InvalidInput(
                "refusing symlinked or non-regular export target",
            ));
        }

        if std::fs::rename(&tmp_path, &out_owned).is_err() {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ClientError::Io("failed renaming export archive"));
        }

        Ok(())
    })
    .await
    .map_err(|_| ClientError::Io("age export task failed"))?
}

/// Decrypt an `age`-encrypted `VGA2` archive at `archive_path` and merge it into the
/// singleton vault in `client`.
///
/// # Errors
/// Returns [`ClientError`] on lock, decryption, archive validation, or merge failure.
pub async fn import_vault_age(
    client: &LocalVaultClient,
    archive_path: &Path,
    identity: &AgeImportIdentity,
    strategy: MergeStrategy,
) -> Result<MergeReport, ClientError> {
    if client.is_fips_mode() {
        return Err(ClientError::FipsDisallowed(
            "age archive import is disallowed in FIPS mode",
        ));
    }
    validate_config_path(archive_path)?;
    let path_owned = archive_path.to_path_buf();
    let id_owned = identity.clone();

    let archive = tokio::task::spawn_blocking(move || -> Result<Vga2Archive, ClientError> {
        #[cfg(not(unix))]
        {
            let sym_meta = std::fs::symlink_metadata(&path_owned)
                .map_err(|_| ClientError::Io("failed stating age archive"))?;
            if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
                return Err(ClientError::InvalidInput(
                    "archive path is not a regular file",
                ));
            }
        }
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let f = opts
            .open(&path_owned)
            .map_err(|_| ClientError::Io("failed opening age archive"))?;
        let meta = f
            .metadata()
            .map_err(|_| ClientError::Io("failed stating age archive"))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(ClientError::InvalidInput(
                "archive path is not a regular file",
            ));
        }
        let max_enc = MAX_ARCHIVE_BYTES + 24 * 1024 * 1024;
        if meta.len() == 0 || meta.len() > max_enc as u64 {
            return Err(ClientError::Age("encrypted age input empty or oversized"));
        }

        let bounded = BufReader::new(f.take((max_enc + 1) as u64));
        let plain = decrypt_age_reader(bounded, &id_owned, MAX_SCRYPT_WORK_FACTOR)?;
        decode_vga2_archive(plain.expose())
    })
    .await
    .map_err(|_| ClientError::Io("age import task failed"))??;

    merge_vga2_archive(client, &archive, strategy).await
}

// --- Binary helpers ---

fn push_record_header(out: &mut Vec<u8>, tag: u8, rec_len: usize) -> Result<(), ClientError> {
    let len = u32::try_from(rec_len)
        .map_err(|_| ClientError::InvalidInput("archive record too large"))?;
    if rec_len > MAX_ARCHIVE_RECORD_BYTES {
        return Err(ClientError::InvalidInput("archive record exceeds bound"));
    }
    out.push(tag);
    out.extend_from_slice(&len.to_le_bytes());
    Ok(())
}

fn push_u16_str(out: &mut Vec<u8>, s: &str) -> Result<(), ClientError> {
    push_u16_bytes(out, s.as_bytes())
}

fn push_u16_bytes(out: &mut Vec<u8>, b: &[u8]) -> Result<(), ClientError> {
    let len = u16::try_from(b.len()).map_err(|_| ClientError::InvalidInput("field exceeds u16"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(b);
    Ok(())
}

fn push_u32_bytes(out: &mut Vec<u8>, b: &[u8]) -> Result<(), ClientError> {
    let len = u32::try_from(b.len()).map_err(|_| ClientError::InvalidInput("field exceeds u32"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(b);
    Ok(())
}

fn push_opt_id(out: &mut Vec<u8>, id: Option<Id>) {
    match id {
        Some(v) => {
            out.push(1);
            out.extend_from_slice(v.as_bytes());
        }
        None => out.push(0),
    }
}

fn push_opt_u16_str(out: &mut Vec<u8>, s: Option<&str>) -> Result<(), ClientError> {
    match s {
        Some(v) => {
            out.push(1);
            push_u16_str(out, v)?;
        }
        None => out.push(0),
    }
    Ok(())
}

fn push_opt_ts(out: &mut Vec<u8>, ts: Option<Timestamp>) -> Result<(), ClientError> {
    match ts {
        Some(v) => {
            out.push(1);
            out.extend_from_slice(&timestamp_to_unix_micros(v)?.to_le_bytes());
        }
        None => out.push(0),
    }
    Ok(())
}

fn micros_to_timestamp(micros: i64) -> Result<Timestamp, ClientError> {
    let nanos = i128::from(micros) * 1_000;
    let ts = Timestamp::from_unix_timestamp_nanos(nanos).map_err(|_| ClientError::Decode)?;
    Ok(floor_micros(ts)?)
}

struct SliceReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ClientError> {
        if self.buf.len().saturating_sub(self.pos) < n {
            return Err(ClientError::Decode);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn read_u8(&mut self) -> Result<u8, ClientError> {
        Ok(self.take(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, ClientError> {
        let b: [u8; 2] = self.take(2)?.try_into().map_err(|_| ClientError::Decode)?;
        Ok(u16::from_le_bytes(b))
    }

    fn read_u32(&mut self) -> Result<u32, ClientError> {
        let b: [u8; 4] = self.take(4)?.try_into().map_err(|_| ClientError::Decode)?;
        Ok(u32::from_le_bytes(b))
    }

    fn read_i64(&mut self) -> Result<i64, ClientError> {
        let b: [u8; 8] = self.take(8)?.try_into().map_err(|_| ClientError::Decode)?;
        Ok(i64::from_le_bytes(b))
    }

    fn read_u64(&mut self) -> Result<u64, ClientError> {
        let b: [u8; 8] = self.take(8)?.try_into().map_err(|_| ClientError::Decode)?;
        Ok(u64::from_le_bytes(b))
    }

    fn read_id(&mut self) -> Result<Id, ClientError> {
        let b: [u8; 16] = self.take(16)?.try_into().map_err(|_| ClientError::Decode)?;
        Ok(Id::from_bytes(b))
    }

    fn read_opt_id(&mut self) -> Result<Option<Id>, ClientError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_id()?)),
            _ => Err(ClientError::Decode),
        }
    }

    fn read_opt_ts(&mut self) -> Result<Option<Timestamp>, ClientError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(micros_to_timestamp(self.read_i64()?)?)),
            _ => Err(ClientError::Decode),
        }
    }

    fn read_bytes32(&mut self) -> Result<[u8; 32], ClientError> {
        self.take(32)?.try_into().map_err(|_| ClientError::Decode)
    }

    fn read_u16_str(&mut self, min: usize, max: usize) -> Result<String, ClientError> {
        let len = usize::from(self.read_u16()?);
        self.read_str_len(len, min, max)
    }

    fn read_str_len(&mut self, len: usize, min: usize, max: usize) -> Result<String, ClientError> {
        if len < min || len > max {
            return Err(ClientError::Decode);
        }
        let s = std::str::from_utf8(self.take(len)?).map_err(|_| ClientError::Decode)?;
        Ok(s.to_owned())
    }

    fn read_opt_u16_str(&mut self, min: usize, max: usize) -> Result<Option<String>, ClientError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_u16_str(min, max)?)),
            _ => Err(ClientError::Decode),
        }
    }

    fn read_u32_bytes(&mut self, max: usize) -> Result<Vec<u8>, ClientError> {
        let len = usize::try_from(self.read_u32()?).map_err(|_| ClientError::Decode)?;
        if len > max {
            return Err(ClientError::Decode);
        }
        Ok(self.take(len)?.to_vec())
    }

    fn read_u32_secret_bytes(&mut self, max: usize) -> Result<SecretBytes, ClientError> {
        let len = usize::try_from(self.read_u32()?).map_err(|_| ClientError::Decode)?;
        if len > max {
            return Err(ClientError::Decode);
        }
        Ok(SecretBytes::from_slice(self.take(len)?))
    }

    fn finish(self) -> Result<(), ClientError> {
        if self.pos != self.buf.len() {
            return Err(ClientError::Decode);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    trait Vga2TagTestExt {
        fn as_pair_key(&self) -> &str;
    }

    impl Vga2TagTestExt for Vga2Tag {
        fn as_pair_key(&self) -> &str {
            &self.key
        }
    }

    fn minimal_archive() -> Vga2Archive {
        Vga2Archive {
            exported_at: micros_to_timestamp(1_700_000_000_000_000).unwrap(),
            vault: Vga2VaultHeader {
                slug: VaultSlug::parse("default").unwrap(),
                name: "Default".to_owned(),
                kind: VaultKind::Personal,
                description: None,
            },
            icons: Vec::new(),
            groups: Vec::new(),
            secrets: vec![Vga2SecretRecord {
                id: Id::from_u128(0x018f_0000_0000_7000_8000_0000_0000_0001),
                group_id: None,
                key: SecretKey::parse("prod/db").unwrap(),
                secret_type: "login".to_owned(),
                template_revision: 1,
                url: Some("https://db.example.com".to_owned()),
                username: Some("svc".to_owned()),
                icon_id: None,
                sort_order: 0,
                disabled: false,
                expires_at: None,
                created_at: micros_to_timestamp(1_700_000_000_000_000).unwrap(),
                updated_at: micros_to_timestamp(1_700_000_100_000_000).unwrap(),
                row_version: 1,
                value: SecretBytes::from_slice(b"s3cr3t-value"),
                notes: Some(SecretText::new("a note")),
                fields: vec![Vga2FieldRecord {
                    field_id: Id::from_u128(0x018f_0000_0000_7000_8000_0000_0000_0002),
                    name: "token".to_owned(),
                    label: None,
                    type_hint: FieldTypeHint::Secret,
                    encrypted: true,
                    sort_order: 0,
                    value: SecretText::new("field-secret"),
                }],
                tags: vec![Vga2Tag {
                    key: "env".to_owned(),
                    value: "prod".to_owned(),
                }],
            }],
            attachments: Vec::new(),
            certs: Vec::new(),
            keys: Vec::new(),
            templates: Vec::new(),
        }
    }

    #[test]
    fn vga2_round_trips_and_redacts_debug() {
        let archive = minimal_archive();
        let debug = format!("{archive:?}");
        assert!(!debug.contains("s3cr3t-value"));
        assert!(!debug.contains("field-secret"));

        let encoded = encode_vga2_archive(&archive).unwrap();
        assert_eq!(&encoded[..4], b"VGA2");
        let decoded = decode_vga2_archive(&encoded).unwrap();
        assert_eq!(decoded.secrets.len(), 1);
        assert_eq!(decoded.secrets[0].key.as_str(), "prod/db");
        assert_eq!(decoded.secrets[0].value.expose(), b"s3cr3t-value");
        assert_eq!(decoded.secrets[0].fields[0].value.as_str(), "field-secret");
        assert_eq!(decoded.secrets[0].tags[0].as_pair_key(), "env");
    }

    #[test]
    fn vga1_magic_fails_closed() {
        let archive = minimal_archive();
        let mut encoded = encode_vga2_archive(&archive).unwrap().to_vec();
        encoded[..4].copy_from_slice(b"VGA1");
        encoded[4] = 1;
        assert!(matches!(
            decode_vga2_archive(&encoded),
            Err(ClientError::Decode)
        ));
    }

    #[test]
    fn truncated_archive_fails_closed() {
        let archive = minimal_archive();
        let encoded = encode_vga2_archive(&archive).unwrap();
        let half = &encoded[..encoded.len() / 2];
        assert!(decode_vga2_archive(half).is_err());
    }
}
