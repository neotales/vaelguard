//! `VGA1` binary portable vault archive format and `age` (`0.13.0`) encrypted import/export.
//!
//! Supports:
//! - Native `age` X25519 recipients/identities (`age1...` / `AGE-SECRET-KEY-1...`)
//! - SSH recipients/identities (`ssh-ed25519` / `ssh-rsa`)
//! - Scrypt passphrase encryption/decryption (work factor strictly capped `<= 20` against `DoS`)
//! - Direct streaming encryption to `0600` temp file + `fsync` + atomic rename (zero plaintext temp files)

use std::collections::HashMap;
use std::fmt;
use std::fs::OpenOptions;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};

use age::armor::{ArmoredReader, ArmoredWriter, Format};
use age::secrecy::SecretString;
use sha2::{Digest, Sha256};
use vaelguard_core::api::{Base64Bytes, CertMetaInputDto, KeyMetaInputDto};
use vaelguard_core::{
    AttachmentMetaBody, CertEncoding, FolderLabelBody, Id, KeyBody, KeyBodyFormat, KeyBytes,
    KeyUsage, KeyVisibility, MAX_ATTACHMENT_BYTES, Payload, PayloadCodec, SecretBytes,
    SecretLinkKind, SecretText, StoreError, Timestamp, VaultIcon, VaultIconKind, VaultKind,
    VaultPath, VaultSecretKind, VaultSlug, VaultStore, floor_micros, format_rfc3339_micros,
    timestamp_to_unix_micros, validate_and_normalize_icon, validate_icon_id, validate_tag_key,
    validate_tag_value,
};
use vaelguard_seal::{ContextAad, KeyKind, KeyMaterial, VgEnvelope};
use zeroize::Zeroizing;

#[cfg(unix)]
use crate::config::current_uid;
use crate::config::validate_config_path;
use crate::error::ClientError;
use crate::local::LocalVaultClient;
use crate::merge::{MergeReport, MergeStrategy, merge_vga1_archive};

/// 4-byte `VGA1` binary archive magic header.
pub const VGA1_MAGIC: [u8; 4] = *b"VGA1";
/// Supported `VGA1` binary archive format version (`1`).
pub const VGA1_VERSION: u8 = 1;
/// Maximum uncompressed `VGA1` archive byte length (`64 MiB`).
pub const MAX_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum number of items permitted in a `VGA1` archive (`10_000`).
pub const MAX_ARCHIVE_ITEMS: usize = 10_000;
/// Maximum single `VGA1` record body length (`17 MiB`).
pub const MAX_ARCHIVE_RECORD_BYTES: usize = 17 * 1024 * 1024;
/// Maximum accepted scrypt work factor (`log2(N) = 20`, 1 GiB RAM anti-DoS cap).
pub const MAX_SCRYPT_WORK_FACTOR: u8 = 20;
/// Maximum SSH identity file size read into memory (`64 KiB`).
const MAX_SSH_IDENTITY_FILE_BYTES: usize = 64 * 1024;

const REC_VAULT_HEADER: u8 = 0x01;
const REC_ICON: u8 = 0x02;
const REC_FOLDER: u8 = 0x03;
const REC_ITEM: u8 = 0x04;
const REC_ATTACHMENT: u8 = 0x05;
const REC_LINK: u8 = 0x06;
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

/// `0x01` vault header record inside a `VGA1` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vga1VaultHeader {
    /// Validated vault slug.
    pub slug: VaultSlug,
    /// Vault display name.
    pub name: String,
    /// Vault classification.
    pub kind: VaultKind,
    /// Optional vault description.
    pub description: Option<String>,
}

/// `0x02` icon record inside a `VGA1` archive.
#[derive(Clone, PartialEq, Eq)]
pub struct Vga1IconRecord {
    /// Built-in slug or `UUIDv7` string.
    pub id: String,
    /// Built-in or custom PNG.
    pub kind: VaultIconKind,
    /// Optional slug alias.
    pub slug: Option<VaultSlug>,
    /// Validated PNG bytes (empty for built-in).
    pub bytes: Option<Vec<u8>>,
    /// Creation timestamp.
    pub created_at: Timestamp,
}

impl fmt::Debug for Vga1IconRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vga1IconRecord")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("slug", &self.slug)
            .field("bytes_len", &self.bytes.as_ref().map(Vec::len))
            .finish_non_exhaustive()
    }
}

/// `0x03` encrypted folder record inside a `VGA1` archive.
#[derive(Clone, PartialEq, Eq)]
pub struct Vga1FolderRecord {
    /// Source folder ID.
    pub id: Id,
    /// Optional parent folder ID.
    pub parent_id: Option<Id>,
    /// Optional icon ID.
    pub icon_id: Option<String>,
    /// Decrypted folder name.
    pub name: SecretText,
    /// Decrypted folder icon hint text.
    pub icon: SecretText,
    /// Decrypted folder notes.
    pub notes: SecretText,
}

impl fmt::Debug for Vga1FolderRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vga1FolderRecord")
            .field("id", &self.id)
            .field("parent_id", &self.parent_id)
            .field("icon_id", &self.icon_id)
            .field("name", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// Exported tag pair inside a [`Vga1SecretRecord`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vga1Tag {
    /// Tag key (`1..=64` bytes).
    pub tag_key: String,
    /// Optional tag value (`0..=128` bytes).
    pub tag_value: Option<String>,
}

/// Exported key metadata inside a [`Vga1SecretRecord`], preserving `revoked_at` monotonically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vga1KeyMeta {
    /// Key usage classification.
    pub key_usage: KeyUsage,
    /// Visibility (`public` or `private`).
    pub visibility: KeyVisibility,
    /// Algorithm string.
    pub algorithm: String,
    /// Lowercase SHA-256 fingerprint.
    pub fingerprint: String,
    /// Optional public blob.
    pub public_blob: Option<Vec<u8>>,
    /// Optional comment.
    pub comment: Option<String>,
    /// Monotonic key revocation timestamp (`Some` means permanently revoked).
    pub revoked_at: Option<Timestamp>,
}

/// Exported certificate metadata inside a [`Vga1SecretRecord`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vga1CertMeta {
    /// Certificate encoding.
    pub encoding: CertEncoding,
    /// Fingerprint.
    pub fingerprint: String,
    /// Subject.
    pub subject: String,
    /// Issuer.
    pub issuer: String,
    /// Serial number.
    pub serial: String,
    /// Validity start.
    pub not_before: Timestamp,
    /// Validity end.
    pub not_after: Timestamp,
}

/// `0x04` secret record inside a `VGA1` archive.
pub struct Vga1SecretRecord {
    /// Source secret ID.
    pub id: Id,
    /// Optional source folder ID.
    pub folder_id: Option<Id>,
    /// Closed secret kind.
    pub secret_kind: VaultSecretKind,
    /// Validated hierarchical secret path.
    pub path: VaultPath,
    /// Optional icon ID.
    pub icon_id: Option<String>,
    /// Decrypted title (`""` if absent).
    pub title: SecretText,
    /// Decrypted summary (`""` if absent).
    pub summary: SecretText,
    /// Secret metadata tags (from `SecretMetadataBody.tags`).
    pub meta_tags: Vec<SecretText>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp (used by `PreferNewer`).
    pub updated_at: Timestamp,
    /// Administrative disable flag.
    pub disabled: bool,
    /// Optional expiry timestamp.
    pub expires_at: Option<Timestamp>,
    /// Indexed KV/plain tags (`vault_secret_tags`).
    pub tags: Vec<Vga1Tag>,
    /// Key metadata including monotonic `revoked_at` (when `secret_kind == Key`).
    pub key_meta: Option<Vga1KeyMeta>,
    /// Certificate metadata (when `secret_kind == Certificate`).
    pub cert_meta: Option<Vga1CertMeta>,
    /// Canonical `PayloadCodec::encode` bytes (zeroizing).
    pub payload_bytes: SecretBytes,
}

impl fmt::Debug for Vga1SecretRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vga1SecretRecord")
            .field("id", &self.id)
            .field("folder_id", &self.folder_id)
            .field("secret_kind", &self.secret_kind)
            .field("path", &self.path)
            .field("title", &"[redacted]")
            .field("updated_at", &self.updated_at)
            .field("disabled", &self.disabled)
            .field("payload_bytes", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// `0x05` attachment record inside a `VGA1` archive.
pub struct Vga1AttachmentRecord {
    /// Source attachment ID.
    pub id: Id,
    /// Owning source secret ID.
    pub secret_id: Id,
    /// Attachment filename (`SecretText`).
    pub filename: SecretText,
    /// MIME content type.
    pub content_type: String,
    /// Plaintext SHA-256 digest.
    pub sha256: [u8; 32],
    /// Raw plaintext attachment bytes (`<= 16 MiB`).
    pub data: SecretBytes,
    /// Creation timestamp.
    pub created_at: Timestamp,
}

impl fmt::Debug for Vga1AttachmentRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vga1AttachmentRecord")
            .field("id", &self.id)
            .field("secret_id", &self.secret_id)
            .field("filename", &"[redacted]")
            .field("content_type", &self.content_type)
            .field("data_len", &self.data.len())
            .finish_non_exhaustive()
    }
}

/// `0x06` directional secret link record inside a `VGA1` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vga1LinkRecord {
    /// Link kind.
    pub link_kind: SecretLinkKind,
    /// Source secret ID.
    pub source_id: Id,
    /// Source secret kind.
    pub source_kind: VaultSecretKind,
    /// Target secret ID.
    pub target_id: Id,
    /// Target secret kind.
    pub target_kind: VaultSecretKind,
}

/// Decoded `VGA1` vault archive (redacted `Debug`).
pub struct Vga1Archive {
    /// Export timestamp.
    pub exported_at: Timestamp,
    /// Vault metadata header.
    pub vault: Vga1VaultHeader,
    /// Icons referenced by folders/secrets.
    pub icons: Vec<Vga1IconRecord>,
    /// Folders in the exported vault.
    pub folders: Vec<Vga1FolderRecord>,
    /// Secret entries in the exported vault.
    pub items: Vec<Vga1SecretRecord>,
    /// Encrypted-at-rest attachment plaintexts (re-sealed on import).
    pub attachments: Vec<Vga1AttachmentRecord>,
    /// Directional secret links.
    pub links: Vec<Vga1LinkRecord>,
}

impl fmt::Debug for Vga1Archive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vga1Archive")
            .field("exported_at", &self.exported_at)
            .field("vault", &self.vault)
            .field("icons_len", &self.icons.len())
            .field("folders_len", &self.folders.len())
            .field("items_len", &self.items.len())
            .field("attachments_len", &self.attachments.len())
            .field("links_len", &self.links.len())
            .finish()
    }
}

impl Vga1SecretRecord {
    /// Convert key metadata into [`KeyMetaInputDto`] for re-creation.
    #[must_use]
    pub fn key_meta_input(&self) -> Option<KeyMetaInputDto> {
        self.key_meta.as_ref().map(|km| KeyMetaInputDto {
            key_usage: km.key_usage,
            key_kind: None,
            visibility: km.visibility,
            algorithm: km.algorithm.clone(),
            fingerprint: km.fingerprint.clone(),
            public_blob: km.public_blob.clone().map(Base64Bytes),
            comment: km.comment.clone(),
        })
    }

    /// Convert cert metadata into [`CertMetaInputDto`] for re-creation.
    ///
    /// # Errors
    /// Returns [`ClientError::Decode`] if timestamp formatting fails.
    pub fn cert_meta_input(&self) -> Result<Option<CertMetaInputDto>, ClientError> {
        self.cert_meta
            .as_ref()
            .map(|cm| {
                Ok(CertMetaInputDto {
                    encoding: Some(cm.encoding),
                    fingerprint: Some(cm.fingerprint.clone()),
                    subject: cm.subject.clone(),
                    issuer: cm.issuer.clone(),
                    serial: cm.serial.clone(),
                    not_before: format_rfc3339_micros(cm.not_before)?,
                    not_after: format_rfc3339_micros(cm.not_after)?,
                })
            })
            .transpose()
    }
}

/// Extract an unlocked vault into an in-memory [`Vga1Archive`] ready for `VGA1` + `age` encoding.
///
/// # Errors
/// Returns [`ClientError`] on lock, decryption failure, or DB failure.
#[allow(clippy::too_many_lines)]
pub async fn build_vga1_archive_from_vault(
    client: &LocalVaultClient,
    vault_id: Id,
) -> Result<Vga1Archive, ClientError> {
    let vault = client.get_vault(vault_id).await?;
    let tenant_id = client.tenant_id();
    let exported_at = floor_micros(Timestamp::now_utc())?;

    let icons_raw = client.store().list_icons(tenant_id, vault_id).await?;
    let mut running_bytes: usize = 15 + 5 + 128; // header + EndOfArchive + vault header headroom
    let mut icons = Vec::with_capacity(icons_raw.len());
    for ic in icons_raw {
        let icon_bytes_len = ic.bytes.as_ref().map_or(0, Vec::len);
        running_bytes = running_bytes
            .checked_add(32 + ic.id.len() + icon_bytes_len)
            .filter(|&b| b <= MAX_ARCHIVE_BYTES)
            .ok_or(ClientError::InvalidInput("archive exceeds 64 MiB limit"))?;
        icons.push(Vga1IconRecord {
            id: ic.id,
            kind: ic.kind,
            slug: ic.slug,
            bytes: ic.bytes,
            created_at: ic.created_at,
        });
    }

    let key_slots = client.store().list_key_slots(tenant_id, vault_id).await?;
    let mut dek_cache: HashMap<u32, KeyBytes> = HashMap::new();
    let open_limits = client.open_limits();

    let folders_raw = client
        .store()
        .list_folders(tenant_id, vault_id, false)
        .await?;
    let mut folders = Vec::with_capacity(folders_raw.len());
    for f in folders_raw {
        let dek = client.unwrap_vault_dek_cached(&key_slots, &mut dek_cache, f.dek_epoch)?;
        let aad =
            ContextAad::folder_label(f.tenant_id, f.vault_id, f.id, f.dek_epoch, f.row_version)?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(dek),
            KeyKind::SymmetricKey,
            &open_limits,
            &aad,
            &f.label_cipher,
        )?;
        let Payload::FolderLabel(label) = PayloadCodec::decode(pt.expose())? else {
            return Err(ClientError::Store(StoreError::Corrupt));
        };
        running_bytes = running_bytes
            .checked_add(48 + label.name.len() + label.icon.len() + label.notes.len())
            .filter(|&b| b <= MAX_ARCHIVE_BYTES)
            .ok_or(ClientError::InvalidInput("archive exceeds 64 MiB limit"))?;
        folders.push(Vga1FolderRecord {
            id: f.id,
            parent_id: f.parent_id,
            icon_id: f.icon_id,
            name: label.name,
            icon: label.icon,
            notes: label.notes,
        });
    }

    let items_raw = client
        .store()
        .list_secrets(tenant_id, vault_id, false)
        .await?;
    if items_raw.len() > MAX_ARCHIVE_ITEMS {
        return Err(ClientError::InvalidInput("vault exceeds max archive items"));
    }

    let mut items = Vec::with_capacity(items_raw.len());
    let mut attachments = Vec::new();
    for item in items_raw {
        let dek = client.unwrap_vault_dek_cached(&key_slots, &mut dek_cache, item.dek_epoch)?;
        let meta_aad = ContextAad::secret_metadata(
            item.tenant_id,
            item.vault_id,
            item.folder_id,
            item.secret_kind,
            item.id,
            item.dek_epoch,
            item.row_version,
        )?;
        let (_hdr, meta_pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(dek),
            KeyKind::SymmetricKey,
            &open_limits,
            &meta_aad,
            &item.metadata_cipher,
        )?;
        let Payload::SecretMetadata(meta_body) = PayloadCodec::decode(meta_pt.expose())? else {
            return Err(ClientError::Store(StoreError::Corrupt));
        };

        let key_meta = if item.secret_kind == VaultSecretKind::Key {
            match client
                .store()
                .read_key_meta(tenant_id, vault_id, item.id)
                .await
            {
                Ok(km) => Some(Vga1KeyMeta {
                    key_usage: km.key_usage,
                    visibility: km.visibility,
                    algorithm: km.algorithm,
                    fingerprint: km.fingerprint,
                    public_blob: km.public_blob,
                    comment: km.comment,
                    revoked_at: km.revoked_at,
                }),
                Err(StoreError::NotFound) => None,
                Err(e) => return Err(e.into()),
            }
        } else {
            None
        };

        let cert_meta = if item.secret_kind == VaultSecretKind::Certificate {
            match client
                .store()
                .read_cert_meta(tenant_id, vault_id, item.id)
                .await
            {
                Ok(cm) => Some(Vga1CertMeta {
                    encoding: cm.encoding,
                    fingerprint: cm.fingerprint,
                    subject: cm.subject,
                    issuer: cm.issuer,
                    serial: cm.serial,
                    not_before: cm.not_before,
                    not_after: cm.not_after,
                }),
                Err(StoreError::NotFound) => None,
                Err(e) => return Err(e.into()),
            }
        } else {
            None
        };

        let payload_bytes = match client
            .reveal_secret_payload_raw(vault_id, item.id, None, false)
            .await
        {
            Ok(payload) => SecretBytes::from_slice(PayloadCodec::encode(&payload)?.expose()),
            Err(ClientError::KeyRevoked) => {
                // Key is revoked: export a public placeholder payload while preserving `key_meta.revoked_at`.
                let km = key_meta.as_ref().ok_or(ClientError::KeyRevoked)?;
                let placeholder = match km.key_usage {
                    KeyUsage::Ssh => {
                        let ssh_parsed = km.public_blob.as_ref().and_then(|blob| {
                            let alg = if km.algorithm.contains("ed25519") {
                                Some(vaelguard_core::SshKeyAlg::Ed25519)
                            } else if km.algorithm.contains("ecdsa")
                                || km.algorithm.contains("nistp256")
                            {
                                Some(vaelguard_core::SshKeyAlg::EcdsaNistP256)
                            } else if km.algorithm.contains("rsa") {
                                Some(vaelguard_core::SshKeyAlg::Rsa)
                            } else {
                                None
                            }?;
                            Some(Payload::Key(KeyBody {
                                key_usage: KeyUsage::Ssh,
                                visibility: KeyVisibility::Public,
                                algorithm: km.algorithm.clone(),
                                format: KeyBodyFormat::SshParsed {
                                    alg,
                                    pub_blob: blob.clone(),
                                    comment: km.comment.clone().unwrap_or_default(),
                                    private: None,
                                },
                            }))
                        });
                        ssh_parsed.unwrap_or_else(|| {
                            Payload::Key(KeyBody {
                                key_usage: KeyUsage::Signing,
                                visibility: KeyVisibility::Public,
                                algorithm: km.algorithm.clone(),
                                format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(
                                    b"revoked-key",
                                )),
                            })
                        })
                    }
                    other => Payload::Key(KeyBody {
                        key_usage: other,
                        visibility: KeyVisibility::Public,
                        algorithm: km.algorithm.clone(),
                        format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(b"revoked-key")),
                    }),
                };
                SecretBytes::from_slice(PayloadCodec::encode(&placeholder)?.expose())
            }
            Err(e) => return Err(e),
        };

        let tags_raw = client
            .store()
            .list_secret_tags(tenant_id, vault_id, item.id)
            .await?;
        let tags = tags_raw
            .into_iter()
            .map(|t| Vga1Tag {
                tag_key: t.tag_key,
                tag_value: t.tag_value,
            })
            .collect();

        let att_metas = client.list_secret_attachments(vault_id, item.id).await?;
        for am in att_metas {
            running_bytes = running_bytes
                .checked_add(128 + usize::try_from(am.byte_len).unwrap_or(usize::MAX))
                .filter(|&b| b <= MAX_ARCHIVE_BYTES)
                .ok_or(ClientError::InvalidInput("archive exceeds 64 MiB limit"))?;
            let (summary, data) = client.get_secret_attachment(vault_id, am.id).await?;
            attachments.push(Vga1AttachmentRecord {
                id: summary.id,
                secret_id: summary.secret_id,
                filename: summary.filename,
                content_type: summary.content_type,
                sha256: summary.sha256,
                data,
                created_at: summary.created_at,
            });
        }

        let item_est = 128
            + item.path.as_str().len()
            + meta_body.title.len()
            + meta_body.summary.len()
            + payload_bytes.len();
        running_bytes = running_bytes
            .checked_add(item_est)
            .filter(|&b| b <= MAX_ARCHIVE_BYTES)
            .ok_or(ClientError::InvalidInput("archive exceeds 64 MiB limit"))?;

        items.push(Vga1SecretRecord {
            id: item.id,
            folder_id: item.folder_id,
            secret_kind: item.secret_kind,
            path: item.path,
            icon_id: item.icon_id,
            title: meta_body.title,
            summary: meta_body.summary,
            meta_tags: meta_body.tags,
            created_at: item.created_at,
            updated_at: item.updated_at,
            disabled: item.disabled,
            expires_at: item.expires_at,
            tags,
            key_meta,
            cert_meta,
            payload_bytes,
        });
    }

    let links_raw = client.store().list_vault_links(tenant_id, vault_id).await?;
    running_bytes = running_bytes
        .checked_add(links_raw.len().saturating_mul(40))
        .filter(|&b| b <= MAX_ARCHIVE_BYTES)
        .ok_or(ClientError::InvalidInput("archive exceeds 64 MiB limit"))?;
    let _ = running_bytes;
    let links = links_raw
        .into_iter()
        .map(|l| Vga1LinkRecord {
            link_kind: l.link_kind,
            source_id: l.source_id,
            source_kind: l.source_kind,
            target_id: l.target_id,
            target_kind: l.target_kind,
        })
        .collect();

    Ok(Vga1Archive {
        exported_at,
        vault: Vga1VaultHeader {
            slug: vault.slug,
            name: vault.name,
            kind: vault.vault_kind,
            description: vault.description,
        },
        icons,
        folders,
        items,
        attachments,
        links,
    })
}

/// Encode a [`Vga1Archive`] into a single exact-sized zeroizing `VGA1` binary buffer (`<= 64 MiB`,
/// zero heap reallocations after writing secrets).
///
/// # Errors
/// Returns [`ClientError`] on oversized archive or invalid fields.
#[allow(clippy::too_many_lines)]
pub fn encode_vga1_archive(archive: &Vga1Archive) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    if archive.items.len() > MAX_ARCHIVE_ITEMS {
        return Err(ClientError::InvalidInput("archive item limit exceeded"));
    }

    let exported_at_micros = timestamp_to_unix_micros(archive.exported_at)?;

    let check_u16 = |len: usize| -> Result<usize, ClientError> {
        u16::try_from(len)
            .map(|_| len)
            .map_err(|_| ClientError::InvalidInput("field exceeds u16"))
    };
    let check_u32 = |len: usize| -> Result<usize, ClientError> {
        u32::try_from(len)
            .map(|_| len)
            .map_err(|_| ClientError::InvalidInput("field exceeds u32"))
    };
    let check_rec = |len: usize| -> Result<usize, ClientError> {
        if len > MAX_ARCHIVE_RECORD_BYTES {
            return Err(ClientError::InvalidInput("archive record exceeds bound"));
        }
        let _ = u32::try_from(len)
            .map_err(|_| ClientError::InvalidInput("archive record too large"))?;
        Ok(len)
    };
    let opt_u16_str_len = |s: Option<&str>| -> Result<usize, ClientError> {
        match s {
            Some(v) => Ok(1 + 2 + check_u16(v.len())?),
            None => Ok(1),
        }
    };

    let mut total_len: usize = 15; // magic(4) + version(1) + flags(2) + exported_at(8)

    // 0x01 VaultHeader size
    let vault_rec_len = check_rec(
        2 + check_u16(archive.vault.slug.as_str().len())?
            + 2
            + check_u16(archive.vault.name.len())?
            + 1
            + opt_u16_str_len(archive.vault.description.as_deref())?,
    )?;
    total_len = total_len
        .checked_add(5 + vault_rec_len)
        .filter(|&n| n <= MAX_ARCHIVE_BYTES)
        .ok_or(ClientError::InvalidInput("archive exceeds 64 MiB limit"))?;

    // 0x02 IconRecord sizes
    let mut icon_rec_lens = Vec::with_capacity(archive.icons.len());
    for ic in &archive.icons {
        let bytes_len = ic.bytes.as_deref().unwrap_or(&[]).len();
        let rec_len = check_rec(
            2 + check_u16(ic.id.len())?
                + 1
                + opt_u16_str_len(ic.slug.as_ref().map(VaultSlug::as_str))?
                + 4
                + check_u32(bytes_len)?
                + 8,
        )?;
        let _ = timestamp_to_unix_micros(ic.created_at)?;
        total_len = total_len
            .checked_add(5 + rec_len)
            .filter(|&n| n <= MAX_ARCHIVE_BYTES)
            .ok_or(ClientError::InvalidInput("archive exceeds 64 MiB limit"))?;
        icon_rec_lens.push(rec_len);
    }

    // 0x03 FolderRecord sizes (pre-encode folder labels into SecretBytes)
    let mut encoded_folder_labels = Vec::with_capacity(archive.folders.len());
    let mut folder_rec_lens = Vec::with_capacity(archive.folders.len());
    for f in &archive.folders {
        let label_bytes = PayloadCodec::encode(&Payload::FolderLabel(FolderLabelBody {
            name: f.name.clone(),
            icon: f.icon.clone(),
            notes: f.notes.clone(),
        }))?;
        let rec_len = check_rec(
            16 + if f.parent_id.is_some() { 17 } else { 1 }
                + opt_u16_str_len(f.icon_id.as_deref())?
                + 4
                + check_u32(label_bytes.expose().len())?,
        )?;
        total_len = total_len
            .checked_add(5 + rec_len)
            .filter(|&n| n <= MAX_ARCHIVE_BYTES)
            .ok_or(ClientError::InvalidInput("archive exceeds 64 MiB limit"))?;
        encoded_folder_labels.push(label_bytes);
        folder_rec_lens.push(rec_len);
    }

    // 0x04 ItemRecord sizes
    let mut item_rec_lens = Vec::with_capacity(archive.items.len());
    for it in &archive.items {
        let _ = u16::try_from(it.meta_tags.len())
            .map_err(|_| ClientError::InvalidInput("too many meta tags"))?;
        let _ = u16::try_from(it.tags.len())
            .map_err(|_| ClientError::InvalidInput("too many item tags"))?;
        let _ = timestamp_to_unix_micros(it.created_at)?;
        let _ = timestamp_to_unix_micros(it.updated_at)?;
        if let Some(exp) = it.expires_at {
            let _ = timestamp_to_unix_micros(exp)?;
        }

        let mut rec_len = 16
            + if it.folder_id.is_some() { 17 } else { 1 }
            + 1
            + 2
            + check_u16(it.path.as_str().len())?
            + opt_u16_str_len(it.icon_id.as_deref())?
            + 2
            + check_u16(it.title.as_bytes().len())?
            + 2
            + check_u16(it.summary.as_bytes().len())?
            + 2;
        for mt in &it.meta_tags {
            rec_len += 2 + check_u16(mt.as_bytes().len())?;
        }
        rec_len += 8 + 8 + 1 + if it.expires_at.is_some() { 9 } else { 1 } + 2;
        for t in &it.tags {
            rec_len += 2 + check_u16(t.tag_key.len())? + opt_u16_str_len(t.tag_value.as_deref())?;
        }
        rec_len += match &it.key_meta {
            Some(km) => {
                if let Some(ts) = km.revoked_at {
                    let _ = timestamp_to_unix_micros(ts)?;
                }
                1 + 1
                    + 1
                    + 2
                    + check_u16(km.algorithm.len())?
                    + 2
                    + check_u16(km.fingerprint.len())?
                    + match &km.public_blob {
                        Some(b) => 1 + 4 + check_u32(b.len())?,
                        None => 1,
                    }
                    + opt_u16_str_len(km.comment.as_deref())?
                    + if km.revoked_at.is_some() { 9 } else { 1 }
            }
            None => 1,
        };
        rec_len += match &it.cert_meta {
            Some(cm) => {
                let _ = timestamp_to_unix_micros(cm.not_before)?;
                let _ = timestamp_to_unix_micros(cm.not_after)?;
                1 + 1
                    + 2
                    + check_u16(cm.fingerprint.len())?
                    + 2
                    + check_u16(cm.subject.len())?
                    + 2
                    + check_u16(cm.issuer.len())?
                    + 2
                    + check_u16(cm.serial.len())?
                    + 8
                    + 8
            }
            None => 1,
        };
        rec_len += 4 + check_u32(it.payload_bytes.expose().len())?;
        let rec_len = check_rec(rec_len)?;
        total_len = total_len
            .checked_add(5 + rec_len)
            .filter(|&n| n <= MAX_ARCHIVE_BYTES)
            .ok_or(ClientError::InvalidInput("archive exceeds 64 MiB limit"))?;
        item_rec_lens.push(rec_len);
    }

    // 0x05 AttachmentRecord sizes
    let mut att_rec_lens = Vec::with_capacity(archive.attachments.len());
    for att in &archive.attachments {
        let _ = u8::try_from(att.content_type.len())
            .map_err(|_| ClientError::InvalidInput("content_type too long"))?;
        let _ = timestamp_to_unix_micros(att.created_at)?;
        let rec_len = check_rec(
            16 + 16
                + 2
                + check_u16(att.filename.as_bytes().len())?
                + 1
                + att.content_type.len()
                + 32
                + 4
                + check_u32(att.data.expose().len())?
                + 8,
        )?;
        total_len = total_len
            .checked_add(5 + rec_len)
            .filter(|&n| n <= MAX_ARCHIVE_BYTES)
            .ok_or(ClientError::InvalidInput("archive exceeds 64 MiB limit"))?;
        att_rec_lens.push(rec_len);
    }

    // 0x06 LinkRecord sizes (35B each) + 0xFF EndOfArchive (5B)
    let links_bytes = archive
        .links
        .len()
        .checked_mul(5 + 35)
        .ok_or(ClientError::InvalidInput("archive exceeds 64 MiB limit"))?;
    total_len = total_len
        .checked_add(links_bytes)
        .and_then(|n| n.checked_add(5))
        .filter(|&n| n <= MAX_ARCHIVE_BYTES)
        .ok_or(ClientError::InvalidInput("archive exceeds 64 MiB limit"))?;

    // Single exact-sized Zeroizing<Vec<u8>> allocation — zero reallocations!
    let mut out = Zeroizing::new(Vec::with_capacity(total_len));
    out.extend_from_slice(&VGA1_MAGIC);
    out.push(VGA1_VERSION);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&exported_at_micros.to_le_bytes());

    // 0x01 VaultHeader
    push_record_header(&mut out, REC_VAULT_HEADER, vault_rec_len)?;
    push_u16_str(&mut out, archive.vault.slug.as_str())?;
    push_u16_str(&mut out, &archive.vault.name)?;
    out.push(vault_kind_to_u8(archive.vault.kind));
    push_opt_u16_str(&mut out, archive.vault.description.as_deref())?;

    // 0x02 IconRecord
    for (ic, rec_len) in archive.icons.iter().zip(icon_rec_lens) {
        push_record_header(&mut out, REC_ICON, rec_len)?;
        push_u16_str(&mut out, &ic.id)?;
        out.push(match ic.kind {
            VaultIconKind::BuiltIn => 0,
            VaultIconKind::CustomPng => 1,
        });
        push_opt_u16_str(&mut out, ic.slug.as_ref().map(VaultSlug::as_str))?;
        let bytes = ic.bytes.as_deref().unwrap_or(&[]);
        push_u32_bytes(&mut out, bytes)?;
        out.extend_from_slice(&timestamp_to_unix_micros(ic.created_at)?.to_le_bytes());
    }

    // 0x03 FolderRecord
    for ((f, label_bytes), rec_len) in archive
        .folders
        .iter()
        .zip(encoded_folder_labels.iter())
        .zip(folder_rec_lens)
    {
        push_record_header(&mut out, REC_FOLDER, rec_len)?;
        out.extend_from_slice(f.id.as_bytes());
        push_opt_id(&mut out, f.parent_id);
        push_opt_u16_str(&mut out, f.icon_id.as_deref())?;
        push_u32_bytes(&mut out, label_bytes.expose())?;
    }

    // 0x04 SecretRecord
    for (it, rec_len) in archive.items.iter().zip(item_rec_lens) {
        push_record_header(&mut out, REC_ITEM, rec_len)?;
        out.extend_from_slice(it.id.as_bytes());
        push_opt_id(&mut out, it.folder_id);
        out.push(it.secret_kind.profile_tag());
        push_u16_str(&mut out, it.path.as_str())?;
        push_opt_u16_str(&mut out, it.icon_id.as_deref())?;
        push_u16_bytes(&mut out, it.title.as_bytes())?;
        push_u16_bytes(&mut out, it.summary.as_bytes())?;
        let meta_tag_cnt = u16::try_from(it.meta_tags.len())
            .map_err(|_| ClientError::InvalidInput("too many meta tags"))?;
        out.extend_from_slice(&meta_tag_cnt.to_le_bytes());
        for mt in &it.meta_tags {
            push_u16_bytes(&mut out, mt.as_bytes())?;
        }
        out.extend_from_slice(&timestamp_to_unix_micros(it.created_at)?.to_le_bytes());
        out.extend_from_slice(&timestamp_to_unix_micros(it.updated_at)?.to_le_bytes());
        out.push(u8::from(it.disabled));
        match it.expires_at {
            Some(exp) => {
                out.push(1);
                out.extend_from_slice(&timestamp_to_unix_micros(exp)?.to_le_bytes());
            }
            None => out.push(0),
        }
        let tag_cnt = u16::try_from(it.tags.len())
            .map_err(|_| ClientError::InvalidInput("too many item tags"))?;
        out.extend_from_slice(&tag_cnt.to_le_bytes());
        for t in &it.tags {
            push_u16_str(&mut out, &t.tag_key)?;
            push_opt_u16_str(&mut out, t.tag_value.as_deref())?;
        }
        match &it.key_meta {
            Some(km) => {
                out.push(1);
                out.push(km.key_usage.to_byte());
                out.push(match km.visibility {
                    KeyVisibility::Public => 0,
                    KeyVisibility::Private => 1,
                });
                push_u16_str(&mut out, &km.algorithm)?;
                push_u16_str(&mut out, &km.fingerprint)?;
                match &km.public_blob {
                    Some(b) => {
                        out.push(1);
                        push_u32_bytes(&mut out, b)?;
                    }
                    None => out.push(0),
                }
                push_opt_u16_str(&mut out, km.comment.as_deref())?;
                match km.revoked_at {
                    Some(ts) => {
                        out.push(1);
                        out.extend_from_slice(&timestamp_to_unix_micros(ts)?.to_le_bytes());
                    }
                    None => out.push(0),
                }
            }
            None => out.push(0),
        }
        match &it.cert_meta {
            Some(cm) => {
                out.push(1);
                out.push(cm.encoding.to_byte());
                push_u16_str(&mut out, &cm.fingerprint)?;
                push_u16_str(&mut out, &cm.subject)?;
                push_u16_str(&mut out, &cm.issuer)?;
                push_u16_str(&mut out, &cm.serial)?;
                out.extend_from_slice(&timestamp_to_unix_micros(cm.not_before)?.to_le_bytes());
                out.extend_from_slice(&timestamp_to_unix_micros(cm.not_after)?.to_le_bytes());
            }
            None => out.push(0),
        }
        push_u32_bytes(&mut out, it.payload_bytes.expose())?;
    }

    // 0x05 AttachmentRecord
    for (att, rec_len) in archive.attachments.iter().zip(att_rec_lens) {
        push_record_header(&mut out, REC_ATTACHMENT, rec_len)?;
        out.extend_from_slice(att.id.as_bytes());
        out.extend_from_slice(att.secret_id.as_bytes());
        push_u16_bytes(&mut out, att.filename.as_bytes())?;
        let ct_len = u8::try_from(att.content_type.len())
            .map_err(|_| ClientError::InvalidInput("content_type too long"))?;
        out.push(ct_len);
        out.extend_from_slice(att.content_type.as_bytes());
        out.extend_from_slice(&att.sha256);
        push_u32_bytes(&mut out, att.data.expose())?;
        out.extend_from_slice(&timestamp_to_unix_micros(att.created_at)?.to_le_bytes());
    }

    // 0x06 LinkRecord
    for l in &archive.links {
        push_record_header(&mut out, REC_LINK, 35)?;
        out.push(match l.link_kind {
            SecretLinkKind::CertKey => 1,
            SecretLinkKind::LoginSshKey => 2,
            SecretLinkKind::RotatesWith => 3,
            SecretLinkKind::Passphrase => 4,
            SecretLinkKind::LoginPasskey => 5,
        });
        out.extend_from_slice(l.source_id.as_bytes());
        out.push(l.source_kind.profile_tag());
        out.extend_from_slice(l.target_id.as_bytes());
        out.push(l.target_kind.profile_tag());
    }

    // 0xFF EndOfArchive
    push_record_header(&mut out, REC_END_OF_ARCHIVE, 0)?;

    debug_assert_eq!(out.len(), total_len);
    Ok(out)
}

/// Pure, bounded decoder for `VGA1` archive byte streams (`<= 64 MiB`, `<= 10_000` items).
///
/// Re-validates every decoded `FolderLabelBody`, `Payload`, `AttachmentMetaBody`, custom PNG icon
/// (`validate_and_normalize_icon`), tag, path, slug, and `EndOfArchive` sentinel (zero trailing bytes).
///
/// # Errors
/// Returns [`ClientError`] on malformed framing, oversized records, invalid images/payloads, or
/// missing `EndOfArchive`.
#[allow(clippy::too_many_lines)]
pub fn decode_vga1_archive(bytes: &[u8]) -> Result<Vga1Archive, ClientError> {
    if bytes.len() < 15 || bytes.len() > MAX_ARCHIVE_BYTES {
        return Err(ClientError::Decode);
    }
    if bytes[..4] != VGA1_MAGIC || bytes[4] != VGA1_VERSION {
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
    let mut vault: Option<Vga1VaultHeader> = None;
    let mut icons = Vec::new();
    let mut folders = Vec::new();
    let mut items = Vec::new();
    let mut attachments = Vec::new();
    let mut links = Vec::new();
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
                let slug_s = r.read_u16_str(1, 64)?;
                let slug = VaultSlug::parse(&slug_s)?;
                let name = r.read_u16_str(1, 128)?;
                let kind = u8_to_vault_kind(r.read_u8()?)?;
                let description = match r.read_u8()? {
                    0 => None,
                    1 => Some(r.read_u16_str(0, 512)?),
                    _ => return Err(ClientError::Decode),
                };
                r.finish()?;
                vault = Some(Vga1VaultHeader {
                    slug,
                    name,
                    kind,
                    description,
                });
            }
            REC_ICON => {
                if icons.len() >= 512 {
                    return Err(ClientError::Decode);
                }
                let mut r = SliceReader::new(rec);
                let id = r.read_u16_str(1, 64)?;
                validate_icon_id(&id)?;
                let kind = match r.read_u8()? {
                    0 => VaultIconKind::BuiltIn,
                    1 => VaultIconKind::CustomPng,
                    _ => return Err(ClientError::Decode),
                };
                let slug = match r.read_u8()? {
                    0 => None,
                    1 => Some(VaultSlug::parse(&r.read_u16_str(1, 64)?)?),
                    _ => return Err(ClientError::Decode),
                };
                let raw_bytes = r.read_u32_bytes(131_072)?;
                let created_at = micros_to_timestamp(r.read_i64()?)?;
                r.finish()?;

                let (norm_bytes, width, height, sha256) = match kind {
                    VaultIconKind::BuiltIn => {
                        if !raw_bytes.is_empty() {
                            return Err(ClientError::Decode);
                        }
                        (None, None, None, None)
                    }
                    VaultIconKind::CustomPng => {
                        let norm = validate_and_normalize_icon(&raw_bytes)
                            .map_err(|_| ClientError::Decode)?;
                        (
                            Some(norm.png_bytes),
                            Some(norm.width),
                            Some(norm.height),
                            Some(norm.sha256),
                        )
                    }
                };
                let check_icon = VaultIcon {
                    id: id.clone(),
                    tenant_id: Id::nil(),
                    vault_id: Id::nil(),
                    kind,
                    slug: slug.clone(),
                    sha256,
                    width,
                    height,
                    bytes: norm_bytes.clone(),
                    created_at,
                };
                check_icon.validate().map_err(|_| ClientError::Decode)?;
                icons.push(Vga1IconRecord {
                    id,
                    kind,
                    slug,
                    bytes: norm_bytes,
                    created_at,
                });
            }
            REC_FOLDER => {
                if folders.len() >= MAX_ARCHIVE_ITEMS {
                    return Err(ClientError::Decode);
                }
                let mut r = SliceReader::new(rec);
                let id = r.read_id()?;
                let parent_id = r.read_opt_id()?;
                let icon_id = r.read_opt_u16_str(1, 64)?;
                if let Some(ref ic) = icon_id {
                    validate_icon_id(ic)?;
                }
                let label_bytes = r.read_u32_bytes(65_536)?;
                r.finish()?;
                let Payload::FolderLabel(label) = PayloadCodec::decode(&label_bytes)? else {
                    return Err(ClientError::Decode);
                };
                folders.push(Vga1FolderRecord {
                    id,
                    parent_id,
                    icon_id,
                    name: label.name,
                    icon: label.icon,
                    notes: label.notes,
                });
            }
            REC_ITEM => {
                if items.len() >= MAX_ARCHIVE_ITEMS {
                    return Err(ClientError::Decode);
                }
                let mut r = SliceReader::new(rec);
                let id = r.read_id()?;
                let folder_id = r.read_opt_id()?;
                let secret_kind = u8_to_secret_kind(r.read_u8()?)?;
                let path = VaultPath::parse(&r.read_u16_str(1, 1024)?)?;
                let icon_id = r.read_opt_u16_str(1, 64)?;
                if let Some(ref ic) = icon_id {
                    validate_icon_id(ic)?;
                }
                let title = r.read_u16_secret_text(0, 512)?;
                let summary = r.read_u16_secret_text(0, 512)?;
                let meta_tag_cnt = usize::from(r.read_u16()?);
                if meta_tag_cnt > 32 {
                    return Err(ClientError::Decode);
                }
                let mut meta_tags = Vec::with_capacity(meta_tag_cnt);
                for _ in 0..meta_tag_cnt {
                    meta_tags.push(r.read_u16_secret_text(0, 128)?);
                }
                let created_at = micros_to_timestamp(r.read_i64()?)?;
                let updated_at = micros_to_timestamp(r.read_i64()?)?;
                let disabled = match r.read_u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(ClientError::Decode),
                };
                let expires_at = match r.read_u8()? {
                    0 => None,
                    1 => Some(micros_to_timestamp(r.read_i64()?)?),
                    _ => return Err(ClientError::Decode),
                };
                let tag_cnt = usize::from(r.read_u16()?);
                if tag_cnt > 32 {
                    return Err(ClientError::Decode);
                }
                let mut tags = Vec::with_capacity(tag_cnt);
                for _ in 0..tag_cnt {
                    let tag_key = r.read_u16_str(1, 64)?;
                    validate_tag_key(&tag_key)?;
                    let tag_value = match r.read_u8()? {
                        0 => None,
                        1 => {
                            let val = r.read_u16_str(0, 128)?;
                            validate_tag_value(&val)?;
                            Some(val)
                        }
                        _ => return Err(ClientError::Decode),
                    };
                    tags.push(Vga1Tag { tag_key, tag_value });
                }
                let key_meta = match r.read_u8()? {
                    0 => None,
                    1 => {
                        let key_usage =
                            KeyUsage::from_byte(r.read_u8()?).ok_or(ClientError::Decode)?;
                        let visibility = match r.read_u8()? {
                            0 => KeyVisibility::Public,
                            1 => KeyVisibility::Private,
                            _ => return Err(ClientError::Decode),
                        };
                        let algorithm = r.read_u16_str(1, 64)?;
                        let fingerprint = r.read_u16_str(1, 128)?;
                        let public_blob = match r.read_u8()? {
                            0 => None,
                            1 => Some(r.read_u32_bytes(16_384)?),
                            _ => return Err(ClientError::Decode),
                        };
                        let comment = r.read_opt_u16_str(0, 256)?;
                        let revoked_at = match r.read_u8()? {
                            0 => None,
                            1 => Some(micros_to_timestamp(r.read_i64()?)?),
                            _ => return Err(ClientError::Decode),
                        };
                        Some(Vga1KeyMeta {
                            key_usage,
                            visibility,
                            algorithm,
                            fingerprint,
                            public_blob,
                            comment,
                            revoked_at,
                        })
                    }
                    _ => return Err(ClientError::Decode),
                };
                let cert_meta = match r.read_u8()? {
                    0 => None,
                    1 => {
                        let encoding =
                            CertEncoding::from_byte(r.read_u8()?).ok_or(ClientError::Decode)?;
                        let fingerprint = r.read_u16_str(1, 128)?;
                        let subject = r.read_u16_str(0, 512)?;
                        let issuer = r.read_u16_str(0, 512)?;
                        let serial = r.read_u16_str(0, 128)?;
                        let not_before = micros_to_timestamp(r.read_i64()?)?;
                        let not_after = micros_to_timestamp(r.read_i64()?)?;
                        Some(Vga1CertMeta {
                            encoding,
                            fingerprint,
                            subject,
                            issuer,
                            serial,
                            not_before,
                            not_after,
                        })
                    }
                    _ => return Err(ClientError::Decode),
                };
                let raw_payload = r.read_u32_secret_bytes(65_536)?;
                r.finish()?;
                if key_meta.is_some() && secret_kind != VaultSecretKind::Key {
                    return Err(ClientError::Decode);
                }
                if cert_meta.is_some() && secret_kind != VaultSecretKind::Certificate {
                    return Err(ClientError::Decode);
                }
                // Validate payload matches secret_kind and canonical binary codec rules.
                let decoded_payload =
                    PayloadCodec::decode_for_secret_kind(raw_payload.expose(), secret_kind)?;
                let canonical_payload = PayloadCodec::encode(&decoded_payload)?;

                items.push(Vga1SecretRecord {
                    id,
                    folder_id,
                    secret_kind,
                    path,
                    icon_id,
                    title,
                    summary,
                    meta_tags,
                    created_at,
                    updated_at,
                    disabled,
                    expires_at,
                    tags,
                    key_meta,
                    cert_meta,
                    payload_bytes: canonical_payload,
                });
            }
            REC_ATTACHMENT => {
                if attachments.len() >= MAX_ARCHIVE_ITEMS {
                    return Err(ClientError::Decode);
                }
                let mut r = SliceReader::new(rec);
                let id = r.read_id()?;
                let secret_id = r.read_id()?;
                let filename = r.read_u16_secret_text(1, 256)?;
                let ct_len = usize::from(r.read_u8()?);
                let content_type = r.read_str_len(ct_len, 1, 128)?;
                let sha256 = r.read_bytes32()?;
                let max_att =
                    usize::try_from(MAX_ATTACHMENT_BYTES).map_err(|_| ClientError::Decode)?;
                let data = r.read_u32_secret_bytes(max_att)?;
                let created_at = micros_to_timestamp(r.read_i64()?)?;
                r.finish()?;

                // Validate attachment filename & content_type via AttachmentMetaBody codec.
                let meta_check = AttachmentMetaBody {
                    filename: filename.clone(),
                    content_type: content_type.clone(),
                    byte_len: data.len() as u64,
                    sha256,
                };
                let _ = PayloadCodec::encode(&Payload::AttachmentMeta(meta_check))?;
                let actual_sha: [u8; 32] = Sha256::digest(data.expose()).into();
                if actual_sha != sha256 {
                    return Err(ClientError::Decode);
                }

                attachments.push(Vga1AttachmentRecord {
                    id,
                    secret_id,
                    filename,
                    content_type,
                    sha256,
                    data,
                    created_at,
                });
            }
            REC_LINK => {
                if links.len() >= MAX_ARCHIVE_ITEMS {
                    return Err(ClientError::Decode);
                }
                let mut r = SliceReader::new(rec);
                let link_kind = match r.read_u8()? {
                    1 => SecretLinkKind::CertKey,
                    2 => SecretLinkKind::LoginSshKey,
                    3 => SecretLinkKind::RotatesWith,
                    4 => SecretLinkKind::Passphrase,
                    5 => SecretLinkKind::LoginPasskey,
                    _ => return Err(ClientError::Decode),
                };
                let source_id = r.read_id()?;
                let source_kind = u8_to_secret_kind(r.read_u8()?)?;
                let target_id = r.read_id()?;
                let target_kind = u8_to_secret_kind(r.read_u8()?)?;
                r.finish()?;
                links.push(Vga1LinkRecord {
                    link_kind,
                    source_id,
                    source_kind,
                    target_id,
                    target_kind,
                });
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
    Ok(Vga1Archive {
        exported_at,
        vault,
        icons,
        folders,
        items,
        attachments,
        links,
    })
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
    sink: W,
) -> Result<W, ClientError> {
    let encryptor = build_age_encryptor(target)?;
    let format = if armored {
        Format::AsciiArmor
    } else {
        Format::Binary
    };
    let armor_writer = ArmoredWriter::wrap_output(sink, format)
        .map_err(|_| ClientError::Age("failed initializing age armor writer"))?;
    let mut stream_writer = encryptor
        .wrap_output(armor_writer)
        .map_err(|_| ClientError::Age("failed initializing age encryptor"))?;
    stream_writer
        .write_all(plaintext)
        .map_err(|_| ClientError::Age("failed writing age ciphertext stream"))?;
    let armor_writer = stream_writer
        .finish()
        .map_err(|_| ClientError::Age("failed finishing age ciphertext stream"))?;
    armor_writer
        .finish()
        .map_err(|_| ClientError::Age("failed finishing age armor stream"))
}

fn build_age_encryptor(target: &AgeExportTarget) -> Result<age::Encryptor, ClientError> {
    match target {
        AgeExportTarget::X25519Recipients(recips) => {
            if recips.is_empty() || recips.len() > 64 {
                return Err(ClientError::InvalidInput("invalid recipient count"));
            }
            // `age` 0.13 deprecates classic X25519 recipients in favor of `age::pq`; retained for compatibility.
            #[allow(deprecated)]
            let mut parsed = Vec::with_capacity(recips.len());
            for s in recips {
                #[allow(deprecated)]
                let r: age::x25519::Recipient = s
                    .trim()
                    .parse()
                    .map_err(|_| ClientError::InvalidInput("invalid age X25519 recipient"))?;
                parsed.push(r);
            }
            let refs = parsed.iter().map(|r| r as &dyn age::Recipient);
            age::Encryptor::with_recipients(refs)
                .map_err(|_| ClientError::Age("failed constructing X25519 age encryptor"))
        }
        AgeExportTarget::SshRecipients(recips) => {
            if recips.is_empty() || recips.len() > 64 {
                return Err(ClientError::InvalidInput("invalid SSH recipient count"));
            }
            // `age` 0.13 deprecates SSH recipients in favor of `age::pq`; retained for compatibility.
            #[allow(deprecated)]
            let mut parsed = Vec::with_capacity(recips.len());
            for s in recips {
                #[allow(deprecated)]
                let r: age::ssh::Recipient = s
                    .trim()
                    .parse()
                    .map_err(|_| ClientError::InvalidInput("invalid age SSH recipient"))?;
                parsed.push(r);
            }
            let refs = parsed.iter().map(|r| r as &dyn age::Recipient);
            age::Encryptor::with_recipients(refs)
                .map_err(|_| ClientError::Age("failed constructing SSH age encryptor"))
        }
        AgeExportTarget::Passphrase(pass) => {
            if pass.is_empty() {
                return Err(ClientError::InvalidInput("empty age passphrase"));
            }
            let secret = SecretString::from(Box::<str>::from(pass.as_str()));
            let mut recip = age::scrypt::Recipient::new(secret);
            // Cap work factor at <= 18 for fast, DoS-safe portable exports (decryptor caps at 20).
            recip.set_work_factor(16);
            age::Encryptor::with_recipients(std::iter::once(&recip as &dyn age::Recipient))
                .map_err(|_| ClientError::Age("failed constructing passphrase age encryptor"))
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
    raw_reader: R,
    identity: &AgeImportIdentity,
    max_work_factor: u8,
) -> Result<SecretBytes, ClientError> {
    const CHUNK_CAP: usize = 65_536;
    let reader = ArmoredReader::new(raw_reader);
    let decryptor =
        age::Decryptor::new(reader).map_err(|_| ClientError::Age("invalid age header or armor"))?;

    let mut plain_reader = match identity {
        AgeImportIdentity::X25519Identity(sec) => {
            let id: age::x25519::Identity = sec
                .as_str()
                .trim()
                .parse()
                .map_err(|_| ClientError::Age("invalid age X25519 identity"))?;
            decryptor
                .decrypt(std::iter::once(&id as &dyn age::Identity))
                .map_err(|_| ClientError::Age("age X25519 decryption failed"))?
        }
        AgeImportIdentity::Passphrase(pass) => {
            let secret = SecretString::from(Box::<str>::from(pass.as_str()));
            let mut id = age::scrypt::Identity::new(secret);
            id.set_max_work_factor(max_work_factor.min(MAX_SCRYPT_WORK_FACTOR));
            decryptor
                .decrypt(std::iter::once(&id as &dyn age::Identity))
                .map_err(|_| ClientError::Age("age passphrase decryption failed"))?
        }
        AgeImportIdentity::SshIdentityText(pem) => {
            let id = parse_ssh_identity_str(pem.as_str(), None)?;
            decryptor
                .decrypt(std::iter::once(&id as &dyn age::Identity))
                .map_err(|_| ClientError::Age("age SSH decryption failed"))?
        }
        AgeImportIdentity::SshIdentityFile(path) => {
            let pem = read_bounded_ssh_identity_file(path)?;
            let id = parse_ssh_identity_str(&pem, None)?;
            decryptor
                .decrypt(std::iter::once(&id as &dyn age::Identity))
                .map_err(|_| ClientError::Age("age SSH decryption failed"))?
        }
    };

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

fn parse_ssh_identity_str(
    pem: &str,
    filename: Option<String>,
) -> Result<age::ssh::Identity, ClientError> {
    if pem.len() > MAX_SSH_IDENTITY_FILE_BYTES {
        return Err(ClientError::InvalidInput("SSH identity exceeds 64 KiB"));
    }
    let id = age::ssh::Identity::from_buffer(
        BufReader::new(std::io::Cursor::new(pem.as_bytes())),
        filename,
    )
    .map_err(|_| ClientError::Age("invalid SSH private key identity"))?;
    if matches!(id, age::ssh::Identity::Unsupported(_)) {
        return Err(ClientError::Age("unsupported SSH private key type"));
    }
    Ok(id)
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

/// Export an entire vault (`vault_id`) as an `age`-encrypted `VGA1` archive written atomically
/// to `out_path` (`0600` temp file -> `sync_all` -> atomic rename, zero plaintext temp files).
///
/// # Errors
/// Returns [`ClientError`] on lock, encryption, invalid path, or I/O failure.
pub async fn export_vault_age(
    client: &LocalVaultClient,
    vault_id: Id,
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
    let archive = build_vga1_archive_from_vault(client, vault_id).await?;
    let out_owned = out_path.to_path_buf();
    let target_owned = target.clone();

    tokio::task::spawn_blocking(move || -> Result<(), ClientError> {
        let vga1_bytes = encode_vga1_archive(&archive)?;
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
            let f = write_encrypted_age_stream(&vga1_bytes, &target_owned, armored, f)?;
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

/// Decrypt an `age`-encrypted `VGA1` archive at `archive_path` and merge it into `vault_slug` in `client`.
///
/// # Errors
/// Returns [`ClientError`] on lock, decryption, archive validation, or merge failure.
pub async fn import_vault_age(
    client: &LocalVaultClient,
    vault_slug: &str,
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

    let archive = tokio::task::spawn_blocking(move || -> Result<Vga1Archive, ClientError> {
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
        decode_vga1_archive(plain.expose())
    })
    .await
    .map_err(|_| ClientError::Io("age import task failed"))??;

    merge_vga1_archive(client, &archive, vault_slug, strategy).await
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

const fn vault_kind_to_u8(k: VaultKind) -> u8 {
    match k {
        VaultKind::Personal => 1,
        VaultKind::Shared => 2,
        VaultKind::Service => 3,
    }
}

fn u8_to_vault_kind(b: u8) -> Result<VaultKind, ClientError> {
    match b {
        1 => Ok(VaultKind::Personal),
        2 => Ok(VaultKind::Shared),
        3 => Ok(VaultKind::Service),
        _ => Err(ClientError::Decode),
    }
}

fn u8_to_secret_kind(b: u8) -> Result<VaultSecretKind, ClientError> {
    match b {
        0x01 => Ok(VaultSecretKind::Secret),
        0x02 => Ok(VaultSecretKind::Login),
        0x03 => Ok(VaultSecretKind::Certificate),
        0x04 => Ok(VaultSecretKind::Key),
        0x05 => Ok(VaultSecretKind::Note),
        0x06 => Ok(VaultSecretKind::Passkey),
        _ => Err(ClientError::Decode),
    }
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

    fn read_u16_secret_text(&mut self, min: usize, max: usize) -> Result<SecretText, ClientError> {
        let len = usize::from(self.read_u16()?);
        if len < min || len > max {
            return Err(ClientError::Decode);
        }
        SecretText::from_utf8(self.take(len)?).map_err(|_| ClientError::Decode)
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
