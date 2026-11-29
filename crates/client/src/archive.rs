//! `VGA1` binary portable vault archive format and `age` (`0.12.1`) encrypted import/export.
//!
//! Supports:
//! - Native `age` X25519 recipients/identities (`age1...` / `AGE-SECRET-KEY-1...`)
//! - SSH recipients/identities (`ssh-ed25519` / `ssh-rsa`)
//! - Scrypt passphrase encryption/decryption (work factor strictly capped `<= 20` against `DoS`)
//! - Direct streaming encryption to `0600` temp file + `fsync` + atomic rename (zero plaintext temp files)

use std::fmt;
use std::fs::OpenOptions;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};

use age::armor::{ArmoredReader, ArmoredWriter, Format};
use age::secrecy::SecretString;
use sha2::{Digest, Sha256};
use vaelsguard_core::api::{Base64Bytes, CertMetaInputDto, KeyMetaInputDto};
use vaelsguard_core::{
    AttachmentMetaBody, CertEncoding, FolderLabelBody, Id, ItemLinkKind, KeyBody, KeyBodyFormat,
    KeyUsage, KeyVisibility, MAX_ATTACHMENT_BYTES, Payload, PayloadCodec, SecretBytes, SecretText,
    StoreError, Timestamp, VaultIcon, VaultIconKind, VaultItemKind, VaultKind, VaultPath,
    VaultSlug, VaultStore, floor_micros, format_rfc3339_micros, timestamp_to_unix_micros,
    validate_and_normalize_icon, validate_icon_id, validate_tag_key, validate_tag_value,
};
use vaelsguard_seal::{ContextAad, KeyKind, KeyMaterial, OpenLimits, VgEnvelope};
use zeroize::Zeroizing;

use crate::config::{current_uid, ensure_secure_dir_0700, validate_config_path};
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

/// Exported tag pair inside a [`Vga1ItemRecord`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vga1Tag {
    /// Tag key (`1..=64` bytes).
    pub tag_key: String,
    /// Optional tag value (`0..=128` bytes).
    pub tag_value: Option<String>,
}

/// Exported key metadata inside a [`Vga1ItemRecord`], preserving `revoked_at` monotonically.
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

/// Exported certificate metadata inside a [`Vga1ItemRecord`].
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

/// `0x04` item record inside a `VGA1` archive.
pub struct Vga1ItemRecord {
    /// Source item ID.
    pub id: Id,
    /// Optional source folder ID.
    pub folder_id: Option<Id>,
    /// Closed item kind.
    pub item_kind: VaultItemKind,
    /// Validated hierarchical item path.
    pub path: VaultPath,
    /// Optional icon ID.
    pub icon_id: Option<String>,
    /// Decrypted title (`""` if absent).
    pub title: SecretText,
    /// Decrypted summary (`""` if absent).
    pub summary: SecretText,
    /// Item metadata tags (from `ItemMetadataBody.tags`).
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
    /// Key metadata including monotonic `revoked_at` (when `item_kind == Key`).
    pub key_meta: Option<Vga1KeyMeta>,
    /// Certificate metadata (when `item_kind == Certificate`).
    pub cert_meta: Option<Vga1CertMeta>,
    /// Canonical `PayloadCodec::encode` bytes (zeroizing).
    pub payload_bytes: SecretBytes,
}

impl fmt::Debug for Vga1ItemRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vga1ItemRecord")
            .field("id", &self.id)
            .field("folder_id", &self.folder_id)
            .field("item_kind", &self.item_kind)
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
    /// Owning source item ID.
    pub item_id: Id,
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
            .field("item_id", &self.item_id)
            .field("filename", &"[redacted]")
            .field("content_type", &self.content_type)
            .field("data_len", &self.data.len())
            .finish_non_exhaustive()
    }
}

/// `0x06` directional item link record inside a `VGA1` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vga1LinkRecord {
    /// Link kind.
    pub link_kind: ItemLinkKind,
    /// Source item ID.
    pub source_id: Id,
    /// Source item kind.
    pub source_kind: VaultItemKind,
    /// Target item ID.
    pub target_id: Id,
    /// Target item kind.
    pub target_kind: VaultItemKind,
}

/// Decoded `VGA1` vault archive (redacted `Debug`).
pub struct Vga1Archive {
    /// Export timestamp.
    pub exported_at: Timestamp,
    /// Vault metadata header.
    pub vault: Vga1VaultHeader,
    /// Icons referenced by folders/items.
    pub icons: Vec<Vga1IconRecord>,
    /// Folders in the exported vault.
    pub folders: Vec<Vga1FolderRecord>,
    /// Items in the exported vault.
    pub items: Vec<Vga1ItemRecord>,
    /// Encrypted-at-rest attachment plaintexts (re-sealed on import).
    pub attachments: Vec<Vga1AttachmentRecord>,
    /// Directional item links.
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

impl Vga1ItemRecord {
    /// Convert key metadata into [`KeyMetaInputDto`] for re-creation.
    #[must_use]
    pub fn key_meta_input(&self) -> Option<KeyMetaInputDto> {
        self.key_meta.as_ref().map(|km| KeyMetaInputDto {
            key_usage: km.key_usage,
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
    let icons = icons_raw
        .into_iter()
        .map(|ic| Vga1IconRecord {
            id: ic.id,
            kind: ic.kind,
            slug: ic.slug,
            bytes: ic.bytes,
            created_at: ic.created_at,
        })
        .collect();

    let folders_raw = client
        .store()
        .list_folders(tenant_id, vault_id, false)
        .await?;
    let mut folders = Vec::with_capacity(folders_raw.len());
    for f in folders_raw {
        let dek = client.unwrap_vault_dek(vault_id, f.dek_epoch).await?;
        let aad =
            ContextAad::folder_label(f.tenant_id, f.vault_id, f.id, f.dek_epoch, f.row_version)?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(&dek),
            KeyKind::SymmetricKey,
            &OpenLimits::standard(),
            &aad,
            &f.label_cipher,
        )?;
        let Payload::FolderLabel(label) = PayloadCodec::decode(pt.expose())? else {
            return Err(ClientError::Store(StoreError::Corrupt));
        };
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
        .list_items(tenant_id, vault_id, false)
        .await?;
    if items_raw.len() > MAX_ARCHIVE_ITEMS {
        return Err(ClientError::InvalidInput("vault exceeds max archive items"));
    }

    let mut items = Vec::with_capacity(items_raw.len());
    let mut attachments = Vec::new();
    for item in items_raw {
        let dek = client.unwrap_vault_dek(vault_id, item.dek_epoch).await?;
        let meta_aad = ContextAad::item_metadata(
            item.tenant_id,
            item.vault_id,
            item.folder_id,
            item.item_kind,
            item.id,
            item.dek_epoch,
            item.row_version,
        )?;
        let (_hdr, meta_pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(&dek),
            KeyKind::SymmetricKey,
            &OpenLimits::standard(),
            &meta_aad,
            &item.metadata_cipher,
        )?;
        let Payload::ItemMetadata(meta_body) = PayloadCodec::decode(meta_pt.expose())? else {
            return Err(ClientError::Store(StoreError::Corrupt));
        };

        let key_meta = if item.item_kind == VaultItemKind::Key {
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

        let cert_meta = if item.item_kind == VaultItemKind::Certificate {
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
            .reveal_item_payload_raw(vault_id, item.id, None, false)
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
                                Some(vaelsguard_core::SshKeyAlg::Ed25519)
                            } else if km.algorithm.contains("ecdsa")
                                || km.algorithm.contains("nistp256")
                            {
                                Some(vaelsguard_core::SshKeyAlg::EcdsaNistP256)
                            } else if km.algorithm.contains("rsa") {
                                Some(vaelsguard_core::SshKeyAlg::Rsa)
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
            .list_item_tags(tenant_id, vault_id, item.id)
            .await?;
        let tags = tags_raw
            .into_iter()
            .map(|t| Vga1Tag {
                tag_key: t.tag_key,
                tag_value: t.tag_value,
            })
            .collect();

        let att_metas = client.list_attachment_meta(vault_id, item.id).await?;
        for am in att_metas {
            let (summary, data) = client.get_attachment(vault_id, am.id).await?;
            attachments.push(Vga1AttachmentRecord {
                id: summary.id,
                item_id: summary.item_id,
                filename: summary.filename,
                content_type: summary.content_type,
                sha256: summary.sha256,
                data,
                created_at: summary.created_at,
            });
        }

        items.push(Vga1ItemRecord {
            id: item.id,
            folder_id: item.folder_id,
            item_kind: item.item_kind,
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

/// Encode a [`Vga1Archive`] into a bounded zeroizing `VGA1` binary stream (`<= 64 MiB`).
///
/// # Errors
/// Returns [`ClientError`] on oversized archive or invalid fields.
#[allow(clippy::too_many_lines)]
pub fn encode_vga1_archive(archive: &Vga1Archive) -> Result<SecretBytes, ClientError> {
    if archive.items.len() > MAX_ARCHIVE_ITEMS {
        return Err(ClientError::InvalidInput("archive item limit exceeded"));
    }

    let mut out = Zeroizing::new(Vec::with_capacity(4096));
    out.extend_from_slice(&VGA1_MAGIC);
    out.push(VGA1_VERSION);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&timestamp_to_unix_micros(archive.exported_at)?.to_le_bytes());

    // 0x01 VaultHeader
    {
        let mut rec = Zeroizing::new(Vec::new());
        push_u16_str(&mut rec, archive.vault.slug.as_str())?;
        push_u16_str(&mut rec, &archive.vault.name)?;
        rec.push(vault_kind_to_u8(archive.vault.kind));
        match &archive.vault.description {
            Some(desc) => {
                rec.push(1);
                push_u16_str(&mut rec, desc)?;
            }
            None => rec.push(0),
        }
        push_record(&mut out, REC_VAULT_HEADER, &rec)?;
    }

    // 0x02 IconRecord
    for ic in &archive.icons {
        let mut rec = Zeroizing::new(Vec::new());
        push_u16_str(&mut rec, &ic.id)?;
        rec.push(match ic.kind {
            VaultIconKind::BuiltIn => 0,
            VaultIconKind::CustomPng => 1,
        });
        match &ic.slug {
            Some(s) => {
                rec.push(1);
                push_u16_str(&mut rec, s.as_str())?;
            }
            None => rec.push(0),
        }
        let bytes = ic.bytes.as_deref().unwrap_or(&[]);
        push_u32_bytes(&mut rec, bytes)?;
        rec.extend_from_slice(&timestamp_to_unix_micros(ic.created_at)?.to_le_bytes());
        push_record(&mut out, REC_ICON, &rec)?;
    }

    // 0x03 FolderRecord
    for f in &archive.folders {
        let mut rec = Zeroizing::new(Vec::new());
        rec.extend_from_slice(f.id.as_bytes());
        push_opt_id(&mut rec, f.parent_id);
        push_opt_u16_str(&mut rec, f.icon_id.as_deref())?;
        let label_bytes = PayloadCodec::encode(&Payload::FolderLabel(FolderLabelBody {
            name: f.name.clone(),
            icon: f.icon.clone(),
            notes: f.notes.clone(),
        }))?;
        push_u32_bytes(&mut rec, label_bytes.expose())?;
        push_record(&mut out, REC_FOLDER, &rec)?;
    }

    // 0x04 ItemRecord
    for it in &archive.items {
        let mut rec = Zeroizing::new(Vec::new());
        rec.extend_from_slice(it.id.as_bytes());
        push_opt_id(&mut rec, it.folder_id);
        rec.push(it.item_kind.profile_tag());
        push_u16_str(&mut rec, it.path.as_str())?;
        push_opt_u16_str(&mut rec, it.icon_id.as_deref())?;
        push_u16_bytes(&mut rec, it.title.as_bytes())?;
        push_u16_bytes(&mut rec, it.summary.as_bytes())?;
        let meta_tag_cnt = u16::try_from(it.meta_tags.len())
            .map_err(|_| ClientError::InvalidInput("too many meta tags"))?;
        rec.extend_from_slice(&meta_tag_cnt.to_le_bytes());
        for mt in &it.meta_tags {
            push_u16_bytes(&mut rec, mt.as_bytes())?;
        }
        rec.extend_from_slice(&timestamp_to_unix_micros(it.created_at)?.to_le_bytes());
        rec.extend_from_slice(&timestamp_to_unix_micros(it.updated_at)?.to_le_bytes());
        rec.push(u8::from(it.disabled));
        match it.expires_at {
            Some(exp) => {
                rec.push(1);
                rec.extend_from_slice(&timestamp_to_unix_micros(exp)?.to_le_bytes());
            }
            None => rec.push(0),
        }
        let tag_cnt = u16::try_from(it.tags.len())
            .map_err(|_| ClientError::InvalidInput("too many item tags"))?;
        rec.extend_from_slice(&tag_cnt.to_le_bytes());
        for t in &it.tags {
            push_u16_str(&mut rec, &t.tag_key)?;
            match &t.tag_value {
                Some(v) => {
                    rec.push(1);
                    push_u16_str(&mut rec, v)?;
                }
                None => rec.push(0),
            }
        }
        match &it.key_meta {
            Some(km) => {
                rec.push(1);
                rec.push(km.key_usage.to_byte());
                rec.push(match km.visibility {
                    KeyVisibility::Public => 0,
                    KeyVisibility::Private => 1,
                });
                push_u16_str(&mut rec, &km.algorithm)?;
                push_u16_str(&mut rec, &km.fingerprint)?;
                match &km.public_blob {
                    Some(b) => {
                        rec.push(1);
                        push_u32_bytes(&mut rec, b)?;
                    }
                    None => rec.push(0),
                }
                push_opt_u16_str(&mut rec, km.comment.as_deref())?;
                match km.revoked_at {
                    Some(ts) => {
                        rec.push(1);
                        rec.extend_from_slice(&timestamp_to_unix_micros(ts)?.to_le_bytes());
                    }
                    None => rec.push(0),
                }
            }
            None => rec.push(0),
        }
        match &it.cert_meta {
            Some(cm) => {
                rec.push(1);
                rec.push(cm.encoding.to_byte());
                push_u16_str(&mut rec, &cm.fingerprint)?;
                push_u16_str(&mut rec, &cm.subject)?;
                push_u16_str(&mut rec, &cm.issuer)?;
                push_u16_str(&mut rec, &cm.serial)?;
                rec.extend_from_slice(&timestamp_to_unix_micros(cm.not_before)?.to_le_bytes());
                rec.extend_from_slice(&timestamp_to_unix_micros(cm.not_after)?.to_le_bytes());
            }
            None => rec.push(0),
        }
        push_u32_bytes(&mut rec, it.payload_bytes.expose())?;
        push_record(&mut out, REC_ITEM, &rec)?;
    }

    // 0x05 AttachmentRecord
    for att in &archive.attachments {
        let mut rec = Zeroizing::new(Vec::new());
        rec.extend_from_slice(att.id.as_bytes());
        rec.extend_from_slice(att.item_id.as_bytes());
        push_u16_bytes(&mut rec, att.filename.as_bytes())?;
        let ct_len = u8::try_from(att.content_type.len())
            .map_err(|_| ClientError::InvalidInput("content_type too long"))?;
        rec.push(ct_len);
        rec.extend_from_slice(att.content_type.as_bytes());
        rec.extend_from_slice(&att.sha256);
        push_u32_bytes(&mut rec, att.data.expose())?;
        rec.extend_from_slice(&timestamp_to_unix_micros(att.created_at)?.to_le_bytes());
        push_record(&mut out, REC_ATTACHMENT, &rec)?;
    }

    // 0x06 LinkRecord
    for l in &archive.links {
        let mut rec = Zeroizing::new(Vec::with_capacity(35));
        rec.push(match l.link_kind {
            ItemLinkKind::CertKey => 1,
            ItemLinkKind::LoginSshKey => 2,
            ItemLinkKind::RotatesWith => 3,
        });
        rec.extend_from_slice(l.source_id.as_bytes());
        rec.push(l.source_kind.profile_tag());
        rec.extend_from_slice(l.target_id.as_bytes());
        rec.push(l.target_kind.profile_tag());
        push_record(&mut out, REC_LINK, &rec)?;
    }

    // 0xFF EndOfArchive
    push_record(&mut out, REC_END_OF_ARCHIVE, &[])?;

    if out.len() > MAX_ARCHIVE_BYTES {
        return Err(ClientError::InvalidInput("archive exceeds 64 MiB limit"));
    }
    Ok(SecretBytes::from_zeroizing(out))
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

                let norm_bytes = match kind {
                    VaultIconKind::BuiltIn => {
                        if !raw_bytes.is_empty() {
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
                let check_icon = VaultIcon {
                    id: id.clone(),
                    tenant_id: Id::nil(),
                    vault_id: Id::nil(),
                    kind,
                    slug: slug.clone(),
                    sha256: norm_bytes.as_ref().map(|b| Sha256::digest(b).into()),
                    width: norm_bytes.as_ref().map(|_| 1),
                    height: norm_bytes.as_ref().map(|_| 1),
                    bytes: norm_bytes.clone(),
                    created_at,
                };
                if kind == VaultIconKind::BuiltIn {
                    check_icon.validate().map_err(|_| ClientError::Decode)?;
                }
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
                let item_kind = u8_to_item_kind(r.read_u8()?)?;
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
                // Validate payload matches item_kind and canonical binary codec rules.
                let decoded_payload =
                    PayloadCodec::decode_for_item_kind(raw_payload.expose(), item_kind)?;
                let canonical_payload = PayloadCodec::encode(&decoded_payload)?;

                items.push(Vga1ItemRecord {
                    id,
                    folder_id,
                    item_kind,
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
                let item_id = r.read_id()?;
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
                    item_id,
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
                    1 => ItemLinkKind::CertKey,
                    2 => ItemLinkKind::LoginSshKey,
                    3 => ItemLinkKind::RotatesWith,
                    _ => return Err(ClientError::Decode),
                };
                let source_id = r.read_id()?;
                let source_kind = u8_to_item_kind(r.read_u8()?)?;
                let target_id = r.read_id()?;
                let target_kind = u8_to_item_kind(r.read_u8()?)?;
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
            let mut parsed = Vec::with_capacity(recips.len());
            for s in recips {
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
            let mut parsed = Vec::with_capacity(recips.len());
            for s in recips {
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
    // Allow generous armor overhead over 64 MiB max archive.
    if encrypted.is_empty() || encrypted.len() > MAX_ARCHIVE_BYTES + 24 * 1024 * 1024 {
        return Err(ClientError::Age("encrypted age input empty or oversized"));
    }

    let reader = ArmoredReader::new(std::io::Cursor::new(encrypted));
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
            id.set_max_work_factor(MAX_SCRYPT_WORK_FACTOR);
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

    let mut out = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        let n = plain_reader
            .read(&mut *chunk)
            .map_err(|_| ClientError::Age("failed reading decrypted age stream"))?;
        if n == 0 {
            break;
        }
        if out.len() + n > MAX_ARCHIVE_BYTES {
            return Err(ClientError::Age("decrypted archive exceeds 64 MiB limit"));
        }
        out.extend_from_slice(&chunk[..n]);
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
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts
        .open(path)
        .map_err(|_| ClientError::Io("failed opening SSH identity file"))?;
    let meta = file
        .metadata()
        .map_err(|_| ClientError::Io("failed stating SSH identity file"))?;
    if !meta.file_type().is_file() {
        return Err(ClientError::InvalidInput(
            "SSH identity is not a regular file",
        ));
    }
    let mut buf = Zeroizing::new(Vec::new());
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
    validate_config_path(out_path)?;
    let archive = build_vga1_archive_from_vault(client, vault_id).await?;
    let vga1_bytes = encode_vga1_archive(&archive)?;

    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or(ClientError::InvalidInput(
            "export path has no parent directory",
        ))?;
    ensure_secure_dir_0700(parent)?;

    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).map_err(|_| ClientError::Io("rng failure"))?;
    let mut suffix = String::with_capacity(16);
    for b in rand_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut suffix, "{b:02x}");
    }
    let file_name = out_path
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
        let f = write_encrypted_age_stream(vga1_bytes.expose(), target, armored, f)?;
        f.sync_all()
            .map_err(|_| ClientError::Io("failed syncing temp archive file"))?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    #[cfg(unix)]
    if let Ok(meta) = std::fs::symlink_metadata(out_path) {
        use std::os::unix::fs::MetadataExt;
        if meta.file_type().is_symlink()
            || !meta.file_type().is_file()
            || meta.uid() != current_uid()
        {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ClientError::InvalidInput(
                "refusing symlinked or unowned export target",
            ));
        }
    }

    if std::fs::rename(&tmp_path, out_path).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ClientError::Io("failed renaming export archive"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(out_path, std::fs::Permissions::from_mode(0o600));
    }

    Ok(())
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
    validate_config_path(archive_path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut f = opts
        .open(archive_path)
        .map_err(|_| ClientError::Io("failed opening age archive"))?;
    let meta = f
        .metadata()
        .map_err(|_| ClientError::Io("failed stating age archive"))?;
    if !meta.file_type().is_file() {
        return Err(ClientError::InvalidInput(
            "archive path is not a regular file",
        ));
    }
    let max_enc = MAX_ARCHIVE_BYTES + 24 * 1024 * 1024;
    let mut enc_buf = Vec::new();
    std::io::Read::by_ref(&mut f)
        .take((max_enc + 1) as u64)
        .read_to_end(&mut enc_buf)
        .map_err(|_| ClientError::Io("failed reading age archive"))?;
    if enc_buf.len() > max_enc {
        return Err(ClientError::Age("age archive exceeds size limit"));
    }

    let plain = decrypt_age_bytes(&enc_buf, identity)?;
    let archive = decode_vga1_archive(plain.expose())?;
    merge_vga1_archive(client, &archive, vault_slug, strategy).await
}

// --- Binary helpers ---

fn push_record(out: &mut Vec<u8>, tag: u8, body: &[u8]) -> Result<(), ClientError> {
    let len = u32::try_from(body.len())
        .map_err(|_| ClientError::InvalidInput("archive record too large"))?;
    if body.len() > MAX_ARCHIVE_RECORD_BYTES {
        return Err(ClientError::InvalidInput("archive record exceeds bound"));
    }
    out.push(tag);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(body);
    if out.len() > MAX_ARCHIVE_BYTES {
        return Err(ClientError::InvalidInput("archive exceeds 64 MiB"));
    }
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

fn u8_to_item_kind(b: u8) -> Result<VaultItemKind, ClientError> {
    match b {
        0x01 => Ok(VaultItemKind::Secret),
        0x02 => Ok(VaultItemKind::Login),
        0x03 => Ok(VaultItemKind::Certificate),
        0x04 => Ok(VaultItemKind::Key),
        0x05 => Ok(VaultItemKind::Note),
        0x06 => Ok(VaultItemKind::Passkey),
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
