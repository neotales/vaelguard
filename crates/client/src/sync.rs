//! Bidirectional local ↔ remote vault synchronization with non-destructive conflict preservation.
//!
//! Syncs the singleton [`LocalVaultClient`] vault against a
//! `server_sealed` remote vault: groups (by `full_prefix`), secrets (value +
//! notes + fields + tags, by [`SecretKey`]), standalone
//! certs and keys (by `name`). When both sides changed the same secret since
//! the last sync cursors, the local version is preserved at
//! `<key>-conflict-<ts>` and the remote version wins at the key; cert/key
//! conflicts are likewise preserved under `-conflict-<ts>` names. Key
//! revocation is monotonic in both directions.
//!
//! Watermarks persist in `vault_sync_cursor` rows: one derived device id per
//! direction per `(remote_url, remote_vault_id)` binding, holding the local
//! `sync_seq` (push) and remote `sync_seq` (pull) high-water marks.

use std::collections::{HashMap, HashSet};

use sha2::{Digest, Sha256};
use vaelguard_core::api::{
    Base64Bytes, CertDetailDto, CreateCertDto, CreateGroupDto, CreateKeyDto, CreateSecretDto,
    GroupDto, KeySummaryDto, RevealSecretRequestDto, SecretDetailDto, SecretFieldDto,
    SecretFieldUpdateDto, SecretTagDto, UpdateCertDto, UpdateGroupDto, UpdateKeyDto,
    UpdateSecretDto, WireSecretBytes, WireSecretText,
};
use vaelguard_core::{
    CertEncoding, ChangeEntityKind, ChangeOp, EncryptionMode, FieldStorage, Id, KeyBody,
    KeyBodyFormat, KeyKind, KeyUsage, KeyVisibility, ParentIdPatch, PatchField, SecretBytes,
    SecretKey, SecretText, SshPrivateKey, StoreError, Timestamp, VaultCertMeta, VaultChangeLog,
    VaultGroup, VaultKeyMeta, VaultSecret, VaultStore, VaultSyncCursor, floor_micros,
    format_rfc3339_micros,
};

use crate::error::ClientError;
use crate::local::LocalVaultClient;
use crate::merge::build_conflict_key;
use crate::remote::RemoteClient;

/// Record of a sync conflict where both local and remote modified the same secret key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncConflict {
    /// Original secret key (holds the remote version after sync).
    pub key: SecretKey,
    /// Conflict copy key holding the preserved local version (`<key>-conflict-<ts>`).
    pub conflict_key: SecretKey,
    /// Original secret key as a plain string (mirrors `key`).
    pub path: String,
    /// Conflict copy key as a plain string (mirrors `conflict_key`).
    pub conflict_path: String,
}

/// Summary report returned by [`sync_vault`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SyncReport {
    /// Number of remote entities (groups/secrets/certs/keys) applied locally.
    pub pulled: usize,
    /// Number of local entities pushed to the remote vault.
    pub pushed: usize,
    /// Secret conflicts detected and preserved as `<key>-conflict-<ts>` copies.
    pub conflicts: Vec<SyncConflict>,
    /// Updated local `sync_seq` push watermark.
    pub last_pushed_seq: u64,
    /// Updated remote `sync_seq` pull watermark.
    pub last_pulled_seq: u64,
}

// -- Change sets ---------------------------------------------------------------------------

#[derive(Default)]
struct EntityChanges {
    secrets: Vec<Id>,
    certs: Vec<Id>,
    keys: Vec<Id>,
    groups: Vec<Id>,
    secret_latest_op: HashMap<Id, ChangeOp>,
    cert_latest_op: HashMap<Id, ChangeOp>,
    key_latest_op: HashMap<Id, ChangeOp>,
    group_latest_op: HashMap<Id, ChangeOp>,
}

impl EntityChanges {
    fn build(entries: Vec<(ChangeEntityKind, Id, ChangeOp)>) -> Self {
        let mut out = Self::default();
        let push_unique = |list: &mut Vec<Id>, id: Id| {
            if !list.contains(&id) {
                list.push(id);
            }
        };
        for (kind, id, op) in entries {
            match kind {
                ChangeEntityKind::Secret
                | ChangeEntityKind::SecretVersion
                | ChangeEntityKind::Tag => {
                    push_unique(&mut out.secrets, id);
                    out.secret_latest_op.insert(id, op);
                }
                ChangeEntityKind::Cert => {
                    push_unique(&mut out.certs, id);
                    out.cert_latest_op.insert(id, op);
                }
                ChangeEntityKind::Key => {
                    push_unique(&mut out.keys, id);
                    out.key_latest_op.insert(id, op);
                }
                ChangeEntityKind::Group => {
                    push_unique(&mut out.groups, id);
                    out.group_latest_op.insert(id, op);
                }
                _ => {}
            }
        }
        out
    }

    fn from_local(entries: &[VaultChangeLog]) -> Self {
        Self::build(
            entries
                .iter()
                .map(|e| (e.entity_kind, e.entity_id, e.op))
                .collect(),
        )
    }

    fn from_remote(entries: &[vaelguard_core::api::ChangeLogEntryDto]) -> Self {
        Self::build(
            entries
                .iter()
                .map(|e| (e.entity_kind, e.entity_id, e.op))
                .collect(),
        )
    }
}

async fn collect_local_changes(
    local: &LocalVaultClient,
    since_seq: u64,
) -> Result<Vec<VaultChangeLog>, ClientError> {
    const BATCH_LIMIT: usize = 1000;
    let mut cursor = since_seq;
    let mut all = Vec::new();
    loop {
        let batch = local
            .store()
            .list_changes(local.scope_id(), local.vault_id(), cursor, BATCH_LIMIT)
            .await?;
        if batch.is_empty() {
            break;
        }
        let count = batch.len();
        cursor = batch.last().expect("non-empty batch").sync_seq;
        all.extend(batch);
        if count < BATCH_LIMIT {
            break;
        }
    }
    Ok(all)
}

async fn collect_remote_changes(
    remote: &RemoteClient,
    remote_vault_id: Id,
    since_seq: u64,
) -> Result<(Vec<vaelguard_core::api::ChangeLogEntryDto>, u64), ClientError> {
    const BATCH_LIMIT: usize = 200;
    let mut cursor = since_seq;
    let mut all = Vec::new();
    loop {
        let batch = remote
            .list_changes(remote_vault_id, cursor, BATCH_LIMIT)
            .await?;
        if batch.changes.is_empty() {
            break;
        }
        let count = batch.changes.len();
        cursor = batch.changes.last().expect("non-empty batch").sync_seq;
        all.extend(batch.changes);
        if count < BATCH_LIMIT {
            break;
        }
    }
    Ok((all, cursor))
}

// -- Cursors -------------------------------------------------------------------------------

fn cursor_device_id(kind: &str, remote_url: &str, remote_vault_id: Id) -> Id {
    let mut hasher = Sha256::new();
    hasher.update(b"vaelguard-client-sync-cursor-v2\0");
    hasher.update(kind.as_bytes());
    hasher.update([0u8]);
    hasher.update(remote_url.as_bytes());
    hasher.update([0u8]);
    hasher.update(remote_vault_id.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    Id::from_bytes(bytes)
}

async fn read_cursor(local: &LocalVaultClient, device_id: Id) -> Result<u64, ClientError> {
    Ok(local
        .store()
        .get_sync_cursor(local.scope_id(), local.vault_id(), device_id)
        .await?
        .map_or(0, |c| c.last_sync_seq))
}

async fn write_cursor(
    local: &LocalVaultClient,
    device_id: Id,
    seq: u64,
    now: Timestamp,
) -> Result<(), ClientError> {
    local
        .store()
        .upsert_sync_cursor(&VaultSyncCursor {
            scope_id: local.scope_id(),
            vault_id: local.vault_id(),
            device_id,
            last_sync_seq: seq,
            last_synced_at: now,
        })
        .await?;
    Ok(())
}

// -- Snapshot conversions --------------------------------------------------------------------

struct SyncSecretData {
    key: String,
    secret_type: String,
    template_revision: i64,
    url: Option<String>,
    username: Option<String>,
    icon_id: Option<String>,
    sort_order: i64,
    disabled: bool,
    expires_at: Option<String>,
    value: SecretBytes,
    notes: Option<SecretText>,
    fields: Vec<SecretFieldDto>,
    tags: Vec<SecretTagDto>,
}

async fn local_field_dtos(
    local: &LocalVaultClient,
    secret_id: Id,
) -> Result<Vec<SecretFieldDto>, ClientError> {
    let mut out = Vec::new();
    for row in local.list_secret_fields(secret_id).await? {
        let text = local.field_text(secret_id, &row).await?;
        out.push(SecretFieldDto {
            field_id: Some(row.field_id),
            name: row.field_key.as_str().to_owned(),
            label: row.label.clone(),
            type_hint: row.type_hint,
            encrypted: row.storage == FieldStorage::Sealed,
            sort_order: row.sort_order,
            value: Some(WireSecretText::new(text)),
            sealed_value: None,
            seal_id: None,
            key_id: None,
            outer_key_id: None,
        });
    }
    Ok(out)
}

async fn local_secret_tags(
    local: &LocalVaultClient,
    secret_id: Id,
) -> Result<Vec<SecretTagDto>, ClientError> {
    Ok(local
        .list_secret_tags(secret_id)
        .await?
        .into_iter()
        .map(|t| SecretTagDto {
            key: t.tag_key,
            value: t.tag_value,
        })
        .collect())
}

async fn local_secret_snapshot(
    local: &LocalVaultClient,
    secret: &VaultSecret,
) -> Result<SyncSecretData, ClientError> {
    let prefixes = local.group_prefix_map().await?;
    let key = LocalVaultClient::secret_key_for(secret, &prefixes)
        .ok_or(ClientError::Store(StoreError::Corrupt))?;
    let revealed = local.reveal_secret(secret.id).await?;
    Ok(SyncSecretData {
        key: key.as_str().to_owned(),
        secret_type: secret.secret_type.clone(),
        template_revision: secret.template_revision,
        url: secret.url.clone(),
        username: secret.username.clone(),
        icon_id: secret.icon_id.clone(),
        sort_order: secret.sort_order,
        disabled: secret.disabled,
        expires_at: match secret.expires_at {
            Some(ts) => Some(format_rfc3339_micros(ts)?),
            None => None,
        },
        value: revealed.value,
        notes: revealed.notes,
        fields: local_field_dtos(local, secret.id).await?,
        tags: local_secret_tags(local, secret.id).await?,
    })
}

async fn remote_secret_snapshot(
    remote: &RemoteClient,
    remote_vault_id: Id,
    detail: &SecretDetailDto,
) -> Result<SyncSecretData, ClientError> {
    let revealed = remote
        .reveal_secret(
            remote_vault_id,
            detail.secret.id,
            &RevealSecretRequestDto::default(),
        )
        .await?;
    Ok(SyncSecretData {
        key: detail.secret.key.clone(),
        secret_type: detail.secret.secret_type.clone(),
        template_revision: detail.secret.template_revision,
        url: detail.secret.url.clone(),
        username: detail.secret.username.clone(),
        icon_id: detail.secret.icon_id.clone(),
        sort_order: detail.secret.sort_order,
        disabled: detail.secret.disabled,
        expires_at: detail.secret.expires_at.clone(),
        value: revealed.value.into_inner(),
        notes: revealed.notes.map(WireSecretText::into_inner),
        fields: revealed.fields,
        tags: detail.secret.tags.clone(),
    })
}

fn secret_data_to_create(
    data: SyncSecretData,
    id: Option<Id>,
    key_override: Option<String>,
) -> CreateSecretDto {
    CreateSecretDto {
        id,
        group_id: None,
        leaf_key: None,
        key: Some(key_override.unwrap_or(data.key)),
        create_missing_groups: true,
        secret_type: data.secret_type,
        template_revision: data.template_revision,
        url: data.url,
        username: data.username,
        icon_id: data.icon_id,
        sort_order: data.sort_order,
        disabled: data.disabled,
        expires_at: data.expires_at,
        value: Some(WireSecretBytes::new(data.value)),
        notes: data.notes.map(WireSecretText::new),
        fields: data.fields,
        tags: data.tags,
        ..CreateSecretDto::default()
    }
}

fn secret_data_to_update(data: SyncSecretData, expected_row_version: u64) -> UpdateSecretDto {
    UpdateSecretDto {
        expected_row_version,
        group_id: None,
        leaf_key: None,
        key: Some(data.key),
        create_missing_groups: true,
        secret_type: Some(data.secret_type),
        template_revision: Some(data.template_revision),
        url: patch_from_option(data.url),
        username: patch_from_option(data.username),
        icon_id: patch_from_option(data.icon_id),
        sort_order: Some(data.sort_order),
        disabled: Some(data.disabled),
        expires_at: patch_from_option(data.expires_at),
        value: Some(WireSecretBytes::new(data.value)),
        notes: match data.notes {
            Some(n) => PatchField::Set(WireSecretText::new(n)),
            None => PatchField::Clear,
        },
        fields: Some(
            data.fields
                .into_iter()
                .map(SecretFieldUpdateDto::set)
                .collect(),
        ),
        tags: Some(data.tags),
        ..UpdateSecretDto::default()
    }
}

fn patch_from_option(value: Option<String>) -> PatchField<String> {
    match value {
        Some(v) => PatchField::Set(v),
        None => PatchField::Clear,
    }
}

fn hash_part(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn hash_opt(hasher: &mut Sha256, value: Option<&str>) {
    match value {
        Some(v) => {
            hasher.update([1u8]);
            hash_part(hasher, v.as_bytes());
        }
        None => hasher.update([0u8]),
    }
}

fn secret_data_fingerprint(data: &SyncSecretData) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"vaelguard-sync-secret-v2\0");
    hash_part(&mut h, data.secret_type.as_bytes());
    h.update(data.template_revision.to_le_bytes());
    hash_opt(&mut h, data.url.as_deref());
    hash_opt(&mut h, data.username.as_deref());
    hash_opt(&mut h, data.icon_id.as_deref());
    h.update(data.sort_order.to_le_bytes());
    h.update([u8::from(data.disabled)]);
    hash_opt(&mut h, data.expires_at.as_deref());
    hash_part(&mut h, data.value.expose());
    hash_opt(&mut h, data.notes.as_ref().map(SecretText::as_str));
    let mut fields: Vec<(&String, i64, bool, String)> = data
        .fields
        .iter()
        .map(|f| {
            (
                &f.name,
                f.sort_order,
                f.encrypted,
                f.value
                    .as_ref()
                    .map_or_else(String::new, |v| v.as_secret().as_str().to_owned()),
            )
        })
        .collect();
    fields.sort();
    for (name, sort, encrypted, text) in fields {
        hash_part(&mut h, name.as_bytes());
        h.update(sort.to_le_bytes());
        h.update([u8::from(encrypted)]);
        hash_part(&mut h, text.as_bytes());
    }
    let mut tags: Vec<(&String, &String)> = data.tags.iter().map(|t| (&t.key, &t.value)).collect();
    tags.sort();
    for (k, v) in tags {
        hash_part(&mut h, k.as_bytes());
        hash_part(&mut h, v.as_bytes());
    }
    h.finalize().into()
}

struct SyncCertData {
    name: String,
    description: Option<String>,
    encoding: CertEncoding,
    fingerprint: String,
    subject: String,
    issuer: String,
    serial: String,
    not_before: String,
    not_after: String,
    key_id: Option<Id>,
    disabled: bool,
    expires_at: Option<String>,
    leaf: Vec<u8>,
    chain: Vec<Vec<u8>>,
}

async fn local_cert_snapshot(
    local: &LocalVaultClient,
    meta: &VaultCertMeta,
) -> Result<SyncCertData, ClientError> {
    let body = local.reveal_cert(meta.id).await?;
    Ok(SyncCertData {
        name: meta.name.clone(),
        description: meta.description.clone(),
        encoding: meta.encoding,
        fingerprint: meta.fingerprint.clone(),
        subject: meta.subject.clone(),
        issuer: meta.issuer.clone(),
        serial: meta.serial.clone(),
        not_before: format_rfc3339_micros(meta.not_before)?,
        not_after: format_rfc3339_micros(meta.not_after)?,
        key_id: meta.key_id,
        disabled: meta.disabled,
        expires_at: match meta.expires_at {
            Some(ts) => Some(format_rfc3339_micros(ts)?),
            None => None,
        },
        leaf: body.leaf,
        chain: body.chain,
    })
}

fn remote_cert_snapshot(detail: &CertDetailDto) -> Result<SyncCertData, ClientError> {
    if detail.cert_cipher.is_some() {
        return Err(ClientError::InvalidInput(
            "sync_vault requires server_sealed remote vault",
        ));
    }
    let leaf = detail
        .leaf
        .as_ref()
        .map(|b| b.0.clone())
        .ok_or(ClientError::InvalidInput("remote cert leaf missing"))?;
    Ok(SyncCertData {
        name: detail.cert.name.clone(),
        description: detail.cert.description.clone(),
        encoding: detail.cert.encoding,
        fingerprint: detail.cert.fingerprint.clone(),
        subject: detail.cert.subject.clone(),
        issuer: detail.cert.issuer.clone(),
        serial: detail.cert.serial.clone(),
        not_before: detail.cert.not_before.clone(),
        not_after: detail.cert.not_after.clone(),
        key_id: detail.cert.key_id,
        disabled: detail.cert.disabled,
        expires_at: detail.cert.expires_at.clone(),
        leaf,
        chain: detail.chain.iter().map(|c| c.0.clone()).collect(),
    })
}

fn cert_data_fingerprint(data: &SyncCertData) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"vaelguard-sync-cert-v2\0");
    for part in [
        data.name.as_str(),
        data.fingerprint.as_str(),
        data.subject.as_str(),
        data.issuer.as_str(),
        data.serial.as_str(),
        data.not_before.as_str(),
        data.not_after.as_str(),
    ] {
        hash_part(&mut h, part.as_bytes());
    }
    hash_opt(&mut h, data.description.as_deref());
    hash_opt(&mut h, data.expires_at.as_deref());
    h.update(data.encoding.as_str().as_bytes());
    h.update([u8::from(data.disabled)]);
    hash_part(&mut h, &data.leaf);
    for entry in &data.chain {
        hash_part(&mut h, entry);
    }
    h.finalize().into()
}

fn cert_data_to_create(
    data: SyncCertData,
    id: Option<Id>,
    name_override: Option<String>,
) -> CreateCertDto {
    CreateCertDto {
        id,
        name: name_override.unwrap_or(data.name),
        description: data.description,
        encoding: data.encoding,
        fingerprint: Some(data.fingerprint),
        subject: data.subject,
        issuer: data.issuer,
        serial: data.serial,
        not_before: data.not_before,
        not_after: data.not_after,
        key_id: data.key_id,
        leaf: Some(Base64Bytes(data.leaf)),
        chain: data.chain.into_iter().map(Base64Bytes).collect(),
        cert_cipher: None,
        seal_id: None,
        key_id_dek: None,
        outer_key_id: None,
        disabled: data.disabled,
        expires_at: data.expires_at,
    }
}

fn cert_data_to_update(data: SyncCertData, expected_row_version: u64) -> UpdateCertDto {
    UpdateCertDto {
        expected_row_version,
        name: Some(data.name),
        description: data.description,
        encoding: Some(data.encoding),
        fingerprint: Some(data.fingerprint),
        subject: Some(data.subject),
        issuer: Some(data.issuer),
        serial: Some(data.serial),
        not_before: Some(data.not_before),
        not_after: Some(data.not_after),
        key_id: data.key_id,
        leaf: Some(Base64Bytes(data.leaf)),
        chain: Some(data.chain.into_iter().map(Base64Bytes).collect()),
        cert_cipher: None,
        seal_id: None,
        key_id_dek: None,
        outer_key_id: None,
        disabled: Some(data.disabled),
        expires_at: data.expires_at,
    }
}

struct SyncKeyData {
    name: String,
    description: Option<String>,
    key_usage: KeyUsage,
    key_kind: Option<KeyKind>,
    visibility: KeyVisibility,
    algorithm: String,
    fingerprint: String,
    public_blob: Option<Vec<u8>>,
    comment: Option<String>,
    disabled: bool,
    revoked_at: Option<String>,
    expires_at: Option<String>,
    private_bytes: Option<SecretBytes>,
}

fn key_body_private_bytes(body: &KeyBody) -> Option<SecretBytes> {
    match &body.format {
        KeyBodyFormat::GenericRaw(bytes) => Some(SecretBytes::from_slice(bytes.expose())),
        KeyBodyFormat::Unified(u) => u
            .private_key
            .as_ref()
            .map(|p| SecretBytes::from_slice(p.expose())),
        KeyBodyFormat::SshParsed {
            private: Some(SshPrivateKey::Ed25519 { seed }),
            ..
        } => Some(SecretBytes::from_slice(seed.expose())),
        KeyBodyFormat::SshParsed {
            private: Some(SshPrivateKey::EcdsaNistP256 { scalar }),
            ..
        } => Some(SecretBytes::from_slice(scalar.expose())),
        KeyBodyFormat::SshParsed { .. } => None,
    }
}

async fn local_key_snapshot(
    local: &LocalVaultClient,
    meta: &VaultKeyMeta,
) -> Result<SyncKeyData, ClientError> {
    let private_bytes = if meta.visibility == KeyVisibility::Private && meta.revoked_at.is_none() {
        let body = local.reveal_key(meta.id).await?;
        key_body_private_bytes(&body)
    } else {
        None
    };
    Ok(SyncKeyData {
        name: meta.name.clone(),
        description: meta.description.clone(),
        key_usage: meta.key_usage,
        key_kind: meta.key_kind,
        visibility: meta.visibility,
        algorithm: meta.algorithm.clone(),
        fingerprint: meta.fingerprint.clone(),
        public_blob: meta.public_blob.clone(),
        comment: meta.comment.clone(),
        disabled: meta.disabled,
        revoked_at: match meta.revoked_at {
            Some(ts) => Some(format_rfc3339_micros(ts)?),
            None => None,
        },
        expires_at: match meta.expires_at {
            Some(ts) => Some(format_rfc3339_micros(ts)?),
            None => None,
        },
        private_bytes,
    })
}

async fn remote_key_snapshot(
    remote: &RemoteClient,
    remote_vault_id: Id,
    summary: &KeySummaryDto,
) -> Result<SyncKeyData, ClientError> {
    let private_bytes =
        if summary.visibility == KeyVisibility::Private && summary.revoked_at.is_none() {
            let detail = remote.reveal_key(remote_vault_id, summary.id).await?;
            detail.private_key.map(WireSecretBytes::into_inner)
        } else {
            None
        };
    Ok(SyncKeyData {
        name: summary.name.clone(),
        description: summary.description.clone(),
        key_usage: summary.key_usage,
        key_kind: summary.key_kind,
        visibility: summary.visibility,
        algorithm: summary.algorithm.clone(),
        fingerprint: summary.fingerprint.clone(),
        public_blob: summary.public_blob.as_ref().map(|b| b.0.clone()),
        comment: summary.comment.clone(),
        disabled: summary.disabled,
        revoked_at: summary.revoked_at.clone(),
        expires_at: summary.expires_at.clone(),
        private_bytes,
    })
}

fn key_data_fingerprint(data: &SyncKeyData) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"vaelguard-sync-key-v2\0");
    for part in [
        data.name.as_str(),
        data.algorithm.as_str(),
        data.fingerprint.as_str(),
        data.key_usage.as_str(),
    ] {
        hash_part(&mut h, part.as_bytes());
    }
    hash_opt(&mut h, data.description.as_deref());
    hash_opt(&mut h, data.comment.as_deref());
    hash_opt(&mut h, data.revoked_at.as_deref());
    hash_opt(&mut h, data.expires_at.as_deref());
    h.update([u8::from(data.disabled)]);
    match &data.public_blob {
        Some(blob) => {
            h.update([1u8]);
            hash_part(&mut h, blob);
        }
        None => h.update([0u8]),
    }
    match &data.private_bytes {
        Some(bytes) => {
            h.update([1u8]);
            hash_part(&mut h, bytes.expose());
        }
        None => h.update([0u8]),
    }
    h.finalize().into()
}

fn key_data_to_create(
    data: SyncKeyData,
    id: Option<Id>,
    name_override: Option<String>,
) -> CreateKeyDto {
    CreateKeyDto {
        id,
        name: name_override.unwrap_or(data.name),
        description: data.description,
        key_usage: data.key_usage,
        key_kind: data.key_kind,
        visibility: data.visibility,
        algorithm: data.algorithm,
        fingerprint: Some(data.fingerprint),
        public_blob: data.public_blob.map(Base64Bytes),
        comment: data.comment,
        private_key: data.private_bytes.map(WireSecretBytes::new),
        private_cipher: None,
        seal_id: None,
        key_id_dek: None,
        outer_key_id: None,
        disabled: data.disabled,
        expires_at: data.expires_at,
    }
}

fn key_data_to_update(data: SyncKeyData, expected_row_version: u64) -> UpdateKeyDto {
    UpdateKeyDto {
        expected_row_version,
        name: Some(data.name),
        description: data.description,
        key_usage: Some(data.key_usage),
        key_kind: data.key_kind,
        visibility: Some(data.visibility),
        algorithm: Some(data.algorithm),
        fingerprint: Some(data.fingerprint),
        public_blob: data.public_blob.map(Base64Bytes),
        comment: data.comment,
        private_key: data.private_bytes.map(WireSecretBytes::new),
        private_cipher: None,
        seal_id: None,
        key_id_dek: None,
        outer_key_id: None,
        disabled: Some(data.disabled),
        expires_at: data.expires_at,
    }
}

fn conflict_name(name: &str, ts_secs: i64) -> String {
    let suffix = format!("-conflict-{ts_secs}");
    let max_base = 128usize.saturating_sub(suffix.len());
    let mut end = name.len().min(max_base);
    while end > 0 && !name.is_char_boundary(end) {
        end -= 1;
    }
    let base = name[..end].trim_end();
    if base.is_empty() {
        format!("item{suffix}")
    } else {
        format!("{base}{suffix}")
    }
}

// -- Group chain helpers ---------------------------------------------------------------------

async fn ensure_local_ancestors(
    local: &LocalVaultClient,
    full_prefix: &str,
    by_prefix: &mut HashMap<String, VaultGroup>,
) -> Result<Option<Id>, ClientError> {
    let segments: Vec<&str> = full_prefix.split('/').collect();
    let mut prefix = String::new();
    let mut parent_id: Option<Id> = None;
    for (idx, seg) in segments.iter().enumerate() {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        if let Some(existing) = by_prefix.get(&prefix) {
            parent_id = Some(existing.id);
            continue;
        }
        if idx + 1 == segments.len() {
            break; // leaf is created by the caller
        }
        let created = local
            .create_group(CreateGroupDto {
                id: None,
                parent_id,
                name: (*seg).to_owned(),
                slug: Some((*seg).to_owned()),
                icon_id: None,
                sort_order: 0,
            })
            .await?;
        parent_id = Some(created.id);
        by_prefix.insert(prefix.clone(), created);
    }
    Ok(parent_id)
}

async fn ensure_remote_ancestors(
    remote: &RemoteClient,
    remote_vault_id: Id,
    full_prefix: &str,
    by_prefix: &mut HashMap<String, GroupDto>,
) -> Result<Option<Id>, ClientError> {
    let segments: Vec<&str> = full_prefix.split('/').collect();
    let mut prefix = String::new();
    let mut parent_id: Option<Id> = None;
    for (idx, seg) in segments.iter().enumerate() {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        if let Some(existing) = by_prefix.get(&prefix) {
            parent_id = Some(existing.id);
            continue;
        }
        if idx + 1 == segments.len() {
            break;
        }
        let created = remote
            .create_group(
                remote_vault_id,
                &CreateGroupDto {
                    id: None,
                    parent_id,
                    name: (*seg).to_owned(),
                    slug: Some((*seg).to_owned()),
                    icon_id: None,
                    sort_order: 0,
                },
            )
            .await?;
        parent_id = Some(created.id);
        by_prefix.insert(prefix.clone(), created);
    }
    Ok(parent_id)
}

// -- Main entry point --------------------------------------------------------------------------

/// Synchronize the singleton local vault with a `server_sealed` remote vault.
///
/// - Pulls remote changes since the pull cursor and upserts/trashes/purges them locally.
/// - Detects same-key dual modifications since the last cursors, preserving the
///   local version at `<key>-conflict-<ts>` and applying the remote version at
///   the key (certs/keys get `-conflict-<ts>` names; key revocation is monotonic).
/// - Pushes local changes since the push cursor (excluding entities just pulled),
///   advancing the push cursor only across the contiguous handled prefix.
/// - Persists both watermarks in `vault_sync_cursor`.
///
/// # Errors
/// Returns [`ClientError`] if local is locked/FIPS, remote is locked/unreachable
/// or `client_e2ee_double`, or sync operations fail.
#[allow(clippy::too_many_lines)]
pub async fn sync_vault(
    local: &LocalVaultClient,
    remote: &RemoteClient,
    remote_vault_id: Id,
) -> Result<SyncReport, ClientError> {
    if local.is_fips_mode() {
        return Err(ClientError::FipsDisallowed(
            "remote vault sync is disallowed in FIPS mode",
        ));
    }
    let _ = local.require_mk()?;
    let remote_vault = remote.get_vault(remote_vault_id).await?;
    if remote_vault.encryption_mode == EncryptionMode::ClientE2eeDouble {
        return Err(ClientError::InvalidInput(
            "sync_vault requires server_sealed remote vault",
        ));
    }

    let now = floor_micros(Timestamp::now_utc())?;
    let ts_secs = now.unix_timestamp();
    let pull_device = cursor_device_id("pull", remote.base_url(), remote_vault_id);
    let push_device = cursor_device_id("push", remote.base_url(), remote_vault_id);
    let pull_cursor0 = read_cursor(local, pull_device).await?;
    let push_cursor0 = read_cursor(local, push_device).await?;

    let pre_local_entries = collect_local_changes(local, push_cursor0).await?;
    let local_pre = EntityChanges::from_local(&pre_local_entries);
    let (remote_entries, pull_cursor) =
        collect_remote_changes(remote, remote_vault_id, pull_cursor0).await?;
    let remote_changes = EntityChanges::from_remote(&remote_entries);

    let mut report = SyncReport::default();
    let mut pulled_secret_ids: HashSet<Id> = HashSet::new();
    let mut pulled_cert_ids: HashSet<Id> = HashSet::new();
    let mut pulled_key_ids: HashSet<Id> = HashSet::new();
    let mut pulled_group_ids: HashSet<Id> = HashSet::new();

    // ---- Pull groups ----
    {
        let remote_groups = remote.list_groups(remote_vault_id).await?;
        let mut local_by_prefix: HashMap<String, VaultGroup> = local
            .list_groups()
            .await?
            .into_iter()
            .map(|g| (g.full_prefix.as_str().to_owned(), g))
            .collect();
        let mut ordered: Vec<&GroupDto> = remote_groups.iter().collect();
        ordered.sort_by_key(|g| g.full_prefix.matches('/').count());
        for rg in ordered {
            if pull_cursor0 != 0 && !remote_changes.groups.contains(&rg.id) {
                continue;
            }
            match local_by_prefix.get(&rg.full_prefix).cloned() {
                None => {
                    let parent_id =
                        ensure_local_ancestors(local, &rg.full_prefix, &mut local_by_prefix)
                            .await?;
                    let created = local
                        .create_group(CreateGroupDto {
                            id: None,
                            parent_id,
                            name: rg.name.clone(),
                            slug: Some(rg.slug.clone()),
                            icon_id: rg.icon_id.clone(),
                            sort_order: rg.sort_order,
                        })
                        .await?;
                    local_by_prefix.insert(rg.full_prefix.clone(), created.clone());
                    pulled_group_ids.insert(created.id);
                    report.pulled += 1;
                }
                Some(lg) => {
                    if local_pre.groups.contains(&lg.id) {
                        continue; // both changed: push phase resolves (local wins for groups)
                    }
                    if lg.name != rg.name
                        || lg.icon_id != rg.icon_id
                        || lg.sort_order != rg.sort_order
                    {
                        let updated = local
                            .update_group(
                                lg.id,
                                UpdateGroupDto {
                                    expected_row_version: lg.row_version,
                                    parent_id: ParentIdPatch::Keep,
                                    name: Some(rg.name.clone()),
                                    slug: None,
                                    icon_id: rg.icon_id.clone(),
                                    sort_order: Some(rg.sort_order),
                                },
                            )
                            .await?;
                        local_by_prefix.insert(rg.full_prefix.clone(), updated);
                        pulled_group_ids.insert(lg.id);
                        report.pulled += 1;
                    }
                }
            }
        }
        // Remote group hard-deletes.
        for (gid, op) in &remote_changes.group_latest_op {
            if *op != ChangeOp::Delete {
                continue;
            }
            let Some(lg) = local
                .list_groups()
                .await?
                .into_iter()
                .find(|g| g.id == *gid)
            else {
                continue;
            };
            if local_pre.groups.contains(&lg.id) {
                continue;
            }
            match local.delete_group(lg.id, lg.row_version).await {
                Ok(_) => {
                    pulled_group_ids.insert(lg.id);
                    report.pulled += 1;
                }
                Err(ClientError::Store(StoreError::Conflict) | ClientError::Conflict) => {}
                Err(e) => return Err(e),
            }
        }
    }

    // ---- Pull secrets ----
    {
        let prefixes = local.group_prefix_map().await?;
        let mut local_by_key: HashMap<String, VaultSecret> = HashMap::new();
        let mut local_by_id: HashMap<Id, VaultSecret> = HashMap::new();
        let mut existing_keys: HashSet<String> = HashSet::new();
        for secret in local.list_secrets(true).await? {
            if let Some(key) = LocalVaultClient::secret_key_for(&secret, &prefixes) {
                existing_keys.insert(key.as_str().to_owned());
                local_by_key.insert(key.as_str().to_owned(), secret.clone());
            }
            local_by_id.insert(secret.id, secret);
        }

        for sid in &remote_changes.secrets {
            let latest_op = remote_changes
                .secret_latest_op
                .get(sid)
                .copied()
                .unwrap_or(ChangeOp::Upsert);
            let detail = match remote.get_secret(remote_vault_id, *sid).await {
                Ok(d) => d,
                Err(ClientError::NotFound) => {
                    if latest_op == ChangeOp::Delete
                        && let Some(ls) = local_by_id.get(sid).cloned()
                        && !local_pre.secrets.contains(&ls.id)
                        && ls.deleted_at.is_none()
                    {
                        local.purge_secret(ls.id, ls.row_version).await?;
                        local_by_id.remove(&ls.id);
                        pulled_secret_ids.insert(ls.id);
                        report.pulled += 1;
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };
            let rkey = detail.secret.key.clone();
            let existing_local = local_by_key
                .get(&rkey)
                .cloned()
                .or_else(|| local_by_id.get(sid).cloned());

            if detail.secret.deleted_at.is_some() {
                if let Some(ls) = existing_local
                    && ls.deleted_at.is_none()
                    && !local_pre.secrets.contains(&ls.id)
                {
                    local.trash_secret(ls.id, ls.row_version).await?;
                    pulled_secret_ids.insert(ls.id);
                    report.pulled += 1;
                }
                continue;
            }

            let snap = remote_secret_snapshot(remote, remote_vault_id, &detail).await?;
            match existing_local {
                None => {
                    if local_by_id.contains_key(sid) {
                        continue;
                    }
                    let created = local
                        .create_secret(secret_data_to_create(snap, Some(*sid), None))
                        .await?;
                    existing_keys.insert(created_key_string(local, &created).await?);
                    local_by_id.insert(created.id, created.clone());
                    if let Some(k) =
                        LocalVaultClient::secret_key_for(&created, &local.group_prefix_map().await?)
                    {
                        local_by_key.insert(k.as_str().to_owned(), created.clone());
                    }
                    pulled_secret_ids.insert(created.id);
                    report.pulled += 1;
                }
                Some(ls) => {
                    let locally_changed = local_pre.secrets.contains(&ls.id);
                    if ls.deleted_at.is_some() && locally_changed {
                        continue; // local trash+edit wins via push (remote gets trashed)
                    }
                    if ls.deleted_at.is_none() {
                        let lsnap = local_secret_snapshot(local, &ls).await?;
                        if secret_data_fingerprint(&lsnap) == secret_data_fingerprint(&snap) {
                            pulled_secret_ids.insert(ls.id);
                            continue;
                        }
                        if locally_changed {
                            let conflict_key =
                                build_conflict_key(&lsnap.key, ts_secs, &existing_keys)?;
                            let local_key_str = lsnap.key.clone();
                            let conflict_snap = lsnap;
                            let _ = local
                                .create_secret(secret_data_to_create(
                                    conflict_snap,
                                    None,
                                    Some(conflict_key.clone()),
                                ))
                                .await?;
                            existing_keys.insert(conflict_key.clone());
                            report.conflicts.push(SyncConflict {
                                key: SecretKey::parse(&local_key_str).map_err(ClientError::from)?,
                                conflict_key: SecretKey::parse(&conflict_key)
                                    .map_err(ClientError::from)?,
                                path: local_key_str,
                                conflict_path: conflict_key,
                            });
                        }
                    }
                    let mut current = ls.clone();
                    if current.deleted_at.is_some() {
                        local
                            .restore_secret(current.id, current.row_version)
                            .await?;
                        current = local.get_secret(current.id).await?;
                    }
                    let old_key = local_by_key
                        .iter()
                        .find(|(_, s)| s.id == current.id)
                        .map(|(k, _)| k.clone());
                    let updated = local
                        .update_secret(current.id, secret_data_to_update(snap, current.row_version))
                        .await?;
                    if let Some(old) = old_key {
                        local_by_key.remove(&old);
                    }
                    local_by_id.insert(updated.id, updated.clone());
                    if let Some(k) =
                        LocalVaultClient::secret_key_for(&updated, &local.group_prefix_map().await?)
                    {
                        local_by_key.insert(k.as_str().to_owned(), updated.clone());
                    }
                    pulled_secret_ids.insert(updated.id);
                    report.pulled += 1;
                }
            }
        }
    }

    // Persist the pull watermark before pushing so a push failure cannot
    // manufacture false conflicts on retry.
    write_cursor(local, pull_device, pull_cursor, now).await?;

    // ---- Pull certs ----
    {
        let mut local_by_name: HashMap<String, VaultCertMeta> = HashMap::new();
        let mut local_by_id: HashMap<Id, VaultCertMeta> = HashMap::new();
        for meta in local.list_certs(true).await? {
            local_by_name.insert(meta.name.clone(), meta.clone());
            local_by_id.insert(meta.id, meta);
        }
        for cid in &remote_changes.certs {
            let latest_op = remote_changes
                .cert_latest_op
                .get(cid)
                .copied()
                .unwrap_or(ChangeOp::Upsert);
            let detail = match remote.get_cert(remote_vault_id, *cid).await {
                Ok(d) => d,
                Err(ClientError::NotFound) => {
                    if latest_op == ChangeOp::Delete
                        && let Some(meta) = local_by_id.get(cid).cloned()
                        && !local_pre.certs.contains(&meta.id)
                        && meta.deleted_at.is_none()
                    {
                        local.purge_cert(meta.id, meta.row_version).await?;
                        local_by_id.remove(&meta.id);
                        pulled_cert_ids.insert(meta.id);
                        report.pulled += 1;
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };
            if detail.cert.deleted_at.is_some() && detail.cert_cipher.is_none() {
                if let Some(meta) = local_by_name
                    .get(&detail.cert.name)
                    .cloned()
                    .or_else(|| local_by_id.get(cid).cloned())
                    && meta.deleted_at.is_none()
                    && !local_pre.certs.contains(&meta.id)
                {
                    local.trash_cert(meta.id, meta.row_version).await?;
                    pulled_cert_ids.insert(meta.id);
                    report.pulled += 1;
                }
                continue;
            }
            let snap = remote_cert_snapshot(&detail)?;
            let existing = local_by_name
                .get(&snap.name)
                .cloned()
                .or_else(|| local_by_id.get(cid).cloned());
            match existing {
                None => {
                    if local_by_id.contains_key(cid) {
                        continue;
                    }
                    let created = local
                        .create_cert(cert_data_to_create(snap, Some(*cid), None))
                        .await?;
                    local_by_name.insert(created.name.clone(), created.clone());
                    local_by_id.insert(created.id, created);
                    pulled_cert_ids.insert(*cid);
                    report.pulled += 1;
                }
                Some(meta) => {
                    let locally_changed = local_pre.certs.contains(&meta.id);
                    if meta.deleted_at.is_none() {
                        let lsnap = local_cert_snapshot(local, &meta).await?;
                        if cert_data_fingerprint(&lsnap) == cert_data_fingerprint(&snap)
                            && lsnap.key_id == snap.key_id
                        {
                            pulled_cert_ids.insert(meta.id);
                            continue;
                        }
                        if locally_changed {
                            let _ = local
                                .create_cert(cert_data_to_create(
                                    lsnap,
                                    None,
                                    Some(conflict_name(&meta.name, ts_secs)),
                                ))
                                .await?;
                        }
                    } else if locally_changed {
                        continue;
                    } else {
                        // Trashed locally, live remotely: purge then recreate.
                        local.purge_cert(meta.id, meta.row_version).await?;
                        let created = local
                            .create_cert(cert_data_to_create(snap, Some(*cid), None))
                            .await?;
                        local_by_name.insert(created.name.clone(), created.clone());
                        local_by_id.insert(created.id, created.clone());
                        pulled_cert_ids.insert(created.id);
                        report.pulled += 1;
                        continue;
                    }
                    let updated = local
                        .update_cert(meta.id, cert_data_to_update(snap, meta.row_version))
                        .await?;
                    local_by_name.insert(updated.name.clone(), updated.clone());
                    local_by_id.insert(updated.id, updated);
                    pulled_cert_ids.insert(meta.id);
                    report.pulled += 1;
                }
            }
        }
    }

    // ---- Pull keys ----
    {
        let mut local_by_name: HashMap<String, VaultKeyMeta> = HashMap::new();
        let mut local_by_id: HashMap<Id, VaultKeyMeta> = HashMap::new();
        for meta in local.list_keys(true).await? {
            local_by_name.insert(meta.name.clone(), meta.clone());
            local_by_id.insert(meta.id, meta);
        }
        for kid in &remote_changes.keys {
            let latest_op = remote_changes
                .key_latest_op
                .get(kid)
                .copied()
                .unwrap_or(ChangeOp::Upsert);
            let summary = match remote.get_key(remote_vault_id, *kid).await {
                Ok(s) => s,
                Err(ClientError::NotFound) => {
                    if latest_op == ChangeOp::Delete
                        && let Some(meta) = local_by_id.get(kid).cloned()
                        && !local_pre.keys.contains(&meta.id)
                        && meta.deleted_at.is_none()
                    {
                        local.purge_key(meta.id, meta.row_version).await?;
                        local_by_id.remove(&meta.id);
                        pulled_key_ids.insert(meta.id);
                        report.pulled += 1;
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };
            let existing = local_by_name
                .get(&summary.name)
                .cloned()
                .or_else(|| local_by_id.get(kid).cloned());

            if summary.revoked_at.is_some() {
                // Monotonic revocation applies immediately, changed or not.
                if let Some(meta) = existing
                    && meta.revoked_at.is_none()
                {
                    local.revoke_key(meta.id, meta.row_version).await?;
                    pulled_key_ids.insert(meta.id);
                    report.pulled += 1;
                }
                continue;
            }
            if summary.deleted_at.is_some() {
                if let Some(meta) = existing
                    && meta.deleted_at.is_none()
                    && !local_pre.keys.contains(&meta.id)
                {
                    local.trash_key(meta.id, meta.row_version).await?;
                    pulled_key_ids.insert(meta.id);
                    report.pulled += 1;
                }
                continue;
            }

            let snap = remote_key_snapshot(remote, remote_vault_id, &summary).await?;
            match existing {
                None => {
                    if local_by_id.contains_key(kid) {
                        continue;
                    }
                    let created = local
                        .create_key(key_data_to_create(snap, Some(*kid), None))
                        .await?;
                    local_by_name.insert(created.name.clone(), created.clone());
                    local_by_id.insert(created.id, created);
                    pulled_key_ids.insert(*kid);
                    report.pulled += 1;
                }
                Some(meta) => {
                    let locally_changed = local_pre.keys.contains(&meta.id);
                    if meta.deleted_at.is_none() && meta.revoked_at.is_none() {
                        let lsnap = local_key_snapshot(local, &meta).await?;
                        if key_data_fingerprint(&lsnap) == key_data_fingerprint(&snap) {
                            pulled_key_ids.insert(meta.id);
                            continue;
                        }
                        if locally_changed {
                            let _ = local
                                .create_key(key_data_to_create(
                                    lsnap,
                                    None,
                                    Some(conflict_name(&meta.name, ts_secs)),
                                ))
                                .await?;
                        }
                    } else if locally_changed || meta.revoked_at.is_some() {
                        continue; // revoked local keys are never un-revoked by a pull
                    } else {
                        local.purge_key(meta.id, meta.row_version).await?;
                        let created = local
                            .create_key(key_data_to_create(snap, Some(*kid), None))
                            .await?;
                        local_by_name.insert(created.name.clone(), created.clone());
                        local_by_id.insert(created.id, created.clone());
                        pulled_key_ids.insert(created.id);
                        report.pulled += 1;
                        continue;
                    }
                    let updated = local
                        .update_key(meta.id, key_data_to_update(snap, meta.row_version))
                        .await?;
                    local_by_name.insert(updated.name.clone(), updated.clone());
                    local_by_id.insert(updated.id, updated);
                    pulled_key_ids.insert(meta.id);
                    report.pulled += 1;
                }
            }
        }
    }

    // ---- Push phase ----
    let post_entries = collect_local_changes(local, push_cursor0).await?;
    let post_changes = EntityChanges::from_local(&post_entries);
    let mut pushed_secret_ids: HashSet<Id> = HashSet::new();
    let mut pushed_cert_ids: HashSet<Id> = HashSet::new();
    let mut pushed_key_ids: HashSet<Id> = HashSet::new();
    let mut pushed_group_ids: HashSet<Id> = HashSet::new();

    // Push groups.
    {
        let mut remote_by_prefix: HashMap<String, GroupDto> = remote
            .list_groups(remote_vault_id)
            .await?
            .into_iter()
            .map(|g| (g.full_prefix.clone(), g))
            .collect();
        let mut remote_by_id: HashMap<Id, GroupDto> = remote_by_prefix
            .values()
            .map(|g| (g.id, g.clone()))
            .collect();
        let mut ordered: Vec<Id> = post_changes.groups.clone();
        // Parents first so creations cascade correctly.
        let local_groups_now = local.list_groups().await?;
        ordered.sort_by_key(|gid| {
            local_groups_now
                .iter()
                .find(|g| g.id == *gid)
                .map_or(usize::MAX, |g| g.full_prefix.depth())
        });
        for gid in ordered {
            if pulled_group_ids.contains(&gid) {
                continue;
            }
            let op = post_changes
                .group_latest_op
                .get(&gid)
                .copied()
                .unwrap_or(ChangeOp::Upsert);
            let local_now = local_groups_now.iter().find(|g| g.id == gid).cloned();
            match local_now {
                None => {
                    if op == ChangeOp::Delete
                        && let Some(rg) = remote_by_id.get(&gid).cloned()
                    {
                        remote
                            .delete_group(remote_vault_id, rg.id, Some(rg.row_version))
                            .await?;
                        remote_by_prefix.remove(&rg.full_prefix);
                        remote_by_id.remove(&rg.id);
                        report.pushed += 1;
                    }
                    pushed_group_ids.insert(gid);
                }
                Some(lg) => match remote_by_prefix.get(lg.full_prefix.as_str()).cloned() {
                    None => {
                        let parent_id = ensure_remote_ancestors(
                            remote,
                            remote_vault_id,
                            lg.full_prefix.as_str(),
                            &mut remote_by_prefix,
                        )
                        .await?;
                        let created = remote
                            .create_group(
                                remote_vault_id,
                                &CreateGroupDto {
                                    id: None,
                                    parent_id,
                                    name: lg.name.clone(),
                                    slug: Some(lg.slug.as_str().to_owned()),
                                    icon_id: lg.icon_id.clone(),
                                    sort_order: lg.sort_order,
                                },
                            )
                            .await?;
                        remote_by_prefix.insert(created.full_prefix.clone(), created.clone());
                        remote_by_id.insert(created.id, created);
                        report.pushed += 1;
                        pushed_group_ids.insert(gid);
                    }
                    Some(rg) => {
                        if rg.name != lg.name
                            || rg.icon_id != lg.icon_id
                            || rg.sort_order != lg.sort_order
                        {
                            let updated = remote
                                .update_group(
                                    remote_vault_id,
                                    rg.id,
                                    &UpdateGroupDto {
                                        expected_row_version: rg.row_version,
                                        parent_id: ParentIdPatch::Keep,
                                        name: Some(lg.name.clone()),
                                        slug: None,
                                        icon_id: lg.icon_id.clone(),
                                        sort_order: Some(lg.sort_order),
                                    },
                                )
                                .await?;
                            remote_by_prefix.insert(updated.full_prefix.clone(), updated.clone());
                            remote_by_id.insert(updated.id, updated);
                            report.pushed += 1;
                        }
                        pushed_group_ids.insert(gid);
                    }
                },
            }
        }
    }

    // Push secrets.
    {
        let mut remote_by_key: HashMap<String, vaelguard_core::api::SecretSummaryDto> =
            HashMap::new();
        let mut remote_by_id: HashMap<Id, vaelguard_core::api::SecretSummaryDto> = HashMap::new();
        for item in remote.list_secrets(remote_vault_id, true).await? {
            remote_by_key.insert(item.key.clone(), item.clone());
            remote_by_id.insert(item.id, item);
        }
        for sid in &post_changes.secrets {
            if pulled_secret_ids.contains(sid) {
                continue;
            }
            let op = post_changes
                .secret_latest_op
                .get(sid)
                .copied()
                .unwrap_or(ChangeOp::Upsert);
            let local_now = match local.get_secret(*sid).await {
                Ok(s) => s,
                Err(ClientError::NotFound | ClientError::Store(StoreError::NotFound)) => {
                    if op == ChangeOp::Delete
                        && let Some(rs) = remote_by_id.get(sid).cloned()
                    {
                        remote
                            .delete_secret(remote_vault_id, rs.id, true, Some(rs.row_version))
                            .await?;
                        remote_by_key.remove(&rs.key);
                        remote_by_id.remove(&rs.id);
                        report.pushed += 1;
                        pushed_secret_ids.insert(*sid);
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };
            let snap_key = {
                let prefixes = local.group_prefix_map().await?;
                LocalVaultClient::secret_key_for(&local_now, &prefixes).map_or_else(
                    || local_now.leaf_key.as_str().to_owned(),
                    |k| k.as_str().to_owned(),
                )
            };
            let matched_remote = remote_by_key
                .get(&snap_key)
                .cloned()
                .or_else(|| remote_by_id.get(sid).cloned());
            if local_now.deleted_at.is_some() {
                if let Some(rs) = matched_remote
                    && rs.deleted_at.is_none()
                {
                    remote
                        .delete_secret(remote_vault_id, rs.id, false, Some(rs.row_version))
                        .await?;
                    report.pushed += 1;
                }
                pushed_secret_ids.insert(*sid);
                continue;
            }
            let snap = local_secret_snapshot(local, &local_now).await?;
            match matched_remote {
                None => {
                    let created = remote
                        .create_secret(
                            remote_vault_id,
                            &secret_data_to_create(snap, Some(local_now.id), None),
                        )
                        .await?;
                    remote_by_key.insert(created.key.clone(), created.clone());
                    remote_by_id.insert(created.id, created);
                    report.pushed += 1;
                    pushed_secret_ids.insert(*sid);
                }
                Some(rs) => {
                    if rs.deleted_at.is_some() {
                        remote
                            .restore_secret(remote_vault_id, rs.id, Some(rs.row_version))
                            .await?;
                    }
                    let fresh = remote.get_secret(remote_vault_id, rs.id).await?;
                    let rsnap = remote_secret_snapshot(remote, remote_vault_id, &fresh).await?;
                    if secret_data_fingerprint(&rsnap) == secret_data_fingerprint(&snap) {
                        pushed_secret_ids.insert(*sid);
                        continue;
                    }
                    let updated = remote
                        .update_secret(
                            remote_vault_id,
                            rs.id,
                            &secret_data_to_update(snap, fresh.secret.row_version),
                        )
                        .await?;
                    remote_by_key.insert(updated.key.clone(), updated.clone());
                    remote_by_id.insert(updated.id, updated);
                    report.pushed += 1;
                    pushed_secret_ids.insert(*sid);
                }
            }
        }
    }

    // Push certs.
    {
        let mut remote_by_name: HashMap<String, vaelguard_core::api::CertSummaryDto> =
            HashMap::new();
        let mut remote_by_id: HashMap<Id, vaelguard_core::api::CertSummaryDto> = HashMap::new();
        for item in remote.list_certs(remote_vault_id, true).await? {
            remote_by_name.insert(item.name.clone(), item.clone());
            remote_by_id.insert(item.id, item);
        }
        for cid in &post_changes.certs {
            if pulled_cert_ids.contains(cid) {
                continue;
            }
            let op = post_changes
                .cert_latest_op
                .get(cid)
                .copied()
                .unwrap_or(ChangeOp::Upsert);
            let meta = match local.get_cert_meta(*cid).await {
                Ok(m) => m,
                Err(ClientError::NotFound | ClientError::Store(StoreError::NotFound)) => {
                    if op == ChangeOp::Delete
                        && let Some(rs) = remote_by_id.get(cid).cloned()
                    {
                        remote
                            .delete_cert(remote_vault_id, rs.id, true, Some(rs.row_version))
                            .await?;
                        remote_by_name.remove(&rs.name);
                        remote_by_id.remove(&rs.id);
                        report.pushed += 1;
                        pushed_cert_ids.insert(*cid);
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };
            let matched = remote_by_name
                .get(&meta.name)
                .cloned()
                .or_else(|| remote_by_id.get(cid).cloned());
            if meta.deleted_at.is_some() {
                if let Some(rs) = matched
                    && rs.deleted_at.is_none()
                {
                    remote
                        .delete_cert(remote_vault_id, rs.id, false, Some(rs.row_version))
                        .await?;
                    report.pushed += 1;
                }
                pushed_cert_ids.insert(*cid);
                continue;
            }
            let snap = local_cert_snapshot(local, &meta).await?;
            match matched {
                None => {
                    let created = remote
                        .create_cert(
                            remote_vault_id,
                            &cert_data_to_create(snap, Some(meta.id), None),
                        )
                        .await?;
                    remote_by_name.insert(created.cert.name.clone(), created.cert.clone());
                    remote_by_id.insert(created.cert.id, created.cert);
                    report.pushed += 1;
                    pushed_cert_ids.insert(*cid);
                }
                Some(rs) => {
                    let fresh = remote.get_cert(remote_vault_id, rs.id).await?;
                    let rsnap = remote_cert_snapshot(&fresh)?;
                    if cert_data_fingerprint(&rsnap) == cert_data_fingerprint(&snap) {
                        pushed_cert_ids.insert(*cid);
                        continue;
                    }
                    let updated = remote
                        .update_cert(
                            remote_vault_id,
                            rs.id,
                            &cert_data_to_update(snap, fresh.cert.row_version),
                        )
                        .await?;
                    remote_by_name.insert(updated.cert.name.clone(), updated.cert.clone());
                    remote_by_id.insert(updated.cert.id, updated.cert);
                    report.pushed += 1;
                    pushed_cert_ids.insert(*cid);
                }
            }
        }
    }

    // Push keys.
    {
        let mut remote_by_name: HashMap<String, KeySummaryDto> = HashMap::new();
        let mut remote_by_id: HashMap<Id, KeySummaryDto> = HashMap::new();
        for item in remote.list_keys(remote_vault_id, true).await? {
            remote_by_name.insert(item.name.clone(), item.clone());
            remote_by_id.insert(item.id, item);
        }
        for kid in &post_changes.keys {
            if pulled_key_ids.contains(kid) {
                continue;
            }
            let op = post_changes
                .key_latest_op
                .get(kid)
                .copied()
                .unwrap_or(ChangeOp::Upsert);
            let meta = match local.get_key_meta(*kid).await {
                Ok(m) => m,
                Err(ClientError::NotFound | ClientError::Store(StoreError::NotFound)) => {
                    if op == ChangeOp::Delete
                        && let Some(rs) = remote_by_id.get(kid).cloned()
                    {
                        remote
                            .delete_key(remote_vault_id, rs.id, true, Some(rs.row_version))
                            .await?;
                        remote_by_name.remove(&rs.name);
                        remote_by_id.remove(&rs.id);
                        report.pushed += 1;
                        pushed_key_ids.insert(*kid);
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };
            let matched = remote_by_name
                .get(&meta.name)
                .cloned()
                .or_else(|| remote_by_id.get(kid).cloned());
            if meta.deleted_at.is_some() {
                if let Some(rs) = matched
                    && rs.deleted_at.is_none()
                {
                    remote
                        .delete_key(remote_vault_id, rs.id, false, Some(rs.row_version))
                        .await?;
                    report.pushed += 1;
                }
                pushed_key_ids.insert(*kid);
                continue;
            }
            if meta.revoked_at.is_some() {
                if let Some(rs) = matched {
                    let fresh = remote.get_key(remote_vault_id, rs.id).await?;
                    if fresh.revoked_at.is_none() {
                        remote
                            .revoke_key(remote_vault_id, rs.id, Some(fresh.row_version))
                            .await?;
                        report.pushed += 1;
                    }
                }
                pushed_key_ids.insert(*kid);
                continue;
            }
            // A private key whose material cannot be represented on the wire
            // (structured RSA components) is left unhandled so the push
            // cursor cannot jump over it.
            let snap = local_key_snapshot(local, &meta).await?;
            if snap.visibility == KeyVisibility::Private && snap.private_bytes.is_none() {
                continue;
            }
            match matched {
                None => {
                    let created = remote
                        .create_key(
                            remote_vault_id,
                            &key_data_to_create(snap, Some(meta.id), None),
                        )
                        .await?;
                    remote_by_name.insert(created.name.clone(), created.clone());
                    remote_by_id.insert(created.id, created);
                    report.pushed += 1;
                    pushed_key_ids.insert(*kid);
                }
                Some(rs) => {
                    let fresh = remote.get_key(remote_vault_id, rs.id).await?;
                    if fresh.revoked_at.is_some() {
                        // Monotonic revocation already applied during pull
                        // (or remotely): converge locally on the next sync.
                        continue;
                    }
                    let rsnap = remote_key_snapshot(remote, remote_vault_id, &fresh).await?;
                    if key_data_fingerprint(&rsnap) == key_data_fingerprint(&snap) {
                        pushed_key_ids.insert(*kid);
                        continue;
                    }
                    let updated = remote
                        .update_key(
                            remote_vault_id,
                            rs.id,
                            &key_data_to_update(snap, fresh.row_version),
                        )
                        .await?;
                    remote_by_name.insert(updated.name.clone(), updated.clone());
                    remote_by_id.insert(updated.id, updated);
                    report.pushed += 1;
                    pushed_key_ids.insert(*kid);
                }
            }
        }
    }

    // Advance the push watermark only across the contiguous handled prefix.
    let mut new_pushed_seq = push_cursor0;
    for entry in &post_entries {
        let handled = match entry.entity_kind {
            ChangeEntityKind::Secret | ChangeEntityKind::SecretVersion | ChangeEntityKind::Tag => {
                pulled_secret_ids.contains(&entry.entity_id)
                    || pushed_secret_ids.contains(&entry.entity_id)
            }
            ChangeEntityKind::Cert => {
                pulled_cert_ids.contains(&entry.entity_id)
                    || pushed_cert_ids.contains(&entry.entity_id)
            }
            ChangeEntityKind::Key => {
                pulled_key_ids.contains(&entry.entity_id)
                    || pushed_key_ids.contains(&entry.entity_id)
            }
            ChangeEntityKind::Group => {
                pulled_group_ids.contains(&entry.entity_id)
                    || pushed_group_ids.contains(&entry.entity_id)
            }
            _ => true,
        };
        if !handled {
            break;
        }
        new_pushed_seq = entry.sync_seq;
    }
    write_cursor(local, push_device, new_pushed_seq, now).await?;

    report.last_pushed_seq = new_pushed_seq;
    report.last_pulled_seq = pull_cursor;
    Ok(report)
}

async fn created_key_string(
    local: &LocalVaultClient,
    secret: &VaultSecret,
) -> Result<String, ClientError> {
    let prefixes = local.group_prefix_map().await?;
    Ok(
        LocalVaultClient::secret_key_for(secret, &prefixes).map_or_else(
            || secret.leaf_key.as_str().to_owned(),
            |k| k.as_str().to_owned(),
        ),
    )
}
