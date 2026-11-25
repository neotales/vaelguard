//! Bidirectional local ↔ remote vault synchronization with non-destructive conflict preservation.

use std::collections::{HashMap, HashSet};

use vaelsguard_core::api::{
    CertMetaInputDto, CreateItemRequestDto, ItemDetailDto, ItemPayloadDto, KeyMetaInputDto,
    RevealItemResponseDto, UpdateItemRequestDto,
};
use vaelsguard_core::{
    ChangeEntityKind, ChangeOp, Id, Timestamp, VaultItemKind, VaultPath, VaultStore as _,
    VaultSyncRemote, floor_micros,
};

use crate::error::ClientError;
use crate::local::LocalVaultClient;
use crate::remote::RemoteClient;

/// Record of a sync conflict where both local and remote modified the same `(kind, path)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncConflict {
    /// Item kind.
    pub item_kind: VaultItemKind,
    /// Original item path (holds remote version after sync).
    pub path: String,
    /// Conflict copy path holding the preserved local version (`<path>-conflict-<ts>`).
    pub conflict_path: String,
}

/// Summary report returned by [`sync_vault`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SyncReport {
    /// Number of remote item changes pulled to local.
    pub pulled: usize,
    /// Number of local item changes pushed to remote.
    pub pushed: usize,
    /// Conflicts detected and preserved as `<path>-conflict-<ts>` copies.
    pub conflicts: Vec<SyncConflict>,
    /// Updated local `last_pushed_seq` watermark.
    pub last_pushed_seq: u64,
    /// Updated remote `last_pulled_seq` watermark.
    pub last_pulled_seq: u64,
}

fn detail_to_cert_input(detail: &ItemDetailDto) -> Option<CertMetaInputDto> {
    detail.cert_meta.as_ref().map(|c| CertMetaInputDto {
        encoding: Some(c.encoding),
        fingerprint: Some(c.fingerprint.clone()),
        subject: c.subject.clone(),
        issuer: c.issuer.clone(),
        serial: c.serial.clone(),
        not_before: c.not_before.clone(),
        not_after: c.not_after.clone(),
    })
}

fn detail_to_key_input(detail: &ItemDetailDto) -> Option<KeyMetaInputDto> {
    detail.key_meta.as_ref().map(|k| KeyMetaInputDto {
        key_usage: k.key_usage,
        visibility: k.visibility,
        algorithm: k.algorithm.clone(),
        fingerprint: k.fingerprint.clone(),
        public_blob: k.public_blob.clone(),
        comment: k.comment.clone(),
    })
}

fn build_conflict_path(
    base_path: &str,
    ts_secs: i64,
    existing_paths: &HashSet<String>,
) -> Result<String, ClientError> {
    let candidate = format!("{base_path}-conflict-{ts_secs}");
    if !existing_paths.contains(&candidate) && VaultPath::parse(&candidate).is_ok() {
        return Ok(candidate);
    }
    for n in 1..=100 {
        let with_idx = format!("{base_path}-conflict-{ts_secs}-{n}");
        if !existing_paths.contains(&with_idx) && VaultPath::parse(&with_idx).is_ok() {
            return Ok(with_idx);
        }
    }
    Err(ClientError::Conflict)
}

/// Synchronize a `local_single_user` vault with a `ServerSealed` remote vault on `vaelsguard-server`.
///
/// - Pulls remote changes since `last_pulled_seq` and upserts them locally.
/// - Detects same-path dual modifications since the last sync, preserving both copies by
///   saving the local version to `<path>-conflict-<ts>` and applying the remote version to `<path>`.
/// - Pushes local changes since `last_pushed_seq` (including any preserved conflict copies) to remote.
/// - Persists updated sync watermarks in `vault_sync_remote`.
///
/// # Errors
/// Returns [`ClientError`] if local is locked, remote is sealed/unreachable, or sync operations fail.
#[allow(clippy::too_many_lines)]
pub async fn sync_vault(
    local: &LocalVaultClient,
    local_vault_id: Id,
    remote: &RemoteClient,
    remote_vault_id: Id,
) -> Result<SyncReport, ClientError> {
    let _local_vault = local.get_vault(local_vault_id).await?;
    let remote_vault = remote
        .list_vaults()
        .await?
        .into_iter()
        .find(|v| v.id == remote_vault_id)
        .ok_or(ClientError::NotFound)?;

    let existing_remotes = local.store().list_sync_remotes(local_vault_id).await?;
    let existing_binding = existing_remotes
        .into_iter()
        .find(|r| r.remote_url == remote.base_url() && r.remote_vault_id == remote_vault_id);

    let last_pushed_seq = existing_binding.as_ref().map_or(0, |r| r.last_pushed_seq);
    let mut pull_cursor = existing_binding.as_ref().map_or(0, |r| r.last_pulled_seq);

    // Snapshot local changes since last_pushed_seq before pull mutates local state.
    let pre_pull_local_changes = local
        .store()
        .list_changes(local.tenant_id(), local_vault_id, last_pushed_seq, 4096)
        .await?;
    let mut locally_modified_ids = HashSet::new();
    for ch in &pre_pull_local_changes {
        if matches!(
            ch.entity_kind,
            ChangeEntityKind::Item | ChangeEntityKind::ItemVersion
        ) {
            locally_modified_ids.insert(ch.entity_id);
        }
    }

    let local_items_before = local.list_items(local_vault_id, None, true, None).await?;
    let mut local_by_key: HashMap<(VaultItemKind, String), vaelsguard_core::api::ItemSummaryDto> =
        HashMap::new();
    let mut existing_paths: HashSet<String> = HashSet::new();
    for item in local_items_before {
        existing_paths.insert(item.path.clone());
        local_by_key.insert((item.item_kind, item.path.clone()), item);
    }

    let mut report = SyncReport::default();
    let mut pulled_local_item_ids: HashSet<Id> = HashSet::new();
    let mut seen_remote_item_ids: HashSet<Id> = HashSet::new();
    let now = floor_micros(Timestamp::now_utc())?;

    // Step 1: Pull remote changes.
    loop {
        let batch = remote
            .list_changes(remote_vault_id, pull_cursor, 200)
            .await?;
        if batch.changes.is_empty() {
            break;
        }
        for ch in batch.changes {
            pull_cursor = ch.sync_seq;
            if !matches!(
                ch.entity_kind,
                ChangeEntityKind::Item | ChangeEntityKind::ItemVersion
            ) {
                continue;
            }
            if ch.op == ChangeOp::Delete || !seen_remote_item_ids.insert(ch.entity_id) {
                continue;
            }

            let remote_detail = match remote.get_item(remote_vault_id, ch.entity_id).await {
                Ok(d) => d,
                Err(ClientError::NotFound) => continue,
                Err(e) => return Err(e),
            };
            let key = (
                remote_detail.item.item_kind,
                remote_detail.item.path.clone(),
            );

            if remote_detail.item.deleted_at.is_some() {
                if let Some(existing_local) = local_by_key.get(&key)
                    && existing_local.deleted_at.is_none()
                    && !locally_modified_ids.contains(&existing_local.id)
                {
                    local
                        .trash_item(
                            local_vault_id,
                            existing_local.id,
                            existing_local.row_version,
                        )
                        .await?;
                    pulled_local_item_ids.insert(existing_local.id);
                    report.pulled += 1;
                }
                continue;
            }

            let revealed = match remote
                .reveal_item(remote_vault_id, ch.entity_id, None)
                .await
            {
                Ok(RevealItemResponseDto::ServerSealed { payload, .. }) => payload,
                Ok(RevealItemResponseDto::ClientE2eeDouble { .. }) => {
                    return Err(ClientError::InvalidInput(
                        "sync_vault requires server_sealed remote vault",
                    ));
                }
                Err(ClientError::KeyRevoked) => continue,
                Err(e) => return Err(e),
            };

            let cert_meta = detail_to_cert_input(&remote_detail);
            let key_meta = detail_to_key_input(&remote_detail);

            if let Some(existing_local) = local_by_key.get(&key).cloned() {
                if existing_local.deleted_at.is_some() {
                    local
                        .restore_item(
                            local_vault_id,
                            existing_local.id,
                            existing_local.row_version,
                        )
                        .await?;
                }
                let local_detail = local.get_item(local_vault_id, existing_local.id).await?;
                let row_ver = local_detail.item.row_version;

                if locally_modified_ids.contains(&existing_local.id) {
                    // Conflict: preserve local version under `<path>-conflict-<ts>`.
                    let local_payload = local
                        .reveal_item(local_vault_id, existing_local.id, None)
                        .await?;
                    let conflict_path = build_conflict_path(
                        &existing_local.path,
                        now.unix_timestamp(),
                        &existing_paths,
                    )?;
                    existing_paths.insert(conflict_path.clone());
                    let conflict_req = CreateItemRequestDto {
                        id: None,
                        version_id: None,
                        item_kind: existing_local.item_kind,
                        path: conflict_path.clone(),
                        folder_id: None,
                        title: local_detail.item.title.clone(),
                        tags: local_detail.item.tags.clone(),
                        summary: local_detail.item.summary.clone(),
                        disabled: local_detail.item.disabled,
                        expires_at: local_detail.item.expires_at.clone(),
                        payload: Some(local_payload),
                        inner_ciphertext: None,
                        inner_metadata_cipher: None,
                        dek_id: None,
                        dek_epoch: None,
                        key_meta: detail_to_key_input(&local_detail),
                        cert_meta: detail_to_cert_input(&local_detail),
                        login_index: Vec::new(),
                    };
                    local.create_item(local_vault_id, conflict_req).await?;
                    report.conflicts.push(SyncConflict {
                        item_kind: existing_local.item_kind,
                        path: existing_local.path.clone(),
                        conflict_path,
                    });
                }

                let updated = local
                    .update_item(
                        local_vault_id,
                        existing_local.id,
                        UpdateItemRequestDto {
                            expected_row_version: row_ver,
                            version_id: None,
                            path: remote_detail.item.path.clone(),
                            folder_id: None,
                            title: remote_detail.item.title.clone(),
                            tags: remote_detail.item.tags.clone(),
                            summary: remote_detail.item.summary.clone(),
                            payload: Some(revealed),
                            inner_ciphertext: None,
                            inner_metadata_cipher: None,
                            dek_id: None,
                            dek_epoch: None,
                            key_meta,
                            cert_meta,
                            login_index: Vec::new(),
                        },
                    )
                    .await?;
                pulled_local_item_ids.insert(updated.id);
                local_by_key.insert(key, updated);
                report.pulled += 1;
            } else {
                let created = local
                    .create_item(
                        local_vault_id,
                        CreateItemRequestDto {
                            id: None,
                            version_id: None,
                            item_kind: remote_detail.item.item_kind,
                            path: remote_detail.item.path.clone(),
                            folder_id: None,
                            title: remote_detail.item.title.clone(),
                            tags: remote_detail.item.tags.clone(),
                            summary: remote_detail.item.summary.clone(),
                            disabled: remote_detail.item.disabled,
                            expires_at: remote_detail.item.expires_at.clone(),
                            payload: Some(revealed),
                            inner_ciphertext: None,
                            inner_metadata_cipher: None,
                            dek_id: None,
                            dek_epoch: None,
                            key_meta,
                            cert_meta,
                            login_index: Vec::new(),
                        },
                    )
                    .await?;
                existing_paths.insert(created.path.clone());
                pulled_local_item_ids.insert(created.id);
                local_by_key.insert(key, created);
                report.pulled += 1;
            }
        }
    }

    // Step 2: Push local changes since last_pushed_seq (excluding items just pulled from remote).
    let post_pull_local_changes = local
        .store()
        .list_changes(local.tenant_id(), local_vault_id, last_pushed_seq, 4096)
        .await?;
    let mut push_ids: Vec<Id> = Vec::new();
    let mut push_seen: HashSet<Id> = HashSet::new();
    for ch in post_pull_local_changes {
        if matches!(
            ch.entity_kind,
            ChangeEntityKind::Item | ChangeEntityKind::ItemVersion
        ) && !pulled_local_item_ids.contains(&ch.entity_id)
            && push_seen.insert(ch.entity_id)
        {
            push_ids.push(ch.entity_id);
        }
    }

    if !push_ids.is_empty() {
        let remote_items = remote.list_items(remote_vault_id, None, true, None).await?;
        let mut remote_by_key: HashMap<(VaultItemKind, String), _> = HashMap::new();
        for ri in remote_items {
            remote_by_key.insert((ri.item_kind, ri.path.clone()), ri);
        }

        for local_item_id in push_ids {
            let local_detail = match local.get_item(local_vault_id, local_item_id).await {
                Ok(d) => d,
                Err(ClientError::NotFound) => continue,
                Err(e) => return Err(e),
            };
            let key = (local_detail.item.item_kind, local_detail.item.path.clone());
            if local_detail.item.deleted_at.is_some() {
                if let Some(ri) = remote_by_key.get(&key)
                    && ri.deleted_at.is_none()
                {
                    remote
                        .delete_item(remote_vault_id, ri.id, false, Some(ri.row_version))
                        .await?;
                    report.pushed += 1;
                }
                continue;
            }

            let payload: ItemPayloadDto =
                match local.reveal_item(local_vault_id, local_item_id, None).await {
                    Ok(p) => p,
                    Err(ClientError::KeyRevoked) => continue,
                    Err(e) => return Err(e),
                };
            let cert_meta = detail_to_cert_input(&local_detail);
            let key_meta = detail_to_key_input(&local_detail);

            if let Some(ri) = remote_by_key.get(&key) {
                if ri.deleted_at.is_some() {
                    remote
                        .restore_item(remote_vault_id, ri.id, Some(ri.row_version))
                        .await?;
                }
                let latest_remote = remote.get_item(remote_vault_id, ri.id).await?;
                remote
                    .update_item(
                        remote_vault_id,
                        ri.id,
                        &UpdateItemRequestDto {
                            expected_row_version: latest_remote.item.row_version,
                            version_id: None,
                            path: local_detail.item.path.clone(),
                            folder_id: None,
                            title: local_detail.item.title.clone(),
                            tags: local_detail.item.tags.clone(),
                            summary: local_detail.item.summary.clone(),
                            payload: Some(payload),
                            inner_ciphertext: None,
                            inner_metadata_cipher: None,
                            dek_id: None,
                            dek_epoch: None,
                            key_meta,
                            cert_meta,
                            login_index: Vec::new(),
                        },
                    )
                    .await?;
                report.pushed += 1;
            } else {
                let created = remote
                    .create_item(
                        remote_vault_id,
                        &CreateItemRequestDto {
                            id: None,
                            version_id: None,
                            item_kind: local_detail.item.item_kind,
                            path: local_detail.item.path.clone(),
                            folder_id: None,
                            title: local_detail.item.title.clone(),
                            tags: local_detail.item.tags.clone(),
                            summary: local_detail.item.summary.clone(),
                            disabled: local_detail.item.disabled,
                            expires_at: local_detail.item.expires_at.clone(),
                            payload: Some(payload),
                            inner_ciphertext: None,
                            inner_metadata_cipher: None,
                            dek_id: None,
                            dek_epoch: None,
                            key_meta,
                            cert_meta,
                            login_index: Vec::new(),
                        },
                    )
                    .await?;
                remote_by_key.insert(key, created);
                report.pushed += 1;
            }
        }
    }

    // Step 3: Persist updated watermarks.
    let final_local_vault = local.get_vault(local_vault_id).await?;
    let new_pushed_seq = final_local_vault.sync_seq;
    let new_pulled_seq = pull_cursor;
    let remote_rec = VaultSyncRemote {
        id: existing_binding.as_ref().map_or_else(Id::now_v7, |r| r.id),
        vault_id: local_vault_id,
        remote_url: remote.base_url().to_owned(),
        remote_tenant_id: remote_vault.tenant_id,
        remote_vault_id,
        last_pushed_seq: new_pushed_seq,
        last_pulled_seq: new_pulled_seq,
        last_synced_at: Some(now),
        created_at: existing_binding.as_ref().map_or(now, |r| r.created_at),
        updated_at: now,
    };
    local.store().upsert_sync_remote(&remote_rec).await?;

    report.last_pushed_seq = new_pushed_seq;
    report.last_pulled_seq = new_pulled_seq;
    Ok(report)
}
