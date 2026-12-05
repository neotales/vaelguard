//! Bidirectional local ↔ remote vault synchronization with non-destructive conflict preservation.

use std::collections::{HashMap, HashSet};

use vaelguard_core::api::{
    CertMetaInputDto, CreateSecretRequestDto, KeyMetaInputDto, RevealSecretResponseDto,
    SecretDetailDto, SecretSummaryDto, UpdateSecretRequestDto, VaultPayloadDto,
};
use vaelguard_core::{
    ChangeEntityKind, ChangeOp, Id, StoreError, Timestamp, VaultChangeLog, VaultPath,
    VaultSecretKind, VaultStore as _, VaultSyncRemote, floor_micros,
};

use crate::error::ClientError;
use crate::local::LocalVaultClient;
use crate::remote::RemoteClient;

/// Record of a sync conflict where both local and remote modified the same `(kind, path)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncConflict {
    /// Secret kind.
    pub secret_kind: VaultSecretKind,
    /// Original secret path (holds remote version after sync).
    pub path: String,
    /// Conflict copy path holding the preserved local version (`<path>-conflict-<ts>`).
    pub conflict_path: String,
}

/// Summary report returned by [`sync_vault`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SyncReport {
    /// Number of remote secret changes pulled to local.
    pub pulled: usize,
    /// Number of local secret changes pushed to remote.
    pub pushed: usize,
    /// Conflicts detected and preserved as `<path>-conflict-<ts>` copies.
    pub conflicts: Vec<SyncConflict>,
    /// Updated local `last_pushed_seq` watermark.
    pub last_pushed_seq: u64,
    /// Updated remote `last_pulled_seq` watermark.
    pub last_pulled_seq: u64,
}

fn detail_to_cert_input(detail: &SecretDetailDto) -> Option<CertMetaInputDto> {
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

fn detail_to_key_input(detail: &SecretDetailDto) -> Option<KeyMetaInputDto> {
    detail.key_meta.as_ref().map(|k| KeyMetaInputDto {
        key_usage: k.key_usage,
        key_kind: k.key_kind,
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

async fn collect_local_changes_since(
    local: &LocalVaultClient,
    local_vault_id: Id,
    since_seq: u64,
) -> Result<Vec<VaultChangeLog>, ClientError> {
    const BATCH_LIMIT: usize = 1000;
    let mut cursor = since_seq;
    let mut all = Vec::new();
    loop {
        let batch = local
            .store()
            .list_changes(local.tenant_id(), local_vault_id, cursor, BATCH_LIMIT)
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

/// Synchronize a `local_single_user` vault with a `ServerSealed` remote vault on `vaelguard-server`.
///
/// - Pulls remote changes since `last_pulled_seq` and upserts/revokes/purges them locally.
/// - Detects same-path dual modifications since the last sync, preserving both copies by
///   saving the local version to `<path>-conflict-<ts>` and applying the remote version to `<path>`.
/// - Pushes local changes since `last_pushed_seq` (including conflict copies, revocations, and
///   hard-purge tombstones) to remote, advancing `last_pushed_seq` only to the contiguous `sync_seq`
///   actually handled.
/// - Persists updated sync watermarks in `vault_sync_remote`.
///
/// # Errors
/// Returns [`ClientError`] if local is locked, remote is locked/unreachable, sync history was
/// truncated (`pull_cursor < min_sync_seq`), remote binding mismatches `remote_vault_id`, or sync
/// operations fail.
#[allow(clippy::too_many_lines)]
pub async fn sync_vault(
    local: &LocalVaultClient,
    local_vault_id: Id,
    remote: &RemoteClient,
    remote_vault_id: Id,
) -> Result<SyncReport, ClientError> {
    if local.is_fips_mode() {
        return Err(ClientError::FipsDisallowed(
            "remote vault sync is disallowed in FIPS mode",
        ));
    }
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
        .find(|r| r.remote_url == remote.base_url());
    if let Some(ref b) = existing_binding
        && (b.remote_vault_id != remote_vault_id || b.remote_tenant_id != remote_vault.tenant_id)
    {
        return Err(ClientError::Conflict);
    }

    let binding_id = existing_binding.as_ref().map_or_else(Id::now_v7, |r| r.id);
    let last_pushed_seq = existing_binding.as_ref().map_or(0, |r| r.last_pushed_seq);
    let initial_pulled_seq = existing_binding.as_ref().map_or(0, |r| r.last_pulled_seq);
    let mut pull_cursor = initial_pulled_seq;

    // Snapshot local changes since last_pushed_seq before pull mutates local state.
    let pre_pull_local_changes =
        collect_local_changes_since(local, local_vault_id, last_pushed_seq).await?;
    let mut locally_modified_ids = HashSet::new();
    for ch in &pre_pull_local_changes {
        if matches!(
            ch.entity_kind,
            ChangeEntityKind::Item | ChangeEntityKind::ItemVersion
        ) {
            locally_modified_ids.insert(ch.entity_id);
        }
    }

    let local_folders: HashSet<Id> = local
        .list_folders(local_vault_id, false)
        .await?
        .into_iter()
        .map(|f| f.id)
        .collect();
    let remote_folders: HashSet<Id> = remote
        .list_folders(remote_vault_id)
        .await?
        .into_iter()
        .map(|f| f.id)
        .collect();

    let local_items_before = local.list_secrets(local_vault_id, None, true, None).await?;
    let mut local_by_key: HashMap<(VaultSecretKind, String), SecretSummaryDto> = HashMap::new();
    let mut local_by_id: HashMap<Id, SecretSummaryDto> = HashMap::new();
    let mut existing_paths: HashSet<String> = HashSet::new();
    for item in local_items_before {
        existing_paths.insert(item.path.clone());
        local_by_id.insert(item.id, item.clone());
        local_by_key.insert((item.secret_kind, item.path.clone()), item);
    }

    let mut report = SyncReport::default();
    let mut pulled_local_item_ids: HashSet<Id> = HashSet::new();
    let mut seen_remote_item_ids: HashSet<Id> = HashSet::new();
    let now = floor_micros(Timestamp::now_utc())?;
    let created_at = existing_binding.as_ref().map_or(now, |r| r.created_at);

    // Step 1: Pull remote changes.
    loop {
        let batch = remote
            .list_changes(remote_vault_id, pull_cursor, 200)
            .await?;
        if pull_cursor > 0 && pull_cursor < batch.min_sync_seq {
            return Err(ClientError::Conflict);
        }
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
            if ch.op == ChangeOp::Delete {
                if let Some(existing_local) = local_by_id.get(&ch.entity_id).cloned()
                    && !locally_modified_ids.contains(&existing_local.id)
                    && let Ok(detail) = local.get_secret(local_vault_id, existing_local.id).await
                {
                    local
                        .purge_secret(local_vault_id, existing_local.id, detail.secret.row_version)
                        .await?;
                    local_by_id.remove(&existing_local.id);
                    local_by_key.remove(&(detail.secret.secret_kind, detail.secret.path));
                    pulled_local_item_ids.insert(existing_local.id);
                    report.pulled += 1;
                }
                continue;
            }
            if !seen_remote_item_ids.insert(ch.entity_id) {
                continue;
            }

            let Some(ch_kind) = ch
                .secret_kind
                .or_else(|| local_by_id.get(&ch.entity_id).map(|s| s.secret_kind))
            else {
                continue;
            };
            let remote_detail = match remote
                .get_secret(remote_vault_id, ch_kind, ch.entity_id)
                .await
            {
                Ok(d) => d,
                Err(ClientError::NotFound) => continue,
                Err(e) => return Err(e),
            };
            let key = (
                remote_detail.secret.secret_kind,
                remote_detail.secret.path.clone(),
            );
            let existing_local = local_by_key
                .get(&key)
                .or_else(|| local_by_id.get(&remote_detail.secret.id))
                .cloned();

            if remote_detail.secret.deleted_at.is_some() {
                if let Some(existing_local) = existing_local
                    && existing_local.deleted_at.is_none()
                    && !locally_modified_ids.contains(&existing_local.id)
                {
                    local
                        .trash_secret(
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

            if remote_detail
                .key_meta
                .as_ref()
                .is_some_and(|km| km.revoked_at.is_some())
            {
                if let Some(existing_local) = existing_local {
                    let local_detail = local.get_secret(local_vault_id, existing_local.id).await?;
                    if let Some(local_km) = local_detail.key_meta
                        && local_km.revoked_at.is_none()
                    {
                        local
                            .revoke_key_secret(
                                local_vault_id,
                                existing_local.id,
                                local_km.row_version,
                            )
                            .await?;
                        pulled_local_item_ids.insert(existing_local.id);
                        report.pulled += 1;
                    }
                }
                continue;
            }

            let revealed = match remote
                .reveal_secret(remote_vault_id, ch_kind, ch.entity_id, None)
                .await
            {
                Ok(RevealSecretResponseDto::ServerSealed { payload, .. }) => payload,
                Ok(RevealSecretResponseDto::ClientE2eeDouble { .. }) => {
                    return Err(ClientError::InvalidInput(
                        "sync_vault requires server_sealed remote vault",
                    ));
                }
                Err(ClientError::KeyRevoked) => continue,
                Err(e) => return Err(e),
            };

            let cert_meta = detail_to_cert_input(&remote_detail);
            let key_meta = detail_to_key_input(&remote_detail);

            if let Some(existing_local) = existing_local {
                if existing_local.deleted_at.is_some() {
                    local
                        .restore_secret(
                            local_vault_id,
                            existing_local.id,
                            existing_local.row_version,
                        )
                        .await?;
                }
                let local_detail = local.get_secret(local_vault_id, existing_local.id).await?;
                let row_ver = local_detail.secret.row_version;

                if locally_modified_ids.contains(&existing_local.id) {
                    // Conflict: preserve local version under `<path>-conflict-<ts>`.
                    let local_payload = local
                        .reveal_secret(local_vault_id, existing_local.id, None)
                        .await?;
                    let conflict_path = build_conflict_path(
                        &existing_local.path,
                        now.unix_timestamp(),
                        &existing_paths,
                    )?;
                    existing_paths.insert(conflict_path.clone());
                    let conflict_req = CreateSecretRequestDto {
                        id: None,
                        version_id: None,
                        secret_kind: existing_local.secret_kind,
                        path: conflict_path.clone(),
                        folder_id: local_detail
                            .secret
                            .folder_id
                            .filter(|fid| local_folders.contains(fid)),
                        title: local_detail.secret.title.clone(),
                        tags: local_detail.secret.tags.clone(),
                        summary: local_detail.secret.summary.clone(),
                        disabled: local_detail.secret.disabled,
                        expires_at: local_detail.secret.expires_at.clone(),
                        payload: Some(local_payload),
                        inner_ciphertext: None,
                        inner_metadata_cipher: None,
                        dek_id: None,
                        dek_epoch: None,
                        key_meta: detail_to_key_input(&local_detail),
                        cert_meta: detail_to_cert_input(&local_detail),
                        login_index: Vec::new(),
                    };
                    let conflict_created =
                        local.create_secret(local_vault_id, conflict_req).await?;
                    local_by_id.insert(conflict_created.id, conflict_created.clone());
                    local_by_key.insert(
                        (conflict_created.secret_kind, conflict_created.path.clone()),
                        conflict_created,
                    );
                    report.conflicts.push(SyncConflict {
                        secret_kind: existing_local.secret_kind,
                        path: existing_local.path.clone(),
                        conflict_path,
                    });
                }

                let target_folder_id = remote_detail
                    .secret
                    .folder_id
                    .filter(|fid| local_folders.contains(fid))
                    .or(local_detail.secret.folder_id);
                let updated = local
                    .update_secret(
                        local_vault_id,
                        existing_local.id,
                        UpdateSecretRequestDto {
                            expected_row_version: row_ver,
                            version_id: None,
                            path: remote_detail.secret.path.clone(),
                            folder_id: target_folder_id,
                            title: remote_detail.secret.title.clone(),
                            tags: remote_detail.secret.tags.clone(),
                            summary: remote_detail.secret.summary.clone(),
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
                local_by_id.insert(updated.id, updated.clone());
                local_by_key.insert(key, updated);
                report.pulled += 1;
            } else {
                let created = local
                    .create_secret(
                        local_vault_id,
                        CreateSecretRequestDto {
                            id: Some(remote_detail.secret.id),
                            version_id: None,
                            secret_kind: remote_detail.secret.secret_kind,
                            path: remote_detail.secret.path.clone(),
                            folder_id: remote_detail
                                .secret
                                .folder_id
                                .filter(|fid| local_folders.contains(fid)),
                            title: remote_detail.secret.title.clone(),
                            tags: remote_detail.secret.tags.clone(),
                            summary: remote_detail.secret.summary.clone(),
                            disabled: remote_detail.secret.disabled,
                            expires_at: remote_detail.secret.expires_at.clone(),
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
                local_by_id.insert(created.id, created.clone());
                local_by_key.insert(key, created);
                report.pulled += 1;
            }
        }
    }

    // Persist `last_pulled_seq` immediately after Step 1 so Step 2 retries cannot create
    // false conflicts on already-pulled secrets.
    if pull_cursor > initial_pulled_seq || existing_binding.is_none() {
        local
            .store()
            .upsert_sync_remote(&VaultSyncRemote {
                id: binding_id,
                vault_id: local_vault_id,
                remote_url: remote.base_url().to_owned(),
                remote_tenant_id: remote_vault.tenant_id,
                remote_vault_id,
                last_pushed_seq,
                last_pulled_seq: pull_cursor,
                last_synced_at: Some(now),
                created_at,
                updated_at: now,
            })
            .await?;
    }

    // Step 2: Push local changes since last_pushed_seq (excluding secrets just pulled from remote).
    let post_pull_local_changes =
        collect_local_changes_since(local, local_vault_id, last_pushed_seq).await?;
    let mut push_ids: Vec<Id> = Vec::new();
    let mut push_seen: HashSet<Id> = HashSet::new();
    let mut latest_local_op: HashMap<Id, ChangeOp> = HashMap::new();
    for ch in &post_pull_local_changes {
        if matches!(
            ch.entity_kind,
            ChangeEntityKind::Item | ChangeEntityKind::ItemVersion
        ) && !pulled_local_item_ids.contains(&ch.entity_id)
        {
            latest_local_op.insert(ch.entity_id, ch.op);
            if push_seen.insert(ch.entity_id) {
                push_ids.push(ch.entity_id);
            }
        }
    }

    let mut pushed_ok_ids: HashSet<Id> = HashSet::new();
    if !push_ids.is_empty() {
        let remote_items = remote.list_items(remote_vault_id, None, true, None).await?;
        let mut remote_by_key: HashMap<(VaultSecretKind, String), SecretSummaryDto> =
            HashMap::new();
        let mut remote_by_id: HashMap<Id, SecretSummaryDto> = HashMap::new();
        for ri in remote_items {
            remote_by_id.insert(ri.id, ri.clone());
            remote_by_key.insert((ri.secret_kind, ri.path.clone()), ri);
        }

        for local_item_id in push_ids {
            let op = latest_local_op
                .get(&local_item_id)
                .copied()
                .unwrap_or(ChangeOp::Upsert);
            let local_detail = match local.get_secret(local_vault_id, local_item_id).await {
                Ok(d) => d,
                Err(ClientError::NotFound | ClientError::Store(StoreError::NotFound))
                    if op == ChangeOp::Delete =>
                {
                    if let Some(ri) = remote_by_id.get(&local_item_id).cloned() {
                        remote
                            .delete_secret(
                                remote_vault_id,
                                ri.secret_kind,
                                ri.id,
                                true,
                                Some(ri.row_version),
                            )
                            .await?;
                        remote_by_id.remove(&ri.id);
                        remote_by_key.remove(&(ri.secret_kind, ri.path));
                        report.pushed += 1;
                    }
                    pushed_ok_ids.insert(local_item_id);
                    continue;
                }
                Err(ClientError::NotFound | ClientError::Store(StoreError::NotFound)) => continue,
                Err(e) => return Err(e),
            };
            let key = (
                local_detail.secret.secret_kind,
                local_detail.secret.path.clone(),
            );
            let matched_remote = remote_by_key
                .get(&key)
                .or_else(|| remote_by_id.get(&local_item_id))
                .cloned();

            if local_detail.secret.deleted_at.is_some() {
                if let Some(ri) = matched_remote
                    && ri.deleted_at.is_none()
                {
                    remote
                        .delete_secret(
                            remote_vault_id,
                            ri.secret_kind,
                            ri.id,
                            false,
                            Some(ri.row_version),
                        )
                        .await?;
                    report.pushed += 1;
                }
                pushed_ok_ids.insert(local_item_id);
                continue;
            }

            if local_detail
                .key_meta
                .as_ref()
                .is_some_and(|km| km.revoked_at.is_some())
            {
                if let Some(ri) = matched_remote {
                    let latest_remote = remote
                        .get_secret(remote_vault_id, ri.secret_kind, ri.id)
                        .await?;
                    if let Some(remote_km) = latest_remote.key_meta
                        && remote_km.revoked_at.is_none()
                    {
                        remote
                            .revoke_key_secret(remote_vault_id, ri.id, Some(remote_km.row_version))
                            .await?;
                        report.pushed += 1;
                    }
                    pushed_ok_ids.insert(local_item_id);
                }
                continue;
            }

            let payload: VaultPayloadDto = match local
                .reveal_secret(local_vault_id, local_item_id, None)
                .await
            {
                Ok(p) => p,
                Err(ClientError::KeyRevoked | ClientError::Store(StoreError::Revoked)) => {
                    continue;
                }
                Err(e) => return Err(e),
            };
            let cert_meta = detail_to_cert_input(&local_detail);
            let key_meta = detail_to_key_input(&local_detail);

            if let Some(ri) = matched_remote {
                if ri.deleted_at.is_some() {
                    remote
                        .restore_secret(
                            remote_vault_id,
                            ri.secret_kind,
                            ri.id,
                            Some(ri.row_version),
                        )
                        .await?;
                }
                let latest_remote = remote
                    .get_secret(remote_vault_id, ri.secret_kind, ri.id)
                    .await?;
                let target_folder_id = local_detail
                    .secret
                    .folder_id
                    .filter(|fid| remote_folders.contains(fid))
                    .or(latest_remote.secret.folder_id);
                let updated = remote
                    .update_secret(
                        remote_vault_id,
                        ri.secret_kind,
                        ri.id,
                        &UpdateSecretRequestDto {
                            expected_row_version: latest_remote.secret.row_version,
                            version_id: None,
                            path: local_detail.secret.path.clone(),
                            folder_id: target_folder_id,
                            title: local_detail.secret.title.clone(),
                            tags: local_detail.secret.tags.clone(),
                            summary: local_detail.secret.summary.clone(),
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
                remote_by_id.insert(updated.id, updated.clone());
                remote_by_key.insert(key, updated);
                pushed_ok_ids.insert(local_item_id);
                report.pushed += 1;
            } else {
                let created = remote
                    .create_secret(
                        remote_vault_id,
                        &CreateSecretRequestDto {
                            id: Some(local_detail.secret.id),
                            version_id: None,
                            secret_kind: local_detail.secret.secret_kind,
                            path: local_detail.secret.path.clone(),
                            folder_id: local_detail
                                .secret
                                .folder_id
                                .filter(|fid| remote_folders.contains(fid)),
                            title: local_detail.secret.title.clone(),
                            tags: local_detail.secret.tags.clone(),
                            summary: local_detail.secret.summary.clone(),
                            disabled: local_detail.secret.disabled,
                            expires_at: local_detail.secret.expires_at.clone(),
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
                remote_by_id.insert(created.id, created.clone());
                remote_by_key.insert(key, created);
                pushed_ok_ids.insert(local_item_id);
                report.pushed += 1;
            }
        }
    }

    // Step 3: Advance `last_pushed_seq` ONLY across the contiguous prefix of local change rows
    // actually handled (never jump over unhandled rows to `final_local_vault.sync_seq`).
    let mut new_pushed_seq = last_pushed_seq;
    for ch in &post_pull_local_changes {
        let handled = match ch.entity_kind {
            ChangeEntityKind::Item | ChangeEntityKind::ItemVersion => {
                pulled_local_item_ids.contains(&ch.entity_id)
                    || pushed_ok_ids.contains(&ch.entity_id)
            }
            _ => true,
        };
        if !handled {
            break;
        }
        new_pushed_seq = ch.sync_seq;
    }

    let new_pulled_seq = pull_cursor;
    let remote_rec = VaultSyncRemote {
        id: binding_id,
        vault_id: local_vault_id,
        remote_url: remote.base_url().to_owned(),
        remote_tenant_id: remote_vault.tenant_id,
        remote_vault_id,
        last_pushed_seq: new_pushed_seq,
        last_pulled_seq: new_pulled_seq,
        last_synced_at: Some(now),
        created_at,
        updated_at: now,
    };
    local.store().upsert_sync_remote(&remote_rec).await?;

    report.last_pushed_seq = new_pushed_seq;
    report.last_pulled_seq = new_pulled_seq;
    Ok(report)
}
