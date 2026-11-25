//! `SqliteVaultStore` implementing [`vaelsguard_core::VaultStore`] over `neotales-dbapi`.

#[cfg(feature = "sqlx-compat")]
use std::path::Path;

use async_trait::async_trait;
use neotales_dbapi::{
    ImmediateTransaction, QueryOptions, RowLimit, SqlitePool, Transaction, TxOptions,
};
#[cfg(feature = "sqlx-compat")]
use neotales_dbapi_sqlite::SqlitePoolProvider;
use vaelsguard_core::{
    ActorKind, ChangeEntityKind, ChangeOp, CreateItemRequest, EncryptionMode, EvalGrantRequest, Id,
    ItemLinkKind, KeyStatus, KeyUsage, KeyVisibility, LoginMatchKind, ModePolicy, PolicyScopeKind,
    PrincipalKind, PutItemVersionRequest, RotateVaultDekRequest, SlotLayer, StoreError, StoreKind,
    Timestamp, Vault, VaultAudit, VaultAuditInput, VaultCapability, VaultCertMeta, VaultChangeLog,
    VaultEncryptionPolicy, VaultFolder, VaultGrant, VaultItem, VaultItemKind, VaultItemLink,
    VaultItemVersion, VaultItemVersionMeta, VaultKeyMeta, VaultKeySlot, VaultLocalUnlockSlot,
    VaultLoginIndex, VaultOrgCa, VaultOrgCaCrl, VaultOwnerKind, VaultPath, VaultPrincipalKey,
    VaultSlug, VaultStore, VaultSyncCursor, VaultSyncRemote, encode_canonical_permissions,
    encode_field_manifest, resolve_mode,
};
use vaelsguard_seal::{KeyKind, OpenLimits, VgEnvelope};

use crate::open::configure_session;
use crate::params::{
    bool_p, bytes, i64_p, id, map_db_error, opt_bytes, opt_id, opt_text, opt_ts_p, opt_u32_p,
    read_bool, read_id, read_opt_ts, read_u32, read_u64, text, ts_p, u64_p,
};
use crate::rows::{
    row_to_audit, row_to_cert_meta, row_to_change_log, row_to_folder, row_to_grant, row_to_item,
    row_to_item_link, row_to_item_version, row_to_item_version_meta, row_to_key_meta,
    row_to_key_slot, row_to_local_unlock_slot, row_to_policy, row_to_sync_cursor,
    row_to_sync_remote, row_to_vault,
};
use crate::tx_helpers::{
    bump_sync_seq, count_rows, eval_grants_in_tx, eval_grants_with_denies_in_tx,
    insert_audit_in_tx, insert_change_log, verify_folder_lineage,
};

#[cfg(feature = "sqlx-compat")]
type DefaultProvider = SqlitePoolProvider;
#[cfg(not(feature = "sqlx-compat"))]
type DefaultProvider = ();

/// Cloneable SQLite [`VaultStore`] handle.
#[derive(Debug, Clone)]
pub struct SqliteVaultStore<P = DefaultProvider> {
    pool: P,
    store_kind: StoreKind,
    is_disk: bool,
    litestream_managed: bool,
}

impl<P: SqlitePool> SqliteVaultStore<P> {
    /// Wrap an already-migrated pool with default `Server` store options.
    #[must_use]
    pub fn new(pool: P) -> Self {
        Self::with_options(pool, StoreKind::Server, true, false)
    }

    /// Wrap an already-migrated pool with explicit store mode and WAL management options.
    #[must_use]
    pub fn with_options(
        pool: P,
        store_kind: StoreKind,
        is_disk: bool,
        litestream_managed: bool,
    ) -> Self {
        Self {
            pool,
            store_kind,
            is_disk,
            litestream_managed,
        }
    }

    /// Borrow the underlying `neotales-dbapi` SQLite pool.
    #[must_use]
    pub fn provider(&self) -> &P {
        &self.pool
    }

    /// Whether Litestream manages WAL checkpoints (`false` = store truncates WAL after purge).
    #[must_use]
    pub const fn is_litestream_managed(&self) -> bool {
        self.litestream_managed
    }

    /// Acquire a configured session and read the active `PRAGMA wal_autocheckpoint` value.
    ///
    /// # Errors
    /// Returns [`StoreError`] if acquiring a session or querying SQLite fails.
    pub async fn current_wal_autocheckpoint(&self) -> Result<i64, StoreError> {
        let mut session = self.acquire_configured().await?;
        let val = session
            .fetch_scalar_async("PRAGMA wal_autocheckpoint", QueryOptions::new())
            .await
            .map_err(map_db_error)?;
        match val {
            neotales_dbapi::Value::I64(n) => Ok(n),
            _ => Err(StoreError::Corrupt),
        }
    }

    async fn acquire_configured(&self) -> Result<Box<dyn ImmediateTransaction>, StoreError> {
        let mut session = self
            .pool
            .acquire_sqlite_async()
            .await
            .map_err(map_db_error)?;
        configure_session(&mut *session, self.is_disk, self.litestream_managed)
            .await
            .map_err(map_db_error)?;
        Ok(session)
    }

    /// Run `PRAGMA wal_checkpoint(TRUNCATE);` explicitly to scrub freed WAL pages.
    ///
    /// # Errors
    /// Returns [`StoreError::Refused`] when `litestream_managed == true`, [`StoreError::Conflict`]
    /// if SQLite reports `busy != 0` or an incomplete checkpoint, or [`StoreError`] on DB failure.
    pub async fn checkpoint_truncate(&self) -> Result<(), StoreError> {
        if self.litestream_managed {
            return Err(StoreError::Refused);
        }
        if !self.is_disk {
            return Ok(());
        }
        let mut session = self.acquire_configured().await?;
        let row = session
            .fetch_first_async(
                "PRAGMA wal_checkpoint(TRUNCATE)",
                QueryOptions::new().limit(RowLimit::new(1, 256).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::Store)?;
        let busy: i64 = row.read("busy").map_err(map_db_error)?;
        let log: i64 = row.read("log").map_err(map_db_error)?;
        let checkpointed: i64 = row.read("checkpointed").map_err(map_db_error)?;
        if busy != 0 || (log > 0 && checkpointed < log) {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    /// Create a crash-safe single-file SQLite backup at `dest_path` using `VACUUM INTO` via
    /// a `0o700` staging directory, `0o600` file permissions, and `PRAGMA integrity_check`.
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] if `dest_path` is empty, `:memory:`, `file:`, or a
    /// symlink, [`StoreError::Corrupt`] if `PRAGMA integrity_check` fails, or [`StoreError::Store`]
    /// on filesystem/database I/O failures.
    #[cfg(feature = "sqlx-compat")]
    pub async fn backup_to(&self, dest_path: &Path) -> Result<(), StoreError> {
        crate::open::backup_sqlite_to(&self.pool, dest_path, self.is_disk, self.litestream_managed)
            .await
    }
}

#[async_trait]
impl<P: SqlitePool> VaultStore for SqliteVaultStore<P> {
    fn store_kind(&self) -> StoreKind {
        self.store_kind
    }

    async fn upsert_encryption_policy(
        &self,
        policy: &VaultEncryptionPolicy,
    ) -> Result<(), StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let params = [
            id(policy.id),
            id(policy.tenant_id),
            text(policy.scope_kind.as_str()),
            id(policy.scope_id),
            text(policy.mode_policy.as_str()),
            text(policy.default_mode.as_str()),
            bool_p(policy.enforce_on_user_vaults),
            bool_p(policy.require_org_escrow),
            bool_p(policy.require_escrow_on_user_vaults),
            bool_p(policy.block_unmigrated_writes),
            bool_p(policy.block_dirty_epoch_writes),
            text(policy.updated_by_kind.as_str()),
            opt_id(policy.updated_by_id),
            ts_p(policy.created_at)?,
            ts_p(policy.updated_at)?,
            u64_p(policy.row_version)?,
        ];
        tx.execute_async(
            "INSERT INTO vault_encryption_policy \
             (id, tenant_id, scope_kind, scope_id, mode_policy, default_mode, enforce_on_user_vaults, \
              require_org_escrow, require_escrow_on_user_vaults, block_unmigrated_writes, \
              block_dirty_epoch_writes, updated_by_kind, updated_by_id, created_at, updated_at, row_version) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(tenant_id, scope_kind, scope_id) DO UPDATE SET \
              mode_policy = excluded.mode_policy, \
              default_mode = excluded.default_mode, \
              enforce_on_user_vaults = excluded.enforce_on_user_vaults, \
              require_org_escrow = excluded.require_org_escrow, \
              require_escrow_on_user_vaults = excluded.require_escrow_on_user_vaults, \
              block_unmigrated_writes = excluded.block_unmigrated_writes, \
              block_dirty_epoch_writes = excluded.block_dirty_epoch_writes, \
              updated_by_kind = excluded.updated_by_kind, \
              updated_by_id = excluded.updated_by_id, \
              updated_at = excluded.updated_at, \
              row_version = vault_encryption_policy.row_version + 1",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?;
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn get_encryption_policy(
        &self,
        tenant_id: Id,
        scope_kind: PolicyScopeKind,
        scope_id: Id,
    ) -> Result<Option<VaultEncryptionPolicy>, StoreError> {
        let mut session = self.acquire_configured().await?;
        let params = [id(tenant_id), text(scope_kind.as_str()), id(scope_id)];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault_encryption_policy WHERE tenant_id = ? AND scope_kind = ? AND scope_id = ?",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(1, 4096).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        row.as_ref().map(row_to_policy).transpose()
    }

    async fn create_vault(
        &self,
        vault: &Vault,
        initial_slots: &[VaultKeySlot],
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        insert_vault_tx(&mut *tx, vault, initial_slots, audit).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn get_vault(&self, tenant_id: Id, vault_id: Id) -> Result<Vault, StoreError> {
        let mut session = self.acquire_configured().await?;
        let params = [id(tenant_id), id(vault_id)];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault WHERE tenant_id = ? AND id = ?",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(1, 8192).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        row_to_vault(&row)
    }

    async fn get_vault_by_slug(
        &self,
        tenant_id: Id,
        slug: &VaultSlug,
    ) -> Result<Vault, StoreError> {
        let mut session = self.acquire_configured().await?;
        let params = [id(tenant_id), text(slug.as_str())];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault WHERE tenant_id = ? AND slug = ? AND deleted_at IS NULL",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(1, 8192).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        row_to_vault(&row)
    }

    async fn list_vaults(&self, tenant_id: Id) -> Result<Vec<Vault>, StoreError> {
        let mut session = self.acquire_configured().await?;
        let params = [id(tenant_id)];
        let rows = session
            .fetch_all_async(
                "SELECT * FROM vault WHERE tenant_id = ? AND deleted_at IS NULL ORDER BY created_at ASC, id ASC",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(1024, 4 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_vault).collect()
    }

    async fn trash_vault(
        &self,
        tenant_id: Id,
        vault_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let now_p = ts_p(now)?;
        let params = [
            now_p.clone(),
            now_p,
            id(tenant_id),
            id(vault_id),
            u64_p(expected_row_version)?,
        ];
        let affected = tx
            .execute_async(
                "UPDATE vault SET deleted_at = ?, updated_at = ?, row_version = row_version + 1 \
                 WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL AND row_version = ?",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if affected == 0 {
            let exists = count_rows(
                &mut *tx,
                "SELECT count(*) AS cnt FROM vault WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL",
                &[id(tenant_id), id(vault_id)],
            )
            .await?;
            return Err(if exists == 0 {
                StoreError::NotFound
            } else {
                StoreError::Conflict
            });
        }
        if let Some(a) = audit {
            insert_audit_in_tx(&mut *tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn rotate_vault_dek(&self, req: RotateVaultDekRequest) -> Result<u64, StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let sync_seq = rotate_vault_dek_tx(&mut *tx, req).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn create_folder(
        &self,
        folder: &VaultFolder,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        if let Some(pid) = folder.parent_id {
            verify_folder_lineage(&mut *tx, folder.tenant_id, folder.vault_id, pid, None).await?;
        }
        let params = [
            id(folder.id),
            id(folder.tenant_id),
            id(folder.vault_id),
            opt_id(folder.parent_id),
            bytes(&folder.label_cipher),
            i64_p(i64::from(folder.dek_epoch)),
            opt_u32_p(folder.outer_dek_epoch),
            ts_p(folder.created_at)?,
            ts_p(folder.updated_at)?,
            opt_ts_p(folder.deleted_at)?,
            u64_p(folder.row_version)?,
        ];
        tx.execute_async(
            "INSERT INTO vault_folder (id, tenant_id, vault_id, parent_id, label_cipher, dek_epoch, outer_dek_epoch, created_at, updated_at, deleted_at, row_version) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?;
        let sync_seq = bump_sync_seq(
            &mut *tx,
            folder.tenant_id,
            folder.vault_id,
            folder.updated_at,
        )
        .await?;
        insert_change_log(
            &mut *tx,
            folder.vault_id,
            sync_seq,
            folder.tenant_id,
            Some(folder.id),
            ChangeEntityKind::Folder,
            folder.id,
            None,
            ChangeOp::Upsert,
            folder.updated_at,
        )
        .await?;
        if let Some(a) = audit {
            insert_audit_in_tx(&mut *tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn get_folder(
        &self,
        tenant_id: Id,
        vault_id: Id,
        folder_id: Id,
    ) -> Result<VaultFolder, StoreError> {
        let mut session = self.acquire_configured().await?;
        let params = [id(tenant_id), id(vault_id), id(folder_id)];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault_folder WHERE tenant_id = ? AND vault_id = ? AND id = ?",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(1, 131_072).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        row_to_folder(&row)
    }

    async fn move_folder(
        &self,
        tenant_id: Id,
        vault_id: Id,
        folder_id: Id,
        new_parent_id: Option<Id>,
        new_label_cipher: &[u8],
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let folder_lookup = [id(tenant_id), id(vault_id), id(folder_id)];
        let existing = tx
            .fetch_first_async(
                "SELECT deleted_at, row_version FROM vault_folder WHERE tenant_id = ? AND vault_id = ? AND id = ?",
                QueryOptions::new()
                    .bind_all(&folder_lookup)
                    .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        if read_opt_ts(&existing, "deleted_at")?.is_some()
            || read_u64(&existing, "row_version")? != expected_row_version
        {
            return Err(StoreError::Conflict);
        }

        let ancestor_depth = if let Some(pid) = new_parent_id {
            verify_folder_lineage(&mut *tx, tenant_id, vault_id, pid, Some(folder_id)).await?
        } else {
            0
        };
        let subtree_depth =
            compute_folder_subtree_depth(&mut *tx, tenant_id, vault_id, folder_id).await?;
        if ancestor_depth + 1 + subtree_depth > crate::tx_helpers::MAX_FOLDER_DEPTH {
            return Err(StoreError::Conflict);
        }

        let params = [
            opt_id(new_parent_id),
            bytes(new_label_cipher),
            ts_p(now)?,
            id(tenant_id),
            id(vault_id),
            id(folder_id),
            u64_p(expected_row_version)?,
        ];
        let updated = tx
            .execute_async(
                "UPDATE vault_folder SET parent_id = ?, label_cipher = ?, updated_at = ?, row_version = row_version + 1 \
                 WHERE tenant_id = ? AND vault_id = ? AND id = ? AND deleted_at IS NULL AND row_version = ?",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if updated == 0 {
            return Err(StoreError::Conflict);
        }
        let sync_seq = bump_sync_seq(&mut *tx, tenant_id, vault_id, now).await?;
        insert_change_log(
            &mut *tx,
            vault_id,
            sync_seq,
            tenant_id,
            Some(folder_id),
            ChangeEntityKind::Folder,
            folder_id,
            None,
            ChangeOp::Upsert,
            now,
        )
        .await?;
        if let Some(a) = audit {
            insert_audit_in_tx(&mut *tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn trash_folder(
        &self,
        tenant_id: Id,
        vault_id: Id,
        folder_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let child_params = [id(tenant_id), id(vault_id), id(folder_id)];
        let existing = tx
            .fetch_first_async(
                "SELECT deleted_at, row_version FROM vault_folder WHERE tenant_id = ? AND vault_id = ? AND id = ?",
                QueryOptions::new()
                    .bind_all(&child_params)
                    .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        if read_opt_ts(&existing, "deleted_at")?.is_some()
            || read_u64(&existing, "row_version")? != expected_row_version
        {
            return Err(StoreError::Conflict);
        }

        let child_folders = count_rows(
            &mut *tx,
            "SELECT count(*) AS cnt FROM vault_folder WHERE tenant_id = ? AND vault_id = ? AND parent_id = ? AND deleted_at IS NULL",
            &child_params,
        )
        .await?;
        let child_items = count_rows(
            &mut *tx,
            "SELECT count(*) AS cnt FROM vault_secrets WHERE tenant_id = ? AND vault_id = ? AND folder_id = ? AND deleted_at IS NULL",
            &child_params,
        )
        .await?;
        if child_folders > 0 || child_items > 0 {
            return Err(StoreError::Conflict);
        }
        let now_p = ts_p(now)?;
        let params = [
            now_p.clone(),
            now_p,
            id(tenant_id),
            id(vault_id),
            id(folder_id),
            u64_p(expected_row_version)?,
        ];
        let updated = tx
            .execute_async(
                "UPDATE vault_folder SET deleted_at = ?, updated_at = ?, row_version = row_version + 1 \
                 WHERE tenant_id = ? AND vault_id = ? AND id = ? AND deleted_at IS NULL AND row_version = ?",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if updated == 0 {
            return Err(StoreError::Conflict);
        }
        let sync_seq = bump_sync_seq(&mut *tx, tenant_id, vault_id, now).await?;
        insert_change_log(
            &mut *tx,
            vault_id,
            sync_seq,
            tenant_id,
            Some(folder_id),
            ChangeEntityKind::Folder,
            folder_id,
            None,
            ChangeOp::Trash,
            now,
        )
        .await?;
        if let Some(a) = audit {
            insert_audit_in_tx(&mut *tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn list_folders(
        &self,
        tenant_id: Id,
        vault_id: Id,
        include_deleted: bool,
    ) -> Result<Vec<VaultFolder>, StoreError> {
        let mut session = self.acquire_configured().await?;
        let params = [id(tenant_id), id(vault_id)];
        let sql = if include_deleted {
            "SELECT * FROM vault_folder WHERE tenant_id = ? AND vault_id = ? ORDER BY created_at ASC, id ASC"
        } else {
            "SELECT * FROM vault_folder WHERE tenant_id = ? AND vault_id = ? AND deleted_at IS NULL ORDER BY created_at ASC, id ASC"
        };
        let rows = session
            .fetch_all_async(
                sql,
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(4096, 16 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_folder).collect()
    }

    async fn create_item(&self, req: CreateItemRequest) -> Result<u64, StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let sync_seq = create_item_tx(&mut *tx, req).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn get_item(
        &self,
        tenant_id: Id,
        vault_id: Id,
        item_id: Id,
    ) -> Result<VaultItem, StoreError> {
        let mut session = self.acquire_configured().await?;
        let params = [id(tenant_id), id(vault_id), id(item_id)];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault_secrets WHERE tenant_id = ? AND vault_id = ? AND id = ?",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(1, 262_144).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        row_to_item(&row)
    }

    async fn get_item_by_path(
        &self,
        tenant_id: Id,
        vault_id: Id,
        item_kind: VaultItemKind,
        path: &VaultPath,
    ) -> Result<VaultItem, StoreError> {
        let mut session = self.acquire_configured().await?;
        let params = [
            id(tenant_id),
            id(vault_id),
            text(item_kind.as_str()),
            text(path.as_str()),
        ];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault_secrets WHERE tenant_id = ? AND vault_id = ? AND item_kind = ? AND path = ? AND deleted_at IS NULL",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(1, 262_144).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        row_to_item(&row)
    }

    async fn list_items(
        &self,
        tenant_id: Id,
        vault_id: Id,
        include_deleted: bool,
    ) -> Result<Vec<VaultItem>, StoreError> {
        let mut session = self.acquire_configured().await?;
        let params = [id(tenant_id), id(vault_id)];
        let sql = if include_deleted {
            "SELECT * FROM vault_secrets WHERE tenant_id = ? AND vault_id = ? ORDER BY created_at ASC, id ASC"
        } else {
            "SELECT * FROM vault_secrets WHERE tenant_id = ? AND vault_id = ? AND deleted_at IS NULL ORDER BY created_at ASC, id ASC"
        };
        let rows = session
            .fetch_all_async(
                sql,
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(8192, 32 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_item).collect()
    }

    async fn put_item_version(&self, req: PutItemVersionRequest) -> Result<u64, StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let sync_seq = put_item_version_tx(&mut *tx, req).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn get_item_version(
        &self,
        tenant_id: Id,
        vault_id: Id,
        item_id: Id,
        version_num: Option<u64>,
    ) -> Result<VaultItemVersion, StoreError> {
        let mut session = self.acquire_configured().await?;
        let item_params = [id(tenant_id), id(vault_id), id(item_id)];
        let item_row = session
            .fetch_first_async(
                "SELECT item_kind, current_version_num FROM vault_secrets WHERE tenant_id = ? AND vault_id = ? AND id = ?",
                QueryOptions::new()
                    .bind_all(&item_params)
                    .limit(RowLimit::new(1, 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;

        let kind_str: String = item_row.read("item_kind").map_err(map_db_error)?;
        let item_kind = VaultItemKind::parse(&kind_str)?;
        if item_kind == VaultItemKind::Key {
            let meta_row = session
                .fetch_first_async(
                    "SELECT revoked_at FROM vault_key_meta WHERE tenant_id = ? AND vault_id = ? AND item_id = ?",
                    QueryOptions::new()
                        .bind_all(&item_params)
                        .limit(RowLimit::new(1, 512).map_err(map_db_error)?),
                )
                .await
                .map_err(map_db_error)?;
            if let Some(m) = meta_row
                && read_opt_ts(&m, "revoked_at")?.is_some()
            {
                return Err(StoreError::Revoked);
            }
        }

        let target_ver = match version_num {
            Some(v) => v,
            None => read_u64(&item_row, "current_version_num")?,
        };
        if target_ver == 0 {
            return Err(StoreError::NotFound);
        }
        let ver_params = [id(tenant_id), id(vault_id), id(item_id), u64_p(target_ver)?];
        let ver_row = session
            .fetch_first_async(
                "SELECT * FROM vault_secret_versions WHERE tenant_id = ? AND vault_id = ? AND item_id = ? AND version_num = ?",
                QueryOptions::new()
                    .bind_all(&ver_params)
                    .limit(RowLimit::new(1, 262_144).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        row_to_item_version(&ver_row)
    }

    async fn list_item_versions(
        &self,
        tenant_id: Id,
        vault_id: Id,
        item_id: Id,
    ) -> Result<Vec<VaultItemVersionMeta>, StoreError> {
        let mut session = self.acquire_configured().await?;
        let params = [id(tenant_id), id(vault_id), id(item_id)];
        let rows = session
            .fetch_all_async(
                "SELECT id, item_id, version_num, dek_id, dek_epoch, outer_dek_id, outer_dek_epoch, \
                 field_manifest, created_by_kind, created_by_id, created_at \
                 FROM vault_secret_versions WHERE tenant_id = ? AND vault_id = ? AND item_id = ? \
                 ORDER BY version_num DESC, id DESC",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(4096, 8 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_item_version_meta).collect()
    }

    async fn trash_item(
        &self,
        tenant_id: Id,
        vault_id: Id,
        item_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        set_item_trash_state(
            self,
            tenant_id,
            vault_id,
            item_id,
            expected_row_version,
            now,
            true,
            audit,
        )
        .await
    }

    async fn restore_item(
        &self,
        tenant_id: Id,
        vault_id: Id,
        item_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        set_item_trash_state(
            self,
            tenant_id,
            vault_id,
            item_id,
            expected_row_version,
            now,
            false,
            audit,
        )
        .await
    }

    async fn purge_item(
        &self,
        tenant_id: Id,
        vault_id: Id,
        item_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let sync_seq = purge_item_tx(
            &mut *tx,
            tenant_id,
            vault_id,
            item_id,
            expected_row_version,
            now,
            audit,
        )
        .await?;
        tx.commit_async().await.map_err(map_db_error)?;
        drop(session);

        if !self.litestream_managed {
            self.checkpoint_truncate().await?;
        }
        Ok(sync_seq)
    }

    async fn read_key_meta(
        &self,
        tenant_id: Id,
        vault_id: Id,
        item_id: Id,
    ) -> Result<VaultKeyMeta, StoreError> {
        let mut session = self.acquire_configured().await?;
        let params = [id(tenant_id), id(vault_id), id(item_id)];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault_key_meta WHERE tenant_id = ? AND vault_id = ? AND item_id = ?",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(1, 16_384).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        row_to_key_meta(&row)
    }

    async fn revoke_key(
        &self,
        tenant_id: Id,
        vault_id: Id,
        item_id: Id,
        expected_key_row_version: u64,
        actor_kind: ActorKind,
        actor_id: Option<Id>,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let lookup = [id(tenant_id), id(vault_id), id(item_id)];
        let existing = tx
            .fetch_first_async(
                "SELECT revoked_at, row_version FROM vault_key_meta WHERE tenant_id = ? AND vault_id = ? AND item_id = ?",
                QueryOptions::new()
                    .bind_all(&lookup)
                    .limit(RowLimit::new(1, 512).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        if read_opt_ts(&existing, "revoked_at")?.is_some()
            || read_u64(&existing, "row_version")? != expected_key_row_version
        {
            return Err(StoreError::Conflict);
        }

        let now_p = ts_p(now)?;
        let upd_meta = [
            now_p.clone(),
            now_p.clone(),
            id(tenant_id),
            id(vault_id),
            id(item_id),
            u64_p(expected_key_row_version)?,
        ];
        let affected = tx
            .execute_async(
                "UPDATE vault_key_meta SET revoked_at = ?, updated_at = ?, row_version = row_version + 1 \
                 WHERE tenant_id = ? AND vault_id = ? AND item_id = ? AND revoked_at IS NULL AND row_version = ?",
                QueryOptions::new().bind_all(&upd_meta),
            )
            .await
            .map_err(map_db_error)?;
        if affected == 0 {
            return Err(StoreError::Conflict);
        }

        let upd_item = [
            text(actor_kind.as_str()),
            opt_id(actor_id),
            now_p,
            id(tenant_id),
            id(vault_id),
            id(item_id),
        ];
        tx.execute_async(
            "UPDATE vault_secrets SET updated_by_kind = ?, updated_by_id = ?, updated_at = ? \
             WHERE tenant_id = ? AND vault_id = ? AND id = ?",
            QueryOptions::new().bind_all(&upd_item),
        )
        .await
        .map_err(map_db_error)?;

        let folder_row = tx
            .fetch_first_async(
                "SELECT folder_id FROM vault_secrets WHERE tenant_id = ? AND vault_id = ? AND id = ?",
                QueryOptions::new()
                    .bind_all(&lookup)
                    .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        let folder_id = folder_row
            .as_ref()
            .map(|r| crate::params::read_opt_id(r, "folder_id"))
            .transpose()?
            .flatten();

        let sync_seq = bump_sync_seq(&mut *tx, tenant_id, vault_id, now).await?;
        insert_change_log(
            &mut *tx,
            vault_id,
            sync_seq,
            tenant_id,
            folder_id,
            ChangeEntityKind::Item,
            item_id,
            Some(VaultItemKind::Key),
            ChangeOp::Upsert,
            now,
        )
        .await?;
        if let Some(a) = audit {
            insert_audit_in_tx(&mut *tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn read_cert_meta(
        &self,
        tenant_id: Id,
        vault_id: Id,
        item_id: Id,
    ) -> Result<VaultCertMeta, StoreError> {
        let mut session = self.acquire_configured().await?;
        let params = [id(tenant_id), id(vault_id), id(item_id)];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault_cert_meta WHERE tenant_id = ? AND vault_id = ? AND item_id = ?",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(1, 16_384).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        row_to_cert_meta(&row)
    }

    async fn lookup_login_index(
        &self,
        tenant_id: Id,
        vault_id: Id,
        match_kind: LoginMatchKind,
        origin_hmac: &[u8; 32],
        now: Timestamp,
    ) -> Result<Vec<VaultItem>, StoreError> {
        let mut session = self.acquire_configured().await?;
        let params = [
            id(tenant_id),
            id(vault_id),
            text(match_kind.as_str()),
            bytes(origin_hmac),
            ts_p(now)?,
        ];
        let rows = session
            .fetch_all_async(
                "SELECT i.* FROM vault_login_index idx \
                 JOIN vault_secrets i ON i.tenant_id = idx.tenant_id AND i.vault_id = idx.vault_id AND i.id = idx.item_id \
                 WHERE idx.tenant_id = ? AND idx.vault_id = ? AND idx.match_kind = ? AND idx.origin_hmac = ? \
                   AND i.deleted_at IS NULL AND i.disabled = 0 AND (i.expires_at IS NULL OR i.expires_at > ?) \
                 ORDER BY i.updated_at DESC, i.id DESC",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(512, 4 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_item).collect()
    }

    async fn create_item_link(
        &self,
        link: &VaultItemLink,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        validate_link_targets_tx(&mut *tx, link).await?;

        let params = [
            id(link.tenant_id),
            id(link.vault_id),
            text(link.link_kind.as_str()),
            id(link.source_id),
            text(link.source_kind.as_str()),
            id(link.target_id),
            text(link.target_kind.as_str()),
            ts_p(link.created_at)?,
        ];
        tx.execute_async(
            "INSERT INTO vault_secret_links (tenant_id, vault_id, link_kind, source_id, source_kind, target_id, target_kind, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?;

        let sync_seq =
            bump_sync_seq(&mut *tx, link.tenant_id, link.vault_id, link.created_at).await?;
        insert_change_log(
            &mut *tx,
            link.vault_id,
            sync_seq,
            link.tenant_id,
            None,
            ChangeEntityKind::ItemLink,
            link.source_id,
            Some(link.source_kind),
            ChangeOp::Upsert,
            link.created_at,
        )
        .await?;
        if let Some(a) = audit {
            insert_audit_in_tx(&mut *tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn delete_item_link(
        &self,
        tenant_id: Id,
        vault_id: Id,
        link_kind: ItemLinkKind,
        source_id: Id,
        target_id: Id,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let params = [
            id(tenant_id),
            id(vault_id),
            text(link_kind.as_str()),
            id(source_id),
            id(target_id),
        ];
        let deleted = tx
            .execute_async(
                "DELETE FROM vault_secret_links WHERE tenant_id = ? AND vault_id = ? AND link_kind = ? AND source_id = ? AND target_id = ?",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if deleted == 0 {
            return Err(StoreError::NotFound);
        }
        let sync_seq = bump_sync_seq(&mut *tx, tenant_id, vault_id, now).await?;
        insert_change_log(
            &mut *tx,
            vault_id,
            sync_seq,
            tenant_id,
            None,
            ChangeEntityKind::ItemLink,
            source_id,
            None,
            ChangeOp::Delete,
            now,
        )
        .await?;
        if let Some(a) = audit {
            insert_audit_in_tx(&mut *tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn list_item_links(
        &self,
        tenant_id: Id,
        vault_id: Id,
        item_id: Id,
    ) -> Result<Vec<VaultItemLink>, StoreError> {
        let mut session = self.acquire_configured().await?;
        let params = [id(tenant_id), id(vault_id), id(item_id), id(item_id)];
        let rows = session
            .fetch_all_async(
                "SELECT * FROM vault_secret_links WHERE tenant_id = ? AND vault_id = ? AND (source_id = ? OR target_id = ?) \
                 ORDER BY created_at ASC",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(1024, 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_item_link).collect()
    }

    async fn list_vault_links(
        &self,
        tenant_id: Id,
        vault_id: Id,
    ) -> Result<Vec<VaultItemLink>, StoreError> {
        let mut session = self.acquire_configured().await?;
        let params = [id(tenant_id), id(vault_id)];
        let rows = session
            .fetch_all_async(
                "SELECT * FROM vault_secret_links WHERE tenant_id = ? AND vault_id = ? \
                 ORDER BY created_at ASC",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(4096, 4 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_item_link).collect()
    }

    async fn upsert_key_slot(
        &self,
        slot: &VaultKeySlot,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        validate_key_slot_envelope(slot)?;
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let params = [
            id(slot.id),
            id(slot.tenant_id),
            id(slot.vault_id),
            text(slot.slot_layer.as_str()),
            id(slot.dek_id),
            i64_p(i64::from(slot.dek_epoch)),
            text(slot.principal_kind.as_str()),
            id(slot.principal_id),
            opt_id(slot.recipient_key_id),
            bytes(&slot.wrapped_dek),
            text(slot.status.as_str()),
            opt_ts_p(slot.expires_at)?,
            ts_p(slot.created_at)?,
            ts_p(slot.updated_at)?,
            opt_ts_p(slot.revoked_at)?,
            u64_p(slot.row_version)?,
        ];
        let affected = tx
            .execute_async(
                "INSERT INTO vault_key_slot \
                 (id, tenant_id, vault_id, slot_layer, dek_id, dek_epoch, principal_kind, principal_id, \
                  recipient_key_id, wrapped_dek, status, expires_at, created_at, updated_at, revoked_at, row_version) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT(id) DO UPDATE SET \
                  wrapped_dek = excluded.wrapped_dek, \
                  status = excluded.status, \
                  expires_at = excluded.expires_at, \
                  updated_at = excluded.updated_at, \
                  revoked_at = excluded.revoked_at, \
                  row_version = vault_key_slot.row_version + 1 \
                 WHERE vault_key_slot.tenant_id = excluded.tenant_id \
                   AND vault_key_slot.vault_id = excluded.vault_id \
                   AND vault_key_slot.status <> 'revoked'",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::Conflict);
        }
        let sync_seq =
            bump_sync_seq(&mut *tx, slot.tenant_id, slot.vault_id, slot.updated_at).await?;
        insert_change_log(
            &mut *tx,
            slot.vault_id,
            sync_seq,
            slot.tenant_id,
            None,
            ChangeEntityKind::KeySlot,
            slot.id,
            None,
            ChangeOp::Upsert,
            slot.updated_at,
        )
        .await?;
        if let Some(a) = audit {
            insert_audit_in_tx(&mut *tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn list_key_slots(
        &self,
        tenant_id: Id,
        vault_id: Id,
    ) -> Result<Vec<VaultKeySlot>, StoreError> {
        let mut session = self.acquire_configured().await?;
        let params = [id(tenant_id), id(vault_id)];
        let rows = session
            .fetch_all_async(
                "SELECT * FROM vault_key_slot WHERE tenant_id = ? AND vault_id = ? ORDER BY dek_epoch ASC, created_at ASC",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(2048, 8 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_key_slot).collect()
    }

    async fn list_server_kek_slots(&self, tenant_id: Id) -> Result<Vec<VaultKeySlot>, StoreError> {
        let mut session = self.acquire_configured().await?;
        let params = [id(tenant_id)];
        let rows = session
            .fetch_all_async(
                "SELECT * FROM vault_key_slot \
                 WHERE tenant_id = ? AND principal_kind = 'server_kek' AND status <> 'revoked' \
                 ORDER BY created_at ASC, id ASC",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(16_384, 16 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_key_slot).collect()
    }

    async fn revoke_key_slot(
        &self,
        tenant_id: Id,
        vault_id: Id,
        slot_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let lookup = [id(tenant_id), id(vault_id), id(slot_id)];
        let existing = tx
            .fetch_first_async(
                "SELECT status, row_version FROM vault_key_slot WHERE tenant_id = ? AND vault_id = ? AND id = ?",
                QueryOptions::new()
                    .bind_all(&lookup)
                    .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        let status_str: String = existing.read("status").map_err(map_db_error)?;
        if KeyStatus::parse(&status_str)? == KeyStatus::Revoked
            || read_u64(&existing, "row_version")? != expected_row_version
        {
            return Err(StoreError::Conflict);
        }

        let now_p = ts_p(now)?;
        let params = [
            now_p.clone(),
            now_p,
            id(tenant_id),
            id(vault_id),
            id(slot_id),
            u64_p(expected_row_version)?,
        ];
        let affected = tx
            .execute_async(
                "UPDATE vault_key_slot SET status = 'revoked', revoked_at = ?, updated_at = ?, row_version = row_version + 1 \
                 WHERE tenant_id = ? AND vault_id = ? AND id = ? AND status <> 'revoked' AND row_version = ?",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if affected == 0 {
            return Err(StoreError::Conflict);
        }
        let sync_seq = bump_sync_seq(&mut *tx, tenant_id, vault_id, now).await?;
        insert_change_log(
            &mut *tx,
            vault_id,
            sync_seq,
            tenant_id,
            None,
            ChangeEntityKind::KeySlot,
            slot_id,
            None,
            ChangeOp::Delete,
            now,
        )
        .await?;
        if let Some(a) = audit {
            insert_audit_in_tx(&mut *tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn create_grant(
        &self,
        grant: &VaultGrant,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let perms_json = encode_canonical_permissions(&grant.permissions)?;
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let params = [
            id(grant.id),
            id(grant.tenant_id),
            id(grant.vault_id),
            text(grant.scope_kind.as_str()),
            opt_id(grant.folder_id),
            opt_id(grant.item_id),
            text(grant.principal_kind.as_str()),
            id(grant.principal_id),
            text(grant.effect.as_str()),
            text(&perms_json),
            opt_ts_p(grant.expires_at)?,
            text(grant.granted_by_kind.as_str()),
            opt_id(grant.granted_by_id),
            ts_p(grant.created_at)?,
            ts_p(grant.updated_at)?,
            opt_ts_p(grant.revoked_at)?,
        ];
        tx.execute_async(
            "INSERT INTO vault_grant \
             (id, tenant_id, vault_id, scope_kind, folder_id, item_id, principal_kind, principal_id, \
              effect, permissions, expires_at, granted_by_kind, granted_by_id, created_at, updated_at, revoked_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?;
        let sync_seq =
            bump_sync_seq(&mut *tx, grant.tenant_id, grant.vault_id, grant.updated_at).await?;
        insert_change_log(
            &mut *tx,
            grant.vault_id,
            sync_seq,
            grant.tenant_id,
            grant.folder_id,
            ChangeEntityKind::Grant,
            grant.id,
            None,
            ChangeOp::Upsert,
            grant.updated_at,
        )
        .await?;
        if let Some(a) = audit {
            insert_audit_in_tx(&mut *tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn revoke_grant(
        &self,
        tenant_id: Id,
        vault_id: Id,
        grant_id: Id,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let now_p = ts_p(now)?;
        let params = [
            now_p.clone(),
            now_p,
            id(tenant_id),
            id(vault_id),
            id(grant_id),
        ];
        let affected = tx
            .execute_async(
                "UPDATE vault_grant SET revoked_at = ?, updated_at = ? \
                 WHERE tenant_id = ? AND vault_id = ? AND id = ? AND revoked_at IS NULL",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if affected == 0 {
            return Err(StoreError::NotFound);
        }
        let sync_seq = bump_sync_seq(&mut *tx, tenant_id, vault_id, now).await?;
        insert_change_log(
            &mut *tx,
            vault_id,
            sync_seq,
            tenant_id,
            None,
            ChangeEntityKind::Grant,
            grant_id,
            None,
            ChangeOp::Delete,
            now,
        )
        .await?;
        if let Some(a) = audit {
            insert_audit_in_tx(&mut *tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn get_grant(
        &self,
        tenant_id: Id,
        vault_id: Id,
        grant_id: Id,
    ) -> Result<VaultGrant, StoreError> {
        let mut session = self.acquire_configured().await?;
        let params = [id(tenant_id), id(vault_id), id(grant_id)];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault_grant WHERE tenant_id = ? AND vault_id = ? AND id = ?",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(1, 4096).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        row_to_grant(&row)
    }

    async fn list_grants(
        &self,
        tenant_id: Id,
        vault_id: Id,
    ) -> Result<Vec<VaultGrant>, StoreError> {
        let mut session = self.acquire_configured().await?;
        let params = [id(tenant_id), id(vault_id)];
        let rows = session
            .fetch_all_async(
                "SELECT * FROM vault_grant WHERE tenant_id = ? AND vault_id = ? AND revoked_at IS NULL \
                 ORDER BY created_at ASC, id ASC",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(4096, 4 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_grant).collect()
    }

    async fn evaluate_permissions(
        &self,
        req: &EvalGrantRequest,
    ) -> Result<Vec<VaultCapability>, StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        let result = eval_grants_in_tx(&mut *tx, req).await?;
        tx.rollback_async().await.map_err(map_db_error)?;
        Ok(result)
    }

    async fn evaluate_effective_grants(
        &self,
        req: &EvalGrantRequest,
    ) -> Result<(Vec<VaultCapability>, Vec<VaultCapability>), StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        let result = eval_grants_with_denies_in_tx(&mut *tx, req).await?;
        tx.rollback_async().await.map_err(map_db_error)?;
        Ok(result)
    }

    async fn append_audit(&self, audit: VaultAuditInput) -> Result<VaultAudit, StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let row = insert_audit_in_tx(&mut *tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(row)
    }

    async fn list_audit(
        &self,
        chain_scope: Id,
        vault_id: Option<Id>,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<VaultAudit>, StoreError> {
        let mut session = self.acquire_configured().await?;
        let capped = limit.clamp(1, 4096);
        let limit_p = i64_p(i64::try_from(capped).map_err(|_| StoreError::Invalid)?);
        let rows = if let Some(vid) = vault_id {
            let params = [id(chain_scope), id(vid), u64_p(after_seq)?, limit_p];
            session
                .fetch_all_async(
                    "SELECT * FROM vault_audit WHERE chain_scope = ? AND vault_id = ? AND chain_seq > ? ORDER BY chain_seq ASC LIMIT ?",
                    QueryOptions::new()
                        .bind_all(&params)
                        .limit(RowLimit::new(capped, 8 * 1024 * 1024).map_err(map_db_error)?),
                )
                .await
                .map_err(map_db_error)?
        } else {
            let params = [id(chain_scope), u64_p(after_seq)?, limit_p];
            session
                .fetch_all_async(
                    "SELECT * FROM vault_audit WHERE chain_scope = ? AND chain_seq > ? ORDER BY chain_seq ASC LIMIT ?",
                    QueryOptions::new()
                        .bind_all(&params)
                        .limit(RowLimit::new(capped, 8 * 1024 * 1024).map_err(map_db_error)?),
                )
                .await
                .map_err(map_db_error)?
        };
        rows.iter().map(row_to_audit).collect()
    }

    async fn list_changes(
        &self,
        tenant_id: Id,
        vault_id: Id,
        after_sync_seq: u64,
        limit: usize,
    ) -> Result<Vec<VaultChangeLog>, StoreError> {
        let mut session = self.acquire_configured().await?;
        let capped = limit.clamp(1, 4096);
        let params = [
            id(tenant_id),
            id(vault_id),
            u64_p(after_sync_seq)?,
            i64_p(i64::try_from(capped).map_err(|_| StoreError::Invalid)?),
        ];
        let rows = session
            .fetch_all_async(
                "SELECT * FROM vault_change_log WHERE tenant_id = ? AND vault_id = ? AND sync_seq > ? ORDER BY sync_seq ASC LIMIT ?",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(capped, 4 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_change_log).collect()
    }

    async fn upsert_sync_cursor(&self, cursor: &VaultSyncCursor) -> Result<(), StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let params = [
            id(cursor.tenant_id),
            id(cursor.vault_id),
            id(cursor.device_id),
            u64_p(cursor.last_sync_seq)?,
            ts_p(cursor.last_synced_at)?,
        ];
        tx.execute_async(
            "INSERT INTO vault_sync_cursor (tenant_id, vault_id, device_id, last_sync_seq, last_synced_at) \
             VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT(tenant_id, vault_id, device_id) DO UPDATE SET \
              last_sync_seq = excluded.last_sync_seq, \
              last_synced_at = excluded.last_synced_at",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?;
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn get_sync_cursor(
        &self,
        tenant_id: Id,
        vault_id: Id,
        device_id: Id,
    ) -> Result<Option<VaultSyncCursor>, StoreError> {
        let mut session = self.acquire_configured().await?;
        let params = [id(tenant_id), id(vault_id), id(device_id)];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault_sync_cursor WHERE tenant_id = ? AND vault_id = ? AND device_id = ?",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(1, 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        row.as_ref().map(row_to_sync_cursor).transpose()
    }

    async fn create_local_unlock_slot(
        &self,
        slot: &VaultLocalUnlockSlot,
    ) -> Result<(), StoreError> {
        let wrapped_param = match slot.status {
            KeyStatus::Active => {
                if slot.wrapped_local_mk.is_empty() {
                    return Err(StoreError::Invalid);
                }
                opt_bytes(Some(slot.wrapped_local_mk.as_slice()))
            }
            KeyStatus::Revoked => opt_bytes(None),
            KeyStatus::Rotated => return Err(StoreError::Invalid),
        };
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let params = [
            id(slot.id),
            text(&slot.slot_label),
            bytes(&slot.factor_manifest),
            wrapped_param,
            text(slot.status.as_str()),
            ts_p(slot.created_at)?,
            ts_p(slot.updated_at)?,
            opt_ts_p(slot.revoked_at)?,
            u64_p(slot.row_version)?,
        ];
        tx.execute_async(
            "INSERT INTO vault_local_unlock_slot \
             (id, slot_label, factor_manifest, wrapped_local_mk, status, created_at, updated_at, revoked_at, row_version) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?;
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn list_local_unlock_slots(&self) -> Result<Vec<VaultLocalUnlockSlot>, StoreError> {
        let mut session = self.acquire_configured().await?;
        let rows = session
            .fetch_all_async(
                "SELECT * FROM vault_local_unlock_slot ORDER BY created_at ASC, id ASC",
                QueryOptions::new()
                    .limit(RowLimit::new(512, 4 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_local_unlock_slot).collect()
    }

    async fn get_local_unlock_slot(&self, slot_id: Id) -> Result<VaultLocalUnlockSlot, StoreError> {
        let mut session = self.acquire_configured().await?;
        let params = [id(slot_id)];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault_local_unlock_slot WHERE id = ?",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(1, 32_768).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        row_to_local_unlock_slot(&row)
    }

    async fn revoke_local_unlock_slot(
        &self,
        slot_id: Id,
        expected_row_version: u64,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let lookup = [id(slot_id)];
        let row = tx
            .fetch_first_async(
                "SELECT status, row_version FROM vault_local_unlock_slot WHERE id = ?",
                QueryOptions::new()
                    .bind_all(&lookup)
                    .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        let status_str: String = row.read("status").map_err(map_db_error)?;
        if KeyStatus::parse(&status_str)? != KeyStatus::Active
            || read_u64(&row, "row_version")? != expected_row_version
        {
            return Err(StoreError::Conflict);
        }

        // No-lockout guard: refuse revoking the sole remaining active unlock slot.
        let remaining = count_rows(
            &mut *tx,
            "SELECT count(*) AS cnt FROM vault_local_unlock_slot WHERE status = 'active' AND id <> ?",
            &lookup,
        )
        .await?;
        if remaining == 0 {
            return Err(StoreError::Refused);
        }

        let now_p = ts_p(now)?;
        let params = [
            now_p.clone(),
            now_p,
            id(slot_id),
            u64_p(expected_row_version)?,
        ];
        let affected = tx
            .execute_async(
                "UPDATE vault_local_unlock_slot \
                 SET status = 'revoked', wrapped_local_mk = NULL, revoked_at = ?, updated_at = ?, row_version = row_version + 1 \
                 WHERE id = ? AND status = 'active' AND row_version = ?",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if affected == 0 {
            return Err(StoreError::Conflict);
        }
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn upsert_sync_remote(&self, remote: &VaultSyncRemote) -> Result<(), StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let params = [
            id(remote.id),
            id(remote.vault_id),
            text(&remote.remote_url),
            id(remote.remote_tenant_id),
            id(remote.remote_vault_id),
            u64_p(remote.last_pushed_seq)?,
            u64_p(remote.last_pulled_seq)?,
            opt_ts_p(remote.last_synced_at)?,
            ts_p(remote.created_at)?,
            ts_p(remote.updated_at)?,
        ];
        let affected = tx
            .execute_async(
                "INSERT INTO vault_sync_remote \
                 (id, vault_id, remote_url, remote_tenant_id, remote_vault_id, last_pushed_seq, last_pulled_seq, last_synced_at, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT(vault_id, remote_url) DO UPDATE SET \
                  remote_tenant_id = excluded.remote_tenant_id, \
                  remote_vault_id = excluded.remote_vault_id, \
                  last_pushed_seq = excluded.last_pushed_seq, \
                  last_pulled_seq = excluded.last_pulled_seq, \
                  last_synced_at = excluded.last_synced_at, \
                  updated_at = excluded.updated_at \
                 WHERE vault_sync_remote.remote_vault_id = excluded.remote_vault_id \
                   AND vault_sync_remote.remote_tenant_id = excluded.remote_tenant_id",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if affected == 0 {
            return Err(StoreError::Conflict);
        }
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn list_sync_remotes(&self, vault_id: Id) -> Result<Vec<VaultSyncRemote>, StoreError> {
        let mut session = self.acquire_configured().await?;
        let params = [id(vault_id)];
        let rows = session
            .fetch_all_async(
                "SELECT * FROM vault_sync_remote WHERE vault_id = ? ORDER BY created_at ASC",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(256, 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_sync_remote).collect()
    }

    async fn insert_org_ca(&self, ca: &VaultOrgCa) -> Result<(), StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let params = [
            id(ca.id),
            id(ca.tenant_id),
            text(ca.ca_level.as_str()),
            opt_id(ca.parent_ca_id),
            bytes(&ca.ca_pub_ed25519),
            bytes(&ca.cert_der),
            bytes(&ca.cert_sha256),
            text(&ca.serial),
            text(&ca.subject),
            ts_p(ca.not_before)?,
            ts_p(ca.not_after)?,
            opt_id(ca.cross_signed_by_ca_id),
            opt_bytes(ca.cross_cert_der.as_deref()),
            u64_p(ca.latest_crl_seq)?,
            text(ca.status.as_str()),
            text(ca.created_by_kind.as_str()),
            opt_id(ca.created_by_id),
            ts_p(ca.created_at)?,
            ts_p(ca.updated_at)?,
            opt_ts_p(ca.revoked_at)?,
            u64_p(ca.row_version)?,
        ];
        tx.execute_async(
            "INSERT INTO vault_org_ca \
             (id, tenant_id, ca_level, parent_ca_id, ca_pub_ed25519, cert_der, cert_sha256, serial, subject, \
              not_before, not_after, cross_signed_by_ca_id, cross_cert_der, latest_crl_seq, status, \
              created_by_kind, created_by_id, created_at, updated_at, revoked_at, row_version) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?;
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn insert_org_ca_crl(&self, crl: &VaultOrgCaCrl) -> Result<(), StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let params = [
            id(crl.id),
            id(crl.tenant_id),
            id(crl.ca_id),
            u64_p(crl.crl_seq)?,
            bytes(&crl.crl_der),
            bytes(&crl.crl_sha256),
            ts_p(crl.this_update)?,
            ts_p(crl.next_update)?,
            ts_p(crl.created_at)?,
        ];
        tx.execute_async(
            "INSERT INTO vault_org_ca_crl (id, tenant_id, ca_id, crl_seq, crl_der, crl_sha256, this_update, next_update, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?;
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn insert_principal_key(&self, key: &VaultPrincipalKey) -> Result<(), StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let params = [
            id(key.id),
            id(key.tenant_id),
            text(key.principal_kind.as_str()),
            id(key.principal_id),
            i64_p(i64::from(key.key_epoch)),
            opt_text(key.device_label.as_deref()),
            bytes(&key.identity_pub),
            bytes(&key.encryption_pub),
            bytes(&key.self_sig),
            opt_id(key.prev_key_id),
            opt_bytes(key.prev_key_sig.as_ref().map(<[u8; 64]>::as_slice)),
            opt_id(key.delegating_key_id),
            opt_bytes(key.delegating_sig.as_ref().map(<[u8; 64]>::as_slice)),
            opt_id(key.ca_id),
            opt_text(key.cert_serial.as_deref()),
            opt_bytes(key.cert_der.as_deref()),
            opt_bytes(key.cert_sha256.as_ref().map(<[u8; 32]>::as_slice)),
            opt_ts_p(key.cert_not_before)?,
            opt_ts_p(key.cert_not_after)?,
            opt_bytes(key.encrypted_private_bundle.as_deref()),
            opt_ts_p(key.expires_at)?,
            text(key.status.as_str()),
            ts_p(key.created_at)?,
            ts_p(key.updated_at)?,
            opt_ts_p(key.revoked_at)?,
            opt_text(key.revoked_reason.as_deref()),
            u64_p(key.row_version)?,
        ];
        tx.execute_async(
            "INSERT INTO vault_principal_key \
             (id, tenant_id, principal_kind, principal_id, key_epoch, device_label, identity_pub, encryption_pub, self_sig, \
              prev_key_id, prev_key_sig, delegating_key_id, delegating_sig, ca_id, cert_serial, cert_der, cert_sha256, \
              cert_not_before, cert_not_after, encrypted_private_bundle, expires_at, status, created_at, updated_at, revoked_at, revoked_reason, row_version) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?;
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn revoke_principal_key(
        &self,
        tenant_id: Id,
        key_id: Id,
        reason: Option<&str>,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let mut session = self.acquire_configured().await?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(map_db_error)?;
        let now_p = ts_p(now)?;
        let params = [
            now_p.clone(),
            opt_text(reason),
            now_p,
            id(tenant_id),
            id(key_id),
        ];
        let affected = tx
            .execute_async(
                "UPDATE vault_principal_key SET status = 'revoked', revoked_at = ?, revoked_reason = ?, updated_at = ?, row_version = row_version + 1 \
                 WHERE tenant_id = ? AND id = ? AND status <> 'revoked'",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if affected == 0 {
            return Err(StoreError::NotFound);
        }
        tx.commit_async().await.map_err(map_db_error)
    }
}

fn validate_key_slot_envelope(slot: &VaultKeySlot) -> Result<(), StoreError> {
    let key_kind = match slot.principal_kind {
        PrincipalKind::User | PrincipalKind::ServiceAccount | PrincipalKind::OrgEscrow => {
            KeyKind::X25519
        }
        PrincipalKind::Recovery => KeyKind::Passphrase,
        PrincipalKind::ServerKek | PrincipalKind::LocalMk => KeyKind::SymmetricKey,
    };
    let hdr = VgEnvelope::parse_header(&slot.wrapped_dek, key_kind, &OpenLimits::standard())
        .map_err(|_| StoreError::Invalid)?;
    hdr.header_ext
        .validate_key_slot(
            slot.id,
            slot.dek_id,
            slot.dek_epoch,
            slot.principal_kind,
            slot.recipient_key_id,
        )
        .map_err(|_| StoreError::Invalid)
}

async fn load_policy_in_tx(
    tx: &mut (dyn Transaction<'_> + '_),
    tenant_id: Id,
    scope_kind: PolicyScopeKind,
    scope_id: Id,
) -> Result<Option<VaultEncryptionPolicy>, StoreError> {
    let params = [id(tenant_id), text(scope_kind.as_str()), id(scope_id)];
    let row = tx
        .fetch_first_async(
            "SELECT * FROM vault_encryption_policy WHERE tenant_id = ? AND scope_kind = ? AND scope_id = ?",
            QueryOptions::new()
                .bind_all(&params)
                .limit(RowLimit::new(1, 4096).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?;
    row.as_ref().map(row_to_policy).transpose()
}

async fn verify_escrow_slot_present(
    tx: &mut (dyn Transaction<'_> + '_),
    tenant_id: Id,
    dek_id: Id,
    dek_epoch: u32,
    slots: &[VaultKeySlot],
    now: Timestamp,
) -> Result<(), StoreError> {
    let Some(escrow_slot) = slots.iter().find(|s| {
        s.slot_layer == SlotLayer::VaultDek
            && s.principal_kind == PrincipalKind::OrgEscrow
            && s.principal_id == tenant_id
            && s.dek_id == dek_id
            && s.dek_epoch == dek_epoch
            && s.status == KeyStatus::Active
    }) else {
        return Err(StoreError::PolicyViolation);
    };
    let Some(rkey_id) = escrow_slot.recipient_key_id else {
        return Err(StoreError::PolicyViolation);
    };
    let params = [id(tenant_id), id(rkey_id), ts_p(now)?];
    let row = tx
        .fetch_first_async(
            "SELECT id FROM vault_principal_key \
             WHERE tenant_id = ? AND id = ? AND principal_kind = 'org_escrow' \
               AND principal_id = tenant_id AND status = 'active' \
               AND (expires_at IS NULL OR expires_at > ?)",
            QueryOptions::new()
                .bind_all(&params)
                .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?;
    if row.is_none() {
        return Err(StoreError::PolicyViolation);
    }
    Ok(())
}

async fn insert_key_slot_row_tx(
    tx: &mut (dyn Transaction<'_> + '_),
    slot: &VaultKeySlot,
) -> Result<(), StoreError> {
    let slot_params = [
        id(slot.id),
        id(slot.tenant_id),
        id(slot.vault_id),
        text(slot.slot_layer.as_str()),
        id(slot.dek_id),
        i64_p(i64::from(slot.dek_epoch)),
        text(slot.principal_kind.as_str()),
        id(slot.principal_id),
        opt_id(slot.recipient_key_id),
        bytes(&slot.wrapped_dek),
        text(slot.status.as_str()),
        opt_ts_p(slot.expires_at)?,
        ts_p(slot.created_at)?,
        ts_p(slot.updated_at)?,
        opt_ts_p(slot.revoked_at)?,
        u64_p(slot.row_version)?,
    ];
    tx.execute_async(
        "INSERT INTO vault_key_slot \
         (id, tenant_id, vault_id, slot_layer, dek_id, dek_epoch, principal_kind, principal_id, \
          recipient_key_id, wrapped_dek, status, expires_at, created_at, updated_at, revoked_at, row_version) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        QueryOptions::new().bind_all(&slot_params),
    )
    .await
    .map_err(map_db_error)?;
    Ok(())
}

async fn compute_folder_subtree_depth(
    tx: &mut (dyn Transaction<'_> + '_),
    tenant_id: Id,
    vault_id: Id,
    root_folder_id: Id,
) -> Result<usize, StoreError> {
    let mut frontier = vec![root_folder_id];
    let mut visited = std::collections::HashSet::from([root_folder_id]);
    let mut depth = 0usize;

    while !frontier.is_empty() {
        let mut next_frontier = Vec::new();
        for fid in frontier {
            let params = [id(tenant_id), id(vault_id), id(fid)];
            let rows = tx
                .fetch_all_async(
                    "SELECT id FROM vault_folder WHERE tenant_id = ? AND vault_id = ? AND parent_id = ?",
                    QueryOptions::new()
                        .bind_all(&params)
                        .limit(RowLimit::new(4096, 1024 * 1024).map_err(map_db_error)?),
                )
                .await
                .map_err(map_db_error)?;
            for row in rows {
                let child_id = read_id(&row, "id")?;
                if !visited.insert(child_id) {
                    return Err(StoreError::Conflict);
                }
                next_frontier.push(child_id);
            }
        }
        if next_frontier.is_empty() {
            break;
        }
        depth += 1;
        if depth >= crate::tx_helpers::MAX_FOLDER_DEPTH {
            return Err(StoreError::Conflict);
        }
        frontier = next_frontier;
    }
    Ok(depth)
}

fn validate_initial_slots(vault: &Vault, initial_slots: &[VaultKeySlot]) -> Result<(), StoreError> {
    if initial_slots.is_empty() {
        return Err(StoreError::Invalid);
    }
    let mut has_vault_dek_slot = false;
    for slot in initial_slots {
        if slot.tenant_id != vault.tenant_id
            || slot.vault_id != vault.id
            || slot.status != KeyStatus::Active
        {
            return Err(StoreError::Invalid);
        }
        match slot.slot_layer {
            SlotLayer::VaultDek => {
                if slot.dek_id != vault.current_dek_id || slot.dek_epoch != vault.current_dek_epoch
                {
                    return Err(StoreError::Invalid);
                }
                has_vault_dek_slot = true;
            }
            SlotLayer::OuterServerDek => {
                if vault.encryption_mode != EncryptionMode::ClientE2eeDouble
                    || Some(slot.dek_id) != vault.outer_dek_id
                    || Some(slot.dek_epoch) != vault.outer_dek_epoch
                {
                    return Err(StoreError::Invalid);
                }
            }
        }
        validate_key_slot_envelope(slot)?;
    }
    if !has_vault_dek_slot {
        return Err(StoreError::Invalid);
    }
    Ok(())
}

struct VaultEscrowCheck<'a> {
    tenant_id: Id,
    owner_kind: VaultOwnerKind,
    encryption_mode: EncryptionMode,
    dek_id: Id,
    dek_epoch: u32,
    slots: &'a [VaultKeySlot],
    org_policy: Option<&'a VaultEncryptionPolicy>,
    now: Timestamp,
}

async fn enforce_vault_escrow_policy_tx(
    tx: &mut (dyn Transaction<'_> + '_),
    check: VaultEscrowCheck<'_>,
) -> Result<(), StoreError> {
    if check.encryption_mode != EncryptionMode::ClientE2eeDouble {
        return Ok(());
    }
    if let Some(pol) = check.org_policy {
        let escrow_required = match check.owner_kind {
            VaultOwnerKind::Tenant | VaultOwnerKind::ServiceAccount => pol.require_org_escrow,
            VaultOwnerKind::User => pol.require_escrow_on_user_vaults,
        };
        if escrow_required {
            verify_escrow_slot_present(
                tx,
                check.tenant_id,
                check.dek_id,
                check.dek_epoch,
                check.slots,
                check.now,
            )
            .await?;
        }
    }
    Ok(())
}

fn validate_rotated_slots(req: &RotateVaultDekRequest) -> Result<(), StoreError> {
    if req.new_slots.is_empty() {
        return Err(StoreError::Invalid);
    }
    for slot in &req.new_slots {
        if slot.tenant_id != req.tenant_id
            || slot.vault_id != req.vault_id
            || slot.slot_layer != SlotLayer::VaultDek
            || slot.status != KeyStatus::Active
            || slot.dek_id != req.new_dek_id
            || slot.dek_epoch != req.new_dek_epoch
        {
            return Err(StoreError::Invalid);
        }
        validate_key_slot_envelope(slot)?;
    }
    Ok(())
}

async fn insert_vault_tx(
    tx: &mut (dyn Transaction<'_> + '_),
    vault: &Vault,
    initial_slots: &[VaultKeySlot],
    audit: Option<VaultAuditInput>,
) -> Result<(), StoreError> {
    let org_policy = load_policy_in_tx(
        tx,
        vault.tenant_id,
        PolicyScopeKind::Tenant,
        vault.tenant_id,
    )
    .await?;
    let user_policy = if vault.owner_kind == VaultOwnerKind::User {
        load_policy_in_tx(tx, vault.tenant_id, PolicyScopeKind::User, vault.owner_id).await?
    } else {
        None
    };
    let resolved = resolve_mode(
        vault.owner_kind,
        Some(vault.encryption_mode),
        org_policy.as_ref(),
        user_policy.as_ref(),
    )
    .map_err(|_| StoreError::PolicyViolation)?;
    if resolved != vault.encryption_mode {
        return Err(StoreError::PolicyViolation);
    }

    validate_initial_slots(vault, initial_slots)?;
    enforce_vault_escrow_policy_tx(
        tx,
        VaultEscrowCheck {
            tenant_id: vault.tenant_id,
            owner_kind: vault.owner_kind,
            encryption_mode: vault.encryption_mode,
            dek_id: vault.current_dek_id,
            dek_epoch: vault.current_dek_epoch,
            slots: initial_slots,
            org_policy: org_policy.as_ref(),
            now: vault.created_at,
        },
    )
    .await?;

    let params = [
        id(vault.id),
        id(vault.tenant_id),
        text(vault.vault_kind.as_str()),
        text(vault.owner_kind.as_str()),
        id(vault.owner_id),
        text(vault.slug.as_str()),
        text(&vault.name),
        opt_text(vault.description.as_deref()),
        text(vault.encryption_mode.as_str()),
        id(vault.current_dek_id),
        i64_p(i64::from(vault.current_dek_epoch)),
        opt_id(vault.outer_dek_id),
        opt_u32_p(vault.outer_dek_epoch),
        bool_p(vault.rekey_required),
        u64_p(vault.sync_seq)?,
        u64_p(vault.min_sync_seq)?,
        text(vault.created_by_kind.as_str()),
        opt_id(vault.created_by_id),
        ts_p(vault.created_at)?,
        ts_p(vault.updated_at)?,
        opt_ts_p(vault.deleted_at)?,
        u64_p(vault.row_version)?,
    ];
    tx.execute_async(
        "INSERT INTO vault \
         (id, tenant_id, vault_kind, owner_kind, owner_id, slug, name, description, encryption_mode, \
          current_dek_id, current_dek_epoch, outer_dek_id, outer_dek_epoch, rekey_required, sync_seq, min_sync_seq, \
          created_by_kind, created_by_id, created_at, updated_at, deleted_at, row_version) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        QueryOptions::new().bind_all(&params),
    )
    .await
    .map_err(map_db_error)?;

    for slot in initial_slots {
        insert_key_slot_row_tx(tx, slot).await?;
    }

    if let Some(a) = audit {
        insert_audit_in_tx(tx, a).await?;
    }
    Ok(())
}

async fn rotate_vault_dek_tx(
    tx: &mut (dyn Transaction<'_> + '_),
    req: RotateVaultDekRequest,
) -> Result<u64, StoreError> {
    validate_rotated_slots(&req)?;
    let lookup = [id(req.tenant_id), id(req.vault_id)];
    let row = tx
        .fetch_first_async(
            "SELECT owner_kind, encryption_mode, current_dek_epoch, row_version \
             FROM vault WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL",
            QueryOptions::new()
                .bind_all(&lookup)
                .limit(RowLimit::new(1, 512).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;

    let owner_kind =
        VaultOwnerKind::parse(&row.read::<String>("owner_kind").map_err(map_db_error)?)?;
    let encryption_mode = EncryptionMode::parse(
        &row.read::<String>("encryption_mode")
            .map_err(map_db_error)?,
    )?;
    let old_epoch = read_u32(&row, "current_dek_epoch")?;
    let row_ver = read_u64(&row, "row_version")?;
    if row_ver != req.expected_row_version || req.new_dek_epoch != old_epoch + 1 {
        return Err(StoreError::Conflict);
    }

    let org_policy =
        load_policy_in_tx(tx, req.tenant_id, PolicyScopeKind::Tenant, req.tenant_id).await?;
    enforce_vault_escrow_policy_tx(
        tx,
        VaultEscrowCheck {
            tenant_id: req.tenant_id,
            owner_kind,
            encryption_mode,
            dek_id: req.new_dek_id,
            dek_epoch: req.new_dek_epoch,
            slots: &req.new_slots,
            org_policy: org_policy.as_ref(),
            now: req.now,
        },
    )
    .await?;

    let now_p = ts_p(req.now)?;
    let upd_vault = [
        id(req.new_dek_id),
        i64_p(i64::from(req.new_dek_epoch)),
        now_p.clone(),
        id(req.tenant_id),
        id(req.vault_id),
        u64_p(req.expected_row_version)?,
    ];
    let ret = tx
        .fetch_first_async(
            "UPDATE vault SET current_dek_id = ?, current_dek_epoch = ?, rekey_required = 0, \
             sync_seq = sync_seq + 1, updated_at = ?, row_version = row_version + 1 \
             WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL AND row_version = ? RETURNING sync_seq",
            QueryOptions::new()
                .bind_all(&upd_vault)
                .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::Conflict)?;
    let sync_seq = read_u64(&ret, "sync_seq")?;

    for slot in &req.new_slots {
        insert_key_slot_row_tx(tx, slot).await?;
    }

    // Mark old epoch vault_dek slots rotated AFTER updating vault.current_dek_epoch and inserting
    // new slots so the org_escrow guard trigger sees the epoch transition cleanly.
    let rotate_old = [
        now_p,
        id(req.tenant_id),
        id(req.vault_id),
        i64_p(i64::from(req.new_dek_epoch)),
    ];
    tx.execute_async(
        "UPDATE vault_key_slot SET status = 'rotated', updated_at = ?, row_version = row_version + 1 \
         WHERE tenant_id = ? AND vault_id = ? AND slot_layer = 'vault_dek' AND dek_epoch < ? AND status = 'active'",
        QueryOptions::new().bind_all(&rotate_old),
    )
    .await
    .map_err(map_db_error)?;

    insert_change_log(
        tx,
        req.vault_id,
        sync_seq,
        req.tenant_id,
        None,
        ChangeEntityKind::Vault,
        req.vault_id,
        None,
        ChangeOp::Upsert,
        req.now,
    )
    .await?;
    if let Some(a) = req.audit {
        insert_audit_in_tx(tx, a).await?;
    }
    Ok(sync_seq)
}

async fn check_write_policy_guards_tx(
    tx: &mut (dyn Transaction<'_> + '_),
    tenant_id: Id,
    vault_id: Id,
) -> Result<(), StoreError> {
    let v_params = [id(tenant_id), id(vault_id)];
    let v_row = tx
        .fetch_first_async(
            "SELECT owner_kind, encryption_mode, rekey_required FROM vault WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL",
            QueryOptions::new()
                .bind_all(&v_params)
                .limit(RowLimit::new(1, 512).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    let owner_kind_str: String = v_row.read("owner_kind").map_err(map_db_error)?;
    let mode_str: String = v_row.read("encryption_mode").map_err(map_db_error)?;
    let owner_kind = VaultOwnerKind::parse(&owner_kind_str)?;
    let mode = EncryptionMode::parse(&mode_str)?;
    let rekey_required = read_bool(&v_row, "rekey_required")?;

    let pol_params = [id(tenant_id), id(tenant_id)];
    let pol_row = tx
        .fetch_first_async(
            "SELECT * FROM vault_encryption_policy WHERE tenant_id = ? AND scope_kind = 'tenant' AND scope_id = ?",
            QueryOptions::new()
                .bind_all(&pol_params)
                .limit(RowLimit::new(1, 4096).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?;
    if let Some(p_row) = pol_row {
        let policy = row_to_policy(&p_row)?;
        if rekey_required && policy.block_dirty_epoch_writes {
            return Err(StoreError::RekeyRequired);
        }
        if mode == EncryptionMode::ServerSealed
            && policy.mode_policy == ModePolicy::RequireClientE2ee
            && policy.block_unmigrated_writes
            && (owner_kind != VaultOwnerKind::User || policy.enforce_on_user_vaults)
        {
            return Err(StoreError::PolicyViolation);
        }
    }
    Ok(())
}

async fn create_item_tx(
    tx: &mut (dyn Transaction<'_> + '_),
    req: CreateItemRequest,
) -> Result<u64, StoreError> {
    if req.version.item_id != req.item.id
        || req.version.item_kind != req.item.item_kind
        || req.version.tenant_id != req.item.tenant_id
        || req.version.vault_id != req.item.vault_id
        || req.item.current_version_id != Some(req.version.id)
        || req.item.current_version_num != 1
        || req.version.version_num != 1
    {
        return Err(StoreError::Invalid);
    }
    check_write_policy_guards_tx(tx, req.item.tenant_id, req.item.vault_id).await?;
    if let Some(fid) = req.item.folder_id {
        verify_folder_lineage(tx, req.item.tenant_id, req.item.vault_id, fid, None).await?;
    }

    let item_params = [
        id(req.item.id),
        id(req.item.tenant_id),
        id(req.item.vault_id),
        opt_id(req.item.folder_id),
        text(req.item.item_kind.as_str()),
        text(req.item.path.as_str()),
        opt_text(req.item.title.as_deref()),
        bytes(&req.item.metadata_cipher),
        opt_id(req.item.current_version_id),
        u64_p(req.item.current_version_num)?,
        i64_p(i64::from(req.item.dek_epoch)),
        opt_u32_p(req.item.outer_dek_epoch),
        bool_p(req.item.disabled),
        opt_ts_p(req.item.expires_at)?,
        opt_ts_p(req.item.deleted_at)?,
        text(req.item.created_by_kind.as_str()),
        opt_id(req.item.created_by_id),
        text(req.item.updated_by_kind.as_str()),
        opt_id(req.item.updated_by_id),
        ts_p(req.item.created_at)?,
        ts_p(req.item.updated_at)?,
        u64_p(req.item.row_version)?,
    ];
    tx.execute_async(
        "INSERT INTO vault_secrets \
         (id, tenant_id, vault_id, folder_id, item_kind, path, title, metadata_cipher, current_version_id, \
          current_version_num, dek_epoch, outer_dek_epoch, disabled, expires_at, deleted_at, created_by_kind, \
          created_by_id, updated_by_kind, updated_by_id, created_at, updated_at, row_version) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        QueryOptions::new().bind_all(&item_params),
    )
    .await
    .map_err(map_db_error)?;

    insert_version_tx(tx, &req.version).await?;
    write_aux_meta_tx(
        tx,
        req.item.tenant_id,
        req.item.vault_id,
        req.item.item_kind,
        req.item.id,
        req.key_meta.as_ref(),
        req.cert_meta.as_ref(),
        &req.login_index,
        true,
    )
    .await?;

    let sync_seq = bump_sync_seq(
        tx,
        req.item.tenant_id,
        req.item.vault_id,
        req.item.updated_at,
    )
    .await?;
    insert_change_log(
        tx,
        req.item.vault_id,
        sync_seq,
        req.item.tenant_id,
        req.item.folder_id,
        ChangeEntityKind::Item,
        req.item.id,
        Some(req.item.item_kind),
        ChangeOp::Upsert,
        req.item.updated_at,
    )
    .await?;
    if let Some(a) = req.audit {
        insert_audit_in_tx(tx, a).await?;
    }
    Ok(sync_seq)
}

async fn ensure_key_item_not_revoked_tx(
    tx: &mut (dyn Transaction<'_> + '_),
    tenant_id: Id,
    vault_id: Id,
    item_id: Id,
) -> Result<(), StoreError> {
    let lookup = [id(tenant_id), id(vault_id), id(item_id)];
    let km_row = tx
        .fetch_first_async(
            "SELECT revoked_at FROM vault_key_meta WHERE tenant_id = ? AND vault_id = ? AND item_id = ?",
            QueryOptions::new()
                .bind_all(&lookup)
                .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?;
    if let Some(m) = km_row
        && read_opt_ts(&m, "revoked_at")?.is_some()
    {
        return Err(StoreError::Revoked);
    }
    Ok(())
}

async fn put_item_version_tx(
    tx: &mut (dyn Transaction<'_> + '_),
    req: PutItemVersionRequest,
) -> Result<u64, StoreError> {
    check_write_policy_guards_tx(tx, req.tenant_id, req.vault_id).await?;
    let lookup = [id(req.tenant_id), id(req.vault_id), id(req.item_id)];
    let existing = tx
        .fetch_first_async(
            "SELECT item_kind, current_version_num, deleted_at, row_version FROM vault_secrets \
             WHERE tenant_id = ? AND vault_id = ? AND id = ?",
            QueryOptions::new()
                .bind_all(&lookup)
                .limit(RowLimit::new(1, 512).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;

    if read_opt_ts(&existing, "deleted_at")?.is_some() {
        return Err(StoreError::Conflict);
    }
    let cur_ver = read_u64(&existing, "current_version_num")?;
    let row_ver = read_u64(&existing, "row_version")?;
    let kind_str: String = existing.read("item_kind").map_err(map_db_error)?;
    let item_kind = VaultItemKind::parse(&kind_str)?;

    if item_kind == VaultItemKind::Key {
        ensure_key_item_not_revoked_tx(tx, req.tenant_id, req.vault_id, req.item_id).await?;
    }

    if row_ver != req.expected_row_version
        || Some(req.new_version.version_num) != cur_ver.checked_add(1)
        || req.new_version.item_id != req.item_id
        || req.new_version.item_kind != item_kind
        || req.new_version.tenant_id != req.tenant_id
        || req.new_version.vault_id != req.vault_id
    {
        return Err(StoreError::Conflict);
    }

    if let Some(fid) = req.new_folder_id {
        verify_folder_lineage(tx, req.tenant_id, req.vault_id, fid, None).await?;
    }

    insert_version_tx(tx, &req.new_version).await?;

    let upd_params = [
        opt_id(req.new_folder_id),
        text(req.new_path.as_str()),
        opt_text(req.new_title.as_deref()),
        bytes(&req.new_metadata_cipher),
        id(req.new_version.id),
        u64_p(req.new_version.version_num)?,
        i64_p(i64::from(req.new_version.dek_epoch)),
        opt_u32_p(req.new_version.outer_dek_epoch),
        text(req.updated_by_kind.as_str()),
        opt_id(req.updated_by_id),
        ts_p(req.now)?,
        id(req.tenant_id),
        id(req.vault_id),
        id(req.item_id),
        u64_p(req.expected_row_version)?,
    ];
    let affected = tx
        .execute_async(
            "UPDATE vault_secrets SET \
             folder_id = ?, path = ?, title = ?, metadata_cipher = ?, current_version_id = ?, \
             current_version_num = ?, dek_epoch = ?, outer_dek_epoch = ?, updated_by_kind = ?, \
             updated_by_id = ?, updated_at = ?, row_version = row_version + 1 \
             WHERE tenant_id = ? AND vault_id = ? AND id = ? AND deleted_at IS NULL AND row_version = ?",
            QueryOptions::new().bind_all(&upd_params),
        )
        .await
        .map_err(map_db_error)?;
    if affected == 0 {
        return Err(StoreError::Conflict);
    }

    write_aux_meta_tx(
        tx,
        req.tenant_id,
        req.vault_id,
        item_kind,
        req.item_id,
        req.key_meta.as_ref(),
        req.cert_meta.as_ref(),
        &req.login_index,
        false,
    )
    .await?;

    let sync_seq = bump_sync_seq(tx, req.tenant_id, req.vault_id, req.now).await?;
    insert_change_log(
        tx,
        req.vault_id,
        sync_seq,
        req.tenant_id,
        req.new_folder_id,
        ChangeEntityKind::Item,
        req.item_id,
        Some(item_kind),
        ChangeOp::Upsert,
        req.now,
    )
    .await?;
    if let Some(a) = req.audit {
        insert_audit_in_tx(tx, a).await?;
    }
    Ok(sync_seq)
}

async fn insert_version_tx(
    tx: &mut (dyn Transaction<'_> + '_),
    ver: &VaultItemVersion,
) -> Result<(), StoreError> {
    let manifest_json = ver
        .field_manifest
        .as_ref()
        .map(|m| encode_field_manifest(m))
        .transpose()?;
    let ver_params = [
        id(ver.id),
        id(ver.tenant_id),
        id(ver.vault_id),
        id(ver.item_id),
        text(ver.item_kind.as_str()),
        u64_p(ver.version_num)?,
        id(ver.dek_id),
        i64_p(i64::from(ver.dek_epoch)),
        opt_id(ver.outer_dek_id),
        opt_u32_p(ver.outer_dek_epoch),
        bytes(&ver.ciphertext),
        opt_text(manifest_json.as_deref()),
        text(ver.created_by_kind.as_str()),
        opt_id(ver.created_by_id),
        ts_p(ver.created_at)?,
    ];
    tx.execute_async(
        "INSERT INTO vault_secret_versions \
         (id, tenant_id, vault_id, item_id, item_kind, version_num, dek_id, dek_epoch, \
          outer_dek_id, outer_dek_epoch, ciphertext, field_manifest, created_by_kind, created_by_id, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        QueryOptions::new().bind_all(&ver_params),
    )
    .await
    .map_err(map_db_error)?;
    Ok(())
}

async fn upsert_key_meta_tx(
    tx: &mut (dyn Transaction<'_> + '_),
    km: &VaultKeyMeta,
) -> Result<(), StoreError> {
    let params = [
        id(km.item_id),
        id(km.tenant_id),
        id(km.vault_id),
        text(km.key_usage.as_str()),
        text(km.visibility.as_str()),
        text(&km.algorithm),
        text(&km.fingerprint),
        opt_bytes(km.public_blob.as_deref()),
        opt_text(km.comment.as_deref()),
        opt_ts_p(km.revoked_at)?,
        ts_p(km.updated_at)?,
        u64_p(km.row_version)?,
    ];
    let affected = tx
        .execute_async(
            "INSERT INTO vault_key_meta \
             (item_id, tenant_id, vault_id, item_kind, key_usage, visibility, algorithm, fingerprint, public_blob, comment, revoked_at, updated_at, row_version) \
             VALUES (?, ?, ?, 'key', ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(item_id) DO UPDATE SET \
              key_usage = excluded.key_usage, visibility = excluded.visibility, algorithm = excluded.algorithm, \
              fingerprint = excluded.fingerprint, public_blob = excluded.public_blob, comment = excluded.comment, \
              updated_at = excluded.updated_at, row_version = vault_key_meta.row_version + 1 \
             WHERE vault_key_meta.tenant_id = excluded.tenant_id AND vault_key_meta.vault_id = excluded.vault_id",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?;
    if affected != 1 {
        return Err(StoreError::Conflict);
    }
    Ok(())
}

async fn upsert_cert_meta_tx(
    tx: &mut (dyn Transaction<'_> + '_),
    cm: &VaultCertMeta,
) -> Result<(), StoreError> {
    let params = [
        id(cm.item_id),
        id(cm.tenant_id),
        id(cm.vault_id),
        text(cm.encoding.as_str()),
        text(&cm.fingerprint),
        text(&cm.subject),
        text(&cm.issuer),
        text(&cm.serial),
        ts_p(cm.not_before)?,
        ts_p(cm.not_after)?,
        ts_p(cm.updated_at)?,
    ];
    let affected = tx
        .execute_async(
            "INSERT INTO vault_cert_meta \
             (item_id, tenant_id, vault_id, item_kind, encoding, fingerprint, subject, issuer, serial, not_before, not_after, updated_at) \
             VALUES (?, ?, ?, 'certificate', ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(item_id) DO UPDATE SET \
              encoding = excluded.encoding, fingerprint = excluded.fingerprint, subject = excluded.subject, \
              issuer = excluded.issuer, serial = excluded.serial, not_before = excluded.not_before, \
              not_after = excluded.not_after, updated_at = excluded.updated_at \
             WHERE vault_cert_meta.tenant_id = excluded.tenant_id AND vault_cert_meta.vault_id = excluded.vault_id",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?;
    if affected != 1 {
        return Err(StoreError::Conflict);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn write_aux_meta_tx(
    tx: &mut (dyn Transaction<'_> + '_),
    tenant_id: Id,
    vault_id: Id,
    item_kind: VaultItemKind,
    item_id: Id,
    key_meta: Option<&VaultKeyMeta>,
    cert_meta: Option<&VaultCertMeta>,
    login_index: &[VaultLoginIndex],
    is_create: bool,
) -> Result<(), StoreError> {
    if (is_create && item_kind == VaultItemKind::Key && key_meta.is_none())
        || (is_create && item_kind == VaultItemKind::Certificate && cert_meta.is_none())
        || (item_kind != VaultItemKind::Key && key_meta.is_some())
        || (item_kind != VaultItemKind::Certificate && cert_meta.is_some())
        || (item_kind != VaultItemKind::Login && !login_index.is_empty())
    {
        return Err(StoreError::Invalid);
    }
    if let Some(km) = key_meta {
        if km.tenant_id != tenant_id || km.vault_id != vault_id || km.item_id != item_id {
            return Err(StoreError::Invalid);
        }
        upsert_key_meta_tx(tx, km).await?;
    }
    if let Some(cm) = cert_meta {
        if cm.tenant_id != tenant_id || cm.vault_id != vault_id || cm.item_id != item_id {
            return Err(StoreError::Invalid);
        }
        upsert_cert_meta_tx(tx, cm).await?;
    }
    if item_kind == VaultItemKind::Login {
        if !is_create {
            let del_params = [id(tenant_id), id(vault_id), id(item_id)];
            tx.execute_async(
                "DELETE FROM vault_login_index WHERE tenant_id = ? AND vault_id = ? AND item_id = ?",
                QueryOptions::new().bind_all(&del_params),
            )
            .await
            .map_err(map_db_error)?;
        }
        for idx in login_index {
            if idx.tenant_id != tenant_id || idx.vault_id != vault_id || idx.item_id != item_id {
                return Err(StoreError::Invalid);
            }
            let params = [
                id(idx.tenant_id),
                id(idx.vault_id),
                id(idx.item_id),
                i64_p(i64::from(idx.dek_epoch)),
                text(idx.match_kind.as_str()),
                bytes(&idx.origin_hmac),
            ];
            tx.execute_async(
                "INSERT INTO vault_login_index (tenant_id, vault_id, item_id, item_kind, dek_epoch, match_kind, origin_hmac) \
                 VALUES (?, ?, ?, 'login', ?, ?, ?) ON CONFLICT DO NOTHING",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn set_item_trash_state<P: SqlitePool>(
    store: &SqliteVaultStore<P>,
    tenant_id: Id,
    vault_id: Id,
    item_id: Id,
    expected_row_version: u64,
    now: Timestamp,
    to_trash: bool,
    audit: Option<VaultAuditInput>,
) -> Result<u64, StoreError> {
    let mut session = store.acquire_configured().await?;
    let mut tx = session
        .begin_immediate_async()
        .await
        .map_err(map_db_error)?;
    let lookup = [id(tenant_id), id(vault_id), id(item_id)];
    let row = tx
        .fetch_first_async(
            "SELECT folder_id, item_kind, deleted_at, row_version FROM vault_secrets WHERE tenant_id = ? AND vault_id = ? AND id = ?",
            QueryOptions::new()
                .bind_all(&lookup)
                .limit(RowLimit::new(1, 512).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;

    let folder_id = crate::params::read_opt_id(&row, "folder_id")?;
    let kind_str: String = row.read("item_kind").map_err(map_db_error)?;
    let item_kind = VaultItemKind::parse(&kind_str)?;
    let is_deleted = read_opt_ts(&row, "deleted_at")?.is_some();
    let row_ver = read_u64(&row, "row_version")?;
    if row_ver != expected_row_version || is_deleted == to_trash {
        return Err(StoreError::Conflict);
    }

    let now_p = ts_p(now)?;
    let del_p = if to_trash { Some(now) } else { None };
    let params = [
        opt_ts_p(del_p)?,
        now_p,
        id(tenant_id),
        id(vault_id),
        id(item_id),
        u64_p(expected_row_version)?,
    ];
    let affected = tx
        .execute_async(
            "UPDATE vault_secrets SET deleted_at = ?, updated_at = ? \
             WHERE tenant_id = ? AND vault_id = ? AND id = ? AND row_version = ?",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?;
    if affected == 0 {
        return Err(StoreError::Conflict);
    }

    let sync_seq = bump_sync_seq(&mut *tx, tenant_id, vault_id, now).await?;
    insert_change_log(
        &mut *tx,
        vault_id,
        sync_seq,
        tenant_id,
        folder_id,
        ChangeEntityKind::Item,
        item_id,
        Some(item_kind),
        if to_trash {
            ChangeOp::Trash
        } else {
            ChangeOp::Restore
        },
        now,
    )
    .await?;
    if let Some(a) = audit {
        insert_audit_in_tx(&mut *tx, a).await?;
    }
    tx.commit_async().await.map_err(map_db_error)?;
    Ok(sync_seq)
}

async fn purge_item_tx(
    tx: &mut (dyn Transaction<'_> + '_),
    tenant_id: Id,
    vault_id: Id,
    item_id: Id,
    expected_row_version: u64,
    now: Timestamp,
    audit: Option<VaultAuditInput>,
) -> Result<u64, StoreError> {
    let lookup = [id(tenant_id), id(vault_id), id(item_id)];
    let item_row = tx
        .fetch_first_async(
            "SELECT folder_id, item_kind, row_version FROM vault_secrets WHERE tenant_id = ? AND vault_id = ? AND id = ?",
            QueryOptions::new()
                .bind_all(&lookup)
                .limit(RowLimit::new(1, 512).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;

    if read_u64(&item_row, "row_version")? != expected_row_version {
        return Err(StoreError::Conflict);
    }
    let folder_id = crate::params::read_opt_id(&item_row, "folder_id")?;
    let kind_str: String = item_row.read("item_kind").map_err(map_db_error)?;
    let item_kind = VaultItemKind::parse(&kind_str)?;

    // Block purge if any link references this item.
    let link_params = [id(tenant_id), id(item_id), id(item_id)];
    let link_count = count_rows(
        tx,
        "SELECT count(*) AS cnt FROM vault_secret_links WHERE tenant_id = ? AND (source_id = ? OR target_id = ?)",
        &link_params,
    )
    .await?;
    if link_count > 0 {
        return Err(StoreError::Conflict);
    }

    tx.execute_async(
        "DELETE FROM vault_grant WHERE tenant_id = ? AND vault_id = ? AND scope_kind = 'item' AND item_id = ?",
        QueryOptions::new().bind_all(&lookup),
    )
    .await
    .map_err(map_db_error)?;
    tx.execute_async(
        "DELETE FROM vault_login_index WHERE tenant_id = ? AND vault_id = ? AND item_id = ?",
        QueryOptions::new().bind_all(&lookup),
    )
    .await
    .map_err(map_db_error)?;
    tx.execute_async(
        "DELETE FROM vault_key_meta WHERE tenant_id = ? AND vault_id = ? AND item_id = ?",
        QueryOptions::new().bind_all(&lookup),
    )
    .await
    .map_err(map_db_error)?;
    tx.execute_async(
        "DELETE FROM vault_cert_meta WHERE tenant_id = ? AND vault_id = ? AND item_id = ?",
        QueryOptions::new().bind_all(&lookup),
    )
    .await
    .map_err(map_db_error)?;
    tx.execute_async(
        "DELETE FROM vault_secret_versions WHERE tenant_id = ? AND vault_id = ? AND item_id = ?",
        QueryOptions::new().bind_all(&lookup),
    )
    .await
    .map_err(map_db_error)?;

    let del_item_params = [
        id(tenant_id),
        id(vault_id),
        id(item_id),
        u64_p(expected_row_version)?,
    ];
    let deleted = tx
        .execute_async(
            "DELETE FROM vault_secrets WHERE tenant_id = ? AND vault_id = ? AND id = ? AND row_version = ?",
            QueryOptions::new().bind_all(&del_item_params),
        )
        .await
        .map_err(map_db_error)?;
    if deleted == 0 {
        return Err(StoreError::Conflict);
    }

    let sync_seq = bump_sync_seq(tx, tenant_id, vault_id, now).await?;
    insert_change_log(
        tx,
        vault_id,
        sync_seq,
        tenant_id,
        folder_id,
        ChangeEntityKind::Item,
        item_id,
        Some(item_kind),
        ChangeOp::Delete,
        now,
    )
    .await?;
    if let Some(a) = audit {
        insert_audit_in_tx(tx, a).await?;
    }
    Ok(sync_seq)
}

async fn validate_link_targets_tx(
    tx: &mut (dyn Transaction<'_> + '_),
    link: &VaultItemLink,
) -> Result<(), StoreError> {
    let source_params = [id(link.tenant_id), id(link.vault_id), id(link.source_id)];
    let source_row = tx
        .fetch_first_async(
            "SELECT item_kind, disabled, deleted_at FROM vault_secrets WHERE tenant_id = ? AND vault_id = ? AND id = ?",
            QueryOptions::new()
                .bind_all(&source_params)
                .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    if VaultItemKind::parse(
        &source_row
            .read::<String>("item_kind")
            .map_err(map_db_error)?,
    )? != link.source_kind
    {
        return Err(StoreError::Invalid);
    }
    if read_bool(&source_row, "disabled")? || read_opt_ts(&source_row, "deleted_at")?.is_some() {
        return Err(StoreError::Conflict);
    }

    let params = [id(link.tenant_id), id(link.vault_id), id(link.target_id)];
    let item_row = tx
        .fetch_first_async(
            "SELECT item_kind, disabled, deleted_at FROM vault_secrets WHERE tenant_id = ? AND vault_id = ? AND id = ?",
            QueryOptions::new()
                .bind_all(&params)
                .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    if VaultItemKind::parse(&item_row.read::<String>("item_kind").map_err(map_db_error)?)?
        != link.target_kind
    {
        return Err(StoreError::Invalid);
    }
    if read_bool(&item_row, "disabled")? || read_opt_ts(&item_row, "deleted_at")?.is_some() {
        return Err(StoreError::Conflict);
    }

    if !matches!(
        link.link_kind,
        ItemLinkKind::CertKey | ItemLinkKind::LoginSshKey
    ) {
        return Ok(());
    }

    let key_row = tx
        .fetch_first_async(
            "SELECT key_usage, visibility, revoked_at FROM vault_key_meta WHERE tenant_id = ? AND vault_id = ? AND item_id = ?",
            QueryOptions::new()
                .bind_all(&params)
                .limit(RowLimit::new(1, 512).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    let usage = KeyUsage::parse(&key_row.read::<String>("key_usage").map_err(map_db_error)?)?;
    let visibility =
        KeyVisibility::parse(&key_row.read::<String>("visibility").map_err(map_db_error)?)?;
    if read_opt_ts(&key_row, "revoked_at")?.is_some() {
        return Err(StoreError::Revoked);
    }
    if visibility != KeyVisibility::Private {
        return Err(StoreError::Refused);
    }
    if link.link_kind == ItemLinkKind::LoginSshKey && usage != KeyUsage::Ssh {
        return Err(StoreError::Refused);
    }
    Ok(())
}
