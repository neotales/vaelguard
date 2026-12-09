//! Dialect-neutral [`DbapiVaultStore`] implementing [`vaelguard_core::VaultStore`] over
//! `neotales-dbapi` for both SQLite and PostgreSQL backends.

use async_trait::async_trait;
use neotales_dbapi::{QueryOptions, RowLimit};
use vaelguard_core::{
    ActorKind, AgentPolicyDecision, AgentPolicyEvalContext, AgentTokenConsumeRequest,
    AgentTokenConsumeResult, AuditOutcome, CascadeItemPathUpdate, ChangeEntityKind, ChangeOp,
    CreateSecretRequest, EncryptionMode, EvalGrantRequest, GrantEffect, Id,
    ImportBundlePassphraseAction, ImportBundleRequest, ImportBundleResult, KeyBytes,
    KeyKind as CoreKeyKind, KeyStatus, KeyUsage, KeyVisibility, LoginMatchKind, ModePolicy,
    PolicyScopeKind, PrincipalKind, PutSecretVersionRequest, RotateVaultDekRequest, SecretLinkKind,
    SlotLayer, StoreError, StoreKind, Timestamp, UpdateFolderCascadeRequest,
    UpdateSecretMetadataRequest, Vault, VaultAgentPolicy, VaultAgentToken, VaultAttachment,
    VaultAttachmentMeta, VaultAudit, VaultAuditInput, VaultCapability, VaultCertMeta,
    VaultChangeLog, VaultEncryptionPolicy, VaultFolder, VaultGrant, VaultIcon, VaultKeyMeta,
    VaultKeySlot, VaultLocalFactorHint, VaultLocalUnlockSlot, VaultLoginIndex, VaultOrgCa,
    VaultOrgCaCrl, VaultOwnerKind, VaultPasskeyIndex, VaultPath, VaultPrincipalKey, VaultSecret,
    VaultSecretKind, VaultSecretLink, VaultSecretTag, VaultSecretVersion, VaultSecretVersionMeta,
    VaultSlug, VaultStore, VaultSyncCursor, VaultSyncRemote, encode_agent_allowed_commands,
    encode_agent_allowed_fields, encode_agent_policy_ids, encode_canonical_permissions,
    encode_field_manifest, evaluate_agent_policies, resolve_mode, validate_agent_policy,
    validate_icon_id, validate_tag_key, validate_tag_value, validate_token_prefix,
};
use vaelguard_seal::{KeyKind, OpenLimits, VgEnvelope};

use crate::dialect::SqlDialect;
use crate::params::{
    bool_p, bytes, i64_p, id, map_db_error, opt_bytes, opt_id, opt_text, opt_ts_p, opt_u32_p,
    read_bool, read_bytes32, read_id, read_opt_id, read_opt_ts, read_u32, read_u64, text, ts_p,
    u64_p,
};
use crate::provider::{DialectSession, DialectTx, VaultSessionProvider, acquire_dialect_session};
use crate::rows::{
    row_to_agent_policy, row_to_agent_token, row_to_attachment, row_to_attachment_meta,
    row_to_audit, row_to_cert_meta, row_to_change_log, row_to_folder, row_to_grant, row_to_icon,
    row_to_key_meta, row_to_key_slot, row_to_local_factor_hint, row_to_local_unlock_slot,
    row_to_policy, row_to_secret, row_to_secret_link, row_to_secret_version,
    row_to_secret_version_meta, row_to_sync_cursor, row_to_sync_remote, row_to_tag, row_to_vault,
};
use crate::tx_helpers::{
    bump_sync_seq, collect_ordered_ancestor_folders, count_rows, eval_grants_in_tx,
    eval_grants_with_denies_in_tx, insert_audit_in_tx, insert_change_log, verify_folder_lineage,
};

/// Cloneable dialect-neutral [`VaultStore`] handle backed by a [`VaultSessionProvider`].
#[derive(Debug, Clone)]
pub struct DbapiVaultStore<P> {
    provider: P,
}

impl<P: VaultSessionProvider> DbapiVaultStore<P> {
    /// Wrap a [`VaultSessionProvider`] in a dialect-neutral [`VaultStore`].
    #[must_use]
    pub const fn new(provider: P) -> Self {
        Self { provider }
    }

    /// Borrow the underlying [`VaultSessionProvider`].
    #[must_use]
    pub const fn provider(&self) -> &P {
        &self.provider
    }

    async fn acquire_session(&self) -> Result<DialectSession, StoreError> {
        acquire_dialect_session(&self.provider).await
    }
}

#[async_trait]
#[allow(clippy::too_many_lines)]
impl<P: VaultSessionProvider> VaultStore for DbapiVaultStore<P> {
    fn store_kind(&self) -> StoreKind {
        self.provider.store_kind()
    }

    async fn upsert_encryption_policy(
        &self,
        policy: &VaultEncryptionPolicy,
    ) -> Result<(), StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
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
        if tx.dialect().supports_on_conflict() {
            tx.execute_async(
                "INSERT INTO vault_encryption_policy \
                 (id, tenant_id, scope_kind, scope_id, mode_policy, default_mode, enforce_on_user_vaults, \
                  require_org_escrow, require_escrow_on_user_vaults, block_unmigrated_writes, \
                  block_dirty_epoch_writes, updated_by_kind, updated_by_id, created_at, updated_at, row_version) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16) \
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
        } else {
            let upd_params = [
                text(policy.mode_policy.as_str()),
                text(policy.default_mode.as_str()),
                bool_p(policy.enforce_on_user_vaults),
                bool_p(policy.require_org_escrow),
                bool_p(policy.require_escrow_on_user_vaults),
                bool_p(policy.block_unmigrated_writes),
                bool_p(policy.block_dirty_epoch_writes),
                text(policy.updated_by_kind.as_str()),
                opt_id(policy.updated_by_id),
                ts_p(policy.updated_at)?,
                id(policy.tenant_id),
                text(policy.scope_kind.as_str()),
                id(policy.scope_id),
            ];
            let affected = tx
                .execute_async(
                    "UPDATE vault_encryption_policy SET \
                      mode_policy = ?1, default_mode = ?2, enforce_on_user_vaults = ?3, \
                      require_org_escrow = ?4, require_escrow_on_user_vaults = ?5, \
                      block_unmigrated_writes = ?6, block_dirty_epoch_writes = ?7, \
                      updated_by_kind = ?8, updated_by_id = ?9, updated_at = ?10, \
                      row_version = row_version + 1 \
                     WHERE tenant_id = ?11 AND scope_kind = ?12 AND scope_id = ?13",
                    QueryOptions::new().bind_all(&upd_params),
                )
                .await
                .map_err(map_db_error)?;
            if affected == 0 {
                tx.execute_async(
                    "INSERT INTO vault_encryption_policy \
                     (id, tenant_id, scope_kind, scope_id, mode_policy, default_mode, enforce_on_user_vaults, \
                      require_org_escrow, require_escrow_on_user_vaults, block_unmigrated_writes, \
                      block_dirty_epoch_writes, updated_by_kind, updated_by_id, created_at, updated_at, row_version) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                    QueryOptions::new().bind_all(&params),
                )
                .await
                .map_err(map_db_error)?;
            }
        }
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn get_encryption_policy(
        &self,
        tenant_id: Id,
        scope_kind: PolicyScopeKind,
        scope_id: Id,
    ) -> Result<Option<VaultEncryptionPolicy>, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), text(scope_kind.as_str()), id(scope_id)];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault_encryption_policy WHERE tenant_id = ?1 AND scope_kind = ?2 AND scope_id = ?3",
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
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        insert_vault_tx(&mut tx, vault, initial_slots, audit).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn get_vault(&self, tenant_id: Id, vault_id: Id) -> Result<Vault, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id)];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault WHERE tenant_id = ?1 AND id = ?2",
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
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), text(slug.as_str())];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault WHERE tenant_id = ?1 AND slug = ?2 AND deleted_at IS NULL",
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
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id)];
        let rows = session
            .fetch_all_async(
                "SELECT * FROM vault WHERE tenant_id = ?1 AND deleted_at IS NULL ORDER BY created_at ASC, id ASC",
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
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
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
                "UPDATE vault SET deleted_at = ?1, updated_at = ?2, row_version = row_version + 1 \
                 WHERE tenant_id = ?3 AND id = ?4 AND deleted_at IS NULL AND row_version = ?5",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if affected == 0 {
            let exists = count_rows(
                &mut tx,
                "SELECT count(*) AS cnt FROM vault WHERE tenant_id = ?1 AND id = ?2 AND deleted_at IS NULL",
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
            insert_audit_in_tx(&mut tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn rotate_vault_dek(&self, req: RotateVaultDekRequest) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let sync_seq = rotate_vault_dek_tx(&mut tx, req).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn create_folder(
        &self,
        folder: &VaultFolder,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        if let Some(pid) = folder.parent_id {
            let parent_depth =
                verify_folder_lineage(&mut tx, folder.tenant_id, folder.vault_id, pid, None)
                    .await?;
            if parent_depth >= crate::tx_helpers::MAX_FOLDER_DEPTH {
                return Err(StoreError::Conflict);
            }
        }
        if let Some(ref icon_id) = folder.icon_id {
            validate_icon_id(icon_id)?;
        }
        let params = [
            id(folder.id),
            id(folder.tenant_id),
            id(folder.vault_id),
            opt_id(folder.parent_id),
            opt_text(folder.icon_id.as_deref()),
            bytes(&folder.label_cipher),
            i64_p(i64::from(folder.dek_epoch)),
            opt_u32_p(folder.outer_dek_epoch),
            ts_p(folder.created_at)?,
            ts_p(folder.updated_at)?,
            opt_ts_p(folder.deleted_at)?,
            u64_p(folder.row_version)?,
        ];
        tx.execute_async(
            "INSERT INTO vault_folder (id, tenant_id, vault_id, parent_id, icon_id, label_cipher, dek_epoch, outer_dek_epoch, created_at, updated_at, deleted_at, row_version) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?;
        let sync_seq = bump_sync_seq(
            &mut tx,
            folder.tenant_id,
            folder.vault_id,
            folder.updated_at,
        )
        .await?;
        insert_change_log(
            &mut tx,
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
            insert_audit_in_tx(&mut tx, a).await?;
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
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id), id(folder_id)];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault_folder WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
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
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let folder_lookup = [id(tenant_id), id(vault_id), id(folder_id)];
        let existing = tx
            .fetch_first_async(
                "SELECT deleted_at, row_version FROM vault_folder WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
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
            verify_folder_lineage(&mut tx, tenant_id, vault_id, pid, Some(folder_id)).await?
        } else {
            0
        };
        let subtree_depth =
            compute_folder_subtree_depth(&mut tx, tenant_id, vault_id, folder_id).await?;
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
                "UPDATE vault_folder SET parent_id = ?1, label_cipher = ?2, updated_at = ?3, row_version = row_version + 1 \
                 WHERE tenant_id = ?4 AND vault_id = ?5 AND id = ?6 AND deleted_at IS NULL AND row_version = ?7",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if updated == 0 {
            return Err(StoreError::Conflict);
        }
        let sync_seq = bump_sync_seq(&mut tx, tenant_id, vault_id, now).await?;
        insert_change_log(
            &mut tx,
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
            insert_audit_in_tx(&mut tx, a).await?;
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
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let child_params = [id(tenant_id), id(vault_id), id(folder_id)];
        let existing = tx
            .fetch_first_async(
                "SELECT deleted_at, row_version FROM vault_folder WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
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
            &mut tx,
            "SELECT count(*) AS cnt FROM vault_folder WHERE tenant_id = ?1 AND vault_id = ?2 AND parent_id = ?3 AND deleted_at IS NULL",
            &child_params,
        )
        .await?;
        let child_items = count_rows(
            &mut tx,
            "SELECT count(*) AS cnt FROM vault_secrets WHERE tenant_id = ?1 AND vault_id = ?2 AND folder_id = ?3 AND deleted_at IS NULL",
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
                "UPDATE vault_folder SET deleted_at = ?1, updated_at = ?2, row_version = row_version + 1 \
                 WHERE tenant_id = ?3 AND vault_id = ?4 AND id = ?5 AND deleted_at IS NULL AND row_version = ?6",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if updated == 0 {
            return Err(StoreError::Conflict);
        }
        let sync_seq = bump_sync_seq(&mut tx, tenant_id, vault_id, now).await?;
        insert_change_log(
            &mut tx,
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
            insert_audit_in_tx(&mut tx, a).await?;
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
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id)];
        let sql = if include_deleted {
            "SELECT * FROM vault_folder WHERE tenant_id = ?1 AND vault_id = ?2 ORDER BY created_at ASC, id ASC"
        } else {
            "SELECT * FROM vault_folder WHERE tenant_id = ?1 AND vault_id = ?2 AND deleted_at IS NULL ORDER BY created_at ASC, id ASC"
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

    async fn create_secret(&self, req: CreateSecretRequest) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let sync_seq = create_secret_tx(&mut tx, req).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn create_secret_with_passkey_index(
        &self,
        req: CreateSecretRequest,
        passkey_index: Option<&VaultPasskeyIndex>,
    ) -> Result<u64, StoreError> {
        if let Some(pk_idx) = passkey_index
            && (pk_idx.tenant_id != req.secret.tenant_id
                || pk_idx.vault_id != req.secret.vault_id
                || pk_idx.secret_id != req.secret.id)
        {
            return Err(StoreError::Invalid);
        }
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let sync_seq = create_secret_tx(&mut tx, req).await?;
        if let Some(pk_idx) = passkey_index {
            upsert_passkey_index_tx(&mut tx, pk_idx).await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn get_secret(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<VaultSecret, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id), id(secret_id)];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault_secrets WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(1, 262_144).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        row_to_secret(&row)
    }

    async fn get_secret_by_path(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_kind: VaultSecretKind,
        path: &VaultPath,
    ) -> Result<VaultSecret, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [
            id(tenant_id),
            id(vault_id),
            text(secret_kind.as_str()),
            text(path.as_str()),
        ];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault_secrets WHERE tenant_id = ?1 AND vault_id = ?2 AND item_kind = ?3 AND path = ?4 AND deleted_at IS NULL",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(1, 262_144).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        row_to_secret(&row)
    }

    async fn list_secrets(
        &self,
        tenant_id: Id,
        vault_id: Id,
        include_deleted: bool,
    ) -> Result<Vec<VaultSecret>, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id)];
        let sql = if include_deleted {
            "SELECT * FROM vault_secrets WHERE tenant_id = ?1 AND vault_id = ?2 ORDER BY created_at ASC, id ASC"
        } else {
            "SELECT * FROM vault_secrets WHERE tenant_id = ?1 AND vault_id = ?2 AND deleted_at IS NULL ORDER BY created_at ASC, id ASC"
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
        rows.iter().map(row_to_secret).collect()
    }

    async fn put_secret_version(&self, req: PutSecretVersionRequest) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let sync_seq = put_secret_version_tx(&mut tx, req).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn put_secret_version_with_passkey_index(
        &self,
        req: PutSecretVersionRequest,
        passkey_index: Option<&VaultPasskeyIndex>,
    ) -> Result<u64, StoreError> {
        if let Some(pk_idx) = passkey_index
            && (pk_idx.tenant_id != req.tenant_id
                || pk_idx.vault_id != req.vault_id
                || pk_idx.secret_id != req.secret_id)
        {
            return Err(StoreError::Invalid);
        }
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let sync_seq = put_secret_version_tx(&mut tx, req).await?;
        if let Some(pk_idx) = passkey_index {
            upsert_passkey_index_tx(&mut tx, pk_idx).await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn get_secret_version(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
        version_num: Option<u64>,
    ) -> Result<VaultSecretVersion, StoreError> {
        let mut session = self.acquire_session().await?;
        let secret_params = [id(tenant_id), id(vault_id), id(secret_id)];
        let secret_row = session
            .fetch_first_async(
                "SELECT item_kind, current_version_num FROM vault_secrets WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
                QueryOptions::new()
                    .bind_all(&secret_params)
                    .limit(RowLimit::new(1, 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;

        let kind_str: String = secret_row.read("item_kind").map_err(map_db_error)?;
        let secret_kind = VaultSecretKind::parse(&kind_str)?;
        if secret_kind == VaultSecretKind::Key {
            let meta_row = session
                .fetch_first_async(
                    "SELECT revoked_at FROM vault_key_meta WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3",
                    QueryOptions::new()
                        .bind_all(&secret_params)
                        .limit(RowLimit::new(1, 512).map_err(map_db_error)?),
                )
                .await
                .map_err(map_db_error)?
                .ok_or(StoreError::Corrupt)?;
            if read_opt_ts(&meta_row, "revoked_at")?.is_some() {
                return Err(StoreError::Revoked);
            }
        }

        let target_ver = match version_num {
            Some(v) => v,
            None => read_u64(&secret_row, "current_version_num")?,
        };
        if target_ver == 0 {
            return Err(StoreError::NotFound);
        }
        let ver_params = [
            id(tenant_id),
            id(vault_id),
            id(secret_id),
            u64_p(target_ver)?,
        ];
        let ver_row = session
            .fetch_first_async(
                "SELECT * FROM vault_secret_versions WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3 AND version_num = ?4",
                QueryOptions::new()
                    .bind_all(&ver_params)
                    .limit(RowLimit::new(1, 262_144).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        row_to_secret_version(&ver_row)
    }

    async fn list_secret_versions(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<VaultSecretVersionMeta>, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id), id(secret_id)];
        let rows = session
            .fetch_all_async(
                "SELECT id, item_id, version_num, dek_id, dek_epoch, outer_dek_id, outer_dek_epoch, \
                 field_manifest, created_by_kind, created_by_id, created_at \
                 FROM vault_secret_versions WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3 \
                 ORDER BY version_num DESC, id DESC",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(4096, 8 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_secret_version_meta).collect()
    }

    async fn soft_delete_secret(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        set_secret_trash_state(
            self,
            tenant_id,
            vault_id,
            secret_id,
            expected_row_version,
            now,
            true,
            audit,
        )
        .await
    }

    async fn restore_secret(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        set_secret_trash_state(
            self,
            tenant_id,
            vault_id,
            secret_id,
            expected_row_version,
            now,
            false,
            audit,
        )
        .await
    }

    async fn purge_secret(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let sync_seq = purge_secret_tx(
            &mut tx,
            tenant_id,
            vault_id,
            secret_id,
            expected_row_version,
            now,
            audit,
        )
        .await?;
        tx.commit_async().await.map_err(map_db_error)?;
        drop(session);

        self.provider.post_purge_hook().await?;
        Ok(sync_seq)
    }

    async fn read_key_meta(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<VaultKeyMeta, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id), id(secret_id)];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault_key_meta WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3",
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
        secret_id: Id,
        expected_key_row_version: u64,
        actor_kind: ActorKind,
        actor_id: Option<Id>,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let lookup = [id(tenant_id), id(vault_id), id(secret_id)];
        let existing = tx
            .fetch_first_async(
                "SELECT revoked_at, row_version FROM vault_key_meta WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3",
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
            id(secret_id),
            u64_p(expected_key_row_version)?,
        ];
        let affected = tx
            .execute_async(
                "UPDATE vault_key_meta SET revoked_at = ?1, updated_at = ?2, row_version = row_version + 1 \
                 WHERE tenant_id = ?3 AND vault_id = ?4 AND item_id = ?5 AND revoked_at IS NULL AND row_version = ?6",
                QueryOptions::new().bind_all(&upd_meta),
            )
            .await
            .map_err(map_db_error)?;
        if affected == 0 {
            return Err(StoreError::Conflict);
        }

        let upd_secret = [
            text(actor_kind.as_str()),
            opt_id(actor_id),
            now_p,
            id(tenant_id),
            id(vault_id),
            id(secret_id),
        ];
        tx.execute_async(
            "UPDATE vault_secrets SET updated_by_kind = ?1, updated_by_id = ?2, updated_at = ?3 \
             WHERE tenant_id = ?4 AND vault_id = ?5 AND id = ?6",
            QueryOptions::new().bind_all(&upd_secret),
        )
        .await
        .map_err(map_db_error)?;

        let folder_row = tx
            .fetch_first_async(
                "SELECT folder_id FROM vault_secrets WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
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

        let sync_seq = bump_sync_seq(&mut tx, tenant_id, vault_id, now).await?;
        insert_change_log(
            &mut tx,
            vault_id,
            sync_seq,
            tenant_id,
            folder_id,
            ChangeEntityKind::Item,
            secret_id,
            Some(VaultSecretKind::Key),
            ChangeOp::Upsert,
            now,
        )
        .await?;
        if let Some(a) = audit {
            insert_audit_in_tx(&mut tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn read_cert_meta(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<VaultCertMeta, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id), id(secret_id)];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault_cert_meta WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3",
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
    ) -> Result<Vec<VaultSecret>, StoreError> {
        let mut session = self.acquire_session().await?;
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
                 WHERE idx.tenant_id = ?1 AND idx.vault_id = ?2 AND idx.match_kind = ?3 AND idx.origin_hmac = ?4 \
                   AND i.deleted_at IS NULL AND i.disabled = 0 AND (i.expires_at IS NULL OR i.expires_at > ?5) \
                 ORDER BY i.updated_at DESC, i.id DESC",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(512, 4 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_secret).collect()
    }

    async fn create_secret_link(
        &self,
        link: &VaultSecretLink,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let sync_seq = create_secret_link_tx(&mut tx, link).await?;
        if let Some(a) = audit {
            insert_audit_in_tx(&mut tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn delete_secret_link(
        &self,
        tenant_id: Id,
        vault_id: Id,
        link_kind: SecretLinkKind,
        source_id: Id,
        target_id: Id,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let params = [
            id(tenant_id),
            id(vault_id),
            text(link_kind.as_str()),
            id(source_id),
            id(target_id),
        ];
        let deleted = tx
            .execute_async(
                "DELETE FROM vault_secret_links WHERE tenant_id = ?1 AND vault_id = ?2 AND link_kind = ?3 AND source_id = ?4 AND target_id = ?5",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if deleted == 0 {
            return Err(StoreError::NotFound);
        }
        let sync_seq = bump_sync_seq(&mut tx, tenant_id, vault_id, now).await?;
        insert_change_log(
            &mut tx,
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
            insert_audit_in_tx(&mut tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn list_secret_links(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<VaultSecretLink>, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id), id(secret_id), id(secret_id)];
        let rows = session
            .fetch_all_async(
                "SELECT * FROM vault_secret_links WHERE tenant_id = ?1 AND vault_id = ?2 AND (source_id = ?3 OR target_id = ?4) \
                 ORDER BY created_at ASC",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(1024, 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_secret_link).collect()
    }

    async fn list_vault_links(
        &self,
        tenant_id: Id,
        vault_id: Id,
    ) -> Result<Vec<VaultSecretLink>, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id)];
        let rows = session
            .fetch_all_async(
                "SELECT * FROM vault_secret_links WHERE tenant_id = ?1 AND vault_id = ?2 \
                 ORDER BY created_at ASC",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(4096, 4 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_secret_link).collect()
    }

    async fn upsert_key_slot(
        &self,
        slot: &VaultKeySlot,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        validate_key_slot_envelope(slot)?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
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
        let affected = if tx.dialect().supports_on_conflict() {
            tx.execute_async(
                "INSERT INTO vault_key_slot \
                 (id, tenant_id, vault_id, slot_layer, dek_id, dek_epoch, principal_kind, principal_id, \
                  recipient_key_id, wrapped_dek, status, expires_at, created_at, updated_at, revoked_at, row_version) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16) \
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
            .map_err(map_db_error)?
        } else {
            let existing = tx
                .fetch_first_async(
                    "SELECT tenant_id, vault_id, status FROM vault_key_slot WHERE id = ?1",
                    QueryOptions::new()
                        .bind(id(slot.id))
                        .limit(RowLimit::new(1, 512).map_err(map_db_error)?),
                )
                .await
                .map_err(map_db_error)?;
            if let Some(row) = existing {
                let row_tenant = read_id(&row, "tenant_id")?;
                let row_vault = read_id(&row, "vault_id")?;
                let row_status: String = row.read("status").map_err(map_db_error)?;
                if row_tenant != slot.tenant_id
                    || row_vault != slot.vault_id
                    || row_status == "revoked"
                {
                    return Err(StoreError::Conflict);
                }
                let upd_params = [
                    bytes(&slot.wrapped_dek),
                    text(slot.status.as_str()),
                    opt_ts_p(slot.expires_at)?,
                    ts_p(slot.updated_at)?,
                    opt_ts_p(slot.revoked_at)?,
                    id(slot.id),
                    id(slot.tenant_id),
                    id(slot.vault_id),
                ];
                tx.execute_async(
                    "UPDATE vault_key_slot SET \
                      wrapped_dek = ?1, status = ?2, expires_at = ?3, updated_at = ?4, revoked_at = ?5, \
                      row_version = row_version + 1 \
                     WHERE id = ?6 AND tenant_id = ?7 AND vault_id = ?8 AND status <> 'revoked'",
                    QueryOptions::new().bind_all(&upd_params),
                )
                .await
                .map_err(map_db_error)?
            } else {
                tx.execute_async(
                    "INSERT INTO vault_key_slot \
                     (id, tenant_id, vault_id, slot_layer, dek_id, dek_epoch, principal_kind, principal_id, \
                      recipient_key_id, wrapped_dek, status, expires_at, created_at, updated_at, revoked_at, row_version) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                    QueryOptions::new().bind_all(&params),
                )
                .await
                .map_err(map_db_error)?
            }
        };
        if affected != 1 {
            return Err(StoreError::Conflict);
        }
        let sync_seq =
            bump_sync_seq(&mut tx, slot.tenant_id, slot.vault_id, slot.updated_at).await?;
        insert_change_log(
            &mut tx,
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
            insert_audit_in_tx(&mut tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn list_key_slots(
        &self,
        tenant_id: Id,
        vault_id: Id,
    ) -> Result<Vec<VaultKeySlot>, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id)];
        let rows = session
            .fetch_all_async(
                "SELECT * FROM vault_key_slot WHERE tenant_id = ?1 AND vault_id = ?2 ORDER BY dek_epoch ASC, created_at ASC",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(2048, 8 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_key_slot).collect()
    }

    async fn list_server_kek_slots(&self, tenant_id: Id) -> Result<Vec<VaultKeySlot>, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id)];
        let rows = session
            .fetch_all_async(
                "SELECT * FROM vault_key_slot \
                 WHERE tenant_id = ?1 AND principal_kind = 'server_kek' AND status <> 'revoked' \
                 ORDER BY created_at ASC, id ASC",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(16_384, 16 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_key_slot).collect()
    }

    async fn rewrap_server_kek_slots(
        &self,
        tenant_id: Id,
        updates: &[(Id, u64, Vec<u8>)],
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;

        let count_params = [id(tenant_id)];
        let count_row = tx
            .fetch_first_async(
                "SELECT COUNT(*) AS cnt FROM vault_key_slot \
                 WHERE tenant_id = ?1 AND principal_kind = 'server_kek' AND status <> 'revoked'",
                QueryOptions::new()
                    .bind_all(&count_params)
                    .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::Store)?;
        let live_count = read_u64(&count_row, "cnt")?;
        let expected_count = u64::try_from(updates.len()).map_err(|_| StoreError::Invalid)?;
        if live_count != expected_count {
            return Err(StoreError::Conflict);
        }

        let now_p = ts_p(now)?;
        let mut rewrapped_count = 0u64;
        for (slot_id, expected_row_version, new_wrapped_dek) in updates {
            if new_wrapped_dek.len() < 62 {
                return Err(StoreError::Invalid);
            }
            let params = [
                bytes(new_wrapped_dek),
                now_p.clone(),
                id(tenant_id),
                id(*slot_id),
                u64_p(*expected_row_version)?,
            ];
            let affected = tx
                .execute_async(
                    "UPDATE vault_key_slot \
                     SET wrapped_dek = ?1, updated_at = ?2, row_version = row_version + 1 \
                     WHERE tenant_id = ?3 AND id = ?4 AND principal_kind = 'server_kek' \
                       AND status <> 'revoked' AND row_version = ?5",
                    QueryOptions::new().bind_all(&params),
                )
                .await
                .map_err(map_db_error)?;
            if affected != 1 {
                return Err(StoreError::Conflict);
            }
            rewrapped_count += 1;
        }

        if let Some(a) = audit {
            insert_audit_in_tx(&mut tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(rewrapped_count)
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
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let lookup = [id(tenant_id), id(vault_id), id(slot_id)];
        let existing = tx
            .fetch_first_async(
                "SELECT status, row_version FROM vault_key_slot WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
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
                "UPDATE vault_key_slot SET status = 'revoked', revoked_at = ?1, updated_at = ?2, row_version = row_version + 1 \
                 WHERE tenant_id = ?3 AND vault_id = ?4 AND id = ?5 AND status <> 'revoked' AND row_version = ?6",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if affected == 0 {
            return Err(StoreError::Conflict);
        }
        let sync_seq = bump_sync_seq(&mut tx, tenant_id, vault_id, now).await?;
        insert_change_log(
            &mut tx,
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
            insert_audit_in_tx(&mut tx, a).await?;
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
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let params = [
            id(grant.id),
            id(grant.tenant_id),
            id(grant.vault_id),
            text(grant.scope_kind.as_str()),
            opt_id(grant.folder_id),
            opt_id(grant.secret_id),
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
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?;
        let sync_seq =
            bump_sync_seq(&mut tx, grant.tenant_id, grant.vault_id, grant.updated_at).await?;
        insert_change_log(
            &mut tx,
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
            insert_audit_in_tx(&mut tx, a).await?;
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
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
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
                "UPDATE vault_grant SET revoked_at = ?1, updated_at = ?2 \
                 WHERE tenant_id = ?3 AND vault_id = ?4 AND id = ?5 AND revoked_at IS NULL",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if affected == 0 {
            return Err(StoreError::NotFound);
        }
        let sync_seq = bump_sync_seq(&mut tx, tenant_id, vault_id, now).await?;
        insert_change_log(
            &mut tx,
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
            insert_audit_in_tx(&mut tx, a).await?;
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
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id), id(grant_id)];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault_grant WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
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
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id)];
        let rows = session
            .fetch_all_async(
                "SELECT * FROM vault_grant WHERE tenant_id = ?1 AND vault_id = ?2 AND revoked_at IS NULL \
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
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_read_tx().await.map_err(map_db_error)?;
        let result = eval_grants_in_tx(&mut tx, req).await?;
        tx.rollback_async().await.map_err(map_db_error)?;
        Ok(result)
    }

    async fn evaluate_effective_grants(
        &self,
        req: &EvalGrantRequest,
    ) -> Result<(Vec<VaultCapability>, Vec<VaultCapability>), StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_read_tx().await.map_err(map_db_error)?;
        let result = eval_grants_with_denies_in_tx(&mut tx, req).await?;
        tx.rollback_async().await.map_err(map_db_error)?;
        Ok(result)
    }

    async fn append_audit(&self, audit: VaultAuditInput) -> Result<VaultAudit, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let row = insert_audit_in_tx(&mut tx, audit).await?;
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
        let mut session = self.acquire_session().await?;
        let capped = limit.clamp(1, 4096);
        let limit_p = i64_p(i64::try_from(capped).map_err(|_| StoreError::Invalid)?);
        let is_mssql = session.dialect() == SqlDialect::Mssql;
        let rows = if let Some(vid) = vault_id {
            let params = [id(chain_scope), id(vid), u64_p(after_seq)?, limit_p];
            let sql = if is_mssql {
                "SELECT * FROM vault_audit WHERE chain_scope = ?1 AND vault_id = ?2 AND chain_seq > ?3 ORDER BY chain_seq ASC OFFSET 0 ROWS FETCH NEXT ?4 ROWS ONLY"
            } else {
                "SELECT * FROM vault_audit WHERE chain_scope = ?1 AND vault_id = ?2 AND chain_seq > ?3 ORDER BY chain_seq ASC LIMIT ?4"
            };
            session
                .fetch_all_async(
                    sql,
                    QueryOptions::new()
                        .bind_all(&params)
                        .limit(RowLimit::new(capped, 8 * 1024 * 1024).map_err(map_db_error)?),
                )
                .await
                .map_err(map_db_error)?
        } else {
            let params = [id(chain_scope), u64_p(after_seq)?, limit_p];
            let sql = if is_mssql {
                "SELECT * FROM vault_audit WHERE chain_scope = ?1 AND chain_seq > ?2 ORDER BY chain_seq ASC OFFSET 0 ROWS FETCH NEXT ?3 ROWS ONLY"
            } else {
                "SELECT * FROM vault_audit WHERE chain_scope = ?1 AND chain_seq > ?2 ORDER BY chain_seq ASC LIMIT ?3"
            };
            session
                .fetch_all_async(
                    sql,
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
        let mut session = self.acquire_session().await?;
        let capped = limit.clamp(1, 4096);
        let params = [
            id(tenant_id),
            id(vault_id),
            u64_p(after_sync_seq)?,
            i64_p(i64::try_from(capped).map_err(|_| StoreError::Invalid)?),
        ];
        let sql = if session.dialect() == SqlDialect::Mssql {
            "SELECT * FROM vault_change_log WHERE tenant_id = ?1 AND vault_id = ?2 AND sync_seq > ?3 ORDER BY sync_seq ASC OFFSET 0 ROWS FETCH NEXT ?4 ROWS ONLY"
        } else {
            "SELECT * FROM vault_change_log WHERE tenant_id = ?1 AND vault_id = ?2 AND sync_seq > ?3 ORDER BY sync_seq ASC LIMIT ?4"
        };
        let rows = session
            .fetch_all_async(
                sql,
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(capped, 4 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_change_log).collect()
    }

    async fn upsert_sync_cursor(&self, cursor: &VaultSyncCursor) -> Result<(), StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let params = [
            id(cursor.tenant_id),
            id(cursor.vault_id),
            id(cursor.device_id),
            u64_p(cursor.last_sync_seq)?,
            ts_p(cursor.last_synced_at)?,
        ];
        if tx.dialect().supports_on_conflict() {
            tx.execute_async(
                "INSERT INTO vault_sync_cursor (tenant_id, vault_id, device_id, last_sync_seq, last_synced_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(tenant_id, vault_id, device_id) DO UPDATE SET \
                  last_sync_seq = excluded.last_sync_seq, \
                  last_synced_at = excluded.last_synced_at",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        } else {
            let exists = tx
                .fetch_first_async(
                    "SELECT 1 AS ok FROM vault_sync_cursor WHERE tenant_id = ?1 AND vault_id = ?2 AND device_id = ?3",
                    QueryOptions::new()
                        .bind(id(cursor.tenant_id))
                        .bind(id(cursor.vault_id))
                        .bind(id(cursor.device_id))
                        .limit(RowLimit::new(1, 128).map_err(map_db_error)?),
                )
                .await
                .map_err(map_db_error)?
                .is_some();
            if exists {
                let upd = [
                    u64_p(cursor.last_sync_seq)?,
                    ts_p(cursor.last_synced_at)?,
                    id(cursor.tenant_id),
                    id(cursor.vault_id),
                    id(cursor.device_id),
                ];
                tx.execute_async(
                    "UPDATE vault_sync_cursor SET last_sync_seq = ?1, last_synced_at = ?2 \
                     WHERE tenant_id = ?3 AND vault_id = ?4 AND device_id = ?5",
                    QueryOptions::new().bind_all(&upd),
                )
                .await
                .map_err(map_db_error)?;
            } else {
                tx.execute_async(
                    "INSERT INTO vault_sync_cursor (tenant_id, vault_id, device_id, last_sync_seq, last_synced_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    QueryOptions::new().bind_all(&params),
                )
                .await
                .map_err(map_db_error)?;
            }
        }
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn get_sync_cursor(
        &self,
        tenant_id: Id,
        vault_id: Id,
        device_id: Id,
    ) -> Result<Option<VaultSyncCursor>, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id), id(device_id)];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault_sync_cursor WHERE tenant_id = ?1 AND vault_id = ?2 AND device_id = ?3",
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
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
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
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?;
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn list_local_unlock_slots(&self) -> Result<Vec<VaultLocalUnlockSlot>, StoreError> {
        let mut session = self.acquire_session().await?;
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
        let mut session = self.acquire_session().await?;
        let params = [id(slot_id)];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault_local_unlock_slot WHERE id = ?1",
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
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let lookup = [id(slot_id)];
        let row = tx
            .fetch_first_async(
                "SELECT status, row_version FROM vault_local_unlock_slot WHERE id = ?1",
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
            &mut tx,
            "SELECT count(*) AS cnt FROM vault_local_unlock_slot WHERE status = 'active' AND id <> ?1",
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
                 SET status = 'revoked', wrapped_local_mk = NULL, revoked_at = ?1, updated_at = ?2, row_version = row_version + 1 \
                 WHERE id = ?3 AND status = 'active' AND row_version = ?4",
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
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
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
        if tx.dialect().supports_on_conflict() {
            let affected = tx
                .execute_async(
                    "INSERT INTO vault_sync_remote \
                     (id, vault_id, remote_url, remote_tenant_id, remote_vault_id, last_pushed_seq, last_pulled_seq, last_synced_at, created_at, updated_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) \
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
        } else {
            let existing = tx
                .fetch_first_async(
                    "SELECT remote_tenant_id, remote_vault_id FROM vault_sync_remote WHERE vault_id = ?1 AND remote_url = ?2",
                    QueryOptions::new()
                        .bind(id(remote.vault_id))
                        .bind(text(&remote.remote_url))
                        .limit(RowLimit::new(1, 512).map_err(map_db_error)?),
                )
                .await
                .map_err(map_db_error)?;
            if let Some(row) = existing {
                if read_id(&row, "remote_tenant_id")? != remote.remote_tenant_id
                    || read_id(&row, "remote_vault_id")? != remote.remote_vault_id
                {
                    return Err(StoreError::Conflict);
                }
                let upd = [
                    u64_p(remote.last_pushed_seq)?,
                    u64_p(remote.last_pulled_seq)?,
                    opt_ts_p(remote.last_synced_at)?,
                    ts_p(remote.updated_at)?,
                    id(remote.vault_id),
                    text(&remote.remote_url),
                ];
                tx.execute_async(
                    "UPDATE vault_sync_remote SET \
                      last_pushed_seq = ?1, last_pulled_seq = ?2, last_synced_at = ?3, updated_at = ?4 \
                     WHERE vault_id = ?5 AND remote_url = ?6",
                    QueryOptions::new().bind_all(&upd),
                )
                .await
                .map_err(map_db_error)?;
            } else {
                tx.execute_async(
                    "INSERT INTO vault_sync_remote \
                     (id, vault_id, remote_url, remote_tenant_id, remote_vault_id, last_pushed_seq, last_pulled_seq, last_synced_at, created_at, updated_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    QueryOptions::new().bind_all(&params),
                )
                .await
                .map_err(map_db_error)?;
            }
        }
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn list_sync_remotes(&self, vault_id: Id) -> Result<Vec<VaultSyncRemote>, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [id(vault_id)];
        let rows = session
            .fetch_all_async(
                "SELECT * FROM vault_sync_remote WHERE vault_id = ?1 ORDER BY created_at ASC",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(256, 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_sync_remote).collect()
    }

    async fn insert_org_ca(&self, ca: &VaultOrgCa) -> Result<(), StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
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
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?;
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn insert_org_ca_crl(&self, crl: &VaultOrgCaCrl) -> Result<(), StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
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
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?;
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn insert_principal_key(&self, key: &VaultPrincipalKey) -> Result<(), StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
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
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27)",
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
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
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
                "UPDATE vault_principal_key SET status = 'revoked', revoked_at = ?1, revoked_reason = ?2, updated_at = ?3, row_version = row_version + 1 \
                 WHERE tenant_id = ?4 AND id = ?5 AND status <> 'revoked'",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if affected == 0 {
            return Err(StoreError::NotFound);
        }
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn upsert_icon(&self, icon: &VaultIcon) -> Result<(), StoreError> {
        icon.validate()?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let params = [
            text(&icon.id),
            id(icon.tenant_id),
            id(icon.vault_id),
            text(icon.kind.as_str()),
            opt_text(icon.slug.as_ref().map(VaultSlug::as_str)),
            opt_bytes(icon.bytes.as_deref()),
            icon.width
                .map_or_else(|| opt_u32_p(None), |w| i64_p(i64::from(w))),
            icon.height
                .map_or_else(|| opt_u32_p(None), |h| i64_p(i64::from(h))),
            opt_bytes(icon.sha256.as_ref().map(<[u8; 32]>::as_slice)),
            ts_p(icon.created_at)?,
        ];
        if tx.dialect().supports_on_conflict() {
            let affected = tx
                .execute_async(
                    "INSERT INTO vault_icons \
                     (id, tenant_id, vault_id, kind, slug, png_bytes, width, height, sha256, created_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) \
                     ON CONFLICT(tenant_id, vault_id, id) DO UPDATE SET \
                      png_bytes = excluded.png_bytes, \
                      width = excluded.width, \
                      height = excluded.height \
                     WHERE vault_icons.sha256 IS NOT DISTINCT FROM excluded.sha256 \
                       AND vault_icons.kind = excluded.kind",
                    QueryOptions::new().bind_all(&params),
                )
                .await
                .map_err(map_db_error)?;
            if affected != 1 {
                return Err(StoreError::Conflict);
            }
        } else {
            let existing = tx
                .fetch_first_async(
                    "SELECT kind, sha256 FROM vault_icons WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
                    QueryOptions::new()
                        .bind(id(icon.tenant_id))
                        .bind(id(icon.vault_id))
                        .bind(text(&icon.id))
                        .limit(RowLimit::new(1, 512).map_err(map_db_error)?),
                )
                .await
                .map_err(map_db_error)?;
            if let Some(row) = existing {
                let row_kind: String = row.read("kind").map_err(map_db_error)?;
                let row_sha: Option<Vec<u8>> = row.read("sha256").map_err(map_db_error)?;
                if row_kind != icon.kind.as_str()
                    || row_sha.as_deref() != icon.sha256.as_ref().map(<[u8; 32]>::as_slice)
                {
                    return Err(StoreError::Conflict);
                }
                let upd = [
                    opt_bytes(icon.bytes.as_deref()),
                    icon.width
                        .map_or_else(|| opt_u32_p(None), |w| i64_p(i64::from(w))),
                    icon.height
                        .map_or_else(|| opt_u32_p(None), |h| i64_p(i64::from(h))),
                    id(icon.tenant_id),
                    id(icon.vault_id),
                    text(&icon.id),
                ];
                tx.execute_async(
                    "UPDATE vault_icons SET png_bytes = ?1, width = ?2, height = ?3 \
                     WHERE tenant_id = ?4 AND vault_id = ?5 AND id = ?6",
                    QueryOptions::new().bind_all(&upd),
                )
                .await
                .map_err(map_db_error)?;
            } else {
                tx.execute_async(
                    "INSERT INTO vault_icons \
                     (id, tenant_id, vault_id, kind, slug, png_bytes, width, height, sha256, created_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    QueryOptions::new().bind_all(&params),
                )
                .await
                .map_err(map_db_error)?;
            }
        }
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn get_icon(
        &self,
        tenant_id: Id,
        vault_id: Id,
        icon_id: &str,
    ) -> Result<VaultIcon, StoreError> {
        validate_icon_id(icon_id)?;
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id), text(icon_id)];
        let row = session
            .fetch_first_async(
                "SELECT * FROM vault_icons WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(1, 262_144).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        row_to_icon(&row)
    }

    async fn list_icons(&self, tenant_id: Id, vault_id: Id) -> Result<Vec<VaultIcon>, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id)];
        let rows = session
            .fetch_all_async(
                "SELECT * FROM vault_icons WHERE tenant_id = ?1 AND vault_id = ?2 ORDER BY created_at ASC, id ASC",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(512, 16 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_icon).collect()
    }

    async fn delete_icon(
        &self,
        tenant_id: Id,
        vault_id: Id,
        icon_id: &str,
    ) -> Result<(), StoreError> {
        validate_icon_id(icon_id)?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let params = [id(tenant_id), id(vault_id), text(icon_id)];
        let in_items = count_rows(
            &mut tx,
            "SELECT count(*) AS cnt FROM vault_secrets WHERE tenant_id = ?1 AND vault_id = ?2 AND icon_id = ?3 AND icon_id IS NOT NULL",
            &params,
        )
        .await?;
        let in_folders = count_rows(
            &mut tx,
            "SELECT count(*) AS cnt FROM vault_folder WHERE tenant_id = ?1 AND vault_id = ?2 AND icon_id = ?3 AND icon_id IS NOT NULL",
            &params,
        )
        .await?;
        if in_items > 0 || in_folders > 0 {
            return Err(StoreError::Conflict);
        }
        let deleted = tx
            .execute_async(
                "DELETE FROM vault_icons WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if deleted == 0 {
            return Err(StoreError::NotFound);
        }
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn set_secret_tags(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
        tags: &[VaultSecretTag],
        now: Timestamp,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let sync_seq =
            set_secret_tags_tx(&mut tx, tenant_id, vault_id, secret_id, tags, now).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn list_secret_tags(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<VaultSecretTag>, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id), id(secret_id)];
        let rows = session
            .fetch_all_async(
                "SELECT * FROM vault_secret_tags WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3 ORDER BY tag_key ASC",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(64, 262_144).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_tag).collect()
    }

    async fn find_secret_ids_by_tag(
        &self,
        tenant_id: Id,
        vault_id: Id,
        tag_key: &str,
        tag_value: Option<&str>,
    ) -> Result<Vec<Id>, StoreError> {
        validate_tag_key(tag_key)?;
        if let Some(val) = tag_value {
            validate_tag_value(val)?;
        }
        let mut session = self.acquire_session().await?;
        let rows = if let Some(val) = tag_value {
            let params = [id(tenant_id), id(vault_id), text(tag_key), text(val)];
            session
                .fetch_all_async(
                    "SELECT t.item_id FROM vault_secret_tags t INDEXED BY vault_secret_tags_lookup \
                     JOIN vault_secrets i ON i.tenant_id = t.tenant_id AND i.vault_id = t.vault_id AND i.id = t.item_id \
                     WHERE t.tenant_id = ?1 AND t.vault_id = ?2 AND t.tag_key = ?3 AND t.has_value = 1 AND t.tag_value = ?4 \
                       AND i.deleted_at IS NULL",
                    QueryOptions::new()
                        .bind_all(&params)
                        .limit(RowLimit::new(4096, 1024 * 1024).map_err(map_db_error)?),
                )
                .await
                .map_err(map_db_error)?
        } else {
            let params = [id(tenant_id), id(vault_id), text(tag_key)];
            session
                .fetch_all_async(
                    "SELECT t.item_id FROM vault_secret_tags t INDEXED BY vault_secret_tags_lookup \
                     JOIN vault_secrets i ON i.tenant_id = t.tenant_id AND i.vault_id = t.vault_id AND i.id = t.item_id \
                     WHERE t.tenant_id = ?1 AND t.vault_id = ?2 AND t.tag_key = ?3 \
                       AND i.deleted_at IS NULL",
                    QueryOptions::new()
                        .bind_all(&params)
                        .limit(RowLimit::new(4096, 1024 * 1024).map_err(map_db_error)?),
                )
                .await
                .map_err(map_db_error)?
        };
        let mut ids: Vec<Id> = rows
            .iter()
            .map(|r| read_id(r, "item_id"))
            .collect::<Result<_, _>>()?;
        ids.sort_unstable();
        Ok(ids)
    }

    async fn put_secret_attachment(
        &self,
        attachment: &VaultAttachment,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let sync_seq = put_attachment_tx(&mut tx, attachment, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn list_secret_attachments(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<VaultAttachmentMeta>, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id), id(secret_id)];
        let rows = session
            .fetch_all_async(
                "SELECT id, tenant_id, vault_id, item_id, dek_id, dek_epoch, outer_dek_id, outer_dek_epoch, \
                 meta_cipher, plaintext_size, created_by_kind, created_by_id, created_at \
                 FROM vault_secret_files \
                 WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3 \
                 ORDER BY created_at ASC, id ASC",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(256, 4 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_attachment_meta).collect()
    }

    async fn get_secret_attachment(
        &self,
        tenant_id: Id,
        vault_id: Id,
        attachment_id: Id,
    ) -> Result<VaultAttachment, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id), id(attachment_id)];
        let row = session
            .fetch_first_async(
                "SELECT id, tenant_id, vault_id, item_id, dek_id, dek_epoch, outer_dek_id, outer_dek_epoch, \
                 meta_cipher, ciphertext, plaintext_size, created_by_kind, created_by_id, created_at \
                 FROM vault_secret_files WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(1, 20 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        row_to_attachment(&row)
    }

    async fn delete_secret_attachment(
        &self,
        tenant_id: Id,
        vault_id: Id,
        attachment_id: Id,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let params = [id(tenant_id), id(vault_id), id(attachment_id)];
        let existing = tx
            .fetch_first_async(
                "SELECT i.folder_id \
                 FROM vault_secret_files f \
                 JOIN vault_secrets i ON i.tenant_id = f.tenant_id AND i.vault_id = f.vault_id AND i.id = f.item_id \
                 WHERE f.tenant_id = ?1 AND f.vault_id = ?2 AND f.id = ?3",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        let folder_id = read_opt_id(&existing, "folder_id")?;
        tx.execute_async(
            "DELETE FROM vault_secret_files WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?;
        let sync_seq = bump_sync_seq(&mut tx, tenant_id, vault_id, now).await?;
        insert_change_log(
            &mut tx,
            vault_id,
            sync_seq,
            tenant_id,
            folder_id,
            ChangeEntityKind::Attachment,
            attachment_id,
            None,
            ChangeOp::Delete,
            now,
        )
        .await?;
        if let Some(a) = audit {
            insert_audit_in_tx(&mut tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        drop(session);

        self.provider.post_purge_hook().await?;
        Ok(sync_seq)
    }

    async fn upsert_passkey_index(&self, index: &VaultPasskeyIndex) -> Result<(), StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        upsert_passkey_index_tx(&mut tx, index).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn list_passkeys_by_rp(
        &self,
        tenant_id: Id,
        vault_id: Id,
        rp_id_hmac: &[u8; 32],
        now: Timestamp,
    ) -> Result<Vec<VaultSecret>, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id), bytes(rp_id_hmac), ts_p(now)?];
        let rows = session
            .fetch_all_async(
                "SELECT i.* FROM vault_passkey_index idx \
                 JOIN vault_secrets i ON i.tenant_id = idx.tenant_id AND i.vault_id = idx.vault_id AND i.id = idx.item_id \
                 WHERE idx.tenant_id = ?1 AND idx.vault_id = ?2 AND idx.rp_id_hmac = ?3 \
                   AND i.deleted_at IS NULL AND i.disabled = 0 AND (i.expires_at IS NULL OR i.expires_at > ?4) \
                 ORDER BY i.updated_at DESC, i.id DESC",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(512, 4 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_secret).collect()
    }

    async fn upsert_agent_policy(
        &self,
        policy: &VaultAgentPolicy,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let sync_seq = upsert_agent_policy_tx(&mut tx, policy, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn list_agent_policies(
        &self,
        tenant_id: Id,
        vault_id: Id,
        include_revoked: bool,
    ) -> Result<Vec<VaultAgentPolicy>, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id)];
        let sql = if include_revoked {
            "SELECT * FROM vault_agent_policy WHERE tenant_id = ?1 AND vault_id = ?2 ORDER BY created_at ASC, id ASC"
        } else {
            "SELECT * FROM vault_agent_policy WHERE tenant_id = ?1 AND vault_id = ?2 AND revoked_at IS NULL ORDER BY created_at ASC, id ASC"
        };
        let rows = session
            .fetch_all_async(
                sql,
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(1024, 4 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_agent_policy).collect()
    }

    async fn revoke_agent_policy(
        &self,
        tenant_id: Id,
        vault_id: Id,
        policy_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let now_p = ts_p(now)?;
        let params = [
            now_p.clone(),
            now_p,
            id(tenant_id),
            id(vault_id),
            id(policy_id),
            u64_p(expected_row_version)?,
        ];
        let affected = tx
            .execute_async(
                "UPDATE vault_agent_policy SET revoked_at = ?1, updated_at = ?2, row_version = row_version + 1 \
                 WHERE tenant_id = ?3 AND vault_id = ?4 AND id = ?5 AND revoked_at IS NULL AND row_version = ?6",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if affected == 0 {
            return Err(StoreError::Conflict);
        }
        let sync_seq = bump_sync_seq(&mut tx, tenant_id, vault_id, now).await?;
        insert_change_log(
            &mut tx,
            vault_id,
            sync_seq,
            tenant_id,
            None,
            ChangeEntityKind::AgentPolicy,
            policy_id,
            None,
            ChangeOp::Delete,
            now,
        )
        .await?;
        if let Some(a) = audit {
            insert_audit_in_tx(&mut tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn create_agent_token(
        &self,
        token: &VaultAgentToken,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        create_agent_token_tx(&mut tx, token, audit).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn list_agent_tokens(
        &self,
        tenant_id: Id,
        vault_id: Id,
        include_revoked: bool,
    ) -> Result<Vec<VaultAgentToken>, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id)];
        let sql = if include_revoked {
            "SELECT * FROM vault_agent_token WHERE tenant_id = ?1 AND vault_id = ?2 ORDER BY created_at ASC, id ASC"
        } else {
            "SELECT * FROM vault_agent_token WHERE tenant_id = ?1 AND vault_id = ?2 AND revoked_at IS NULL ORDER BY created_at ASC, id ASC"
        };
        let rows = session
            .fetch_all_async(
                sql,
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(1024, 2 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_agent_token).collect()
    }

    async fn revoke_agent_token(
        &self,
        tenant_id: Id,
        vault_id: Id,
        token_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let params = [
            ts_p(now)?,
            id(tenant_id),
            id(vault_id),
            id(token_id),
            u64_p(expected_row_version)?,
        ];
        let affected = tx
            .execute_async(
                "UPDATE vault_agent_token SET revoked_at = ?1, row_version = row_version + 1 \
                 WHERE tenant_id = ?2 AND vault_id = ?3 AND id = ?4 AND revoked_at IS NULL AND row_version = ?5",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if affected == 0 {
            return Err(StoreError::Conflict);
        }
        if let Some(a) = audit {
            insert_audit_in_tx(&mut tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn verify_and_consume_agent_token(
        &self,
        req: &AgentTokenConsumeRequest,
    ) -> Result<AgentTokenConsumeResult, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let res =
            verify_and_consume_agent_token_batch_tx(&mut tx, std::slice::from_ref(req)).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(res)
    }

    async fn verify_and_consume_agent_token_batch(
        &self,
        reqs: &[AgentTokenConsumeRequest],
    ) -> Result<AgentTokenConsumeResult, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let consume_result = verify_and_consume_agent_token_batch_tx(&mut tx, reqs).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(consume_result)
    }

    async fn verify_agent_token_status(
        &self,
        tenant_id: Id,
        vault_id: Id,
        token_prefix: &str,
        presented_token_hash: &KeyBytes,
        now: Timestamp,
    ) -> Result<VaultAgentToken, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_read_tx().await.map_err(map_db_error)?;
        let probe = AgentTokenConsumeRequest {
            tenant_id,
            vault_id,
            secret_id: Id::nil(),
            token_prefix: token_prefix.to_owned(),
            presented_token_hash: KeyBytes::new(*presented_token_hash.expose()),
            capability: vaelguard_core::AgentCapability::UseSecret,
            field_name: None,
            command: None,
            now,
        };
        let token = verify_agent_token_row_tx(&mut tx, &probe).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(token)
    }

    async fn set_secret_icon(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
        icon_id: Option<&str>,
        new_metadata_cipher: &[u8],
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        if let Some(id_str) = icon_id {
            validate_icon_id(id_str)?;
        }
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        check_write_policy_guards_tx(&mut tx, tenant_id, vault_id).await?;
        let lookup = [id(tenant_id), id(vault_id), id(secret_id)];
        let existing = tx
            .fetch_first_async(
                "SELECT folder_id, item_kind, deleted_at, row_version FROM vault_secrets \
                 WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
                QueryOptions::new()
                    .bind_all(&lookup)
                    .limit(RowLimit::new(1, 512).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        if read_opt_ts(&existing, "deleted_at")?.is_some()
            || read_u64(&existing, "row_version")? != expected_row_version
        {
            return Err(StoreError::Conflict);
        }
        let folder_id = crate::params::read_opt_id(&existing, "folder_id")?;
        let secret_kind =
            VaultSecretKind::parse(&existing.read::<String>("item_kind").map_err(map_db_error)?)?;
        let params = [
            opt_text(icon_id),
            bytes(new_metadata_cipher),
            ts_p(now)?,
            id(tenant_id),
            id(vault_id),
            id(secret_id),
            u64_p(expected_row_version)?,
        ];
        let affected = tx
            .execute_async(
                "UPDATE vault_secrets \
                 SET icon_id = ?1, metadata_cipher = ?2, updated_at = ?3, row_version = row_version + 1 \
                 WHERE tenant_id = ?4 AND vault_id = ?5 AND id = ?6 AND deleted_at IS NULL AND row_version = ?7",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if affected == 0 {
            return Err(StoreError::Conflict);
        }
        let sync_seq = bump_sync_seq(&mut tx, tenant_id, vault_id, now).await?;
        insert_change_log(
            &mut tx,
            vault_id,
            sync_seq,
            tenant_id,
            folder_id,
            ChangeEntityKind::Item,
            secret_id,
            Some(secret_kind),
            ChangeOp::Upsert,
            now,
        )
        .await?;
        if let Some(a) = audit {
            insert_audit_in_tx(&mut tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn set_folder_icon(
        &self,
        tenant_id: Id,
        vault_id: Id,
        folder_id: Id,
        icon_id: Option<&str>,
        new_label_cipher: &[u8],
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        if let Some(id_str) = icon_id {
            validate_icon_id(id_str)?;
        }
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        check_write_policy_guards_tx(&mut tx, tenant_id, vault_id).await?;
        let lookup = [id(tenant_id), id(vault_id), id(folder_id)];
        let existing = tx
            .fetch_first_async(
                "SELECT deleted_at, row_version FROM vault_folder WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
                QueryOptions::new()
                    .bind_all(&lookup)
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
        let params = [
            opt_text(icon_id),
            bytes(new_label_cipher),
            ts_p(now)?,
            id(tenant_id),
            id(vault_id),
            id(folder_id),
            u64_p(expected_row_version)?,
        ];
        let affected = tx
            .execute_async(
                "UPDATE vault_folder \
                 SET icon_id = ?1, label_cipher = ?2, updated_at = ?3, row_version = row_version + 1 \
                 WHERE tenant_id = ?4 AND vault_id = ?5 AND id = ?6 AND deleted_at IS NULL AND row_version = ?7",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if affected == 0 {
            return Err(StoreError::Conflict);
        }
        let sync_seq = bump_sync_seq(&mut tx, tenant_id, vault_id, now).await?;
        insert_change_log(
            &mut tx,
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
            insert_audit_in_tx(&mut tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn set_secret_status(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
        disabled: bool,
        expires_at: Option<Timestamp>,
        new_metadata_cipher: &[u8],
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        check_write_policy_guards_tx(&mut tx, tenant_id, vault_id).await?;
        let lookup = [id(tenant_id), id(vault_id), id(secret_id)];
        let existing = tx
            .fetch_first_async(
                "SELECT folder_id, item_kind, deleted_at, row_version FROM vault_secrets \
                 WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
                QueryOptions::new()
                    .bind_all(&lookup)
                    .limit(RowLimit::new(1, 512).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        if read_opt_ts(&existing, "deleted_at")?.is_some()
            || read_u64(&existing, "row_version")? != expected_row_version
        {
            return Err(StoreError::Conflict);
        }
        let folder_id = crate::params::read_opt_id(&existing, "folder_id")?;
        let secret_kind =
            VaultSecretKind::parse(&existing.read::<String>("item_kind").map_err(map_db_error)?)?;
        let params = [
            bool_p(disabled),
            opt_ts_p(expires_at)?,
            bytes(new_metadata_cipher),
            ts_p(now)?,
            id(tenant_id),
            id(vault_id),
            id(secret_id),
            u64_p(expected_row_version)?,
        ];
        let affected = tx
            .execute_async(
                "UPDATE vault_secrets \
                 SET disabled = ?1, expires_at = ?2, metadata_cipher = ?3, updated_at = ?4, row_version = row_version + 1 \
                 WHERE tenant_id = ?5 AND vault_id = ?6 AND id = ?7 AND deleted_at IS NULL AND row_version = ?8",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if affected == 0 {
            return Err(StoreError::Conflict);
        }
        let sync_seq = bump_sync_seq(&mut tx, tenant_id, vault_id, now).await?;
        insert_change_log(
            &mut tx,
            vault_id,
            sync_seq,
            tenant_id,
            folder_id,
            ChangeEntityKind::Item,
            secret_id,
            Some(secret_kind),
            ChangeOp::Upsert,
            now,
        )
        .await?;
        if let Some(a) = audit {
            insert_audit_in_tx(&mut tx, a).await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn upsert_local_factor_hint(
        &self,
        hint: &VaultLocalFactorHint,
    ) -> Result<(), StoreError> {
        hint.validate()?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let now = time::OffsetDateTime::now_utc();
        let params = [
            id(hint.slot_id),
            i64_p(i64::from(hint.factor_idx)),
            text(hint.factor_kind.as_str()),
            text(&hint.hint_json),
            ts_p(now)?,
        ];
        if tx.dialect().supports_on_conflict() {
            tx.execute_async(
                "INSERT INTO vault_local_factor_hint \
                 (slot_id, factor_idx, factor_kind, hint_json, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(slot_id, factor_idx) DO UPDATE SET \
                  factor_kind = excluded.factor_kind, \
                  hint_json = excluded.hint_json, \
                  updated_at = excluded.updated_at",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        } else {
            let exists = tx
                .fetch_first_async(
                    "SELECT 1 AS ok FROM vault_local_factor_hint WHERE slot_id = ?1 AND factor_idx = ?2",
                    QueryOptions::new()
                        .bind(id(hint.slot_id))
                        .bind(i64_p(i64::from(hint.factor_idx)))
                        .limit(RowLimit::new(1, 128).map_err(map_db_error)?),
                )
                .await
                .map_err(map_db_error)?
                .is_some();
            if exists {
                let upd = [
                    text(hint.factor_kind.as_str()),
                    text(&hint.hint_json),
                    ts_p(now)?,
                    id(hint.slot_id),
                    i64_p(i64::from(hint.factor_idx)),
                ];
                tx.execute_async(
                    "UPDATE vault_local_factor_hint SET factor_kind = ?1, hint_json = ?2, updated_at = ?3 \
                     WHERE slot_id = ?4 AND factor_idx = ?5",
                    QueryOptions::new().bind_all(&upd),
                )
                .await
                .map_err(map_db_error)?;
            } else {
                tx.execute_async(
                    "INSERT INTO vault_local_factor_hint \
                     (slot_id, factor_idx, factor_kind, hint_json, updated_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    QueryOptions::new().bind_all(&params),
                )
                .await
                .map_err(map_db_error)?;
            }
        }
        tx.commit_async().await.map_err(map_db_error)
    }

    async fn list_local_factor_hints(
        &self,
        slot_id: Id,
    ) -> Result<Vec<VaultLocalFactorHint>, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [id(slot_id)];
        let rows = session
            .fetch_all_async(
                "SELECT * FROM vault_local_factor_hint WHERE slot_id = ?1 ORDER BY factor_idx ASC",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(8, 32_768).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_local_factor_hint).collect()
    }

    async fn update_folder_and_cascade_paths(
        &self,
        req: UpdateFolderCascadeRequest,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let sync_seq = update_folder_and_cascade_paths_tx(&mut tx, req).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn update_secret_metadata(
        &self,
        req: UpdateSecretMetadataRequest,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let sync_seq = update_secret_metadata_tx(&mut tx, req).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(sync_seq)
    }

    async fn commit_import_bundle(
        &self,
        req: ImportBundleRequest,
    ) -> Result<ImportBundleResult, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let res = commit_import_bundle_tx(&mut tx, req).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(res)
    }

    async fn list_secret_key_meta(
        &self,
        tenant_id: Id,
        vault_id: Id,
    ) -> Result<Vec<(Id, KeyUsage, Option<CoreKeyKind>)>, StoreError> {
        let mut session = self.acquire_session().await?;
        let params = [id(tenant_id), id(vault_id)];
        let rows = session
            .fetch_all_async(
                "SELECT item_id, key_usage, key_kind FROM vault_key_meta WHERE tenant_id = ?1 AND vault_id = ?2",
                QueryOptions::new()
                    .bind_all(&params)
                    .limit(RowLimit::new(8192, 4 * 1024 * 1024).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let item_id = read_id(row, "item_id")?;
            let usage_str: String = row.read("key_usage").map_err(map_db_error)?;
            let key_usage = KeyUsage::parse(&usage_str)?;
            let kind_raw: Option<String> = row.read("key_kind").map_err(map_db_error)?;
            let key_kind = kind_raw.as_deref().map(CoreKeyKind::parse).transpose()?;
            out.push((item_id, key_usage, key_kind));
        }
        Ok(out)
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
    tx: &mut DialectTx<'_>,
    tenant_id: Id,
    scope_kind: PolicyScopeKind,
    scope_id: Id,
) -> Result<Option<VaultEncryptionPolicy>, StoreError> {
    let params = [id(tenant_id), text(scope_kind.as_str()), id(scope_id)];
    let row = tx
        .fetch_first_async(
            "SELECT * FROM vault_encryption_policy WHERE tenant_id = ?1 AND scope_kind = ?2 AND scope_id = ?3",
            QueryOptions::new()
                .bind_all(&params)
                .limit(RowLimit::new(1, 4096).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?;
    row.as_ref().map(row_to_policy).transpose()
}

async fn verify_escrow_slot_present(
    tx: &mut DialectTx<'_>,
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
             WHERE tenant_id = ?1 AND id = ?2 AND principal_kind = 'org_escrow' \
               AND principal_id = tenant_id AND status = 'active' \
               AND (expires_at IS NULL OR expires_at > ?3)",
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
    tx: &mut DialectTx<'_>,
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
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        QueryOptions::new().bind_all(&slot_params),
    )
    .await
    .map_err(map_db_error)?;
    Ok(())
}

async fn compute_folder_subtree_depth(
    tx: &mut DialectTx<'_>,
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
                    "SELECT id FROM vault_folder WHERE tenant_id = ?1 AND vault_id = ?2 AND parent_id = ?3",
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
    tx: &mut DialectTx<'_>,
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
    tx: &mut DialectTx<'_>,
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
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)",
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

#[allow(clippy::too_many_lines)]
async fn rotate_vault_dek_tx(
    tx: &mut DialectTx<'_>,
    req: RotateVaultDekRequest,
) -> Result<u64, StoreError> {
    validate_rotated_slots(&req)?;
    let lookup = [id(req.tenant_id), id(req.vault_id)];
    let row = tx
        .fetch_first_async(
            "SELECT owner_kind, encryption_mode, current_dek_epoch, row_version \
             FROM vault WHERE tenant_id = ?1 AND id = ?2 AND deleted_at IS NULL",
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
    let sync_seq = match tx.dialect() {
        SqlDialect::Sqlite | SqlDialect::Postgres | SqlDialect::LibSql | SqlDialect::D1 => {
            let ret = tx
                .fetch_first_async(
                    "UPDATE vault SET current_dek_id = ?1, current_dek_epoch = ?2, rekey_required = 0, \
                     sync_seq = sync_seq + 1, updated_at = ?3, row_version = row_version + 1 \
                     WHERE tenant_id = ?4 AND id = ?5 AND deleted_at IS NULL AND row_version = ?6 RETURNING sync_seq",
                    QueryOptions::new()
                        .bind_all(&upd_vault)
                        .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
                )
                .await
                .map_err(map_db_error)?
                .ok_or(StoreError::Conflict)?;
            read_u64(&ret, "sync_seq")?
        }
        SqlDialect::Mssql => {
            let ret = tx
                .fetch_first_async(
                    "UPDATE vault SET current_dek_id = ?1, current_dek_epoch = ?2, rekey_required = 0, \
                     sync_seq = sync_seq + 1, updated_at = ?3, row_version = row_version + 1 \
                     OUTPUT INSERTED.sync_seq \
                     WHERE tenant_id = ?4 AND id = ?5 AND deleted_at IS NULL AND row_version = ?6",
                    QueryOptions::new()
                        .bind_all(&upd_vault)
                        .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
                )
                .await
                .map_err(map_db_error)?
                .ok_or(StoreError::Conflict)?;
            read_u64(&ret, "sync_seq")?
        }
        SqlDialect::MySql | SqlDialect::MariaDb => {
            let affected = tx
                .execute_async(
                    "UPDATE vault SET current_dek_id = ?1, current_dek_epoch = ?2, rekey_required = 0, \
                     sync_seq = sync_seq + 1, updated_at = ?3, row_version = row_version + 1 \
                     WHERE tenant_id = ?4 AND id = ?5 AND deleted_at IS NULL AND row_version = ?6",
                    QueryOptions::new().bind_all(&upd_vault),
                )
                .await
                .map_err(map_db_error)?;
            if affected == 0 {
                return Err(StoreError::Conflict);
            }
            let sel = [id(req.tenant_id), id(req.vault_id)];
            let ret = tx
                .fetch_first_async(
                    "SELECT sync_seq FROM vault WHERE tenant_id = ?1 AND id = ?2",
                    QueryOptions::new()
                        .bind_all(&sel)
                        .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
                )
                .await
                .map_err(map_db_error)?
                .ok_or(StoreError::Conflict)?;
            read_u64(&ret, "sync_seq")?
        }
    };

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
        "UPDATE vault_key_slot SET status = 'rotated', updated_at = ?1, row_version = row_version + 1 \
         WHERE tenant_id = ?2 AND vault_id = ?3 AND slot_layer = 'vault_dek' AND dek_epoch < ?4 AND status = 'active'",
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
    tx: &mut DialectTx<'_>,
    tenant_id: Id,
    vault_id: Id,
) -> Result<(), StoreError> {
    let v_params = [id(tenant_id), id(vault_id)];
    let v_row = tx
        .fetch_first_async(
            "SELECT owner_kind, encryption_mode, rekey_required FROM vault WHERE tenant_id = ?1 AND id = ?2 AND deleted_at IS NULL",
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
            "SELECT * FROM vault_encryption_policy WHERE tenant_id = ?1 AND scope_kind = 'tenant' AND scope_id = ?2",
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

async fn create_secret_tx(
    tx: &mut DialectTx<'_>,
    req: CreateSecretRequest,
) -> Result<u64, StoreError> {
    if req.version.secret_id != req.secret.id
        || req.version.secret_kind != req.secret.secret_kind
        || req.version.tenant_id != req.secret.tenant_id
        || req.version.vault_id != req.secret.vault_id
        || req.secret.current_version_id != Some(req.version.id)
        || req.secret.current_version_num != 1
        || req.version.version_num != 1
    {
        return Err(StoreError::Invalid);
    }
    check_write_policy_guards_tx(tx, req.secret.tenant_id, req.secret.vault_id).await?;
    if let Some(fid) = req.secret.folder_id {
        verify_folder_lineage(tx, req.secret.tenant_id, req.secret.vault_id, fid, None).await?;
    }

    if let Some(ref icon_id) = req.secret.icon_id {
        validate_icon_id(icon_id)?;
    }

    let secret_params = [
        id(req.secret.id),
        id(req.secret.tenant_id),
        id(req.secret.vault_id),
        opt_id(req.secret.folder_id),
        text(req.secret.secret_kind.as_str()),
        text(req.secret.path.as_str()),
        opt_text(req.secret.title.as_deref()),
        opt_text(req.secret.icon_id.as_deref()),
        bytes(&req.secret.metadata_cipher),
        opt_id(req.secret.current_version_id),
        u64_p(req.secret.current_version_num)?,
        i64_p(i64::from(req.secret.dek_epoch)),
        opt_u32_p(req.secret.outer_dek_epoch),
        bool_p(req.secret.disabled),
        opt_ts_p(req.secret.expires_at)?,
        opt_ts_p(req.secret.deleted_at)?,
        text(req.secret.created_by_kind.as_str()),
        opt_id(req.secret.created_by_id),
        text(req.secret.updated_by_kind.as_str()),
        opt_id(req.secret.updated_by_id),
        ts_p(req.secret.created_at)?,
        ts_p(req.secret.updated_at)?,
        u64_p(req.secret.row_version)?,
    ];
    tx.execute_async(
        "INSERT INTO vault_secrets \
         (id, tenant_id, vault_id, folder_id, item_kind, path, title, icon_id, metadata_cipher, current_version_id, \
          current_version_num, dek_epoch, outer_dek_epoch, disabled, expires_at, deleted_at, created_by_kind, \
          created_by_id, updated_by_kind, updated_by_id, created_at, updated_at, row_version) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23)",
        QueryOptions::new().bind_all(&secret_params),
    )
    .await
    .map_err(map_db_error)?;

    insert_version_tx(tx, &req.version).await?;
    write_aux_meta_tx(
        tx,
        req.secret.tenant_id,
        req.secret.vault_id,
        req.secret.secret_kind,
        req.secret.id,
        req.key_meta.as_ref(),
        req.cert_meta.as_ref(),
        &req.login_index,
        true,
    )
    .await?;

    let sync_seq = bump_sync_seq(
        tx,
        req.secret.tenant_id,
        req.secret.vault_id,
        req.secret.updated_at,
    )
    .await?;
    insert_change_log(
        tx,
        req.secret.vault_id,
        sync_seq,
        req.secret.tenant_id,
        req.secret.folder_id,
        ChangeEntityKind::Item,
        req.secret.id,
        Some(req.secret.secret_kind),
        ChangeOp::Upsert,
        req.secret.updated_at,
    )
    .await?;
    if let Some(a) = req.audit {
        insert_audit_in_tx(tx, a).await?;
    }
    Ok(sync_seq)
}

async fn upsert_passkey_index_tx(
    tx: &mut DialectTx<'_>,
    index: &VaultPasskeyIndex,
) -> Result<(), StoreError> {
    let params = [
        id(index.secret_id),
        id(index.tenant_id),
        id(index.vault_id),
        i64_p(i64::from(index.dek_epoch)),
        bytes(&index.rp_id_hmac),
        bytes(&index.cred_id_hmac),
    ];
    if tx.dialect().supports_on_conflict() {
        let affected = tx
            .execute_async(
                "INSERT INTO vault_passkey_index \
                 (item_id, tenant_id, vault_id, item_kind, dek_epoch, rp_id_hmac, cred_id_hmac) \
                 VALUES (?1, ?2, ?3, 'passkey', ?4, ?5, ?6) \
                 ON CONFLICT(tenant_id, vault_id, item_id, cred_id_hmac) DO UPDATE SET \
                  dek_epoch = excluded.dek_epoch, \
                  rp_id_hmac = excluded.rp_id_hmac \
                 WHERE vault_passkey_index.tenant_id = excluded.tenant_id \
                   AND vault_passkey_index.vault_id = excluded.vault_id",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::Conflict);
        }
    } else {
        let exists = tx
            .fetch_first_async(
                "SELECT 1 AS ok FROM vault_passkey_index \
                 WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3 AND cred_id_hmac = ?4",
                QueryOptions::new()
                    .bind(id(index.tenant_id))
                    .bind(id(index.vault_id))
                    .bind(id(index.secret_id))
                    .bind(bytes(&index.cred_id_hmac))
                    .limit(RowLimit::new(1, 128).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .is_some();
        if exists {
            let upd = [
                i64_p(i64::from(index.dek_epoch)),
                bytes(&index.rp_id_hmac),
                id(index.tenant_id),
                id(index.vault_id),
                id(index.secret_id),
                bytes(&index.cred_id_hmac),
            ];
            tx.execute_async(
                "UPDATE vault_passkey_index SET dek_epoch = ?1, rp_id_hmac = ?2 \
                 WHERE tenant_id = ?3 AND vault_id = ?4 AND item_id = ?5 AND cred_id_hmac = ?6",
                QueryOptions::new().bind_all(&upd),
            )
            .await
            .map_err(map_db_error)?;
        } else {
            tx.execute_async(
                "INSERT INTO vault_passkey_index \
                 (item_id, tenant_id, vault_id, item_kind, dek_epoch, rp_id_hmac, cred_id_hmac) \
                 VALUES (?1, ?2, ?3, 'passkey', ?4, ?5, ?6)",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        }
    }
    let prune_params = [
        id(index.tenant_id),
        id(index.vault_id),
        id(index.secret_id),
        i64_p(i64::from(index.dek_epoch)),
    ];
    tx.execute_async(
        "DELETE FROM vault_passkey_index \
         WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3 AND dek_epoch < ?4",
        QueryOptions::new().bind_all(&prune_params),
    )
    .await
    .map_err(map_db_error)?;
    Ok(())
}

async fn ensure_key_secret_not_revoked_tx(
    tx: &mut DialectTx<'_>,
    tenant_id: Id,
    vault_id: Id,
    secret_id: Id,
) -> Result<(), StoreError> {
    let lookup = [id(tenant_id), id(vault_id), id(secret_id)];
    let km_row = tx
        .fetch_first_async(
            "SELECT revoked_at FROM vault_key_meta WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3",
            QueryOptions::new()
                .bind_all(&lookup)
                .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::Corrupt)?;
    if read_opt_ts(&km_row, "revoked_at")?.is_some() {
        return Err(StoreError::Revoked);
    }
    Ok(())
}

async fn put_secret_version_tx(
    tx: &mut DialectTx<'_>,
    req: PutSecretVersionRequest,
) -> Result<u64, StoreError> {
    check_write_policy_guards_tx(tx, req.tenant_id, req.vault_id).await?;
    let lookup = [id(req.tenant_id), id(req.vault_id), id(req.secret_id)];
    let existing = tx
        .fetch_first_async(
            "SELECT item_kind, current_version_num, deleted_at, row_version FROM vault_secrets \
             WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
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
    let secret_kind = VaultSecretKind::parse(&kind_str)?;

    if secret_kind == VaultSecretKind::Key {
        ensure_key_secret_not_revoked_tx(tx, req.tenant_id, req.vault_id, req.secret_id).await?;
    }

    if row_ver != req.expected_row_version
        || Some(req.new_version.version_num) != cur_ver.checked_add(1)
        || req.new_version.secret_id != req.secret_id
        || req.new_version.secret_kind != secret_kind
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
        id(req.secret_id),
        u64_p(req.expected_row_version)?,
    ];
    let affected = tx
        .execute_async(
            "UPDATE vault_secrets SET \
             folder_id = ?1, path = ?2, title = ?3, metadata_cipher = ?4, current_version_id = ?5, \
             current_version_num = ?6, dek_epoch = ?7, outer_dek_epoch = ?8, updated_by_kind = ?9, \
             updated_by_id = ?10, updated_at = ?11, row_version = row_version + 1 \
             WHERE tenant_id = ?12 AND vault_id = ?13 AND id = ?14 AND deleted_at IS NULL AND row_version = ?15",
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
        secret_kind,
        req.secret_id,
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
        req.secret_id,
        Some(secret_kind),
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
    tx: &mut DialectTx<'_>,
    ver: &VaultSecretVersion,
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
        id(ver.secret_id),
        text(ver.secret_kind.as_str()),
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
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        QueryOptions::new().bind_all(&ver_params),
    )
    .await
    .map_err(map_db_error)?;
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn upsert_key_meta_tx(tx: &mut DialectTx<'_>, km: &VaultKeyMeta) -> Result<(), StoreError> {
    if km.visibility != KeyVisibility::Private {
        let vis_params = [
            id(km.tenant_id),
            id(km.vault_id),
            id(km.secret_id),
            id(km.secret_id),
        ];
        let blocking = tx
            .fetch_first_async(
                "SELECT 1 FROM vault_secret_links \
                 WHERE tenant_id = ?1 AND vault_id = ?2 \
                   AND ((source_id = ?3 AND link_kind = 'passphrase') \
                     OR (target_id = ?4 AND link_kind IN ('cert_key', 'login_ssh_key')))",
                QueryOptions::new()
                    .bind_all(&vis_params)
                    .limit(RowLimit::new(1, 64).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        if blocking.is_some() {
            return Err(StoreError::Conflict);
        }
    }
    if km.key_usage != KeyUsage::Ssh {
        let ssh_params = [id(km.tenant_id), id(km.vault_id), id(km.secret_id)];
        let blocking = tx
            .fetch_first_async(
                "SELECT 1 FROM vault_secret_links \
                 WHERE tenant_id = ?1 AND vault_id = ?2 AND target_id = ?3 AND link_kind = 'login_ssh_key'",
                QueryOptions::new()
                    .bind_all(&ssh_params)
                    .limit(RowLimit::new(1, 64).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        if blocking.is_some() {
            return Err(StoreError::Conflict);
        }
    }
    let params = [
        id(km.secret_id),
        id(km.tenant_id),
        id(km.vault_id),
        text(km.key_usage.as_str()),
        opt_text(km.key_kind.map(CoreKeyKind::as_str)),
        text(km.visibility.as_str()),
        text(&km.algorithm),
        text(&km.fingerprint),
        opt_bytes(km.public_blob.as_deref()),
        opt_text(km.comment.as_deref()),
        opt_ts_p(km.revoked_at)?,
        ts_p(km.updated_at)?,
        u64_p(km.row_version)?,
    ];
    if tx.dialect().supports_on_conflict() {
        let affected = tx
            .execute_async(
                "INSERT INTO vault_key_meta \
                 (item_id, tenant_id, vault_id, item_kind, key_usage, key_kind, visibility, algorithm, fingerprint, public_blob, comment, revoked_at, updated_at, row_version) \
                 VALUES (?1, ?2, ?3, 'key', ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) \
                 ON CONFLICT(item_id) DO UPDATE SET \
                  key_usage = excluded.key_usage, key_kind = excluded.key_kind, visibility = excluded.visibility, algorithm = excluded.algorithm, \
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
    } else {
        let existing = tx
            .fetch_first_async(
                "SELECT tenant_id, vault_id FROM vault_key_meta WHERE item_id = ?1",
                QueryOptions::new()
                    .bind(id(km.secret_id))
                    .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        if let Some(row) = existing {
            if read_id(&row, "tenant_id")? != km.tenant_id
                || read_id(&row, "vault_id")? != km.vault_id
            {
                return Err(StoreError::Conflict);
            }
            let upd = [
                text(km.key_usage.as_str()),
                opt_text(km.key_kind.map(CoreKeyKind::as_str)),
                text(km.visibility.as_str()),
                text(&km.algorithm),
                text(&km.fingerprint),
                opt_bytes(km.public_blob.as_deref()),
                opt_text(km.comment.as_deref()),
                ts_p(km.updated_at)?,
                id(km.secret_id),
                id(km.tenant_id),
                id(km.vault_id),
            ];
            let affected = tx
                .execute_async(
                    "UPDATE vault_key_meta SET \
                      key_usage = ?1, key_kind = ?2, visibility = ?3, algorithm = ?4, fingerprint = ?5, \
                      public_blob = ?6, comment = ?7, updated_at = ?8, row_version = row_version + 1 \
                     WHERE item_id = ?9 AND tenant_id = ?10 AND vault_id = ?11",
                    QueryOptions::new().bind_all(&upd),
                )
                .await
                .map_err(map_db_error)?;
            if affected != 1 {
                return Err(StoreError::Conflict);
            }
        } else {
            tx.execute_async(
                "INSERT INTO vault_key_meta \
                 (item_id, tenant_id, vault_id, item_kind, key_usage, key_kind, visibility, algorithm, fingerprint, public_blob, comment, revoked_at, updated_at, row_version) \
                 VALUES (?1, ?2, ?3, 'key', ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        }
    }
    Ok(())
}

async fn upsert_cert_meta_tx(tx: &mut DialectTx<'_>, cm: &VaultCertMeta) -> Result<(), StoreError> {
    let params = [
        id(cm.secret_id),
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
    if tx.dialect().supports_on_conflict() {
        let affected = tx
            .execute_async(
                "INSERT INTO vault_cert_meta \
                 (item_id, tenant_id, vault_id, item_kind, encoding, fingerprint, subject, issuer, serial, not_before, not_after, updated_at) \
                 VALUES (?1, ?2, ?3, 'certificate', ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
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
    } else {
        let existing = tx
            .fetch_first_async(
                "SELECT tenant_id, vault_id FROM vault_cert_meta WHERE item_id = ?1",
                QueryOptions::new()
                    .bind(id(cm.secret_id))
                    .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        if let Some(row) = existing {
            if read_id(&row, "tenant_id")? != cm.tenant_id
                || read_id(&row, "vault_id")? != cm.vault_id
            {
                return Err(StoreError::Conflict);
            }
            let upd = [
                text(cm.encoding.as_str()),
                text(&cm.fingerprint),
                text(&cm.subject),
                text(&cm.issuer),
                text(&cm.serial),
                ts_p(cm.not_before)?,
                ts_p(cm.not_after)?,
                ts_p(cm.updated_at)?,
                id(cm.secret_id),
                id(cm.tenant_id),
                id(cm.vault_id),
            ];
            tx.execute_async(
                "UPDATE vault_cert_meta SET \
                  encoding = ?1, fingerprint = ?2, subject = ?3, issuer = ?4, serial = ?5, \
                  not_before = ?6, not_after = ?7, updated_at = ?8 \
                 WHERE item_id = ?9 AND tenant_id = ?10 AND vault_id = ?11",
                QueryOptions::new().bind_all(&upd),
            )
            .await
            .map_err(map_db_error)?;
        } else {
            tx.execute_async(
                "INSERT INTO vault_cert_meta \
                 (item_id, tenant_id, vault_id, item_kind, encoding, fingerprint, subject, issuer, serial, not_before, not_after, updated_at) \
                 VALUES (?1, ?2, ?3, 'certificate', ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn write_aux_meta_tx(
    tx: &mut DialectTx<'_>,
    tenant_id: Id,
    vault_id: Id,
    secret_kind: VaultSecretKind,
    secret_id: Id,
    key_meta: Option<&VaultKeyMeta>,
    cert_meta: Option<&VaultCertMeta>,
    login_index: &[VaultLoginIndex],
    is_create: bool,
) -> Result<(), StoreError> {
    if (is_create && secret_kind == VaultSecretKind::Key && key_meta.is_none())
        || (is_create && secret_kind == VaultSecretKind::Certificate && cert_meta.is_none())
        || (secret_kind != VaultSecretKind::Key && key_meta.is_some())
        || (secret_kind != VaultSecretKind::Certificate && cert_meta.is_some())
        || (secret_kind != VaultSecretKind::Login && !login_index.is_empty())
    {
        return Err(StoreError::Invalid);
    }
    if let Some(km) = key_meta {
        if km.tenant_id != tenant_id || km.vault_id != vault_id || km.secret_id != secret_id {
            return Err(StoreError::Invalid);
        }
        upsert_key_meta_tx(tx, km).await?;
    }
    if let Some(cm) = cert_meta {
        if cm.tenant_id != tenant_id || cm.vault_id != vault_id || cm.secret_id != secret_id {
            return Err(StoreError::Invalid);
        }
        upsert_cert_meta_tx(tx, cm).await?;
    }
    if secret_kind == VaultSecretKind::Login {
        if !is_create {
            let del_params = [id(tenant_id), id(vault_id), id(secret_id)];
            tx.execute_async(
                "DELETE FROM vault_login_index WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3",
                QueryOptions::new().bind_all(&del_params),
            )
            .await
            .map_err(map_db_error)?;
        }
        for idx in login_index {
            if idx.tenant_id != tenant_id || idx.vault_id != vault_id || idx.secret_id != secret_id
            {
                return Err(StoreError::Invalid);
            }
            let params = [
                id(idx.tenant_id),
                id(idx.vault_id),
                id(idx.secret_id),
                i64_p(i64::from(idx.dek_epoch)),
                text(idx.match_kind.as_str()),
                bytes(&idx.origin_hmac),
            ];
            if tx.dialect().supports_on_conflict() {
                tx.execute_async(
                    "INSERT INTO vault_login_index (tenant_id, vault_id, item_id, item_kind, dek_epoch, match_kind, origin_hmac) \
                     VALUES (?1, ?2, ?3, 'login', ?4, ?5, ?6) ON CONFLICT DO NOTHING",
                    QueryOptions::new().bind_all(&params),
                )
                .await
                .map_err(map_db_error)?;
            } else {
                let exists = tx
                    .fetch_first_async(
                        "SELECT 1 AS ok FROM vault_login_index \
                         WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3 AND dek_epoch = ?4 AND match_kind = ?5 AND origin_hmac = ?6",
                        QueryOptions::new()
                            .bind_all(&params)
                            .limit(RowLimit::new(1, 128).map_err(map_db_error)?),
                    )
                    .await
                    .map_err(map_db_error)?
                    .is_some();
                if !exists {
                    tx.execute_async(
                        "INSERT INTO vault_login_index (tenant_id, vault_id, item_id, item_kind, dek_epoch, match_kind, origin_hmac) \
                         VALUES (?1, ?2, ?3, 'login', ?4, ?5, ?6)",
                        QueryOptions::new().bind_all(&params),
                    )
                    .await
                    .map_err(map_db_error)?;
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn set_secret_trash_state<P: VaultSessionProvider>(
    store: &DbapiVaultStore<P>,
    tenant_id: Id,
    vault_id: Id,
    secret_id: Id,
    expected_row_version: u64,
    now: Timestamp,
    to_trash: bool,
    audit: Option<VaultAuditInput>,
) -> Result<u64, StoreError> {
    let mut session = store.acquire_session().await?;
    let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
    let lookup = [id(tenant_id), id(vault_id), id(secret_id)];
    let row = tx
        .fetch_first_async(
            "SELECT folder_id, item_kind, deleted_at, row_version FROM vault_secrets WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
            QueryOptions::new()
                .bind_all(&lookup)
                .limit(RowLimit::new(1, 512).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;

    let folder_id = crate::params::read_opt_id(&row, "folder_id")?;
    let kind_str: String = row.read("item_kind").map_err(map_db_error)?;
    let secret_kind = VaultSecretKind::parse(&kind_str)?;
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
        id(secret_id),
        u64_p(expected_row_version)?,
    ];
    let affected = tx
        .execute_async(
            "UPDATE vault_secrets SET deleted_at = ?1, updated_at = ?2 \
             WHERE tenant_id = ?3 AND vault_id = ?4 AND id = ?5 AND row_version = ?6",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?;
    if affected == 0 {
        return Err(StoreError::Conflict);
    }

    let sync_seq = bump_sync_seq(&mut tx, tenant_id, vault_id, now).await?;
    insert_change_log(
        &mut tx,
        vault_id,
        sync_seq,
        tenant_id,
        folder_id,
        ChangeEntityKind::Item,
        secret_id,
        Some(secret_kind),
        if to_trash {
            ChangeOp::Trash
        } else {
            ChangeOp::Restore
        },
        now,
    )
    .await?;
    if let Some(a) = audit {
        insert_audit_in_tx(&mut tx, a).await?;
    }
    tx.commit_async().await.map_err(map_db_error)?;
    Ok(sync_seq)
}

async fn purge_secret_tx(
    tx: &mut DialectTx<'_>,
    tenant_id: Id,
    vault_id: Id,
    secret_id: Id,
    expected_row_version: u64,
    now: Timestamp,
    audit: Option<VaultAuditInput>,
) -> Result<u64, StoreError> {
    let lookup = [id(tenant_id), id(vault_id), id(secret_id)];
    let secret_row = tx
        .fetch_first_async(
            "SELECT folder_id, item_kind, row_version FROM vault_secrets WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
            QueryOptions::new()
                .bind_all(&lookup)
                .limit(RowLimit::new(1, 512).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;

    if read_u64(&secret_row, "row_version")? != expected_row_version {
        return Err(StoreError::Conflict);
    }
    let folder_id = crate::params::read_opt_id(&secret_row, "folder_id")?;
    let kind_str: String = secret_row.read("item_kind").map_err(map_db_error)?;
    let secret_kind = VaultSecretKind::parse(&kind_str)?;

    // Block purge if any link or agent policy references this secret.
    let link_params = [id(tenant_id), id(secret_id), id(secret_id)];
    let link_count = count_rows(
        tx,
        "SELECT count(*) AS cnt FROM vault_secret_links WHERE tenant_id = ?1 AND (source_id = ?2 OR target_id = ?3)",
        &link_params,
    )
    .await?;
    if link_count > 0 {
        return Err(StoreError::Conflict);
    }
    let policy_count = count_rows(
        tx,
        "SELECT count(*) AS cnt FROM vault_agent_policy WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3 AND item_id IS NOT NULL",
        &lookup,
    )
    .await?;
    if policy_count > 0 {
        return Err(StoreError::Conflict);
    }

    for sql in [
        "DELETE FROM vault_grant WHERE tenant_id = ?1 AND vault_id = ?2 AND scope_kind = 'item' AND item_id = ?3",
        "DELETE FROM vault_secret_tags WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3",
        "DELETE FROM vault_secret_files WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3",
        "DELETE FROM vault_passkey_index WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3",
        "DELETE FROM vault_login_index WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3",
        "DELETE FROM vault_key_meta WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3",
        "DELETE FROM vault_cert_meta WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3",
        "DELETE FROM vault_secret_versions WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3",
    ] {
        tx.execute_async(sql, QueryOptions::new().bind_all(&lookup))
            .await
            .map_err(map_db_error)?;
    }

    let del_secret_params = [
        id(tenant_id),
        id(vault_id),
        id(secret_id),
        u64_p(expected_row_version)?,
    ];
    let deleted = tx
        .execute_async(
            "DELETE FROM vault_secrets WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3 AND row_version = ?4",
            QueryOptions::new().bind_all(&del_secret_params),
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
        secret_id,
        Some(secret_kind),
        ChangeOp::Delete,
        now,
    )
    .await?;
    if let Some(a) = audit {
        insert_audit_in_tx(tx, a).await?;
    }
    Ok(sync_seq)
}

async fn create_secret_link_tx(
    tx: &mut DialectTx<'_>,
    link: &VaultSecretLink,
) -> Result<u64, StoreError> {
    validate_link_targets_tx(tx, link).await?;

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
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        QueryOptions::new().bind_all(&params),
    )
    .await
    .map_err(map_db_error)?;

    let sync_seq = bump_sync_seq(tx, link.tenant_id, link.vault_id, link.created_at).await?;
    insert_change_log(
        tx,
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
    Ok(sync_seq)
}

#[allow(clippy::too_many_lines)]
async fn validate_link_targets_tx(
    tx: &mut DialectTx<'_>,
    link: &VaultSecretLink,
) -> Result<(), StoreError> {
    if link.source_id == link.target_id {
        return Err(StoreError::Invalid);
    }

    match link.link_kind {
        SecretLinkKind::CertKey => {
            if link.source_kind != VaultSecretKind::Certificate
                || link.target_kind != VaultSecretKind::Key
            {
                return Err(StoreError::Invalid);
            }
        }
        SecretLinkKind::LoginSshKey => {
            if link.source_kind != VaultSecretKind::Login
                || link.target_kind != VaultSecretKind::Key
            {
                return Err(StoreError::Invalid);
            }
        }
        SecretLinkKind::Passphrase => {
            if !matches!(
                link.source_kind,
                VaultSecretKind::Key | VaultSecretKind::Certificate
            ) || link.target_kind != VaultSecretKind::Secret
            {
                return Err(StoreError::Invalid);
            }
        }
        SecretLinkKind::LoginPasskey => {
            if link.source_kind != VaultSecretKind::Login
                || link.target_kind != VaultSecretKind::Passkey
            {
                return Err(StoreError::Invalid);
            }
        }
        SecretLinkKind::RotatesWith => {}
    }

    let source_params = [id(link.tenant_id), id(link.vault_id), id(link.source_id)];
    let source_row = tx
        .fetch_first_async(
            "SELECT item_kind, disabled, deleted_at FROM vault_secrets WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
            QueryOptions::new()
                .bind_all(&source_params)
                .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    if VaultSecretKind::parse(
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
    let secret_row = tx
        .fetch_first_async(
            "SELECT item_kind, disabled, deleted_at FROM vault_secrets WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
            QueryOptions::new()
                .bind_all(&params)
                .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    if VaultSecretKind::parse(
        &secret_row
            .read::<String>("item_kind")
            .map_err(map_db_error)?,
    )? != link.target_kind
    {
        return Err(StoreError::Invalid);
    }
    if read_bool(&secret_row, "disabled")? || read_opt_ts(&secret_row, "deleted_at")?.is_some() {
        return Err(StoreError::Conflict);
    }

    if link.link_kind == SecretLinkKind::Passphrase && link.source_kind == VaultSecretKind::Key {
        let key_row = tx
            .fetch_first_async(
                "SELECT visibility, revoked_at FROM vault_key_meta WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3",
                QueryOptions::new()
                    .bind_all(&source_params)
                    .limit(RowLimit::new(1, 512).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        let visibility =
            KeyVisibility::parse(&key_row.read::<String>("visibility").map_err(map_db_error)?)?;
        if read_opt_ts(&key_row, "revoked_at")?.is_some() {
            return Err(StoreError::Revoked);
        }
        if visibility != KeyVisibility::Private {
            return Err(StoreError::Refused);
        }
    }

    if !matches!(
        link.link_kind,
        SecretLinkKind::CertKey | SecretLinkKind::LoginSshKey
    ) {
        return Ok(());
    }

    let key_row = tx
        .fetch_first_async(
            "SELECT key_usage, visibility, revoked_at FROM vault_key_meta WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3",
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
    if link.link_kind == SecretLinkKind::LoginSshKey && usage != KeyUsage::Ssh {
        return Err(StoreError::Refused);
    }
    Ok(())
}

async fn set_secret_tags_tx(
    tx: &mut DialectTx<'_>,
    tenant_id: Id,
    vault_id: Id,
    secret_id: Id,
    tags: &[VaultSecretTag],
    now: Timestamp,
) -> Result<u64, StoreError> {
    if tags.len() > 32 {
        return Err(StoreError::Invalid);
    }
    let mut seen_keys = std::collections::BTreeSet::new();
    for tag in tags {
        if tag.tenant_id != tenant_id || tag.vault_id != vault_id || tag.secret_id != secret_id {
            return Err(StoreError::Invalid);
        }
        tag.validate()?;
        if !seen_keys.insert(tag.tag_key.as_str()) {
            return Err(StoreError::Invalid);
        }
    }
    check_write_policy_guards_tx(tx, tenant_id, vault_id).await?;

    let lookup = [id(tenant_id), id(vault_id), id(secret_id)];
    let secret_row = tx
        .fetch_first_async(
            "SELECT folder_id, deleted_at FROM vault_secrets WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
            QueryOptions::new()
                .bind_all(&lookup)
                .limit(RowLimit::new(1, 512).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    if read_opt_ts(&secret_row, "deleted_at")?.is_some() {
        return Err(StoreError::Conflict);
    }
    let folder_id = crate::params::read_opt_id(&secret_row, "folder_id")?;

    tx.execute_async(
        "DELETE FROM vault_secret_tags WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3",
        QueryOptions::new().bind_all(&lookup),
    )
    .await
    .map_err(map_db_error)?;

    for tag in tags {
        let params = [
            id(tag.tenant_id),
            id(tag.vault_id),
            id(tag.secret_id),
            text(&tag.tag_key),
            bool_p(tag.tag_value.is_some()),
            text(tag.tag_value.as_deref().unwrap_or("")),
            ts_p(tag.created_at)?,
        ];
        tx.execute_async(
            "INSERT INTO vault_secret_tags \
             (tenant_id, vault_id, item_id, tag_key, has_value, tag_value, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?;
    }

    let sync_seq = bump_sync_seq(tx, tenant_id, vault_id, now).await?;
    insert_change_log(
        tx,
        vault_id,
        sync_seq,
        tenant_id,
        folder_id,
        ChangeEntityKind::Tag,
        secret_id,
        None,
        ChangeOp::Upsert,
        now,
    )
    .await?;
    Ok(sync_seq)
}

async fn put_attachment_tx(
    tx: &mut DialectTx<'_>,
    attachment: &VaultAttachment,
    audit: Option<VaultAuditInput>,
) -> Result<u64, StoreError> {
    let m = &attachment.meta;
    if m.plaintext_size > 16_777_216
        || m.meta_cipher.len() < 73
        || !(73..=16_779_400).contains(&attachment.ciphertext.len())
    {
        return Err(StoreError::Invalid);
    }
    check_write_policy_guards_tx(tx, m.tenant_id, m.vault_id).await?;

    let secret_lookup = [id(m.tenant_id), id(m.vault_id), id(m.secret_id)];
    let secret_row = tx
        .fetch_first_async(
            "SELECT folder_id, deleted_at FROM vault_secrets WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
            QueryOptions::new()
                .bind_all(&secret_lookup)
                .limit(RowLimit::new(1, 512).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    if read_opt_ts(&secret_row, "deleted_at")?.is_some() {
        return Err(StoreError::Conflict);
    }
    let folder_id = crate::params::read_opt_id(&secret_row, "folder_id")?;

    let params = [
        id(m.id),
        id(m.tenant_id),
        id(m.vault_id),
        id(m.secret_id),
        id(m.dek_id),
        i64_p(i64::from(m.dek_epoch)),
        opt_id(m.outer_dek_id),
        opt_u32_p(m.outer_dek_epoch),
        bytes(&m.meta_cipher),
        bytes(&attachment.ciphertext),
        u64_p(m.plaintext_size)?,
        text(m.created_by_kind.as_str()),
        opt_id(m.created_by_id),
        ts_p(m.created_at)?,
    ];
    tx.execute_async(
        "INSERT INTO vault_secret_files \
         (id, tenant_id, vault_id, item_id, dek_id, dek_epoch, outer_dek_id, outer_dek_epoch, \
          meta_cipher, ciphertext, plaintext_size, created_by_kind, created_by_id, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        QueryOptions::new().bind_all(&params),
    )
    .await
    .map_err(map_db_error)?;

    let sync_seq = bump_sync_seq(tx, m.tenant_id, m.vault_id, m.created_at).await?;
    insert_change_log(
        tx,
        m.vault_id,
        sync_seq,
        m.tenant_id,
        folder_id,
        ChangeEntityKind::Attachment,
        m.id,
        None,
        ChangeOp::Upsert,
        m.created_at,
    )
    .await?;
    if let Some(a) = audit {
        insert_audit_in_tx(tx, a).await?;
    }
    Ok(sync_seq)
}

#[allow(clippy::too_many_lines)]
async fn upsert_agent_policy_tx(
    tx: &mut DialectTx<'_>,
    policy: &VaultAgentPolicy,
    audit: Option<VaultAuditInput>,
) -> Result<u64, StoreError> {
    validate_agent_policy(policy)?;
    let fields_json = encode_agent_allowed_fields(&policy.allowed_fields)?;
    let cmds_json = encode_agent_allowed_commands(&policy.allowed_commands)?;

    let params = [
        id(policy.id),
        id(policy.tenant_id),
        id(policy.vault_id),
        text(&policy.name),
        opt_text(policy.description.as_deref()),
        text(policy.effect.as_str()),
        opt_id(policy.folder_id),
        bool_p(policy.include_subfolders),
        opt_id(policy.secret_id),
        opt_text(policy.path_pattern.as_deref()),
        opt_text(policy.tag_key.as_deref()),
        opt_text(policy.tag_value.as_deref()),
        text(&fields_json),
        bool_p(policy.can_use),
        bool_p(policy.can_read_meta),
        bool_p(policy.can_reveal),
        bool_p(policy.can_write),
        text(&cmds_json),
        i64_p(i64::from(policy.priority)),
        bool_p(policy.disabled),
        ts_p(policy.created_at)?,
        ts_p(policy.updated_at)?,
        opt_ts_p(policy.revoked_at)?,
        u64_p(policy.row_version)?,
    ];
    let affected = if tx.dialect().supports_on_conflict() {
        tx.execute_async(
            "INSERT INTO vault_agent_policy \
             (id, tenant_id, vault_id, name, description, effect, folder_id, include_subfolders, item_id, \
              path_pattern, tag_key, tag_value, allowed_fields, can_use, can_read_meta, can_reveal, \
              can_write, allowed_commands, priority, disabled, created_at, updated_at, revoked_at, row_version) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24) \
             ON CONFLICT(id) DO UPDATE SET \
              name = excluded.name, \
              description = excluded.description, \
              include_subfolders = excluded.include_subfolders, \
              path_pattern = excluded.path_pattern, \
              tag_key = excluded.tag_key, \
              tag_value = excluded.tag_value, \
              allowed_fields = excluded.allowed_fields, \
              can_use = excluded.can_use, \
              can_read_meta = excluded.can_read_meta, \
              can_reveal = excluded.can_reveal, \
              can_write = excluded.can_write, \
              allowed_commands = excluded.allowed_commands, \
              priority = excluded.priority, \
              disabled = excluded.disabled, \
              updated_at = excluded.updated_at, \
              row_version = vault_agent_policy.row_version + 1 \
             WHERE vault_agent_policy.tenant_id = excluded.tenant_id \
               AND vault_agent_policy.vault_id = excluded.vault_id \
               AND vault_agent_policy.effect = excluded.effect \
               AND vault_agent_policy.folder_id IS NOT DISTINCT FROM excluded.folder_id \
               AND vault_agent_policy.item_id IS NOT DISTINCT FROM excluded.item_id \
               AND vault_agent_policy.revoked_at IS NULL",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?
    } else {
        let existing = tx
            .fetch_first_async(
                "SELECT tenant_id, vault_id, effect, folder_id, item_id, revoked_at FROM vault_agent_policy WHERE id = ?1",
                QueryOptions::new()
                    .bind(id(policy.id))
                    .limit(RowLimit::new(1, 512).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?;
        if let Some(row) = existing {
            let row_effect: String = row.read("effect").map_err(map_db_error)?;
            if read_id(&row, "tenant_id")? != policy.tenant_id
                || read_id(&row, "vault_id")? != policy.vault_id
                || row_effect != policy.effect.as_str()
                || read_opt_id(&row, "folder_id")? != policy.folder_id
                || read_opt_id(&row, "item_id")? != policy.secret_id
                || read_opt_ts(&row, "revoked_at")?.is_some()
            {
                return Err(StoreError::Conflict);
            }
            let upd = [
                text(&policy.name),
                opt_text(policy.description.as_deref()),
                bool_p(policy.include_subfolders),
                opt_text(policy.path_pattern.as_deref()),
                opt_text(policy.tag_key.as_deref()),
                opt_text(policy.tag_value.as_deref()),
                text(&fields_json),
                bool_p(policy.can_use),
                bool_p(policy.can_read_meta),
                bool_p(policy.can_reveal),
                bool_p(policy.can_write),
                text(&cmds_json),
                i64_p(i64::from(policy.priority)),
                bool_p(policy.disabled),
                ts_p(policy.updated_at)?,
                id(policy.id),
                id(policy.tenant_id),
                id(policy.vault_id),
            ];
            tx.execute_async(
                "UPDATE vault_agent_policy SET \
                  name = ?1, description = ?2, include_subfolders = ?3, path_pattern = ?4, \
                  tag_key = ?5, tag_value = ?6, allowed_fields = ?7, can_use = ?8, can_read_meta = ?9, \
                  can_reveal = ?10, can_write = ?11, allowed_commands = ?12, priority = ?13, disabled = ?14, \
                  updated_at = ?15, row_version = row_version + 1 \
                 WHERE id = ?16 AND tenant_id = ?17 AND vault_id = ?18 AND revoked_at IS NULL",
                QueryOptions::new().bind_all(&upd),
            )
            .await
            .map_err(map_db_error)?
        } else {
            tx.execute_async(
                "INSERT INTO vault_agent_policy \
                 (id, tenant_id, vault_id, name, description, effect, folder_id, include_subfolders, item_id, \
                  path_pattern, tag_key, tag_value, allowed_fields, can_use, can_read_meta, can_reveal, \
                  can_write, allowed_commands, priority, disabled, created_at, updated_at, revoked_at, row_version) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24)",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(map_db_error)?
        }
    };
    if affected == 0 {
        return Err(StoreError::Conflict);
    }

    let sync_seq = bump_sync_seq(tx, policy.tenant_id, policy.vault_id, policy.updated_at).await?;
    insert_change_log(
        tx,
        policy.vault_id,
        sync_seq,
        policy.tenant_id,
        policy.folder_id,
        ChangeEntityKind::AgentPolicy,
        policy.id,
        None,
        ChangeOp::Upsert,
        policy.updated_at,
    )
    .await?;
    if let Some(a) = audit {
        insert_audit_in_tx(tx, a).await?;
    }
    Ok(sync_seq)
}

async fn create_agent_token_tx(
    tx: &mut DialectTx<'_>,
    token: &VaultAgentToken,
    audit: Option<VaultAuditInput>,
) -> Result<(), StoreError> {
    validate_token_prefix(&token.token_prefix)?;
    if token.label.is_empty()
        || token.label.len() > 128
        || token.label.bytes().any(|b| b < 0x20 || b == 0x7F)
        || token.max_uses == Some(0)
        || token.used_count != 0
        || token.expires_at.is_some_and(|exp| exp <= token.created_at)
    {
        return Err(StoreError::Invalid);
    }
    let policy_json = encode_agent_policy_ids(&token.policy_ids)?;
    for &pid in &token.policy_ids {
        let p = [id(token.tenant_id), id(token.vault_id), id(pid)];
        let row = tx
            .fetch_first_async(
                "SELECT revoked_at FROM vault_agent_policy WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
                QueryOptions::new()
                    .bind_all(&p)
                    .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        if read_opt_ts(&row, "revoked_at")?.is_some() {
            return Err(StoreError::Revoked);
        }
    }

    let max_uses_p = match token.max_uses {
        Some(v) => u64_p(v)?,
        None => opt_u32_p(None),
    };
    let params = [
        id(token.id),
        id(token.tenant_id),
        id(token.vault_id),
        text(&token.label),
        text(&token.token_prefix),
        bytes(token.token_hash.expose()),
        text(&policy_json),
        opt_ts_p(token.expires_at)?,
        max_uses_p,
        u64_p(token.used_count)?,
        opt_ts_p(token.last_used_at)?,
        ts_p(token.created_at)?,
        opt_ts_p(token.revoked_at)?,
        u64_p(token.row_version)?,
    ];
    tx.execute_async(
        "INSERT INTO vault_agent_token \
         (id, tenant_id, vault_id, label, token_prefix, token_hash, policy_ids, \
          expires_at, max_uses, used_count, last_used_at, created_at, revoked_at, row_version) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        QueryOptions::new().bind_all(&params),
    )
    .await
    .map_err(map_db_error)?;
    if let Some(a) = audit {
        insert_audit_in_tx(tx, a).await?;
    }
    Ok(())
}

async fn load_active_secret_for_agent_tx(
    tx: &mut DialectTx<'_>,
    req: &AgentTokenConsumeRequest,
) -> Result<(Option<Id>, VaultPath), StoreError> {
    let secret_lookup = [id(req.tenant_id), id(req.vault_id), id(req.secret_id)];
    let row = tx
        .fetch_first_async(
            "SELECT folder_id, item_kind, path, disabled, expires_at, deleted_at \
             FROM vault_secrets WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
            QueryOptions::new()
                .bind_all(&secret_lookup)
                .limit(RowLimit::new(1, 2048).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::Denied)?;
    let disabled = read_bool(&row, "disabled")?;
    let deleted_at = read_opt_ts(&row, "deleted_at")?;
    let expires_at = read_opt_ts(&row, "expires_at")?;
    if disabled || deleted_at.is_some() || expires_at.is_some_and(|exp| exp <= req.now) {
        return Err(StoreError::Denied);
    }
    let kind_str: String = row.read("item_kind").map_err(map_db_error)?;
    if VaultSecretKind::parse(&kind_str)? == VaultSecretKind::Key {
        let key_row = tx
            .fetch_first_async(
                "SELECT revoked_at FROM vault_key_meta WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3",
                QueryOptions::new()
                    .bind_all(&secret_lookup)
                    .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::Denied)?;
        if read_opt_ts(&key_row, "revoked_at")?.is_some() {
            return Err(StoreError::Denied);
        }
    }
    let folder_id = crate::params::read_opt_id(&row, "folder_id")?;
    let path_str: String = row.read("path").map_err(map_db_error)?;
    let path = VaultPath::parse(&path_str).map_err(|_| StoreError::Corrupt)?;
    Ok((folder_id, path))
}

async fn load_secret_tags_tx(
    tx: &mut DialectTx<'_>,
    tenant_id: Id,
    vault_id: Id,
    secret_id: Id,
) -> Result<Vec<(String, String)>, StoreError> {
    let secret_lookup = [id(tenant_id), id(vault_id), id(secret_id)];
    let tag_rows = tx
        .fetch_all_async(
            "SELECT * FROM vault_secret_tags WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3",
            QueryOptions::new()
                .bind_all(&secret_lookup)
                .limit(RowLimit::new(64, 262_144).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?;
    let mut tags = Vec::with_capacity(tag_rows.len());
    for row in &tag_rows {
        let t = row_to_tag(row)?;
        tags.push((t.tag_key, t.tag_value.unwrap_or_default()));
    }
    Ok(tags)
}

async fn load_active_policies_tx(
    tx: &mut DialectTx<'_>,
    tenant_id: Id,
    vault_id: Id,
) -> Result<Vec<VaultAgentPolicy>, StoreError> {
    let vault_lookup = [id(tenant_id), id(vault_id)];
    let policy_rows = tx
        .fetch_all_async(
            "SELECT * FROM vault_agent_policy WHERE tenant_id = ?1 AND vault_id = ?2 AND revoked_at IS NULL",
            QueryOptions::new()
                .bind_all(&vault_lookup)
                .limit(RowLimit::new(1024, 4 * 1024 * 1024).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?;
    policy_rows.iter().map(row_to_agent_policy).collect()
}

async fn verify_agent_token_row_tx(
    tx: &mut DialectTx<'_>,
    first: &AgentTokenConsumeRequest,
) -> Result<VaultAgentToken, StoreError> {
    if validate_token_prefix(&first.token_prefix).is_err() {
        return Err(StoreError::Denied);
    }
    let tok_params = [text(&first.token_prefix)];
    let tok_row = tx
        .fetch_first_async(
            "SELECT * FROM vault_agent_token WHERE token_prefix = ?1",
            QueryOptions::new()
                .bind_all(&tok_params)
                .limit(RowLimit::new(1, 8192).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::Denied)?;

    // Verify full 256-bit SHA-256 token hash in constant time BEFORE decoding policy_ids or status checks.
    let stored_hash =
        KeyBytes::new(read_bytes32(&tok_row, "token_hash").map_err(|_| StoreError::Denied)?);
    if stored_hash != first.presented_token_hash {
        return Err(StoreError::Denied);
    }
    let token = row_to_agent_token(&tok_row)?;
    if token.tenant_id != first.tenant_id
        || token.vault_id != first.vault_id
        || token.revoked_at.is_some()
        || token.expires_at.is_some_and(|exp| exp <= first.now)
        || token.max_uses.is_some_and(|max| token.used_count >= max)
    {
        return Err(StoreError::Denied);
    }
    Ok(token)
}

async fn verify_and_consume_agent_token_batch_tx(
    tx: &mut DialectTx<'_>,
    reqs: &[AgentTokenConsumeRequest],
) -> Result<AgentTokenConsumeResult, StoreError> {
    let first = reqs.first().ok_or(StoreError::Invalid)?;
    for req in reqs.iter().skip(1) {
        if req.tenant_id != first.tenant_id
            || req.vault_id != first.vault_id
            || req.token_prefix != first.token_prefix
            || req.presented_token_hash != first.presented_token_hash
            || req.now != first.now
        {
            return Err(StoreError::Denied);
        }
    }
    let mut token = verify_agent_token_row_tx(tx, first).await?;
    let policies = load_active_policies_tx(tx, first.tenant_id, first.vault_id).await?;

    let mut last_decision: Option<AgentPolicyDecision> = None;
    for req in reqs {
        let (folder_id, secret_path) = load_active_secret_for_agent_tx(tx, req).await?;
        let folder_ancestors =
            collect_ordered_ancestor_folders(tx, req.tenant_id, req.vault_id, folder_id).await?;
        let tags = load_secret_tags_tx(tx, req.tenant_id, req.vault_id, req.secret_id).await?;

        let ctx = AgentPolicyEvalContext {
            tenant_id: req.tenant_id,
            vault_id: req.vault_id,
            secret_id: Some(req.secret_id),
            secret_path: Some(&secret_path),
            folder_ancestors: &folder_ancestors,
            tags: &tags,
            capability: req.capability,
            field_name: req.field_name.as_deref(),
            command: req.command.as_deref(),
        };
        let decision = evaluate_agent_policies(&token, &policies, &ctx);
        if decision.effect != GrantEffect::Allow {
            return Err(StoreError::Denied);
        }
        last_decision = Some(decision);
    }

    let decision = last_decision.ok_or(StoreError::Denied)?;

    let now_p = ts_p(first.now)?;
    let inc_params = [now_p.clone(), id(token.id), u64_p(token.used_count)?, now_p];
    let affected = tx
        .execute_async(
            "UPDATE vault_agent_token \
             SET used_count = used_count + 1, last_used_at = ?1, row_version = row_version + 1 \
             WHERE id = ?2 AND used_count = ?3 AND (max_uses IS NULL OR used_count < max_uses) \
               AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?4)",
            QueryOptions::new().bind_all(&inc_params),
        )
        .await
        .map_err(map_db_error)?;
    if affected == 0 {
        return Err(StoreError::Denied);
    }

    token.used_count = token.used_count.saturating_add(1);
    token.last_used_at = Some(first.now);
    token.row_version = token.row_version.saturating_add(1);

    for req in reqs {
        insert_audit_in_tx(
            tx,
            VaultAuditInput {
                id: Id::now_v7(),
                tenant_id: Some(req.tenant_id),
                vault_id: Some(req.vault_id),
                actor_kind: ActorKind::ServiceAccount,
                actor_id: None,
                token_id: Some(token.id),
                action: format!("agent.{}", req.capability.as_str()),
                subject_kind: Some("item".to_owned()),
                subject_id: Some(req.secret_id),
                outcome: AuditOutcome::Ok,
                ip: None,
                user_agent: None,
                detail_code: None,
                created_at: req.now,
            },
        )
        .await?;
    }

    Ok(AgentTokenConsumeResult { token, decision })
}

async fn collect_folder_subtree_ids_tx(
    tx: &mut DialectTx<'_>,
    tenant_id: Id,
    vault_id: Id,
    root_folder_id: Id,
) -> Result<std::collections::HashSet<Id>, StoreError> {
    let mut frontier = vec![root_folder_id];
    let mut visited = std::collections::HashSet::from([root_folder_id]);
    while !frontier.is_empty() {
        let mut next = Vec::new();
        for fid in frontier {
            let params = [id(tenant_id), id(vault_id), id(fid)];
            let rows = tx
                .fetch_all_async(
                    "SELECT id FROM vault_folder WHERE tenant_id = ?1 AND vault_id = ?2 AND parent_id = ?3",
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
                next.push(child_id);
            }
        }
        frontier = next;
    }
    Ok(visited)
}

#[allow(clippy::too_many_lines)]
async fn update_folder_and_cascade_paths_tx(
    tx: &mut DialectTx<'_>,
    req: UpdateFolderCascadeRequest,
) -> Result<u64, StoreError> {
    if req.new_label_cipher.len() < 73 {
        return Err(StoreError::Invalid);
    }
    if let Some(ref icon_id) = req.new_icon_id {
        validate_icon_id(icon_id)?;
    }
    check_write_policy_guards_tx(tx, req.tenant_id, req.vault_id).await?;

    let folder_lookup = [id(req.tenant_id), id(req.vault_id), id(req.folder_id)];
    let existing = tx
        .fetch_first_async(
            "SELECT deleted_at, row_version FROM vault_folder WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
            QueryOptions::new()
                .bind_all(&folder_lookup)
                .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    if read_opt_ts(&existing, "deleted_at")?.is_some()
        || read_u64(&existing, "row_version")? != req.expected_folder_row_version
    {
        return Err(StoreError::Conflict);
    }

    let ancestor_depth = if let Some(pid) = req.new_parent_id {
        verify_folder_lineage(tx, req.tenant_id, req.vault_id, pid, Some(req.folder_id)).await?
    } else {
        0
    };
    let subtree_depth =
        compute_folder_subtree_depth(tx, req.tenant_id, req.vault_id, req.folder_id).await?;
    if ancestor_depth + 1 + subtree_depth > crate::tx_helpers::MAX_FOLDER_DEPTH {
        return Err(StoreError::Conflict);
    }

    let subtree_folders =
        collect_folder_subtree_ids_tx(tx, req.tenant_id, req.vault_id, req.folder_id).await?;
    let vault_params = [id(req.tenant_id), id(req.vault_id)];
    let item_rows = tx
        .fetch_all_async(
            "SELECT id, folder_id, item_kind FROM vault_secrets WHERE tenant_id = ?1 AND vault_id = ?2 AND folder_id IS NOT NULL",
            QueryOptions::new()
                .bind_all(&vault_params)
                .limit(RowLimit::new(16_384, 4 * 1024 * 1024).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?;

    let mut expected_items: std::collections::HashMap<Id, (Id, VaultSecretKind)> =
        std::collections::HashMap::new();
    for row in &item_rows {
        let Some(fid) = read_opt_id(row, "folder_id")? else {
            continue;
        };
        if subtree_folders.contains(&fid) {
            let sid = read_id(row, "id")?;
            let kind_str: String = row.read("item_kind").map_err(map_db_error)?;
            let kind = VaultSecretKind::parse(&kind_str)?;
            expected_items.insert(sid, (fid, kind));
        }
    }

    let mut seen_ids = std::collections::HashSet::with_capacity(req.descendant_items.len());
    for item in &req.descendant_items {
        if item.new_metadata_cipher.len() < 73 {
            return Err(StoreError::Invalid);
        }
        if !seen_ids.insert(item.secret_id) {
            return Err(StoreError::Invalid);
        }
        if !expected_items.contains_key(&item.secret_id) {
            return Err(StoreError::Conflict);
        }
    }
    if seen_ids.len() != expected_items.len() {
        return Err(StoreError::Conflict);
    }

    let now_p = ts_p(req.now)?;
    let upd_folder = [
        opt_id(req.new_parent_id),
        opt_text(req.new_icon_id.as_deref()),
        bytes(&req.new_label_cipher),
        now_p.clone(),
        id(req.tenant_id),
        id(req.vault_id),
        id(req.folder_id),
        u64_p(req.expected_folder_row_version)?,
    ];
    let folder_updated = tx
        .execute_async(
            "UPDATE vault_folder \
             SET parent_id = ?1, icon_id = ?2, label_cipher = ?3, updated_at = ?4, row_version = row_version + 1 \
             WHERE tenant_id = ?5 AND vault_id = ?6 AND id = ?7 AND deleted_at IS NULL AND row_version = ?8",
            QueryOptions::new().bind_all(&upd_folder),
        )
        .await
        .map_err(map_db_error)?;
    if folder_updated == 0 {
        return Err(StoreError::Conflict);
    }

    let mut sync_seq = bump_sync_seq(tx, req.tenant_id, req.vault_id, req.now).await?;
    insert_change_log(
        tx,
        req.vault_id,
        sync_seq,
        req.tenant_id,
        Some(req.folder_id),
        ChangeEntityKind::Folder,
        req.folder_id,
        None,
        ChangeOp::Upsert,
        req.now,
    )
    .await?;

    if req.descendant_items.len() > 1 {
        let staging_nonce = Id::now_v7();
        for item in &req.descendant_items {
            let tmp_path = format!("__vg_cascade_tmp/{staging_nonce}/{}", item.secret_id);
            let tmp_params = [
                text(&tmp_path),
                id(req.tenant_id),
                id(req.vault_id),
                id(item.secret_id),
                u64_p(item.expected_row_version)?,
            ];
            let affected = tx
                .execute_async(
                    "UPDATE vault_secrets SET path = ?1 \
                     WHERE tenant_id = ?2 AND vault_id = ?3 AND id = ?4 AND row_version = ?5",
                    QueryOptions::new().bind_all(&tmp_params),
                )
                .await
                .map_err(map_db_error)?;
            if affected == 0 {
                return Err(StoreError::Conflict);
            }
        }
    }

    for CascadeItemPathUpdate {
        secret_id,
        new_path,
        new_metadata_cipher,
        expected_row_version,
    } in req.descendant_items
    {
        let (item_folder_id, item_kind) = expected_items
            .get(&secret_id)
            .copied()
            .ok_or(StoreError::Conflict)?;
        let upd_item = [
            text(new_path.as_str()),
            bytes(&new_metadata_cipher),
            now_p.clone(),
            id(req.tenant_id),
            id(req.vault_id),
            id(secret_id),
            u64_p(expected_row_version)?,
        ];
        let affected = tx
            .execute_async(
                "UPDATE vault_secrets \
                 SET path = ?1, metadata_cipher = ?2, updated_at = ?3, row_version = row_version + 1 \
                 WHERE tenant_id = ?4 AND vault_id = ?5 AND id = ?6 AND row_version = ?7",
                QueryOptions::new().bind_all(&upd_item),
            )
            .await
            .map_err(map_db_error)?;
        if affected == 0 {
            return Err(StoreError::Conflict);
        }
        sync_seq = bump_sync_seq(tx, req.tenant_id, req.vault_id, req.now).await?;
        insert_change_log(
            tx,
            req.vault_id,
            sync_seq,
            req.tenant_id,
            Some(item_folder_id),
            ChangeEntityKind::Item,
            secret_id,
            Some(item_kind),
            ChangeOp::Upsert,
            req.now,
        )
        .await?;
    }

    if let Some(a) = req.audit {
        insert_audit_in_tx(tx, a).await?;
    }
    Ok(sync_seq)
}

async fn update_secret_metadata_tx(
    tx: &mut DialectTx<'_>,
    req: UpdateSecretMetadataRequest,
) -> Result<u64, StoreError> {
    if req.new_metadata_cipher.len() < 73 {
        return Err(StoreError::Invalid);
    }
    check_write_policy_guards_tx(tx, req.tenant_id, req.vault_id).await?;
    let lookup = [id(req.tenant_id), id(req.vault_id), id(req.secret_id)];
    let existing = tx
        .fetch_first_async(
            "SELECT item_kind, deleted_at, row_version FROM vault_secrets \
             WHERE tenant_id = ?1 AND vault_id = ?2 AND id = ?3",
            QueryOptions::new()
                .bind_all(&lookup)
                .limit(RowLimit::new(1, 512).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;

    if read_opt_ts(&existing, "deleted_at")?.is_some()
        || read_u64(&existing, "row_version")? != req.expected_row_version
    {
        return Err(StoreError::Conflict);
    }
    let secret_kind =
        VaultSecretKind::parse(&existing.read::<String>("item_kind").map_err(map_db_error)?)?;

    if let Some(fid) = req.new_folder_id {
        verify_folder_lineage(tx, req.tenant_id, req.vault_id, fid, None).await?;
    }

    let upd_params = [
        opt_id(req.new_folder_id),
        text(req.new_path.as_str()),
        opt_text(req.new_title.as_deref()),
        bytes(&req.new_metadata_cipher),
        text(req.updated_by_kind.as_str()),
        opt_id(req.updated_by_id),
        ts_p(req.now)?,
        id(req.tenant_id),
        id(req.vault_id),
        id(req.secret_id),
        u64_p(req.expected_row_version)?,
    ];
    let affected = tx
        .execute_async(
            "UPDATE vault_secrets SET \
             folder_id = ?1, path = ?2, title = ?3, metadata_cipher = ?4, updated_by_kind = ?5, \
             updated_by_id = ?6, updated_at = ?7, row_version = row_version + 1 \
             WHERE tenant_id = ?8 AND vault_id = ?9 AND id = ?10 AND deleted_at IS NULL AND row_version = ?11",
            QueryOptions::new().bind_all(&upd_params),
        )
        .await
        .map_err(map_db_error)?;
    if affected == 0 {
        return Err(StoreError::Conflict);
    }

    let sync_seq = bump_sync_seq(tx, req.tenant_id, req.vault_id, req.now).await?;
    insert_change_log(
        tx,
        req.vault_id,
        sync_seq,
        req.tenant_id,
        req.new_folder_id,
        ChangeEntityKind::Item,
        req.secret_id,
        Some(secret_kind),
        ChangeOp::Upsert,
        req.now,
    )
    .await?;
    if let Some(a) = req.audit {
        insert_audit_in_tx(tx, a).await?;
    }
    Ok(sync_seq)
}

async fn commit_import_bundle_tx(
    tx: &mut DialectTx<'_>,
    req: ImportBundleRequest,
) -> Result<ImportBundleResult, StoreError> {
    if req.passphrase_action.is_none() && req.key.is_none() && req.certificate.is_none() {
        return Err(StoreError::Invalid);
    }

    if let Some(ref action) = req.passphrase_action {
        match action {
            ImportBundlePassphraseAction::CreateSecret(cs) => {
                if cs.secret.tenant_id != req.tenant_id
                    || cs.secret.vault_id != req.vault_id
                    || cs.secret.secret_kind != VaultSecretKind::Secret
                {
                    return Err(StoreError::Invalid);
                }
            }
            ImportBundlePassphraseAction::UpdateSecretVersion(put) => {
                if put.tenant_id != req.tenant_id
                    || put.vault_id != req.vault_id
                    || put.new_version.secret_kind != VaultSecretKind::Secret
                {
                    return Err(StoreError::Invalid);
                }
            }
        }
    }
    if let Some(ref key_req) = req.key
        && (key_req.secret.tenant_id != req.tenant_id
            || key_req.secret.vault_id != req.vault_id
            || key_req.secret.secret_kind != VaultSecretKind::Key)
    {
        return Err(StoreError::Invalid);
    }
    if let Some(ref cert_req) = req.certificate
        && (cert_req.secret.tenant_id != req.tenant_id
            || cert_req.secret.vault_id != req.vault_id
            || cert_req.secret.secret_kind != VaultSecretKind::Certificate)
    {
        return Err(StoreError::Invalid);
    }
    for link in &req.links {
        if link.tenant_id != req.tenant_id || link.vault_id != req.vault_id {
            return Err(StoreError::Invalid);
        }
    }

    let mut latest_sync_seq: Option<u64> = None;
    let mut passphrase_secret_id = None;
    if let Some(action) = req.passphrase_action {
        match action {
            ImportBundlePassphraseAction::CreateSecret(cs) => {
                passphrase_secret_id = Some(cs.secret.id);
                latest_sync_seq = Some(create_secret_tx(tx, cs).await?);
            }
            ImportBundlePassphraseAction::UpdateSecretVersion(put) => {
                passphrase_secret_id = Some(put.secret_id);
                latest_sync_seq = Some(put_secret_version_tx(tx, put).await?);
            }
        }
    }

    let mut key_secret_id = None;
    if let Some(key_req) = req.key {
        key_secret_id = Some(key_req.secret.id);
        latest_sync_seq = Some(create_secret_tx(tx, key_req).await?);
    }

    let mut certificate_secret_id = None;
    if let Some(cert_req) = req.certificate {
        certificate_secret_id = Some(cert_req.secret.id);
        latest_sync_seq = Some(create_secret_tx(tx, cert_req).await?);
    }

    for link in &req.links {
        latest_sync_seq = Some(create_secret_link_tx(tx, link).await?);
    }

    if let Some(a) = req.audit {
        insert_audit_in_tx(tx, a).await?;
    }

    let sync_seq = latest_sync_seq.ok_or(StoreError::Invalid)?;
    Ok(ImportBundleResult {
        sync_seq,
        passphrase_secret_id,
        key_secret_id,
        certificate_secret_id,
    })
}
