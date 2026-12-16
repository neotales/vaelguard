//! Scope, vault, key-epoch/slot, icon, sync-cursor, and local unlock-slot
//! lifecycle for [`DbapiVaultStore`] (Mark 2 `local_sqlite` vs `remote_server`).

use std::collections::{HashMap, HashSet};

use neotales_dbapi::query::prelude::{Delete, Select, Update, col};
use vaelguard_core::{
    ChangeEntityKind, ChangeOp, Id, KeyStatus, ROOT_UUID, ScopeStatus, StoreError, Timestamp,
    Vault, VaultAuditInput, VaultIcon, VaultKeyEpoch, VaultKeySlot, VaultLocalUnlockSlot,
    VaultScope, VaultSlug, VaultSyncCursor, validate_uuid_v7,
};

use super::{
    DbapiVaultStore, append_audit_opt, bump_and_log, cas_check, insert_row, load_scope_tx,
    load_vault_tx, opt_bytes_p, opt_id_p, opt_ts_param, row_limit, text_p, u64_param, values,
};
use crate::params::{
    bool_p, bytes, i64_p, id, map_db_error, opt_text, opt_ts_p, text, ts_p, u64_p,
};
use crate::provider::VaultSessionProvider;
use crate::rows::{
    row_to_icon, row_to_key_epoch, row_to_key_slot, row_to_local_unlock_slot, row_to_scope,
    row_to_sync_cursor, row_to_vault,
};
use crate::tx_helpers::lock_vault_meta;

fn scope_params(scope: &VaultScope) -> Result<Vec<neotales_dbapi::Parameter>, StoreError> {
    Ok(vec![
        id(scope.id),
        text(scope.flavor.as_str()),
        text(scope.status.as_str()),
        ts_p(scope.created_at)?,
        ts_p(scope.updated_at)?,
        u64_p(scope.row_version)?,
    ])
}

const SCOPE_COLS: [&str; 6] = [
    "id",
    "flavor",
    "status",
    "created_at",
    "updated_at",
    "row_version",
];

fn vault_params(vault: &Vault) -> Result<Vec<neotales_dbapi::Parameter>, StoreError> {
    Ok(vec![
        id(vault.id),
        id(vault.scope_id),
        text(vault.slug.as_str()),
        text(&vault.name),
        opt_text(vault.description.as_deref()),
        text(vault.vault_kind.as_str()),
        text(vault.encryption_mode.as_str()),
        id(vault.current_inner_key_id),
        opt_id_p(vault.current_outer_key_id),
        bool_p(vault.rekey_required),
        u64_p(vault.sync_seq)?,
        ts_p(vault.created_at)?,
        ts_p(vault.updated_at)?,
        opt_ts_p(vault.deleted_at)?,
        u64_p(vault.row_version)?,
    ])
}

const VAULT_COLS: [&str; 15] = [
    "id",
    "scope_id",
    "slug",
    "name",
    "description",
    "vault_kind",
    "encryption_mode",
    "current_inner_key_id",
    "current_outer_key_id",
    "rekey_required",
    "sync_seq",
    "created_at",
    "updated_at",
    "deleted_at",
    "row_version",
];

fn epoch_params(epoch: &VaultKeyEpoch) -> Result<Vec<neotales_dbapi::Parameter>, StoreError> {
    Ok(vec![
        id(epoch.vault_id),
        id(epoch.id),
        text(epoch.layer.as_str()),
        u64_p(epoch.epoch)?,
        ts_p(epoch.created_at)?,
        opt_ts_p(epoch.retired_at)?,
    ])
}

const EPOCH_COLS: [&str; 6] = [
    "vault_id",
    "id",
    "layer",
    "epoch",
    "created_at",
    "retired_at",
];

fn slot_params(slot: &VaultKeySlot) -> Result<Vec<neotales_dbapi::Parameter>, StoreError> {
    Ok(vec![
        id(slot.vault_id),
        id(slot.id),
        id(slot.key_id),
        text(slot.layer.as_str()),
        u64_p(slot.epoch)?,
        text(slot.principal_kind.as_str()),
        id(slot.principal_id),
        opt_id_p(slot.recipient_key_id),
        bytes(&slot.wrapped_key),
        text(slot.status.as_str()),
        opt_ts_p(slot.expires_at)?,
        ts_p(slot.created_at)?,
        ts_p(slot.updated_at)?,
        opt_ts_p(slot.revoked_at)?,
        u64_p(slot.row_version)?,
    ])
}

const SLOT_COLS: [&str; 15] = [
    "vault_id",
    "id",
    "key_id",
    "layer",
    "epoch",
    "principal_kind",
    "principal_id",
    "recipient_key_id",
    "wrapped_key",
    "status",
    "expires_at",
    "created_at",
    "updated_at",
    "revoked_at",
    "row_version",
];

impl<P: VaultSessionProvider> DbapiVaultStore<P> {
    pub(crate) async fn create_scope_impl(
        &self,
        scope: &VaultScope,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        if scope.id == ROOT_UUID || !validate_uuid_v7(scope.id) || scope.row_version != 0 {
            return Err(StoreError::Invalid);
        }
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        let existing =
            crate::tx_helpers::count_rows(&mut tx, Select::from_table("vault_scope")).await?;
        if existing > 0 {
            return Err(StoreError::Conflict);
        }
        insert_row(&mut tx, "vault_scope", &SCOPE_COLS, &scope_params(scope)?).await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    pub(crate) async fn get_scope_impl(&self, scope_id: Id) -> Result<VaultScope, StoreError> {
        let mut session = self.acquire_session().await?;
        let scope = load_scope_tx(&mut session, scope_id).await?;
        Ok(scope)
    }

    pub(crate) async fn list_scopes_impl(&self) -> Result<Vec<VaultScope>, StoreError> {
        let mut session = self.acquire_session().await?;
        let rows = session
            .fetch_all_query_async(
                &Select::from_table("vault_scope")
                    .select_all()
                    .order_asc("created_at")
                    .order_asc("id"),
                row_limit(16),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_scope).collect()
    }

    pub(crate) async fn update_scope_impl(
        &self,
        scope: &VaultScope,
        expected_row_version: u64,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        let existing = load_scope_tx(&mut tx, scope.id).await?;
        cas_check(existing.row_version, expected_row_version)?;
        let params = [
            text(scope.flavor.as_str()),
            text(scope.status.as_str()),
            ts_p(scope.updated_at)?,
            id(scope.id),
            u64_p(expected_row_version)?,
        ];
        let affected = tx
            .execute_query_async(
                &Update::table("vault_scope")
                    .set("flavor", params[0].value().clone())
                    .set("status", params[1].value().clone())
                    .set("updated_at", params[2].value().clone())
                    .set("row_version", col("row_version").plus(1_i64))
                    .where_eq("id", params[3].value().clone())
                    .where_eq("row_version", params[4].value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::PreconditionFailed);
        }
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn set_scope_status_impl(
        &self,
        scope_id: Id,
        status: ScopeStatus,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        let existing = load_scope_tx(&mut tx, scope_id).await?;
        cas_check(existing.row_version, expected_row_version)?;
        let params = [
            text(status.as_str()),
            ts_p(now)?,
            id(scope_id),
            u64_p(expected_row_version)?,
        ];
        let affected = tx
            .execute_query_async(
                &Update::table("vault_scope")
                    .set("status", params[0].value().clone())
                    .set("updated_at", params[1].value().clone())
                    .set("row_version", col("row_version").plus(1_i64))
                    .where_eq("id", params[2].value().clone())
                    .where_eq("row_version", params[3].value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::PreconditionFailed);
        }
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    pub(crate) async fn create_vault_impl(
        &self,
        vault: &Vault,
        initial_epochs: &[VaultKeyEpoch],
        initial_slots: &[VaultKeySlot],
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        self.ensure_remote()?;
        if vault.id == ROOT_UUID || vault.scope_id == ROOT_UUID {
            return Err(StoreError::Invalid);
        }
        for epoch in initial_epochs {
            if epoch.vault_id != vault.id || epoch.id == ROOT_UUID || epoch.epoch == 0 {
                return Err(StoreError::Invalid);
            }
        }
        for slot in initial_slots {
            if slot.vault_id != vault.id || slot.id == ROOT_UUID || slot.wrapped_key.len() < 62 {
                return Err(StoreError::Invalid);
            }
        }
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        load_scope_tx(&mut tx, vault.scope_id).await?;
        insert_row(&mut tx, "vault", &VAULT_COLS, &vault_params(vault)?).await?;
        for epoch in initial_epochs {
            insert_row(
                &mut tx,
                "vault_key_epoch",
                &EPOCH_COLS,
                &epoch_params(epoch)?,
            )
            .await?;
        }
        for slot in initial_slots {
            insert_row(&mut tx, "vault_key_slot", &SLOT_COLS, &slot_params(slot)?).await?;
        }
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    pub(crate) async fn get_vault_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
    ) -> Result<Vault, StoreError> {
        let mut session = self.acquire_session().await?;
        let vault = load_vault_tx(&mut session, scope_id, vault_id).await?;
        Ok(vault)
    }

    pub(crate) async fn get_vault_by_slug_impl(
        &self,
        scope_id: Id,
        slug: &VaultSlug,
    ) -> Result<Vault, StoreError> {
        let mut session = self.acquire_session().await?;
        let row = session
            .fetch_first_query_async(
                &Select::from_table("vault")
                    .select_all()
                    .where_eq("scope_id", id(scope_id).value().clone())
                    .where_eq("slug", text(slug.as_str()).value().clone())
                    .where_null("deleted_at"),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        let vault = row_to_vault(&row)?;
        Ok(vault)
    }

    pub(crate) async fn list_vaults_impl(&self, scope_id: Id) -> Result<Vec<Vault>, StoreError> {
        let mut session = self.acquire_session().await?;
        let rows = session
            .fetch_all_query_async(
                &Select::from_table("vault")
                    .select_all()
                    .where_eq("scope_id", id(scope_id).value().clone())
                    .where_null("deleted_at")
                    .order_asc("created_at")
                    .order_asc("id"),
                row_limit(4096),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_vault).collect()
    }

    pub(crate) async fn update_vault_impl(
        &self,
        vault: &Vault,
        expected_row_version: u64,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        let existing = load_vault_tx(&mut tx, vault.scope_id, vault.id).await?;
        cas_check(existing.row_version, expected_row_version)?;
        let params = vault_params(vault)?;
        let affected = tx
            .execute_query_async(
                &Update::table("vault")
                    .set("slug", params[2].value().clone())
                    .set("name", params[3].value().clone())
                    .set("description", params[4].value().clone())
                    .set("vault_kind", params[5].value().clone())
                    .set("encryption_mode", params[6].value().clone())
                    .set("current_inner_key_id", params[7].value().clone())
                    .set("current_outer_key_id", params[8].value().clone())
                    .set("rekey_required", params[9].value().clone())
                    .set("updated_at", params[12].value().clone())
                    .set("row_version", col("row_version").plus(1_i64))
                    .where_eq("scope_id", id(vault.scope_id).value().clone())
                    .where_eq("id", id(vault.id).value().clone())
                    .where_eq("row_version", u64_p(expected_row_version)?.value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::PreconditionFailed);
        }
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    #[allow(clippy::too_many_arguments)]
    async fn set_vault_deleted_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
        trash: bool,
    ) -> Result<u64, StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        let existing = load_vault_tx(&mut tx, scope_id, vault_id).await?;
        cas_check(existing.row_version, expected_row_version)?;
        if trash && existing.deleted_at.is_some() {
            return Err(StoreError::Conflict);
        }
        if !trash && existing.deleted_at.is_none() {
            return Err(StoreError::Conflict);
        }
        let deleted_param = opt_ts_param(if trash { Some(now) } else { None })?;
        let params = [
            deleted_param,
            ts_p(now)?,
            id(scope_id),
            id(vault_id),
            u64_p(expected_row_version)?,
        ];
        let mut update = Update::table("vault")
            .set("deleted_at", params[0].value().clone())
            .set("updated_at", params[1].value().clone())
            .set("sync_seq", col("sync_seq").plus(1_i64))
            .set("row_version", col("row_version").plus(1_i64))
            .where_eq("scope_id", params[2].value().clone())
            .where_eq("id", params[3].value().clone())
            .where_eq("row_version", params[4].value().clone());
        if trash {
            update = update.where_null("deleted_at");
        } else {
            update = update.where_expr(col("deleted_at").is_not_null());
        }
        let seq_row = match tx.dialect() {
            crate::dialect::SqlDialect::Sqlite
            | crate::dialect::SqlDialect::Postgres
            | crate::dialect::SqlDialect::LibSql
            | crate::dialect::SqlDialect::D1 => {
                let row = tx
                    .fetch_first_query_async(&update.returning("sync_seq"), row_limit(1))
                    .await
                    .map_err(map_db_error)?
                    .ok_or(StoreError::Conflict)?;
                crate::params::read_u64(&row, "sync_seq")?
            }
            _ => {
                let affected = tx
                    .execute_query_async(&update, None)
                    .await
                    .map_err(map_db_error)?;
                if affected != 1 {
                    return Err(StoreError::PreconditionFailed);
                }
                let row = tx
                    .fetch_first_query_async(
                        &Select::from_table("vault")
                            .select("sync_seq")
                            .where_eq("scope_id", id(scope_id).value().clone())
                            .where_eq("id", id(vault_id).value().clone()),
                        row_limit(1),
                    )
                    .await
                    .map_err(map_db_error)?
                    .ok_or(StoreError::NotFound)?;
                crate::params::read_u64(&row, "sync_seq")?
            }
        };
        append_change_log_op(&mut tx, scope_id, vault_id, seq_row, vault_id, now, trash).await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq_row)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn trash_vault_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        self.set_vault_deleted_impl(scope_id, vault_id, expected_row_version, now, audit, true)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn restore_vault_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        self.set_vault_deleted_impl(scope_id, vault_id, expected_row_version, now, audit, false)
            .await
    }

    pub(crate) async fn create_key_epoch_impl(
        &self,
        scope_id: Id,
        epoch: &VaultKeyEpoch,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        if epoch.id == ROOT_UUID || epoch.epoch == 0 {
            return Err(StoreError::Invalid);
        }
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        super::require_live_vault_tx(&mut tx, scope_id, epoch.vault_id).await?;
        insert_row(
            &mut tx,
            "vault_key_epoch",
            &EPOCH_COLS,
            &epoch_params(epoch)?,
        )
        .await?;
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            epoch.vault_id,
            epoch.created_at,
            None,
            ChangeEntityKind::KeySlot,
            epoch.id,
            ChangeOp::Upsert,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    pub(crate) async fn get_key_epoch_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        key_id: Id,
    ) -> Result<VaultKeyEpoch, StoreError> {
        let mut session = self.acquire_session().await?;
        load_vault_tx(&mut session, scope_id, vault_id).await?;
        let row = session
            .fetch_first_query_async(
                &Select::from_table("vault_key_epoch")
                    .select_all()
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("id", id(key_id).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        let epoch = row_to_key_epoch(&row)?;
        Ok(epoch)
    }

    pub(crate) async fn list_key_epochs_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        include_retired: bool,
    ) -> Result<Vec<VaultKeyEpoch>, StoreError> {
        let mut session = self.acquire_session().await?;
        load_vault_tx(&mut session, scope_id, vault_id).await?;
        let mut query = Select::from_table("vault_key_epoch")
            .select_all()
            .where_eq("vault_id", id(vault_id).value().clone())
            .order_asc("layer")
            .order_asc("epoch");
        if !include_retired {
            query = query.where_null("retired_at");
        }
        let rows = session
            .fetch_all_query_async(&query, row_limit(4096))
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_key_epoch).collect()
    }

    pub(crate) async fn retire_key_epoch_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        key_id: Id,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        let vault = super::require_live_vault_tx(&mut tx, scope_id, vault_id).await?;
        // Load and validate the epoch row before retiring anything.
        let epoch_row = tx
            .fetch_first_query_async(
                &Select::from_table("vault_key_epoch")
                    .select_all()
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("id", id(key_id).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        let epoch = row_to_key_epoch(&epoch_row)?;
        // `layer` is parsed by `row_to_key_epoch` (unknown values are
        // Corrupt); a current pointer can never be retired.
        if epoch.id == ROOT_UUID {
            return Err(StoreError::Invalid);
        }
        if key_id == vault.current_inner_key_id || vault.current_outer_key_id == Some(key_id) {
            return Err(StoreError::Conflict);
        }
        if epoch.retired_at.is_some() {
            return Err(StoreError::Conflict);
        }
        // Both inner and outer references must be gone from every sealed
        // table before the epoch may retire.
        for (table, column) in [
            ("vault_secret", "value_key_id"),
            ("vault_secret", "notes_key_id"),
            ("vault_secret", "value_outer_key_id"),
            ("vault_secret", "notes_outer_key_id"),
            ("vault_secret_version", "value_key_id"),
            ("vault_secret_version", "notes_key_id"),
            ("vault_secret_version", "value_outer_key_id"),
            ("vault_secret_version", "notes_outer_key_id"),
            ("vault_secret_field", "key_id"),
            ("vault_secret_field", "outer_key_id"),
            ("vault_secret_version_field", "key_id"),
            ("vault_secret_version_field", "outer_key_id"),
            ("vault_attachment_blob", "key_id"),
            ("vault_attachment_blob", "outer_key_id"),
            ("vault_cert", "key_id_dek"),
            ("vault_cert", "outer_key_id"),
            ("vault_key", "key_id_dek"),
            ("vault_key", "outer_key_id"),
        ] {
            let refs = crate::tx_helpers::count_rows(
                &mut tx,
                Select::from_table(table)
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq(column, id(key_id).value().clone()),
            )
            .await?;
            if refs > 0 {
                return Err(StoreError::Conflict);
            }
        }
        let params = [ts_p(now)?, id(vault_id), id(key_id)];
        let affected = tx
            .execute_query_async(
                &Update::table("vault_key_epoch")
                    .set("retired_at", params[0].value().clone())
                    .where_eq("vault_id", params[1].value().clone())
                    .where_eq("id", params[2].value().clone())
                    .where_null("retired_at"),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::Conflict);
        }
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            vault_id,
            now,
            None,
            ChangeEntityKind::KeySlot,
            key_id,
            ChangeOp::Upsert,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    pub(crate) async fn upsert_key_slot_impl(
        &self,
        scope_id: Id,
        slot: &VaultKeySlot,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        if slot.id == ROOT_UUID || slot.wrapped_key.len() < 62 {
            return Err(StoreError::Invalid);
        }
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        super::require_live_vault_tx(&mut tx, scope_id, slot.vault_id).await?;
        let existing = tx
            .fetch_first_query_async(
                &Select::from_table("vault_key_slot")
                    .select("id")
                    .where_eq("vault_id", id(slot.vault_id).value().clone())
                    .where_eq("id", id(slot.id).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?;
        let params = slot_params(slot)?;
        if existing.is_some() {
            let affected = tx
                .execute_query_async(
                    &Update::table("vault_key_slot")
                        .set("key_id", params[2].value().clone())
                        .set("layer", params[3].value().clone())
                        .set("epoch", params[4].value().clone())
                        .set("principal_kind", params[5].value().clone())
                        .set("principal_id", params[6].value().clone())
                        .set("recipient_key_id", params[7].value().clone())
                        .set("wrapped_key", params[8].value().clone())
                        .set("status", params[9].value().clone())
                        .set("expires_at", params[10].value().clone())
                        .set("updated_at", params[12].value().clone())
                        .set("revoked_at", params[13].value().clone())
                        .set("row_version", col("row_version").plus(1_i64))
                        .where_eq("vault_id", id(slot.vault_id).value().clone())
                        .where_eq("id", id(slot.id).value().clone()),
                    None,
                )
                .await
                .map_err(map_db_error)?;
            if affected != 1 {
                return Err(StoreError::Conflict);
            }
        } else {
            insert_row(&mut tx, "vault_key_slot", &SLOT_COLS, &params).await?;
        }
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            slot.vault_id,
            slot.updated_at,
            None,
            ChangeEntityKind::KeySlot,
            slot.id,
            ChangeOp::Upsert,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    pub(crate) async fn list_key_slots_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
    ) -> Result<Vec<VaultKeySlot>, StoreError> {
        let mut session = self.acquire_session().await?;
        load_vault_tx(&mut session, scope_id, vault_id).await?;
        let rows = session
            .fetch_all_query_async(
                &Select::from_table("vault_key_slot")
                    .select_all()
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .order_asc("created_at")
                    .order_asc("id"),
                row_limit(4096),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_key_slot).collect()
    }

    pub(crate) async fn get_key_slot_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        slot_id: Id,
    ) -> Result<VaultKeySlot, StoreError> {
        let mut session = self.acquire_session().await?;
        load_vault_tx(&mut session, scope_id, vault_id).await?;
        let row = session
            .fetch_first_query_async(
                &Select::from_table("vault_key_slot")
                    .select_all()
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("id", id(slot_id).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        let slot = row_to_key_slot(&row)?;
        Ok(slot)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn revoke_key_slot_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        slot_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        super::require_live_vault_tx(&mut tx, scope_id, vault_id).await?;
        let existing = tx
            .fetch_first_query_async(
                &Select::from_table("vault_key_slot")
                    .select_all()
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("id", id(slot_id).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        let slot = row_to_key_slot(&existing)?;
        cas_check(slot.row_version, expected_row_version)?;
        if slot.status == KeyStatus::Revoked {
            return Err(StoreError::Conflict);
        }
        let params = [
            ts_p(now)?,
            id(vault_id),
            id(slot_id),
            u64_p(expected_row_version)?,
        ];
        let affected = tx
            .execute_query_async(
                &Update::table("vault_key_slot")
                    .set("status", "revoked")
                    .set("revoked_at", params[0].value().clone())
                    .set("updated_at", params[0].value().clone())
                    .set("row_version", col("row_version").plus(1_i64))
                    .where_eq("vault_id", params[1].value().clone())
                    .where_eq("id", params[2].value().clone())
                    .where_eq("row_version", params[3].value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::PreconditionFailed);
        }
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            vault_id,
            now,
            None,
            ChangeEntityKind::KeySlot,
            slot_id,
            ChangeOp::Upsert,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    pub(crate) async fn list_server_kek_slots_impl(
        &self,
        scope_id: Id,
    ) -> Result<Vec<VaultKeySlot>, StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        let vault_rows = session
            .fetch_all_query_async(
                &Select::from_table("vault")
                    .select_all()
                    .where_eq("scope_id", id(scope_id).value().clone())
                    .where_null("deleted_at"),
                row_limit(4096),
            )
            .await
            .map_err(map_db_error)?;
        let vault_ids: std::collections::HashSet<Id> = vault_rows
            .iter()
            .map(row_to_vault)
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .map(|v| v.id)
            .collect();
        let rows = session
            .fetch_all_query_async(
                &Select::from_table("vault_key_slot")
                    .select_all()
                    .where_eq("principal_kind", "server_kek")
                    .where_ne("status", "revoked")
                    .order_asc("created_at")
                    .order_asc("id"),
                row_limit(16384),
            )
            .await
            .map_err(map_db_error)?;
        let mut out = Vec::new();
        for row in &rows {
            let slot = row_to_key_slot(row)?;
            if vault_ids.contains(&slot.vault_id) {
                out.push(slot);
            }
        }
        Ok(out)
    }

    pub(crate) async fn rewrap_server_kek_slots_impl(
        &self,
        scope_id: Id,
        updates: &[(Id, u64, Vec<u8>)],
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        let live = self.list_server_kek_slots_in_tx(&mut tx, scope_id).await?;
        // Map live slots by id: an update naming a duplicate or
        // out-of-scope slot can never masquerade as a complete rewrap.
        let mut live_by_id: HashMap<Id, &VaultKeySlot> = HashMap::new();
        for slot in &live {
            live_by_id.insert(slot.id, slot);
        }
        let mut seen: HashSet<Id> = HashSet::new();
        let now_p = ts_p(now)?;
        let mut count = 0u64;
        for (slot_id, expected, cipher) in updates {
            if cipher.len() < 62 {
                return Err(StoreError::Invalid);
            }
            if !seen.insert(*slot_id) {
                return Err(StoreError::Conflict);
            }
            let live_slot = live_by_id.get(slot_id).ok_or(StoreError::Conflict)?;
            if live_slot.row_version != *expected {
                return Err(StoreError::PreconditionFailed);
            }
            let params = [
                bytes(cipher),
                now_p.clone(),
                id(live_slot.vault_id),
                id(*slot_id),
                u64_p(*expected)?,
            ];
            let affected = tx
                .execute_query_async(
                    &Update::table("vault_key_slot")
                        .set("wrapped_key", params[0].value().clone())
                        .set("updated_at", params[1].value().clone())
                        .set("row_version", col("row_version").plus(1_i64))
                        .where_eq("vault_id", params[2].value().clone())
                        .where_eq("id", params[3].value().clone())
                        .where_eq("principal_kind", "server_kek")
                        .where_ne("status", "revoked")
                        .where_eq("row_version", params[4].value().clone()),
                    None,
                )
                .await
                .map_err(map_db_error)?;
            if affected != 1 {
                return Err(StoreError::PreconditionFailed);
            }
            count += 1;
        }
        if live.len() != updates.len() {
            return Err(StoreError::Conflict);
        }
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(count)
    }

    async fn list_server_kek_slots_in_tx(
        &self,
        tx: &mut crate::provider::DialectTx<'_>,
        scope_id: Id,
    ) -> Result<Vec<VaultKeySlot>, StoreError> {
        let vault_rows = tx
            .fetch_all_query_async(
                &Select::from_table("vault")
                    .select_all()
                    .where_eq("scope_id", id(scope_id).value().clone())
                    .where_null("deleted_at"),
                row_limit(4096),
            )
            .await
            .map_err(map_db_error)?;
        let vault_ids: std::collections::HashSet<Id> = vault_rows
            .iter()
            .map(row_to_vault)
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .map(|v| v.id)
            .collect();
        let rows = tx
            .fetch_all_query_async(
                &Select::from_table("vault_key_slot")
                    .select_all()
                    .where_eq("principal_kind", "server_kek")
                    .where_ne("status", "revoked"),
                row_limit(16384),
            )
            .await
            .map_err(map_db_error)?;
        let mut out = Vec::new();
        for row in &rows {
            let slot = row_to_key_slot(row)?;
            if vault_ids.contains(&slot.vault_id) {
                out.push(slot);
            }
        }
        Ok(out)
    }

    pub(crate) async fn upsert_icon_impl(
        &self,
        scope_id: Id,
        icon: &VaultIcon,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        icon.validate()?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        super::require_live_vault_tx(&mut tx, scope_id, icon.vault_id).await?;
        let existing = tx
            .fetch_first_query_async(
                &Select::from_table("vault_icon")
                    .select("id")
                    .where_eq("vault_id", id(icon.vault_id).value().clone())
                    .where_eq("id", text(&icon.id).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?;
        let params = icon_params(icon);
        if existing.is_some() {
            tx.execute_query_async(
                &Update::table("vault_icon")
                    .set("kind", params[0].value().clone())
                    .set("png_bytes", params[1].value().clone())
                    .set("width", params[2].value().clone())
                    .set("height", params[3].value().clone())
                    .set("sha256", params[4].value().clone())
                    .where_eq("vault_id", id(icon.vault_id).value().clone())
                    .where_eq("id", text(&icon.id).value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        } else {
            const ICON_COLS: [&str; 8] = [
                "vault_id",
                "id",
                "kind",
                "png_bytes",
                "width",
                "height",
                "sha256",
                "created_at",
            ];
            let mut all = vec![id(icon.vault_id), text(&icon.id)];
            all.extend(params);
            all.push(ts_p(icon.created_at)?);
            insert_row(&mut tx, "vault_icon", &ICON_COLS, &all).await?;
        }
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            icon.vault_id,
            icon.created_at,
            None,
            ChangeEntityKind::Icon,
            // Entity id for icons is a UUIDv7 string; built-in slugs hash to a
            // stable non-zero id via icon_entity_id below.
            icon_entity_id(&icon.id),
            ChangeOp::Upsert,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    pub(crate) async fn get_icon_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        icon_id: &str,
    ) -> Result<VaultIcon, StoreError> {
        let mut session = self.acquire_session().await?;
        load_vault_tx(&mut session, scope_id, vault_id).await?;
        let row = session
            .fetch_first_query_async(
                &Select::from_table("vault_icon")
                    .select_all()
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("id", text(icon_id).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        let icon = row_to_icon(&row)?;
        Ok(icon)
    }

    pub(crate) async fn list_icons_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
    ) -> Result<Vec<VaultIcon>, StoreError> {
        let mut session = self.acquire_session().await?;
        load_vault_tx(&mut session, scope_id, vault_id).await?;
        let rows = session
            .fetch_all_query_async(
                &Select::from_table("vault_icon")
                    .select_all()
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .order_asc("created_at")
                    .order_asc("id"),
                row_limit(4096),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_icon).collect()
    }

    pub(crate) async fn delete_icon_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        icon_id: &str,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        super::require_live_vault_tx(&mut tx, scope_id, vault_id).await?;
        for table in ["vault_group", "vault_secret"] {
            let row = tx
                .fetch_first_query_async(
                    &Select::from_table(table)
                        .select("icon_id")
                        .where_eq("vault_id", id(vault_id).value().clone())
                        .where_eq("icon_id", text(icon_id).value().clone()),
                    row_limit(1),
                )
                .await
                .map_err(map_db_error)?;
            if row.is_some() {
                return Err(StoreError::Conflict);
            }
        }
        let affected = tx
            .execute_query_async(
                &Delete::from("vault_icon")
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("id", text(icon_id).value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::NotFound);
        }
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            vault_id,
            now,
            None,
            ChangeEntityKind::Icon,
            icon_entity_id(icon_id),
            ChangeOp::Delete,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    pub(crate) async fn upsert_sync_cursor_impl(
        &self,
        cursor: &VaultSyncCursor,
    ) -> Result<(), StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        load_vault_tx(&mut tx, cursor.scope_id, cursor.vault_id).await?;
        let params = [
            id(cursor.scope_id),
            id(cursor.vault_id),
            id(cursor.device_id),
            u64_p(cursor.last_sync_seq)?,
            ts_p(cursor.last_synced_at)?,
        ];
        let existing = tx
            .fetch_first_query_async(
                &Select::from_table("vault_sync_cursor")
                    .select("scope_id")
                    .where_eq("scope_id", id(cursor.scope_id).value().clone())
                    .where_eq("vault_id", id(cursor.vault_id).value().clone())
                    .where_eq("device_id", id(cursor.device_id).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?;
        if existing.is_some() {
            tx.execute_query_async(
                &Update::table("vault_sync_cursor")
                    .set("last_sync_seq", params[3].value().clone())
                    .set("last_synced_at", params[4].value().clone())
                    .where_eq("scope_id", params[0].value().clone())
                    .where_eq("vault_id", params[1].value().clone())
                    .where_eq("device_id", params[2].value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        } else {
            insert_row(
                &mut tx,
                "vault_sync_cursor",
                &[
                    "scope_id",
                    "vault_id",
                    "device_id",
                    "last_sync_seq",
                    "last_synced_at",
                ],
                &params,
            )
            .await?;
        }
        tx.commit_async().await.map_err(map_db_error)
    }

    pub(crate) async fn get_sync_cursor_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        device_id: Id,
    ) -> Result<Option<VaultSyncCursor>, StoreError> {
        let mut session = self.acquire_session().await?;
        let row = session
            .fetch_first_query_async(
                &Select::from_table("vault_sync_cursor")
                    .select_all()
                    .where_eq("scope_id", id(scope_id).value().clone())
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("device_id", id(device_id).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?;
        let cursor = row.map(|r| row_to_sync_cursor(&r)).transpose()?;
        Ok(cursor)
    }

    #[allow(clippy::items_after_statements)]
    pub(crate) async fn create_local_unlock_slot_impl(
        &self,
        slot: &VaultLocalUnlockSlot,
    ) -> Result<(), StoreError> {
        self.ensure_local()?;
        validate_local_slot(slot)?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        const COLS: [&str; 9] = [
            "id",
            "slot_label",
            "factor_manifest",
            "wrapped_local_mk",
            "status",
            "created_at",
            "updated_at",
            "revoked_at",
            "row_version",
        ];
        let params = vec![
            id(slot.id),
            text(&slot.slot_label),
            bytes(&slot.factor_manifest),
            opt_bytes_p(slot.wrapped_local_mk.as_deref()),
            text(slot.status.as_str()),
            ts_p(slot.created_at)?,
            ts_p(slot.updated_at)?,
            opt_ts_p(slot.revoked_at)?,
            u64_p(slot.row_version)?,
        ];
        insert_row(&mut tx, "vault_local_unlock_slot", &COLS, &params).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    pub(crate) async fn list_local_unlock_slots_impl(
        &self,
    ) -> Result<Vec<VaultLocalUnlockSlot>, StoreError> {
        self.ensure_local()?;
        let mut session = self.acquire_session().await?;
        let rows = session
            .fetch_all_query_async(
                &Select::from_table("vault_local_unlock_slot")
                    .select_all()
                    .order_asc("created_at")
                    .order_asc("id"),
                row_limit(1024),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_local_unlock_slot).collect()
    }

    pub(crate) async fn get_local_unlock_slot_impl(
        &self,
        slot_id: Id,
    ) -> Result<VaultLocalUnlockSlot, StoreError> {
        self.ensure_local()?;
        let mut session = self.acquire_session().await?;
        let row = session
            .fetch_first_query_async(
                &Select::from_table("vault_local_unlock_slot")
                    .select_all()
                    .where_eq("id", id(slot_id).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        let slot = row_to_local_unlock_slot(&row)?;
        Ok(slot)
    }

    pub(crate) async fn revoke_local_unlock_slot_impl(
        &self,
        slot_id: Id,
        expected_row_version: u64,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        self.ensure_local()?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        let row = tx
            .fetch_first_query_async(
                &Select::from_table("vault_local_unlock_slot")
                    .select_all()
                    .where_eq("id", id(slot_id).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        let slot = row_to_local_unlock_slot(&row)?;
        cas_check(slot.row_version, expected_row_version)?;
        if slot.status == KeyStatus::Active {
            let active_count = crate::tx_helpers::count_rows(
                &mut tx,
                Select::from_table("vault_local_unlock_slot").where_eq("status", "active"),
            )
            .await?;
            if active_count <= 1 {
                return Err(StoreError::Refused);
            }
        } else {
            return Err(StoreError::Conflict);
        }
        let params = [ts_p(now)?, id(slot_id), u64_p(expected_row_version)?];
        let affected = tx
            .execute_query_async(
                &Update::table("vault_local_unlock_slot")
                    .set("status", "revoked")
                    .set("wrapped_local_mk", opt_bytes_p(None).value().clone())
                    .set("revoked_at", params[0].value().clone())
                    .set("updated_at", params[0].value().clone())
                    .set("row_version", col("row_version").plus(1_i64))
                    .where_eq("id", params[1].value().clone())
                    .where_eq("row_version", params[2].value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::PreconditionFailed);
        }
        tx.commit_async().await.map_err(map_db_error)
    }
}

async fn append_change_log_op(
    tx: &mut crate::provider::DialectTx<'_>,
    scope_id: Id,
    vault_id: Id,
    seq: u64,
    entity_id: Id,
    now: Timestamp,
    trash: bool,
) -> Result<(), StoreError> {
    crate::tx_helpers::append_change_log(
        tx,
        vault_id,
        seq,
        scope_id,
        None,
        ChangeEntityKind::Vault,
        entity_id,
        if trash {
            ChangeOp::Trash
        } else {
            ChangeOp::Restore
        },
        now,
    )
    .await
}

fn icon_params(icon: &VaultIcon) -> Vec<neotales_dbapi::Parameter> {
    vec![
        text(icon.kind.as_str()),
        opt_bytes_p(icon.png_bytes.as_deref()),
        icon.width
            .map_or_else(|| crate::params::opt_u32_p(None), |w| i64_p(i64::from(w))),
        icon.height
            .map_or_else(|| crate::params::opt_u32_p(None), |h| i64_p(i64::from(h))),
        opt_bytes_p(icon.sha256.as_ref().map(<[u8; 32]>::as_slice)),
    ]
}

/// Stable synthetic entity id for icon change-log rows (icon `id` is textual).
fn icon_entity_id(icon_id: &str) -> Id {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(icon_id.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // Force a v7-shaped non-zero identifier.
    bytes[0] |= 0x01;
    bytes[6] = (bytes[6] & 0x0F) | 0x70;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    Id::from_bytes(bytes)
}

fn validate_local_slot(slot: &VaultLocalUnlockSlot) -> Result<(), StoreError> {
    if slot.id == ROOT_UUID
        || slot.factor_manifest.len() < 2
        || slot.factor_manifest.len() > 4096
        || slot.slot_label.is_empty()
        || slot.slot_label.len() > 128
    {
        return Err(StoreError::Invalid);
    }
    match slot.status {
        KeyStatus::Active => {
            if slot.wrapped_local_mk.as_ref().is_none_or(|w| w.len() < 62)
                || slot.revoked_at.is_some()
            {
                return Err(StoreError::Invalid);
            }
        }
        KeyStatus::Revoked => {
            if slot.wrapped_local_mk.is_some() {
                return Err(StoreError::Invalid);
            }
        }
        _ => return Err(StoreError::Invalid),
    }
    let _ = values;
    let _ = text_p;
    let _ = u64_param;
    Ok(())
}
