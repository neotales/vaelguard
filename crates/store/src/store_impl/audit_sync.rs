//! Audit chain append/list, change-log listing, and bounded CAS-guarded
//! DEK-epoch batch reseal (`apply_dek_epoch_reseal_batch`).

use std::collections::HashSet;

use neotales_dbapi::query::prelude::{Select, Update, col};
use vaelguard_core::{
    Id, KeyStatus, StoreError, Timestamp, VaultAttachmentBlob, VaultAudit, VaultAuditInput,
    VaultChangeLog, VaultKey,
};

use super::{DbapiVaultStore, DialectExec, append_audit_opt, cas_check, row_limit};
use crate::params::{bytes, id, map_db_error, opt_id, ts_p, u64_p};
use crate::provider::{DialectTx, VaultSessionProvider};
use crate::rows::{
    row_to_attachment_blob, row_to_audit, row_to_change_log, row_to_key_slot,
    row_to_local_unlock_slot,
};
use crate::tx_helpers::{append_audit_row, lock_vault_meta};

/// One resealed cell supplied by the DEK-rotation caller.
///
/// `seal_id` is the deduplication key: the same sealed cell may be shared by
/// the live row and every historical snapshot that copied it, so the batch
/// updates every live and historical reference to that `seal_id` exactly
/// once. `cipher` is the fresh envelope under `key_id`.
#[derive(Debug, Clone)]
pub struct DekEpochReseal {
    /// Distinct sealed-cell identifier.
    pub seal_id: Id,
    /// Replacement ciphertext for this cell.
    pub cipher: Vec<u8>,
    /// Replacement inner DEK epoch key identifier.
    pub key_id: Id,
    /// Replacement outer DEK epoch key identifier (`client_e2ee_double`).
    pub outer_key_id: Option<Id>,
}

/// Maximum number of distinct seal identifiers resealed by one batch.
pub const MAX_DEK_RESEAL_BATCH: usize = 256;

impl<P: VaultSessionProvider> DbapiVaultStore<P> {
    pub(crate) async fn append_audit_impl(
        &self,
        audit: VaultAuditInput,
    ) -> Result<VaultAudit, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        let row = append_audit_row(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(row)
    }

    pub(crate) async fn list_audit_impl(
        &self,
        chain_scope: Id,
        vault_id: Option<Id>,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<VaultAudit>, StoreError> {
        let limit = limit.clamp(1, 4096);
        let mut session = self.acquire_session().await?;
        let mut query = Select::from_table("vault_audit")
            .select_all()
            .where_eq("chain_scope", id(chain_scope).value().clone())
            .where_gt("chain_seq", u64_p(after_seq)?.value().clone())
            .order_asc("chain_seq")
            .limit(u64::try_from(limit).map_err(|_| StoreError::Invalid)?);
        if let Some(vault) = vault_id {
            query = query.where_eq("vault_id", id(vault).value().clone());
        }
        let rows = session
            .fetch_all_query_async(&query, row_limit(limit.max(1)))
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_audit).collect()
    }

    pub(crate) async fn list_changes_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        after_sync_seq: u64,
        limit: usize,
    ) -> Result<Vec<VaultChangeLog>, StoreError> {
        let limit = limit.clamp(1, 4096);
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let rows = session
            .fetch_all_query_async(
                &Select::from_table("vault_change_log")
                    .select_all()
                    .where_eq("scope_id", id(scope_id).value().clone())
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_gt("sync_seq", u64_p(after_sync_seq)?.value().clone())
                    .order_asc("sync_seq")
                    .limit(u64::try_from(limit).map_err(|_| StoreError::Invalid)?),
                row_limit(limit.max(1)),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_change_log).collect()
    }

    /// Reseal one bounded batch of distinct `seal_id`s from `old_key_id` to
    /// each replacement's `key_id`, updating live **and** historical rows.
    ///
    /// CAS guard: a cell is rewritten only while it still references
    /// `old_key_id`; a replacement whose `seal_id` matches no cell under the
    /// old epoch fails the whole batch with [`StoreError::Conflict`] (the
    /// caller must resume from the persisted cursor rather than guess).
    /// Once the batch commits, the old epoch is retired (`retired_at = now`)
    /// iff no sealed cell in the vault still references it.
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] for an empty/oversized/duplicate
    /// batch, [`StoreError::Conflict`] on a CAS miss, and
    /// [`StoreError::NotFound`] when the vault or old epoch is missing.
    #[allow(clippy::too_many_arguments)]
    pub async fn apply_dek_epoch_reseal_batch(
        &self,
        scope_id: Id,
        vault_id: Id,
        old_key_id: Id,
        replacements: &[DekEpochReseal],
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        if replacements.is_empty() || replacements.len() > MAX_DEK_RESEAL_BATCH {
            return Err(StoreError::Invalid);
        }
        let mut seen: HashSet<Id> = HashSet::new();
        for cell in replacements {
            if cell.seal_id == vaelguard_core::ROOT_UUID || cell.cipher.is_empty() {
                return Err(StoreError::Invalid);
            }
            if !seen.insert(cell.seal_id) {
                return Err(StoreError::Invalid);
            }
        }
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        let vault = super::require_live_vault_tx(&mut tx, scope_id, vault_id).await?;
        // Old epoch must exist.
        let epoch_row = tx
            .fetch_first_query_async(
                &Select::from_table("vault_key_epoch")
                    .select("id")
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("id", id(old_key_id).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?;
        if epoch_row.is_none() {
            return Err(StoreError::NotFound);
        }
        let mut resealed = 0u64;
        for cell in replacements {
            let updated = reseal_one_tx(&mut tx, vault_id, old_key_id, cell).await?;
            resealed = resealed.saturating_add(updated);
        }
        // Retire the old epoch only when nothing references it any more.
        if old_key_id != vault.current_inner_key_id
            && vault.current_outer_key_id != Some(old_key_id)
            && count_old_epoch_refs_tx(&mut tx, vault_id, old_key_id).await? == 0
        {
            let affected = tx
                .execute_query_async(
                    &Update::table("vault_key_epoch")
                        .set("retired_at", ts_p(now)?.value().clone())
                        .where_eq("vault_id", id(vault_id).value().clone())
                        .where_eq("id", id(old_key_id).value().clone())
                        .where_null("retired_at"),
                    None,
                )
                .await
                .map_err(map_db_error)?;
            let _ = affected;
        }
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(resealed)
    }

    /// Raw-reseal one active local unlock slot (FIPS upgrade path): replace
    /// its factor manifest and wrapped `local_mk` under a CAS on
    /// `expected_row_version`. No change-log row is written; the caller is
    /// performing a container-format upgrade, not a user-visible edit.
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] for empty/oversized replacement
    /// material, [`StoreError::NotFound`] for a missing slot,
    /// [`StoreError::Conflict`] for a revoked slot, and
    /// [`StoreError::PreconditionFailed`] on a CAS miss.
    pub async fn reseal_local_unlock_slot(
        &self,
        slot_id: Id,
        expected_row_version: u64,
        factor_manifest: &[u8],
        wrapped_local_mk: &[u8],
        now: Timestamp,
    ) -> Result<(), StoreError> {
        self.ensure_local()?;
        if factor_manifest.is_empty()
            || factor_manifest.len() > 4096
            || wrapped_local_mk.len() < 62
            || slot_id == vaelguard_core::ROOT_UUID
        {
            return Err(StoreError::Invalid);
        }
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
        if slot.status != KeyStatus::Active {
            return Err(StoreError::Conflict);
        }
        let params = [
            bytes(factor_manifest),
            bytes(wrapped_local_mk),
            ts_p(now)?,
            id(slot_id),
            u64_p(expected_row_version)?,
        ];
        let affected = tx
            .execute_query_async(
                &Update::table("vault_local_unlock_slot")
                    .set("factor_manifest", params[0].value().clone())
                    .set("wrapped_local_mk", params[1].value().clone())
                    .set("updated_at", params[2].value().clone())
                    .set("row_version", col("row_version").plus(1_i64))
                    .where_eq("id", params[3].value().clone())
                    .where_eq("row_version", params[4].value().clone())
                    .where_eq("status", "active"),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::PreconditionFailed);
        }
        tx.commit_async().await.map_err(map_db_error)
    }

    /// Raw-reseal one `vault_key_slot` wrapped DEK (FIPS upgrade path):
    /// replace `wrapped_key` under a CAS on `expected_row_version`. No
    /// change-log row is written (see [`Self::reseal_local_unlock_slot`]).
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] for undersized replacement material,
    /// [`StoreError::NotFound`] for a missing slot, and
    /// [`StoreError::PreconditionFailed`] on a CAS miss.
    pub async fn reseal_key_slot_wrapped(
        &self,
        vault_id: Id,
        slot_id: Id,
        expected_row_version: u64,
        wrapped_key: &[u8],
        now: Timestamp,
    ) -> Result<(), StoreError> {
        self.ensure_local()?;
        if wrapped_key.len() < 62
            || slot_id == vaelguard_core::ROOT_UUID
            || vault_id == vaelguard_core::ROOT_UUID
        {
            return Err(StoreError::Invalid);
        }
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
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
        let existing_slot = row_to_key_slot(&existing)?;
        if existing_slot.vault_id != vault_id || existing_slot.id != slot_id {
            return Err(StoreError::NotFound);
        }
        if existing_slot.row_version != expected_row_version {
            return Err(StoreError::PreconditionFailed);
        }
        let params = [
            bytes(wrapped_key),
            ts_p(now)?,
            id(vault_id),
            id(slot_id),
            u64_p(expected_row_version)?,
        ];
        let affected = tx
            .execute_query_async(
                &Update::table("vault_key_slot")
                    .set("wrapped_key", params[0].value().clone())
                    .set("updated_at", params[1].value().clone())
                    .set("row_version", col("row_version").plus(1_i64))
                    .where_eq("vault_id", params[2].value().clone())
                    .where_eq("id", params[3].value().clone())
                    .where_eq("row_version", params[4].value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::PreconditionFailed);
        }
        tx.commit_async().await.map_err(map_db_error)
    }

    /// Load a full key row including revoked private material, for the
    /// FIPS reseal path only. Ordinary reads must keep using `get_key`,
    /// which fails closed with [`StoreError::Revoked`] on revoked private
    /// keys; this raw loader exists so a revoked *FIPS-legal* key (for
    /// example a revoked P-256 key) can be re-enveloped during a
    /// plaintext-to-FIPS container upgrade without ever revealing it.
    ///
    /// # Errors
    /// Returns [`StoreError::NotFound`] when the vault or key is missing.
    pub async fn load_key_raw_for_reseal(
        &self,
        scope_id: Id,
        vault_id: Id,
        key_id: Id,
    ) -> Result<VaultKey, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        super::certs_keys::load_key_raw_tx(&mut session, vault_id, key_id).await
    }

    /// List every attachment blob row in a vault, including blobs only
    /// referenced by historical version manifests (the FIPS reseal path
    /// must re-envelope those too; live-manifest listing would miss them).
    ///
    /// # Errors
    /// Returns [`StoreError::NotFound`] when the vault is missing.
    pub async fn list_all_attachment_blobs(
        &self,
        scope_id: Id,
        vault_id: Id,
    ) -> Result<Vec<VaultAttachmentBlob>, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let rows = session
            .fetch_all_query_async(
                &Select::from_table("vault_attachment_blob")
                    .select_all()
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .order_asc("secret_id")
                    .order_asc("attachment_id")
                    .order_asc("seal_id"),
                row_limit(16384),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_attachment_blob).collect()
    }
}

/// Rewrite every live/historical cell carrying `cell.seal_id` under
/// `old_key_id`. Returns the number of distinct seal ids rewritten (0/1).
#[allow(clippy::too_many_lines)]
async fn reseal_one_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    old_key_id: Id,
    cell: &DekEpochReseal,
) -> Result<u64, StoreError> {
    let mut total: u64 = 0;
    // vault_secret value cell (+ historical copies)
    for table in ["vault_secret", "vault_secret_version"] {
        let affected = tx
            .execute_query_async(
                &Update::table(table)
                    .set("value_cipher", bytes(&cell.cipher).value().clone())
                    .set("value_key_id", id(cell.key_id).value().clone())
                    .set(
                        "value_outer_key_id",
                        opt_id(cell.outer_key_id).value().clone(),
                    )
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("value_seal_id", id(cell.seal_id).value().clone())
                    .where_eq("value_key_id", id(old_key_id).value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        total = total.saturating_add(affected);
        let affected = tx
            .execute_query_async(
                &Update::table(table)
                    .set("notes_cipher", bytes(&cell.cipher).value().clone())
                    .set("notes_key_id", id(cell.key_id).value().clone())
                    .set(
                        "notes_outer_key_id",
                        opt_id(cell.outer_key_id).value().clone(),
                    )
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("notes_seal_id", id(cell.seal_id).value().clone())
                    .where_eq("notes_key_id", id(old_key_id).value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        total = total.saturating_add(affected);
    }
    // Custom fields (live + historical)
    for table in ["vault_secret_field", "vault_secret_version_field"] {
        let affected = tx
            .execute_query_async(
                &Update::table(table)
                    .set("sealed_value", bytes(&cell.cipher).value().clone())
                    .set("key_id", id(cell.key_id).value().clone())
                    .set("outer_key_id", opt_id(cell.outer_key_id).value().clone())
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("seal_id", id(cell.seal_id).value().clone())
                    .where_eq("key_id", id(old_key_id).value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        total = total.saturating_add(affected);
    }
    // Attachment blobs are single rows referenced by manifests.
    let affected = tx
        .execute_query_async(
            &Update::table("vault_attachment_blob")
                .set("ciphertext", bytes(&cell.cipher).value().clone())
                .set("key_id", id(cell.key_id).value().clone())
                .set("outer_key_id", opt_id(cell.outer_key_id).value().clone())
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("seal_id", id(cell.seal_id).value().clone())
                .where_eq("key_id", id(old_key_id).value().clone()),
            None,
        )
        .await
        .map_err(map_db_error)?;
    total = total.saturating_add(affected);
    // Standalone certs and keys.
    let affected = tx
        .execute_query_async(
            &Update::table("vault_cert")
                .set("cert_cipher", bytes(&cell.cipher).value().clone())
                .set("key_id_dek", id(cell.key_id).value().clone())
                .set("outer_key_id", opt_id(cell.outer_key_id).value().clone())
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("seal_id", id(cell.seal_id).value().clone())
                .where_eq("key_id_dek", id(old_key_id).value().clone()),
            None,
        )
        .await
        .map_err(map_db_error)?;
    total = total.saturating_add(affected);
    let affected = tx
        .execute_query_async(
            &Update::table("vault_key")
                .set("private_cipher", bytes(&cell.cipher).value().clone())
                .set("key_id_dek", id(cell.key_id).value().clone())
                .set("outer_key_id", opt_id(cell.outer_key_id).value().clone())
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("seal_id", id(cell.seal_id).value().clone())
                .where_eq("key_id_dek", id(old_key_id).value().clone()),
            None,
        )
        .await
        .map_err(map_db_error)?;
    total = total.saturating_add(affected);
    if total == 0 {
        return Err(StoreError::Conflict);
    }
    Ok(1)
}

/// Count sealed cells in the vault still referencing `old_key_id`.
async fn count_old_epoch_refs_tx(
    tx: &mut DialectTx<'_>,
    vault_id: Id,
    old_key_id: Id,
) -> Result<i64, StoreError> {
    let mut total: i64 = 0;
    for (table, col) in [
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
        let n = crate::tx_helpers::count_rows(
            tx,
            Select::from_table(table)
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq(col, id(old_key_id).value().clone()),
        )
        .await?;
        total = total.saturating_add(n);
    }
    Ok(total)
}
