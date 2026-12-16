//! Modular Mark 2 [`DbapiVaultStore`] engine.
//!
//! The single [`VaultStore`] trait implementation lives in this module and
//! delegates each method to an inherent `*_impl` method in a domain submodule
//! (`vaults`, `groups`, `secrets`, `fields_tags`, `attachments`, `versions`,
//! `certs_keys`, `templates`, `members_shares`, `audit_sync`). Shared
//! transaction helpers live here so every domain module executes identical
//! scope checks, CAS, sync-sequence, change-log, and audit behaviour on
//! SQLite and PostgreSQL.

mod attachments;
mod audit_sync;
mod certs_keys;
mod fields_tags;
mod groups;
mod members_shares;
mod secrets;
mod templates;
mod vaults;
mod versions;

use async_trait::async_trait;
use neotales_dbapi::query::prelude::{Insert, Select};
use neotales_dbapi::{Parameter, RowLimit, Value};
use sha2::{Digest, Sha256};
use vaelguard_core::{
    ChangeEntityKind, ChangeOp, FieldStorage, Id, MAX_FIELDS_PER_SECRET, MAX_TAGS_PER_SECRET,
    ROOT_UUID, StoreError, StoreFormat, Timestamp, Vault, VaultAuditInput, VaultGroup, VaultScope,
    VaultSecret, VaultSecretField, VaultSecretTag, VaultStore, slot_for_optional, validate_tag_key,
    validate_tag_value,
};

use crate::dialect::SqlDialect;
use crate::params::{id, map_db_error, opt_id, text, ts_p, u64_p};
use crate::provider::{DialectTx, VaultSessionProvider, acquire_dialect_session};
use crate::rows::{row_to_group, row_to_scope, row_to_secret, row_to_vault};
use crate::tx_helpers::{append_audit_row, append_change_log, bump_sync_seq, lock_vault_meta};

/// Dialect-neutral Mark 2 vault store backed by any [`VaultSessionProvider`].
#[derive(Debug, Clone)]
pub struct DbapiVaultStore<P> {
    provider: P,
}

impl<P> DbapiVaultStore<P> {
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
}

impl<P: VaultSessionProvider> DbapiVaultStore<P> {
    pub(crate) async fn acquire_session(
        &self,
    ) -> Result<crate::provider::DialectSession, StoreError> {
        acquire_dialect_session(&self.provider).await
    }

    /// Whether this store is a strict single-vault local SQLite store.
    pub(crate) fn is_local(&self) -> bool {
        self.provider.store_format() == StoreFormat::LocalSqlite
    }

    /// Reject server-only/multi-user operations on `local_sqlite`.
    pub(crate) fn ensure_remote(&self) -> Result<(), StoreError> {
        if self.is_local() {
            Err(StoreError::Unsupported)
        } else {
            Ok(())
        }
    }

    /// Reject local-only operations on `remote_server`.
    pub(crate) fn ensure_local(&self) -> Result<(), StoreError> {
        if self.is_local() {
            Ok(())
        } else {
            Err(StoreError::Unsupported)
        }
    }
}

/// Shared query surface of [`DialectSession`] and [`DialectTx`].
///
/// Read paths execute directly on a session (no transaction), so a routine
/// `NotFound` read never abandons an open transaction; write paths pass
/// their transaction, which coerces to `&mut dyn DialectExec`.
#[async_trait]
pub(crate) trait DialectExec: Send {
    /// Execute a query AST with dialect-native bindings.
    async fn execute_query_async(
        &mut self,
        query: &dyn neotales_dbapi::query::Query,
        limit: Option<RowLimit>,
    ) -> Result<u64, neotales_dbapi::DbError>;
    /// Fetch the first bounded row from a query AST.
    async fn fetch_first_query_async(
        &mut self,
        query: &dyn neotales_dbapi::query::Query,
        limit: RowLimit,
    ) -> Result<Option<neotales_dbapi::Row>, neotales_dbapi::DbError>;
    /// Fetch bounded rows from a query AST.
    async fn fetch_all_query_async(
        &mut self,
        query: &dyn neotales_dbapi::query::Query,
        limit: RowLimit,
    ) -> Result<Vec<neotales_dbapi::Row>, neotales_dbapi::DbError>;
    /// Fetch the first row of raw SQL with indexed bindings.
    async fn fetch_first_async(
        &mut self,
        sql: &str,
        options: neotales_dbapi::QueryOptions,
    ) -> Result<Option<neotales_dbapi::Row>, neotales_dbapi::DbError>;
    /// Active SQL dialect.
    fn dialect(&self) -> SqlDialect;
}

#[async_trait]
impl DialectExec for DialectTx<'_> {
    async fn execute_query_async(
        &mut self,
        query: &dyn neotales_dbapi::query::Query,
        limit: Option<RowLimit>,
    ) -> Result<u64, neotales_dbapi::DbError> {
        DialectTx::execute_query_async(self, query, limit).await
    }
    async fn fetch_first_query_async(
        &mut self,
        query: &dyn neotales_dbapi::query::Query,
        limit: RowLimit,
    ) -> Result<Option<neotales_dbapi::Row>, neotales_dbapi::DbError> {
        DialectTx::fetch_first_query_async(self, query, limit).await
    }
    async fn fetch_all_query_async(
        &mut self,
        query: &dyn neotales_dbapi::query::Query,
        limit: RowLimit,
    ) -> Result<Vec<neotales_dbapi::Row>, neotales_dbapi::DbError> {
        DialectTx::fetch_all_query_async(self, query, limit).await
    }
    async fn fetch_first_async(
        &mut self,
        sql: &str,
        options: neotales_dbapi::QueryOptions,
    ) -> Result<Option<neotales_dbapi::Row>, neotales_dbapi::DbError> {
        DialectTx::fetch_first_async(self, sql, options).await
    }
    fn dialect(&self) -> SqlDialect {
        DialectTx::dialect(self)
    }
}

#[async_trait]
impl DialectExec for crate::provider::DialectSession {
    async fn execute_query_async(
        &mut self,
        query: &dyn neotales_dbapi::query::Query,
        limit: Option<RowLimit>,
    ) -> Result<u64, neotales_dbapi::DbError> {
        crate::provider::DialectSession::execute_query_async(self, query, limit).await
    }
    async fn fetch_first_query_async(
        &mut self,
        query: &dyn neotales_dbapi::query::Query,
        limit: RowLimit,
    ) -> Result<Option<neotales_dbapi::Row>, neotales_dbapi::DbError> {
        crate::provider::DialectSession::fetch_first_query_async(self, query, limit).await
    }
    async fn fetch_all_query_async(
        &mut self,
        query: &dyn neotales_dbapi::query::Query,
        limit: RowLimit,
    ) -> Result<Vec<neotales_dbapi::Row>, neotales_dbapi::DbError> {
        crate::provider::DialectSession::fetch_all_query_async(self, query, limit).await
    }
    async fn fetch_first_async(
        &mut self,
        sql: &str,
        options: neotales_dbapi::QueryOptions,
    ) -> Result<Option<neotales_dbapi::Row>, neotales_dbapi::DbError> {
        crate::provider::DialectSession::fetch_first_async(self, sql, options).await
    }
    fn dialect(&self) -> SqlDialect {
        crate::provider::DialectSession::dialect(self)
    }
}

/// Strictly-increasing bounded row limit helper.
///
/// Never panics: a zero row bound is clamped to one row, and any
/// residual construction failure falls back to the bounded default.
pub(crate) fn row_limit(rows: usize) -> RowLimit {
    let rows = rows.max(1);
    RowLimit::new(rows, rows.saturating_mul(8192).max(4096)).unwrap_or(RowLimit::DEFAULT)
}

/// Collect parameter values for an `Insert::values` call.
pub(crate) fn values(params: &[Parameter]) -> Vec<Value> {
    params.iter().map(|p| p.value().clone()).collect()
}

/// Execute one `Insert` from typed parameters.
pub(crate) async fn insert_row(
    tx: &mut dyn DialectExec,
    table: &str,
    columns: &[&str],
    params: &[Parameter],
) -> Result<u64, StoreError> {
    tx.execute_query_async(
        &Insert::into(table)
            .columns(columns.iter().copied())
            .values(values(params)),
        None,
    )
    .await
    .map_err(map_db_error)
}

/// Load a scope row inside a transaction.
pub(crate) async fn load_scope_tx(
    tx: &mut dyn DialectExec,
    scope_id: Id,
) -> Result<VaultScope, StoreError> {
    let row = tx
        .fetch_first_query_async(
            &Select::from_table("vault_scope")
                .select_all()
                .where_eq("id", id(scope_id).value().clone()),
            row_limit(1),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    row_to_scope(&row)
}

/// Load a vault row (trashed vaults included) inside a transaction.
pub(crate) async fn load_vault_tx(
    tx: &mut dyn DialectExec,
    scope_id: Id,
    vault_id: Id,
) -> Result<Vault, StoreError> {
    let row = tx
        .fetch_first_query_async(
            &Select::from_table("vault")
                .select_all()
                .where_eq("scope_id", id(scope_id).value().clone())
                .where_eq("id", id(vault_id).value().clone()),
            row_limit(1),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    row_to_vault(&row)
}

/// Load a live (non-trashed) vault or fail with [`StoreError::NotFound`].
pub(crate) async fn require_live_vault_tx(
    tx: &mut dyn DialectExec,
    scope_id: Id,
    vault_id: Id,
) -> Result<Vault, StoreError> {
    let vault = load_vault_tx(tx, scope_id, vault_id).await?;
    if vault.deleted_at.is_some() {
        return Err(StoreError::NotFound);
    }
    Ok(vault)
}

/// Verify a live vault and reject writes while DEK rotation is required.
pub(crate) async fn require_writable_vault_tx(
    tx: &mut dyn DialectExec,
    scope_id: Id,
    vault_id: Id,
) -> Result<Vault, StoreError> {
    let vault = require_live_vault_tx(tx, scope_id, vault_id).await?;
    if vault.rekey_required {
        return Err(StoreError::RekeyRequired);
    }
    Ok(vault)
}

/// Load a group row inside a transaction.
pub(crate) async fn load_group_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    group_id: Id,
) -> Result<VaultGroup, StoreError> {
    let row = tx
        .fetch_first_query_async(
            &Select::from_table("vault_group")
                .select_all()
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("id", id(group_id).value().clone()),
            row_limit(1),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    row_to_group(&row)
}

/// Load a secret header row inside a transaction (trashed rows included).
pub(crate) async fn load_secret_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    secret_id: Id,
) -> Result<VaultSecret, StoreError> {
    let row = tx
        .fetch_first_query_async(
            &Select::from_table("vault_secret")
                .select_all()
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("id", id(secret_id).value().clone()),
            row_limit(1),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    row_to_secret(&row)
}

/// Optimistic-concurrency check.
pub(crate) fn cas_check(actual: u64, expected: u64) -> Result<(), StoreError> {
    if actual == expected {
        Ok(())
    } else {
        Err(StoreError::PreconditionFailed)
    }
}

/// Bump `vault.sync_seq` and append the matching change-log row; returns the new sequence.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn bump_and_log(
    tx: &mut DialectTx<'_>,
    scope_id: Id,
    vault_id: Id,
    now: Timestamp,
    group_id: Option<Id>,
    entity_kind: ChangeEntityKind,
    entity_id: Id,
    op: ChangeOp,
) -> Result<u64, StoreError> {
    let sync_seq = bump_sync_seq(tx, scope_id, vault_id, now).await?;
    append_change_log(
        tx,
        vault_id,
        sync_seq,
        scope_id,
        group_id,
        entity_kind,
        entity_id,
        op,
        now,
    )
    .await?;
    Ok(sync_seq)
}

/// Append an optional audit row inside a transaction.
pub(crate) async fn append_audit_opt(
    tx: &mut DialectTx<'_>,
    audit: Option<VaultAuditInput>,
) -> Result<(), StoreError> {
    if let Some(input) = audit {
        append_audit_row(tx, input).await?;
    }
    Ok(())
}

/// Acquire the vault-serialized write barrier and verify the vault is writable.
///
/// PostgreSQL transactions are `READ COMMITTED`, so the `vault_meta` row lock
/// serializes writers the way SQLite `BEGIN IMMEDIATE` does.
pub(crate) async fn lock_and_require_writable(
    tx: &mut DialectTx<'_>,
    scope_id: Id,
    vault_id: Id,
) -> Result<Vault, StoreError> {
    lock_vault_meta(tx).await?;
    require_writable_vault_tx(tx, scope_id, vault_id).await
}

/// Normalize one custom field for persistence against its owning secret.
///
/// Recomputes `plain_digest = SHA-256(plain_value)` for `plain` storage (and
/// only there), rebinds the `ROOT_UUID` unscoped sentinel, and enforces
/// mandatory-sealed/storage parity plus per-hint plaintext bounds.
pub(crate) fn normalize_field(
    field: &VaultSecretField,
    vault_id: Id,
    secret_id: Id,
) -> Result<VaultSecretField, StoreError> {
    if field.type_hint.must_be_sealed() && field.storage != FieldStorage::Sealed {
        return Err(StoreError::Invalid);
    }
    let mut normalized = field.clone();
    if normalized.vault_id == ROOT_UUID && normalized.secret_id == ROOT_UUID {
        normalized.vault_id = vault_id;
        normalized.secret_id = secret_id;
    }
    if normalized.vault_id != vault_id || normalized.secret_id != secret_id {
        return Err(StoreError::Invalid);
    }
    match normalized.storage {
        FieldStorage::Plain => {
            let plain = normalized.plain_value.as_ref().ok_or(StoreError::Invalid)?;
            if plain.len() > normalized.type_hint.max_value_bytes() {
                return Err(StoreError::Invalid);
            }
            let digest: [u8; 32] = Sha256::digest(plain.as_bytes()).into();
            normalized.plain_digest = Some(digest);
        }
        FieldStorage::Sealed => {
            normalized.plain_digest = None;
        }
    }
    normalized.validate()?;
    Ok(normalized)
}

/// Normalize a tag slice: validate strict `key=value` pairs, cap at
/// [`MAX_TAGS_PER_SECRET`], deduplicate, and bind to the owning secret.
pub(crate) fn normalize_tags(
    tags: &[VaultSecretTag],
    vault_id: Id,
    secret_id: Id,
) -> Result<Vec<VaultSecretTag>, StoreError> {
    if tags.len() > MAX_TAGS_PER_SECRET {
        return Err(StoreError::Invalid);
    }
    let mut out: Vec<VaultSecretTag> = Vec::with_capacity(tags.len());
    for tag in tags {
        validate_tag_key(&tag.tag_key)?;
        validate_tag_value(&tag.tag_value)?;
        let mut bound = tag.clone();
        if bound.vault_id == ROOT_UUID && bound.secret_id == ROOT_UUID {
            bound.vault_id = vault_id;
            bound.secret_id = secret_id;
        }
        if bound.vault_id != vault_id || bound.secret_id != secret_id {
            return Err(StoreError::Invalid);
        }
        if !out.contains(&bound) {
            out.push(bound);
        }
    }
    if out.len() > MAX_TAGS_PER_SECRET {
        return Err(StoreError::Invalid);
    }
    Ok(out)
}

/// Normalize the field list of a create/update payload (cap + uniqueness).
pub(crate) fn normalize_fields(
    fields: &[VaultSecretField],
    vault_id: Id,
    secret_id: Id,
) -> Result<Vec<VaultSecretField>, StoreError> {
    if fields.len() > MAX_FIELDS_PER_SECRET {
        return Err(StoreError::Invalid);
    }
    let mut out = Vec::with_capacity(fields.len());
    let mut total_plain: usize = 0;
    for field in fields {
        let normalized = normalize_field(field, vault_id, secret_id)?;
        if out
            .iter()
            .any(|f: &VaultSecretField| f.field_id == normalized.field_id)
            || out
                .iter()
                .any(|f: &VaultSecretField| f.field_key == normalized.field_key)
        {
            return Err(
                if out
                    .iter()
                    .any(|f: &VaultSecretField| f.field_id == normalized.field_id)
                {
                    StoreError::Invalid
                } else {
                    StoreError::Conflict
                },
            );
        }
        if let Some(plain) = &normalized.plain_value {
            total_plain = total_plain.saturating_add(plain.len());
        }
        out.push(normalized);
    }
    // 256 KiB aggregate plaintext bound across all fields on one secret.
    if total_plain > 256 * 1024 {
        return Err(StoreError::Invalid);
    }
    Ok(out)
}

/// Slot identifier for an optional parent/group (re-exported for submodules).
pub(crate) const fn slot_of(parent: Option<Id>) -> Id {
    slot_for_optional(parent)
}

/// Parameter builders shared by submodules (text column).
pub(crate) fn text_p(value: &str) -> Parameter {
    text(value)
}

/// Parameter builders shared by submodules (timestamp column).
pub(crate) fn ts_param(value: Timestamp) -> Result<Parameter, StoreError> {
    ts_p(value)
}

/// Parameter builders shared by submodules (optional timestamp column).
pub(crate) fn opt_ts_param(value: Option<Timestamp>) -> Result<Parameter, StoreError> {
    crate::params::opt_ts_p(value)
}

/// Parameter builders shared by submodules (optional binary column).
pub(crate) fn opt_bytes_p(value: Option<&[u8]>) -> Parameter {
    crate::params::opt_bytes(value)
}

/// Parameter builders shared by submodules (optional id column).
pub(crate) fn opt_id_p(value: Option<Id>) -> Parameter {
    opt_id(value)
}

/// Parameter builders shared by submodules (u64 column).
pub(crate) fn u64_param(value: u64) -> Result<Parameter, StoreError> {
    u64_p(value)
}

#[async_trait]
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
impl<P: VaultSessionProvider> VaultStore for DbapiVaultStore<P> {
    fn store_format(&self) -> StoreFormat {
        self.provider.store_format()
    }
    async fn create_scope(
        &self,
        scope: &::vaelguard_core::VaultScope,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<(), ::vaelguard_core::StoreError> {
        self.create_scope_impl(scope, audit).await
    }
    async fn get_scope(
        &self,
        scope_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::VaultScope, ::vaelguard_core::StoreError> {
        self.get_scope_impl(scope_id).await
    }
    async fn list_scopes(
        &self,
    ) -> Result<Vec<::vaelguard_core::VaultScope>, ::vaelguard_core::StoreError> {
        self.list_scopes_impl().await
    }
    async fn update_scope(
        &self,
        scope: &::vaelguard_core::VaultScope,
        expected_row_version: u64,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<(), ::vaelguard_core::StoreError> {
        self.update_scope_impl(scope, expected_row_version, audit)
            .await
    }
    async fn set_scope_status(
        &self,
        scope_id: ::vaelguard_core::Id,
        status: ::vaelguard_core::ScopeStatus,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<(), ::vaelguard_core::StoreError> {
        self.set_scope_status_impl(scope_id, status, expected_row_version, now, audit)
            .await
    }
    async fn create_vault(
        &self,
        vault: &::vaelguard_core::Vault,
        initial_epochs: &[::vaelguard_core::VaultKeyEpoch],
        initial_slots: &[::vaelguard_core::VaultKeySlot],
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<(), ::vaelguard_core::StoreError> {
        self.create_vault_impl(vault, initial_epochs, initial_slots, audit)
            .await
    }
    async fn get_vault(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::Vault, ::vaelguard_core::StoreError> {
        self.get_vault_impl(scope_id, vault_id).await
    }
    async fn get_vault_by_slug(
        &self,
        scope_id: ::vaelguard_core::Id,
        slug: &::vaelguard_core::VaultSlug,
    ) -> Result<::vaelguard_core::Vault, ::vaelguard_core::StoreError> {
        self.get_vault_by_slug_impl(scope_id, slug).await
    }
    async fn list_vaults(
        &self,
        scope_id: ::vaelguard_core::Id,
    ) -> Result<Vec<::vaelguard_core::Vault>, ::vaelguard_core::StoreError> {
        self.list_vaults_impl(scope_id).await
    }
    async fn update_vault(
        &self,
        vault: &::vaelguard_core::Vault,
        expected_row_version: u64,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<(), ::vaelguard_core::StoreError> {
        self.update_vault_impl(vault, expected_row_version, audit)
            .await
    }
    async fn trash_vault(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.trash_vault_impl(scope_id, vault_id, expected_row_version, now, audit)
            .await
    }
    async fn restore_vault(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.restore_vault_impl(scope_id, vault_id, expected_row_version, now, audit)
            .await
    }
    async fn create_key_epoch(
        &self,
        scope_id: ::vaelguard_core::Id,
        epoch: &::vaelguard_core::VaultKeyEpoch,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.create_key_epoch_impl(scope_id, epoch, audit).await
    }
    async fn get_key_epoch(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        key_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::VaultKeyEpoch, ::vaelguard_core::StoreError> {
        self.get_key_epoch_impl(scope_id, vault_id, key_id).await
    }
    async fn list_key_epochs(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        include_retired: bool,
    ) -> Result<Vec<::vaelguard_core::VaultKeyEpoch>, ::vaelguard_core::StoreError> {
        self.list_key_epochs_impl(scope_id, vault_id, include_retired)
            .await
    }
    async fn retire_key_epoch(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        key_id: ::vaelguard_core::Id,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.retire_key_epoch_impl(scope_id, vault_id, key_id, now, audit)
            .await
    }
    async fn upsert_key_slot(
        &self,
        scope_id: ::vaelguard_core::Id,
        slot: &::vaelguard_core::VaultKeySlot,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.upsert_key_slot_impl(scope_id, slot, audit).await
    }
    async fn list_key_slots(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
    ) -> Result<Vec<::vaelguard_core::VaultKeySlot>, ::vaelguard_core::StoreError> {
        self.list_key_slots_impl(scope_id, vault_id).await
    }
    async fn get_key_slot(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        slot_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::VaultKeySlot, ::vaelguard_core::StoreError> {
        self.get_key_slot_impl(scope_id, vault_id, slot_id).await
    }
    async fn revoke_key_slot(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        slot_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.revoke_key_slot_impl(
            scope_id,
            vault_id,
            slot_id,
            expected_row_version,
            now,
            audit,
        )
        .await
    }
    async fn list_server_kek_slots(
        &self,
        scope_id: ::vaelguard_core::Id,
    ) -> Result<Vec<::vaelguard_core::VaultKeySlot>, ::vaelguard_core::StoreError> {
        self.list_server_kek_slots_impl(scope_id).await
    }
    async fn rewrap_server_kek_slots(
        &self,
        scope_id: ::vaelguard_core::Id,
        updates: &[(::vaelguard_core::Id, u64, Vec<u8>)],
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.rewrap_server_kek_slots_impl(scope_id, updates, now, audit)
            .await
    }
    async fn upsert_icon(
        &self,
        scope_id: ::vaelguard_core::Id,
        icon: &::vaelguard_core::VaultIcon,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.upsert_icon_impl(scope_id, icon, audit).await
    }
    async fn get_icon(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        icon_id: &str,
    ) -> Result<::vaelguard_core::VaultIcon, ::vaelguard_core::StoreError> {
        self.get_icon_impl(scope_id, vault_id, icon_id).await
    }
    async fn list_icons(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
    ) -> Result<Vec<::vaelguard_core::VaultIcon>, ::vaelguard_core::StoreError> {
        self.list_icons_impl(scope_id, vault_id).await
    }
    async fn delete_icon(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        icon_id: &str,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.delete_icon_impl(scope_id, vault_id, icon_id, now, audit)
            .await
    }
    async fn create_group(
        &self,
        scope_id: ::vaelguard_core::Id,
        group: &::vaelguard_core::VaultGroup,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.create_group_impl(scope_id, group, audit).await
    }
    async fn get_group(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        group_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::VaultGroup, ::vaelguard_core::StoreError> {
        self.get_group_impl(scope_id, vault_id, group_id).await
    }
    async fn get_group_by_prefix(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        prefix: &::vaelguard_core::GroupPrefix,
    ) -> Result<::vaelguard_core::VaultGroup, ::vaelguard_core::StoreError> {
        self.get_group_by_prefix_impl(scope_id, vault_id, prefix)
            .await
    }
    async fn list_groups(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
    ) -> Result<Vec<::vaelguard_core::VaultGroup>, ::vaelguard_core::StoreError> {
        self.list_groups_impl(scope_id, vault_id).await
    }
    async fn list_group_children(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        parent_id: Option<::vaelguard_core::Id>,
    ) -> Result<Vec<::vaelguard_core::VaultGroup>, ::vaelguard_core::StoreError> {
        self.list_group_children_impl(scope_id, vault_id, parent_id)
            .await
    }
    async fn update_group(
        &self,
        scope_id: ::vaelguard_core::Id,
        group: &::vaelguard_core::VaultGroup,
        expected_row_version: u64,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.update_group_impl(scope_id, group, expected_row_version, audit)
            .await
    }
    async fn move_group(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        group_id: ::vaelguard_core::Id,
        new_parent_id: Option<::vaelguard_core::Id>,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.move_group_impl(
            scope_id,
            vault_id,
            group_id,
            new_parent_id,
            expected_row_version,
            now,
            audit,
        )
        .await
    }
    async fn delete_group(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        group_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.delete_group_impl(
            scope_id,
            vault_id,
            group_id,
            expected_row_version,
            now,
            audit,
        )
        .await
    }
    async fn reorder_groups(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        parent_id: Option<::vaelguard_core::Id>,
        ordered_ids: &[::vaelguard_core::Id],
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.reorder_groups_impl(scope_id, vault_id, parent_id, ordered_ids, now, audit)
            .await
    }
    async fn create_secret(
        &self,
        req: ::vaelguard_core::CreateSecretRequest,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.create_secret_impl(req).await
    }
    async fn get_secret(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::VaultSecret, ::vaelguard_core::StoreError> {
        self.get_secret_impl(scope_id, vault_id, secret_id).await
    }
    async fn get_secret_by_key(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        key: &::vaelguard_core::SecretKey,
    ) -> Result<::vaelguard_core::VaultSecret, ::vaelguard_core::StoreError> {
        self.get_secret_by_key_impl(scope_id, vault_id, key).await
    }
    async fn list_secrets(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        include_trashed: bool,
    ) -> Result<Vec<::vaelguard_core::VaultSecret>, ::vaelguard_core::StoreError> {
        self.list_secrets_impl(scope_id, vault_id, include_trashed)
            .await
    }
    async fn list_secrets_in_group(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        group_id: Option<::vaelguard_core::Id>,
        include_trashed: bool,
    ) -> Result<Vec<::vaelguard_core::VaultSecret>, ::vaelguard_core::StoreError> {
        self.list_secrets_in_group_impl(scope_id, vault_id, group_id, include_trashed)
            .await
    }
    async fn update_secret(
        &self,
        req: ::vaelguard_core::UpdateSecretRequest,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.update_secret_impl(req).await
    }
    async fn update_secret_metadata(
        &self,
        req: ::vaelguard_core::UpdateSecretMetadataRequest,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.update_secret_metadata_impl(req).await
    }
    async fn reorder_secrets(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        group_id: Option<::vaelguard_core::Id>,
        ordered_ids: &[::vaelguard_core::Id],
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.reorder_secrets_impl(scope_id, vault_id, group_id, ordered_ids, now, audit)
            .await
    }
    async fn trash_secret(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.trash_secret_impl(
            scope_id,
            vault_id,
            secret_id,
            expected_row_version,
            now,
            audit,
        )
        .await
    }
    async fn restore_secret(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.restore_secret_impl(
            scope_id,
            vault_id,
            secret_id,
            expected_row_version,
            now,
            audit,
        )
        .await
    }
    async fn purge_secret(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.purge_secret_impl(
            scope_id,
            vault_id,
            secret_id,
            expected_row_version,
            now,
            audit,
        )
        .await
    }
    async fn set_secret_icon(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
        icon_id: Option<&str>,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.set_secret_icon_impl(
            scope_id,
            vault_id,
            secret_id,
            icon_id,
            expected_row_version,
            now,
            audit,
        )
        .await
    }
    async fn put_secret_field(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
        field: &::vaelguard_core::VaultSecretField,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.put_secret_field_impl(
            scope_id,
            vault_id,
            secret_id,
            field,
            expected_row_version,
            now,
            audit,
        )
        .await
    }
    async fn delete_secret_field(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
        field_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.delete_secret_field_impl(
            scope_id,
            vault_id,
            secret_id,
            field_id,
            expected_row_version,
            now,
            audit,
        )
        .await
    }
    async fn get_secret_field(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
        field_key: &::vaelguard_core::FieldKey,
    ) -> Result<::vaelguard_core::VaultSecretField, ::vaelguard_core::StoreError> {
        self.get_secret_field_impl(scope_id, vault_id, secret_id, field_key)
            .await
    }
    async fn list_secret_fields(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
    ) -> Result<Vec<::vaelguard_core::VaultSecretField>, ::vaelguard_core::StoreError> {
        self.list_secret_fields_impl(scope_id, vault_id, secret_id)
            .await
    }
    async fn cas_update_stateful_field(
        &self,
        req: ::vaelguard_core::StatefulFieldAdvanceRequest,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.cas_update_stateful_field_impl(req).await
    }
    async fn advance_stateful_field(
        &self,
        req: ::vaelguard_core::StatefulFieldAdvanceRequest,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.cas_update_stateful_field_impl(req).await
    }
    async fn find_secret_ids_by_field(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        field_key: &::vaelguard_core::FieldKey,
        plain_digest: &[u8; 32],
    ) -> Result<Vec<::vaelguard_core::Id>, ::vaelguard_core::StoreError> {
        self.find_secret_ids_by_field_impl(scope_id, vault_id, field_key, plain_digest)
            .await
    }
    async fn set_secret_tags(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
        tags: &[::vaelguard_core::VaultSecretTag],
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.set_secret_tags_impl(
            scope_id,
            vault_id,
            secret_id,
            tags,
            expected_row_version,
            now,
            audit,
        )
        .await
    }
    async fn list_secret_tags(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
    ) -> Result<Vec<::vaelguard_core::VaultSecretTag>, ::vaelguard_core::StoreError> {
        self.list_secret_tags_impl(scope_id, vault_id, secret_id)
            .await
    }
    async fn find_secret_ids_by_tag(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        tag_key: &str,
        tag_value: Option<&str>,
    ) -> Result<Vec<::vaelguard_core::Id>, ::vaelguard_core::StoreError> {
        self.find_secret_ids_by_tag_impl(scope_id, vault_id, tag_key, tag_value)
            .await
    }
    async fn put_secret_attachment(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        attachment: &::vaelguard_core::VaultAttachment,
        expected_row_version: u64,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.put_secret_attachment_impl(scope_id, vault_id, attachment, expected_row_version, audit)
            .await
    }
    async fn list_secret_attachments(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
    ) -> Result<Vec<::vaelguard_core::VaultAttachmentMeta>, ::vaelguard_core::StoreError> {
        self.list_secret_attachments_impl(scope_id, vault_id, secret_id)
            .await
    }
    async fn get_secret_attachment(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
        attachment_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::VaultAttachment, ::vaelguard_core::StoreError> {
        self.get_secret_attachment_impl(scope_id, vault_id, secret_id, attachment_id)
            .await
    }
    async fn get_secret_attachment_by_name(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
        name: &::vaelguard_core::AttachmentKey,
    ) -> Result<::vaelguard_core::VaultAttachment, ::vaelguard_core::StoreError> {
        self.get_secret_attachment_by_name_impl(scope_id, vault_id, secret_id, name)
            .await
    }
    async fn delete_secret_attachment(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
        attachment_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.delete_secret_attachment_impl(
            scope_id,
            vault_id,
            secret_id,
            attachment_id,
            expected_row_version,
            now,
            audit,
        )
        .await
    }
    async fn list_secret_versions(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
    ) -> Result<Vec<::vaelguard_core::VaultSecretVersion>, ::vaelguard_core::StoreError> {
        self.list_secret_versions_impl(scope_id, vault_id, secret_id)
            .await
    }
    async fn list_secret_version_meta(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
    ) -> Result<Vec<::vaelguard_core::VaultSecretVersionMeta>, ::vaelguard_core::StoreError> {
        self.list_secret_version_meta_impl(scope_id, vault_id, secret_id)
            .await
    }
    async fn get_secret_version(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
        row_version: u64,
    ) -> Result<::vaelguard_core::VaultSecretVersion, ::vaelguard_core::StoreError> {
        self.get_secret_version_impl(scope_id, vault_id, secret_id, row_version)
            .await
    }
    async fn list_secret_version_fields(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
        row_version: u64,
    ) -> Result<Vec<::vaelguard_core::VaultSecretVersionField>, ::vaelguard_core::StoreError> {
        self.list_secret_version_fields_impl(scope_id, vault_id, secret_id, row_version)
            .await
    }
    async fn restore_secret_version(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
        row_version: u64,
        expected_row_version: u64,
        updated_by_kind: ::vaelguard_core::ActorKind,
        updated_by_id: Option<::vaelguard_core::Id>,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.restore_secret_version_impl(
            scope_id,
            vault_id,
            secret_id,
            row_version,
            expected_row_version,
            updated_by_kind,
            updated_by_id,
            now,
            audit,
        )
        .await
    }
    async fn create_cert(
        &self,
        scope_id: ::vaelguard_core::Id,
        cert: &::vaelguard_core::VaultCert,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.create_cert_impl(scope_id, cert, audit).await
    }
    async fn get_cert(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        cert_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::VaultCert, ::vaelguard_core::StoreError> {
        self.get_cert_impl(scope_id, vault_id, cert_id).await
    }
    async fn get_cert_meta(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        cert_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::VaultCertMeta, ::vaelguard_core::StoreError> {
        self.get_cert_meta_impl(scope_id, vault_id, cert_id).await
    }
    async fn list_certs(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        include_deleted: bool,
    ) -> Result<Vec<::vaelguard_core::VaultCertMeta>, ::vaelguard_core::StoreError> {
        self.list_certs_impl(scope_id, vault_id, include_deleted)
            .await
    }
    async fn update_cert(
        &self,
        scope_id: ::vaelguard_core::Id,
        cert: &::vaelguard_core::VaultCert,
        expected_row_version: u64,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.update_cert_impl(scope_id, cert, expected_row_version, audit)
            .await
    }
    async fn trash_cert(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        cert_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.trash_cert_impl(
            scope_id,
            vault_id,
            cert_id,
            expected_row_version,
            now,
            audit,
        )
        .await
    }
    async fn purge_cert(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        cert_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.purge_cert_impl(
            scope_id,
            vault_id,
            cert_id,
            expected_row_version,
            now,
            audit,
        )
        .await
    }
    async fn create_key(
        &self,
        scope_id: ::vaelguard_core::Id,
        key: &::vaelguard_core::VaultKey,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.create_key_impl(scope_id, key, audit).await
    }
    async fn get_key(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        key_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::VaultKey, ::vaelguard_core::StoreError> {
        self.get_key_impl(scope_id, vault_id, key_id).await
    }
    async fn get_key_meta(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        key_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::VaultKeyMeta, ::vaelguard_core::StoreError> {
        self.get_key_meta_impl(scope_id, vault_id, key_id).await
    }
    async fn list_keys(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        include_deleted: bool,
    ) -> Result<Vec<::vaelguard_core::VaultKeyMeta>, ::vaelguard_core::StoreError> {
        self.list_keys_impl(scope_id, vault_id, include_deleted)
            .await
    }
    async fn update_key(
        &self,
        scope_id: ::vaelguard_core::Id,
        key: &::vaelguard_core::VaultKey,
        expected_row_version: u64,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.update_key_impl(scope_id, key, expected_row_version, audit)
            .await
    }
    async fn revoke_key(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        key_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.revoke_key_impl(scope_id, vault_id, key_id, expected_row_version, now, audit)
            .await
    }
    async fn trash_key(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        key_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.trash_key_impl(scope_id, vault_id, key_id, expected_row_version, now, audit)
            .await
    }
    async fn purge_key(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        key_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.purge_key_impl(scope_id, vault_id, key_id, expected_row_version, now, audit)
            .await
    }
    async fn publish_template(
        &self,
        manifest: &::vaelguard_core::SecretTemplateManifest,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<(), ::vaelguard_core::StoreError> {
        self.publish_template_impl(manifest, audit).await
    }
    async fn get_template(
        &self,
        secret_type: &str,
        revision: i64,
    ) -> Result<::vaelguard_core::SecretTemplateManifest, ::vaelguard_core::StoreError> {
        self.get_template_impl(secret_type, revision).await
    }
    async fn list_templates(
        &self,
        owner_scope_id: Option<::vaelguard_core::Id>,
        include_retired: bool,
    ) -> Result<Vec<::vaelguard_core::SecretTemplateManifest>, ::vaelguard_core::StoreError> {
        self.list_templates_impl(owner_scope_id, include_retired)
            .await
    }
    async fn list_all_templates(
        &self,
        include_retired: bool,
    ) -> Result<Vec<::vaelguard_core::SecretTemplateManifest>, ::vaelguard_core::StoreError> {
        self.list_all_templates_impl(include_retired).await
    }
    async fn retire_template(
        &self,
        secret_type: &str,
        revision: i64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<(), ::vaelguard_core::StoreError> {
        self.retire_template_impl(secret_type, revision, now, audit)
            .await
    }
    async fn upsert_member(
        &self,
        member: &::vaelguard_core::VaultMember,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<(), ::vaelguard_core::StoreError> {
        self.upsert_member_impl(member, audit).await
    }
    async fn get_member(
        &self,
        scope_id: ::vaelguard_core::Id,
        principal_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::VaultMember, ::vaelguard_core::StoreError> {
        self.get_member_impl(scope_id, principal_id).await
    }
    async fn list_members(
        &self,
        scope_id: ::vaelguard_core::Id,
        include_revoked: bool,
    ) -> Result<Vec<::vaelguard_core::VaultMember>, ::vaelguard_core::StoreError> {
        self.list_members_impl(scope_id, include_revoked).await
    }
    async fn set_member_role_state(
        &self,
        scope_id: ::vaelguard_core::Id,
        principal_id: ::vaelguard_core::Id,
        role: ::vaelguard_core::MemberRole,
        state: ::vaelguard_core::MemberState,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<(), ::vaelguard_core::StoreError> {
        self.set_member_role_state_impl(
            scope_id,
            principal_id,
            role,
            state,
            expected_row_version,
            now,
            audit,
        )
        .await
    }
    async fn upsert_member_group(
        &self,
        group: &::vaelguard_core::VaultMemberGroup,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<(), ::vaelguard_core::StoreError> {
        self.upsert_member_group_impl(group, audit).await
    }
    async fn get_member_group(
        &self,
        scope_id: ::vaelguard_core::Id,
        group_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::VaultMemberGroup, ::vaelguard_core::StoreError> {
        self.get_member_group_impl(scope_id, group_id).await
    }
    async fn list_member_groups(
        &self,
        scope_id: ::vaelguard_core::Id,
    ) -> Result<Vec<::vaelguard_core::VaultMemberGroup>, ::vaelguard_core::StoreError> {
        self.list_member_groups_impl(scope_id).await
    }
    async fn delete_member_group(
        &self,
        scope_id: ::vaelguard_core::Id,
        group_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<(), ::vaelguard_core::StoreError> {
        self.delete_member_group_impl(scope_id, group_id, expected_row_version, now, audit)
            .await
    }
    async fn add_member_group_member(
        &self,
        scope_id: ::vaelguard_core::Id,
        group_id: ::vaelguard_core::Id,
        principal_id: ::vaelguard_core::Id,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<(), ::vaelguard_core::StoreError> {
        self.add_member_group_member_impl(scope_id, group_id, principal_id, audit)
            .await
    }
    async fn remove_member_group_member(
        &self,
        scope_id: ::vaelguard_core::Id,
        group_id: ::vaelguard_core::Id,
        principal_id: ::vaelguard_core::Id,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<(), ::vaelguard_core::StoreError> {
        self.remove_member_group_member_impl(scope_id, group_id, principal_id, audit)
            .await
    }
    async fn list_member_group_members(
        &self,
        scope_id: ::vaelguard_core::Id,
        group_id: ::vaelguard_core::Id,
    ) -> Result<Vec<::vaelguard_core::Id>, ::vaelguard_core::StoreError> {
        self.list_member_group_members_impl(scope_id, group_id)
            .await
    }
    async fn create_grant(
        &self,
        scope_id: ::vaelguard_core::Id,
        grant: &::vaelguard_core::VaultGrant,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.create_grant_impl(scope_id, grant, audit).await
    }
    async fn get_grant(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        grant_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::VaultGrant, ::vaelguard_core::StoreError> {
        self.get_grant_impl(scope_id, vault_id, grant_id).await
    }
    async fn list_grants(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
    ) -> Result<Vec<::vaelguard_core::VaultGrant>, ::vaelguard_core::StoreError> {
        self.list_grants_impl(scope_id, vault_id).await
    }
    async fn revoke_grant(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        grant_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.revoke_grant_impl(
            scope_id,
            vault_id,
            grant_id,
            expected_row_version,
            now,
            audit,
        )
        .await
    }
    async fn evaluate_permissions(
        &self,
        req: &::vaelguard_core::EvalGrantRequest,
    ) -> Result<Vec<::vaelguard_core::VaultCapability>, ::vaelguard_core::StoreError> {
        self.evaluate_permissions_impl(req).await
    }
    async fn evaluate_effective_grants(
        &self,
        req: &::vaelguard_core::EvalGrantRequest,
    ) -> Result<
        (
            Vec<::vaelguard_core::VaultCapability>,
            Vec<::vaelguard_core::VaultCapability>,
        ),
        ::vaelguard_core::StoreError,
    > {
        self.evaluate_effective_grants_impl(req).await
    }
    async fn create_member_share(
        &self,
        share: &::vaelguard_core::VaultMemberShare,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<(), ::vaelguard_core::StoreError> {
        self.create_member_share_impl(share, audit).await
    }
    async fn get_member_share(
        &self,
        scope_id: ::vaelguard_core::Id,
        share_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::VaultMemberShare, ::vaelguard_core::StoreError> {
        self.get_member_share_impl(scope_id, share_id).await
    }
    async fn peek_member_share_by_digest(
        &self,
        scope_id: ::vaelguard_core::Id,
        token_digest: &::vaelguard_core::KeyBytes,
    ) -> Result<::vaelguard_core::VaultMemberShare, ::vaelguard_core::StoreError> {
        self.peek_member_share_by_digest_impl(scope_id, token_digest)
            .await
    }
    async fn revoke_member_share(
        &self,
        scope_id: ::vaelguard_core::Id,
        share_id: ::vaelguard_core::Id,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<(), ::vaelguard_core::StoreError> {
        self.revoke_member_share_impl(scope_id, share_id, now, audit)
            .await
    }
    async fn redeem_member_share(
        &self,
        req: &::vaelguard_core::RedeemMemberShareRequest,
    ) -> Result<::vaelguard_core::MemberShareRedemption, ::vaelguard_core::StoreError> {
        self.redeem_member_share_impl(req).await
    }
    async fn upsert_agent_policy(
        &self,
        scope_id: ::vaelguard_core::Id,
        policy: &::vaelguard_core::VaultAgentPolicy,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.upsert_agent_policy_impl(scope_id, policy, audit).await
    }
    async fn get_agent_policy(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        policy_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::VaultAgentPolicy, ::vaelguard_core::StoreError> {
        self.get_agent_policy_impl(scope_id, vault_id, policy_id)
            .await
    }
    async fn list_agent_policies(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        include_revoked: bool,
    ) -> Result<Vec<::vaelguard_core::VaultAgentPolicy>, ::vaelguard_core::StoreError> {
        self.list_agent_policies_impl(scope_id, vault_id, include_revoked)
            .await
    }
    async fn revoke_agent_policy(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        policy_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
        self.revoke_agent_policy_impl(
            scope_id,
            vault_id,
            policy_id,
            expected_row_version,
            now,
            audit,
        )
        .await
    }
    async fn create_agent_token(
        &self,
        scope_id: ::vaelguard_core::Id,
        token: &::vaelguard_core::VaultAgentToken,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<(), ::vaelguard_core::StoreError> {
        self.create_agent_token_impl(scope_id, token, audit).await
    }
    async fn list_agent_tokens(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        include_revoked: bool,
    ) -> Result<Vec<::vaelguard_core::VaultAgentToken>, ::vaelguard_core::StoreError> {
        self.list_agent_tokens_impl(scope_id, vault_id, include_revoked)
            .await
    }
    async fn revoke_agent_token(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        token_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<(), ::vaelguard_core::StoreError> {
        self.revoke_agent_token_impl(
            scope_id,
            vault_id,
            token_id,
            expected_row_version,
            now,
            audit,
        )
        .await
    }
    async fn verify_and_consume_agent_token(
        &self,
        req: &::vaelguard_core::AgentTokenConsumeRequest,
    ) -> Result<::vaelguard_core::AgentTokenConsumeResult, ::vaelguard_core::StoreError> {
        self.verify_and_consume_agent_token_impl(req).await
    }
    async fn verify_and_consume_agent_token_batch(
        &self,
        reqs: &[::vaelguard_core::AgentTokenConsumeRequest],
    ) -> Result<::vaelguard_core::AgentTokenConsumeResult, ::vaelguard_core::StoreError> {
        self.verify_and_consume_agent_token_batch_impl(reqs).await
    }
    async fn verify_agent_token_status(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        token_prefix: &str,
        presented_token_hash: &::vaelguard_core::KeyBytes,
        now: ::vaelguard_core::Timestamp,
    ) -> Result<::vaelguard_core::VaultAgentToken, ::vaelguard_core::StoreError> {
        self.verify_agent_token_status_impl(
            scope_id,
            vault_id,
            token_prefix,
            presented_token_hash,
            now,
        )
        .await
    }
    async fn append_audit(
        &self,
        audit: ::vaelguard_core::VaultAuditInput,
    ) -> Result<::vaelguard_core::VaultAudit, ::vaelguard_core::StoreError> {
        self.append_audit_impl(audit).await
    }
    async fn list_audit(
        &self,
        chain_scope: ::vaelguard_core::Id,
        vault_id: Option<::vaelguard_core::Id>,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<::vaelguard_core::VaultAudit>, ::vaelguard_core::StoreError> {
        self.list_audit_impl(chain_scope, vault_id, after_seq, limit)
            .await
    }
    async fn list_changes(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        after_sync_seq: u64,
        limit: usize,
    ) -> Result<Vec<::vaelguard_core::VaultChangeLog>, ::vaelguard_core::StoreError> {
        self.list_changes_impl(scope_id, vault_id, after_sync_seq, limit)
            .await
    }
    async fn upsert_sync_cursor(
        &self,
        cursor: &::vaelguard_core::VaultSyncCursor,
    ) -> Result<(), ::vaelguard_core::StoreError> {
        self.upsert_sync_cursor_impl(cursor).await
    }
    async fn get_sync_cursor(
        &self,
        scope_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        device_id: ::vaelguard_core::Id,
    ) -> Result<Option<::vaelguard_core::VaultSyncCursor>, ::vaelguard_core::StoreError> {
        self.get_sync_cursor_impl(scope_id, vault_id, device_id)
            .await
    }
    async fn create_local_unlock_slot(
        &self,
        slot: &::vaelguard_core::VaultLocalUnlockSlot,
    ) -> Result<(), ::vaelguard_core::StoreError> {
        self.create_local_unlock_slot_impl(slot).await
    }
    async fn list_local_unlock_slots(
        &self,
    ) -> Result<Vec<::vaelguard_core::VaultLocalUnlockSlot>, ::vaelguard_core::StoreError> {
        self.list_local_unlock_slots_impl().await
    }
    async fn get_local_unlock_slot(
        &self,
        slot_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::VaultLocalUnlockSlot, ::vaelguard_core::StoreError> {
        self.get_local_unlock_slot_impl(slot_id).await
    }
    async fn revoke_local_unlock_slot(
        &self,
        slot_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
    ) -> Result<(), ::vaelguard_core::StoreError> {
        self.revoke_local_unlock_slot_impl(slot_id, expected_row_version, now)
            .await
    }
}

/// Re-exported DEK-epoch batch reseal surface.
pub use audit_sync::{DekEpochReseal, MAX_DEK_RESEAL_BATCH};
