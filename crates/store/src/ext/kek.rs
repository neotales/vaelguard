//! Coordinated, dialect-native KEK rewrap on the vault database.
#![allow(clippy::missing_errors_doc)]

use std::collections::HashSet;

use neotales_dbapi::query::prelude::{Expr, Select, Update, col};
use neotales_dbapi::{DbType, RowLimit};
use vaelguard_core::{Id, StoreError, StoreFormat, Timestamp, VaultAuditInput};

use crate::params::{bytes, id, map_db_error, opt_bytes, read_u64, text, ts_p, u64_p};
use crate::provider::{VaultSessionProvider, acquire_dialect_session};
use crate::tx_helpers::{append_audit_row, lock_vault_meta};
use crate::{DbapiVaultStore, DialectTx};

use super::remote::KdbxBlob;

/// A CA key replacement; revoked issuers participate too.
pub struct CaKeyRewrap {
    /// Issuer identifier.
    pub id: Id,
    /// Expected persisted revision.
    pub row_version: u64,
    /// Replacement sealed private key.
    pub cipher: Vec<u8>,
}

/// A wrapped-response ciphertext re-sealed for its *new* revision (expected + 1).
pub struct WrappedResponseRewrap {
    /// Row identifier.
    pub id: Id,
    /// Revision after rewrap; the payload AAD binds this value.
    pub row_version: u64,
    /// Replacement sealed canonical JSON payload.
    pub payload_cipher: Vec<u8>,
}

/// Complete scope snapshot prepared while holding the server KEK write lease.
#[derive(Default)]
pub struct KekRewrap {
    /// Non-revoked `ServerKek` slots: identifier, expected revision, ciphertext.
    pub slots: Vec<(Id, u64, Vec<u8>)>,
    /// All X.509 issuers, including revoked issuers.
    pub pki: Vec<CaKeyRewrap>,
    /// All SSH issuers, including revoked issuers.
    pub ssh: Vec<CaKeyRewrap>,
    /// Live KDBX rows sealed for their *new* revision (expected + 1).
    pub kdbx: Vec<KdbxBlob>,
}

/// Distinguish a rolled-back preparation failure from an unknown COMMIT outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KekRewrapError {
    /// Transaction did not reach COMMIT.
    Store(StoreError),
    /// COMMIT was dispatched but its success could not be established.
    CommitUncertain,
}

impl From<StoreError> for KekRewrapError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

fn scope(table: &str, scope_id: Id, now: Timestamp) -> Result<Select, StoreError> {
    // `vault_key_slot` carries no `scope_id` column (its scope is derived
    // through the owning vault); counting it by a `scope_id` predicate would
    // silently match zero rows on SQLite (double-quoted string fallback).
    if table == "vault_key_slot" {
        return Ok(Select::from_table(
            neotales_dbapi::query::prelude::tbl("vault_key_slot").as_("s"),
        )
        .select(Expr::count_all().as_("cnt"))
        .inner_join(
            neotales_dbapi::query::prelude::tbl("vault").as_("v"),
            neotales_dbapi::query::prelude::qcol("v", "id")
                .eq(neotales_dbapi::query::prelude::qcol("s", "vault_id")),
        )
        .where_eq(
            neotales_dbapi::query::prelude::qcol("v", "scope_id"),
            id(scope_id).value().clone(),
        )
        .where_eq(
            neotales_dbapi::query::prelude::qcol("s", "principal_kind"),
            "server_kek",
        )
        .where_ne(
            neotales_dbapi::query::prelude::qcol("s", "status"),
            "revoked",
        ));
    }
    let q = Select::from_table(table)
        .select(Expr::count_all().as_("cnt"))
        .where_eq("scope_id", id(scope_id).value().clone());
    Ok(match table {
        "vault_kdbx_blob" => q.where_null("deleted_at"),
        "vault_wrapped_response" => q
            .where_null("consumed_at")
            .where_gt("expires_at", ts_p(now)?.value().clone()),
        _ => q,
    })
}

async fn check_count(
    tx: &mut DialectTx<'_>,
    table: &str,
    scope_id: Id,
    expected: usize,
    now: Timestamp,
) -> Result<(), StoreError> {
    let r = tx
        .fetch_first_query_async(
            &scope(table, scope_id, now)?,
            RowLimit::new(1, 256).map_err(map_db_error)?,
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::Store)?;
    if read_u64(&r, "cnt")? != u64::try_from(expected).map_err(|_| StoreError::Invalid)? {
        return Err(StoreError::Conflict);
    }
    Ok(())
}

fn versioned_replacement(
    table: &str,
    scope_id: Id,
    key: Id,
    expected: u64,
) -> Result<Update, StoreError> {
    // Reject signed SQL integer overflow before executing any revision increment.
    u64_p(expected.checked_add(1).ok_or(StoreError::Invalid)?)?;
    Ok(Update::table(table)
        .set("row_version", col("row_version").plus(1_i64))
        .where_eq("scope_id", id(scope_id).value().clone())
        .where_eq("id", id(key).value().clone())
        .where_eq("row_version", u64_p(expected)?.value().clone()))
}

fn replacement(
    table: &str,
    scope_id: Id,
    key: Id,
    expected: u64,
    now: Timestamp,
) -> Result<Update, StoreError> {
    Ok(versioned_replacement(table, scope_id, key, expected)?
        .set("updated_at", ts_p(now)?.value().clone()))
}

async fn apply(tx: &mut DialectTx<'_>, q: Update) -> Result<(), StoreError> {
    if tx
        .execute_query_async(&q, None)
        .await
        .map_err(map_db_error)?
        != 1
    {
        // The update is CAS-guarded on the expected `row_version`; zero
        // affected rows means that precondition no longer holds.
        return Err(StoreError::PreconditionFailed);
    }
    Ok(())
}

impl<P: VaultSessionProvider> DbapiVaultStore<P> {
    /// Wait for any prior in-flight KEK transaction to settle before a fresh
    /// verification scan. Roll back the no-op barrier instead of committing it.
    pub async fn kek_recovery_barrier(&self) -> Result<(), StoreError> {
        if self.provider().store_format() == StoreFormat::LocalSqlite {
            return Err(StoreError::Unsupported);
        }
        let mut session = acquire_dialect_session(self.provider()).await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        tx.rollback_async().await.map_err(map_db_error)
    }

    /// Rewrap every KEK-backed table and append the hash-chained audit in ONE
    /// transaction. Count/CAS/audit failures roll back all changes. A COMMIT
    /// transport error has an unknown outcome; callers must fail closed.
    /// Callers must fence creation and sealing with the server KEK write lease.
    ///
    /// This compatibility entry point applies no wrapped-response replacements.
    ///
    /// # Errors
    /// See [`Self::rewrap_all_server_kek_with_wrapped`].
    pub async fn rewrap_all_server_kek(
        &self,
        scope_id: Id,
        kek_id: &str,
        plan: &KekRewrap,
        now: Timestamp,
        audit: VaultAuditInput,
    ) -> Result<u64, KekRewrapError> {
        self.rewrap_all_server_kek_with_wrapped(scope_id, kek_id, plan, &[], now, audit)
            .await
    }

    /// Rewrap every KEK-backed table plus active wrapped responses and append the
    /// hash-chained audit in ONE transaction. Count/CAS/audit failures roll back all
    /// changes. A COMMIT transport error has an unknown outcome; callers must fail closed.
    /// Callers must fence creation and sealing with the server KEK write lease.
    #[allow(clippy::too_many_lines)]
    pub async fn rewrap_all_server_kek_with_wrapped(
        &self,
        scope_id: Id,
        kek_id: &str,
        plan: &KekRewrap,
        wrapped: &[WrappedResponseRewrap],
        now: Timestamp,
        audit: VaultAuditInput,
    ) -> Result<u64, KekRewrapError> {
        if self.provider().store_format() == StoreFormat::LocalSqlite {
            return Err(StoreError::Unsupported.into());
        }
        if audit.scope_id != Some(scope_id) {
            return Err(StoreError::Invalid.into());
        }
        // Duplicate row identities in any plan table would double-apply a
        // CAS (or mask a missing row) inside the coordinated transaction.
        let mut seen_slots: HashSet<Id> = HashSet::new();
        for (slot_id, _, _) in &plan.slots {
            if !seen_slots.insert(*slot_id) {
                return Err(StoreError::Invalid.into());
            }
        }
        let mut seen_pki: HashSet<Id> = HashSet::new();
        for row in &plan.pki {
            if !seen_pki.insert(row.id) {
                return Err(StoreError::Invalid.into());
            }
        }
        let mut seen_ssh: HashSet<Id> = HashSet::new();
        for row in &plan.ssh {
            if !seen_ssh.insert(row.id) {
                return Err(StoreError::Invalid.into());
            }
        }
        let mut seen_kdbx: HashSet<Id> = HashSet::new();
        for row in &plan.kdbx {
            if !seen_kdbx.insert(row.id) {
                return Err(StoreError::Invalid.into());
            }
        }
        let mut seen_wrapped: HashSet<Id> = HashSet::new();
        for row in wrapped {
            if !seen_wrapped.insert(row.id) {
                return Err(StoreError::Invalid.into());
            }
        }
        let slot_count = u64::try_from(plan.slots.len()).map_err(|_| StoreError::Invalid)?;
        let mut session = acquire_dialect_session(self.provider()).await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        // Match extension mutation serialization, and acquire SQLite's write
        // reservation before any reads (generic pools begin deferred transactions).
        lock_vault_meta(&mut tx).await?;
        for (table, len) in [
            ("vault_key_slot", plan.slots.len()),
            ("vault_pki_ca", plan.pki.len()),
            ("vault_ssh_ca", plan.ssh.len()),
            ("vault_kdbx_blob", plan.kdbx.len()),
            ("vault_wrapped_response", wrapped.len()),
        ] {
            check_count(&mut tx, table, scope_id, len, now).await?;
        }
        for (key, expected, cipher) in &plan.slots {
            // `vault_key_slot` has no `scope_id` column: resolve the owning
            // vault through the scope join, then CAS on (vault_id, id).
            u64_p(expected.checked_add(1).ok_or(StoreError::Invalid)?)?;
            let vault_row = tx
                .fetch_first_query_async(
                    &Select::from_table(
                        neotales_dbapi::query::prelude::tbl("vault_key_slot").as_("s"),
                    )
                    .select(neotales_dbapi::query::prelude::qcol("s", "vault_id"))
                    .inner_join(
                        neotales_dbapi::query::prelude::tbl("vault").as_("v"),
                        neotales_dbapi::query::prelude::qcol("v", "id")
                            .eq(neotales_dbapi::query::prelude::qcol("s", "vault_id")),
                    )
                    .where_eq(
                        neotales_dbapi::query::prelude::qcol("v", "scope_id"),
                        id(scope_id).value().clone(),
                    )
                    .where_eq(
                        neotales_dbapi::query::prelude::qcol("s", "id"),
                        id(*key).value().clone(),
                    ),
                    RowLimit::new(1, 256).map_err(map_db_error)?,
                )
                .await
                .map_err(map_db_error)?
                .ok_or(StoreError::Conflict)?;
            let vault_id = crate::params::read_id(&vault_row, "vault_id")?;
            let q = Update::table("vault_key_slot")
                .set("row_version", col("row_version").plus(1_i64))
                .set("updated_at", ts_p(now)?.value().clone())
                .set("wrapped_key", bytes(cipher).value().clone())
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("id", id(*key).value().clone())
                .where_eq("row_version", u64_p(*expected)?.value().clone())
                .where_eq("principal_kind", "server_kek")
                .where_ne("status", "revoked");
            apply(&mut tx, q).await?;
        }
        for (table, rows) in [("vault_pki_ca", &plan.pki), ("vault_ssh_ca", &plan.ssh)] {
            for row in rows {
                let q = replacement(table, scope_id, row.id, row.row_version, now)?
                    .set("kek_id", text(kek_id).value().clone())
                    .set("ca_key_cipher", bytes(&row.cipher).value().clone());
                apply(&mut tx, q).await?;
            }
        }
        for row in &plan.kdbx {
            if row.scope_id != scope_id || row.kek_id != kek_id {
                return Err(StoreError::Invalid.into());
            }
            let expected = row.row_version.checked_sub(1).ok_or(StoreError::Invalid)?;
            let mut q = replacement("vault_kdbx_blob", scope_id, row.id, expected, now)?
                .set("kek_id", text(kek_id).value().clone())
                .set("blob_cipher", bytes(&row.blob_cipher).value().clone())
                .set(
                    "passphrase_cipher",
                    bytes(&row.passphrase_cipher).value().clone(),
                )
                .set("sha256", bytes(&row.sha256).value().clone())
                .where_eq("backend_name", text(&row.backend_name).value().clone())
                .where_null("deleted_at");
            q = match &row.keyfile_cipher {
                Some(v) => q.set("keyfile_cipher", opt_bytes(Some(v)).value().clone()),
                None => q.set_typed_null("keyfile_cipher", DbType::Bytes),
            };
            apply(&mut tx, q).await?;
        }
        for row in wrapped {
            let expected = row.row_version.checked_sub(1).ok_or(StoreError::Invalid)?;
            let q = versioned_replacement("vault_wrapped_response", scope_id, row.id, expected)?
                .set("kek_id", text(kek_id).value().clone())
                .set("payload_cipher", bytes(&row.payload_cipher).value().clone())
                .where_null("consumed_at")
                .where_gt("expires_at", ts_p(now)?.value().clone());
            apply(&mut tx, q).await?;
        }
        append_audit_row(&mut tx, audit).await?;
        tx.commit_async()
            .await
            .map_err(|_| KekRewrapError::CommitUncertain)?;
        // Preserve the HTTP response's historical slot count.
        Ok(slot_count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use neotales_dbapi::query::Query;
    use neotales_dbapi::{Dialect, QueryOptions};

    #[test]
    fn rewrap_queries_render_with_native_bindings_for_every_portable_dialect() {
        let scope_id = Id::now_v7();
        for dialect in crate::PORTABLE_DIALECTS {
            for table in [
                "vault_key_slot",
                "vault_pki_ca",
                "vault_ssh_ca",
                "vault_kdbx_blob",
                "vault_wrapped_response",
            ] {
                let query = scope(table, scope_id, Timestamp::now_utc())
                    .unwrap()
                    .render(dialect)
                    .unwrap();
                let options = QueryOptions::new().bind_all(query.parameters());
                let (sql, params) = options.resolve_for_dialect(query.sql(), dialect).unwrap();
                assert_eq!(sql, query.sql());
                assert_eq!(params, query.parameters());
                let update =
                    replacement(table, scope_id, Id::now_v7(), 7, Timestamp::now_utc()).unwrap();
                let update = match table {
                    "vault_key_slot" => update
                        .set("wrapped_key", vec![1u8; 80])
                        .where_eq("principal_kind", "server_kek")
                        .where_ne("status", "revoked"),
                    "vault_kdbx_blob" => update
                        .set("kek_id", "next")
                        .set("blob_cipher", vec![1u8; 80])
                        .set("passphrase_cipher", vec![1u8; 80])
                        .set_typed_null("keyfile_cipher", DbType::Bytes)
                        .set("sha256", vec![1u8; 32])
                        .where_eq("backend_name", "database")
                        .where_null("deleted_at"),
                    "vault_wrapped_response" => {
                        versioned_replacement("vault_wrapped_response", scope_id, Id::now_v7(), 7)
                            .unwrap()
                            .set("kek_id", "next")
                            .set("payload_cipher", vec![1u8; 80])
                            .where_null("consumed_at")
                    }
                    _ => update
                        .set("kek_id", "next")
                        .set("ca_key_cipher", vec![1u8; 80]),
                };
                let query = update.render(dialect).unwrap();
                let options = QueryOptions::new().bind_all(query.parameters());
                let (sql, params) = options.resolve_for_dialect(query.sql(), dialect).unwrap();
                assert_eq!(sql, query.sql());
                assert_eq!(params, query.parameters());
                assert!(!sql.contains("RETURNING"));
                match dialect {
                    Dialect::Postgres => assert!(sql.contains("$1")),
                    Dialect::Mssql => assert!(sql.contains("@P1")),
                    _ => {}
                }
            }
        }
        assert!(
            replacement(
                "vault_pki_ca",
                scope_id,
                Id::now_v7(),
                u64::try_from(i64::MAX).unwrap(),
                Timestamp::now_utc()
            )
            .is_err()
        );
    }
}
