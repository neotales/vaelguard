//! Dialect-neutral transactional helpers: `sync_seq` increments, `vault_change_log`,
//! `vault_audit` chaining (with PostgreSQL advisory transaction lock serialization),
//! folder ancestor lineage checks, and `vault_grant` ACL evaluation.

#![allow(missing_docs, clippy::missing_errors_doc)]

use std::collections::{BTreeSet, HashSet};

use neotales_dbapi::query::prelude::{Expr, Insert, LockMode, Select, Update, col};
use neotales_dbapi::{QueryOptions, RowLimit};
use sha2::{Digest, Sha256};
use vaelguard_core::{
    ChangeEntityKind, ChangeOp, EvalGrantRequest, GrantEffect, Id, StoreError, Timestamp,
    VaultAudit, VaultAuditInput, VaultCapability, VaultSecretKind, parse_canonical_permissions,
};

use crate::dialect::SqlDialect;
use crate::params::{
    bytes, i64_p, id, map_db_error, opt_id, opt_text, read_id, read_opt_id, read_opt_ts, read_u64,
    text, ts_p, u64_p,
};
use crate::provider::DialectTx;

/// Maximum folder nesting depth (`8`).
pub use vaelguard_core::MAX_FOLDER_DEPTH;

/// Stable 64-bit PostgreSQL transaction advisory lock key for serializing `vault_audit` appends
/// per `chain_scope` (including the all-zeroes global scope).
fn pg_audit_lock_key(chain_scope: Id) -> i64 {
    let mut h = Sha256::new();
    h.update(b"vaelguard:pg_audit_chain_lock:v1:");
    h.update(chain_scope.as_bytes());
    let digest = h.finalize();
    let mut bytes8 = [0u8; 8];
    bytes8.copy_from_slice(&digest[..8]);
    i64::from_le_bytes(bytes8)
}

/// Transaction-owned barrier shared by KEK writes, rotation, and recovery.
/// A dropped client future cannot release this lock ahead of database COMMIT.
pub async fn lock_vault_meta(tx: &mut DialectTx<'_>) -> Result<(), StoreError> {
    tx.execute_query_async(
        &Update::table("vault_meta")
            .set("updated_at", col("updated_at"))
            .where_eq("singleton", 1_i64),
        None,
    )
    .await
    .map_err(map_db_error)?;
    tx.fetch_first_query_async(
        &Select::from_table("vault_meta")
            .select("singleton")
            .where_eq("singleton", 1_i64),
        RowLimit::new(1, 256).map_err(map_db_error)?,
    )
    .await
    .map_err(map_db_error)?
    .ok_or(StoreError::CorruptSchema)?;
    Ok(())
}

/// Atomically increment `vault.sync_seq` inside an active write transaction.
pub async fn bump_sync_seq(
    tx: &mut DialectTx<'_>,
    tenant_id: Id,
    vault_id: Id,
    now: Timestamp,
) -> Result<u64, StoreError> {
    let now_p = ts_p(now)?;
    let params = [now_p, id(tenant_id), id(vault_id)];
    let update = Update::table("vault")
        .set("sync_seq", col("sync_seq").plus(1_i64))
        .set("updated_at", params[0].value().clone())
        .set("row_version", col("row_version").plus(1_i64))
        .where_eq("tenant_id", params[1].value().clone())
        .where_eq("id", params[2].value().clone())
        .where_null("deleted_at");
    match tx.dialect() {
        SqlDialect::Sqlite | SqlDialect::Postgres | SqlDialect::LibSql | SqlDialect::D1 => {
            let row = tx
                .fetch_first_query_async(
                    &update.returning("sync_seq"),
                    RowLimit::new(1, 1024).map_err(map_db_error)?,
                )
                .await
                .map_err(map_db_error)?
                .ok_or(StoreError::NotFound)?;
            read_u64(&row, "sync_seq")
        }
        SqlDialect::Mssql => {
            let row = tx
                .fetch_first_async(
                    "UPDATE vault SET sync_seq = sync_seq + 1, updated_at = ?1, row_version = row_version + 1 \
                     OUTPUT INSERTED.sync_seq \
                     WHERE tenant_id = ?2 AND id = ?3 AND deleted_at IS NULL",
                    QueryOptions::new()
                        .bind_all(&params)
                        .limit(RowLimit::new(1, 1024).map_err(map_db_error)?),
                )
                .await
                .map_err(map_db_error)?
                .ok_or(StoreError::NotFound)?;
            read_u64(&row, "sync_seq")
        }
        SqlDialect::MySql | SqlDialect::MariaDb => {
            let affected = tx
                .execute_query_async(&update, None)
                .await
                .map_err(map_db_error)?;
            if affected == 0 {
                return Err(StoreError::NotFound);
            }
            let row = tx
                .fetch_first_query_async(
                    &Select::from_table("vault")
                        .select("sync_seq")
                        .where_eq("tenant_id", id(tenant_id).value().clone())
                        .where_eq("id", id(vault_id).value().clone())
                        .where_null("deleted_at"),
                    RowLimit::new(1, 1024).map_err(map_db_error)?,
                )
                .await
                .map_err(map_db_error)?
                .ok_or(StoreError::NotFound)?;
            read_u64(&row, "sync_seq")
        }
    }
}

/// Insert a metadata-only entry or tombstone into `vault_change_log`.
#[allow(clippy::too_many_arguments)]
pub async fn insert_change_log(
    tx: &mut DialectTx<'_>,
    vault_id: Id,
    sync_seq: u64,
    tenant_id: Id,
    folder_id: Option<Id>,
    entity_kind: ChangeEntityKind,
    entity_id: Id,
    secret_kind: Option<VaultSecretKind>,
    op: ChangeOp,
    now: Timestamp,
) -> Result<(), StoreError> {
    let params = [
        id(vault_id),
        u64_p(sync_seq)?,
        id(tenant_id),
        opt_id(folder_id),
        text(entity_kind.as_str()),
        id(entity_id),
        opt_text(secret_kind.map(VaultSecretKind::as_str)),
        text(op.as_str()),
        ts_p(now)?,
    ];
    tx.execute_query_async(
        &Insert::into("vault_change_log")
            .columns([
                "vault_id",
                "sync_seq",
                "tenant_id",
                "folder_id",
                "entity_kind",
                "entity_id",
                "item_kind",
                "op",
                "created_at",
            ])
            .values(params.iter().map(|p| p.value().clone()).collect::<Vec<_>>()),
        None,
    )
    .await
    .map_err(map_db_error)?;
    Ok(())
}

/// Append a hash-chained row to `vault_audit` inside an active write transaction.
///
/// On PostgreSQL (`READ COMMITTED`), acquires `pg_advisory_xact_lock` on the stable domain-keyed
/// `chain_scope` BEFORE reading the current chain tail so concurrent appends serialize cleanly
/// without `chain_seq` conflicts.
#[allow(clippy::too_many_lines)]
pub async fn insert_audit_in_tx(
    tx: &mut DialectTx<'_>,
    input: VaultAuditInput,
) -> Result<VaultAudit, StoreError> {
    input.validate()?;
    let chain_scope = input.chain_scope();

    match tx.dialect() {
        SqlDialect::Postgres => {
            let lock_params = [i64_p(pg_audit_lock_key(chain_scope))];
            let _ = tx
                .fetch_first_async(
                    "SELECT 1::bigint AS ok FROM (SELECT pg_advisory_xact_lock(?1)) AS _lock",
                    QueryOptions::new()
                        .bind_all(&lock_params)
                        .limit(RowLimit::new(1, 256).map_err(map_db_error)?),
                )
                .await
                .map_err(map_db_error)?;
        }
        SqlDialect::MySql | SqlDialect::MariaDb | SqlDialect::Mssql => {
            // Transaction-scoped row locking works through the generic driver;
            // it neither leaks GET_LOCK leases nor needs a blocked MSSQL batch.
            lock_vault_meta(tx).await?;
        }
        SqlDialect::Sqlite | SqlDialect::LibSql | SqlDialect::D1 => {}
    }

    let mut tail_query = Select::from_table("vault_audit")
        .select(["chain_seq", "entry_hash"])
        .where_eq("chain_scope", id(chain_scope).value().clone())
        .order_desc("chain_seq")
        .limit(1);
    if matches!(tx.dialect(), SqlDialect::MySql | SqlDialect::MariaDb) {
        // InnoDB locking reads see the current tail even if a caller established
        // a REPEATABLE READ snapshot before obtaining the singleton lock.
        tail_query = tail_query.lock(LockMode::ForUpdate);
    }
    let tail = tx
        .fetch_first_query_async(&tail_query, RowLimit::new(1, 4096).map_err(map_db_error)?)
        .await
        .map_err(map_db_error)?;

    let (chain_seq, prev_hash) = if let Some(row) = tail {
        let prev_seq = read_u64(&row, "chain_seq")?;
        let raw_hash: Vec<u8> = row.read("entry_hash").map_err(map_db_error)?;
        let hash: [u8; 32] = raw_hash.try_into().map_err(|_| StoreError::Corrupt)?;
        (prev_seq.checked_add(1).ok_or(StoreError::Conflict)?, hash)
    } else {
        (1u64, [0u8; 32])
    };

    let entry_hash = VaultAudit::compute_entry_hash(&input, chain_scope, chain_seq, &prev_hash)?;
    let created_ts = ts_p(input.created_at)?;
    let params = [
        id(input.id),
        id(chain_scope),
        u64_p(chain_seq)?,
        opt_id(input.tenant_id),
        opt_id(input.vault_id),
        text(input.actor_kind.as_str()),
        opt_id(input.actor_id),
        opt_id(input.token_id),
        text(&input.action),
        opt_text(input.subject_kind.as_deref()),
        opt_id(input.subject_id),
        text(input.outcome.as_str()),
        opt_text(input.ip.as_deref()),
        opt_text(input.user_agent.as_deref()),
        opt_text(input.detail_code.as_deref()),
        bytes(&prev_hash),
        bytes(&entry_hash),
        created_ts,
    ];
    let inserted = tx
        .execute_query_async(
            &Insert::into("vault_audit")
                .columns([
                    "id",
                    "chain_scope",
                    "chain_seq",
                    "tenant_id",
                    "vault_id",
                    "actor_kind",
                    "actor_id",
                    "token_id",
                    "action",
                    "subject_kind",
                    "subject_id",
                    "outcome",
                    "ip",
                    "user_agent",
                    "detail_code",
                    "prev_hash",
                    "entry_hash",
                    "created_at",
                ])
                .values(params.iter().map(|p| p.value().clone()).collect::<Vec<_>>()),
            None,
        )
        .await
        .map_err(map_db_error)?;
    if inserted != 1 {
        // A trigger may suppress an insert without reporting a statement error.
        return Err(StoreError::Store);
    }

    Ok(VaultAudit {
        id: input.id,
        chain_scope,
        chain_seq,
        tenant_id: input.tenant_id,
        vault_id: input.vault_id,
        actor_kind: input.actor_kind,
        actor_id: input.actor_id,
        token_id: input.token_id,
        action: input.action,
        subject_kind: input.subject_kind,
        subject_id: input.subject_id,
        outcome: input.outcome,
        ip: input.ip,
        user_agent: input.user_agent,
        detail_code: input.detail_code,
        prev_hash,
        entry_hash,
        created_at: input.created_at,
    })
}

/// Verify destination `parent_id` exists in the same `(tenant_id, vault_id)` with `deleted_at IS NULL`,
/// contains no cycle with `moving_folder_id`, and stays within `MAX_FOLDER_DEPTH = 8`.
///
/// Returns the depth of `parent_id` (`1` for a top-level folder).
pub async fn verify_folder_lineage(
    tx: &mut DialectTx<'_>,
    tenant_id: Id,
    vault_id: Id,
    parent_id: Id,
    moving_folder_id: Option<Id>,
) -> Result<usize, StoreError> {
    let mut visited = HashSet::new();
    if let Some(moving) = moving_folder_id {
        if moving == parent_id {
            return Err(StoreError::Conflict);
        }
        visited.insert(moving);
    }

    let mut current = Some(parent_id);
    let mut depth = 0usize;
    while let Some(fid) = current {
        depth += 1;
        if depth > MAX_FOLDER_DEPTH || !visited.insert(fid) {
            return Err(StoreError::Conflict);
        }
        let row = tx
            .fetch_first_query_async(
                &Select::from_table("vault_folder")
                    .select(["parent_id", "deleted_at"])
                    .where_eq("tenant_id", id(tenant_id).value().clone())
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("id", id(fid).value().clone()),
                RowLimit::new(1, 1024).map_err(map_db_error)?,
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::Conflict)?;
        let deleted: Option<String> = row.read("deleted_at").map_err(map_db_error)?;
        if deleted.is_some() {
            return Err(StoreError::Conflict);
        }
        current = read_opt_id(&row, "parent_id")?;
    }
    Ok(depth)
}

async fn collect_ancestor_folders(
    tx: &mut DialectTx<'_>,
    tenant_id: Id,
    vault_id: Id,
    start_folder_id: Option<Id>,
) -> Result<HashSet<Id>, StoreError> {
    Ok(
        collect_ordered_ancestor_folders(tx, tenant_id, vault_id, start_folder_id)
            .await?
            .into_iter()
            .collect(),
    )
}

/// Collect upward folder ancestor IDs (`[direct, parent, ..., root]`, depth `<= 8`) without
/// filtering `deleted_at IS NULL` so trashed folders cannot detach parent `deny` policies.
pub async fn collect_ordered_ancestor_folders(
    tx: &mut DialectTx<'_>,
    tenant_id: Id,
    vault_id: Id,
    start_folder_id: Option<Id>,
) -> Result<Vec<Id>, StoreError> {
    let mut ordered = Vec::new();
    let mut seen = HashSet::new();
    let mut cur = start_folder_id;
    while let Some(fid) = cur {
        if ordered.len() >= MAX_FOLDER_DEPTH || !seen.insert(fid) {
            return Err(StoreError::Conflict);
        }
        ordered.push(fid);
        let row = tx
            .fetch_first_query_async(
                &Select::from_table("vault_folder")
                    .select("parent_id")
                    .where_eq("tenant_id", id(tenant_id).value().clone())
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("id", id(fid).value().clone()),
                RowLimit::new(1, 1024).map_err(map_db_error)?,
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        cur = read_opt_id(&row, "parent_id")?;
    }
    Ok(ordered)
}

/// Evaluate effective permissions for `(principal, groups)` across `vault -> folder ancestors -> item`.
///
/// Ancestor traversal deliberately does NOT filter `deleted_at IS NULL` so a trashed ancestor
/// cannot detach a parent `deny` grant. Fails closed with [`StoreError::CorruptAcl`] if any
/// matching grant row carries unparseable or unknown permission JSON.
pub async fn eval_grants_in_tx(
    tx: &mut DialectTx<'_>,
    req: &EvalGrantRequest,
) -> Result<Vec<VaultCapability>, StoreError> {
    let (allowed, _denied) = eval_grants_with_denies_in_tx(tx, req).await?;
    Ok(allowed)
}

/// Evaluate effective permissions AND return explicitly denied capabilities (`(allowed_minus_denied, denied)`).
#[allow(clippy::too_many_lines)]
pub async fn eval_grants_with_denies_in_tx(
    tx: &mut DialectTx<'_>,
    req: &EvalGrantRequest,
) -> Result<(Vec<VaultCapability>, Vec<VaultCapability>), StoreError> {
    let vault_row = tx
        .fetch_first_query_async(
            &Select::from_table("vault")
                .select("deleted_at")
                .where_eq("tenant_id", id(req.tenant_id).value().clone())
                .where_eq("id", id(req.vault_id).value().clone()),
            RowLimit::new(1, 256).map_err(map_db_error)?,
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    if read_opt_ts(&vault_row, "deleted_at")?.is_some() {
        return Err(StoreError::NotFound);
    }

    let mut folder_id = req.folder_id;
    if let Some(secret_id) = req.secret_id {
        let row = tx
            .fetch_first_query_async(
                &Select::from_table("vault_secrets")
                    .select("folder_id")
                    .where_eq("tenant_id", id(req.tenant_id).value().clone())
                    .where_eq("vault_id", id(req.vault_id).value().clone())
                    .where_eq("id", id(secret_id).value().clone()),
                RowLimit::new(1, 1024).map_err(map_db_error)?,
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        folder_id = read_opt_id(&row, "folder_id")?;
    }

    // Walk ancestor folder chain WITHOUT filtering `deleted_at IS NULL`.
    let folder_set = collect_ancestor_folders(tx, req.tenant_id, req.vault_id, folder_id).await?;

    // Fetch all unrevoked, unexpired grants in this vault for this principal or their groups.
    let now_p = ts_p(req.now)?;
    let rows = tx
        .fetch_all_query_async(
            &Select::from_table("vault_grant")
                .select([
                    "scope_kind",
                    "folder_id",
                    "item_id",
                    "principal_kind",
                    "principal_id",
                    "effect",
                    "permissions",
                ])
                .where_eq("tenant_id", id(req.tenant_id).value().clone())
                .where_eq("vault_id", id(req.vault_id).value().clone())
                .where_null("revoked_at")
                .where_expr(
                    col("expires_at")
                        .is_null()
                        .or(col("expires_at").gt(now_p.value().clone())),
                ),
            RowLimit::new(4096, 4 * 1024 * 1024).map_err(map_db_error)?,
        )
        .await
        .map_err(map_db_error)?;

    let group_set: HashSet<Id> = req.group_ids.iter().copied().collect();

    let mut allowed = BTreeSet::new();
    let mut denied = BTreeSet::new();

    for row in rows {
        let p_kind: String = row.read("principal_kind").map_err(map_db_error)?;
        let p_id = read_id(&row, "principal_id")?;
        let principal_matches = match p_kind.as_str() {
            "group" => group_set.contains(&p_id),
            other => other == req.principal_kind.as_str() && p_id == req.principal_id,
        };
        if !principal_matches {
            continue;
        }

        let scope: String = row.read("scope_kind").map_err(map_db_error)?;
        let scope_matches = match scope.as_str() {
            "vault" => true,
            "folder" => {
                read_opt_id(&row, "folder_id")?.is_some_and(|fid| folder_set.contains(&fid))
            }
            "item" => req.secret_id.is_some() && read_opt_id(&row, "item_id")? == req.secret_id,
            _ => return Err(StoreError::CorruptAcl),
        };
        if !scope_matches {
            continue;
        }

        let perms_json: String = row.read("permissions").map_err(map_db_error)?;
        let caps = parse_canonical_permissions(&perms_json)?;
        let effect_str: String = row.read("effect").map_err(map_db_error)?;
        let effect = GrantEffect::parse(&effect_str).map_err(|_| StoreError::CorruptAcl)?;
        match effect {
            GrantEffect::Allow => {
                for c in caps {
                    allowed.insert(c);
                }
            }
            GrantEffect::Deny => {
                for c in caps {
                    denied.insert(c);
                }
            }
        }
    }

    Ok((
        allowed.difference(&denied).copied().collect(),
        denied.into_iter().collect(),
    ))
}

/// Count rows matching a filtered select, projecting only `COUNT(*) AS cnt`.
pub async fn count_rows(tx: &mut DialectTx<'_>, query: Select) -> Result<i64, StoreError> {
    let row = tx
        .fetch_first_query_async(
            &query.select(Expr::count_all().as_("cnt")),
            RowLimit::new(1, 256).map_err(map_db_error)?,
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::Store)?;
    row.read("cnt").map_err(map_db_error)
}
