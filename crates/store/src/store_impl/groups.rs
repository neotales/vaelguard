//! Group directory (`vault_group`) operations: create, O(subgroups)
//! rename/move with zero secret-row rewrites, sibling reorder, delete.

use std::collections::HashSet;

use neotales_dbapi::QueryOptions;
use neotales_dbapi::query::prelude::{Delete, Select, Update, col};
use vaelguard_core::{
    ChangeEntityKind, ChangeOp, GroupPrefix, Id, MAX_GROUP_DEPTH, MAX_SUBGROUPS_PER_MOVE,
    PathSegment, ROOT_UUID, StoreError, Timestamp, VaultAuditInput, VaultGroup, slot_for_optional,
};

use super::{
    DbapiVaultStore, DialectExec, append_audit_opt, bump_and_log, cas_check, insert_row,
    load_group_tx, lock_and_require_writable, row_limit, slot_of, ts_param,
};
use crate::params::{id, map_db_error, opt_id, opt_text, text, ts_p, u64_p, varbinary};
use crate::provider::{DialectTx, VaultSessionProvider};
use crate::rows::row_to_group;
use crate::tx_helpers::verify_group_lineage;

const GROUP_COLS: [&str; 12] = [
    "id",
    "vault_id",
    "parent_id",
    "parent_slot",
    "name",
    "slug",
    "icon_id",
    "sort_order",
    "full_prefix",
    "created_at",
    "updated_at",
    "row_version",
];

fn group_params(group: &VaultGroup) -> Result<Vec<neotales_dbapi::Parameter>, StoreError> {
    Ok(vec![
        id(group.id),
        id(group.vault_id),
        opt_id(group.parent_id),
        id(group.parent_slot),
        text(&group.name),
        varbinary(group.slug.as_str()),
        opt_text(group.icon_id.as_deref()),
        crate::params::i64_p(group.sort_order),
        varbinary(group.full_prefix.as_str()),
        ts_p(group.created_at)?,
        ts_p(group.updated_at)?,
        u64_p(group.row_version)?,
    ])
}

impl<P: VaultSessionProvider> DbapiVaultStore<P> {
    pub(crate) async fn create_group_impl(
        &self,
        scope_id: Id,
        group: &VaultGroup,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        group.validate()?;
        if group.id == ROOT_UUID || group.parent_slot != slot_for_optional(group.parent_id) {
            return Err(StoreError::Invalid);
        }
        if group.full_prefix.depth() > MAX_GROUP_DEPTH {
            return Err(StoreError::Invalid);
        }
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, group.vault_id).await?;
        if let Some(parent_id) = group.parent_id {
            let parent = load_group_tx(&mut tx, group.vault_id, parent_id).await?;
            let expected_parent = group.full_prefix.parent();
            if expected_parent.as_ref() != Some(&parent.full_prefix) {
                return Err(StoreError::Invalid);
            }
            if parent.full_prefix.depth() >= MAX_GROUP_DEPTH {
                return Err(StoreError::Conflict);
            }
        } else if group.full_prefix.depth() != 1 {
            return Err(StoreError::Invalid);
        }
        insert_row(&mut tx, "vault_group", &GROUP_COLS, &group_params(group)?).await?;
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            group.vault_id,
            group.created_at,
            group.parent_id,
            ChangeEntityKind::Group,
            group.id,
            ChangeOp::Upsert,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    pub(crate) async fn get_group_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        group_id: Id,
    ) -> Result<VaultGroup, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let group = load_group_tx(&mut session, vault_id, group_id).await?;
        Ok(group)
    }

    pub(crate) async fn get_group_by_prefix_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        prefix: &GroupPrefix,
    ) -> Result<VaultGroup, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let group = load_group_by_prefix_tx(&mut session, vault_id, prefix.as_str()).await?;
        Ok(group)
    }

    pub(crate) async fn list_groups_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
    ) -> Result<Vec<VaultGroup>, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let groups = list_all_groups_tx(&mut session, vault_id).await?;
        Ok(groups)
    }

    pub(crate) async fn list_group_children_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        parent_id: Option<Id>,
    ) -> Result<Vec<VaultGroup>, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        if let Some(parent) = parent_id {
            load_group_tx(&mut session, vault_id, parent).await?;
        }
        let rows = session
            .fetch_all_query_async(
                &Select::from_table("vault_group")
                    .select_all()
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("parent_slot", id(slot_of(parent_id)).value().clone())
                    .order_asc("sort_order")
                    .order_asc("id"),
                row_limit(16384),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_group).collect()
    }

    pub(crate) async fn update_group_impl(
        &self,
        scope_id: Id,
        group: &VaultGroup,
        expected_row_version: u64,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        group.validate()?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, group.vault_id).await?;
        let existing = load_group_tx(&mut tx, group.vault_id, group.id).await?;
        cas_check(existing.row_version, expected_row_version)?;
        // A parent change is a move: it must pass the same lineage check
        // as `move_group` so no path can create a parent cycle.
        if group.parent_id != existing.parent_id
            && let Some(parent) = group.parent_id
        {
            verify_group_lineage(&mut tx, group.vault_id, parent, Some(group.id)).await?;
        }
        // Recompute the canonical prefix from (new parent, slug); reject
        // inconsistent caller-supplied prefixes.
        let new_prefix =
            compute_prefix(&mut tx, group.vault_id, group.parent_id, &group.slug).await?;
        if new_prefix.as_str() != group.full_prefix.as_str() {
            return Err(StoreError::Invalid);
        }
        let seq = rewrite_subtree_tx(
            &mut tx,
            scope_id,
            group.vault_id,
            &existing,
            group,
            &new_prefix,
            group.updated_at,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub(crate) async fn move_group_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        group_id: Id,
        new_parent_id: Option<Id>,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, vault_id).await?;
        let existing = load_group_tx(&mut tx, vault_id, group_id).await?;
        cas_check(existing.row_version, expected_row_version)?;
        if let Some(parent) = new_parent_id {
            verify_group_lineage(&mut tx, vault_id, parent, Some(group_id)).await?;
        }
        let new_prefix = compute_prefix(&mut tx, vault_id, new_parent_id, &existing.slug).await?;
        let mut moved = existing.clone();
        moved.parent_id = new_parent_id;
        moved.parent_slot = slot_of(new_parent_id);
        moved.full_prefix = new_prefix.clone();
        moved.updated_at = now;
        let seq = rewrite_subtree_tx(
            &mut tx,
            scope_id,
            vault_id,
            &existing,
            &moved,
            &new_prefix,
            now,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn delete_group_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        group_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, vault_id).await?;
        let existing = load_group_tx(&mut tx, vault_id, group_id).await?;
        cas_check(existing.row_version, expected_row_version)?;
        // ON DELETE RESTRICT semantics in Rust first for a precise Conflict.
        let child = tx
            .fetch_first_query_async(
                &Select::from_table("vault_group")
                    .select("id")
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("parent_id", id(group_id).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?;
        if child.is_some() {
            return Err(StoreError::Conflict);
        }
        let secret = tx
            .fetch_first_query_async(
                &Select::from_table("vault_secret")
                    .select("id")
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("group_id", id(group_id).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?;
        if secret.is_some() {
            return Err(StoreError::Conflict);
        }
        let params = [id(vault_id), id(group_id), u64_p(expected_row_version)?];
        let affected = tx
            .execute_query_async(
                &Delete::from("vault_group")
                    .where_eq("vault_id", params[0].value().clone())
                    .where_eq("id", params[1].value().clone())
                    .where_eq("row_version", params[2].value().clone()),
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
            existing.parent_id,
            ChangeEntityKind::Group,
            group_id,
            ChangeOp::Delete,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn reorder_groups_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        parent_id: Option<Id>,
        ordered_ids: &[Id],
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, vault_id).await?;
        let siblings = list_sibling_groups_tx(&mut tx, vault_id, parent_id).await?;
        let seq = reorder_siblings_tx(
            &mut tx,
            scope_id,
            vault_id,
            parent_id,
            ordered_ids,
            &siblings,
            now,
            audit,
        )
        .await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }
}

/// Load a group by its canonical `full_prefix` (point index seek).
pub(crate) async fn load_group_by_prefix_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    prefix: &str,
) -> Result<VaultGroup, StoreError> {
    let row = tx
        .fetch_first_query_async(
            &Select::from_table("vault_group")
                .select_all()
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("full_prefix", varbinary(prefix).value().clone()),
            row_limit(1),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    row_to_group(&row)
}

/// List every group in a vault ordered by `full_prefix`.
pub(crate) async fn list_all_groups_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
) -> Result<Vec<VaultGroup>, StoreError> {
    let rows = tx
        .fetch_all_query_async(
            &Select::from_table("vault_group")
                .select_all()
                .where_eq("vault_id", id(vault_id).value().clone())
                .order_asc("full_prefix"),
            row_limit(16384),
        )
        .await
        .map_err(map_db_error)?;
    rows.iter().map(row_to_group).collect()
}

/// List direct child groups of a parent slot ordered by `(sort_order, id)`.
pub(crate) async fn list_sibling_groups_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    parent_id: Option<Id>,
) -> Result<Vec<VaultGroup>, StoreError> {
    let rows = tx
        .fetch_all_query_async(
            &Select::from_table("vault_group")
                .select_all()
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("parent_slot", id(slot_of(parent_id)).value().clone())
                .order_asc("sort_order")
                .order_asc("id"),
            row_limit(16384),
        )
        .await
        .map_err(map_db_error)?;
    rows.iter().map(row_to_group).collect()
}

/// Compute the canonical prefix for `slug` under `parent_id`.
pub(crate) async fn compute_prefix(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    parent_id: Option<Id>,
    slug: &PathSegment,
) -> Result<GroupPrefix, StoreError> {
    match parent_id {
        None => {
            GroupPrefix::from_segments(std::slice::from_ref(slug)).map_err(|_| StoreError::Invalid)
        }
        Some(parent_id) => {
            let parent = load_group_tx(tx, vault_id, parent_id).await?;
            let mut segments = parent.full_prefix.segments().to_vec();
            segments.push(slug.clone());
            GroupPrefix::from_segments(&segments).map_err(|_| StoreError::Invalid)
        }
    }
}

/// Insert one group row (used by flat-key auto-creation in `secrets`).
pub(crate) async fn insert_group_tx(
    tx: &mut dyn DialectExec,
    group: &VaultGroup,
) -> Result<(), StoreError> {
    group.validate()?;
    insert_row(tx, "vault_group", &GROUP_COLS, &group_params(group)?).await?;
    Ok(())
}

/// Reorder sibling rows: validate the requested ids, keep unlisted siblings
/// after them in current order, then assign sparse `1024` spacing (full
/// renumber = gap-exhaustion path), bumping `row_version` on changed rows.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn reorder_siblings_tx(
    tx: &mut DialectTx<'_>,
    scope_id: Id,
    vault_id: Id,
    parent_id: Option<Id>,
    ordered_ids: &[Id],
    siblings: &[VaultGroup],
    now: Timestamp,
    audit: Option<VaultAuditInput>,
) -> Result<u64, StoreError> {
    let mut seen = HashSet::new();
    for gid in ordered_ids {
        if !seen.insert(*gid) {
            return Err(StoreError::Invalid);
        }
        if !siblings.iter().any(|g| g.id == *gid) {
            return Err(StoreError::NotFound);
        }
    }
    let mut ordered: Vec<&VaultGroup> = ordered_ids
        .iter()
        .filter_map(|gid| siblings.iter().find(|g| g.id == *gid))
        .collect();
    for sibling in siblings {
        if !seen.contains(&sibling.id) {
            ordered.push(sibling);
        }
    }
    let now_p = ts_param(now)?;
    for (index, group) in ordered.iter().enumerate() {
        let new_sort = i64::try_from((index + 1) * 1024).map_err(|_| StoreError::Invalid)?;
        if group.sort_order == new_sort {
            continue;
        }
        let params = [
            crate::params::i64_p(new_sort),
            now_p.clone(),
            id(vault_id),
            id(group.id),
        ];
        let affected = tx
            .execute_query_async(
                &Update::table("vault_group")
                    .set("sort_order", params[0].value().clone())
                    .set("updated_at", params[1].value().clone())
                    .set("row_version", col("row_version").plus(1_i64))
                    .where_eq("vault_id", params[2].value().clone())
                    .where_eq("id", params[3].value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::Conflict);
        }
    }
    let seq = bump_and_log(
        tx,
        scope_id,
        vault_id,
        now,
        parent_id,
        ChangeEntityKind::Group,
        parent_id.unwrap_or(vault_id),
        ChangeOp::Upsert,
    )
    .await?;
    append_audit_opt(tx, audit).await?;
    Ok(seq)
}

/// Max `leaf_key` byte length among secrets directly in one group slot,
/// using `length()` on SQLite-family dialects and `octet_length()` elsewhere
/// (PostgreSQL). This is the dialect-specific bound from the Mark 2 spec.
pub(crate) async fn max_leaf_len_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    group_slot: Id,
) -> Result<i64, StoreError> {
    let len_expr = if tx.dialect().is_sqlite_family() {
        "length(leaf_key)"
    } else {
        "octet_length(leaf_key)"
    };
    let sql = format!(
        "SELECT COALESCE(MAX({len_expr}), 0) AS max_len FROM vault_secret \
         WHERE vault_id = ?1 AND group_slot = ?2"
    );
    let params = [id(vault_id), id(group_slot)];
    let row = tx
        .fetch_first_async(
            &sql,
            QueryOptions::new().bind_all(&params).limit(row_limit(1)),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::Store)?;
    crate::params::read_i64(&row, "max_len")
}

/// Rewrite `full_prefix` for a group subtree in `O(subgroups)`.
///
/// Verifies subtree size, depth, cycle-freedom (lineage verification here
/// and at move call sites), destination uniqueness, and the
/// `len(new_full_prefix) + 1 + max_leaf <= 1024` bound per affected subgroup.
/// Only `vault_group` rows are written — zero `vault_secret` rows, zero
/// payload reseals.
#[allow(clippy::too_many_lines)]
pub(crate) async fn rewrite_subtree_tx(
    tx: &mut DialectTx<'_>,
    scope_id: Id,
    vault_id: Id,
    existing: &VaultGroup,
    replacement: &VaultGroup,
    new_prefix: &GroupPrefix,
    now: Timestamp,
) -> Result<u64, StoreError> {
    // Defense in depth for every caller: the replacement parent must not
    // be the moved group or one of its descendants.
    if let Some(parent) = replacement.parent_id {
        verify_group_lineage(tx, vault_id, parent, Some(existing.id)).await?;
    }
    let old_prefix = existing.full_prefix.as_str().to_owned();
    let new_root = new_prefix.as_str().to_owned();
    let all = list_all_groups_tx(tx, vault_id).await?;
    let mut subtree: Vec<&VaultGroup> = Vec::new();
    for group in &all {
        let fp = group.full_prefix.as_str();
        if fp == old_prefix || fp.starts_with(&format!("{old_prefix}/")) {
            subtree.push(group);
        }
    }
    if subtree.len() > MAX_SUBGROUPS_PER_MOVE {
        return Err(StoreError::Conflict);
    }
    if subtree.is_empty() {
        return Err(StoreError::NotFound);
    }
    let old_depth = existing.full_prefix.depth();
    let new_depth = new_prefix.depth();
    // Height of the subtree below the root.
    let subtree_ids: HashSet<Id> = subtree.iter().map(|g| g.id).collect();
    let mut max_rel_depth = 0usize;
    for group in &subtree {
        let rel = group.full_prefix.depth().saturating_sub(old_depth);
        max_rel_depth = max_rel_depth.max(rel);
        if new_depth + rel > MAX_GROUP_DEPTH {
            return Err(StoreError::Conflict);
        }
    }
    // Destination uniqueness: no group outside the subtree may already own a
    // destination prefix (and the root destination sibling slot must be free
    // unless it is the root itself staying put).
    let dest_prefixes: HashSet<String> = subtree
        .iter()
        .map(|g| {
            let suffix = &g.full_prefix.as_str()[old_prefix.len()..];
            format!("{new_root}{suffix}")
        })
        .collect();
    for group in &all {
        if subtree_ids.contains(&group.id) {
            continue;
        }
        if dest_prefixes.contains(group.full_prefix.as_str()) {
            return Err(StoreError::Conflict);
        }
    }
    // Leaf-length bound per affected subgroup (dialect-specific length fn).
    for group in &subtree {
        let suffix = &group.full_prefix.as_str()[old_prefix.len()..];
        let dest = format!("{new_root}{suffix}");
        let max_leaf = max_leaf_len_tx(tx, vault_id, group.id).await?;
        let max_leaf = u64::try_from(max_leaf).map_err(|_| StoreError::Corrupt)?;
        let needed = (dest.len() as u64)
            .checked_add(1)
            .and_then(|n| n.checked_add(max_leaf))
            .ok_or(StoreError::Invalid)?;
        if needed > 1024 {
            return Err(StoreError::Invalid);
        }
    }
    // Update descendant rows first (root last) to keep the unique
    // (vault_id, full_prefix) index collision-free during the rewrite.
    let mut ordered: Vec<&VaultGroup> = subtree.clone();
    ordered.sort_by_key(|g| std::cmp::Reverse(g.full_prefix.depth()));
    let now_p = ts_param(now)?;
    for group in ordered {
        let suffix = &group.full_prefix.as_str()[old_prefix.len()..];
        let dest = format!("{new_root}{suffix}");
        let is_root = group.id == existing.id;
        let dest_param = varbinary(&dest);
        let mut update = Update::table("vault_group")
            .set("full_prefix", dest_param.value().clone())
            .set("updated_at", now_p.value().clone())
            .set("row_version", col("row_version").plus(1_i64))
            .where_eq("vault_id", id(vault_id).value().clone())
            .where_eq("id", id(group.id).value().clone());
        if is_root {
            update = update
                .set("parent_id", opt_id(replacement.parent_id).value().clone())
                .set("parent_slot", id(replacement.parent_slot).value().clone())
                .set("name", text(&replacement.name).value().clone())
                .set("slug", varbinary(replacement.slug.as_str()).value().clone())
                .set(
                    "icon_id",
                    opt_text(replacement.icon_id.as_deref()).value().clone(),
                )
                .set(
                    "sort_order",
                    crate::params::i64_p(replacement.sort_order).value().clone(),
                );
        }
        let affected = tx
            .execute_query_async(&update, None)
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::Conflict);
        }
    }
    bump_and_log(
        tx,
        scope_id,
        vault_id,
        now,
        replacement.parent_id,
        ChangeEntityKind::Group,
        existing.id,
        ChangeOp::Upsert,
    )
    .await
}
