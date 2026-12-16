//! Secrets (`vault_secret`): 1-seek root / 2-seek grouped `vg://` lookup,
//! flat-key group auto-creation, CAS updates, metadata patches, trash /
//! restore / purge, sibling reorder.

use std::collections::HashSet;

use neotales_dbapi::query::prelude::{Delete, Select, Update, col};
use vaelguard_core::{
    ChangeEntityKind, ChangeOp, CreateSecretRequest, Id, PatchField, PathSegment, ROOT_UUID,
    SecretAddressWrite, SecretKey, StoreError, Timestamp, UpdateSecretMetadataRequest,
    UpdateSecretRequest, VaultAuditInput, VaultGroup, VaultSecret, validate_plaintext_url,
};

use super::{
    DbapiVaultStore, DialectExec, append_audit_opt, bump_and_log, cas_check, insert_row,
    load_group_tx, lock_and_require_writable, normalize_fields, normalize_tags, row_limit, slot_of,
};
use crate::params::{i64_p, id, map_db_error, ts_p, u64_p, varbinary};
use crate::provider::VaultSessionProvider;
use crate::rows::row_to_secret;
use crate::tx_helpers::lock_vault_meta;

/// Insert one secret header row.
pub(crate) async fn insert_secret_row_tx(
    tx: &mut dyn DialectExec,
    secret: &VaultSecret,
) -> Result<(), StoreError> {
    insert_row(
        tx,
        "vault_secret",
        &super::versions::SECRET_COLS,
        &super::versions::secret_params(secret)?,
    )
    .await?;
    Ok(())
}

/// Update one secret header row under CAS (`expected` is the pre-write
/// `row_version`; the row is written at `expected + 1`).
pub(crate) async fn update_secret_row_tx(
    tx: &mut dyn DialectExec,
    secret: &VaultSecret,
    expected: u64,
) -> Result<(), StoreError> {
    let params = super::versions::secret_params(secret)?;
    let affected = tx
        .execute_query_async(
            &Update::table("vault_secret")
                .set("group_id", params[2].value().clone())
                .set("group_slot", params[3].value().clone())
                .set("leaf_key", params[4].value().clone())
                .set("secret_type", params[5].value().clone())
                .set("template_revision", params[6].value().clone())
                .set("url", params[7].value().clone())
                .set("url_origin", params[8].value().clone())
                .set("username", params[9].value().clone())
                .set("sort_order", params[10].value().clone())
                .set("icon_id", params[11].value().clone())
                .set("row_version", params[12].value().clone())
                .set("updated_at", params[14].value().clone())
                .set("deleted_at", params[15].value().clone())
                .set("expires_at", params[16].value().clone())
                .set("disabled", params[17].value().clone())
                .set("updated_by_kind", params[20].value().clone())
                .set("updated_by_id", params[21].value().clone())
                .set("value_cipher", params[22].value().clone())
                .set("value_seal_id", params[23].value().clone())
                .set("value_key_id", params[24].value().clone())
                .set("value_outer_key_id", params[25].value().clone())
                .set("notes_cipher", params[26].value().clone())
                .set("notes_seal_id", params[27].value().clone())
                .set("notes_key_id", params[28].value().clone())
                .set("notes_outer_key_id", params[29].value().clone())
                .where_eq("vault_id", id(secret.vault_id).value().clone())
                .where_eq("id", id(secret.id).value().clone())
                .where_eq("row_version", u64_p(expected)?.value().clone()),
            None,
        )
        .await
        .map_err(map_db_error)?;
    if affected != 1 {
        return Err(StoreError::PreconditionFailed);
    }
    Ok(())
}

/// Resolve a write address to `(group_id, leaf_key)` inside a transaction.
///
/// `ByGroup` requires the named group to exist. `ByKey` performs the
/// 2-seek prefix lookup and, when `create_missing_groups` is set, creates
/// missing ancestor groups (`name = slug = segment`) atomically in the
/// caller's transaction (any later failure rolls them back).
pub(crate) async fn resolve_address_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    address: &SecretAddressWrite,
    now: Timestamp,
) -> Result<(Option<Id>, PathSegment), StoreError> {
    match address {
        SecretAddressWrite::ByGroup { group_id, leaf_key } => {
            if let Some(gid) = group_id {
                load_group_tx(tx, vault_id, *gid).await?;
            }
            Ok((*group_id, leaf_key.clone()))
        }
        SecretAddressWrite::ByKey {
            key,
            create_missing_groups,
        } => {
            let leaf = key.leaf_key().clone();
            let Some(prefix) = key.group_prefix() else {
                return Ok((None, leaf));
            };
            match super::groups::load_group_by_prefix_tx(tx, vault_id, prefix.as_str()).await {
                Ok(group) => Ok((Some(group.id), leaf)),
                Err(StoreError::NotFound) => {
                    if !create_missing_groups {
                        return Err(StoreError::NotFound);
                    }
                    let group = create_missing_groups_tx(tx, vault_id, prefix, now).await?;
                    Ok((Some(group.id), leaf))
                }
                Err(e) => Err(e),
            }
        }
    }
}

/// Create every missing ancestor group for `prefix`, returning the deepest.
pub(crate) async fn create_missing_groups_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    prefix: &vaelguard_core::GroupPrefix,
    now: Timestamp,
) -> Result<VaultGroup, StoreError> {
    let mut parent_id: Option<Id> = None;
    let mut current: Option<VaultGroup> = None;
    let mut segments: Vec<PathSegment> = Vec::new();
    for segment in prefix.segments() {
        segments.push(segment.clone());
        let cumulative = vaelguard_core::GroupPrefix::from_segments(&segments)
            .map_err(|_| StoreError::Invalid)?;
        match super::groups::load_group_by_prefix_tx(tx, vault_id, cumulative.as_str()).await {
            Ok(group) => {
                parent_id = Some(group.id);
                current = Some(group);
            }
            Err(StoreError::NotFound) => {
                let group = VaultGroup {
                    id: Id::now_v7(),
                    vault_id,
                    parent_id,
                    parent_slot: slot_of(parent_id),
                    name: segment.as_str().to_owned(),
                    slug: segment.clone(),
                    icon_id: None,
                    sort_order: 0,
                    full_prefix: cumulative,
                    created_at: now,
                    updated_at: now,
                    row_version: 1,
                };
                super::groups::insert_group_tx(tx, &group).await?;
                parent_id = Some(group.id);
                current = Some(group);
            }
            Err(e) => return Err(e),
        }
    }
    current.ok_or(StoreError::Invalid)
}

/// Delete all history/live child rows of a secret and the secret itself
/// (FK-safe order), then purge now-unreferenced attachment blobs.
pub(crate) async fn purge_secret_rows_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    secret_id: Id,
) -> Result<(), StoreError> {
    for (table, versioned) in [
        ("vault_secret_version_field", true),
        ("vault_secret_version_tag", true),
        ("vault_secret_version_attachment", true),
    ] {
        let _ = versioned;
        tx.execute_query_async(
            &Delete::from(table)
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("secret_id", id(secret_id).value().clone()),
            None,
        )
        .await
        .map_err(map_db_error)?;
    }
    for table in ["vault_secret_field", "vault_secret_tag", "vault_attachment"] {
        tx.execute_query_async(
            &Delete::from(table)
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("secret_id", id(secret_id).value().clone()),
            None,
        )
        .await
        .map_err(map_db_error)?;
    }
    tx.execute_query_async(
        &Delete::from("vault_secret_version")
            .where_eq("vault_id", id(vault_id).value().clone())
            .where_eq("id", id(secret_id).value().clone()),
        None,
    )
    .await
    .map_err(map_db_error)?;
    tx.execute_query_async(
        &Delete::from("vault_secret")
            .where_eq("vault_id", id(vault_id).value().clone())
            .where_eq("id", id(secret_id).value().clone()),
        None,
    )
    .await
    .map_err(map_db_error)?;
    super::attachments::purge_unreferenced_blobs_tx(tx, vault_id, secret_id).await
}

impl<P: VaultSessionProvider> DbapiVaultStore<P> {
    pub(crate) async fn create_secret_impl(
        &self,
        req: CreateSecretRequest,
    ) -> Result<u64, StoreError> {
        let mut secret = req.secret.clone();
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, req.scope_id, secret.vault_id).await?;
        let (group_id, leaf) =
            resolve_address_tx(&mut tx, secret.vault_id, &req.address, secret.created_at).await?;
        // Header/address agreement (ByGroup explicitly; ByKey by construction).
        match &req.address {
            SecretAddressWrite::ByGroup {
                group_id: g,
                leaf_key: l,
            } => {
                if secret.group_id != *g || &secret.leaf_key != l {
                    return Err(StoreError::Invalid);
                }
            }
            SecretAddressWrite::ByKey { key, .. } => {
                if &secret.leaf_key != key.leaf_key() {
                    return Err(StoreError::Invalid);
                }
            }
        }
        secret.group_id = group_id;
        secret.group_slot = slot_of(group_id);
        secret.leaf_key = leaf;
        secret.row_version = 1;
        secret.deleted_at = None;
        secret.validate()?;
        let template = super::templates::require_template_for_write_tx(
            &mut tx,
            &secret.secret_type,
            secret.template_revision,
            false,
        )
        .await?;
        let fields = normalize_fields(&req.fields, secret.vault_id, secret.id)?;
        super::fields_tags::check_fields_against_template(&template, &fields)?;
        let tags = normalize_tags(&req.tags, secret.vault_id, secret.id)?;
        insert_secret_row_tx(&mut tx, &secret).await?;
        super::fields_tags::replace_live_fields_tx(&mut tx, secret.vault_id, secret.id, &fields)
            .await?;
        super::fields_tags::replace_live_tags_tx(&mut tx, secret.vault_id, secret.id, &tags)
            .await?;
        super::versions::append_snapshot_tx(&mut tx, &secret, secret.updated_at).await?;
        let seq = bump_and_log(
            &mut tx,
            req.scope_id,
            secret.vault_id,
            secret.updated_at,
            secret.group_id,
            ChangeEntityKind::Secret,
            secret.id,
            ChangeOp::Upsert,
        )
        .await?;
        append_audit_opt(&mut tx, req.audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    pub(crate) async fn get_secret_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<VaultSecret, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let secret = super::load_secret_tx(&mut session, vault_id, secret_id).await?;
        Ok(secret)
    }

    /// 2-seek live lookup: root keys seek `(vault_id, ROOT, leaf)` directly;
    /// grouped keys seek `(vault_id, full_prefix)` on `vault_group` first,
    /// then `(vault_id, group_slot, leaf_key)` on `vault_secret`.
    pub(crate) async fn get_secret_by_key_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        key: &SecretKey,
    ) -> Result<VaultSecret, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let group_slot = match key.group_prefix() {
            None => ROOT_UUID,
            Some(prefix) => {
                let group =
                    super::groups::load_group_by_prefix_tx(&mut session, vault_id, prefix.as_str())
                        .await?;
                group.id
            }
        };
        let row = session
            .fetch_first_query_async(
                &Select::from_table("vault_secret")
                    .select_all()
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("group_slot", id(group_slot).value().clone())
                    .where_eq(
                        "leaf_key",
                        varbinary(key.leaf_key().as_str()).value().clone(),
                    )
                    .where_null("deleted_at"),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        let secret = row_to_secret(&row)?;
        Ok(secret)
    }

    pub(crate) async fn list_secrets_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        include_trashed: bool,
    ) -> Result<Vec<VaultSecret>, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let mut query = Select::from_table("vault_secret")
            .select_all()
            .where_eq("vault_id", id(vault_id).value().clone())
            .order_asc("group_slot")
            .order_asc("sort_order")
            .order_asc("id");
        if !include_trashed {
            query = query.where_null("deleted_at");
        }
        let rows = session
            .fetch_all_query_async(&query, row_limit(16384))
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_secret).collect()
    }

    pub(crate) async fn list_secrets_in_group_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        group_id: Option<Id>,
        include_trashed: bool,
    ) -> Result<Vec<VaultSecret>, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        if let Some(gid) = group_id {
            load_group_tx(&mut session, vault_id, gid).await?;
        }
        let mut query = Select::from_table("vault_secret")
            .select_all()
            .where_eq("vault_id", id(vault_id).value().clone())
            .where_eq("group_slot", id(slot_of(group_id)).value().clone())
            .order_asc("sort_order")
            .order_asc("id");
        if !include_trashed {
            query = query.where_null("deleted_at");
        }
        let rows = session
            .fetch_all_query_async(&query, row_limit(16384))
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_secret).collect()
    }

    pub(crate) async fn update_secret_impl(
        &self,
        req: UpdateSecretRequest,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, req.scope_id, req.vault_id).await?;
        let existing = super::load_secret_tx(&mut tx, req.vault_id, req.secret_id).await?;
        cas_check(existing.row_version, req.expected_row_version)?;
        if existing.deleted_at.is_some() {
            return Err(StoreError::Conflict);
        }
        let mut secret = req.secret.clone();
        if secret.id != req.secret_id || secret.vault_id != req.vault_id {
            return Err(StoreError::Invalid);
        }
        if let Some(address) = &req.address {
            let (group_id, leaf) =
                resolve_address_tx(&mut tx, req.vault_id, address, req.now).await?;
            secret.group_id = group_id;
            secret.group_slot = slot_of(group_id);
            secret.leaf_key = leaf;
        }
        secret.created_at = existing.created_at;
        secret.created_by_kind = existing.created_by_kind;
        secret.created_by_id = existing.created_by_id;
        secret.deleted_at = existing.deleted_at;
        secret.updated_at = req.now;
        secret.updated_by_kind = req.updated_by_kind;
        secret.updated_by_id = req.updated_by_id;
        secret.row_version = req
            .expected_row_version
            .checked_add(1)
            .ok_or(StoreError::Invalid)?;
        secret.validate()?;
        let template_changed = secret.secret_type != existing.secret_type
            || secret.template_revision != existing.template_revision;
        let template = super::templates::require_template_for_write_tx(
            &mut tx,
            &secret.secret_type,
            secret.template_revision,
            !template_changed,
        )
        .await?;
        update_secret_row_tx(&mut tx, &secret, req.expected_row_version).await?;

        // Fields: None keeps live fields; Some replaces them, preserving any
        // untouched sealed cell carried as a stub (Keep/Unchanged).
        if let Some(incoming) = &req.fields {
            let live =
                super::fields_tags::load_live_fields_tx(&mut tx, req.vault_id, req.secret_id)
                    .await?;
            let merged: Vec<_> = incoming
                .iter()
                .map(|f| super::fields_tags::merge_sealed_stub(f, &live))
                .collect();
            let normalized = normalize_fields(&merged, req.vault_id, req.secret_id)?;
            super::fields_tags::check_fields_against_template(&template, &normalized)?;
            super::fields_tags::replace_live_fields_tx(
                &mut tx,
                req.vault_id,
                req.secret_id,
                &normalized,
            )
            .await?;
        }
        if let Some(incoming_tags) = &req.tags {
            let normalized = normalize_tags(incoming_tags, req.vault_id, req.secret_id)?;
            super::fields_tags::replace_live_tags_tx(
                &mut tx,
                req.vault_id,
                req.secret_id,
                &normalized,
            )
            .await?;
        }
        super::versions::append_snapshot_tx(&mut tx, &secret, req.now).await?;
        let seq = bump_and_log(
            &mut tx,
            req.scope_id,
            req.vault_id,
            req.now,
            secret.group_id,
            ChangeEntityKind::Secret,
            req.secret_id,
            ChangeOp::Upsert,
        )
        .await?;
        append_audit_opt(&mut tx, req.audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    pub(crate) async fn update_secret_metadata_impl(
        &self,
        req: UpdateSecretMetadataRequest,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, req.scope_id, req.vault_id).await?;
        let mut secret = super::load_secret_tx(&mut tx, req.vault_id, req.secret_id).await?;
        cas_check(secret.row_version, req.expected_row_version)?;
        if secret.deleted_at.is_some() {
            return Err(StoreError::Conflict);
        }
        if let Some(address) = &req.address {
            let (group_id, leaf) =
                resolve_address_tx(&mut tx, req.vault_id, address, req.now).await?;
            secret.group_id = group_id;
            secret.group_slot = slot_of(group_id);
            secret.leaf_key = leaf;
        }
        match req.url.clone() {
            PatchField::Unchanged => {}
            PatchField::Clear => {
                secret.url = None;
                secret.url_origin = None;
            }
            PatchField::Set(url) => {
                let origin = validate_plaintext_url(&url).map_err(|_| StoreError::Invalid)?;
                secret.url = Some(url);
                secret.url_origin = origin;
            }
        }
        secret.username = req.username.clone().resolve(secret.username);
        secret.icon_id = req.icon_id.clone().resolve(secret.icon_id);
        if let Some(sort_order) = req.sort_order {
            secret.sort_order = sort_order;
        }
        if let Some(disabled) = req.disabled {
            secret.disabled = disabled;
        }
        secret.expires_at = req.expires_at.clone().resolve(secret.expires_at);
        secret.updated_at = req.now;
        secret.row_version = req
            .expected_row_version
            .checked_add(1)
            .ok_or(StoreError::Invalid)?;
        secret.validate()?;
        update_secret_row_tx(&mut tx, &secret, req.expected_row_version).await?;
        let seq = bump_and_log(
            &mut tx,
            req.scope_id,
            req.vault_id,
            req.now,
            secret.group_id,
            ChangeEntityKind::Secret,
            req.secret_id,
            ChangeOp::Upsert,
        )
        .await?;
        append_audit_opt(&mut tx, req.audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn reorder_secrets_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        group_id: Option<Id>,
        ordered_ids: &[Id],
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, vault_id).await?;
        if let Some(gid) = group_id {
            load_group_tx(&mut tx, vault_id, gid).await?;
        }
        let rows = tx
            .fetch_all_query_async(
                &Select::from_table("vault_secret")
                    .select_all()
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("group_slot", id(slot_of(group_id)).value().clone())
                    .order_asc("sort_order")
                    .order_asc("id"),
                row_limit(16384),
            )
            .await
            .map_err(map_db_error)?;
        let siblings: Vec<VaultSecret> =
            rows.iter().map(row_to_secret).collect::<Result<_, _>>()?;
        let mut seen = HashSet::new();
        for sid in ordered_ids {
            if !seen.insert(*sid) {
                return Err(StoreError::Invalid);
            }
            if !siblings.iter().any(|s| s.id == *sid) {
                return Err(StoreError::NotFound);
            }
        }
        let mut ordered: Vec<&VaultSecret> = ordered_ids
            .iter()
            .filter_map(|sid| siblings.iter().find(|s| s.id == *sid))
            .collect();
        for sibling in &siblings {
            if !seen.contains(&sibling.id) {
                ordered.push(sibling);
            }
        }
        let now_p = ts_p(now)?;
        for (index, secret) in ordered.iter().enumerate() {
            let new_sort = i64::try_from((index + 1) * 1024).map_err(|_| StoreError::Invalid)?;
            if secret.sort_order == new_sort {
                continue;
            }
            let params = [i64_p(new_sort), now_p.clone(), id(vault_id), id(secret.id)];
            let affected = tx
                .execute_query_async(
                    &Update::table("vault_secret")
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
            &mut tx,
            scope_id,
            vault_id,
            now,
            group_id,
            ChangeEntityKind::Secret,
            group_id.unwrap_or(vault_id),
            ChangeOp::Upsert,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    #[allow(clippy::too_many_arguments)]
    async fn set_trash_state_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
        trash: bool,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, vault_id).await?;
        let mut secret = super::load_secret_tx(&mut tx, vault_id, secret_id).await?;
        cas_check(secret.row_version, expected_row_version)?;
        if trash && secret.deleted_at.is_some() {
            return Err(StoreError::Conflict);
        }
        if !trash && secret.deleted_at.is_none() {
            return Err(StoreError::Conflict);
        }
        secret.deleted_at = if trash { Some(now) } else { None };
        secret.updated_at = now;
        secret.row_version = expected_row_version
            .checked_add(1)
            .ok_or(StoreError::Invalid)?;
        update_secret_row_tx(&mut tx, &secret, expected_row_version).await?;
        super::versions::append_snapshot_tx(&mut tx, &secret, now).await?;
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            vault_id,
            now,
            secret.group_id,
            ChangeEntityKind::Secret,
            secret_id,
            if trash {
                ChangeOp::Trash
            } else {
                ChangeOp::Restore
            },
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn trash_secret_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        self.set_trash_state_impl(
            scope_id,
            vault_id,
            secret_id,
            expected_row_version,
            now,
            audit,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn restore_secret_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        self.set_trash_state_impl(
            scope_id,
            vault_id,
            secret_id,
            expected_row_version,
            now,
            audit,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn purge_secret_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        super::require_live_vault_tx(&mut tx, scope_id, vault_id).await?;
        let secret = super::load_secret_tx(&mut tx, vault_id, secret_id).await?;
        cas_check(secret.row_version, expected_row_version)?;
        purge_secret_rows_tx(&mut tx, vault_id, secret_id).await?;
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            vault_id,
            now,
            secret.group_id,
            ChangeEntityKind::Secret,
            secret_id,
            ChangeOp::Delete,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        self.provider.post_purge_hook().await?;
        Ok(seq)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn set_secret_icon_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        icon_id: Option<&str>,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        if let Some(icon) = icon_id {
            vaelguard_core::validate_icon_id(icon)?;
        }
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, vault_id).await?;
        let mut secret = super::load_secret_tx(&mut tx, vault_id, secret_id).await?;
        cas_check(secret.row_version, expected_row_version)?;
        if secret.deleted_at.is_some() {
            return Err(StoreError::Conflict);
        }
        secret.icon_id = icon_id.map(ToOwned::to_owned);
        secret.updated_at = now;
        secret.row_version = expected_row_version
            .checked_add(1)
            .ok_or(StoreError::Invalid)?;
        secret.validate()?;
        update_secret_row_tx(&mut tx, &secret, expected_row_version).await?;
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            vault_id,
            now,
            secret.group_id,
            ChangeEntityKind::Secret,
            secret_id,
            ChangeOp::Upsert,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }
}
