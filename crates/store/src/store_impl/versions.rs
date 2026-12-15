//! History snapshots (`vault_secret_version` + `*_field` / `*_tag` /
//! `*_attachment`) and version restore.

use neotales_dbapi::query::prelude::{Insert, Select};
use vaelguard_core::{
    ChangeEntityKind, ChangeOp, FieldTypeHint, Id, StoreError, Timestamp, VaultAuditInput,
    VaultSecret, VaultSecretVersion, VaultSecretVersionField, VaultSecretVersionMeta,
};

use super::{
    DbapiVaultStore, DialectExec, append_audit_opt, bump_and_log, cas_check,
    lock_and_require_writable, row_limit, values,
};
use crate::params::{
    bool_p, bytes, i64_p, id, map_db_error, opt_id, opt_text, opt_ts_p, text, ts_p, u64_p,
    varbinary,
};
use crate::provider::VaultSessionProvider;
use crate::rows::{row_to_secret_version, row_to_secret_version_field, row_to_secret_version_meta};

/// Data columns of `vault_secret` / `vault_secret_version` (in schema order).
pub(crate) const SECRET_COLS: [&str; 30] = [
    "vault_id",
    "id",
    "group_id",
    "group_slot",
    "leaf_key",
    "secret_type",
    "template_revision",
    "url",
    "url_origin",
    "username",
    "sort_order",
    "icon_id",
    "row_version",
    "created_at",
    "updated_at",
    "deleted_at",
    "expires_at",
    "disabled",
    "created_by_kind",
    "created_by_id",
    "updated_by_kind",
    "updated_by_id",
    "value_cipher",
    "value_seal_id",
    "value_key_id",
    "value_outer_key_id",
    "notes_cipher",
    "notes_seal_id",
    "notes_key_id",
    "notes_outer_key_id",
];

/// Typed parameters for a `vault_secret` (or version) data row.
pub(crate) fn secret_params(
    secret: &VaultSecret,
) -> Result<Vec<neotales_dbapi::Parameter>, StoreError> {
    Ok(vec![
        id(secret.vault_id),
        id(secret.id),
        opt_id(secret.group_id),
        id(secret.group_slot),
        varbinary(secret.leaf_key.as_str()),
        text(&secret.secret_type),
        i64_p(secret.template_revision),
        opt_text(secret.url.as_deref()),
        crate::params::opt_varbinary(
            secret
                .url_origin
                .as_ref()
                .map(vaelguard_core::UrlOrigin::as_str),
        ),
        opt_text(secret.username.as_deref()),
        i64_p(secret.sort_order),
        opt_text(secret.icon_id.as_deref()),
        u64_p(secret.row_version)?,
        ts_p(secret.created_at)?,
        ts_p(secret.updated_at)?,
        opt_ts_p(secret.deleted_at)?,
        opt_ts_p(secret.expires_at)?,
        bool_p(secret.disabled),
        text(secret.created_by_kind.as_str()),
        opt_id(secret.created_by_id),
        text(secret.updated_by_kind.as_str()),
        opt_id(secret.updated_by_id),
        bytes(&secret.value_cipher),
        id(secret.value_seal_id),
        id(secret.value_key_id),
        opt_id(secret.value_outer_key_id),
        crate::params::opt_bytes(secret.notes_cipher.as_deref()),
        opt_id(secret.notes_seal_id),
        opt_id(secret.notes_key_id),
        opt_id(secret.notes_outer_key_id),
    ])
}

/// Append a full post-write snapshot inside the current transaction.
///
/// The live secret row and live field/tag/attachment rows must already
/// reflect the post-write state; unchanged sealed cells are copied
/// byte-for-byte from the live rows into the snapshot tables.
pub(crate) async fn append_snapshot_tx(
    tx: &mut dyn DialectExec,
    secret: &VaultSecret,
    recorded_at: Timestamp,
) -> Result<(), StoreError> {
    let mut params = secret_params(secret)?;
    params.push(ts_p(recorded_at)?);
    let mut columns = SECRET_COLS.to_vec();
    columns.push("recorded_at");
    tx.execute_query_async(
        &Insert::into("vault_secret_version")
            .columns(columns)
            .values(values(&params)),
        None,
    )
    .await
    .map_err(map_db_error)?;

    let fields = super::fields_tags::load_live_fields_tx(tx, secret.vault_id, secret.id).await?;
    for field in &fields {
        let fparams = super::fields_tags::field_params_with_version(field, secret.row_version)?;
        tx.execute_query_async(
            &Insert::into("vault_secret_version_field")
                .columns(super::fields_tags::VERSION_FIELD_COLS)
                .values(values(&fparams)),
            None,
        )
        .await
        .map_err(map_db_error)?;
    }

    let tags = super::fields_tags::load_live_tags_tx(tx, secret.vault_id, secret.id).await?;
    for tag in &tags {
        let tparams = vec![
            id(tag.vault_id),
            id(tag.secret_id),
            u64_p(secret.row_version)?,
            varbinary(&tag.tag_key),
            varbinary(&tag.tag_value),
        ];
        tx.execute_query_async(
            &Insert::into("vault_secret_version_tag")
                .columns([
                    "vault_id",
                    "secret_id",
                    "row_version",
                    "tag_key",
                    "tag_value",
                ])
                .values(values(&tparams)),
            None,
        )
        .await
        .map_err(map_db_error)?;
    }

    let attachments =
        super::attachments::load_live_attachment_metas_tx(tx, secret.vault_id, secret.id).await?;
    for meta in &attachments {
        let aparams = vec![
            id(meta.vault_id),
            id(meta.secret_id),
            u64_p(secret.row_version)?,
            id(meta.attachment_id),
            varbinary(meta.name.as_str()),
            opt_text(meta.filename.as_deref()),
            opt_text(meta.media_type.as_deref()),
            i64_p(meta.sort_order),
            u64_p(meta.byte_len)?,
            id(meta.seal_id),
        ];
        tx.execute_query_async(
            &Insert::into("vault_secret_version_attachment")
                .columns([
                    "vault_id",
                    "secret_id",
                    "row_version",
                    "attachment_id",
                    "name",
                    "filename",
                    "media_type",
                    "sort_order",
                    "byte_len",
                    "seal_id",
                ])
                .values(values(&aparams)),
            None,
        )
        .await
        .map_err(map_db_error)?;
    }
    Ok(())
}

/// Load one version header row inside a transaction.
pub(crate) async fn load_version_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    secret_id: Id,
    row_version: u64,
) -> Result<VaultSecretVersion, StoreError> {
    let row = tx
        .fetch_first_query_async(
            &Select::from_table("vault_secret_version")
                .select_all()
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("id", id(secret_id).value().clone())
                .where_eq("row_version", u64_p(row_version)?.value().clone()),
            row_limit(1),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    row_to_secret_version(&row)
}

/// Convert a version snapshot header back into a live header.
pub(crate) fn version_to_secret(version: &VaultSecretVersion) -> VaultSecret {
    VaultSecret {
        id: version.id,
        vault_id: version.vault_id,
        group_id: version.group_id,
        group_slot: version.group_slot,
        leaf_key: version.leaf_key.clone(),
        secret_type: version.secret_type.clone(),
        template_revision: version.template_revision,
        url: version.url.clone(),
        url_origin: version.url_origin.clone(),
        username: version.username.clone(),
        sort_order: version.sort_order,
        icon_id: version.icon_id.clone(),
        row_version: version.row_version,
        created_at: version.created_at,
        updated_at: version.updated_at,
        deleted_at: version.deleted_at,
        expires_at: version.expires_at,
        disabled: version.disabled,
        created_by_kind: version.created_by_kind,
        created_by_id: version.created_by_id,
        updated_by_kind: version.updated_by_kind,
        updated_by_id: version.updated_by_id,
        value_cipher: version.value_cipher.clone(),
        value_seal_id: version.value_seal_id,
        value_key_id: version.value_key_id,
        value_outer_key_id: version.value_outer_key_id,
        notes_cipher: version.notes_cipher.clone(),
        notes_seal_id: version.notes_seal_id,
        notes_key_id: version.notes_key_id,
        notes_outer_key_id: version.notes_outer_key_id,
    }
}

impl<P: VaultSessionProvider> DbapiVaultStore<P> {
    pub(crate) async fn list_secret_versions_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<VaultSecretVersion>, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        super::load_secret_tx(&mut session, vault_id, secret_id).await?;
        let rows = session
            .fetch_all_query_async(
                &Select::from_table("vault_secret_version")
                    .select_all()
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("id", id(secret_id).value().clone())
                    .order_desc("row_version"),
                row_limit(16384),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_secret_version).collect()
    }

    pub(crate) async fn list_secret_version_meta_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<VaultSecretVersionMeta>, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        super::load_secret_tx(&mut session, vault_id, secret_id).await?;
        let rows = session
            .fetch_all_query_async(
                &Select::from_table("vault_secret_version")
                    .select([
                        "vault_id",
                        "id",
                        "row_version",
                        "secret_type",
                        "template_revision",
                        "group_id",
                        "leaf_key",
                        "disabled",
                        "deleted_at",
                        "recorded_at",
                    ])
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("id", id(secret_id).value().clone())
                    .order_desc("row_version"),
                row_limit(16384),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_secret_version_meta).collect()
    }

    pub(crate) async fn get_secret_version_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        row_version: u64,
    ) -> Result<VaultSecretVersion, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let version = load_version_tx(&mut session, vault_id, secret_id, row_version).await?;
        Ok(version)
    }

    pub(crate) async fn list_secret_version_fields_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        row_version: u64,
    ) -> Result<Vec<VaultSecretVersionField>, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        load_version_tx(&mut session, vault_id, secret_id, row_version).await?;
        let rows = session
            .fetch_all_query_async(
                &Select::from_table("vault_secret_version_field")
                    .select_all()
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("secret_id", id(secret_id).value().clone())
                    .where_eq("row_version", u64_p(row_version)?.value().clone())
                    .order_asc("sort_order")
                    .order_asc("field_id"),
                row_limit(4096),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_secret_version_field).collect()
    }

    /// Restore a historical snapshot as a new live version.
    ///
    /// Current live `hotp` / `recovery_codes` field rows are preserved
    /// verbatim (never rewound to the historical snapshot), and the
    /// resulting post-restore state is appended as a fresh snapshot.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(crate) async fn restore_secret_version_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        row_version: u64,
        expected_row_version: u64,
        updated_by_kind: vaelguard_core::ActorKind,
        updated_by_id: Option<Id>,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, vault_id).await?;
        let live = super::load_secret_tx(&mut tx, vault_id, secret_id).await?;
        cas_check(live.row_version, expected_row_version)?;
        let snapshot = load_version_tx(&mut tx, vault_id, secret_id, row_version).await?;

        // Historical fields/tags/attachments for the pinned version.
        let hist_fields = load_version_fields_tx(&mut tx, vault_id, secret_id, row_version).await?;
        let hist_tags = load_version_tags_tx(&mut tx, vault_id, secret_id, row_version).await?;
        let hist_attachments = super::attachments::load_version_attachment_metas_tx(
            &mut tx,
            vault_id,
            secret_id,
            row_version,
        )
        .await?;

        // Preserve current live stateful fields exactly; historical
        // hotp/recovery_codes rows never overwrite them.
        let live_fields =
            super::fields_tags::load_live_fields_tx(&mut tx, vault_id, secret_id).await?;
        let is_stateful = |hint: FieldTypeHint| {
            matches!(hint, FieldTypeHint::Hotp | FieldTypeHint::RecoveryCodes)
        };
        let mut final_fields: Vec<vaelguard_core::VaultSecretField> = hist_fields
            .iter()
            .filter(|f| !is_stateful(f.type_hint))
            .map(super::fields_tags::version_field_to_live)
            .collect();
        for live_field in live_fields.iter().filter(|f| is_stateful(f.type_hint)) {
            final_fields.push(live_field.clone());
        }

        let new_row_version = expected_row_version
            .checked_add(1)
            .ok_or(StoreError::Invalid)?;
        let mut restored = version_to_secret(&snapshot);
        restored.row_version = new_row_version;
        restored.updated_at = now;
        restored.updated_by_kind = updated_by_kind;
        restored.updated_by_id = updated_by_id;
        restored.created_at = live.created_at;
        restored.created_by_kind = live.created_by_kind;
        restored.created_by_id = live.created_by_id;
        // A snapshot taken while trashed restores into trash; a live snapshot
        // restores a trashed item back to live.
        restored.validate()?;

        super::secrets::update_secret_row_tx(&mut tx, &restored, expected_row_version).await?;
        super::fields_tags::replace_live_fields_tx(&mut tx, vault_id, secret_id, &final_fields)
            .await?;
        super::fields_tags::replace_live_tags_tx(&mut tx, vault_id, secret_id, &hist_tags).await?;
        super::attachments::replace_live_attachment_metas_tx(
            &mut tx,
            vault_id,
            secret_id,
            &hist_attachments,
        )
        .await?;
        append_snapshot_tx(&mut tx, &restored, now).await?;
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            vault_id,
            now,
            restored.group_id,
            ChangeEntityKind::Secret,
            secret_id,
            ChangeOp::Restore,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }
}

/// Load historical field rows for one version.
pub(crate) async fn load_version_fields_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    secret_id: Id,
    row_version: u64,
) -> Result<Vec<VaultSecretVersionField>, StoreError> {
    let rows = tx
        .fetch_all_query_async(
            &Select::from_table("vault_secret_version_field")
                .select_all()
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("secret_id", id(secret_id).value().clone())
                .where_eq("row_version", u64_p(row_version)?.value().clone())
                .order_asc("sort_order")
                .order_asc("field_id"),
            row_limit(4096),
        )
        .await
        .map_err(map_db_error)?;
    rows.iter().map(row_to_secret_version_field).collect()
}

/// Load historical tag rows for one version (as live-shaped pairs).
pub(crate) async fn load_version_tags_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    secret_id: Id,
    row_version: u64,
) -> Result<Vec<vaelguard_core::VaultSecretTag>, StoreError> {
    let rows = tx
        .fetch_all_query_async(
            &Select::from_table("vault_secret_version_tag")
                .select_all()
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("secret_id", id(secret_id).value().clone())
                .where_eq("row_version", u64_p(row_version)?.value().clone())
                .order_asc("tag_key")
                .order_asc("tag_value"),
            row_limit(4096),
        )
        .await
        .map_err(map_db_error)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        out.push(vaelguard_core::VaultSecretTag {
            vault_id,
            secret_id,
            tag_key: crate::params::read_varbinary(row, "tag_key")?,
            tag_value: crate::params::read_varbinary(row, "tag_value")?,
        });
    }
    Ok(out)
}
