//! Secret templates (`vault_secret_template` + fields + aliases): publish,
//! get, list, retire.

use neotales_dbapi::query::prelude::{Insert, Select, Update};
use vaelguard_core::{
    Id, SecretTemplateManifest, StoreError, TemplateState, Timestamp, VaultAuditInput,
    validate_template_manifest,
};

use super::{DbapiVaultStore, DialectExec, append_audit_opt, row_limit};
use crate::params::{bool_p, i64_p, id, map_db_error, opt_id, opt_text, text, ts_p};
use crate::provider::VaultSessionProvider;
use crate::rows::{row_to_template, row_to_template_alias, row_to_template_field};
use crate::tx_helpers::lock_vault_meta;

/// Load one template header row (fields/aliases empty) inside a transaction.
pub(crate) async fn load_template_header_tx(
    tx: &mut dyn DialectExec,
    secret_type: &str,
    revision: i64,
) -> Result<SecretTemplateManifest, StoreError> {
    let row = tx
        .fetch_first_query_async(
            &Select::from_table("vault_secret_template")
                .select_all()
                .where_eq("secret_type", text(secret_type).value().clone())
                .where_eq("revision", i64_p(revision).value().clone()),
            row_limit(1),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    row_to_template(&row)
}

/// Load a complete template manifest (header + fields + aliases).
pub(crate) async fn load_template_tx(
    tx: &mut dyn DialectExec,
    secret_type: &str,
    revision: i64,
) -> Result<SecretTemplateManifest, StoreError> {
    let mut manifest = load_template_header_tx(tx, secret_type, revision).await?;
    let field_rows = tx
        .fetch_all_query_async(
            &Select::from_table("vault_secret_template_field")
                .select_all()
                .where_eq("secret_type", text(secret_type).value().clone())
                .where_eq("revision", i64_p(revision).value().clone())
                .order_asc("sort_order")
                .order_asc("field_key"),
            row_limit(4096),
        )
        .await
        .map_err(map_db_error)?;
    manifest.fields = field_rows
        .iter()
        .map(row_to_template_field)
        .collect::<Result<_, _>>()?;
    let alias_rows = tx
        .fetch_all_query_async(
            &Select::from_table("vault_secret_template_alias")
                .select_all()
                .where_eq("secret_type", text(secret_type).value().clone())
                .where_eq("revision", i64_p(revision).value().clone())
                .order_asc("alias"),
            row_limit(4096),
        )
        .await
        .map_err(map_db_error)?;
    manifest.aliases = alias_rows
        .iter()
        .map(row_to_template_alias)
        .collect::<Result<_, _>>()?;
    Ok(manifest)
}

/// Require the pinned template revision to exist and be usable for a new
/// write. `allow_retired_pinned` permits editing an existing secret whose
/// pinned revision has been retired (unchanged `secret_type`/revision).
pub(crate) async fn require_template_for_write_tx(
    tx: &mut dyn DialectExec,
    secret_type: &str,
    revision: i64,
    allow_retired_pinned: bool,
) -> Result<SecretTemplateManifest, StoreError> {
    let template = load_template_tx(tx, secret_type, revision).await?;
    if template.state == TemplateState::Retired && !allow_retired_pinned {
        return Err(StoreError::Refused);
    }
    Ok(template)
}

impl<P: VaultSessionProvider> DbapiVaultStore<P> {
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn publish_template_impl(
        &self,
        manifest: &SecretTemplateManifest,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        validate_template_manifest(manifest).map_err(|_| StoreError::Invalid)?;
        if manifest.state != TemplateState::Published {
            return Err(StoreError::Invalid);
        }
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        let existing = tx
            .fetch_first_query_async(
                &Select::from_table("vault_secret_template")
                    .select("secret_type")
                    .where_eq("secret_type", text(&manifest.secret_type).value().clone())
                    .where_eq("revision", i64_p(manifest.revision).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?;
        if existing.is_some() {
            return Err(StoreError::Conflict);
        }
        let now = manifest_created_at(manifest);
        let header = [
            text(&manifest.secret_type),
            i64_p(manifest.revision),
            opt_id(manifest.owner_scope_id),
            text(&manifest.display_name),
            text(&manifest.leaf_label),
            text(&manifest.value_label),
            text(manifest.state.as_str()),
            ts_p(now)?,
        ];
        tx.execute_query_async(
            &Insert::into("vault_secret_template")
                .columns([
                    "secret_type",
                    "revision",
                    "owner_scope_id",
                    "display_name",
                    "leaf_label",
                    "value_label",
                    "state",
                    "created_at",
                ])
                .values(super::values(&header)),
            None,
        )
        .await
        .map_err(map_db_error)?;
        for field in &manifest.fields {
            let value_rule_json = match field.value_rule {
                Some(rule) => Some(serde_json::to_string(&rule).map_err(|_| StoreError::Invalid)?),
                None => None,
            };
            let params = [
                text(&manifest.secret_type),
                i64_p(manifest.revision),
                text(field.field_key.as_str()),
                text(field.target.as_str()),
                text(&field.label),
                text(field.type_hint.as_str()),
                text(field.storage.as_str()),
                bool_p(field.required),
                bool_p(field.featured),
                i64_p(field.sort_order),
                opt_text(value_rule_json.as_deref()),
            ];
            tx.execute_query_async(
                &Insert::into("vault_secret_template_field")
                    .columns([
                        "secret_type",
                        "revision",
                        "field_key",
                        "target",
                        "label",
                        "type_hint",
                        "storage",
                        "required",
                        "featured",
                        "sort_order",
                        "value_rule",
                    ])
                    .values(super::values(&params)),
                None,
            )
            .await
            .map_err(map_db_error)?;
        }
        for alias in &manifest.aliases {
            let params = [
                text(&manifest.secret_type),
                i64_p(manifest.revision),
                text(alias.alias.as_str()),
                text(alias.field_key.as_str()),
            ];
            tx.execute_query_async(
                &Insert::into("vault_secret_template_alias")
                    .columns(["secret_type", "revision", "alias", "field_key"])
                    .values(super::values(&params)),
                None,
            )
            .await
            .map_err(map_db_error)?;
        }
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    pub(crate) async fn get_template_impl(
        &self,
        secret_type: &str,
        revision: i64,
    ) -> Result<SecretTemplateManifest, StoreError> {
        let mut session = self.acquire_session().await?;
        let manifest = load_template_tx(&mut session, secret_type, revision).await?;
        Ok(manifest)
    }

    pub(crate) async fn list_templates_impl(
        &self,
        owner_scope_id: Option<Id>,
        include_retired: bool,
    ) -> Result<Vec<SecretTemplateManifest>, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut query = Select::from_table("vault_secret_template")
            .select_all()
            .order_asc("secret_type")
            .order_asc("revision");
        match owner_scope_id {
            Some(owner) => query = query.where_eq("owner_scope_id", id(owner).value().clone()),
            None => query = query.where_null("owner_scope_id"),
        }
        if !include_retired {
            query = query.where_eq("state", "published");
        }
        let rows = session
            .fetch_all_query_async(&query, row_limit(4096))
            .await
            .map_err(map_db_error)?;
        let headers: Vec<SecretTemplateManifest> =
            rows.iter().map(row_to_template).collect::<Result<_, _>>()?;
        let mut out = Vec::with_capacity(headers.len());
        for header in &headers {
            out.push(load_template_tx(&mut session, &header.secret_type, header.revision).await?);
        }
        Ok(out)
    }

    pub(crate) async fn list_all_templates_impl(
        &self,
        include_retired: bool,
    ) -> Result<Vec<SecretTemplateManifest>, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut query = Select::from_table("vault_secret_template")
            .select_all()
            .order_asc("secret_type")
            .order_asc("revision");
        if !include_retired {
            query = query.where_eq("state", "published");
        }
        let rows = session
            .fetch_all_query_async(&query, row_limit(4096))
            .await
            .map_err(map_db_error)?;
        let headers: Vec<SecretTemplateManifest> =
            rows.iter().map(row_to_template).collect::<Result<_, _>>()?;
        let mut out = Vec::with_capacity(headers.len());
        for header in &headers {
            out.push(load_template_tx(&mut session, &header.secret_type, header.revision).await?);
        }
        Ok(out)
    }

    pub(crate) async fn retire_template_impl(
        &self,
        secret_type: &str,
        revision: i64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        let params = [text(secret_type), i64_p(revision)];
        let affected = tx
            .execute_query_async(
                &Update::table("vault_secret_template")
                    .set("state", "retired")
                    .where_eq("secret_type", params[0].value().clone())
                    .where_eq("revision", params[1].value().clone())
                    .where_eq("state", "published"),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            let exists = tx
                .fetch_first_query_async(
                    &Select::from_table("vault_secret_template")
                        .select("secret_type")
                        .where_eq("secret_type", text(secret_type).value().clone())
                        .where_eq("revision", i64_p(revision).value().clone()),
                    row_limit(1),
                )
                .await
                .map_err(map_db_error)?;
            return Err(if exists.is_some() {
                StoreError::Conflict
            } else {
                StoreError::NotFound
            });
        }
        let _ = now;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)
    }
}

/// Template manifests carry no `created_at`; publication stamps wall-clock
/// UTC (microsecond-floored by `ts_p`).
fn manifest_created_at(_manifest: &SecretTemplateManifest) -> Timestamp {
    vaelguard_core::floor_micros(Timestamp::now_utc()).unwrap_or_else(|_| Timestamp::now_utc())
}
