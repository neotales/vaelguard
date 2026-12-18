//! Delegation macro for backend wrapper structs around [`crate::DbapiVaultStore`].

/// Implements [`vaelkeep_core::VaultStore`] for `$ty` by delegating every method
/// to `self.$field`.
#[macro_export]
macro_rules! delegate_vault_store {
    (impl for $ty:ty => $field:ident) => {
        $crate::delegate_vault_store!(impl [] for $ty => $field);
    };
    (impl [$($gen:tt)*] for $ty:ty => $field:ident) => {
        #[::async_trait::async_trait]
        #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
        impl <$($gen)*> ::vaelkeep_core::VaultStore for $ty {
            fn store_format(&self) -> ::vaelkeep_core::StoreFormat {
                self.$field.store_format()
            }
            async fn create_scope(&self, scope: &::vaelkeep_core::VaultScope, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<(), ::vaelkeep_core::StoreError> {
                self.$field.create_scope(scope, audit).await
            }
            async fn get_scope(&self, scope_id: ::vaelkeep_core::Id) -> Result<::vaelkeep_core::VaultScope, ::vaelkeep_core::StoreError> {
                self.$field.get_scope(scope_id).await
            }
            async fn list_scopes(&self) -> Result<Vec<::vaelkeep_core::VaultScope>, ::vaelkeep_core::StoreError> {
                self.$field.list_scopes().await
            }
            async fn update_scope(&self, scope: &::vaelkeep_core::VaultScope, expected_row_version: u64, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<(), ::vaelkeep_core::StoreError> {
                self.$field.update_scope(scope, expected_row_version, audit).await
            }
            async fn set_scope_status(&self, scope_id: ::vaelkeep_core::Id, status: ::vaelkeep_core::ScopeStatus, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<(), ::vaelkeep_core::StoreError> {
                self.$field.set_scope_status(scope_id, status, expected_row_version, now, audit).await
            }
            async fn create_vault(&self, vault: &::vaelkeep_core::Vault, initial_epochs: &[::vaelkeep_core::VaultKeyEpoch], initial_slots: &[::vaelkeep_core::VaultKeySlot], audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<(), ::vaelkeep_core::StoreError> {
                self.$field.create_vault(vault, initial_epochs, initial_slots, audit).await
            }
            async fn get_vault(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id) -> Result<::vaelkeep_core::Vault, ::vaelkeep_core::StoreError> {
                self.$field.get_vault(scope_id, vault_id).await
            }
            async fn get_vault_by_slug(&self, scope_id: ::vaelkeep_core::Id, slug: &::vaelkeep_core::VaultSlug) -> Result<::vaelkeep_core::Vault, ::vaelkeep_core::StoreError> {
                self.$field.get_vault_by_slug(scope_id, slug).await
            }
            async fn list_vaults(&self, scope_id: ::vaelkeep_core::Id) -> Result<Vec<::vaelkeep_core::Vault>, ::vaelkeep_core::StoreError> {
                self.$field.list_vaults(scope_id).await
            }
            async fn update_vault(&self, vault: &::vaelkeep_core::Vault, expected_row_version: u64, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<(), ::vaelkeep_core::StoreError> {
                self.$field.update_vault(vault, expected_row_version, audit).await
            }
            async fn trash_vault(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.trash_vault(scope_id, vault_id, expected_row_version, now, audit).await
            }
            async fn restore_vault(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.restore_vault(scope_id, vault_id, expected_row_version, now, audit).await
            }
            async fn create_key_epoch(&self, scope_id: ::vaelkeep_core::Id, epoch: &::vaelkeep_core::VaultKeyEpoch, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.create_key_epoch(scope_id, epoch, audit).await
            }
            async fn get_key_epoch(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, key_id: ::vaelkeep_core::Id) -> Result<::vaelkeep_core::VaultKeyEpoch, ::vaelkeep_core::StoreError> {
                self.$field.get_key_epoch(scope_id, vault_id, key_id).await
            }
            async fn list_key_epochs(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, include_retired: bool) -> Result<Vec<::vaelkeep_core::VaultKeyEpoch>, ::vaelkeep_core::StoreError> {
                self.$field.list_key_epochs(scope_id, vault_id, include_retired).await
            }
            async fn retire_key_epoch(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, key_id: ::vaelkeep_core::Id, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.retire_key_epoch(scope_id, vault_id, key_id, now, audit).await
            }
            async fn upsert_key_slot(&self, scope_id: ::vaelkeep_core::Id, slot: &::vaelkeep_core::VaultKeySlot, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.upsert_key_slot(scope_id, slot, audit).await
            }
            async fn list_key_slots(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id) -> Result<Vec<::vaelkeep_core::VaultKeySlot>, ::vaelkeep_core::StoreError> {
                self.$field.list_key_slots(scope_id, vault_id).await
            }
            async fn get_key_slot(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, slot_id: ::vaelkeep_core::Id) -> Result<::vaelkeep_core::VaultKeySlot, ::vaelkeep_core::StoreError> {
                self.$field.get_key_slot(scope_id, vault_id, slot_id).await
            }
            async fn revoke_key_slot(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, slot_id: ::vaelkeep_core::Id, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.revoke_key_slot(scope_id, vault_id, slot_id, expected_row_version, now, audit).await
            }
            async fn list_server_kek_slots(&self, scope_id: ::vaelkeep_core::Id) -> Result<Vec<::vaelkeep_core::VaultKeySlot>, ::vaelkeep_core::StoreError> {
                self.$field.list_server_kek_slots(scope_id).await
            }
            async fn rewrap_server_kek_slots(&self, scope_id: ::vaelkeep_core::Id, updates: &[(::vaelkeep_core::Id, u64, Vec<u8>)], now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.rewrap_server_kek_slots(scope_id, updates, now, audit).await
            }
            async fn upsert_icon(&self, scope_id: ::vaelkeep_core::Id, icon: &::vaelkeep_core::VaultIcon, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.upsert_icon(scope_id, icon, audit).await
            }
            async fn get_icon(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, icon_id: &str) -> Result<::vaelkeep_core::VaultIcon, ::vaelkeep_core::StoreError> {
                self.$field.get_icon(scope_id, vault_id, icon_id).await
            }
            async fn list_icons(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id) -> Result<Vec<::vaelkeep_core::VaultIcon>, ::vaelkeep_core::StoreError> {
                self.$field.list_icons(scope_id, vault_id).await
            }
            async fn delete_icon(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, icon_id: &str, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.delete_icon(scope_id, vault_id, icon_id, now, audit).await
            }
            async fn create_group(&self, scope_id: ::vaelkeep_core::Id, group: &::vaelkeep_core::VaultGroup, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.create_group(scope_id, group, audit).await
            }
            async fn get_group(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, group_id: ::vaelkeep_core::Id) -> Result<::vaelkeep_core::VaultGroup, ::vaelkeep_core::StoreError> {
                self.$field.get_group(scope_id, vault_id, group_id).await
            }
            async fn get_group_by_prefix(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, prefix: &::vaelkeep_core::GroupPrefix) -> Result<::vaelkeep_core::VaultGroup, ::vaelkeep_core::StoreError> {
                self.$field.get_group_by_prefix(scope_id, vault_id, prefix).await
            }
            async fn list_groups(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id) -> Result<Vec<::vaelkeep_core::VaultGroup>, ::vaelkeep_core::StoreError> {
                self.$field.list_groups(scope_id, vault_id).await
            }
            async fn list_group_children(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, parent_id: Option<::vaelkeep_core::Id>) -> Result<Vec<::vaelkeep_core::VaultGroup>, ::vaelkeep_core::StoreError> {
                self.$field.list_group_children(scope_id, vault_id, parent_id).await
            }
            async fn update_group(&self, scope_id: ::vaelkeep_core::Id, group: &::vaelkeep_core::VaultGroup, expected_row_version: u64, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.update_group(scope_id, group, expected_row_version, audit).await
            }
            async fn move_group(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, group_id: ::vaelkeep_core::Id, new_parent_id: Option<::vaelkeep_core::Id>, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.move_group(scope_id, vault_id, group_id, new_parent_id, expected_row_version, now, audit).await
            }
            async fn delete_group(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, group_id: ::vaelkeep_core::Id, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.delete_group(scope_id, vault_id, group_id, expected_row_version, now, audit).await
            }
            async fn reorder_groups(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, parent_id: Option<::vaelkeep_core::Id>, ordered_ids: &[::vaelkeep_core::Id], now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.reorder_groups(scope_id, vault_id, parent_id, ordered_ids, now, audit).await
            }
            async fn create_secret(&self, req: ::vaelkeep_core::CreateSecretRequest) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.create_secret(req).await
            }
            async fn get_secret(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, secret_id: ::vaelkeep_core::Id) -> Result<::vaelkeep_core::VaultSecret, ::vaelkeep_core::StoreError> {
                self.$field.get_secret(scope_id, vault_id, secret_id).await
            }
            async fn get_secret_by_key(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, key: &::vaelkeep_core::SecretKey) -> Result<::vaelkeep_core::VaultSecret, ::vaelkeep_core::StoreError> {
                self.$field.get_secret_by_key(scope_id, vault_id, key).await
            }
            async fn list_secrets(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, include_trashed: bool) -> Result<Vec<::vaelkeep_core::VaultSecret>, ::vaelkeep_core::StoreError> {
                self.$field.list_secrets(scope_id, vault_id, include_trashed).await
            }
            async fn list_secrets_in_group(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, group_id: Option<::vaelkeep_core::Id>, include_trashed: bool) -> Result<Vec<::vaelkeep_core::VaultSecret>, ::vaelkeep_core::StoreError> {
                self.$field.list_secrets_in_group(scope_id, vault_id, group_id, include_trashed).await
            }
            async fn update_secret(&self, req: ::vaelkeep_core::UpdateSecretRequest) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.update_secret(req).await
            }
            async fn update_secret_metadata(&self, req: ::vaelkeep_core::UpdateSecretMetadataRequest) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.update_secret_metadata(req).await
            }
            async fn reorder_secrets(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, group_id: Option<::vaelkeep_core::Id>, ordered_ids: &[::vaelkeep_core::Id], now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.reorder_secrets(scope_id, vault_id, group_id, ordered_ids, now, audit).await
            }
            async fn trash_secret(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, secret_id: ::vaelkeep_core::Id, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.trash_secret(scope_id, vault_id, secret_id, expected_row_version, now, audit).await
            }
            async fn restore_secret(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, secret_id: ::vaelkeep_core::Id, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.restore_secret(scope_id, vault_id, secret_id, expected_row_version, now, audit).await
            }
            async fn purge_secret(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, secret_id: ::vaelkeep_core::Id, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.purge_secret(scope_id, vault_id, secret_id, expected_row_version, now, audit).await
            }
            async fn set_secret_icon(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, secret_id: ::vaelkeep_core::Id, icon_id: Option<&str>, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.set_secret_icon(scope_id, vault_id, secret_id, icon_id, expected_row_version, now, audit).await
            }
            async fn put_secret_field(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, secret_id: ::vaelkeep_core::Id, field: &::vaelkeep_core::VaultSecretField, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.put_secret_field(scope_id, vault_id, secret_id, field, expected_row_version, now, audit).await
            }
            async fn delete_secret_field(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, secret_id: ::vaelkeep_core::Id, field_id: ::vaelkeep_core::Id, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.delete_secret_field(scope_id, vault_id, secret_id, field_id, expected_row_version, now, audit).await
            }
            async fn get_secret_field(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, secret_id: ::vaelkeep_core::Id, field_key: &::vaelkeep_core::FieldKey) -> Result<::vaelkeep_core::VaultSecretField, ::vaelkeep_core::StoreError> {
                self.$field.get_secret_field(scope_id, vault_id, secret_id, field_key).await
            }
            async fn list_secret_fields(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, secret_id: ::vaelkeep_core::Id) -> Result<Vec<::vaelkeep_core::VaultSecretField>, ::vaelkeep_core::StoreError> {
                self.$field.list_secret_fields(scope_id, vault_id, secret_id).await
            }
            async fn cas_update_stateful_field(&self, req: ::vaelkeep_core::StatefulFieldAdvanceRequest) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.cas_update_stateful_field(req).await
            }
            async fn advance_stateful_field(&self, req: ::vaelkeep_core::StatefulFieldAdvanceRequest) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.advance_stateful_field(req).await
            }
            async fn find_secret_ids_by_field(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, field_key: &::vaelkeep_core::FieldKey, plain_digest: &[u8; 32]) -> Result<Vec<::vaelkeep_core::Id>, ::vaelkeep_core::StoreError> {
                self.$field.find_secret_ids_by_field(scope_id, vault_id, field_key, plain_digest).await
            }
            async fn set_secret_tags(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, secret_id: ::vaelkeep_core::Id, tags: &[::vaelkeep_core::VaultSecretTag], expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.set_secret_tags(scope_id, vault_id, secret_id, tags, expected_row_version, now, audit).await
            }
            async fn list_secret_tags(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, secret_id: ::vaelkeep_core::Id) -> Result<Vec<::vaelkeep_core::VaultSecretTag>, ::vaelkeep_core::StoreError> {
                self.$field.list_secret_tags(scope_id, vault_id, secret_id).await
            }
            async fn find_secret_ids_by_tag(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, tag_key: &str, tag_value: Option<&str>) -> Result<Vec<::vaelkeep_core::Id>, ::vaelkeep_core::StoreError> {
                self.$field.find_secret_ids_by_tag(scope_id, vault_id, tag_key, tag_value).await
            }
            async fn put_secret_attachment(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, attachment: &::vaelkeep_core::VaultAttachment, expected_row_version: u64, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.put_secret_attachment(scope_id, vault_id, attachment, expected_row_version, audit).await
            }
            async fn list_secret_attachments(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, secret_id: ::vaelkeep_core::Id) -> Result<Vec<::vaelkeep_core::VaultAttachmentMeta>, ::vaelkeep_core::StoreError> {
                self.$field.list_secret_attachments(scope_id, vault_id, secret_id).await
            }
            async fn get_secret_attachment(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, secret_id: ::vaelkeep_core::Id, attachment_id: ::vaelkeep_core::Id) -> Result<::vaelkeep_core::VaultAttachment, ::vaelkeep_core::StoreError> {
                self.$field.get_secret_attachment(scope_id, vault_id, secret_id, attachment_id).await
            }
            async fn get_secret_attachment_by_name(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, secret_id: ::vaelkeep_core::Id, name: &::vaelkeep_core::AttachmentKey) -> Result<::vaelkeep_core::VaultAttachment, ::vaelkeep_core::StoreError> {
                self.$field.get_secret_attachment_by_name(scope_id, vault_id, secret_id, name).await
            }
            async fn delete_secret_attachment(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, secret_id: ::vaelkeep_core::Id, attachment_id: ::vaelkeep_core::Id, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.delete_secret_attachment(scope_id, vault_id, secret_id, attachment_id, expected_row_version, now, audit).await
            }
            async fn list_secret_versions(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, secret_id: ::vaelkeep_core::Id) -> Result<Vec<::vaelkeep_core::VaultSecretVersion>, ::vaelkeep_core::StoreError> {
                self.$field.list_secret_versions(scope_id, vault_id, secret_id).await
            }
            async fn list_secret_version_meta(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, secret_id: ::vaelkeep_core::Id) -> Result<Vec<::vaelkeep_core::VaultSecretVersionMeta>, ::vaelkeep_core::StoreError> {
                self.$field.list_secret_version_meta(scope_id, vault_id, secret_id).await
            }
            async fn get_secret_version(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, secret_id: ::vaelkeep_core::Id, row_version: u64) -> Result<::vaelkeep_core::VaultSecretVersion, ::vaelkeep_core::StoreError> {
                self.$field.get_secret_version(scope_id, vault_id, secret_id, row_version).await
            }
            async fn list_secret_version_fields(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, secret_id: ::vaelkeep_core::Id, row_version: u64) -> Result<Vec<::vaelkeep_core::VaultSecretVersionField>, ::vaelkeep_core::StoreError> {
                self.$field.list_secret_version_fields(scope_id, vault_id, secret_id, row_version).await
            }
            async fn restore_secret_version(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, secret_id: ::vaelkeep_core::Id, row_version: u64, expected_row_version: u64, updated_by_kind: ::vaelkeep_core::ActorKind, updated_by_id: Option<::vaelkeep_core::Id>, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.restore_secret_version(scope_id, vault_id, secret_id, row_version, expected_row_version, updated_by_kind, updated_by_id, now, audit).await
            }
            async fn create_cert(&self, scope_id: ::vaelkeep_core::Id, cert: &::vaelkeep_core::VaultCert, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.create_cert(scope_id, cert, audit).await
            }
            async fn get_cert(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, cert_id: ::vaelkeep_core::Id) -> Result<::vaelkeep_core::VaultCert, ::vaelkeep_core::StoreError> {
                self.$field.get_cert(scope_id, vault_id, cert_id).await
            }
            async fn get_cert_meta(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, cert_id: ::vaelkeep_core::Id) -> Result<::vaelkeep_core::VaultCertMeta, ::vaelkeep_core::StoreError> {
                self.$field.get_cert_meta(scope_id, vault_id, cert_id).await
            }
            async fn list_certs(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, include_deleted: bool) -> Result<Vec<::vaelkeep_core::VaultCertMeta>, ::vaelkeep_core::StoreError> {
                self.$field.list_certs(scope_id, vault_id, include_deleted).await
            }
            async fn update_cert(&self, scope_id: ::vaelkeep_core::Id, cert: &::vaelkeep_core::VaultCert, expected_row_version: u64, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.update_cert(scope_id, cert, expected_row_version, audit).await
            }
            async fn trash_cert(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, cert_id: ::vaelkeep_core::Id, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.trash_cert(scope_id, vault_id, cert_id, expected_row_version, now, audit).await
            }
            async fn purge_cert(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, cert_id: ::vaelkeep_core::Id, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.purge_cert(scope_id, vault_id, cert_id, expected_row_version, now, audit).await
            }
            async fn create_key(&self, scope_id: ::vaelkeep_core::Id, key: &::vaelkeep_core::VaultKey, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.create_key(scope_id, key, audit).await
            }
            async fn get_key(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, key_id: ::vaelkeep_core::Id) -> Result<::vaelkeep_core::VaultKey, ::vaelkeep_core::StoreError> {
                self.$field.get_key(scope_id, vault_id, key_id).await
            }
            async fn get_key_meta(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, key_id: ::vaelkeep_core::Id) -> Result<::vaelkeep_core::VaultKeyMeta, ::vaelkeep_core::StoreError> {
                self.$field.get_key_meta(scope_id, vault_id, key_id).await
            }
            async fn list_keys(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, include_deleted: bool) -> Result<Vec<::vaelkeep_core::VaultKeyMeta>, ::vaelkeep_core::StoreError> {
                self.$field.list_keys(scope_id, vault_id, include_deleted).await
            }
            async fn update_key(&self, scope_id: ::vaelkeep_core::Id, key: &::vaelkeep_core::VaultKey, expected_row_version: u64, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.update_key(scope_id, key, expected_row_version, audit).await
            }
            async fn revoke_key(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, key_id: ::vaelkeep_core::Id, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.revoke_key(scope_id, vault_id, key_id, expected_row_version, now, audit).await
            }
            async fn trash_key(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, key_id: ::vaelkeep_core::Id, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.trash_key(scope_id, vault_id, key_id, expected_row_version, now, audit).await
            }
            async fn purge_key(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, key_id: ::vaelkeep_core::Id, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.purge_key(scope_id, vault_id, key_id, expected_row_version, now, audit).await
            }
            async fn publish_template(&self, manifest: &::vaelkeep_core::SecretTemplateManifest, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<(), ::vaelkeep_core::StoreError> {
                self.$field.publish_template(manifest, audit).await
            }
            async fn get_template(&self, secret_type: &str, revision: i64) -> Result<::vaelkeep_core::SecretTemplateManifest, ::vaelkeep_core::StoreError> {
                self.$field.get_template(secret_type, revision).await
            }
            async fn list_templates(&self, owner_scope_id: Option<::vaelkeep_core::Id>, include_retired: bool) -> Result<Vec<::vaelkeep_core::SecretTemplateManifest>, ::vaelkeep_core::StoreError> {
                self.$field.list_templates(owner_scope_id, include_retired).await
            }
            async fn list_all_templates(&self, include_retired: bool) -> Result<Vec<::vaelkeep_core::SecretTemplateManifest>, ::vaelkeep_core::StoreError> {
                self.$field.list_all_templates(include_retired).await
            }
            async fn retire_template(&self, secret_type: &str, revision: i64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<(), ::vaelkeep_core::StoreError> {
                self.$field.retire_template(secret_type, revision, now, audit).await
            }
            async fn upsert_member(&self, member: &::vaelkeep_core::VaultMember, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<(), ::vaelkeep_core::StoreError> {
                self.$field.upsert_member(member, audit).await
            }
            async fn get_member(&self, scope_id: ::vaelkeep_core::Id, principal_id: ::vaelkeep_core::Id) -> Result<::vaelkeep_core::VaultMember, ::vaelkeep_core::StoreError> {
                self.$field.get_member(scope_id, principal_id).await
            }
            async fn list_members(&self, scope_id: ::vaelkeep_core::Id, include_revoked: bool) -> Result<Vec<::vaelkeep_core::VaultMember>, ::vaelkeep_core::StoreError> {
                self.$field.list_members(scope_id, include_revoked).await
            }
            async fn set_member_role_state(&self, scope_id: ::vaelkeep_core::Id, principal_id: ::vaelkeep_core::Id, role: ::vaelkeep_core::MemberRole, state: ::vaelkeep_core::MemberState, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<(), ::vaelkeep_core::StoreError> {
                self.$field.set_member_role_state(scope_id, principal_id, role, state, expected_row_version, now, audit).await
            }
            async fn upsert_member_group(&self, group: &::vaelkeep_core::VaultMemberGroup, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<(), ::vaelkeep_core::StoreError> {
                self.$field.upsert_member_group(group, audit).await
            }
            async fn get_member_group(&self, scope_id: ::vaelkeep_core::Id, group_id: ::vaelkeep_core::Id) -> Result<::vaelkeep_core::VaultMemberGroup, ::vaelkeep_core::StoreError> {
                self.$field.get_member_group(scope_id, group_id).await
            }
            async fn list_member_groups(&self, scope_id: ::vaelkeep_core::Id) -> Result<Vec<::vaelkeep_core::VaultMemberGroup>, ::vaelkeep_core::StoreError> {
                self.$field.list_member_groups(scope_id).await
            }
            async fn delete_member_group(&self, scope_id: ::vaelkeep_core::Id, group_id: ::vaelkeep_core::Id, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<(), ::vaelkeep_core::StoreError> {
                self.$field.delete_member_group(scope_id, group_id, expected_row_version, now, audit).await
            }
            async fn add_member_group_member(&self, scope_id: ::vaelkeep_core::Id, group_id: ::vaelkeep_core::Id, principal_id: ::vaelkeep_core::Id, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<(), ::vaelkeep_core::StoreError> {
                self.$field.add_member_group_member(scope_id, group_id, principal_id, audit).await
            }
            async fn remove_member_group_member(&self, scope_id: ::vaelkeep_core::Id, group_id: ::vaelkeep_core::Id, principal_id: ::vaelkeep_core::Id, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<(), ::vaelkeep_core::StoreError> {
                self.$field.remove_member_group_member(scope_id, group_id, principal_id, audit).await
            }
            async fn list_member_group_members(&self, scope_id: ::vaelkeep_core::Id, group_id: ::vaelkeep_core::Id) -> Result<Vec<::vaelkeep_core::Id>, ::vaelkeep_core::StoreError> {
                self.$field.list_member_group_members(scope_id, group_id).await
            }
            async fn create_grant(&self, scope_id: ::vaelkeep_core::Id, grant: &::vaelkeep_core::VaultGrant, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.create_grant(scope_id, grant, audit).await
            }
            async fn get_grant(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, grant_id: ::vaelkeep_core::Id) -> Result<::vaelkeep_core::VaultGrant, ::vaelkeep_core::StoreError> {
                self.$field.get_grant(scope_id, vault_id, grant_id).await
            }
            async fn list_grants(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id) -> Result<Vec<::vaelkeep_core::VaultGrant>, ::vaelkeep_core::StoreError> {
                self.$field.list_grants(scope_id, vault_id).await
            }
            async fn revoke_grant(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, grant_id: ::vaelkeep_core::Id, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.revoke_grant(scope_id, vault_id, grant_id, expected_row_version, now, audit).await
            }
            async fn evaluate_permissions(&self, req: &::vaelkeep_core::EvalGrantRequest) -> Result<Vec<::vaelkeep_core::VaultCapability>, ::vaelkeep_core::StoreError> {
                self.$field.evaluate_permissions(req).await
            }
            async fn evaluate_effective_grants(&self, req: &::vaelkeep_core::EvalGrantRequest) -> Result<(Vec<::vaelkeep_core::VaultCapability>, Vec<::vaelkeep_core::VaultCapability>), ::vaelkeep_core::StoreError> {
                self.$field.evaluate_effective_grants(req).await
            }
            async fn create_member_share(&self, share: &::vaelkeep_core::VaultMemberShare, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<(), ::vaelkeep_core::StoreError> {
                self.$field.create_member_share(share, audit).await
            }
            async fn get_member_share(&self, scope_id: ::vaelkeep_core::Id, share_id: ::vaelkeep_core::Id) -> Result<::vaelkeep_core::VaultMemberShare, ::vaelkeep_core::StoreError> {
                self.$field.get_member_share(scope_id, share_id).await
            }
            async fn peek_member_share_by_digest(&self, scope_id: ::vaelkeep_core::Id, token_digest: &::vaelkeep_core::KeyBytes) -> Result<::vaelkeep_core::VaultMemberShare, ::vaelkeep_core::StoreError> {
                self.$field.peek_member_share_by_digest(scope_id, token_digest).await
            }
            async fn revoke_member_share(&self, scope_id: ::vaelkeep_core::Id, share_id: ::vaelkeep_core::Id, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<(), ::vaelkeep_core::StoreError> {
                self.$field.revoke_member_share(scope_id, share_id, now, audit).await
            }
            async fn redeem_member_share(&self, req: &::vaelkeep_core::RedeemMemberShareRequest) -> Result<::vaelkeep_core::MemberShareRedemption, ::vaelkeep_core::StoreError> {
                self.$field.redeem_member_share(req).await
            }
            async fn upsert_agent_policy(&self, scope_id: ::vaelkeep_core::Id, policy: &::vaelkeep_core::VaultAgentPolicy, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.upsert_agent_policy(scope_id, policy, audit).await
            }
            async fn get_agent_policy(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, policy_id: ::vaelkeep_core::Id) -> Result<::vaelkeep_core::VaultAgentPolicy, ::vaelkeep_core::StoreError> {
                self.$field.get_agent_policy(scope_id, vault_id, policy_id).await
            }
            async fn list_agent_policies(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, include_revoked: bool) -> Result<Vec<::vaelkeep_core::VaultAgentPolicy>, ::vaelkeep_core::StoreError> {
                self.$field.list_agent_policies(scope_id, vault_id, include_revoked).await
            }
            async fn revoke_agent_policy(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, policy_id: ::vaelkeep_core::Id, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<u64, ::vaelkeep_core::StoreError> {
                self.$field.revoke_agent_policy(scope_id, vault_id, policy_id, expected_row_version, now, audit).await
            }
            async fn create_agent_token(&self, scope_id: ::vaelkeep_core::Id, token: &::vaelkeep_core::VaultAgentToken, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<(), ::vaelkeep_core::StoreError> {
                self.$field.create_agent_token(scope_id, token, audit).await
            }
            async fn list_agent_tokens(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, include_revoked: bool) -> Result<Vec<::vaelkeep_core::VaultAgentToken>, ::vaelkeep_core::StoreError> {
                self.$field.list_agent_tokens(scope_id, vault_id, include_revoked).await
            }
            async fn revoke_agent_token(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, token_id: ::vaelkeep_core::Id, expected_row_version: u64, now: ::vaelkeep_core::Timestamp, audit: Option<::vaelkeep_core::VaultAuditInput>) -> Result<(), ::vaelkeep_core::StoreError> {
                self.$field.revoke_agent_token(scope_id, vault_id, token_id, expected_row_version, now, audit).await
            }
            async fn verify_and_consume_agent_token(&self, req: &::vaelkeep_core::AgentTokenConsumeRequest) -> Result<::vaelkeep_core::AgentTokenConsumeResult, ::vaelkeep_core::StoreError> {
                self.$field.verify_and_consume_agent_token(req).await
            }
            async fn verify_and_consume_agent_token_batch(&self, reqs: &[::vaelkeep_core::AgentTokenConsumeRequest]) -> Result<::vaelkeep_core::AgentTokenConsumeResult, ::vaelkeep_core::StoreError> {
                self.$field.verify_and_consume_agent_token_batch(reqs).await
            }
            async fn verify_agent_token_status(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, token_prefix: &str, presented_token_hash: &::vaelkeep_core::KeyBytes, now: ::vaelkeep_core::Timestamp) -> Result<::vaelkeep_core::VaultAgentToken, ::vaelkeep_core::StoreError> {
                self.$field.verify_agent_token_status(scope_id, vault_id, token_prefix, presented_token_hash, now).await
            }
            async fn append_audit(&self, audit: ::vaelkeep_core::VaultAuditInput) -> Result<::vaelkeep_core::VaultAudit, ::vaelkeep_core::StoreError> {
                self.$field.append_audit(audit).await
            }
            async fn list_audit(&self, chain_scope: ::vaelkeep_core::Id, vault_id: Option<::vaelkeep_core::Id>, after_seq: u64, limit: usize) -> Result<Vec<::vaelkeep_core::VaultAudit>, ::vaelkeep_core::StoreError> {
                self.$field.list_audit(chain_scope, vault_id, after_seq, limit).await
            }
            async fn list_changes(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, after_sync_seq: u64, limit: usize) -> Result<Vec<::vaelkeep_core::VaultChangeLog>, ::vaelkeep_core::StoreError> {
                self.$field.list_changes(scope_id, vault_id, after_sync_seq, limit).await
            }
            async fn upsert_sync_cursor(&self, cursor: &::vaelkeep_core::VaultSyncCursor) -> Result<(), ::vaelkeep_core::StoreError> {
                self.$field.upsert_sync_cursor(cursor).await
            }
            async fn get_sync_cursor(&self, scope_id: ::vaelkeep_core::Id, vault_id: ::vaelkeep_core::Id, device_id: ::vaelkeep_core::Id) -> Result<Option<::vaelkeep_core::VaultSyncCursor>, ::vaelkeep_core::StoreError> {
                self.$field.get_sync_cursor(scope_id, vault_id, device_id).await
            }
            async fn create_local_unlock_slot(&self, slot: &::vaelkeep_core::VaultLocalUnlockSlot) -> Result<(), ::vaelkeep_core::StoreError> {
                self.$field.create_local_unlock_slot(slot).await
            }
            async fn list_local_unlock_slots(&self) -> Result<Vec<::vaelkeep_core::VaultLocalUnlockSlot>, ::vaelkeep_core::StoreError> {
                self.$field.list_local_unlock_slots().await
            }
            async fn get_local_unlock_slot(&self, slot_id: ::vaelkeep_core::Id) -> Result<::vaelkeep_core::VaultLocalUnlockSlot, ::vaelkeep_core::StoreError> {
                self.$field.get_local_unlock_slot(slot_id).await
            }
            async fn revoke_local_unlock_slot(&self, slot_id: ::vaelkeep_core::Id, expected_row_version: u64, now: ::vaelkeep_core::Timestamp) -> Result<(), ::vaelkeep_core::StoreError> {
                self.$field.revoke_local_unlock_slot(slot_id, expected_row_version, now).await
            }
        }
    };
}
