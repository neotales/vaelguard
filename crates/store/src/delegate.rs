//! Delegation macro for backend wrapper structs around [`crate::DbapiVaultStore`].

/// Implements [`vaelguard_core::VaultStore`] for `$ty` by delegating every method
/// to `self.$field`.
#[macro_export]
macro_rules! delegate_vault_store {
    (impl for $ty:ty => $field:ident) => {
        $crate::delegate_vault_store!(impl [] for $ty => $field);
    };
    (impl [$($gen:tt)*] for $ty:ty => $field:ident) => {
        #[::async_trait::async_trait]
        #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
        impl <$($gen)*> ::vaelguard_core::VaultStore for $ty {
            fn store_format(&self) -> ::vaelguard_core::StoreFormat {
                self.$field.store_format()
            }
            async fn create_scope(&self, scope: &::vaelguard_core::VaultScope, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.create_scope(scope, audit).await
            }
            async fn get_scope(&self, scope_id: ::vaelguard_core::Id) -> Result<::vaelguard_core::VaultScope, ::vaelguard_core::StoreError> {
                self.$field.get_scope(scope_id).await
            }
            async fn list_scopes(&self) -> Result<Vec<::vaelguard_core::VaultScope>, ::vaelguard_core::StoreError> {
                self.$field.list_scopes().await
            }
            async fn update_scope(&self, scope: &::vaelguard_core::VaultScope, expected_row_version: u64, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.update_scope(scope, expected_row_version, audit).await
            }
            async fn set_scope_status(&self, scope_id: ::vaelguard_core::Id, status: ::vaelguard_core::ScopeStatus, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.set_scope_status(scope_id, status, expected_row_version, now, audit).await
            }
            async fn create_vault(&self, vault: &::vaelguard_core::Vault, initial_epochs: &[::vaelguard_core::VaultKeyEpoch], initial_slots: &[::vaelguard_core::VaultKeySlot], audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.create_vault(vault, initial_epochs, initial_slots, audit).await
            }
            async fn get_vault(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id) -> Result<::vaelguard_core::Vault, ::vaelguard_core::StoreError> {
                self.$field.get_vault(scope_id, vault_id).await
            }
            async fn get_vault_by_slug(&self, scope_id: ::vaelguard_core::Id, slug: &::vaelguard_core::VaultSlug) -> Result<::vaelguard_core::Vault, ::vaelguard_core::StoreError> {
                self.$field.get_vault_by_slug(scope_id, slug).await
            }
            async fn list_vaults(&self, scope_id: ::vaelguard_core::Id) -> Result<Vec<::vaelguard_core::Vault>, ::vaelguard_core::StoreError> {
                self.$field.list_vaults(scope_id).await
            }
            async fn update_vault(&self, vault: &::vaelguard_core::Vault, expected_row_version: u64, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.update_vault(vault, expected_row_version, audit).await
            }
            async fn trash_vault(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.trash_vault(scope_id, vault_id, expected_row_version, now, audit).await
            }
            async fn restore_vault(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.restore_vault(scope_id, vault_id, expected_row_version, now, audit).await
            }
            async fn create_key_epoch(&self, scope_id: ::vaelguard_core::Id, epoch: &::vaelguard_core::VaultKeyEpoch, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.create_key_epoch(scope_id, epoch, audit).await
            }
            async fn get_key_epoch(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, key_id: ::vaelguard_core::Id) -> Result<::vaelguard_core::VaultKeyEpoch, ::vaelguard_core::StoreError> {
                self.$field.get_key_epoch(scope_id, vault_id, key_id).await
            }
            async fn list_key_epochs(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, include_retired: bool) -> Result<Vec<::vaelguard_core::VaultKeyEpoch>, ::vaelguard_core::StoreError> {
                self.$field.list_key_epochs(scope_id, vault_id, include_retired).await
            }
            async fn retire_key_epoch(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, key_id: ::vaelguard_core::Id, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.retire_key_epoch(scope_id, vault_id, key_id, now, audit).await
            }
            async fn upsert_key_slot(&self, scope_id: ::vaelguard_core::Id, slot: &::vaelguard_core::VaultKeySlot, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.upsert_key_slot(scope_id, slot, audit).await
            }
            async fn list_key_slots(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id) -> Result<Vec<::vaelguard_core::VaultKeySlot>, ::vaelguard_core::StoreError> {
                self.$field.list_key_slots(scope_id, vault_id).await
            }
            async fn get_key_slot(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, slot_id: ::vaelguard_core::Id) -> Result<::vaelguard_core::VaultKeySlot, ::vaelguard_core::StoreError> {
                self.$field.get_key_slot(scope_id, vault_id, slot_id).await
            }
            async fn revoke_key_slot(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, slot_id: ::vaelguard_core::Id, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.revoke_key_slot(scope_id, vault_id, slot_id, expected_row_version, now, audit).await
            }
            async fn list_server_kek_slots(&self, scope_id: ::vaelguard_core::Id) -> Result<Vec<::vaelguard_core::VaultKeySlot>, ::vaelguard_core::StoreError> {
                self.$field.list_server_kek_slots(scope_id).await
            }
            async fn rewrap_server_kek_slots(&self, scope_id: ::vaelguard_core::Id, updates: &[(::vaelguard_core::Id, u64, Vec<u8>)], now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.rewrap_server_kek_slots(scope_id, updates, now, audit).await
            }
            async fn upsert_icon(&self, scope_id: ::vaelguard_core::Id, icon: &::vaelguard_core::VaultIcon, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.upsert_icon(scope_id, icon, audit).await
            }
            async fn get_icon(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, icon_id: &str) -> Result<::vaelguard_core::VaultIcon, ::vaelguard_core::StoreError> {
                self.$field.get_icon(scope_id, vault_id, icon_id).await
            }
            async fn list_icons(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id) -> Result<Vec<::vaelguard_core::VaultIcon>, ::vaelguard_core::StoreError> {
                self.$field.list_icons(scope_id, vault_id).await
            }
            async fn delete_icon(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, icon_id: &str, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.delete_icon(scope_id, vault_id, icon_id, now, audit).await
            }
            async fn create_group(&self, scope_id: ::vaelguard_core::Id, group: &::vaelguard_core::VaultGroup, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.create_group(scope_id, group, audit).await
            }
            async fn get_group(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, group_id: ::vaelguard_core::Id) -> Result<::vaelguard_core::VaultGroup, ::vaelguard_core::StoreError> {
                self.$field.get_group(scope_id, vault_id, group_id).await
            }
            async fn get_group_by_prefix(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, prefix: &::vaelguard_core::GroupPrefix) -> Result<::vaelguard_core::VaultGroup, ::vaelguard_core::StoreError> {
                self.$field.get_group_by_prefix(scope_id, vault_id, prefix).await
            }
            async fn list_groups(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id) -> Result<Vec<::vaelguard_core::VaultGroup>, ::vaelguard_core::StoreError> {
                self.$field.list_groups(scope_id, vault_id).await
            }
            async fn list_group_children(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, parent_id: Option<::vaelguard_core::Id>) -> Result<Vec<::vaelguard_core::VaultGroup>, ::vaelguard_core::StoreError> {
                self.$field.list_group_children(scope_id, vault_id, parent_id).await
            }
            async fn update_group(&self, scope_id: ::vaelguard_core::Id, group: &::vaelguard_core::VaultGroup, expected_row_version: u64, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.update_group(scope_id, group, expected_row_version, audit).await
            }
            async fn move_group(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, group_id: ::vaelguard_core::Id, new_parent_id: Option<::vaelguard_core::Id>, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.move_group(scope_id, vault_id, group_id, new_parent_id, expected_row_version, now, audit).await
            }
            async fn delete_group(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, group_id: ::vaelguard_core::Id, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.delete_group(scope_id, vault_id, group_id, expected_row_version, now, audit).await
            }
            async fn reorder_groups(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, parent_id: Option<::vaelguard_core::Id>, ordered_ids: &[::vaelguard_core::Id], now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.reorder_groups(scope_id, vault_id, parent_id, ordered_ids, now, audit).await
            }
            async fn create_secret(&self, req: ::vaelguard_core::CreateSecretRequest) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.create_secret(req).await
            }
            async fn get_secret(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, secret_id: ::vaelguard_core::Id) -> Result<::vaelguard_core::VaultSecret, ::vaelguard_core::StoreError> {
                self.$field.get_secret(scope_id, vault_id, secret_id).await
            }
            async fn get_secret_by_key(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, key: &::vaelguard_core::SecretKey) -> Result<::vaelguard_core::VaultSecret, ::vaelguard_core::StoreError> {
                self.$field.get_secret_by_key(scope_id, vault_id, key).await
            }
            async fn list_secrets(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, include_trashed: bool) -> Result<Vec<::vaelguard_core::VaultSecret>, ::vaelguard_core::StoreError> {
                self.$field.list_secrets(scope_id, vault_id, include_trashed).await
            }
            async fn list_secrets_in_group(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, group_id: Option<::vaelguard_core::Id>, include_trashed: bool) -> Result<Vec<::vaelguard_core::VaultSecret>, ::vaelguard_core::StoreError> {
                self.$field.list_secrets_in_group(scope_id, vault_id, group_id, include_trashed).await
            }
            async fn update_secret(&self, req: ::vaelguard_core::UpdateSecretRequest) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.update_secret(req).await
            }
            async fn update_secret_metadata(&self, req: ::vaelguard_core::UpdateSecretMetadataRequest) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.update_secret_metadata(req).await
            }
            async fn reorder_secrets(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, group_id: Option<::vaelguard_core::Id>, ordered_ids: &[::vaelguard_core::Id], now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.reorder_secrets(scope_id, vault_id, group_id, ordered_ids, now, audit).await
            }
            async fn trash_secret(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, secret_id: ::vaelguard_core::Id, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.trash_secret(scope_id, vault_id, secret_id, expected_row_version, now, audit).await
            }
            async fn restore_secret(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, secret_id: ::vaelguard_core::Id, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.restore_secret(scope_id, vault_id, secret_id, expected_row_version, now, audit).await
            }
            async fn purge_secret(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, secret_id: ::vaelguard_core::Id, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.purge_secret(scope_id, vault_id, secret_id, expected_row_version, now, audit).await
            }
            async fn set_secret_icon(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, secret_id: ::vaelguard_core::Id, icon_id: Option<&str>, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.set_secret_icon(scope_id, vault_id, secret_id, icon_id, expected_row_version, now, audit).await
            }
            async fn put_secret_field(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, secret_id: ::vaelguard_core::Id, field: &::vaelguard_core::VaultSecretField, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.put_secret_field(scope_id, vault_id, secret_id, field, expected_row_version, now, audit).await
            }
            async fn delete_secret_field(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, secret_id: ::vaelguard_core::Id, field_id: ::vaelguard_core::Id, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.delete_secret_field(scope_id, vault_id, secret_id, field_id, expected_row_version, now, audit).await
            }
            async fn get_secret_field(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, secret_id: ::vaelguard_core::Id, field_key: &::vaelguard_core::FieldKey) -> Result<::vaelguard_core::VaultSecretField, ::vaelguard_core::StoreError> {
                self.$field.get_secret_field(scope_id, vault_id, secret_id, field_key).await
            }
            async fn list_secret_fields(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, secret_id: ::vaelguard_core::Id) -> Result<Vec<::vaelguard_core::VaultSecretField>, ::vaelguard_core::StoreError> {
                self.$field.list_secret_fields(scope_id, vault_id, secret_id).await
            }
            async fn cas_update_stateful_field(&self, req: ::vaelguard_core::StatefulFieldAdvanceRequest) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.cas_update_stateful_field(req).await
            }
            async fn advance_stateful_field(&self, req: ::vaelguard_core::StatefulFieldAdvanceRequest) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.advance_stateful_field(req).await
            }
            async fn find_secret_ids_by_field(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, field_key: &::vaelguard_core::FieldKey, plain_digest: &[u8; 32]) -> Result<Vec<::vaelguard_core::Id>, ::vaelguard_core::StoreError> {
                self.$field.find_secret_ids_by_field(scope_id, vault_id, field_key, plain_digest).await
            }
            async fn set_secret_tags(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, secret_id: ::vaelguard_core::Id, tags: &[::vaelguard_core::VaultSecretTag], expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.set_secret_tags(scope_id, vault_id, secret_id, tags, expected_row_version, now, audit).await
            }
            async fn list_secret_tags(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, secret_id: ::vaelguard_core::Id) -> Result<Vec<::vaelguard_core::VaultSecretTag>, ::vaelguard_core::StoreError> {
                self.$field.list_secret_tags(scope_id, vault_id, secret_id).await
            }
            async fn find_secret_ids_by_tag(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, tag_key: &str, tag_value: Option<&str>) -> Result<Vec<::vaelguard_core::Id>, ::vaelguard_core::StoreError> {
                self.$field.find_secret_ids_by_tag(scope_id, vault_id, tag_key, tag_value).await
            }
            async fn put_secret_attachment(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, attachment: &::vaelguard_core::VaultAttachment, expected_row_version: u64, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.put_secret_attachment(scope_id, vault_id, attachment, expected_row_version, audit).await
            }
            async fn list_secret_attachments(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, secret_id: ::vaelguard_core::Id) -> Result<Vec<::vaelguard_core::VaultAttachmentMeta>, ::vaelguard_core::StoreError> {
                self.$field.list_secret_attachments(scope_id, vault_id, secret_id).await
            }
            async fn get_secret_attachment(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, secret_id: ::vaelguard_core::Id, attachment_id: ::vaelguard_core::Id) -> Result<::vaelguard_core::VaultAttachment, ::vaelguard_core::StoreError> {
                self.$field.get_secret_attachment(scope_id, vault_id, secret_id, attachment_id).await
            }
            async fn get_secret_attachment_by_name(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, secret_id: ::vaelguard_core::Id, name: &::vaelguard_core::AttachmentKey) -> Result<::vaelguard_core::VaultAttachment, ::vaelguard_core::StoreError> {
                self.$field.get_secret_attachment_by_name(scope_id, vault_id, secret_id, name).await
            }
            async fn delete_secret_attachment(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, secret_id: ::vaelguard_core::Id, attachment_id: ::vaelguard_core::Id, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.delete_secret_attachment(scope_id, vault_id, secret_id, attachment_id, expected_row_version, now, audit).await
            }
            async fn list_secret_versions(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, secret_id: ::vaelguard_core::Id) -> Result<Vec<::vaelguard_core::VaultSecretVersion>, ::vaelguard_core::StoreError> {
                self.$field.list_secret_versions(scope_id, vault_id, secret_id).await
            }
            async fn list_secret_version_meta(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, secret_id: ::vaelguard_core::Id) -> Result<Vec<::vaelguard_core::VaultSecretVersionMeta>, ::vaelguard_core::StoreError> {
                self.$field.list_secret_version_meta(scope_id, vault_id, secret_id).await
            }
            async fn get_secret_version(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, secret_id: ::vaelguard_core::Id, row_version: u64) -> Result<::vaelguard_core::VaultSecretVersion, ::vaelguard_core::StoreError> {
                self.$field.get_secret_version(scope_id, vault_id, secret_id, row_version).await
            }
            async fn list_secret_version_fields(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, secret_id: ::vaelguard_core::Id, row_version: u64) -> Result<Vec<::vaelguard_core::VaultSecretVersionField>, ::vaelguard_core::StoreError> {
                self.$field.list_secret_version_fields(scope_id, vault_id, secret_id, row_version).await
            }
            async fn restore_secret_version(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, secret_id: ::vaelguard_core::Id, row_version: u64, expected_row_version: u64, updated_by_kind: ::vaelguard_core::ActorKind, updated_by_id: Option<::vaelguard_core::Id>, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.restore_secret_version(scope_id, vault_id, secret_id, row_version, expected_row_version, updated_by_kind, updated_by_id, now, audit).await
            }
            async fn create_cert(&self, scope_id: ::vaelguard_core::Id, cert: &::vaelguard_core::VaultCert, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.create_cert(scope_id, cert, audit).await
            }
            async fn get_cert(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, cert_id: ::vaelguard_core::Id) -> Result<::vaelguard_core::VaultCert, ::vaelguard_core::StoreError> {
                self.$field.get_cert(scope_id, vault_id, cert_id).await
            }
            async fn get_cert_meta(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, cert_id: ::vaelguard_core::Id) -> Result<::vaelguard_core::VaultCertMeta, ::vaelguard_core::StoreError> {
                self.$field.get_cert_meta(scope_id, vault_id, cert_id).await
            }
            async fn list_certs(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, include_deleted: bool) -> Result<Vec<::vaelguard_core::VaultCertMeta>, ::vaelguard_core::StoreError> {
                self.$field.list_certs(scope_id, vault_id, include_deleted).await
            }
            async fn update_cert(&self, scope_id: ::vaelguard_core::Id, cert: &::vaelguard_core::VaultCert, expected_row_version: u64, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.update_cert(scope_id, cert, expected_row_version, audit).await
            }
            async fn trash_cert(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, cert_id: ::vaelguard_core::Id, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.trash_cert(scope_id, vault_id, cert_id, expected_row_version, now, audit).await
            }
            async fn purge_cert(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, cert_id: ::vaelguard_core::Id, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.purge_cert(scope_id, vault_id, cert_id, expected_row_version, now, audit).await
            }
            async fn create_key(&self, scope_id: ::vaelguard_core::Id, key: &::vaelguard_core::VaultKey, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.create_key(scope_id, key, audit).await
            }
            async fn get_key(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, key_id: ::vaelguard_core::Id) -> Result<::vaelguard_core::VaultKey, ::vaelguard_core::StoreError> {
                self.$field.get_key(scope_id, vault_id, key_id).await
            }
            async fn get_key_meta(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, key_id: ::vaelguard_core::Id) -> Result<::vaelguard_core::VaultKeyMeta, ::vaelguard_core::StoreError> {
                self.$field.get_key_meta(scope_id, vault_id, key_id).await
            }
            async fn list_keys(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, include_deleted: bool) -> Result<Vec<::vaelguard_core::VaultKeyMeta>, ::vaelguard_core::StoreError> {
                self.$field.list_keys(scope_id, vault_id, include_deleted).await
            }
            async fn update_key(&self, scope_id: ::vaelguard_core::Id, key: &::vaelguard_core::VaultKey, expected_row_version: u64, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.update_key(scope_id, key, expected_row_version, audit).await
            }
            async fn revoke_key(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, key_id: ::vaelguard_core::Id, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.revoke_key(scope_id, vault_id, key_id, expected_row_version, now, audit).await
            }
            async fn trash_key(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, key_id: ::vaelguard_core::Id, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.trash_key(scope_id, vault_id, key_id, expected_row_version, now, audit).await
            }
            async fn purge_key(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, key_id: ::vaelguard_core::Id, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.purge_key(scope_id, vault_id, key_id, expected_row_version, now, audit).await
            }
            async fn publish_template(&self, manifest: &::vaelguard_core::SecretTemplateManifest, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.publish_template(manifest, audit).await
            }
            async fn get_template(&self, secret_type: &str, revision: i64) -> Result<::vaelguard_core::SecretTemplateManifest, ::vaelguard_core::StoreError> {
                self.$field.get_template(secret_type, revision).await
            }
            async fn list_templates(&self, owner_scope_id: Option<::vaelguard_core::Id>, include_retired: bool) -> Result<Vec<::vaelguard_core::SecretTemplateManifest>, ::vaelguard_core::StoreError> {
                self.$field.list_templates(owner_scope_id, include_retired).await
            }
            async fn list_all_templates(&self, include_retired: bool) -> Result<Vec<::vaelguard_core::SecretTemplateManifest>, ::vaelguard_core::StoreError> {
                self.$field.list_all_templates(include_retired).await
            }
            async fn retire_template(&self, secret_type: &str, revision: i64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.retire_template(secret_type, revision, now, audit).await
            }
            async fn upsert_member(&self, member: &::vaelguard_core::VaultMember, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.upsert_member(member, audit).await
            }
            async fn get_member(&self, scope_id: ::vaelguard_core::Id, principal_id: ::vaelguard_core::Id) -> Result<::vaelguard_core::VaultMember, ::vaelguard_core::StoreError> {
                self.$field.get_member(scope_id, principal_id).await
            }
            async fn list_members(&self, scope_id: ::vaelguard_core::Id, include_revoked: bool) -> Result<Vec<::vaelguard_core::VaultMember>, ::vaelguard_core::StoreError> {
                self.$field.list_members(scope_id, include_revoked).await
            }
            async fn set_member_role_state(&self, scope_id: ::vaelguard_core::Id, principal_id: ::vaelguard_core::Id, role: ::vaelguard_core::MemberRole, state: ::vaelguard_core::MemberState, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.set_member_role_state(scope_id, principal_id, role, state, expected_row_version, now, audit).await
            }
            async fn upsert_member_group(&self, group: &::vaelguard_core::VaultMemberGroup, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.upsert_member_group(group, audit).await
            }
            async fn get_member_group(&self, scope_id: ::vaelguard_core::Id, group_id: ::vaelguard_core::Id) -> Result<::vaelguard_core::VaultMemberGroup, ::vaelguard_core::StoreError> {
                self.$field.get_member_group(scope_id, group_id).await
            }
            async fn list_member_groups(&self, scope_id: ::vaelguard_core::Id) -> Result<Vec<::vaelguard_core::VaultMemberGroup>, ::vaelguard_core::StoreError> {
                self.$field.list_member_groups(scope_id).await
            }
            async fn delete_member_group(&self, scope_id: ::vaelguard_core::Id, group_id: ::vaelguard_core::Id, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.delete_member_group(scope_id, group_id, expected_row_version, now, audit).await
            }
            async fn add_member_group_member(&self, scope_id: ::vaelguard_core::Id, group_id: ::vaelguard_core::Id, principal_id: ::vaelguard_core::Id, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.add_member_group_member(scope_id, group_id, principal_id, audit).await
            }
            async fn remove_member_group_member(&self, scope_id: ::vaelguard_core::Id, group_id: ::vaelguard_core::Id, principal_id: ::vaelguard_core::Id, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.remove_member_group_member(scope_id, group_id, principal_id, audit).await
            }
            async fn list_member_group_members(&self, scope_id: ::vaelguard_core::Id, group_id: ::vaelguard_core::Id) -> Result<Vec<::vaelguard_core::Id>, ::vaelguard_core::StoreError> {
                self.$field.list_member_group_members(scope_id, group_id).await
            }
            async fn create_grant(&self, scope_id: ::vaelguard_core::Id, grant: &::vaelguard_core::VaultGrant, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.create_grant(scope_id, grant, audit).await
            }
            async fn get_grant(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, grant_id: ::vaelguard_core::Id) -> Result<::vaelguard_core::VaultGrant, ::vaelguard_core::StoreError> {
                self.$field.get_grant(scope_id, vault_id, grant_id).await
            }
            async fn list_grants(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id) -> Result<Vec<::vaelguard_core::VaultGrant>, ::vaelguard_core::StoreError> {
                self.$field.list_grants(scope_id, vault_id).await
            }
            async fn revoke_grant(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, grant_id: ::vaelguard_core::Id, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.revoke_grant(scope_id, vault_id, grant_id, expected_row_version, now, audit).await
            }
            async fn evaluate_permissions(&self, req: &::vaelguard_core::EvalGrantRequest) -> Result<Vec<::vaelguard_core::VaultCapability>, ::vaelguard_core::StoreError> {
                self.$field.evaluate_permissions(req).await
            }
            async fn evaluate_effective_grants(&self, req: &::vaelguard_core::EvalGrantRequest) -> Result<(Vec<::vaelguard_core::VaultCapability>, Vec<::vaelguard_core::VaultCapability>), ::vaelguard_core::StoreError> {
                self.$field.evaluate_effective_grants(req).await
            }
            async fn create_member_share(&self, share: &::vaelguard_core::VaultMemberShare, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.create_member_share(share, audit).await
            }
            async fn get_member_share(&self, scope_id: ::vaelguard_core::Id, share_id: ::vaelguard_core::Id) -> Result<::vaelguard_core::VaultMemberShare, ::vaelguard_core::StoreError> {
                self.$field.get_member_share(scope_id, share_id).await
            }
            async fn peek_member_share_by_digest(&self, scope_id: ::vaelguard_core::Id, token_digest: &::vaelguard_core::KeyBytes) -> Result<::vaelguard_core::VaultMemberShare, ::vaelguard_core::StoreError> {
                self.$field.peek_member_share_by_digest(scope_id, token_digest).await
            }
            async fn revoke_member_share(&self, scope_id: ::vaelguard_core::Id, share_id: ::vaelguard_core::Id, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.revoke_member_share(scope_id, share_id, now, audit).await
            }
            async fn redeem_member_share(&self, req: &::vaelguard_core::RedeemMemberShareRequest) -> Result<::vaelguard_core::MemberShareRedemption, ::vaelguard_core::StoreError> {
                self.$field.redeem_member_share(req).await
            }
            async fn upsert_agent_policy(&self, scope_id: ::vaelguard_core::Id, policy: &::vaelguard_core::VaultAgentPolicy, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.upsert_agent_policy(scope_id, policy, audit).await
            }
            async fn get_agent_policy(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, policy_id: ::vaelguard_core::Id) -> Result<::vaelguard_core::VaultAgentPolicy, ::vaelguard_core::StoreError> {
                self.$field.get_agent_policy(scope_id, vault_id, policy_id).await
            }
            async fn list_agent_policies(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, include_revoked: bool) -> Result<Vec<::vaelguard_core::VaultAgentPolicy>, ::vaelguard_core::StoreError> {
                self.$field.list_agent_policies(scope_id, vault_id, include_revoked).await
            }
            async fn revoke_agent_policy(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, policy_id: ::vaelguard_core::Id, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.revoke_agent_policy(scope_id, vault_id, policy_id, expected_row_version, now, audit).await
            }
            async fn create_agent_token(&self, scope_id: ::vaelguard_core::Id, token: &::vaelguard_core::VaultAgentToken, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.create_agent_token(scope_id, token, audit).await
            }
            async fn list_agent_tokens(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, include_revoked: bool) -> Result<Vec<::vaelguard_core::VaultAgentToken>, ::vaelguard_core::StoreError> {
                self.$field.list_agent_tokens(scope_id, vault_id, include_revoked).await
            }
            async fn revoke_agent_token(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, token_id: ::vaelguard_core::Id, expected_row_version: u64, now: ::vaelguard_core::Timestamp, audit: Option<::vaelguard_core::VaultAuditInput>) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.revoke_agent_token(scope_id, vault_id, token_id, expected_row_version, now, audit).await
            }
            async fn verify_and_consume_agent_token(&self, req: &::vaelguard_core::AgentTokenConsumeRequest) -> Result<::vaelguard_core::AgentTokenConsumeResult, ::vaelguard_core::StoreError> {
                self.$field.verify_and_consume_agent_token(req).await
            }
            async fn verify_and_consume_agent_token_batch(&self, reqs: &[::vaelguard_core::AgentTokenConsumeRequest]) -> Result<::vaelguard_core::AgentTokenConsumeResult, ::vaelguard_core::StoreError> {
                self.$field.verify_and_consume_agent_token_batch(reqs).await
            }
            async fn verify_agent_token_status(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, token_prefix: &str, presented_token_hash: &::vaelguard_core::KeyBytes, now: ::vaelguard_core::Timestamp) -> Result<::vaelguard_core::VaultAgentToken, ::vaelguard_core::StoreError> {
                self.$field.verify_agent_token_status(scope_id, vault_id, token_prefix, presented_token_hash, now).await
            }
            async fn append_audit(&self, audit: ::vaelguard_core::VaultAuditInput) -> Result<::vaelguard_core::VaultAudit, ::vaelguard_core::StoreError> {
                self.$field.append_audit(audit).await
            }
            async fn list_audit(&self, chain_scope: ::vaelguard_core::Id, vault_id: Option<::vaelguard_core::Id>, after_seq: u64, limit: usize) -> Result<Vec<::vaelguard_core::VaultAudit>, ::vaelguard_core::StoreError> {
                self.$field.list_audit(chain_scope, vault_id, after_seq, limit).await
            }
            async fn list_changes(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, after_sync_seq: u64, limit: usize) -> Result<Vec<::vaelguard_core::VaultChangeLog>, ::vaelguard_core::StoreError> {
                self.$field.list_changes(scope_id, vault_id, after_sync_seq, limit).await
            }
            async fn upsert_sync_cursor(&self, cursor: &::vaelguard_core::VaultSyncCursor) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.upsert_sync_cursor(cursor).await
            }
            async fn get_sync_cursor(&self, scope_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id, device_id: ::vaelguard_core::Id) -> Result<Option<::vaelguard_core::VaultSyncCursor>, ::vaelguard_core::StoreError> {
                self.$field.get_sync_cursor(scope_id, vault_id, device_id).await
            }
            async fn create_local_unlock_slot(&self, slot: &::vaelguard_core::VaultLocalUnlockSlot) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.create_local_unlock_slot(slot).await
            }
            async fn list_local_unlock_slots(&self) -> Result<Vec<::vaelguard_core::VaultLocalUnlockSlot>, ::vaelguard_core::StoreError> {
                self.$field.list_local_unlock_slots().await
            }
            async fn get_local_unlock_slot(&self, slot_id: ::vaelguard_core::Id) -> Result<::vaelguard_core::VaultLocalUnlockSlot, ::vaelguard_core::StoreError> {
                self.$field.get_local_unlock_slot(slot_id).await
            }
            async fn revoke_local_unlock_slot(&self, slot_id: ::vaelguard_core::Id, expected_row_version: u64, now: ::vaelguard_core::Timestamp) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.revoke_local_unlock_slot(slot_id, expected_row_version, now).await
            }
        }
    };
}
