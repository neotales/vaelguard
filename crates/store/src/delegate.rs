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
        impl <$($gen)*> ::vaelguard_core::VaultStore for $ty {
            fn store_kind(&self) -> ::vaelguard_core::StoreKind {
                self.$field.store_kind()
            }
            async fn upsert_encryption_policy(
        &self,
        policy: &::vaelguard_core::VaultEncryptionPolicy,
    ) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.upsert_encryption_policy(policy).await
            }
            async fn get_encryption_policy(
        &self,
        tenant_id: ::vaelguard_core::Id,
        scope_kind: ::vaelguard_core::PolicyScopeKind,
        scope_id: ::vaelguard_core::Id,
    ) -> Result<Option<::vaelguard_core::VaultEncryptionPolicy>, ::vaelguard_core::StoreError> {
                self.$field.get_encryption_policy(tenant_id, scope_kind, scope_id).await
            }
            async fn create_vault(
        &self,
        vault: &::vaelguard_core::Vault,
        initial_slots: &[::vaelguard_core::VaultKeySlot],
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.create_vault(vault, initial_slots, audit).await
            }
            async fn get_vault(&self, tenant_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id) -> Result<::vaelguard_core::Vault, ::vaelguard_core::StoreError> {
                self.$field.get_vault(tenant_id, vault_id).await
            }
            async fn get_vault_by_slug(&self, tenant_id: ::vaelguard_core::Id, slug: &::vaelguard_core::VaultSlug)
    -> Result<::vaelguard_core::Vault, ::vaelguard_core::StoreError> {
                self.$field.get_vault_by_slug(tenant_id, slug).await
            }
            async fn list_vaults(&self, tenant_id: ::vaelguard_core::Id) -> Result<Vec<::vaelguard_core::Vault>, ::vaelguard_core::StoreError> {
                self.$field.list_vaults(tenant_id).await
            }
            async fn trash_vault(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.trash_vault(tenant_id, vault_id, expected_row_version, now, audit).await
            }
            async fn rotate_vault_dek(&self, req: ::vaelguard_core::RotateVaultDekRequest) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.rotate_vault_dek(req).await
            }
            async fn create_folder(
        &self,
        folder: &::vaelguard_core::VaultFolder,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.create_folder(folder, audit).await
            }
            async fn get_folder(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        folder_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::VaultFolder, ::vaelguard_core::StoreError> {
                self.$field.get_folder(tenant_id, vault_id, folder_id).await
            }
            async fn move_folder(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        folder_id: ::vaelguard_core::Id,
        new_parent_id: Option<::vaelguard_core::Id>,
        new_label_cipher: &[u8],
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.move_folder(tenant_id, vault_id, folder_id, new_parent_id, new_label_cipher, expected_row_version, now, audit).await
            }
            async fn trash_folder(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        folder_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.trash_folder(tenant_id, vault_id, folder_id, expected_row_version, now, audit).await
            }
            async fn list_folders(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        include_deleted: bool,
    ) -> Result<Vec<::vaelguard_core::VaultFolder>, ::vaelguard_core::StoreError> {
                self.$field.list_folders(tenant_id, vault_id, include_deleted).await
            }
            async fn create_secret(&self, req: ::vaelguard_core::CreateSecretRequest) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.create_secret(req).await
            }
            async fn create_secret_with_passkey_index(
        &self,
        req: ::vaelguard_core::CreateSecretRequest,
        passkey_index: Option<&::vaelguard_core::VaultPasskeyIndex>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.create_secret_with_passkey_index(req, passkey_index).await
            }
            async fn get_secret(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::VaultSecret, ::vaelguard_core::StoreError> {
                self.$field.get_secret(tenant_id, vault_id, secret_id).await
            }
            async fn get_secret_by_path(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_kind: ::vaelguard_core::VaultSecretKind,
        path: &::vaelguard_core::VaultPath,
    ) -> Result<::vaelguard_core::VaultSecret, ::vaelguard_core::StoreError> {
                self.$field.get_secret_by_path(tenant_id, vault_id, secret_kind, path).await
            }
            async fn list_secrets(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        include_deleted: bool,
    ) -> Result<Vec<::vaelguard_core::VaultSecret>, ::vaelguard_core::StoreError> {
                self.$field.list_secrets(tenant_id, vault_id, include_deleted).await
            }
            async fn put_secret_version(&self, req: ::vaelguard_core::PutSecretVersionRequest) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.put_secret_version(req).await
            }
            async fn put_secret_version_with_passkey_index(
        &self,
        req: ::vaelguard_core::PutSecretVersionRequest,
        passkey_index: Option<&::vaelguard_core::VaultPasskeyIndex>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.put_secret_version_with_passkey_index(req, passkey_index).await
            }
            async fn get_secret_version(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
        version_num: Option<u64>,
    ) -> Result<::vaelguard_core::VaultSecretVersion, ::vaelguard_core::StoreError> {
                self.$field.get_secret_version(tenant_id, vault_id, secret_id, version_num).await
            }
            async fn list_secret_versions(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
    ) -> Result<Vec<::vaelguard_core::VaultSecretVersionMeta>, ::vaelguard_core::StoreError> {
                self.$field.list_secret_versions(tenant_id, vault_id, secret_id).await
            }
            async fn soft_delete_secret(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.soft_delete_secret(tenant_id, vault_id, secret_id, expected_row_version, now, audit).await
            }
            async fn restore_secret(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.restore_secret(tenant_id, vault_id, secret_id, expected_row_version, now, audit).await
            }
            async fn purge_secret(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.purge_secret(tenant_id, vault_id, secret_id, expected_row_version, now, audit).await
            }
            async fn read_key_meta(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::VaultKeyMeta, ::vaelguard_core::StoreError> {
                self.$field.read_key_meta(tenant_id, vault_id, secret_id).await
            }
            async fn revoke_key(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
        expected_key_row_version: u64,
        expected_secret_row_version: u64,
        actor_kind: ::vaelguard_core::ActorKind,
        actor_id: Option<::vaelguard_core::Id>,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.revoke_key(tenant_id, vault_id, secret_id, expected_key_row_version, expected_secret_row_version, actor_kind, actor_id, now, audit).await
            }
            async fn read_cert_meta(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::VaultCertMeta, ::vaelguard_core::StoreError> {
                self.$field.read_cert_meta(tenant_id, vault_id, secret_id).await
            }
            async fn lookup_login_index(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        match_kind: ::vaelguard_core::LoginMatchKind,
        origin_hmac: &[u8; 32],
        now: ::vaelguard_core::Timestamp,
    ) -> Result<Vec<::vaelguard_core::VaultSecret>, ::vaelguard_core::StoreError> {
                self.$field.lookup_login_index(tenant_id, vault_id, match_kind, origin_hmac, now).await
            }
            async fn create_secret_link(
        &self,
        link: &::vaelguard_core::VaultSecretLink,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.create_secret_link(link, audit).await
            }
            async fn delete_secret_link(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        link_kind: ::vaelguard_core::SecretLinkKind,
        source_id: ::vaelguard_core::Id,
        target_id: ::vaelguard_core::Id,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.delete_secret_link(tenant_id, vault_id, link_kind, source_id, target_id, now, audit).await
            }
            async fn list_secret_links(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
    ) -> Result<Vec<::vaelguard_core::VaultSecretLink>, ::vaelguard_core::StoreError> {
                self.$field.list_secret_links(tenant_id, vault_id, secret_id).await
            }
            async fn list_vault_links(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
    ) -> Result<Vec<::vaelguard_core::VaultSecretLink>, ::vaelguard_core::StoreError> {
                self.$field.list_vault_links(tenant_id, vault_id).await
            }
            async fn upsert_key_slot(
        &self,
        slot: &::vaelguard_core::VaultKeySlot,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.upsert_key_slot(slot, audit).await
            }
            async fn list_key_slots(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
    ) -> Result<Vec<::vaelguard_core::VaultKeySlot>, ::vaelguard_core::StoreError> {
                self.$field.list_key_slots(tenant_id, vault_id).await
            }
            async fn list_server_kek_slots(&self, tenant_id: ::vaelguard_core::Id) -> Result<Vec<::vaelguard_core::VaultKeySlot>, ::vaelguard_core::StoreError> {
                self.$field.list_server_kek_slots(tenant_id).await
            }
            async fn rewrap_server_kek_slots(
                &self,
                tenant_id: ::vaelguard_core::Id,
                updates: &[(::vaelguard_core::Id, u64, Vec<u8>)],
                now: ::vaelguard_core::Timestamp,
                audit: Option<::vaelguard_core::VaultAuditInput>,
            ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.rewrap_server_kek_slots(tenant_id, updates, now, audit).await
            }
            async fn revoke_key_slot(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        slot_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.revoke_key_slot(tenant_id, vault_id, slot_id, expected_row_version, now, audit).await
            }
            async fn create_grant(
        &self,
        grant: &::vaelguard_core::VaultGrant,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.create_grant(grant, audit).await
            }
            async fn revoke_grant(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        grant_id: ::vaelguard_core::Id,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.revoke_grant(tenant_id, vault_id, grant_id, now, audit).await
            }
            async fn get_grant(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        grant_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::VaultGrant, ::vaelguard_core::StoreError> {
                self.$field.get_grant(tenant_id, vault_id, grant_id).await
            }
            async fn list_grants(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
    ) -> Result<Vec<::vaelguard_core::VaultGrant>, ::vaelguard_core::StoreError> {
                self.$field.list_grants(tenant_id, vault_id).await
            }
            async fn evaluate_permissions(
        &self,
        req: &::vaelguard_core::EvalGrantRequest,
    ) -> Result<Vec<::vaelguard_core::VaultCapability>, ::vaelguard_core::StoreError> {
                self.$field.evaluate_permissions(req).await
            }
            async fn evaluate_effective_grants(
        &self,
        req: &::vaelguard_core::EvalGrantRequest,
    ) -> Result<(Vec<::vaelguard_core::VaultCapability>, Vec<::vaelguard_core::VaultCapability>), ::vaelguard_core::StoreError> {
                self.$field.evaluate_effective_grants(req).await
            }
            async fn append_audit(&self, audit: ::vaelguard_core::VaultAuditInput) -> Result<::vaelguard_core::VaultAudit, ::vaelguard_core::StoreError> {
                self.$field.append_audit(audit).await
            }
            async fn list_audit(
        &self,
        chain_scope: ::vaelguard_core::Id,
        vault_id: Option<::vaelguard_core::Id>,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<::vaelguard_core::VaultAudit>, ::vaelguard_core::StoreError> {
                self.$field.list_audit(chain_scope, vault_id, after_seq, limit).await
            }
            async fn list_changes(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        after_sync_seq: u64,
        limit: usize,
    ) -> Result<Vec<::vaelguard_core::VaultChangeLog>, ::vaelguard_core::StoreError> {
                self.$field.list_changes(tenant_id, vault_id, after_sync_seq, limit).await
            }
            async fn upsert_sync_cursor(&self, cursor: &::vaelguard_core::VaultSyncCursor) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.upsert_sync_cursor(cursor).await
            }
            async fn get_sync_cursor(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        device_id: ::vaelguard_core::Id,
    ) -> Result<Option<::vaelguard_core::VaultSyncCursor>, ::vaelguard_core::StoreError> {
                self.$field.get_sync_cursor(tenant_id, vault_id, device_id).await
            }
            async fn create_local_unlock_slot(&self, slot: &::vaelguard_core::VaultLocalUnlockSlot)
    -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.create_local_unlock_slot(slot).await
            }
            async fn list_local_unlock_slots(&self) -> Result<Vec<::vaelguard_core::VaultLocalUnlockSlot>, ::vaelguard_core::StoreError> {
                self.$field.list_local_unlock_slots().await
            }
            async fn get_local_unlock_slot(&self, slot_id: ::vaelguard_core::Id) -> Result<::vaelguard_core::VaultLocalUnlockSlot, ::vaelguard_core::StoreError> {
                self.$field.get_local_unlock_slot(slot_id).await
            }
            async fn revoke_local_unlock_slot(
        &self,
        slot_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
    ) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.revoke_local_unlock_slot(slot_id, expected_row_version, now).await
            }
            async fn upsert_sync_remote(&self, remote: &::vaelguard_core::VaultSyncRemote) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.upsert_sync_remote(remote).await
            }
            async fn list_sync_remotes(&self, vault_id: ::vaelguard_core::Id) -> Result<Vec<::vaelguard_core::VaultSyncRemote>, ::vaelguard_core::StoreError> {
                self.$field.list_sync_remotes(vault_id).await
            }
            async fn insert_org_ca(&self, ca: &::vaelguard_core::VaultOrgCa) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.insert_org_ca(ca).await
            }
            async fn insert_org_ca_crl(&self, crl: &::vaelguard_core::VaultOrgCaCrl) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.insert_org_ca_crl(crl).await
            }
            async fn insert_principal_key(&self, key: &::vaelguard_core::VaultPrincipalKey) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.insert_principal_key(key).await
            }
            async fn revoke_principal_key(
        &self,
        tenant_id: ::vaelguard_core::Id,
        key_id: ::vaelguard_core::Id,
        reason: Option<&str>,
        now: ::vaelguard_core::Timestamp,
    ) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.revoke_principal_key(tenant_id, key_id, reason, now).await
            }
            async fn upsert_icon(&self, icon: &::vaelguard_core::VaultIcon) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.upsert_icon(icon).await
            }
            async fn get_icon(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        icon_id: &str,
    ) -> Result<::vaelguard_core::VaultIcon, ::vaelguard_core::StoreError> {
                self.$field.get_icon(tenant_id, vault_id, icon_id).await
            }
            async fn list_icons(&self, tenant_id: ::vaelguard_core::Id, vault_id: ::vaelguard_core::Id) -> Result<Vec<::vaelguard_core::VaultIcon>, ::vaelguard_core::StoreError> {
                self.$field.list_icons(tenant_id, vault_id).await
            }
            async fn delete_icon(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        icon_id: &str,
    ) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.delete_icon(tenant_id, vault_id, icon_id).await
            }
            async fn set_secret_tags(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
        tags: &[::vaelguard_core::VaultSecretTag],
        now: ::vaelguard_core::Timestamp,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.set_secret_tags(tenant_id, vault_id, secret_id, tags, now).await
            }
            async fn list_secret_tags(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
    ) -> Result<Vec<::vaelguard_core::VaultSecretTag>, ::vaelguard_core::StoreError> {
                self.$field.list_secret_tags(tenant_id, vault_id, secret_id).await
            }
            async fn find_secret_ids_by_tag(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        tag_key: &str,
        tag_value: Option<&str>,
    ) -> Result<Vec<::vaelguard_core::Id>, ::vaelguard_core::StoreError> {
                self.$field.find_secret_ids_by_tag(tenant_id, vault_id, tag_key, tag_value).await
            }
            async fn put_secret_attachment(
        &self,
        attachment: &::vaelguard_core::VaultAttachment,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.put_secret_attachment(attachment, audit).await
            }
            async fn list_secret_attachments(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
    ) -> Result<Vec<::vaelguard_core::VaultAttachmentMeta>, ::vaelguard_core::StoreError> {
                self.$field.list_secret_attachments(tenant_id, vault_id, secret_id).await
            }
            async fn get_secret_attachment(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        attachment_id: ::vaelguard_core::Id,
    ) -> Result<::vaelguard_core::VaultAttachment, ::vaelguard_core::StoreError> {
                self.$field.get_secret_attachment(tenant_id, vault_id, attachment_id).await
            }
            async fn delete_secret_attachment(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        attachment_id: ::vaelguard_core::Id,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.delete_secret_attachment(tenant_id, vault_id, attachment_id, now, audit).await
            }
            async fn upsert_passkey_index(&self, index: &::vaelguard_core::VaultPasskeyIndex) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.upsert_passkey_index(index).await
            }
            async fn list_passkeys_by_rp(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        rp_id_hmac: &[u8; 32],
        now: ::vaelguard_core::Timestamp,
    ) -> Result<Vec<::vaelguard_core::VaultSecret>, ::vaelguard_core::StoreError> {
                self.$field.list_passkeys_by_rp(tenant_id, vault_id, rp_id_hmac, now).await
            }
            async fn upsert_agent_policy(
        &self,
        policy: &::vaelguard_core::VaultAgentPolicy,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.upsert_agent_policy(policy, audit).await
            }
            async fn list_agent_policies(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        include_revoked: bool,
    ) -> Result<Vec<::vaelguard_core::VaultAgentPolicy>, ::vaelguard_core::StoreError> {
                self.$field.list_agent_policies(tenant_id, vault_id, include_revoked).await
            }
            async fn revoke_agent_policy(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        policy_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.revoke_agent_policy(tenant_id, vault_id, policy_id, expected_row_version, now, audit).await
            }
            async fn create_agent_token(
        &self,
        token: &::vaelguard_core::VaultAgentToken,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.create_agent_token(token, audit).await
            }
            async fn list_agent_tokens(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        include_revoked: bool,
    ) -> Result<Vec<::vaelguard_core::VaultAgentToken>, ::vaelguard_core::StoreError> {
                self.$field.list_agent_tokens(tenant_id, vault_id, include_revoked).await
            }
            async fn revoke_agent_token(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        token_id: ::vaelguard_core::Id,
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.revoke_agent_token(tenant_id, vault_id, token_id, expected_row_version, now, audit).await
            }
            async fn verify_and_consume_agent_token(
        &self,
        req: &::vaelguard_core::AgentTokenConsumeRequest,
    ) -> Result<::vaelguard_core::AgentTokenConsumeResult, ::vaelguard_core::StoreError> {
                self.$field.verify_and_consume_agent_token(req).await
            }
            async fn verify_and_consume_agent_token_batch(
        &self,
        reqs: &[::vaelguard_core::AgentTokenConsumeRequest],
    ) -> Result<::vaelguard_core::AgentTokenConsumeResult, ::vaelguard_core::StoreError> {
                self.$field.verify_and_consume_agent_token_batch(reqs).await
            }
            async fn verify_agent_token_status(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        token_prefix: &str,
        presented_token_hash: &::vaelguard_core::KeyBytes,
        now: ::vaelguard_core::Timestamp,
    ) -> Result<::vaelguard_core::VaultAgentToken, ::vaelguard_core::StoreError> {
                self.$field.verify_agent_token_status(tenant_id, vault_id, token_prefix, presented_token_hash, now).await
            }
            async fn set_secret_icon(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
        icon_id: Option<&str>,
        new_metadata_cipher: &[u8],
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.set_secret_icon(tenant_id, vault_id, secret_id, icon_id, new_metadata_cipher, expected_row_version, now, audit).await
            }
            async fn set_folder_icon(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        folder_id: ::vaelguard_core::Id,
        icon_id: Option<&str>,
        new_label_cipher: &[u8],
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.set_folder_icon(tenant_id, vault_id, folder_id, icon_id, new_label_cipher, expected_row_version, now, audit).await
            }
            async fn set_secret_status(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
        secret_id: ::vaelguard_core::Id,
        disabled: bool,
        expires_at: Option<::vaelguard_core::Timestamp>,
        new_metadata_cipher: &[u8],
        expected_row_version: u64,
        now: ::vaelguard_core::Timestamp,
        audit: Option<::vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.set_secret_status(tenant_id, vault_id, secret_id, disabled, expires_at, new_metadata_cipher, expected_row_version, now, audit).await
            }
            async fn upsert_local_factor_hint(
        &self,
        hint: &::vaelguard_core::VaultLocalFactorHint,
    ) -> Result<(), ::vaelguard_core::StoreError> {
                self.$field.upsert_local_factor_hint(hint).await
            }
            async fn list_local_factor_hints(
        &self,
        slot_id: ::vaelguard_core::Id,
    ) -> Result<Vec<::vaelguard_core::VaultLocalFactorHint>, ::vaelguard_core::StoreError> {
                self.$field.list_local_factor_hints(slot_id).await
            }
            async fn update_folder_and_cascade_paths(
        &self,
        req: ::vaelguard_core::UpdateFolderCascadeRequest,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.update_folder_and_cascade_paths(req).await
            }
            async fn update_secret_metadata(
        &self,
        req: ::vaelguard_core::UpdateSecretMetadataRequest,
    ) -> Result<u64, ::vaelguard_core::StoreError> {
                self.$field.update_secret_metadata(req).await
            }
            async fn commit_import_bundle(
        &self,
        req: ::vaelguard_core::ImportBundleRequest,
    ) -> Result<::vaelguard_core::ImportBundleResult, ::vaelguard_core::StoreError> {
                self.$field.commit_import_bundle(req).await
            }
            async fn list_secret_key_meta(
        &self,
        tenant_id: ::vaelguard_core::Id,
        vault_id: ::vaelguard_core::Id,
    ) -> Result<Vec<(::vaelguard_core::Id, ::vaelguard_core::KeyUsage, Option<::vaelguard_core::KeyKind>)>, ::vaelguard_core::StoreError> {
                self.$field.list_secret_key_meta(tenant_id, vault_id).await
            }
        }
    };
}
