//! Templates, icons, audit, backup, Litestream config, and HIBP helpers.

use std::path::Path;

use vaelguard_core::{
    ActorKind, Id, SecretBytes, SecretTemplateManifest, StoreError, VaultAudit, VaultIcon,
    VaultStore, builtin_templates, validate_and_normalize_icon, validate_template_manifest,
};
use vaelguard_seal::{BreachResult, VGDB1_FLAG_FIPS_MODE, Vgdb1SealParams};

use super::{LocalVaultClient, generate_litestream_config, now_micros};
use crate::error::ClientError;
use crate::hibp;
use crate::vgdb1_io::{Vgdb1DiskPersister, build_vgdb1_slots_from_rows, write_sealed_vgdb1_locked};

impl LocalVaultClient {
    /// Publish one immutable template revision (9 built-ins and custom
    /// `custom_<uuid32hex>` templates share this validated manifest path).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid manifest, wrong owner scope, or DB failure.
    pub async fn publish_template(
        &self,
        manifest: &SecretTemplateManifest,
    ) -> Result<(), ClientError> {
        let _ = self.require_mk()?;
        validate_template_manifest(manifest)
            .map_err(|_| ClientError::InvalidInput("invalid template manifest"))?;
        if let Some(owner) = manifest.owner_scope_id
            && owner != self.scope_id
        {
            return Err(ClientError::InvalidInput("template owner scope mismatch"));
        }
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "template.publish",
            Some("secret_template"),
            None,
            now,
        );
        Ok(self.store.publish_template(manifest, Some(audit)).await?)
    }

    /// Fetch one template revision (store, with built-in fallback).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn get_template(
        &self,
        secret_type: &str,
        revision: i64,
    ) -> Result<SecretTemplateManifest, ClientError> {
        let _ = self.require_mk()?;
        self.template_for(secret_type, revision).await
    }

    /// List visible templates (store-seeded built-ins plus custom revisions).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_templates(
        &self,
        include_retired: bool,
    ) -> Result<Vec<SecretTemplateManifest>, ClientError> {
        let _ = self.require_mk()?;
        match self.store.list_all_templates(include_retired).await {
            Ok(list) if !list.is_empty() => Ok(list),
            Ok(_) => {
                let mut builtins: Vec<_> = builtin_templates()
                    .into_iter()
                    .filter(|t| {
                        include_retired || t.state == vaelguard_core::TemplateState::Published
                    })
                    .collect();
                builtins.sort_by(|a, b| {
                    a.secret_type
                        .cmp(&b.secret_type)
                        .then(a.revision.cmp(&b.revision))
                });
                Ok(builtins)
            }
            Err(StoreError::Unsupported) => Ok(builtin_templates()
                .into_iter()
                .filter(|t| include_retired || t.state == vaelguard_core::TemplateState::Published)
                .collect()),
            Err(e) => Err(ClientError::Store(e)),
        }
    }

    /// Retire a published template revision (`published -> retired` only).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn retire_template(
        &self,
        secret_type: &str,
        revision: i64,
    ) -> Result<(), ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "template.retire",
            Some("secret_template"),
            None,
            now,
        );
        Ok(self
            .store
            .retire_template(secret_type, revision, now, Some(audit))
            .await?)
    }

    /// Validate/normalize a custom PNG icon and store it in the vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid icon bytes, or DB failure.
    pub async fn upsert_custom_icon(&self, png_bytes: &[u8]) -> Result<VaultIcon, ClientError> {
        let _ = self.require_mk()?;
        let normalized = validate_and_normalize_icon(png_bytes)
            .map_err(|_| ClientError::InvalidInput("invalid icon"))?;
        let now = now_micros()?;
        let icon = VaultIcon::custom_png(self.vault_id, Id::now_v7(), normalized, now);
        icon.validate()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "icon.upsert",
            Some("vault_icon"),
            None,
            now,
        );
        self.store
            .upsert_icon(self.scope_id, &icon, Some(audit))
            .await?;
        Ok(icon)
    }

    /// List custom icons stored in the singleton vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_icons(&self) -> Result<Vec<VaultIcon>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self.store.list_icons(self.scope_id, self.vault_id).await?)
    }

    /// Delete a custom icon (fails while still referenced).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn delete_icon(&self, icon_id: &str) -> Result<(), ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "icon.delete",
            Some("vault_icon"),
            None,
            now,
        );
        self.store
            .delete_icon(self.scope_id, self.vault_id, icon_id, now, Some(audit))
            .await?;
        Ok(())
    }

    /// List hash-chained audit entries after `after_seq` (clamped by the store).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_audit(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<VaultAudit>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .list_audit(self.scope_id, Some(self.vault_id), after_seq, limit)
            .await?)
    }

    /// Append a system-actor audit entry for the singleton vault (e.g. the
    /// daemon's `local.idle_lock` record on idle expiry, written while the
    /// client is still unlocked, immediately before locking).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn record_system_audit(
        &self,
        action: &str,
        subject_kind: Option<&str>,
        subject_id: Option<Id>,
    ) -> Result<(), ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        let mut audit = self.make_audit(Some(self.vault_id), action, subject_kind, subject_id, now);
        audit.actor_kind = ActorKind::System;
        audit.actor_id = None;
        let _ = self.store.append_audit(audit).await?;
        Ok(())
    }

    /// Crash-safe backup to `dest_path` (`VACUUM INTO` for plaintext stores,
    /// sealed `VGDB1` generation-1 container for encrypted stores).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, FIPS/plaintext policy violation, or I/O/DB failure.
    pub async fn backup_to(&self, dest_path: impl AsRef<Path>) -> Result<(), ClientError> {
        let mk = self.require_mk()?;
        let dest = dest_path.as_ref();
        if self.container_mode.is_encrypted_vgdb1() {
            let Some(ram) = &self.ram_pool else {
                return Err(ClientError::Store(StoreError::Store));
            };
            let Some(persister) = self.persister.as_ref() else {
                return Err(ClientError::Store(StoreError::Store));
            };
            vaelguard_store::sqlite::verify_store_integrity_and_audit(
                self.store.provider(),
                false,
                false,
            )
            .await?;
            let snapshot = ram.snapshot_full().await?;
            let (_, unlock_slots) = build_vgdb1_slots_from_rows(
                &snapshot.slots,
                &persister.hints(),
                Some(self.db_id),
                persister.fips_mode(),
                persister.kdf_policy(),
            )?;
            let params = Vgdb1SealParams {
                flags: if persister.fips_mode() {
                    VGDB1_FLAG_FIPS_MODE
                } else {
                    0
                },
                cipher_suite: persister.cipher_suite(),
                kdf_policy: persister.kdf_policy(),
                chunk_size: persister.chunk_size(),
                db_id: self.db_id,
                generation: 1,
                unlock_slots,
            };
            let dest_owned = dest.to_path_buf();
            let mk_copy = vaelguard_core::KeyBytes::new(*mk.expose());
            tokio::task::spawn_blocking(move || {
                write_sealed_vgdb1_locked(
                    &dest_owned,
                    &params,
                    &mk_copy,
                    &snapshot.sqlite_bytes,
                    false,
                    false,
                )
            })
            .await
            .map_err(|_| ClientError::Io("VGDB1 backup task failed"))??;
            return Ok(());
        }
        if self.fips_mode {
            return Err(ClientError::FipsDisallowed(
                "plaintext SQLite backup is disallowed in FIPS mode",
            ));
        }
        self.store.backup_to(dest).await?;
        Ok(())
    }

    /// Generate a Litestream replication YAML configuration for this database.
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] in FIPS mode,
    /// [`ClientError::InvalidInput`] for `VGDB1`/invalid URLs, or on missing disk path.
    pub fn generate_litestream_config(&self, replica_url: &str) -> Result<String, ClientError> {
        if self.fips_mode {
            return Err(ClientError::FipsDisallowed(
                "litestream replication is disallowed in FIPS mode",
            ));
        }
        if self.container_mode.is_encrypted_vgdb1() {
            return Err(ClientError::InvalidInput(
                "litestream is incompatible with VGDB1 encrypted containers; use --plain-sqlite",
            ));
        }
        generate_litestream_config(&self.db_path, replica_url)
    }

    /// Check a password offline against a sorted `40HEX:COUNT` HIBP hashlist.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid/symlinked hashlist path or malformed records.
    pub fn check_password_offline(
        password: &SecretBytes,
        hashlist_path: &Path,
    ) -> Result<BreachResult, ClientError> {
        hibp::check_password_offline(password, hashlist_path)
    }

    /// FIPS-aware offline HIBP breach check bound to this client's mode.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid/symlinked hashlist path or malformed records.
    pub fn check_password_offline_in_mode(
        &self,
        password: &SecretBytes,
        hashlist_path: &Path,
    ) -> Result<BreachResult, ClientError> {
        hibp::check_password_offline_for_mode(password, hashlist_path, self.fips_mode)
    }

    /// Opt-in online HIBP k-anonymity password check.
    ///
    /// # Errors
    /// Returns [`ClientError`] on transport failure.
    pub async fn check_password_online_hibp(
        password: &SecretBytes,
    ) -> Result<BreachResult, ClientError> {
        hibp::check_password_online_hibp(password).await
    }

    /// FIPS-aware online HIBP breach check bound to this client's mode.
    ///
    /// # Errors
    /// Returns [`ClientError`] on transport failure.
    pub async fn check_password_online_hibp_in_mode(
        &self,
        password: &SecretBytes,
    ) -> Result<BreachResult, ClientError> {
        hibp::check_password_online_hibp_for_mode(password, self.fips_mode).await
    }
}

// Keep the persister type referenced for `backup_to` documentation links.
#[allow(dead_code)]
fn _persister_anchor(_: &Vgdb1DiskPersister) {}
