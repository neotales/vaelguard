//! Local single-user 1-file SQLite vault client with composite multi-factor unlock,
//! `VACUUM INTO` backups, and Litestream YAML generation.

use std::fmt;
use std::path::Path;

use sha2::{Digest, Sha256};
use time::Duration;
use url::Url;
use vaelsguard_core::api::{
    CertMetaDto, CertMetaInputDto, CreateItemRequestDto, FolderDto, ItemDetailDto, ItemLinkDto,
    ItemPayloadDto, ItemSummaryDto, KeyMetaDto, KeyMetaInputDto, UpdateItemRequestDto,
};
use vaelsguard_core::{
    ActorKind, AuditOutcome, CreateItemRequest, EncryptionMode, FolderLabelBody, Id, ItemLinkKind,
    ItemMetadataBody, KeyBody, KeyBodyFormat, KeyBytes, KeyStatus, Payload, PayloadCodec,
    PrincipalKind, PutItemVersionRequest, SecretBytes, SecretText, SlotLayer, StoreError,
    StoreKind, Timestamp, Vault, VaultAudit, VaultAuditInput, VaultCertMeta, VaultFolder,
    VaultItem, VaultItemKind, VaultItemLink, VaultItemVersion, VaultItemVersionMeta, VaultKeyMeta,
    VaultKeySlot, VaultKind, VaultLocalUnlockSlot, VaultOwnerKind, VaultPath, VaultSlug,
    VaultStore, VgUri, WrappedDekBody, floor_micros, format_rfc3339_micros, parse_rfc3339_micros,
};
use vaelsguard_seal::{
    CipherId, ContextAad, FactorManifest, HeaderExt, KeyKind, KeyMaterial, LocalFactorInput,
    LocalPasswordParams, OpenLimits, SealConfig, VgEnvelope, combine_factors_and_seal_local_mk,
    unlock_local_mk,
};
use vaelsguard_store_sqlite::{OpenOptions, SqliteVaultStore, open_with_options};
use zeroize::Zeroizing;

use crate::error::ClientError;
use crate::uri_extract::extract_vg_field;

/// Local single-user 1-file SQLite vault client (`StoreKind::LocalSingleUser`).
pub struct LocalVaultClient {
    store: SqliteVaultStore,
    db_id: [u8; 16],
    slot_id: Id,
    local_tenant_id: Id,
    local_mk: Option<KeyBytes>,
}

impl fmt::Debug for LocalVaultClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalVaultClient")
            .field("slot_id", &self.slot_id)
            .field("local_tenant_id", &self.local_tenant_id)
            .field("is_locked", &self.local_mk.is_none())
            .finish_non_exhaustive()
    }
}

impl LocalVaultClient {
    /// Initialize a brand-new `local_single_user` SQLite vault database at `path` with an initial
    /// composite unlock slot (`1..=8` AND-combined factors).
    ///
    /// # Errors
    /// Returns [`ClientError::Conflict`] if the database already has unlock slots,
    /// [`ClientError::Seal`] if factor validation/sealing fails, or [`ClientError`] on DB failure.
    pub async fn init(
        path: impl AsRef<Path>,
        slot_label: &str,
        factors: &[LocalFactorInput<'_>],
        password_params: LocalPasswordParams,
        litestream_managed: bool,
    ) -> Result<Self, ClientError> {
        let store = open_with_options(
            path.as_ref(),
            OpenOptions {
                store_kind: StoreKind::LocalSingleUser,
                litestream_managed,
                ..OpenOptions::default()
            },
        )
        .await?;

        if !store.list_local_unlock_slots().await?.is_empty() {
            return Err(ClientError::Conflict);
        }

        let slot_label = slot_label.trim();
        if slot_label.is_empty() || slot_label.len() > 128 {
            return Err(ClientError::InvalidInput("invalid unlock slot label"));
        }

        let mut mk_raw = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *mk_raw).map_err(|_| ClientError::InvalidInput("rng failure"))?;
        let local_mk = KeyBytes::from_zeroizing(mk_raw);

        let slot_id = Id::now_v7();
        let db_id = *slot_id.as_bytes();
        let now = floor_micros(Timestamp::now_utc())?;

        let (factor_manifest, wrapped_local_mk) = combine_factors_and_seal_local_mk(
            &db_id,
            slot_id,
            1,
            &local_mk,
            factors,
            password_params,
            CipherId::XChaCha20Poly1305,
        )?;

        store
            .create_local_unlock_slot(&VaultLocalUnlockSlot {
                id: slot_id,
                slot_label: slot_label.to_owned(),
                factor_manifest,
                wrapped_local_mk,
                status: KeyStatus::Active,
                created_at: now,
                updated_at: now,
                revoked_at: None,
                row_version: 1,
            })
            .await?;

        store
            .append_audit(VaultAuditInput {
                id: Id::now_v7(),
                tenant_id: Some(slot_id),
                vault_id: None,
                actor_kind: ActorKind::User,
                actor_id: Some(slot_id),
                token_id: None,
                action: "local.init".to_owned(),
                subject_kind: Some("local_unlock_slot".to_owned()),
                subject_id: Some(slot_id),
                outcome: AuditOutcome::Ok,
                ip: None,
                user_agent: None,
                detail_code: None,
                created_at: now,
            })
            .await?;

        Ok(Self {
            store,
            db_id,
            slot_id,
            local_tenant_id: slot_id,
            local_mk: Some(local_mk),
        })
    }

    /// Open and unlock an existing `local_single_user` SQLite database using `factors`.
    ///
    /// If `slot_id` is `None`, tries active slots whose manifest factor kinds match `factors`.
    ///
    /// # Errors
    /// Returns [`ClientError::AuthFailed`] if no matching slot unlocks, or [`ClientError`] on DB error.
    pub async fn unlock(
        path: impl AsRef<Path>,
        slot_id: Option<Id>,
        factors: &[LocalFactorInput<'_>],
        litestream_managed: bool,
    ) -> Result<Self, ClientError> {
        let store = open_with_options(
            path.as_ref(),
            OpenOptions {
                store_kind: StoreKind::LocalSingleUser,
                litestream_managed,
                ..OpenOptions::default()
            },
        )
        .await?;

        let slots = store.list_local_unlock_slots().await?;
        let root_slot = slots
            .iter()
            .min_by_key(|s| (s.created_at, s.id))
            .ok_or(ClientError::NotFound)?;
        let db_id = *root_slot.id.as_bytes();
        let local_tenant_id = root_slot.id;
        let limits = OpenLimits::default();

        if let Some(target_id) = slot_id {
            let slot = slots
                .iter()
                .find(|s| s.id == target_id && s.status == KeyStatus::Active)
                .ok_or(ClientError::NotFound)?;
            let mk = unlock_local_mk(
                &db_id,
                slot.id,
                1,
                &slot.factor_manifest,
                &slot.wrapped_local_mk,
                factors,
                &limits,
            )
            .map_err(|_| ClientError::AuthFailed)?;
            return Ok(Self {
                store,
                db_id,
                slot_id: slot.id,
                local_tenant_id,
                local_mk: Some(mk),
            });
        }

        for slot in &slots {
            if slot.status != KeyStatus::Active {
                continue;
            }
            let Ok(manifest) = FactorManifest::decode(&slot.factor_manifest, &limits) else {
                continue;
            };
            if manifest.descriptors.len() != factors.len()
                || !manifest
                    .descriptors
                    .iter()
                    .zip(factors.iter())
                    .all(|(d, f)| d.kind() == f.kind())
            {
                continue;
            }
            if let Ok(mk) = unlock_local_mk(
                &db_id,
                slot.id,
                1,
                &slot.factor_manifest,
                &slot.wrapped_local_mk,
                factors,
                &limits,
            ) {
                return Ok(Self {
                    store,
                    db_id,
                    slot_id: slot.id,
                    local_tenant_id,
                    local_mk: Some(mk),
                });
            }
        }

        Err(ClientError::AuthFailed)
    }

    /// Zeroize `local_mk` in memory; subsequent operations return [`ClientError::Locked`].
    pub fn lock(&mut self) {
        self.local_mk = None;
    }

    /// Returns `true` if `local_mk` has been zeroized via [`Self::lock`].
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.local_mk.is_none()
    }

    /// Borrow the underlying [`SqliteVaultStore`].
    #[must_use]
    pub const fn store(&self) -> &SqliteVaultStore {
        &self.store
    }

    /// Deterministic local tenant/owner UUID derived from the initial database unlock slot.
    #[must_use]
    pub const fn tenant_id(&self) -> Id {
        self.local_tenant_id
    }

    /// Active unlock slot UUID used to open this client.
    #[must_use]
    pub const fn active_slot_id(&self) -> Id {
        self.slot_id
    }

    fn require_mk(&self) -> Result<&KeyBytes, ClientError> {
        self.local_mk.as_ref().ok_or(ClientError::Locked)
    }

    /// Add an additional composite or recovery unlock slot (`vault_local_unlock_slot`).
    ///
    /// # Errors
    /// Returns [`ClientError::Locked`] if locked, or [`ClientError`] on sealing/DB error.
    pub async fn add_unlock_slot(
        &self,
        slot_label: &str,
        factors: &[LocalFactorInput<'_>],
        password_params: LocalPasswordParams,
    ) -> Result<VaultLocalUnlockSlot, ClientError> {
        let mk = self.require_mk()?;
        let label = slot_label.trim();
        if label.is_empty() || label.len() > 128 {
            return Err(ClientError::InvalidInput("invalid unlock slot label"));
        }
        let existing = self.store.list_local_unlock_slots().await?;
        let mut now = floor_micros(Timestamp::now_utc())?;
        if let Some(max_ts) = existing.iter().map(|s| s.created_at).max()
            && now <= max_ts
        {
            now = floor_micros(max_ts + Duration::microseconds(1))?;
        }
        let slot_id = Id::now_v7();
        let (factor_manifest, wrapped_local_mk) = combine_factors_and_seal_local_mk(
            &self.db_id,
            slot_id,
            1,
            mk,
            factors,
            password_params,
            CipherId::XChaCha20Poly1305,
        )?;
        let slot = VaultLocalUnlockSlot {
            id: slot_id,
            slot_label: label.to_owned(),
            factor_manifest,
            wrapped_local_mk,
            status: KeyStatus::Active,
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 1,
        };
        self.store.create_local_unlock_slot(&slot).await?;
        Ok(slot)
    }

    /// List all local unlock slots (active and revoked).
    ///
    /// # Errors
    /// Returns [`ClientError::Store`] on DB error.
    pub async fn list_unlock_slots(&self) -> Result<Vec<VaultLocalUnlockSlot>, ClientError> {
        Ok(self.store.list_local_unlock_slots().await?)
    }

    /// Revoke a local unlock slot (enforcing the no-lockout guard against revoking the last active slot).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lockout refusal, conflict, or DB error.
    pub async fn revoke_unlock_slot(
        &self,
        slot_id: Id,
        expected_row_version: u64,
    ) -> Result<(), ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        self.store
            .revoke_local_unlock_slot(slot_id, expected_row_version, now)
            .await?;
        Ok(())
    }

    /// Create a new local vault inside the single SQLite file.
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked, invalid input, duplicate slug, or DB failure.
    pub async fn create_vault(
        &self,
        slug: &str,
        name: &str,
        description: Option<&str>,
        vault_kind: VaultKind,
    ) -> Result<Vault, ClientError> {
        let mk = self.require_mk()?;
        let slug = VaultSlug::parse(slug)?;
        let name = name.trim();
        if name.is_empty() || name.len() > 128 {
            return Err(ClientError::InvalidInput("invalid vault name"));
        }
        if description.is_some_and(|d| d.len() > 512) {
            return Err(ClientError::InvalidInput("invalid vault description"));
        }

        let now = floor_micros(Timestamp::now_utc())?;
        let vault_id = Id::now_v7();
        let dek_id = Id::now_v7();
        let mut dek_raw = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *dek_raw).map_err(|_| ClientError::InvalidInput("rng failure"))?;
        let dek = KeyBytes::from_zeroizing(dek_raw);

        let key_slot_id = Id::now_v7();
        let wrapped_body = PayloadCodec::encode(&Payload::WrappedDek(WrappedDekBody {
            dek: KeyBytes::new(*dek.expose()),
        }))?;
        let slot_aad = ContextAad::key_slot(
            self.local_tenant_id,
            vault_id,
            SlotLayer::VaultDek,
            key_slot_id,
            dek_id,
            1,
            PrincipalKind::LocalMk,
            self.local_tenant_id,
            None,
        )?;
        let wrapped_dek = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(mk),
            &HeaderExt {
                kek_id: Some("local-mk-v1".to_owned()),
                dek_id: Some(dek_id),
                dek_epoch: Some(1),
                slot_id: Some(key_slot_id),
                ..HeaderExt::default()
            },
            &slot_aad,
            wrapped_body.expose(),
        )?;

        let slot = VaultKeySlot {
            id: key_slot_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            slot_layer: SlotLayer::VaultDek,
            dek_id,
            dek_epoch: 1,
            principal_kind: PrincipalKind::LocalMk,
            principal_id: self.local_tenant_id,
            recipient_key_id: None,
            wrapped_dek,
            status: KeyStatus::Active,
            expires_at: None,
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 1,
        };

        let vault = Vault {
            id: vault_id,
            tenant_id: self.local_tenant_id,
            vault_kind,
            owner_kind: VaultOwnerKind::User,
            owner_id: self.local_tenant_id,
            slug,
            name: name.to_owned(),
            description: description.map(str::to_owned),
            encryption_mode: EncryptionMode::ClientE2eeDouble,
            current_dek_id: dek_id,
            current_dek_epoch: 1,
            outer_dek_id: None,
            outer_dek_epoch: None,
            rekey_required: false,
            sync_seq: 0,
            min_sync_seq: 0,
            created_by_kind: ActorKind::User,
            created_by_id: Some(self.local_tenant_id),
            created_at: now,
            updated_at: now,
            deleted_at: None,
            row_version: 1,
        };

        let audit = self.make_audit(
            Some(vault_id),
            "vault.create",
            Some("vault"),
            Some(vault_id),
            now,
        );
        self.store
            .create_vault(&vault, &[slot], Some(audit))
            .await?;
        Ok(vault)
    }

    /// List live local vaults.
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked or on DB failure.
    pub async fn list_vaults(&self) -> Result<Vec<Vault>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self.store.list_vaults(self.local_tenant_id).await?)
    }

    /// Fetch a local vault by ID.
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked, missing, or on DB failure.
    pub async fn get_vault(&self, vault_id: Id) -> Result<Vault, ClientError> {
        let _ = self.require_mk()?;
        Ok(self.store.get_vault(self.local_tenant_id, vault_id).await?)
    }

    /// Fetch a live local vault by slug.
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked, missing, or on DB failure.
    pub async fn get_vault_by_slug(&self, slug: &str) -> Result<Vault, ClientError> {
        let _ = self.require_mk()?;
        let slug = VaultSlug::parse(slug)?;
        Ok(self
            .store
            .get_vault_by_slug(self.local_tenant_id, &slug)
            .await?)
    }

    async fn unwrap_vault_dek(&self, vault_id: Id, epoch: u32) -> Result<KeyBytes, ClientError> {
        let mk = self.require_mk()?;
        let slots = self
            .store
            .list_key_slots(self.local_tenant_id, vault_id)
            .await?;
        let slot = slots
            .into_iter()
            .find(|s| {
                s.slot_layer == SlotLayer::VaultDek
                    && s.principal_kind == PrincipalKind::LocalMk
                    && s.dek_epoch == epoch
                    && s.status != KeyStatus::Revoked
            })
            .ok_or(ClientError::NotFound)?;
        let aad = ContextAad::key_slot(
            slot.tenant_id,
            slot.vault_id,
            slot.slot_layer,
            slot.id,
            slot.dek_id,
            slot.dek_epoch,
            slot.principal_kind,
            slot.principal_id,
            slot.recipient_key_id,
        )?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(mk),
            KeyKind::SymmetricKey,
            &OpenLimits::standard(),
            &aad,
            &slot.wrapped_dek,
        )?;
        match PayloadCodec::decode(pt.expose())? {
            Payload::WrappedDek(w) => Ok(w.dek),
            _ => Err(ClientError::Store(StoreError::Corrupt)),
        }
    }

    /// Create an encrypted folder inside a local vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid input, or DB failure.
    pub async fn create_folder(
        &self,
        vault_id: Id,
        parent_id: Option<Id>,
        name: &str,
        icon: Option<&str>,
        notes: Option<&str>,
    ) -> Result<FolderDto, ClientError> {
        let vault = self.get_vault(vault_id).await?;
        let dek = self
            .unwrap_vault_dek(vault_id, vault.current_dek_epoch)
            .await?;
        let folder_id = Id::now_v7();
        let now = floor_micros(Timestamp::now_utc())?;

        let encoded = PayloadCodec::encode(&Payload::FolderLabel(FolderLabelBody {
            name: SecretText::new(name),
            icon: SecretText::new(icon.unwrap_or("")),
            notes: SecretText::new(notes.unwrap_or("")),
        }))?;
        let aad = ContextAad::folder_label(
            self.local_tenant_id,
            vault_id,
            folder_id,
            vault.current_dek_epoch,
            1,
        )?;
        let label_cipher = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt::default(),
            &aad,
            encoded.expose(),
        )?;

        let folder = VaultFolder {
            id: folder_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            parent_id,
            icon_id: None,
            label_cipher,
            dek_epoch: vault.current_dek_epoch,
            outer_dek_epoch: None,
            created_at: now,
            updated_at: now,
            deleted_at: None,
            row_version: 1,
        };
        let audit = self.make_audit(
            Some(vault_id),
            "folder.create",
            Some("folder"),
            Some(folder_id),
            now,
        );
        self.store.create_folder(&folder, Some(audit)).await?;
        Self::folder_to_dto(&folder, &dek)
    }

    /// List and decrypt folder labels in a local vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, decryption, or DB failure.
    pub async fn list_folders(
        &self,
        vault_id: Id,
        include_deleted: bool,
    ) -> Result<Vec<FolderDto>, ClientError> {
        let _ = self.require_mk()?;
        let folders = self
            .store
            .list_folders(self.local_tenant_id, vault_id, include_deleted)
            .await?;
        let mut out = Vec::with_capacity(folders.len());
        for f in folders {
            let dek = self.unwrap_vault_dek(vault_id, f.dek_epoch).await?;
            out.push(Self::folder_to_dto(&f, &dek)?);
        }
        Ok(out)
    }

    /// Soft-delete a folder in a local vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, or DB failure.
    pub async fn delete_folder(
        &self,
        vault_id: Id,
        folder_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "folder.delete",
            Some("folder"),
            Some(folder_id),
            now,
        );
        Ok(self
            .store
            .trash_folder(
                self.local_tenant_id,
                vault_id,
                folder_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Create an encrypted item (any of the 5 kinds) inside a local vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, validation, encryption, or DB failure.
    #[allow(clippy::too_many_lines)]
    pub async fn create_item(
        &self,
        vault_id: Id,
        req: CreateItemRequestDto,
    ) -> Result<ItemSummaryDto, ClientError> {
        let vault = self.get_vault(vault_id).await?;
        let dek = self
            .unwrap_vault_dek(vault_id, vault.current_dek_epoch)
            .await?;
        let path = VaultPath::parse(&req.path)?;
        let expires_at = req
            .expires_at
            .as_deref()
            .map(parse_rfc3339_micros)
            .transpose()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let item_id = req.id.unwrap_or_else(Id::now_v7);
        let version_id = req.version_id.unwrap_or_else(Id::now_v7);

        let payload_dto = req
            .payload
            .ok_or(ClientError::InvalidInput("missing payload"))?;
        if payload_dto.item_kind() != req.item_kind {
            return Err(ClientError::InvalidInput("item_kind mismatch"));
        }
        let payload = payload_dto.into_payload()?;
        let encoded_payload = PayloadCodec::encode(&payload)?;

        let (key_meta, cert_meta) = build_local_aux_meta(
            self.local_tenant_id,
            vault_id,
            item_id,
            req.item_kind,
            &payload,
            req.key_meta.as_ref(),
            req.cert_meta.as_ref(),
            now,
        )?;

        let ver_aad = ContextAad::item_version(
            self.local_tenant_id,
            vault_id,
            req.item_kind,
            item_id,
            version_id,
            1,
            vault.current_dek_id,
            vault.current_dek_epoch,
        )?;
        let ciphertext = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt {
                dek_id: Some(vault.current_dek_id),
                dek_epoch: Some(vault.current_dek_epoch),
                ..HeaderExt::default()
            },
            &ver_aad,
            encoded_payload.expose(),
        )?;

        let meta_body = Payload::ItemMetadata(ItemMetadataBody {
            path: path.clone(),
            folder_id: req.folder_id,
            title: SecretText::new(req.title.as_deref().unwrap_or("")),
            tags: req.tags.into_iter().map(SecretText::new).collect(),
            summary: SecretText::new(req.summary.as_deref().unwrap_or("")),
        });
        let encoded_meta = PayloadCodec::encode(&meta_body)?;
        let meta_aad = ContextAad::item_metadata(
            self.local_tenant_id,
            vault_id,
            req.folder_id,
            req.item_kind,
            item_id,
            vault.current_dek_epoch,
            1,
        )?;
        let metadata_cipher = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt::default(),
            &meta_aad,
            encoded_meta.expose(),
        )?;

        let item = VaultItem {
            id: item_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            folder_id: req.folder_id,
            item_kind: req.item_kind,
            path,
            title: None, // LocalSingleUser uses ClientE2eeDouble -> plaintext title column stays NULL.
            icon_id: None,
            metadata_cipher,
            current_version_id: Some(version_id),
            current_version_num: 1,
            dek_epoch: vault.current_dek_epoch,
            outer_dek_epoch: None,
            disabled: req.disabled,
            expires_at,
            deleted_at: None,
            created_by_kind: ActorKind::User,
            created_by_id: Some(self.local_tenant_id),
            updated_by_kind: ActorKind::User,
            updated_by_id: Some(self.local_tenant_id),
            created_at: now,
            updated_at: now,
            row_version: 1,
        };
        let version = VaultItemVersion {
            id: version_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            item_id,
            item_kind: req.item_kind,
            version_num: 1,
            dek_id: vault.current_dek_id,
            dek_epoch: vault.current_dek_epoch,
            outer_dek_id: None,
            outer_dek_epoch: None,
            ciphertext,
            field_manifest: None,
            created_by_kind: ActorKind::User,
            created_by_id: Some(self.local_tenant_id),
            created_at: now,
        };
        let audit = self.make_audit(
            Some(vault_id),
            "item.create",
            Some("item"),
            Some(item_id),
            now,
        );

        self.store
            .create_item(CreateItemRequest {
                item: item.clone(),
                version,
                key_meta,
                cert_meta,
                login_index: Vec::new(),
                audit: Some(audit),
            })
            .await?;

        Self::item_to_summary(&item, &dek)
    }

    /// Update an item in a local vault (appends a new version and re-seals metadata).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, optimistic conflict, validation, or DB failure.
    #[allow(clippy::too_many_lines)]
    pub async fn update_item(
        &self,
        vault_id: Id,
        item_id: Id,
        req: UpdateItemRequestDto,
    ) -> Result<ItemSummaryDto, ClientError> {
        let vault = self.get_vault(vault_id).await?;
        let existing = self
            .store
            .get_item(self.local_tenant_id, vault_id, item_id)
            .await?;
        let dek = self
            .unwrap_vault_dek(vault_id, vault.current_dek_epoch)
            .await?;
        let new_path = VaultPath::parse(&req.path)?;
        let now = floor_micros(Timestamp::now_utc())?;
        if req.expected_row_version != existing.row_version {
            return Err(ClientError::Conflict);
        }
        let next_ver_num = existing
            .current_version_num
            .checked_add(1)
            .ok_or(ClientError::Conflict)?;
        let next_row_ver = existing
            .row_version
            .checked_add(1)
            .ok_or(ClientError::Conflict)?;
        let version_id = req.version_id.unwrap_or_else(Id::now_v7);

        let payload_dto = req
            .payload
            .ok_or(ClientError::InvalidInput("missing payload"))?;
        if payload_dto.item_kind() != existing.item_kind {
            return Err(ClientError::InvalidInput("item_kind mismatch"));
        }
        let payload = payload_dto.into_payload()?;
        let encoded_payload = PayloadCodec::encode(&payload)?;
        let (key_meta, cert_meta) = build_local_aux_meta(
            self.local_tenant_id,
            vault_id,
            item_id,
            existing.item_kind,
            &payload,
            req.key_meta.as_ref(),
            req.cert_meta.as_ref(),
            now,
        )?;

        let ver_aad = ContextAad::item_version(
            self.local_tenant_id,
            vault_id,
            existing.item_kind,
            item_id,
            version_id,
            next_ver_num,
            vault.current_dek_id,
            vault.current_dek_epoch,
        )?;
        let ciphertext = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt {
                dek_id: Some(vault.current_dek_id),
                dek_epoch: Some(vault.current_dek_epoch),
                ..HeaderExt::default()
            },
            &ver_aad,
            encoded_payload.expose(),
        )?;

        let meta_body = Payload::ItemMetadata(ItemMetadataBody {
            path: new_path.clone(),
            folder_id: req.folder_id,
            title: SecretText::new(req.title.as_deref().unwrap_or("")),
            tags: req.tags.into_iter().map(SecretText::new).collect(),
            summary: SecretText::new(req.summary.as_deref().unwrap_or("")),
        });
        let encoded_meta = PayloadCodec::encode(&meta_body)?;
        let meta_aad = ContextAad::item_metadata(
            self.local_tenant_id,
            vault_id,
            req.folder_id,
            existing.item_kind,
            item_id,
            vault.current_dek_epoch,
            next_row_ver,
        )?;
        let metadata_cipher = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt::default(),
            &meta_aad,
            encoded_meta.expose(),
        )?;

        let new_version = VaultItemVersion {
            id: version_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            item_id,
            item_kind: existing.item_kind,
            version_num: next_ver_num,
            dek_id: vault.current_dek_id,
            dek_epoch: vault.current_dek_epoch,
            outer_dek_id: None,
            outer_dek_epoch: None,
            ciphertext,
            field_manifest: None,
            created_by_kind: ActorKind::User,
            created_by_id: Some(self.local_tenant_id),
            created_at: now,
        };
        let audit = self.make_audit(
            Some(vault_id),
            "item.update",
            Some("item"),
            Some(item_id),
            now,
        );
        self.store
            .put_item_version(PutItemVersionRequest {
                tenant_id: self.local_tenant_id,
                vault_id,
                item_id,
                new_version,
                new_folder_id: req.folder_id,
                new_path,
                new_title: None,
                new_metadata_cipher: metadata_cipher,
                key_meta,
                cert_meta,
                login_index: Vec::new(),
                updated_by_kind: ActorKind::User,
                updated_by_id: Some(self.local_tenant_id),
                expected_row_version: req.expected_row_version,
                now,
                audit: Some(audit),
            })
            .await?;

        let updated = self
            .store
            .get_item(self.local_tenant_id, vault_id, item_id)
            .await?;
        Self::item_to_summary(&updated, &dek)
    }

    /// List item metadata in a local vault (decrypting `metadata_cipher` only, never secret payload).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, decryption, or DB failure.
    pub async fn list_items(
        &self,
        vault_id: Id,
        kind: Option<VaultItemKind>,
        include_deleted: bool,
        query: Option<&str>,
    ) -> Result<Vec<ItemSummaryDto>, ClientError> {
        let _ = self.require_mk()?;
        let items = self
            .store
            .list_items(self.local_tenant_id, vault_id, include_deleted)
            .await?;
        let q_lower = query.map(str::to_ascii_lowercase);
        let mut out = Vec::new();
        for item in items {
            if let Some(k) = kind
                && item.item_kind != k
            {
                continue;
            }
            let dek = self.unwrap_vault_dek(vault_id, item.dek_epoch).await?;
            let dto = Self::item_to_summary(&item, &dek)?;
            if let Some(q) = &q_lower {
                let path_match = dto.path.to_ascii_lowercase().contains(q);
                let title_match = dto
                    .title
                    .as_deref()
                    .is_some_and(|t| t.to_ascii_lowercase().contains(q));
                if !path_match && !title_match {
                    continue;
                }
            }
            out.push(dto);
        }
        Ok(out)
    }

    /// Fetch item metadata + aux metadata + links (never secret payload).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, missing item, or DB failure.
    pub async fn get_item(&self, vault_id: Id, item_id: Id) -> Result<ItemDetailDto, ClientError> {
        let _ = self.require_mk()?;
        let item = self
            .store
            .get_item(self.local_tenant_id, vault_id, item_id)
            .await?;
        let dek = self.unwrap_vault_dek(vault_id, item.dek_epoch).await?;
        let summary = Self::item_to_summary(&item, &dek)?;

        let key_meta = if item.item_kind == VaultItemKind::Key {
            match self
                .store
                .read_key_meta(self.local_tenant_id, vault_id, item_id)
                .await
            {
                Ok(km) => Some(KeyMetaDto {
                    key_usage: km.key_usage,
                    visibility: km.visibility,
                    algorithm: km.algorithm,
                    fingerprint: km.fingerprint,
                    public_blob: km.public_blob.map(vaelsguard_core::api::Base64Bytes),
                    comment: km.comment,
                    revoked_at: km.revoked_at.map(format_rfc3339_micros).transpose()?,
                    row_version: km.row_version,
                }),
                Err(StoreError::NotFound) => None,
                Err(e) => return Err(e.into()),
            }
        } else {
            None
        };

        let cert_meta = if item.item_kind == VaultItemKind::Certificate {
            match self
                .store
                .read_cert_meta(self.local_tenant_id, vault_id, item_id)
                .await
            {
                Ok(cm) => Some(CertMetaDto {
                    encoding: cm.encoding,
                    fingerprint: cm.fingerprint,
                    subject: cm.subject,
                    issuer: cm.issuer,
                    serial: cm.serial,
                    not_before: format_rfc3339_micros(cm.not_before)?,
                    not_after: format_rfc3339_micros(cm.not_after)?,
                }),
                Err(StoreError::NotFound) => None,
                Err(e) => return Err(e.into()),
            }
        } else {
            None
        };

        let links_raw = self
            .store
            .list_item_links(self.local_tenant_id, vault_id, item_id)
            .await?;
        let mut links = Vec::with_capacity(links_raw.len());
        for l in links_raw {
            links.push(ItemLinkDto {
                link_kind: l.link_kind,
                source_id: l.source_id,
                source_kind: l.source_kind,
                target_id: l.target_id,
                target_kind: l.target_kind,
                created_at: format_rfc3339_micros(l.created_at)?,
            });
        }

        Ok(ItemDetailDto {
            item: summary,
            field_manifest: None,
            key_meta,
            cert_meta,
            links,
        })
    }

    /// Decrypt and return an item's payload, appending a `vault_audit` `item.reveal` entry.
    ///
    /// # Errors
    /// Returns [`ClientError::KeyRevoked`] if the key is revoked, [`ClientError::Locked`] if
    /// locked, or [`ClientError`] on decryption/DB failure.
    pub async fn reveal_item(
        &self,
        vault_id: Id,
        item_id: Id,
        version_num: Option<u64>,
    ) -> Result<ItemPayloadDto, ClientError> {
        let _ = self.require_mk()?;
        let version = match self
            .store
            .get_item_version(self.local_tenant_id, vault_id, item_id, version_num)
            .await
        {
            Ok(v) => v,
            Err(StoreError::Revoked) => {
                let now = floor_micros(Timestamp::now_utc())?;
                self.store
                    .append_audit(VaultAuditInput {
                        id: Id::now_v7(),
                        tenant_id: Some(self.local_tenant_id),
                        vault_id: Some(vault_id),
                        actor_kind: ActorKind::User,
                        actor_id: Some(self.local_tenant_id),
                        token_id: None,
                        action: "item.reveal".to_owned(),
                        subject_kind: Some("item".to_owned()),
                        subject_id: Some(item_id),
                        outcome: AuditOutcome::Denied,
                        ip: None,
                        user_agent: None,
                        detail_code: Some("key_revoked".to_owned()),
                        created_at: now,
                    })
                    .await?;
                return Err(ClientError::KeyRevoked);
            }
            Err(e) => return Err(e.into()),
        };

        let dek = self.unwrap_vault_dek(vault_id, version.dek_epoch).await?;
        let aad = ContextAad::item_version(
            version.tenant_id,
            version.vault_id,
            version.item_kind,
            version.item_id,
            version.id,
            version.version_num,
            version.dek_id,
            version.dek_epoch,
        )?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(&dek),
            KeyKind::SymmetricKey,
            &OpenLimits::standard(),
            &aad,
            &version.ciphertext,
        )?;
        let payload = PayloadCodec::decode_for_item_kind(pt.expose(), version.item_kind)?;
        let dto = ItemPayloadDto::from_payload(payload)?;

        let now = floor_micros(Timestamp::now_utc())?;
        self.store
            .append_audit(self.make_audit(
                Some(vault_id),
                "item.reveal",
                Some("item"),
                Some(item_id),
                now,
            ))
            .await?;
        Ok(dto)
    }

    /// List version metadata history for a local item.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_item_versions(
        &self,
        vault_id: Id,
        item_id: Id,
    ) -> Result<Vec<VaultItemVersionMeta>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .list_item_versions(self.local_tenant_id, vault_id, item_id)
            .await?)
    }

    /// Soft-delete (Trash) a local item.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, or DB failure.
    pub async fn trash_item(
        &self,
        vault_id: Id,
        item_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "item.trash",
            Some("item"),
            Some(item_id),
            now,
        );
        Ok(self
            .store
            .trash_item(
                self.local_tenant_id,
                vault_id,
                item_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Restore a trashed local item.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, or DB failure.
    pub async fn restore_item(
        &self,
        vault_id: Id,
        item_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "item.restore",
            Some("item"),
            Some(item_id),
            now,
        );
        Ok(self
            .store
            .restore_item(
                self.local_tenant_id,
                vault_id,
                item_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Hard-purge a local item and its ciphertext versions.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, link conflict, or DB failure.
    pub async fn purge_item(
        &self,
        vault_id: Id,
        item_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "item.purge",
            Some("item"),
            Some(item_id),
            now,
        );
        Ok(self
            .store
            .purge_item(
                self.local_tenant_id,
                vault_id,
                item_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Revoke a `Key` item inside a local vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, or DB failure.
    pub async fn revoke_key_item(
        &self,
        vault_id: Id,
        item_id: Id,
        expected_key_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "key.revoke",
            Some("key"),
            Some(item_id),
            now,
        );
        Ok(self
            .store
            .revoke_key(
                self.local_tenant_id,
                vault_id,
                item_id,
                expected_key_row_version,
                ActorKind::User,
                Some(self.local_tenant_id),
                now,
                Some(audit),
            )
            .await?)
    }

    /// Create a directional link between two items in a local vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, kind mismatch, or DB failure.
    pub async fn create_link(
        &self,
        vault_id: Id,
        link_kind: ItemLinkKind,
        source_id: Id,
        source_kind: VaultItemKind,
        target_id: Id,
        target_kind: VaultItemKind,
    ) -> Result<VaultItemLink, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let link = VaultItemLink {
            tenant_id: self.local_tenant_id,
            vault_id,
            link_kind,
            source_id,
            source_kind,
            target_id,
            target_kind,
            created_at: now,
        };
        let audit = self.make_audit(
            Some(vault_id),
            "link.create",
            Some("item"),
            Some(source_id),
            now,
        );
        self.store.create_item_link(&link, Some(audit)).await?;
        Ok(link)
    }

    /// Delete an item link in a local vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, missing link, or DB failure.
    pub async fn delete_link(
        &self,
        vault_id: Id,
        link_kind: ItemLinkKind,
        source_id: Id,
        target_id: Id,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "link.delete",
            Some("item"),
            Some(source_id),
            now,
        );
        Ok(self
            .store
            .delete_item_link(
                self.local_tenant_id,
                vault_id,
                link_kind,
                source_id,
                target_id,
                now,
                Some(audit),
            )
            .await?)
    }

    /// List links in a local vault (optionally filtered to `item_id`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_links(
        &self,
        vault_id: Id,
        item_id: Option<Id>,
    ) -> Result<Vec<VaultItemLink>, ClientError> {
        let _ = self.require_mk()?;
        match item_id {
            Some(id) => Ok(self
                .store
                .list_item_links(self.local_tenant_id, vault_id, id)
                .await?),
            None => Ok(self
                .store
                .list_vault_links(self.local_tenant_id, vault_id)
                .await?),
        }
    }

    /// List local tamper-evident audit chain entries.
    ///
    /// # Errors
    /// Returns [`ClientError`] on DB failure.
    pub async fn list_audit(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<VaultAudit>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .list_audit(self.local_tenant_id, None, after_seq, limit)
            .await?)
    }

    /// Resolve a `vg://<vault-slug>/<kind>/<path>[#<field>]` URI against the local database.
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked, missing, disabled, revoked, or `#field` not found.
    pub async fn resolve_vg_uri(&self, uri: &VgUri) -> Result<SecretBytes, ClientError> {
        let _ = self.require_mk()?;
        let vault = self.get_vault_by_slug(uri.vault_slug.as_str()).await?;
        let item = self
            .store
            .get_item_by_path(self.local_tenant_id, vault.id, uri.kind, &uri.path)
            .await?;
        if item.disabled {
            return Err(ClientError::Forbidden);
        }
        if let Some(exp) = item.expires_at {
            let now = floor_micros(Timestamp::now_utc())?;
            if exp <= now {
                return Err(ClientError::Forbidden);
            }
        }
        let payload = self.reveal_item(vault.id, item.id, None).await?;
        extract_vg_field(payload, uri.field.as_deref())
    }

    /// Create a crash-safe single-file SQLite backup via `VACUUM INTO`, integrity check, and atomic rename.
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked, invalid path, or backup fails.
    pub async fn backup_to(&self, dest_path: impl AsRef<Path>) -> Result<(), ClientError> {
        let _ = self.require_mk()?;
        self.store.backup_to(dest_path.as_ref()).await?;
        Ok(())
    }

    fn folder_to_dto(folder: &VaultFolder, dek: &KeyBytes) -> Result<FolderDto, ClientError> {
        let aad = ContextAad::folder_label(
            folder.tenant_id,
            folder.vault_id,
            folder.id,
            folder.dek_epoch,
            folder.row_version,
        )?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(dek),
            KeyKind::SymmetricKey,
            &OpenLimits::standard(),
            &aad,
            &folder.label_cipher,
        )?;
        let Payload::FolderLabel(label) = PayloadCodec::decode(pt.expose())? else {
            return Err(ClientError::Store(StoreError::Corrupt));
        };
        Ok(FolderDto {
            id: folder.id,
            vault_id: folder.vault_id,
            parent_id: folder.parent_id,
            name: Some(label.name.as_str().to_owned()),
            icon: (!label.icon.is_empty()).then(|| label.icon.as_str().to_owned()),
            notes: (!label.notes.is_empty()).then(|| label.notes.as_str().to_owned()),
            label_cipher: None,
            dek_epoch: folder.dek_epoch,
            created_at: format_rfc3339_micros(folder.created_at)?,
            updated_at: format_rfc3339_micros(folder.updated_at)?,
            deleted_at: folder.deleted_at.map(format_rfc3339_micros).transpose()?,
            row_version: folder.row_version,
        })
    }

    fn item_to_summary(item: &VaultItem, dek: &KeyBytes) -> Result<ItemSummaryDto, ClientError> {
        let aad = ContextAad::item_metadata(
            item.tenant_id,
            item.vault_id,
            item.folder_id,
            item.item_kind,
            item.id,
            item.dek_epoch,
            item.row_version,
        )?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(dek),
            KeyKind::SymmetricKey,
            &OpenLimits::standard(),
            &aad,
            &item.metadata_cipher,
        )?;
        let Payload::ItemMetadata(meta) = PayloadCodec::decode(pt.expose())? else {
            return Err(ClientError::Store(StoreError::Corrupt));
        };
        let title = (!meta.title.is_empty()).then(|| meta.title.as_str().to_owned());
        let tags = meta
            .tags
            .into_iter()
            .map(|t| t.as_str().to_owned())
            .collect();
        let summary = (!meta.summary.is_empty()).then(|| meta.summary.as_str().to_owned());
        Ok(ItemSummaryDto {
            id: item.id,
            vault_id: item.vault_id,
            folder_id: item.folder_id,
            item_kind: item.item_kind,
            path: item.path.as_str().to_owned(),
            title,
            tags,
            summary,
            metadata_cipher: None,
            current_version_id: item.current_version_id,
            current_version_num: item.current_version_num,
            dek_epoch: item.dek_epoch,
            disabled: item.disabled,
            expires_at: item.expires_at.map(format_rfc3339_micros).transpose()?,
            deleted_at: item.deleted_at.map(format_rfc3339_micros).transpose()?,
            created_at: format_rfc3339_micros(item.created_at)?,
            updated_at: format_rfc3339_micros(item.updated_at)?,
            row_version: item.row_version,
        })
    }

    fn make_audit(
        &self,
        vault_id: Option<Id>,
        action: &str,
        subject_kind: Option<&str>,
        subject_id: Option<Id>,
        now: Timestamp,
    ) -> VaultAuditInput {
        VaultAuditInput {
            id: Id::now_v7(),
            tenant_id: Some(self.local_tenant_id),
            vault_id,
            actor_kind: ActorKind::User,
            actor_id: Some(self.local_tenant_id),
            token_id: None,
            action: action.to_owned(),
            subject_kind: subject_kind.map(str::to_owned),
            subject_id,
            outcome: AuditOutcome::Ok,
            ip: None,
            user_agent: None,
            detail_code: None,
            created_at: now,
        }
    }
}

fn sha256_hex_lower(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_local_aux_meta(
    tenant_id: Id,
    vault_id: Id,
    item_id: Id,
    item_kind: VaultItemKind,
    payload: &Payload,
    key_meta_in: Option<&KeyMetaInputDto>,
    cert_meta_in: Option<&CertMetaInputDto>,
    now: Timestamp,
) -> Result<(Option<VaultKeyMeta>, Option<VaultCertMeta>), ClientError> {
    let key_meta = if item_kind == VaultItemKind::Key {
        if let Some(km) = key_meta_in {
            Some(VaultKeyMeta {
                item_id,
                tenant_id,
                vault_id,
                key_usage: km.key_usage,
                visibility: km.visibility,
                algorithm: km.algorithm.clone(),
                fingerprint: km.fingerprint.clone(),
                public_blob: km.public_blob.as_ref().map(|b| b.0.clone()),
                comment: km.comment.clone(),
                revoked_at: None,
                updated_at: now,
                row_version: 1,
            })
        } else if let Payload::Key(KeyBody {
            key_usage,
            visibility,
            algorithm,
            format,
        }) = payload
        {
            let (fingerprint, public_blob, comment) = match format {
                KeyBodyFormat::SshParsed {
                    pub_blob, comment, ..
                } => (
                    sha256_hex_lower(pub_blob),
                    Some(pub_blob.clone()),
                    (!comment.is_empty()).then(|| comment.clone()),
                ),
                KeyBodyFormat::GenericRaw(raw) => (sha256_hex_lower(raw.expose()), None, None),
            };
            Some(VaultKeyMeta {
                item_id,
                tenant_id,
                vault_id,
                key_usage: *key_usage,
                visibility: *visibility,
                algorithm: algorithm.clone(),
                fingerprint,
                public_blob,
                comment,
                revoked_at: None,
                updated_at: now,
                row_version: 1,
            })
        } else {
            return Err(ClientError::InvalidInput("missing key metadata"));
        }
    } else {
        None
    };

    let cert_meta = if item_kind == VaultItemKind::Certificate {
        let cm = cert_meta_in.ok_or(ClientError::InvalidInput("missing cert_meta"))?;
        let Payload::Certificate(cb) = payload else {
            return Err(ClientError::InvalidInput("payload must be certificate"));
        };
        let encoding = cm.encoding.unwrap_or(cb.encoding);
        let fingerprint = cm
            .fingerprint
            .clone()
            .unwrap_or_else(|| sha256_hex_lower(&cb.leaf));
        let not_before = parse_rfc3339_micros(&cm.not_before)?;
        let not_after = parse_rfc3339_micros(&cm.not_after)?;
        Some(VaultCertMeta {
            item_id,
            tenant_id,
            vault_id,
            encoding,
            fingerprint,
            subject: cm.subject.clone(),
            issuer: cm.issuer.clone(),
            serial: cm.serial.clone(),
            not_before,
            not_after,
            updated_at: now,
        })
    } else {
        None
    };

    Ok((key_meta, cert_meta))
}

fn is_unsafe_yaml_scalar_char(c: char) -> bool {
    c == '\\' || c.is_control() || matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}')
}

/// Generate a valid Litestream YAML configuration for continuous WAL replication of `db_path`
/// to `replica_url` (e.g. `s3://bucket/path`, `file:///backups/vaelsguard`).
///
/// # Errors
/// Returns [`ClientError::InvalidInput`] if `db_path` is non-UTF-8/empty/contains control bytes,
/// `replica_url` is not a valid URL with an allowed scheme (`s3`, `gcs`, `abs`, `sftp`, `file`,
/// `nats`), or either contains unsafe YAML control/backslash characters.
pub fn generate_litestream_config(
    db_path: &Path,
    replica_url: &str,
) -> Result<String, ClientError> {
    let db_str = db_path
        .to_str()
        .ok_or(ClientError::InvalidInput("db_path must be valid UTF-8"))?;
    if db_str.is_empty() || db_str == ":memory:" || db_str.chars().any(is_unsafe_yaml_scalar_char) {
        return Err(ClientError::InvalidInput("invalid db_path for litestream"));
    }
    if replica_url.is_empty() || replica_url.chars().any(is_unsafe_yaml_scalar_char) {
        return Err(ClientError::InvalidInput(
            "invalid replica_url for litestream",
        ));
    }
    let parsed = Url::parse(replica_url)
        .map_err(|_| ClientError::InvalidInput("replica_url must be a valid URL"))?;
    if !matches!(
        parsed.scheme(),
        "s3" | "gcs" | "abs" | "sftp" | "file" | "nats"
    ) {
        return Err(ClientError::InvalidInput(
            "unsupported replica_url scheme for litestream",
        ));
    }

    let path_yaml = serde_json::to_string(db_str)
        .map_err(|_| ClientError::InvalidInput("invalid db_path for litestream"))?;
    let url_yaml = serde_json::to_string(replica_url)
        .map_err(|_| ClientError::InvalidInput("invalid replica_url for litestream"))?;
    Ok(format!(
        "dbs:\n  - path: {path_yaml}\n    replicas:\n      - url: {url_yaml}\n"
    ))
}
