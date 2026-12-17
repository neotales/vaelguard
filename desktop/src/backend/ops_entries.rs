//! Mark 2 secret CRUD: Tree (`group_id` + `leaf_key`) and Flat K/V
//! (`key` + `create_missing_groups`) addressing, unified custom fields,
//! strict `key=value` tags, attachments, versions, TOTP/HOTP, passkeys,
//! template management, and `vg://` resolution. Local mode operates
//! strictly on the singleton vault; Remote keeps multi-vault CRUD.

use vaelguard_client::ClientError;
use vaelguard_core::api::{
    AttachmentMetaDto, CreateSecretDto, RevealSecretRequestDto, SecretFieldDto, SecretTagDto,
    SecretVersionSummaryDto, TemplateDto, UpdateSecretDto, WireSecretBytes, WireSecretText,
};
use vaelguard_core::{
    FieldTypeHint, Id, PatchField, SecretAddressWrite, SecretBytes, SecretText, VaultSecretTag,
    VgUri, format_rfc3339_micros,
};
use vaelguard_daemon::{DaemonRequest, DaemonResponse, SecretWriteInput};
use vaelguard_seal::{OtpAuthUri, OtpKind, TotpCode};

use super::{
    BackendMode, DesktopBackend, PasskeyAlg, PasskeyBody, RevealedSecret, VaultSummary,
    attachment_meta_from_local, group_dto_from_local, map_daemon_err, secret_summary_from_local,
};

fn tag_dtos_to_pairs(tags: &[SecretTagDto]) -> Vec<String> {
    tags.iter().map(SecretTagDto::as_pair).collect()
}

fn version_summary_from_meta(
    m: &vaelguard_core::VaultSecretVersionMeta,
) -> Result<SecretVersionSummaryDto, ClientError> {
    Ok(SecretVersionSummaryDto {
        secret_id: m.id,
        row_version: m.row_version,
        secret_type: m.secret_type.clone(),
        template_revision: m.template_revision,
        group_id: m.group_id,
        leaf_key: m.leaf_key.as_str().to_owned(),
        disabled: m.disabled,
        deleted_at: match m.deleted_at {
            Some(ts) => Some(format_rfc3339_micros(ts)?),
            None => None,
        },
        recorded_at: format_rfc3339_micros(m.recorded_at)?,
    })
}

fn field_dto_from_local_row(f: &vaelguard_core::VaultSecretField) -> SecretFieldDto {
    SecretFieldDto {
        field_id: Some(f.field_id),
        name: f.field_key.as_str().to_owned(),
        label: f.label.clone(),
        type_hint: f.type_hint,
        encrypted: f.storage == vaelguard_core::FieldStorage::Sealed,
        sort_order: f.sort_order,
        // Detail projections never carry values.
        value: None,
        sealed_value: None,
        seal_id: None,
        key_id: None,
        outer_key_id: None,
    }
}

impl DesktopBackend {
    /// Preview the full canonical key for Tree addressing (`full_prefix/leaf` or `leaf`).
    #[must_use]
    pub fn preview_key_path(&self, group_id: Option<Id>, leaf_key: &str) -> String {
        match group_id {
            Some(gid) => match self.groups.iter().find(|g| g.id == gid) {
                Some(g) if !g.full_prefix.is_empty() => format!("{}/{}", g.full_prefix, leaf_key),
                _ => leaf_key.to_owned(),
            },
            None => leaf_key.to_owned(),
        }
    }

    /// Display path for a group (its `full_prefix`, falling back to name).
    #[must_use]
    pub fn group_display_path(&self, group_id: Id) -> String {
        self.groups
            .iter()
            .find(|g| g.id == group_id)
            .map_or_else(String::new, |g| {
                if g.full_prefix.is_empty() {
                    g.name.clone()
                } else {
                    g.full_prefix.clone()
                }
            })
    }

    /// Depth (segment count) of a group by `full_prefix`.
    #[must_use]
    pub fn group_depth(&self, group_id: Id) -> usize {
        self.groups
            .iter()
            .find(|g| g.id == group_id)
            .map_or(0, |g| {
                g.full_prefix.matches('/').count() + usize::from(!g.full_prefix.is_empty())
            })
    }

    /// Derive a collision-free variant of `key` against the cached summaries
    /// by appending ` (2)`, ` (3)`, ... to the leaf segment.
    #[must_use]
    pub fn derive_unique_key(&self, key: &str) -> String {
        if !self.all_vault_secrets.iter().any(|s| s.key == key) {
            return key.to_owned();
        }
        for n in 2..1000 {
            let candidate = format!("{key} ({n})");
            if !self.all_vault_secrets.iter().any(|s| s.key == candidate) {
                return candidate;
            }
        }
        format!("{key} (overflow)")
    }

    async fn local_groups_raw(&self) -> Result<Vec<vaelguard_core::VaultGroup>, ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        if self.mode == BackendMode::Local
            && let Some(vault_id) = self.selected_vault_id
            && local.vault_id() != vault_id
        {
            return Err(ClientError::NotFound);
        }
        local.list_groups().await
    }

    /// Select a secret and load its detail/tags/attachments/versions (wiping any reveal).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, missing secret, or transport failure.
    pub async fn select_secret(&mut self, secret_id: Id) -> Result<(), ClientError> {
        self.hide_revealed();
        self.selected_detail = None;
        self.selected_secret_icon_id = None;
        self.selected_secret_tags.clear();
        self.selected_attachments.clear();
        self.selected_versions.clear();

        match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    let vault_slug = self
                        .selected_vault()
                        .map(|v| v.slug.clone())
                        .ok_or(ClientError::NotFound)?;
                    let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
                    let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
                    let detail = match daemon
                        .request(&DaemonRequest::GetSecret {
                            db_path,
                            vault_slug,
                            secret_id,
                        })
                        .await
                        .map_err(map_daemon_err)?
                    {
                        DaemonResponse::SecretDetail(d) => d,
                        _ => return Err(ClientError::Io("unexpected daemon get secret")),
                    };
                    self.selected_secret_icon_id = detail.secret.icon_id.clone();
                    self.selected_secret_tags = detail.secret.tags.clone();
                    self.selected_attachments = detail.attachments.clone();
                    self.selected_detail = Some(detail);
                    Ok(())
                } else {
                    let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                    let _ = local.vault_id();
                    let secret = local.get_secret(secret_id).await?;
                    let raw_groups = self.local_groups_raw().await?;
                    self.groups = raw_groups
                        .iter()
                        .map(group_dto_from_local)
                        .collect::<Result<Vec<_>, _>>()?;
                    let tag_rows = local.list_secret_tags(secret_id).await?;
                    let tags: Vec<SecretTagDto> = tag_rows
                        .iter()
                        .map(|t: &VaultSecretTag| SecretTagDto {
                            key: t.tag_key.clone(),
                            value: t.tag_value.clone(),
                        })
                        .collect();
                    let summary = secret_summary_from_local(&secret, &raw_groups, tags.clone())?;
                    self.selected_secret_icon_id = secret.icon_id.clone();
                    self.selected_secret_tags = tags;
                    let fields = local
                        .list_secret_fields(secret_id)
                        .await?
                        .iter()
                        .map(field_dto_from_local_row)
                        .collect();
                    self.selected_attachments = local
                        .list_secret_attachments(secret_id)
                        .await?
                        .iter()
                        .map(attachment_meta_from_local)
                        .collect();
                    self.selected_versions = local
                        .list_secret_versions(secret_id)
                        .await?
                        .iter()
                        .map(version_summary_from_meta)
                        .collect::<Result<Vec<_>, _>>()?;
                    self.selected_detail = Some(vaelguard_core::api::SecretDetailDto {
                        secret: summary,
                        fields,
                        attachments: self.selected_attachments.clone(),
                    });
                    Ok(())
                }
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let detail = remote.get_secret(vault_id, secret_id).await?;
                self.selected_secret_icon_id = detail.secret.icon_id.clone();
                self.selected_secret_tags = detail.secret.tags.clone();
                self.selected_attachments = detail.attachments.clone();
                self.selected_versions = remote
                    .list_secret_versions(vault_id, secret_id)
                    .await
                    .map(|r| r.versions)
                    .unwrap_or_default();
                self.selected_detail = Some(detail);
                Ok(())
            }
        }
    }

    /// Create a secret from a Mark 2 [`CreateSecretDto`] (Tree or Flat addressing).
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid address/template/fields, conflict, or lock.
    pub async fn create_secret(
        &mut self,
        dto: CreateSecretDto,
    ) -> Result<vaelguard_core::api::SecretSummaryDto, ClientError> {
        let created = match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    let vault_slug = self
                        .selected_vault()
                        .map(|v| v.slug.clone())
                        .ok_or(ClientError::NotFound)?;
                    let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
                    let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
                    match daemon
                        .request(&DaemonRequest::PutSecret {
                            db_path,
                            vault_slug,
                            write: SecretWriteInput::Create(dto),
                        })
                        .await
                        .map_err(map_daemon_err)?
                    {
                        DaemonResponse::PutSecretResult(s) => s,
                        _ => return Err(ClientError::Io("unexpected daemon put secret")),
                    }
                } else {
                    let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                    let _ = local.vault_id();
                    let tags = dto.tags.clone();
                    let created_secret = local.create_secret(dto).await?;
                    // The create return header may omit the resolved `group_id`
                    // for Flat K/V writes that auto-create ancestor groups;
                    // re-fetch so the returned summary carries the canonical key.
                    let secret = local.get_secret(created_secret.id).await?;
                    let raw_groups = self.local_groups_raw().await?;
                    secret_summary_from_local(&secret, &raw_groups, tags)?
                }
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote.create_secret(vault_id, &dto).await?
            }
        };
        self.refresh_secrets().await?;
        Ok(created)
    }

    /// Create a secret by full Flat K/V `key`, atomically creating missing groups.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid key/template/fields or conflict.
    pub async fn create_secret_by_key(
        &mut self,
        key: &str,
        secret_type: impl Into<String>,
        value: SecretBytes,
        notes: Option<SecretText>,
        fields: Vec<SecretFieldDto>,
        tags: Vec<SecretTagDto>,
    ) -> Result<vaelguard_core::api::SecretSummaryDto, ClientError> {
        self.create_secret(CreateSecretDto {
            key: Some(key.to_owned()),
            create_missing_groups: true,
            secret_type: secret_type.into(),
            value: Some(WireSecretBytes::new(value)),
            notes: notes.map(WireSecretText::new),
            fields,
            tags,
            ..CreateSecretDto::default()
        })
        .await
    }

    /// Create a secret by Tree addressing (`group_id` + `leaf_key`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid address/template/fields or conflict.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_secret_in_group(
        &mut self,
        group_id: Option<Id>,
        leaf_key: &str,
        secret_type: impl Into<String>,
        value: SecretBytes,
        notes: Option<SecretText>,
        fields: Vec<SecretFieldDto>,
        tags: Vec<SecretTagDto>,
    ) -> Result<vaelguard_core::api::SecretSummaryDto, ClientError> {
        self.create_secret(CreateSecretDto {
            group_id,
            leaf_key: Some(leaf_key.to_owned()),
            secret_type: secret_type.into(),
            value: Some(WireSecretBytes::new(value)),
            notes: notes.map(WireSecretText::new),
            fields,
            tags,
            ..CreateSecretDto::default()
        })
        .await
    }

    /// Update a secret from an [`UpdateSecretDto`] (CAS on `expected_row_version`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on stale version, invalid input, or lock.
    pub async fn update_secret(
        &mut self,
        secret_id: Id,
        dto: UpdateSecretDto,
    ) -> Result<vaelguard_core::api::SecretSummaryDto, ClientError> {
        let was_selected = self
            .selected_detail
            .as_ref()
            .is_some_and(|d| d.secret.id == secret_id);
        let updated = match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    let vault_slug = self
                        .selected_vault()
                        .map(|v| v.slug.clone())
                        .ok_or(ClientError::NotFound)?;
                    let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
                    let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
                    match daemon
                        .request(&DaemonRequest::PutSecret {
                            db_path,
                            vault_slug,
                            write: SecretWriteInput::Update { secret_id, dto },
                        })
                        .await
                        .map_err(map_daemon_err)?
                    {
                        DaemonResponse::PutSecretResult(s) => s,
                        _ => return Err(ClientError::Io("unexpected daemon put secret")),
                    }
                } else {
                    let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                    let _updated_secret = local.update_secret(secret_id, dto).await?;
                    // Re-fetch the header so Flat K/V moves carry the resolved
                    // canonical key in the returned summary (see `create_secret`).
                    let secret = local.get_secret(secret_id).await?;
                    let raw_groups = self.local_groups_raw().await?;
                    let tag_rows = local.list_secret_tags(secret_id).await?;
                    let tags = tag_rows
                        .iter()
                        .map(|t: &VaultSecretTag| SecretTagDto {
                            key: t.tag_key.clone(),
                            value: t.tag_value.clone(),
                        })
                        .collect();
                    secret_summary_from_local(&secret, &raw_groups, tags)?
                }
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote.update_secret(vault_id, secret_id, &dto).await?
            }
        };
        self.refresh_secrets().await?;
        if was_selected {
            // Reload detail/tags/versions so the inspector never shows the
            // pre-update snapshot after a save.
            self.select_secret(secret_id).await?;
        }
        Ok(updated)
    }

    async fn current_row_version(&self, secret_id: Id) -> Result<u64, ClientError> {
        if let Some(detail) = self
            .selected_detail
            .as_ref()
            .filter(|d| d.secret.id == secret_id)
        {
            return Ok(detail.secret.row_version);
        }
        if let Some(s) = self.all_vault_secrets.iter().find(|s| s.id == secret_id) {
            return Ok(s.row_version);
        }
        match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                Ok(local.get_secret(secret_id).await?.row_version)
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                Ok(remote
                    .get_secret(vault_id, secret_id)
                    .await?
                    .secret
                    .row_version)
            }
        }
    }

    /// Patch only expiry (`None` clears) via a metadata CAS update.
    ///
    /// # Errors
    /// Returns [`ClientError`] on stale version or invalid timestamp.
    pub async fn set_secret_expiry(
        &mut self,
        secret_id: Id,
        expires_at: Option<String>,
    ) -> Result<(), ClientError> {
        let expected = self.current_row_version(secret_id).await?;
        match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    self.update_secret(
                        secret_id,
                        UpdateSecretDto {
                            expected_row_version: expected,
                            expires_at: match expires_at {
                                Some(v) => PatchField::Set(v),
                                None => PatchField::Clear,
                            },
                            ..UpdateSecretDto::default()
                        },
                    )
                    .await?;
                } else {
                    let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                    let ts = match &expires_at {
                        Some(raw) => Some(
                            vaelguard_core::parse_rfc3339_micros(raw)
                                .map_err(|_| ClientError::InvalidInput("invalid expires_at"))?,
                        ),
                        None => None,
                    };
                    local
                        .update_secret_metadata(
                            secret_id,
                            vaelguard_client::LocalSecretMetadataPatch {
                                expires_at: match ts {
                                    Some(v) => PatchField::Set(v),
                                    None => PatchField::Clear,
                                },
                                ..Default::default()
                            },
                            expected,
                        )
                        .await?;
                }
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote
                    .update_secret(
                        vault_id,
                        secret_id,
                        &UpdateSecretDto {
                            expected_row_version: expected,
                            expires_at: match expires_at {
                                Some(v) => PatchField::Set(v),
                                None => PatchField::Clear,
                            },
                            ..UpdateSecretDto::default()
                        },
                    )
                    .await?;
            }
        }
        self.refresh_secrets().await
    }

    /// Move/rename a secret to a new [`SecretAddressWrite`] address (CAS).
    ///
    /// # Errors
    /// Returns [`ClientError`] on stale version, key collision, or lock.
    pub async fn move_or_rename_secret(
        &mut self,
        secret_id: Id,
        address: SecretAddressWrite,
    ) -> Result<vaelguard_core::api::SecretSummaryDto, ClientError> {
        let expected = self.current_row_version(secret_id).await?;
        let mut dto = UpdateSecretDto {
            expected_row_version: expected,
            ..UpdateSecretDto::default()
        };
        match address {
            SecretAddressWrite::ByGroup { group_id, leaf_key } => {
                dto.group_id = group_id;
                dto.leaf_key = Some(leaf_key.as_str().to_owned());
            }
            SecretAddressWrite::ByKey {
                key,
                create_missing_groups,
            } => {
                dto.key = Some(key.as_str().to_owned());
                dto.create_missing_groups = create_missing_groups;
            }
        }
        self.update_secret(secret_id, dto).await
    }

    /// Reveal a secret (value + notes + all unified fields) into zeroizing state.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, trashed/disabled/expired secret, or transport failure.
    pub async fn reveal_secret(&mut self, secret_id: Id) -> Result<RevealedSecret, ClientError> {
        self.hide_revealed();
        let revealed = match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    let vault_slug = self
                        .selected_vault()
                        .map(|v| v.slug.clone())
                        .ok_or(ClientError::NotFound)?;
                    let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
                    let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
                    match daemon
                        .request(&DaemonRequest::RevealSecret {
                            db_path,
                            vault_slug,
                            secret_id,
                            version_num: None,
                        })
                        .await
                        .map_err(map_daemon_err)?
                    {
                        DaemonResponse::RevealedSecret(r) => {
                            let (ty, rev) = self
                                .lookup_cached_secret_type(secret_id)
                                .map(|t| (t, 1_i64))
                                .unwrap_or_else(|| ("login".to_owned(), 1));
                            let fields = r.fields.clone();
                            RevealedSecret::from_local(
                                r.secret_id,
                                r.row_version,
                                r.value,
                                r.notes,
                                fields,
                                ty,
                                rev,
                            )
                        }
                        _ => return Err(ClientError::Io("unexpected daemon reveal")),
                    }
                } else {
                    let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                    let header = local.get_secret(secret_id).await?;
                    let (ty, rev) = (header.secret_type.clone(), header.template_revision);
                    let r = local.reveal_secret(secret_id).await?;
                    RevealedSecret::from_local(
                        r.secret_id,
                        r.row_version,
                        r.value,
                        r.notes,
                        r.fields,
                        ty,
                        rev,
                    )
                }
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let detail = remote.get_secret(vault_id, secret_id).await?;
                let (ty, rev) = (
                    detail.secret.secret_type.clone(),
                    detail.secret.template_revision,
                );
                let dto = remote
                    .reveal_secret(vault_id, secret_id, &RevealSecretRequestDto::default())
                    .await?;
                RevealedSecret::from_dto(dto, ty, rev)
            }
        };
        self.revealed = Some(revealed.duplicate());
        Ok(revealed)
    }

    /// Inspect a historical version (revealed into a separate zeroizing buffer).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, missing version, or transport failure.
    pub async fn inspect_secret_version(
        &mut self,
        secret_id: Id,
        row_version: u64,
    ) -> Result<RevealedSecret, ClientError> {
        self.inspected_version = None;
        let revealed = match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    let vault_slug = self
                        .selected_vault()
                        .map(|v| v.slug.clone())
                        .ok_or(ClientError::NotFound)?;
                    let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
                    let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
                    match daemon
                        .request(&DaemonRequest::RevealSecret {
                            db_path,
                            vault_slug,
                            secret_id,
                            version_num: Some(row_version),
                        })
                        .await
                        .map_err(map_daemon_err)?
                    {
                        DaemonResponse::RevealedSecret(r) => {
                            let (ty, rev) = self
                                .lookup_cached_secret_type(secret_id)
                                .map(|t| (t, 1_i64))
                                .unwrap_or_else(|| ("login".to_owned(), 1));
                            RevealedSecret::from_local(
                                r.secret_id,
                                r.row_version,
                                r.value,
                                r.notes,
                                r.fields,
                                ty,
                                rev,
                            )
                        }
                        _ => return Err(ClientError::Io("unexpected daemon reveal")),
                    }
                } else {
                    let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                    let header = local.get_secret(secret_id).await?;
                    let (ty, rev) = (header.secret_type.clone(), header.template_revision);
                    let r = local.reveal_secret_version(secret_id, row_version).await?;
                    RevealedSecret::from_local(
                        r.secret_id,
                        r.row_version,
                        r.value,
                        r.notes,
                        r.fields,
                        ty,
                        rev,
                    )
                }
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let detail = remote.get_secret(vault_id, secret_id).await?;
                let (ty, rev) = (
                    detail.secret.secret_type.clone(),
                    detail.secret.template_revision,
                );
                let dto = remote
                    .reveal_secret(
                        vault_id,
                        secret_id,
                        &RevealSecretRequestDto {
                            row_version: Some(row_version),
                        },
                    )
                    .await?;
                RevealedSecret::from_dto(dto, ty, rev)
            }
        };
        self.inspected_version = Some(revealed.duplicate());
        Ok(revealed)
    }

    /// Restore a historical version as a new live version (CAS). Stateful
    /// counters (HOTP/recovery codes) are never rewound by the store.
    ///
    /// # Errors
    /// Returns [`ClientError`] on stale version, missing version, or lock.
    pub async fn restore_secret_version(
        &mut self,
        secret_id: Id,
        row_version: u64,
    ) -> Result<(), ClientError> {
        let was_selected = self
            .selected_detail
            .as_ref()
            .is_some_and(|d| d.secret.id == secret_id);
        let expected = self.current_row_version(secret_id).await?;
        match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    // Daemon has no version-restore opcode; fail closed.
                    return Err(ClientError::Unsupported(
                        "version restore requires a direct local client",
                    ));
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                local
                    .restore_secret_version(secret_id, row_version, expected)
                    .await?;
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote
                    .restore_secret_version(vault_id, secret_id, row_version, Some(expected))
                    .await?;
            }
        }
        self.hide_revealed();
        self.refresh_secrets().await?;
        if was_selected {
            // Refresh alone leaves stale detail/version caches; reload the
            // restored secret so history shows the new live version.
            self.select_secret(secret_id).await?;
        }
        Ok(())
    }

    /// Replace a secret's strict `key=value` tags.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid tag, stale version, or lock.
    pub async fn set_secret_tags(
        &mut self,
        secret_id: Id,
        tags: &[SecretTagDto],
    ) -> Result<(), ClientError> {
        match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    return Err(ClientError::Unsupported(
                        "tag writes require a direct local client",
                    ));
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let pairs = tag_dtos_to_pairs(tags);
                local.set_secret_tags(secret_id, &pairs).await?;
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote.set_secret_tags(vault_id, secret_id, tags).await?;
            }
        }
        self.refresh_secrets().await
    }

    /// Set or clear a secret's icon without resealing payloads.
    ///
    /// # Errors
    /// Returns [`ClientError`] on stale version, invalid icon, or lock.
    pub async fn set_secret_icon(
        &mut self,
        secret_id: Id,
        icon_id: Option<&str>,
    ) -> Result<(), ClientError> {
        let expected = self.current_row_version(secret_id).await?;
        match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    return Err(ClientError::Unsupported(
                        "icon writes require a direct local client",
                    ));
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                local
                    .update_secret_metadata(
                        secret_id,
                        vaelguard_client::LocalSecretMetadataPatch {
                            icon_id: match icon_id {
                                Some(i) => PatchField::Set(i.to_owned()),
                                None => PatchField::Clear,
                            },
                            ..Default::default()
                        },
                        expected,
                    )
                    .await?;
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote
                    .set_secret_icon(vault_id, secret_id, icon_id, expected)
                    .await?;
            }
        }
        self.refresh_secrets().await
    }

    /// Insert or replace one unified custom field.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid/reserved key, sealed-downgrade attempt, or lock.
    pub async fn put_secret_field(
        &mut self,
        secret_id: Id,
        dto: SecretFieldDto,
    ) -> Result<(), ClientError> {
        match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    return Err(ClientError::Unsupported(
                        "field writes require a direct local client",
                    ));
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                local.put_secret_field(secret_id, dto).await?;
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote
                    .put_secret_field(vault_id, secret_id, &dto.name, &dto)
                    .await?;
            }
        }
        self.refresh_secrets().await?;
        self.select_secret(secret_id).await
    }

    /// Delete one unified custom field by canonical `field_key`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on missing field, stale version, or lock.
    pub async fn delete_secret_field(
        &mut self,
        secret_id: Id,
        field_key: &str,
    ) -> Result<(), ClientError> {
        match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    return Err(ClientError::Unsupported(
                        "field writes require a direct local client",
                    ));
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let fields = local.list_secret_fields(secret_id).await?;
                let field = fields
                    .iter()
                    .find(|f| f.field_key.as_str() == field_key)
                    .ok_or(ClientError::NotFound)?;
                local.delete_secret_field(secret_id, field.field_id).await?;
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let expected = self.current_row_version(secret_id).await?;
                remote
                    .delete_secret_field(vault_id, secret_id, field_key, Some(expected))
                    .await?;
            }
        }
        self.refresh_secrets().await?;
        self.select_secret(secret_id).await
    }

    /// Reveal one custom field's decrypted text (zeroizing).
    ///
    /// # Errors
    /// Returns [`ClientError`] on missing field or lock.
    pub async fn reveal_secret_field(
        &mut self,
        secret_id: Id,
        field_key: &str,
    ) -> Result<SecretText, ClientError> {
        match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    let revealed = self.reveal_secret(secret_id).await?;
                    return revealed
                        .field_text(field_key)
                        .map(SecretText::new)
                        .ok_or(ClientError::NotFound);
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let row = local.get_secret_field(secret_id, field_key).await?;
                if let Some(plain) = &row.plain_value {
                    return Ok(SecretText::new(plain.clone()));
                }
                let revealed = local.reveal_secret(secret_id).await?;
                revealed
                    .fields
                    .iter()
                    .find(|f| f.field_key == field_key)
                    .map(|f| f.value.clone())
                    .ok_or(ClientError::NotFound)
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let value = remote
                    .reveal_secret_field(vault_id, secret_id, field_key)
                    .await?;
                otp_value_to_text(&value).ok_or(ClientError::Decode)
            }
        }
    }

    /// Store an encrypted attachment (plaintext sealed by the active store).
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid name, oversize plaintext, or lock.
    pub async fn put_secret_attachment(
        &mut self,
        secret_id: Id,
        name: &str,
        filename: Option<String>,
        media_type: Option<String>,
        data: &[u8],
    ) -> Result<AttachmentMetaDto, ClientError> {
        let meta = match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    return Err(ClientError::Unsupported(
                        "attachment writes require a direct local client",
                    ));
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let m = local
                    .put_secret_attachment(secret_id, name, filename, media_type, 0, data)
                    .await?;
                attachment_meta_from_local(&m)
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote
                    .put_secret_attachment(
                        vault_id,
                        secret_id,
                        name,
                        filename.as_deref(),
                        media_type.as_deref(),
                        &SecretBytes::from_slice(data),
                    )
                    .await?
            }
        };
        self.refresh_secrets().await?;
        Ok(meta)
    }

    /// Reveal (decrypt) one attachment's plaintext bytes (zeroizing).
    ///
    /// # Errors
    /// Returns [`ClientError`] on missing attachment or lock.
    pub async fn reveal_secret_attachment(
        &mut self,
        secret_id: Id,
        attachment_id: Id,
    ) -> Result<SecretBytes, ClientError> {
        match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    return Err(ClientError::Unsupported(
                        "attachment reveal requires a direct local client",
                    ));
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                local
                    .reveal_secret_attachment(secret_id, attachment_id)
                    .await
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote
                    .download_secret_attachment(vault_id, secret_id, attachment_id)
                    .await
            }
        }
    }

    /// Delete one attachment manifest.
    ///
    /// # Errors
    /// Returns [`ClientError`] on missing attachment, stale version, or lock.
    pub async fn delete_secret_attachment(
        &mut self,
        secret_id: Id,
        attachment_id: Id,
    ) -> Result<(), ClientError> {
        match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    return Err(ClientError::Unsupported(
                        "attachment writes require a direct local client",
                    ));
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                local
                    .delete_secret_attachment(secret_id, attachment_id)
                    .await?;
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let expected = self.current_row_version(secret_id).await?;
                remote
                    .delete_secret_attachment(vault_id, secret_id, attachment_id, Some(expected))
                    .await?;
            }
        }
        self.refresh_secrets().await
    }

    // -- Templates ---------------------------------------------------------------

    /// Refresh the template cache (9 built-ins plus custom revisions).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock/transport failure.
    pub async fn list_templates(
        &mut self,
        include_retired: bool,
    ) -> Result<Vec<TemplateDto>, ClientError> {
        let templates = match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    return Err(ClientError::Unsupported(
                        "template listing requires a direct local client",
                    ));
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                local
                    .list_templates(include_retired)
                    .await?
                    .iter()
                    .map(TemplateDto::from_manifest)
                    .collect()
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote.list_templates(include_retired).await?
            }
        };
        self.templates = templates.clone();
        Ok(templates)
    }

    /// Publish one immutable custom template revision.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid manifest, wrong owner scope, or lock.
    pub async fn publish_template(
        &mut self,
        dto: &TemplateDto,
    ) -> Result<TemplateDto, ClientError> {
        let published = match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    return Err(ClientError::Unsupported(
                        "template publishing requires a direct local client",
                    ));
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let manifest = dto
                    .to_manifest()
                    .map_err(|_| ClientError::InvalidInput("invalid template manifest"))?;
                local.publish_template(&manifest).await?;
                dto.clone()
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote.publish_template(dto).await?
            }
        };
        let _ = self.list_templates(false).await;
        Ok(published)
    }

    /// Retire a published template revision (`published -> retired` only).
    ///
    /// # Errors
    /// Returns [`ClientError`] on missing/conflicting revision or lock.
    pub async fn retire_template(
        &mut self,
        secret_type: &str,
        revision: i64,
    ) -> Result<(), ClientError> {
        match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    return Err(ClientError::Unsupported(
                        "template retirement requires a direct local client",
                    ));
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                local.retire_template(secret_type, revision).await?;
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote.retire_template(secret_type, revision).await?;
            }
        }
        let _ = self.list_templates(true).await;
        Ok(())
    }

    /// Look up a cached template by `(secret_type, revision)`.
    #[must_use]
    pub fn template_for(&self, secret_type: &str, revision: i64) -> Option<&TemplateDto> {
        self.templates
            .iter()
            .find(|t| t.secret_type == secret_type && t.revision == revision)
            .or_else(|| self.templates.iter().find(|t| t.secret_type == secret_type))
    }

    // -- Passkeys ------------------------------------------------------------------

    /// Generate a fresh passkey and create it as a `login` secret carrying a
    /// sealed `passkey` field (primary value mirrors the field JSON).
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid RP id, conflict, or lock.
    pub async fn create_passkey_secret(
        &mut self,
        key: &str,
        rp_id: &str,
        rp_name: &str,
        user_name: &str,
        alg: PasskeyAlg,
    ) -> Result<(vaelguard_core::api::SecretSummaryDto, PasskeyBody), ClientError> {
        vaelguard_core::validate_rp_id(rp_id)
            .map_err(|_| ClientError::InvalidInput("invalid rp_id"))?;
        let body = super::generate_passkey_body(rp_id, rp_name, user_name, alg)?;
        let field_text = body.to_field_text();
        let summary = self
            .create_secret_by_key(
                key,
                "login",
                SecretBytes::from_slice(field_text.as_bytes()),
                None,
                vec![SecretFieldDto {
                    field_id: None,
                    name: "passkey".to_owned(),
                    label: None,
                    type_hint: FieldTypeHint::Passkey,
                    encrypted: true,
                    sort_order: 0,
                    value: Some(WireSecretText::new(field_text)),
                    sealed_value: None,
                    seal_id: None,
                    key_id: None,
                    outer_key_id: None,
                }],
                Vec::new(),
            )
            .await?;
        Ok((summary, body))
    }

    /// List passkey-carrying secrets for a relying-party id.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid RP id, lock, or transport failure.
    pub async fn list_passkey_secrets_by_rp(
        &mut self,
        rp_id: &str,
    ) -> Result<Vec<vaelguard_core::api::SecretSummaryDto>, ClientError> {
        vaelguard_core::validate_rp_id(rp_id)
            .map_err(|_| ClientError::InvalidInput("invalid rp_id"))?;
        match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    return Err(ClientError::Unsupported(
                        "passkey listing requires a direct local client",
                    ));
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let raw_groups = self.local_groups_raw().await?;
                let mut out = Vec::new();
                for secret in local.list_passkey_secrets_by_rp(rp_id).await? {
                    out.push(secret_summary_from_local(&secret, &raw_groups, Vec::new())?);
                }
                Ok(out)
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let mut out = Vec::new();
                for summary in remote.list_secrets(vault_id, false).await? {
                    if summary.secret_type != "login" {
                        continue;
                    }
                    let revealed = remote
                        .reveal_secret(vault_id, summary.id, &RevealSecretRequestDto::default())
                        .await?;
                    // Borrow the live reveal. Do not clone the passkey secret into a String.
                    let matches_rp = revealed
                        .fields
                        .iter()
                        .find(|f| f.name == "passkey")
                        .and_then(|f| f.value.as_ref())
                        .is_some_and(|v| passkey_rp_matches(v.as_secret().as_str(), rp_id));
                    if matches_rp {
                        out.push(summary);
                    }
                }
                Ok(out)
            }
        }
    }

    // -- OTP -------------------------------------------------------------------------

    /// Compute the current TOTP code from the secret's `totp` field.
    /// Local computes in-process; Remote uses the server stateful field
    /// reveal (falling back to local computation from a revealed seed).
    ///
    /// # Errors
    /// Returns [`ClientError`] on missing/invalid TOTP field or FIPS refusal.
    pub async fn compute_secret_totp(&mut self, secret_id: Id) -> Result<TotpCode, ClientError> {
        let code = match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    let vault_slug = self
                        .selected_vault()
                        .map(|v| v.slug.clone())
                        .ok_or(ClientError::NotFound)?;
                    let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
                    let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
                    match daemon
                        .request(&DaemonRequest::ComputeOtp {
                            db_path,
                            vault_slug,
                            secret_id,
                            is_hotp: false,
                            unix_secs: super::current_unix_secs(),
                        })
                        .await
                        .map_err(map_daemon_err)?
                    {
                        DaemonResponse::Otp {
                            code,
                            remaining_secs,
                            period_secs,
                        } => TotpCode {
                            code,
                            remaining_secs: remaining_secs.unwrap_or(30),
                            period_secs: period_secs.unwrap_or(30),
                        },
                        _ => return Err(ClientError::Io("unexpected daemon otp")),
                    }
                } else {
                    let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                    local
                        .compute_secret_totp(secret_id, super::current_unix_secs())
                        .await?
                }
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let value = remote
                    .reveal_secret_field_with_consume(vault_id, secret_id, "totp", true)
                    .await?;
                totp_code_from_value(
                    &value,
                    super::current_unix_secs(),
                    self.has_active_fips_session(),
                )?
            }
        };
        let remaining = u64::from(code.remaining_secs);
        self.totp_expires_at = Some(super::current_unix_secs() + remaining);
        self.totp_code = Some(code.clone());
        self.totp_ttl_label = format!("{}s", code.remaining_secs);
        Ok(code)
    }

    /// Compute HOTP and atomically advance the counter before returning.
    ///
    /// # Errors
    /// Returns [`ClientError`] on missing/invalid HOTP field, overflow, or FIPS refusal.
    pub async fn compute_and_advance_secret_hotp(
        &mut self,
        secret_id: Id,
    ) -> Result<SecretText, ClientError> {
        let code = match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    let vault_slug = self
                        .selected_vault()
                        .map(|v| v.slug.clone())
                        .ok_or(ClientError::NotFound)?;
                    let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
                    let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
                    match daemon
                        .request(&DaemonRequest::ComputeOtp {
                            db_path,
                            vault_slug,
                            secret_id,
                            is_hotp: true,
                            unix_secs: 0,
                        })
                        .await
                        .map_err(map_daemon_err)?
                    {
                        DaemonResponse::Otp { code, .. } => code,
                        _ => return Err(ClientError::Io("unexpected daemon otp")),
                    }
                } else {
                    let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                    local.compute_and_advance_secret_hotp(secret_id).await?
                }
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let value = remote
                    .reveal_secret_field_with_consume(vault_id, secret_id, "hotp", true)
                    .await?;
                otp_value_to_text(&value).ok_or(ClientError::Decode)?
            }
        };
        self.hotp_code = Some(code.clone());
        Ok(code)
    }

    /// Alias for [`Self::compute_secret_totp`].
    pub async fn compute_totp(&mut self, secret_id: Id) -> Result<TotpCode, ClientError> {
        self.compute_secret_totp(secret_id).await
    }

    /// Alias for [`Self::compute_and_advance_secret_hotp`].
    pub async fn advance_hotp(&mut self, secret_id: Id) -> Result<SecretText, ClientError> {
        self.compute_and_advance_secret_hotp(secret_id).await
    }

    /// Expiry (unix secs) of the cached TOTP code, if any.
    #[must_use]
    pub const fn totp_expires_at(&self) -> Option<u64> {
        self.totp_expires_at
    }

    // -- Trash / restore / resolve -----------------------------------------------------

    /// Soft-trash a secret (retains its address slot until purge).
    ///
    /// # Errors
    /// Returns [`ClientError`] on stale version or lock.
    pub async fn trash_secret(&mut self, secret_id: Id) -> Result<(), ClientError> {
        let expected = self.current_row_version(secret_id).await?;
        match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    let vault_slug = self
                        .selected_vault()
                        .map(|v| v.slug.clone())
                        .ok_or(ClientError::NotFound)?;
                    let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
                    let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
                    daemon
                        .request(&DaemonRequest::DeleteSecret {
                            db_path,
                            vault_slug,
                            secret_id,
                            expected_row_version: expected,
                            purge: false,
                        })
                        .await
                        .map_err(map_daemon_err)?;
                } else {
                    let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                    local.trash_secret(secret_id, expected).await?;
                }
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote
                    .delete_secret(vault_id, secret_id, false, Some(expected))
                    .await?;
            }
        }
        self.hide_revealed();
        self.refresh_secrets().await
    }

    /// Restore a trashed secret.
    ///
    /// # Errors
    /// Returns [`ClientError`] on stale version or lock.
    pub async fn restore_secret(&mut self, secret_id: Id) -> Result<(), ClientError> {
        let expected = self.current_row_version(secret_id).await?;
        match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    return Err(ClientError::Unsupported(
                        "restore requires a direct local client",
                    ));
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                local.restore_secret(secret_id, expected).await?;
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote
                    .restore_secret(vault_id, secret_id, Some(expected))
                    .await?;
            }
        }
        self.refresh_secrets().await
    }

    /// Resolve a `vg://` URI to zeroizing bytes (primary value or canonical field).
    ///
    /// # Errors
    /// Returns [`ClientError`] on parse failure, slug mismatch, mount authority
    /// (Local), missing/denied target, or lock.
    pub async fn resolve_vg_uri(&mut self, uri: &str) -> Result<SecretBytes, ClientError> {
        let parsed = VgUri::parse(uri)?;
        match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    return Err(ClientError::Unsupported(
                        "vg:// resolution requires a direct local client",
                    ));
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                local.resolve_vg_uri(&parsed).await
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote.resolve_vg_uri(&parsed).await
            }
        }
    }
}

fn passkey_rp_matches(text: &str, rp_id: &str) -> bool {
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(text) {
        for key in ["rp_id", "rpId", "relying_party_id", "rpID"] {
            if value.get(key).and_then(serde_json::Value::as_str) == Some(rp_id) {
                return true;
            }
        }
        return false;
    }
    text.lines().any(|line| {
        line.trim()
            .strip_prefix("rp_id=")
            .is_some_and(|v| v.trim() == rp_id)
    })
}

/// Extract text from a field-reveal JSON value (`"text"`, `{value}`, `{code}`, `{text}`).
fn otp_value_to_text(value: &serde_json::Value) -> Option<SecretText> {
    match value {
        serde_json::Value::String(s) => Some(SecretText::new(s.clone())),
        serde_json::Value::Object(map) => {
            for key in ["value", "code", "text", "otp"] {
                if let Some(s) = map.get(key).and_then(serde_json::Value::as_str) {
                    return Some(SecretText::new(s.to_owned()));
                }
            }
            None
        }
        _ => None,
    }
}

fn totp_code_from_value(
    value: &serde_json::Value,
    unix_secs: u64,
    fips_mode: bool,
) -> Result<TotpCode, ClientError> {
    // Server OTP projection: {code, remaining_secs, period} (`TotpRevealDto`).
    // Only the dedicated `code` member is a computed code; a `value` member
    // holds the raw stored seed (e.g. an `otpauth://` URI) and must never be
    // returned as the code. Such values fall through to local computation.
    if let serde_json::Value::Object(map) = value
        && let Some(code) = map.get("code").and_then(serde_json::Value::as_str)
    {
        let period_secs = map
            .get("period")
            .or_else(|| map.get("period_secs"))
            .and_then(serde_json::Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p > 0)
            .unwrap_or(30);
        let remaining_secs = map
            .get("remaining_secs")
            .and_then(serde_json::Value::as_u64)
            .map_or_else(
                || period_secs - ((unix_secs % u64::from(period_secs)) as u16),
                |r| r as u16,
            );
        return Ok(TotpCode {
            code: SecretText::new(code.to_owned()),
            remaining_secs,
            period_secs,
        });
    }
    // Fallback: revealed seed text (otpauth URI) -> compute locally.
    let text = otp_value_to_text(value).ok_or(ClientError::Decode)?;
    if text.as_str().starts_with("otpauth://") {
        let uri = OtpAuthUri::parse(text.as_str()).map_err(ClientError::from)?;
        if uri.kind != OtpKind::Totp {
            return Err(ClientError::InvalidInput("field is not a totp uri"));
        }
        return vaelguard_seal::compute_totp_fips(
            uri.alg,
            &uri.secret,
            unix_secs,
            uri.period_secs.unwrap_or(30),
            uri.digits,
            fips_mode,
        )
        .map_err(ClientError::from);
    }
    Err(ClientError::Decode)
}

// Keep VaultSummary referenced for select helpers in sibling modules.
#[allow(dead_code)]
fn _vault_summary_anchor(_: &VaultSummary) {}
