//! Entry CRUD, derived hierarchical path preview/rename, KV tags, custom fields,
//! inline Login<->Passkey linking, live TOTP/HOTP, and Version History inspect/restore.

use std::collections::{HashMap, HashSet};

use vaelguard_client::ClientError;
use vaelguard_core::api::{
    CertMetaInputDto, CreateSecretLinkRequestDto, CreateSecretRequestDto, FolderDto,
    KeyMetaInputDto, RevealSecretResponseDto, SecretDetailDto, SecretLinkDto, SecretSummaryDto,
    SecretVersionMetaDto, UpdateSecretRequestDto,
};
use vaelguard_core::{
    CustomField, Id, MAX_FOLDER_DEPTH, PasskeyAlg, PasskeyBody, Payload, PayloadCodec, SecretBytes,
    SecretLinkKind, SecretText, Timestamp, VaultPath, VaultSecretKind, VaultStore,
    derive_canonical_path, format_rfc3339_micros, parse_rfc3339_micros, slugify_segment,
};
use vaelguard_daemon::{DaemonRequest, DaemonResponse};
use vaelguard_seal::TotpCode;

use super::{
    BackendMode, DesktopBackend, RevealedSecret, current_unix_secs, generate_passkey_body,
    map_daemon_err, validate_desktop_payload_fips, validate_desktop_secret_request_fips,
};

impl DesktopBackend {
    /// Compute a live read-only canonical path preview (`group/child-group/title` or `title` at
    /// root) from the currently cached `folders` and `title` without mutating any state.
    #[must_use]
    pub fn preview_canonical_path(&self, folder_id: Option<Id>, title: &str) -> String {
        let folder_map: HashMap<Id, &FolderDto> = self.folders.iter().map(|f| (f.id, f)).collect();
        let mut ancestors = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = folder_id;
        while let Some(fid) = cur {
            if ancestors.len() >= MAX_FOLDER_DEPTH || !seen.insert(fid) {
                break;
            }
            let Some(f) = folder_map.get(&fid) else {
                break;
            };
            if let Some(name) = f.name.as_deref().filter(|n| !n.trim().is_empty()) {
                ancestors.push(name);
            }
            cur = f.parent_id;
        }
        ancestors.reverse();

        let trimmed_title = title.trim();
        if trimmed_title.is_empty() {
            let mut segs = Vec::with_capacity(ancestors.len() + 1);
            for a in &ancestors {
                if let Ok(s) = slugify_segment(a) {
                    segs.push(s);
                }
            }
            segs.push("<title>".to_owned());
            return segs.join("/");
        }

        match derive_canonical_path(&ancestors, trimmed_title) {
            Ok(p) => p.as_str().to_owned(),
            Err(_) => {
                let mut segs = Vec::with_capacity(ancestors.len() + 1);
                for a in &ancestors {
                    if let Ok(s) = slugify_segment(a) {
                        segs.push(s);
                    }
                }
                segs.push("<invalid-title>".to_owned());
                segs.join("/")
            }
        }
    }

    /// Compute a folder's indented display path (`Parent / Child`) for Group Pickers.
    #[must_use]
    pub fn folder_display_path(&self, folder_id: Id) -> String {
        let folder_map: HashMap<Id, &FolderDto> = self.folders.iter().map(|f| (f.id, f)).collect();
        let mut parts = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = Some(folder_id);
        while let Some(fid) = cur {
            if parts.len() >= MAX_FOLDER_DEPTH || !seen.insert(fid) {
                break;
            }
            let Some(f) = folder_map.get(&fid) else {
                break;
            };
            parts.push(f.name.as_deref().unwrap_or("Group").to_owned());
            cur = f.parent_id;
        }
        parts.reverse();
        parts.join(" / ")
    }

    /// Return the depth (`1..=8`) of `folder_id` in the active vault's folder tree.
    #[must_use]
    pub fn folder_depth(&self, folder_id: Id) -> usize {
        let folder_map: HashMap<Id, &FolderDto> = self.folders.iter().map(|f| (f.id, f)).collect();
        let mut depth = 0usize;
        let mut seen = HashSet::new();
        let mut cur = Some(folder_id);
        while let Some(fid) = cur {
            if depth >= MAX_FOLDER_DEPTH || !seen.insert(fid) {
                break;
            }
            let Some(f) = folder_map.get(&fid) else {
                break;
            };
            depth += 1;
            cur = f.parent_id;
        }
        depth
    }

    /// Derive a collision-free canonical [`VaultPath`] for `(folder_id, kind, title)`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid title, depth > 8, or lock failure.
    pub async fn derive_unique_path(
        &self,
        vault_id: Id,
        folder_id: Option<Id>,
        kind: VaultSecretKind,
        title: &str,
    ) -> Result<VaultPath, ClientError> {
        if self.mode == BackendMode::Local
            && let Some(ref local) = self.local
        {
            return local
                .derive_unique_path(vault_id, folder_id, kind, title)
                .await;
        }
        let folder_map: HashMap<Id, &FolderDto> = self.folders.iter().map(|f| (f.id, f)).collect();
        let mut ancestors = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = folder_id;
        while let Some(fid) = cur {
            if ancestors.len() >= MAX_FOLDER_DEPTH || !seen.insert(fid) {
                return Err(ClientError::Conflict);
            }
            let f = folder_map.get(&fid).ok_or(ClientError::NotFound)?;
            let name = f
                .name
                .as_deref()
                .filter(|n| !n.trim().is_empty())
                .ok_or(ClientError::InvalidInput("folder has empty name"))?;
            ancestors.push(name);
            cur = f.parent_id;
        }
        ancestors.reverse();
        let base = derive_canonical_path(&ancestors, title)?;
        let taken: HashSet<&str> = self
            .all_vault_secrets
            .iter()
            .filter(|s| s.secret_kind == kind)
            .map(|s| s.path.as_str())
            .collect();
        if !taken.contains(base.as_str()) {
            return Ok(base);
        }
        for n in 2..=1000 {
            let suffixed = format!("{title}-{n}");
            let cand = derive_canonical_path(&ancestors, &suffixed)?;
            if !taken.contains(cand.as_str()) {
                return Ok(cand);
            }
        }
        Err(ClientError::Conflict)
    }

    /// Select an entry and load its non-secret metadata + attachments + tags + version history,
    /// wiping any revealed secret, inspected historical version, and OTP codes.
    ///
    /// # Errors
    /// Returns [`ClientError`] if missing or locked/sealed.
    pub async fn select_secret(
        &mut self,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<&SecretDetailDto, ClientError> {
        self.hide_revealed();
        match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    let vault_slug = self
                        .vaults
                        .iter()
                        .find(|v| v.id == vault_id)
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
                    self.selected_versions.clear();
                    self.selected_secret_tags.clear();
                    self.selected_attachments.clear();
                    self.selected_secret_icon_id = None;
                    self.selected_detail = Some(detail);
                } else {
                    let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                    let detail = local.get_secret(vault_id, secret_id).await?;
                    let versions_raw = local.list_secret_versions(vault_id, secret_id).await?;
                    self.selected_versions = versions_raw
                        .into_iter()
                        .map(|v| {
                            Ok(SecretVersionMetaDto {
                                id: v.id,
                                secret_id: v.secret_id,
                                version_num: v.version_num,
                                dek_id: v.dek_id,
                                dek_epoch: v.dek_epoch,
                                field_manifest: v.field_manifest,
                                created_at: format_rfc3339_micros(v.created_at)?,
                            })
                        })
                        .collect::<Result<Vec<_>, ClientError>>()?;
                    self.selected_secret_tags = local.list_secret_tags(vault_id, secret_id).await?;
                    self.selected_attachments =
                        local.list_secret_attachments(vault_id, secret_id).await?;
                    self.selected_secret_icon_id =
                        self.secret_icon_ids.get(&secret_id).cloned().flatten();
                    self.selected_detail = Some(detail);
                }
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let kind = self
                    .resolve_remote_secret_kind(remote, vault_id, secret_id)
                    .await?;
                let detail = remote.get_secret(vault_id, kind, secret_id).await?;
                let versions = remote
                    .list_secret_versions(vault_id, kind, secret_id)
                    .await?;
                self.selected_versions = versions.versions;
                self.selected_secret_tags.clear();
                self.selected_attachments.clear();
                self.selected_secret_icon_id = None;
                self.selected_detail = Some(detail);
            }
        }
        Ok(self.selected_detail.as_ref().expect("just set"))
    }

    /// Create a typed entry in `vault_id` and select it.
    ///
    /// # Errors
    /// Returns [`ClientError`] on validation, conflict, lock, or server failure.
    pub async fn create_secret(
        &mut self,
        vault_id: Id,
        req: CreateSecretRequestDto,
    ) -> Result<SecretSummaryDto, ClientError> {
        if self.has_active_fips_session() {
            validate_desktop_secret_request_fips(req.payload.as_ref(), req.key_meta.as_ref())?;
        }
        let summary = match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    return Err(ClientError::InvalidInput(
                        "daemon mode secret creation requires create_secret_payload",
                    ));
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                local.create_secret(vault_id, req).await?
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote.create_secret(vault_id, &req).await?
            }
        };
        self.selected_vault_id = Some(vault_id);
        self.refresh_active().await?;
        let _ = self.select_secret(vault_id, summary.id).await?;
        Ok(summary)
    }

    /// Create a local entry directly from a domain [`Payload`].
    ///
    /// # Errors
    /// Returns [`ClientError`] on validation, lock, or DB/daemon failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_secret_payload(
        &mut self,
        vault_id: Id,
        folder_id: Option<Id>,
        path: &str,
        title: Option<&str>,
        tags: Vec<String>,
        icon_id: Option<&str>,
        expires_at: Option<Timestamp>,
        payload: Payload,
        key_meta_in: Option<&KeyMetaInputDto>,
        cert_meta_in: Option<&CertMetaInputDto>,
    ) -> Result<SecretSummaryDto, ClientError> {
        if self.has_active_fips_session() {
            validate_desktop_payload_fips(&payload, key_meta_in)?;
        }
        let secret_id = if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
            let vault_slug = self
                .vaults
                .iter()
                .find(|v| v.id == vault_id)
                .map(|v| v.slug.clone())
                .ok_or(ClientError::NotFound)?;
            let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
            let encoded = PayloadCodec::encode(&payload)?;
            let payload_bytes = SecretBytes::from_slice(encoded.expose());
            let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
            match daemon
                .request(&DaemonRequest::PutSecret {
                    db_path,
                    vault_slug,
                    secret_id: None,
                    folder_id,
                    path: path.to_owned(),
                    title: title.map(str::to_owned),
                    tags,
                    summary: None,
                    icon_id: icon_id.map(str::to_owned),
                    disabled: false,
                    expires_at,
                    payload_bytes,
                    expected_row_version: None,
                    key_meta: key_meta_in.cloned(),
                    cert_meta: cert_meta_in.cloned(),
                })
                .await
                .map_err(map_daemon_err)?
            {
                DaemonResponse::PutSecretResult(summary) => summary.id,
                _ => return Err(ClientError::Io("unexpected daemon PutSecret response")),
            }
        } else {
            let local = self.local.as_ref().ok_or(ClientError::Locked)?;
            local
                .create_secret_payload(
                    vault_id,
                    folder_id,
                    path,
                    title,
                    tags,
                    None,
                    icon_id,
                    false,
                    expires_at,
                    payload,
                    key_meta_in,
                    cert_meta_in,
                )
                .await?
                .id
        };
        self.selected_vault_id = Some(vault_id);
        self.refresh_active().await?;
        let detail = self.select_secret(vault_id, secret_id).await?;
        Ok(detail.secret.clone())
    }

    /// Update an entry (appending a new encrypted version) and refresh metadata.
    ///
    /// # Errors
    /// Returns [`ClientError`] on optimistic conflict, validation, lock, or server failure.
    pub async fn update_secret(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        req: UpdateSecretRequestDto,
    ) -> Result<SecretSummaryDto, ClientError> {
        if self.has_active_fips_session() {
            validate_desktop_secret_request_fips(req.payload.as_ref(), req.key_meta.as_ref())?;
        }
        self.hide_revealed();
        let summary = match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    return Err(ClientError::InvalidInput(
                        "daemon mode secret updates require update_secret_payload",
                    ));
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                local.update_secret(vault_id, secret_id, req).await?
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let kind = self
                    .resolve_remote_secret_kind(remote, vault_id, secret_id)
                    .await?;
                remote
                    .update_secret(vault_id, kind, secret_id, &req)
                    .await?
            }
        };
        self.refresh_active().await?;
        let _ = self.select_secret(vault_id, summary.id).await?;
        Ok(summary)
    }

    /// Update a local entry directly from a domain [`Payload`], appending a new encrypted version.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, or DB/daemon failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_secret_payload(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        folder_id: Option<Id>,
        path: &str,
        title: Option<&str>,
        tags: Vec<String>,
        payload: Payload,
        key_meta_in: Option<&KeyMetaInputDto>,
        cert_meta_in: Option<&CertMetaInputDto>,
        expected_row_version: u64,
    ) -> Result<SecretSummaryDto, ClientError> {
        if self.has_active_fips_session() {
            validate_desktop_payload_fips(&payload, key_meta_in)?;
        }
        self.hide_revealed();
        let updated_id = if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
            let vault_slug = self
                .vaults
                .iter()
                .find(|v| v.id == vault_id)
                .map(|v| v.slug.clone())
                .ok_or(ClientError::NotFound)?;
            let existing_detail = self
                .selected_detail
                .as_ref()
                .filter(|d| d.secret.id == secret_id);
            let existing_icon = self.secret_icon_ids.get(&secret_id).cloned().flatten();
            let existing_disabled = existing_detail.is_some_and(|d| d.secret.disabled);
            let existing_expires = existing_detail
                .and_then(|d| d.secret.expires_at.as_deref())
                .and_then(|s| parse_rfc3339_micros(s).ok());
            let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
            let encoded = PayloadCodec::encode(&payload)?;
            let payload_bytes = SecretBytes::from_slice(encoded.expose());
            let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
            match daemon
                .request(&DaemonRequest::PutSecret {
                    db_path,
                    vault_slug,
                    secret_id: Some(secret_id),
                    folder_id,
                    path: path.to_owned(),
                    title: title.map(str::to_owned),
                    tags,
                    summary: None,
                    icon_id: existing_icon,
                    disabled: existing_disabled,
                    expires_at: existing_expires,
                    payload_bytes,
                    expected_row_version: Some(expected_row_version),
                    key_meta: key_meta_in.cloned(),
                    cert_meta: cert_meta_in.cloned(),
                })
                .await
                .map_err(map_daemon_err)?
            {
                DaemonResponse::PutSecretResult(summary) => summary.id,
                _ => return Err(ClientError::Io("unexpected daemon PutSecret response")),
            }
        } else {
            let local = self.local.as_ref().ok_or(ClientError::Locked)?;
            local
                .update_secret_payload(
                    vault_id,
                    secret_id,
                    folder_id,
                    path,
                    title,
                    tags,
                    None,
                    payload,
                    key_meta_in,
                    cert_meta_in,
                    expected_row_version,
                )
                .await?
                .id
        };
        self.refresh_active().await?;
        let detail = self.select_secret(vault_id, updated_id).await?;
        Ok(detail.secret.clone())
    }

    /// Update a local entry's `disabled` flag and `expires_at` timestamp (`set_secret_status`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, optimistic conflict, or DB failure.
    pub async fn set_secret_expiry(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        disabled: bool,
        expires_at: Option<Timestamp>,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let next_rv = local
            .set_secret_status(
                vault_id,
                secret_id,
                disabled,
                expires_at,
                expected_row_version,
            )
            .await?;
        self.refresh_active().await?;
        let _ = self.select_secret(vault_id, secret_id).await?;
        Ok(next_rv)
    }

    /// Move and/or rename an existing secret using canonical path derivation without creating
    /// a spurious duplicate payload version (`move_or_rename_secret`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid title, conflict, or DB/HTTP failure.
    pub async fn move_or_rename_secret(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        new_folder_id: Option<Id>,
        new_title: &str,
        expected_row_version: u64,
    ) -> Result<SecretSummaryDto, ClientError> {
        let _ = slugify_segment(new_title)?;
        let summary = match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                local
                    .move_or_rename_secret(
                        vault_id,
                        secret_id,
                        new_folder_id,
                        new_title.trim(),
                        expected_row_version,
                    )
                    .await?
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let kind = self
                    .resolve_remote_secret_kind(remote, vault_id, secret_id)
                    .await?;
                let detail = remote.get_secret(vault_id, kind, secret_id).await?;
                let new_path = self
                    .derive_unique_path(vault_id, new_folder_id, kind, new_title.trim())
                    .await?;
                remote
                    .update_secret(
                        vault_id,
                        kind,
                        secret_id,
                        &UpdateSecretRequestDto {
                            expected_row_version,
                            version_id: None,
                            path: new_path.as_str().to_owned(),
                            folder_id: new_folder_id,
                            title: Some(new_title.trim().to_owned()),
                            tags: detail.secret.tags,
                            summary: detail.secret.summary,
                            payload: None,
                            inner_ciphertext: None,
                            inner_metadata_cipher: None,
                            dek_id: None,
                            dek_epoch: None,
                            key_meta: None,
                            cert_meta: None,
                            login_index: Vec::new(),
                        },
                    )
                    .await?
            }
        };
        self.refresh_active().await?;
        let _ = self.select_secret(vault_id, secret_id).await?;
        Ok(summary)
    }

    /// Decrypt and store a secret's payload in zeroizing [`RevealedSecret`].
    ///
    /// # Errors
    /// Returns [`ClientError::KeyRevoked`] for revoked keys, [`ClientError::Locked`], or IO failure.
    pub async fn reveal_secret(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        version_num: Option<u64>,
    ) -> Result<&RevealedSecret, ClientError> {
        let ver = version_num.unwrap_or_else(|| {
            self.selected_detail
                .as_ref()
                .filter(|d| d.secret.id == secret_id)
                .map_or(1, |d| d.secret.current_version_num)
        });
        let revealed = self
            .fetch_revealed_version(vault_id, secret_id, ver, version_num)
            .await?;
        self.revealed = Some(revealed);
        self.refresh_audit_only().await;
        Ok(self.revealed.as_ref().expect("just set"))
    }

    /// Decrypt a specific historical version (`version_num >= 1`) into [`Self::inspected_version`]
    /// for read-only inspection without mutating the current active version or overwriting [`Self::revealed`].
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, revoked key, missing version, or decryption failure.
    pub async fn inspect_secret_version(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        version_num: u64,
    ) -> Result<&RevealedSecret, ClientError> {
        if version_num == 0 {
            return Err(ClientError::InvalidInput("version_num must be >= 1"));
        }
        let revealed = self
            .fetch_revealed_version(vault_id, secret_id, version_num, Some(version_num))
            .await?;
        self.inspected_version = Some(revealed);
        self.refresh_audit_only().await;
        Ok(self.inspected_version.as_ref().expect("just set"))
    }

    async fn fetch_revealed_version(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        ver_display: u64,
        version_num: Option<u64>,
    ) -> Result<RevealedSecret, ClientError> {
        match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    let vault_slug = self
                        .vaults
                        .iter()
                        .find(|v| v.id == vault_id)
                        .map(|v| v.slug.clone())
                        .ok_or(ClientError::NotFound)?;
                    let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
                    let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
                    let (secret_kind, payload_bytes) = match daemon
                        .request(&DaemonRequest::RevealSecret {
                            db_path,
                            vault_slug,
                            secret_id,
                            version_num,
                        })
                        .await
                        .map_err(map_daemon_err)?
                    {
                        DaemonResponse::RevealedPayload {
                            secret_kind,
                            payload_bytes,
                        } => (secret_kind, payload_bytes),
                        _ => return Err(ClientError::Io("unexpected daemon reveal response")),
                    };
                    let payload =
                        PayloadCodec::decode_for_secret_kind(payload_bytes.expose(), secret_kind)?;
                    Ok(RevealedSecret::from_payload_with_fips(
                        secret_id,
                        ver_display,
                        payload,
                        self.has_active_fips_session(),
                    ))
                } else {
                    let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                    let payload = match version_num {
                        Some(v) => local.reveal_secret_version(vault_id, secret_id, v).await?,
                        None => {
                            local
                                .reveal_secret_payload(vault_id, secret_id, None)
                                .await?
                        }
                    };
                    Ok(RevealedSecret::from_payload_with_fips(
                        secret_id,
                        ver_display,
                        payload,
                        self.has_active_fips_session(),
                    ))
                }
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let kind = self
                    .resolve_remote_secret_kind(remote, vault_id, secret_id)
                    .await?;
                let resp = match version_num {
                    Some(v) => {
                        remote
                            .reveal_version(
                                &vault_id.to_string(),
                                kind,
                                &secret_id.to_string(),
                                &v.to_string(),
                            )
                            .await?
                    }
                    None => {
                        remote
                            .reveal_secret(vault_id, kind, secret_id, None)
                            .await?
                    }
                };
                match resp {
                    RevealSecretResponseDto::ServerSealed {
                        version_num: ver,
                        payload,
                        ..
                    } => Ok(RevealedSecret::from_dto_with_fips(
                        secret_id,
                        ver,
                        payload,
                        self.has_active_fips_session(),
                    )),
                    RevealSecretResponseDto::ClientE2eeDouble { .. } => {
                        Err(ClientError::InvalidInput(
                            "client_e2ee_double secrets require local DEK unwrap",
                        ))
                    }
                }
            }
        }
    }

    /// Restore an older payload version (`version_num >= 1`) by creating a new latest version
    /// (`current_version_num + 1`) while preserving the full immutable version chain.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, revoked key, conflict, or DB/HTTP failure.
    pub async fn restore_secret_version(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        version_num: u64,
        expected_row_version: u64,
    ) -> Result<SecretSummaryDto, ClientError> {
        self.hide_revealed();
        let summary = match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                local
                    .restore_secret_version(vault_id, secret_id, version_num, expected_row_version)
                    .await?
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let kind = self
                    .resolve_remote_secret_kind(remote, vault_id, secret_id)
                    .await?;
                let detail = remote.get_secret(vault_id, kind, secret_id).await?;
                let revealed = remote
                    .reveal_version(
                        &vault_id.to_string(),
                        kind,
                        &secret_id.to_string(),
                        &version_num.to_string(),
                    )
                    .await?;
                let payload = match revealed {
                    RevealSecretResponseDto::ServerSealed { payload, .. } => payload,
                    RevealSecretResponseDto::ClientE2eeDouble { .. } => {
                        return Err(ClientError::InvalidInput(
                            "client_e2ee_double restore requires local DEK unwrap",
                        ));
                    }
                };
                if self.has_active_fips_session() {
                    validate_desktop_secret_request_fips(Some(&payload), None)?;
                }
                remote
                    .update_secret(
                        vault_id,
                        kind,
                        secret_id,
                        &UpdateSecretRequestDto {
                            expected_row_version,
                            version_id: None,
                            path: detail.secret.path,
                            folder_id: detail.secret.folder_id,
                            title: detail.secret.title,
                            tags: detail.secret.tags,
                            summary: detail.secret.summary,
                            payload: Some(payload),
                            inner_ciphertext: None,
                            inner_metadata_cipher: None,
                            dek_id: None,
                            dek_epoch: None,
                            key_meta: None,
                            cert_meta: None,
                            login_index: Vec::new(),
                        },
                    )
                    .await?
            }
        };
        self.refresh_active().await?;
        let _ = self.select_secret(vault_id, secret_id).await?;
        Ok(summary)
    }

    /// Replace KV/plain tags on a secret (`vault_secret_tags`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, validation failure, or DB failure.
    pub async fn set_secret_tags(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        tags: &[(&str, Option<&str>)],
    ) -> Result<(), ClientError> {
        {
            let local = self.local.as_ref().ok_or(ClientError::Locked)?;
            let _ = local.set_secret_tags(vault_id, secret_id, tags).await?;
        }
        self.refresh_secrets().await?;
        if self
            .selected_detail
            .as_ref()
            .is_some_and(|d| d.secret.id == secret_id)
        {
            let local = self.local.as_ref().ok_or(ClientError::Locked)?;
            self.selected_secret_tags = local.list_secret_tags(vault_id, secret_id).await?;
        }
        Ok(())
    }

    /// Assign or clear an icon (`BUILTIN_ICONS` slug or custom `VaultIcon.id`) on a secret.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid icon ID, or conflict.
    pub async fn set_secret_icon(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        icon_id: Option<&str>,
    ) -> Result<(), ClientError> {
        let expected_rv = {
            let local = self.local.as_ref().ok_or(ClientError::Locked)?;
            let secret = local
                .store()
                .get_secret(local.tenant_id(), vault_id, secret_id)
                .await?;
            secret.row_version
        };
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let _ = local
            .set_secret_icon(vault_id, secret_id, icon_id, expected_rv)
            .await?;
        self.refresh_secrets().await?;
        let _ = self.select_secret(vault_id, secret_id).await?;
        Ok(())
    }

    /// Replace encrypted custom fields on any of the 6 secret kinds (`Secret`, `Login`, `Cert`,
    /// `Key`, `Note`, `Passkey`) and refresh metadata + revealed view if open.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, codec violation, or DB failure.
    pub async fn set_secret_custom_fields(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        fields: Vec<CustomField>,
    ) -> Result<(), ClientError> {
        let was_revealed = self
            .revealed
            .as_ref()
            .is_some_and(|r| r.secret_id == secret_id);
        let expected_rv = {
            let local = self.local.as_ref().ok_or(ClientError::Locked)?;
            local
                .store()
                .get_secret(local.tenant_id(), vault_id, secret_id)
                .await?
                .row_version
        };
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let _ = local
            .set_secret_custom_fields(vault_id, secret_id, fields, expected_rv)
            .await?;
        self.refresh_active().await?;
        let _ = self.select_secret(vault_id, secret_id).await?;
        if was_revealed {
            let _ = self.reveal_secret(vault_id, secret_id, None).await?;
        }
        Ok(())
    }

    /// Create a WebAuthn/FIDO2 passkey secret directly via [`vaelguard_client::LocalVaultClient::create_secret_payload`].
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] for `Ed25519` passkeys when `is_fips_mode()`, or
    /// [`ClientError`] on lock, validation, or DB failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_passkey_secret(
        &mut self,
        vault_id: Id,
        folder_id: Option<Id>,
        path: &str,
        title: Option<&str>,
        tags: Vec<String>,
        icon_id: Option<&str>,
        body: PasskeyBody,
    ) -> Result<SecretSummaryDto, ClientError> {
        if self.has_active_fips_session() && body.alg == PasskeyAlg::Ed25519 {
            return Err(ClientError::FipsDisallowed(
                "Ed25519 passkeys are disallowed in FIPS mode",
            ));
        }
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let created = local
            .create_secret_payload(
                vault_id,
                folder_id,
                path,
                title,
                tags,
                None,
                icon_id,
                false,
                None,
                Payload::Passkey(body),
                None,
                None,
            )
            .await?;
        self.selected_vault_id = Some(vault_id);
        self.refresh_active().await?;
        let detail = self.select_secret(vault_id, created.id).await?;
        Ok(detail.secret.clone())
    }

    /// Create a new Passkey record and link it directly to `login_id` via
    /// `SecretLinkKind::LoginPasskey`, keeping `login_id` selected afterwards.
    ///
    /// # Errors
    /// Returns [`ClientError`] on FIPS violation, invalid RP ID, lock, or DB error.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_and_link_passkey_to_login(
        &mut self,
        vault_id: Id,
        login_id: Id,
        folder_id: Option<Id>,
        rp_id: &str,
        rp_name: &str,
        user_name: &str,
        alg: PasskeyAlg,
    ) -> Result<SecretSummaryDto, ClientError> {
        if self.has_active_fips_session() && alg == PasskeyAlg::Ed25519 {
            return Err(ClientError::FipsDisallowed(
                "Ed25519 passkeys are disallowed in FIPS mode",
            ));
        }
        let rp_clean = rp_id.trim();
        let user_clean = user_name.trim();
        if rp_clean.is_empty() {
            return Err(ClientError::InvalidInput("RP ID is required"));
        }
        let body = generate_passkey_body(rp_clean, rp_name.trim(), user_clean, alg)?;
        let title = if user_clean.is_empty() {
            format!("{rp_clean} passkey")
        } else {
            format!("{rp_clean}-{user_clean}")
        };
        let path = self
            .derive_unique_path(vault_id, folder_id, VaultSecretKind::Passkey, &title)
            .await?;
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let pk_secret = local
            .create_secret_payload(
                vault_id,
                folder_id,
                path.as_str(),
                Some(&title),
                Vec::new(),
                None,
                Some("passkey"),
                false,
                None,
                Payload::Passkey(body),
                None,
                None,
            )
            .await?;
        let _ = local
            .create_link(
                vault_id,
                SecretLinkKind::LoginPasskey,
                login_id,
                VaultSecretKind::Login,
                pk_secret.id,
                VaultSecretKind::Passkey,
            )
            .await?;
        self.refresh_active().await?;
        let _ = self.select_secret(vault_id, login_id).await?;
        let pk_summary = self
            .all_vault_secrets
            .iter()
            .find(|s| s.id == pk_secret.id)
            .cloned()
            .ok_or(ClientError::NotFound)?;
        Ok(pk_summary)
    }

    /// Link an existing `Passkey` item to a `Login` item via `SecretLinkKind::LoginPasskey`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, mismatched kinds, or DB/HTTP failure.
    pub async fn link_existing_passkey_to_login(
        &mut self,
        vault_id: Id,
        login_id: Id,
        passkey_id: Id,
    ) -> Result<(), ClientError> {
        match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let _ = local
                    .create_link(
                        vault_id,
                        SecretLinkKind::LoginPasskey,
                        login_id,
                        VaultSecretKind::Login,
                        passkey_id,
                        VaultSecretKind::Passkey,
                    )
                    .await?;
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let _ = remote
                    .create_link(
                        vault_id,
                        &CreateSecretLinkRequestDto {
                            link_kind: SecretLinkKind::LoginPasskey,
                            source_id: login_id,
                            source_kind: VaultSecretKind::Login,
                            target_id: passkey_id,
                            target_kind: VaultSecretKind::Passkey,
                        },
                    )
                    .await?;
            }
        }
        self.refresh_active().await?;
        let _ = self.select_secret(vault_id, login_id).await?;
        Ok(())
    }

    /// Delete a link (`LoginPasskey`, `Passphrase`, etc.) and re-select `refresh_secret_id`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB/HTTP failure.
    pub async fn unlink_secret_link(
        &mut self,
        vault_id: Id,
        link_kind: SecretLinkKind,
        source_id: Id,
        target_id: Id,
        refresh_secret_id: Id,
    ) -> Result<(), ClientError> {
        match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let _ = local
                    .delete_link(vault_id, link_kind, source_id, target_id)
                    .await?;
            }
            BackendMode::Remote => {
                let source_kind = self
                    .lookup_cached_secret_kind(source_id)
                    .unwrap_or(VaultSecretKind::Secret);
                let target_kind = self
                    .lookup_cached_secret_kind(target_id)
                    .unwrap_or(VaultSecretKind::Secret);
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let dto = SecretLinkDto {
                    link_kind,
                    source_id,
                    source_kind,
                    target_id,
                    target_kind,
                    created_at: String::new(),
                };
                let _ = remote.delete_link(vault_id, &dto).await?;
            }
        }
        self.refresh_active().await?;
        let _ = self.select_secret(vault_id, refresh_secret_id).await?;
        Ok(())
    }

    /// Compute the live RFC 6238 TOTP code for a `Login` secret and store it in [`SecretText`].
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked, missing TOTP config, or computation fails.
    pub async fn compute_totp(
        &mut self,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<&TotpCode, ClientError> {
        let now_secs = current_unix_secs();
        let totp = if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
            let vault_slug = self
                .vaults
                .iter()
                .find(|v| v.id == vault_id)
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
                    unix_secs: now_secs,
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
                _ => return Err(ClientError::Io("unexpected daemon otp response")),
            }
        } else {
            let local = self.local.as_ref().ok_or(ClientError::Locked)?;
            local
                .compute_secret_totp(vault_id, secret_id, now_secs)
                .await?
        };
        self.totp_ttl_label = format!("{}s / {}s", totp.remaining_secs, totp.period_secs);
        self.totp_expires_at = Some(now_secs.saturating_add(u64::from(totp.remaining_secs.max(1))));
        self.totp_code = Some(totp);
        Ok(self.totp_code.as_ref().expect("just set"))
    }

    /// Return the Unix epoch second when the cached TOTP code expires, if one is cached.
    #[must_use]
    pub const fn totp_expires_at(&self) -> Option<u64> {
        self.totp_expires_at
    }

    /// Atomically increment the HOTP counter via `compute_and_advance_secret_hotp` and store the
    /// resulting code in [`SecretText`].
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked, missing HOTP config, or persistence fails.
    pub async fn advance_hotp(
        &mut self,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<&SecretText, ClientError> {
        let code = if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
            let vault_slug = self
                .vaults
                .iter()
                .find(|v| v.id == vault_id)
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
                    unix_secs: current_unix_secs(),
                })
                .await
                .map_err(map_daemon_err)?
            {
                DaemonResponse::Otp { code, .. } => code,
                _ => return Err(ClientError::Io("unexpected daemon hotp response")),
            }
        } else {
            let local = self.local.as_ref().ok_or(ClientError::Locked)?;
            local
                .compute_and_advance_secret_hotp(vault_id, secret_id)
                .await?
        };
        let was_revealed = self
            .revealed
            .as_ref()
            .is_some_and(|r| r.secret_id == secret_id);
        self.hotp_code = Some(code);
        let preserved_hotp = self.hotp_code.clone();
        let preserved_totp = self.totp_code.clone();
        let preserved_totp_exp = self.totp_expires_at;
        let preserved_ttl = self.totp_ttl_label.clone();
        self.refresh_active().await?;
        let _ = self.select_secret(vault_id, secret_id).await?;
        if was_revealed {
            let _ = self.reveal_secret(vault_id, secret_id, None).await?;
        }
        self.hotp_code = preserved_hotp;
        self.totp_code = preserved_totp;
        self.totp_expires_at = preserved_totp_exp;
        self.totp_ttl_label = preserved_ttl;
        Ok(self.hotp_code.as_ref().expect("just set"))
    }

    /// Soft-delete (trash) a secret.
    ///
    /// # Errors
    /// Returns [`ClientError`] on conflict, lock, or HTTP failure.
    pub async fn trash_secret(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        expected_row_version: u64,
    ) -> Result<(), ClientError> {
        self.hide_revealed();
        match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    let vault_slug = self
                        .vaults
                        .iter()
                        .find(|v| v.id == vault_id)
                        .map(|v| v.slug.clone())
                        .ok_or(ClientError::NotFound)?;
                    let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
                    let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
                    let _ = daemon
                        .request(&DaemonRequest::DeleteSecret {
                            db_path,
                            vault_slug,
                            secret_id,
                            expected_row_version,
                            purge: false,
                        })
                        .await
                        .map_err(map_daemon_err)?;
                } else {
                    let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                    let _ = local
                        .trash_secret(vault_id, secret_id, expected_row_version)
                        .await?;
                }
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let kind = self
                    .resolve_remote_secret_kind(remote, vault_id, secret_id)
                    .await?;
                let _ = remote
                    .delete_secret(vault_id, kind, secret_id, false, Some(expected_row_version))
                    .await?;
            }
        }
        self.selected_detail = None;
        self.selected_secret_icon_id = None;
        self.selected_secret_tags.clear();
        self.selected_attachments.clear();
        self.selected_versions.clear();
        self.refresh_active().await
    }
}
