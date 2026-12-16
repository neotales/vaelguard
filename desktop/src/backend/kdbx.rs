//! Bounded KeePass transfer through the shared `vaelguard-import-kdbx`
//! adapter mapped to Mark 2 templates + strict `key=value` tags.
//! Credentials never enter view caches and are dropped after use.

use std::path::Path;

use vaelguard_client::ClientError;
use vaelguard_core::api::{
    CreateSecretDto, SecretFieldDto, SecretTagDto, WireSecretBytes, WireSecretText,
};
use vaelguard_core::{
    FieldKey, FieldStorage, FieldTypeHint, SecretBytes, SecretKey, SecretText, Timestamp,
    format_rfc3339_micros,
};
use vaelguard_import_kdbx::{
    KdbxAttachment as KdbxAttachmentData, KdbxBundle, KdbxCredentialsInput, KdbxCustomField,
    KdbxEntry, KdbxFieldValue, KdbxGroup, KdbxOtpKind, MAX_KDBX_INPUT_BYTES,
    SecretBytes as KdbxSecretBytes, SecretText as KdbxSecretText, export_bytes, import_bytes,
    server_limits,
};
use zeroize::Zeroizing;

use super::{BackendMode, DesktopBackend, read_bounded_zeroizing};

fn adapter_error(_: vaelguard_import_kdbx::KdbxImportError) -> ClientError {
    ClientError::InvalidInput(
        "KeePass operation failed: check credentials, file format, and size limits",
    )
}

fn credentials(
    password: &SecretBytes,
    keyfile: Option<&Path>,
) -> Result<KdbxCredentialsInput, ClientError> {
    let keyfile = keyfile
        .map(|path| read_bounded_zeroizing(path, 1024 * 1024))
        .transpose()?;
    Ok(KdbxCredentialsInput::new(
        (!password.is_empty()).then(|| Zeroizing::new(password.expose().to_vec())),
        keyfile,
    ))
}

/// Normalize a KeePass custom-field key to a Mark 2 `field_key`.
fn normalize_field_key(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim().chars() {
        match ch {
            '-' | ' ' => out.push('_'),
            c if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' => out.push(c),
            c if c.is_ascii_uppercase() => out.push(c.to_ascii_lowercase()),
            _ => return None,
        }
    }
    if FieldKey::parse(&out).is_ok() {
        Some(out)
    } else {
        None
    }
}

struct PlannedImport {
    dto: CreateSecretDto,
    attachments: Vec<(String, SecretBytes)>,
}

impl DesktopBackend {
    fn check_kdbx_session(&self) -> Result<(), ClientError> {
        if self.has_active_fips_session() {
            return Err(ClientError::FipsDisallowed(
                "KeePass uses Argon2 and is unavailable in FIPS sessions",
            ));
        }
        if self.is_daemon_connected() {
            return Err(ClientError::InvalidInput(
                "Disconnect the shared daemon before KeePass transfer",
            ));
        }
        if self.mode != BackendMode::Local || !self.has_direct_local_client() {
            return Err(ClientError::InvalidInput(
                "Unlock a local vault directly to transfer KeePass files",
            ));
        }
        Ok(())
    }

    /// Import a KDBX file into the singleton local vault without replacing
    /// existing entries. The complete source is validated (paths, templates,
    /// fields, tags, attachments) before any mutation.
    ///
    /// # Errors
    /// Returns [`ClientError`] on credential/format/limit failures, invalid
    /// Mark 2 paths/fields/tags, key collisions, or lock.
    pub async fn import_kdbx(
        &mut self,
        source: &Path,
        password: SecretBytes,
        keyfile: Option<&Path>,
    ) -> Result<usize, ClientError> {
        self.check_kdbx_session()?;
        let creds = credentials(&password, keyfile)?;
        drop(password);
        let bytes = read_bounded_zeroizing(
            source,
            usize::try_from(MAX_KDBX_INPUT_BYTES).map_err(|_| {
                ClientError::InvalidInput("KeePass size limit exceeds platform capacity")
            })?,
        )?;
        let bundle = tokio::task::spawn_blocking(move || {
            import_bytes(&bytes, &creds, &server_limits()).map_err(adapter_error)
        })
        .await
        .map_err(|_| ClientError::Io("KeePass import task failed"))??;

        // Preflight: build every DTO before mutating.
        let mut planned: Vec<PlannedImport> = Vec::new();
        {
            let local = self.local.as_ref().ok_or(ClientError::Locked)?;
            let _ = local.vault_id();
            let mut ancestors: Vec<String> = Vec::new();
            plan_group(self, local, bundle.root(), &mut ancestors, &mut planned).await?;
        }
        let count = planned.len();
        for item in planned {
            let attachments = item.attachments;
            let created = self.create_secret(item.dto).await?;
            for (name, data) in attachments {
                self.put_secret_attachment(created.id, &name, None, None, data.expose())
                    .await?;
            }
        }
        self.wipe_transient_secrets();
        self.refresh_active().await?;
        Ok(count)
    }

    /// Export all live local secrets to a new KDBX file (hard-link published,
    /// never replacing). Disabled entries refuse export (status cannot be
    /// preserved); use native backup for those.
    ///
    /// # Errors
    /// Returns [`ClientError`] on unsupported state, duplicate paths,
    /// credential failure, or I/O failure.
    pub async fn export_kdbx(
        &mut self,
        destination: &Path,
        password: SecretBytes,
        keyfile: Option<&Path>,
    ) -> Result<(), ClientError> {
        self.check_kdbx_session()?;
        let creds = credentials(&password, keyfile)?;
        drop(password);
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let _ = local.vault_id();
        let items = local.list_secrets(false).await?;
        if items.iter().any(|item| item.disabled) {
            return Err(ClientError::InvalidInput(
                "KeePass export cannot preserve disabled status; use native backup",
            ));
        }
        let vault = local.vault().await?;
        let groups = local.list_groups().await?;
        let mut bundle = KdbxBundle::new(vault.name.clone());
        let mut used_paths = std::collections::BTreeSet::new();
        for item in &items {
            let revealed = local.reveal_secret(item.id).await?;
            let mut entry = KdbxEntry::new(item.leaf_key.as_str());
            entry.id = *item.id.as_bytes();
            entry.username = item.username.clone().unwrap_or_default();
            entry.url = item.url.clone().unwrap_or_default();
            entry.password = Some(KdbxSecretBytes::from_slice(revealed.value.expose()));
            entry.notes = revealed
                .notes
                .as_ref()
                .map(|n| KdbxSecretText::new(n.as_str()));
            for field in &revealed.fields {
                if field.field_key == "vaelguard.secret" {
                    return Err(ClientError::InvalidInput(
                        "KeePass custom field name conflicts with the secret extension",
                    ));
                }
                entry.custom_fields.push(KdbxCustomField {
                    key: field.field_key.clone(),
                    value: KdbxFieldValue::Bytes(KdbxSecretBytes::from_slice(
                        field.value.as_bytes(),
                    )),
                    protected: field.encrypted,
                });
            }
            let tag_rows = local.list_secret_tags(item.id).await?;
            entry.tags = tag_rows
                .iter()
                .map(|t| format!("{}={}", t.tag_key, t.tag_value))
                .collect();
            entry.expires_unix = item.expires_at.map(Timestamp::unix_timestamp);
            for attachment in local.list_secret_attachments(item.id).await? {
                let bytes = local
                    .reveal_secret_attachment(item.id, attachment.attachment_id)
                    .await?;
                entry.attachments.push(KdbxAttachmentData {
                    name: attachment
                        .filename
                        .clone()
                        .unwrap_or_else(|| attachment.name.as_str().to_owned()),
                    bytes: KdbxSecretBytes::from_slice(bytes.expose()),
                });
            }
            let prefix = item.group_id.and_then(|gid| {
                groups
                    .iter()
                    .find(|g| g.id == gid)
                    .map(|g| g.full_prefix.as_str().to_owned())
            });
            let path = match &prefix {
                Some(p) if !p.is_empty() => format!("{p}/{}", item.leaf_key.as_str()),
                _ => item.leaf_key.as_str().to_owned(),
            };
            if !used_paths.insert(path.clone()) {
                return Err(ClientError::InvalidInput(
                    "Duplicate KeePass group/title; rename entries before export",
                ));
            }
            bundle.upsert(&path, entry).map_err(adapter_error)?;
        }
        let bytes = tokio::task::spawn_blocking(move || {
            export_bytes(&bundle, &creds).map_err(adapter_error)
        })
        .await
        .map_err(|_| ClientError::Io("KeePass export task failed"))??;
        write_new_export(destination, &bytes)?;
        self.wipe_transient_secrets();
        Ok(())
    }
}

async fn plan_group(
    backend: &DesktopBackend,
    local: &vaelguard_client::LocalVaultClient,
    group: &KdbxGroup,
    ancestors: &mut Vec<String>,
    out: &mut Vec<PlannedImport>,
) -> Result<(), ClientError> {
    if !group.notes.is_empty() || !group.tags.is_empty() {
        return Err(ClientError::InvalidInput(
            "KeePass group notes and tags are not supported; use native backup",
        ));
    }
    if ancestors.len() > vaelguard_core::MAX_GROUP_DEPTH {
        return Err(ClientError::InvalidInput(
            "KeePass group hierarchy exceeds eight levels",
        ));
    }
    for entry in &group.entries {
        if entry.custom_fields.len() > 64
            || entry.tags.len() > 64
            || entry
                .attachments
                .iter()
                .any(|a| a.bytes.len() > 2 * 1024 * 1024)
        {
            return Err(ClientError::InvalidInput(
                "KeePass entry exceeds vault field, tag, or attachment limits",
            ));
        }
        let expiry = entry
            .expires_unix
            .map(Timestamp::from_unix_timestamp)
            .transpose()
            .map_err(|_| ClientError::InvalidInput("KeePass expiry is out of range"))?;

        let secret_type = entry.secret_type().as_str().to_owned();
        let manifest = local.get_template(&secret_type, 1).await?;
        let mut segments: Vec<String> = ancestors.clone();
        segments.push(entry.title.clone());
        let path = segments.join("/");
        SecretKey::parse(&path).map_err(|_| {
            ClientError::InvalidInput("KeePass entry path is not a valid Mark 2 key")
        })?;

        // Note-shaped entries: body becomes the primary value (login value is required).
        let note_shaped = entry.username.is_empty()
            && entry.password.is_none()
            && entry.url.is_empty()
            && entry.otp.is_none();
        let (value_bytes, notes_text): (SecretBytes, Option<SecretText>) = if note_shaped {
            let body = entry
                .notes
                .as_ref()
                .map_or_else(Vec::new, |n| n.as_str().as_bytes().to_vec());
            (SecretBytes::from_slice(&body), None)
        } else {
            (
                SecretBytes::from_slice(entry.password.as_ref().map_or(&[][..], |p| p.expose())),
                entry.notes.as_ref().map(|n| SecretText::new(n.as_str())),
            )
        };

        let mut fields: Vec<SecretFieldDto> = Vec::new();
        for f in &entry.custom_fields {
            if f.key == "vaelguard.secret" {
                continue;
            }
            let Some(key) = normalize_field_key(&f.key) else {
                return Err(ClientError::InvalidInput(
                    "KeePass custom field key is not a valid Mark 2 field key",
                ));
            };
            if matches!(key.as_str(), "value" | "username" | "url" | "notes") {
                continue;
            }
            let text = f
                .value
                .as_text()
                .ok_or(ClientError::InvalidInput("KeePass field is not UTF-8"))?;
            match manifest.field(&key) {
                Some(def) => {
                    def.validate_value(text)
                        .map_err(|_| ClientError::InvalidInput("KeePass field value is invalid"))?;
                    fields.push(SecretFieldDto {
                        field_id: None,
                        name: key,
                        label: Some(def.label.clone()),
                        type_hint: def.type_hint,
                        encrypted: def.storage == FieldStorage::Sealed,
                        sort_order: def.sort_order,
                        value: Some(WireSecretText::from_str_slice(text)),
                        sealed_value: None,
                        seal_id: None,
                        key_id: None,
                        outer_key_id: None,
                    });
                }
                None => {
                    vaelguard_core::validate_field_value(FieldTypeHint::Text, text, false)
                        .map_err(|_| ClientError::InvalidInput("KeePass field value is invalid"))?;
                    fields.push(SecretFieldDto {
                        field_id: None,
                        name: key,
                        label: None,
                        type_hint: FieldTypeHint::Text,
                        encrypted: f.protected,
                        sort_order: 0,
                        value: Some(WireSecretText::from_str_slice(text)),
                        sealed_value: None,
                        seal_id: None,
                        key_id: None,
                        outer_key_id: None,
                    });
                }
            }
        }

        if let Some(otp) = &entry.otp {
            let (name, hint) = match otp.kind {
                KdbxOtpKind::Totp => ("totp", FieldTypeHint::Totp),
                KdbxOtpKind::Hotp => ("hotp", FieldTypeHint::Hotp),
            };
            if !fields.iter().any(|f| f.name == name) {
                fields.push(SecretFieldDto {
                    field_id: None,
                    name: name.to_owned(),
                    label: None,
                    type_hint: hint,
                    encrypted: true,
                    sort_order: 0,
                    value: Some(WireSecretText::from_str_slice(otp.uri.as_str())),
                    sealed_value: None,
                    seal_id: None,
                    key_id: None,
                    outer_key_id: None,
                });
            }
        }

        let conversion = entry.mark2_tags();
        if !conversion.is_clean() {
            return Err(ClientError::InvalidInput(
                "KeePass tags cannot be represented as strict Mark 2 key=value tags",
            ));
        }
        let tags: Vec<SecretTagDto> = conversion
            .tags
            .into_iter()
            .map(|t| SecretTagDto {
                key: t.key,
                value: t.value,
            })
            .collect();

        let mut attachments: Vec<(String, SecretBytes)> = Vec::new();
        for a in &entry.attachments {
            vaelguard_core::AttachmentKey::parse(&a.name)
                .map_err(|_| ClientError::InvalidInput("KeePass attachment name is invalid"))?;
            attachments.push((a.name.clone(), SecretBytes::from_slice(a.bytes.expose())));
        }

        let _ = backend;
        out.push(PlannedImport {
            dto: CreateSecretDto {
                key: Some(path),
                create_missing_groups: true,
                secret_type,
                template_revision: 1,
                url: if entry.url.is_empty() {
                    None
                } else {
                    Some(entry.url.clone())
                },
                username: if entry.username.is_empty() {
                    None
                } else {
                    Some(entry.username.clone())
                },
                value: Some(WireSecretBytes::new(value_bytes)),
                notes: notes_text.map(WireSecretText::new),
                fields,
                tags,
                expires_at: match expiry {
                    Some(ts) => Some(format_rfc3339_micros(ts)?),
                    None => None,
                },
                ..CreateSecretDto::default()
            },
            attachments,
        });
    }
    for child in &group.groups {
        ancestors.push(child.name.clone());
        Box::pin(plan_group(backend, local, child, ancestors, out)).await?;
        ancestors.pop();
    }
    Ok(())
}

/// Publish with an atomic, no-replace hard link, never a replacing rename.
/// Refuses filesystems without hard-link support rather than weakening this guarantee.
fn write_new_export(destination: &Path, bytes: &[u8]) -> Result<(), ClientError> {
    use std::io::Write as _;
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or(ClientError::InvalidInput(
            "Choose an absolute KeePass destination path",
        ))?;
    super::check_no_symlink_ancestors(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(parent)
            .map_err(|_| ClientError::Io("Cannot inspect export directory"))?;
        if meta.uid() != super::current_uid()? || meta.mode() & 0o022 != 0 {
            return Err(ClientError::InvalidInput(
                "Choose a private, user-owned export directory",
            ));
        }
    }
    let staging = parent.join(format!(".vaelguard-kdbx-{}", uuid::Uuid::now_v7()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options
        .open(&staging)
        .map_err(|_| ClientError::Io("Cannot create export file"))?;
    let result = (|| {
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|_| ClientError::Io("Cannot write KeePass export"))?;
        std::fs::hard_link(&staging, destination)
            .map_err(|_| ClientError::Io("Cannot publish KeePass export: choose a new filename in a directory supporting hard links"))
    })();
    drop(file);
    let _ = std::fs::remove_file(&staging);
    result
}
