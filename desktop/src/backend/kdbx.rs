//! Bounded KeePass transfer through the shared adapter. Credentials never enter view caches.
use std::path::Path;

use vaelguard_client::ClientError;
use vaelguard_core::{
    CustomField, CustomFieldKind, Id, LoginBody, NoteBody, Payload, SecretBody, SecretBytes,
    Timestamp, TotpConfig, VaultSecretKind,
};
use vaelguard_import_kdbx::{
    KdbxAttachment, KdbxBundle, KdbxCredentialsInput, KdbxCustomField, KdbxEntry, KdbxFieldValue,
    KdbxGroup, MAX_KDBX_INPUT_BYTES, export_bytes, import_bytes, server_limits,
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

impl DesktopBackend {
    fn check_kdbx_session(&self) -> Result<(), ClientError> {
        if self.has_active_fips_session() {
            return Err(ClientError::FipsDisallowed(
                "KeePass uses Argon2 and is unavailable in FIPS sessions",
            ));
        }
        // A daemon can hold additional databases outside the selected UI session.
        // Do not infer their policy from the selected database's cached ping.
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

    /// Import into the chosen vault without replacing existing entries.
    /// Validates the complete source before creating groups or entries.
    pub async fn import_kdbx(
        &mut self,
        vault_id: Id,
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
        let mut planned = Vec::new();
        plan_group(bundle.root(), &mut Vec::new(), &mut planned)?;
        let count = planned.len();
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        // Check the destination before making any mutation.
        local.get_vault(vault_id).await?;
        let mut groups = std::collections::BTreeMap::new();
        for (ancestors, entry, payload) in planned {
            let mut folder_id = None;
            for depth in 1..=ancestors.len() {
                let prefix = ancestors[..depth].to_vec();
                if let Some(id) = groups.get(&prefix) {
                    folder_id = Some(*id);
                } else {
                    let group = self
                        .create_group(vault_id, folder_id, ancestors[depth - 1], None, None)
                        .await?;
                    groups.insert(prefix, group.id);
                    folder_id = Some(group.id);
                }
            }
            let path = self
                .derive_unique_path(
                    vault_id,
                    folder_id,
                    if matches!(payload, Payload::Note(_)) {
                        VaultSecretKind::Note
                    } else if matches!(payload, Payload::Secret(_)) {
                        VaultSecretKind::Secret
                    } else {
                        VaultSecretKind::Login
                    },
                    &entry.title,
                )
                .await?;
            let created = self
                .create_secret_payload(
                    vault_id,
                    folder_id,
                    path.as_str(),
                    Some(&entry.title),
                    entry.tags.clone(),
                    None,
                    entry
                        .expires_unix
                        .map(Timestamp::from_unix_timestamp)
                        .transpose()
                        .map_err(|_| ClientError::InvalidInput("KeePass expiry is out of range"))?,
                    payload,
                    None,
                    None,
                )
                .await?;
            let local = self.local.as_ref().ok_or(ClientError::Locked)?;
            for attachment in &entry.attachments {
                local
                    .put_secret_attachment(
                        vault_id,
                        created.id,
                        &attachment.name,
                        "application/octet-stream",
                        &SecretBytes::from_slice(attachment.bytes.expose()),
                    )
                    .await?;
            }
        }
        self.wipe_transient_secrets();
        self.refresh_active().await?;
        Ok(count)
    }

    /// Export all entries, not merely the filtered list. Unsupported kinds fail before writing.
    pub async fn export_kdbx(
        &mut self,
        vault_id: Id,
        destination: &Path,
        password: SecretBytes,
        keyfile: Option<&Path>,
    ) -> Result<(), ClientError> {
        self.check_kdbx_session()?;
        let creds = credentials(&password, keyfile)?;
        drop(password);
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let items = local.list_secrets(vault_id, None, false, None).await?;
        if items.iter().any(|item| item.disabled) {
            return Err(ClientError::InvalidInput(
                "KeePass export cannot preserve disabled status; use native backup",
            ));
        }
        if items
            .iter()
            .any(|item| item.summary.as_ref().is_some_and(|s| !s.is_empty()))
        {
            return Err(ClientError::InvalidInput(
                "KeePass export cannot preserve entry summaries; use native backup",
            ));
        }
        if items.iter().any(|item| {
            !matches!(
                item.secret_kind,
                VaultSecretKind::Login | VaultSecretKind::Note | VaultSecretKind::Secret
            )
        }) {
            return Err(ClientError::InvalidInput(
                "KeePass export supports secrets, logins, and notes; use native backup for keys, certificates, or passkeys",
            ));
        }
        let vault = local.get_vault(vault_id).await?;
        let folders = local.list_folders(vault_id, false).await?;
        let mut bundle = KdbxBundle::new(vault.name);
        let mut used_paths = std::collections::BTreeSet::new();
        for item in items {
            let payload = local.reveal_secret_payload(vault_id, item.id, None).await?;
            let mut entry = export_entry(&payload, item.title.as_deref().unwrap_or(&item.path))?;
            entry.id = *item.id.as_bytes();
            entry.tags = item.tags;
            entry.expires_unix = item
                .expires_at
                .as_deref()
                .map(vaelguard_core::parse_rfc3339_micros)
                .transpose()?
                .map(|t| t.unix_timestamp());
            for attachment in local.list_secret_attachments(vault_id, item.id).await? {
                let (meta, bytes) = local.get_secret_attachment(vault_id, attachment.id).await?;
                entry.attachments.push(KdbxAttachment {
                    name: meta.filename.as_str().to_owned(),
                    bytes: vaelguard_import_kdbx::SecretBytes::from_slice(bytes.expose()),
                });
            }
            let mut segments = vec![encode_segment(&entry.title)];
            let mut folder = item.folder_id;
            while let Some(id) = folder {
                if segments.len() > vaelguard_core::MAX_FOLDER_DEPTH {
                    return Err(ClientError::InvalidInput(
                        "Vault folder hierarchy exceeds KeePass transfer limits",
                    ));
                }
                let parent = folders
                    .iter()
                    .find(|f| f.id == id)
                    .ok_or(ClientError::NotFound)?;
                segments.push(encode_segment(parent.name.as_deref().unwrap_or("Group")));
                folder = parent.parent_id;
            }
            segments.reverse();
            let path = segments.join("/");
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

type PlannedEntry<'a> = (Vec<&'a str>, &'a KdbxEntry, Payload);

fn plan_group<'a>(
    group: &'a KdbxGroup,
    ancestors: &mut Vec<&'a str>,
    out: &mut Vec<PlannedEntry<'a>>,
) -> Result<(), ClientError> {
    if !group.notes.is_empty() || !group.tags.is_empty() {
        return Err(ClientError::InvalidInput(
            "KeePass group notes and tags are not supported; use native backup",
        ));
    }
    if ancestors.len() > vaelguard_core::MAX_FOLDER_DEPTH {
        return Err(ClientError::InvalidInput(
            "KeePass group hierarchy exceeds eight levels",
        ));
    }
    for entry in &group.entries {
        if entry.custom_fields.len() > 32
            || entry.tags.len() > 32
            || entry
                .attachments
                .iter()
                .any(|a| a.bytes.len() > 2 * 1024 * 1024)
        {
            return Err(ClientError::InvalidInput(
                "KeePass entry exceeds vault field, tag, or attachment limits",
            ));
        }
        entry
            .expires_unix
            .map(Timestamp::from_unix_timestamp)
            .transpose()
            .map_err(|_| ClientError::InvalidInput("KeePass expiry is out of range"))?;
        let custom_fields: Vec<_> = entry
            .custom_fields
            .iter()
            .filter(|f| f.key != "vaelguard.secret")
            .map(|f| CustomField {
                name: f.key.clone(),
                kind: CustomFieldKind::Hidden,
                value: SecretBytes::from_slice(f.value.as_bytes()),
            })
            .collect();
        if entry
            .otp
            .as_ref()
            .is_some_and(|otp| !otp.account.is_empty() || otp.issuer.is_some())
        {
            return Err(ClientError::InvalidInput(
                "KeePass OTP account and issuer cannot yet be preserved; import without OTP or use native backup",
            ));
        }
        let payload = if let Some(value) = entry
            .custom_fields
            .iter()
            .find(|f| f.key == "vaelguard.secret")
        {
            if entry.custom_fields.len() != 1
                || entry.otp.is_some()
                || entry.password.is_some()
                || !entry.username.is_empty()
                || !entry.url.is_empty()
                || entry.notes.as_ref().is_some_and(|n| !n.is_empty())
            {
                return Err(ClientError::InvalidInput(
                    "Unsupported KeePass secret extension fields",
                ));
            }
            Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(
                value.value.as_bytes(),
            )))
        } else if entry.username.is_empty()
            && entry.password.is_none()
            && entry.url.is_empty()
            && entry.otp.is_none()
        {
            Payload::Note(NoteBody {
                body: SecretBytes::from_slice(
                    entry.notes.as_ref().map_or(b"", |n| n.as_str().as_bytes()),
                ),
                tags: Vec::new(),
                custom_fields,
            })
        } else {
            let totp = entry
                .otp
                .as_ref()
                .map(|otp| {
                    let parsed =
                        vaelguard_seal::OtpAuthUri::parse_with_fips(otp.uri.as_str(), false)?;
                    if parsed.kind != vaelguard_seal::OtpKind::Totp {
                        return Err(vaelguard_seal::SealError::InvalidInput);
                    }
                    Ok(TotpConfig {
                        secret: parsed.secret,
                        alg: parsed.alg.into(),
                        digits: parsed.digits,
                        period_secs: parsed.period_secs.unwrap_or(30),
                    })
                })
                .transpose()?;
            Payload::Login(LoginBody {
                username: SecretBytes::from_slice(entry.username.as_bytes()),
                password: SecretBytes::from_slice(
                    entry.password.as_ref().map_or(b"", |p| p.expose()),
                ),
                urls: if entry.url.is_empty() {
                    Vec::new()
                } else {
                    vec![vaelguard_core::SecretText::new(&entry.url)]
                },
                notes: SecretBytes::from_slice(
                    entry.notes.as_ref().map_or(b"", |n| n.as_str().as_bytes()),
                ),
                recovery_codes: Vec::new(),
                custom_fields,
                totp,
            })
        };
        out.push((ancestors.clone(), entry, payload));
    }
    for child in &group.groups {
        ancestors.push(&child.name);
        plan_group(child, ancestors, out)?;
        ancestors.pop();
    }
    Ok(())
}

// Encode metadata segments rather than passing vault paths to the adapter's replacing upsert.
// Every byte is escaped: this is an encoder, not another untrusted-byte parser.
fn encode_segment(name: &str) -> String {
    use std::fmt::Write as _;
    let mut result = String::with_capacity(name.len() * 3);
    for byte in name.bytes() {
        let _ = write!(result, "%{byte:02X}");
    }
    result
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

fn export_entry(payload: &Payload, title: &str) -> Result<KdbxEntry, ClientError> {
    let mut entry = KdbxEntry::new(title);
    let fields = match payload {
        Payload::Secret(SecretBody::Opaque(bytes)) => {
            entry.custom_fields.push(KdbxCustomField {
                key: "vaelguard.secret".to_owned(),
                value: KdbxFieldValue::Bytes(vaelguard_import_kdbx::SecretBytes::from_slice(
                    bytes.expose(),
                )),
            });
            return Ok(entry);
        }
        Payload::Login(login) => {
            if login.urls.len() > 1 || login.totp.is_some() || !login.recovery_codes.is_empty() {
                return Err(ClientError::InvalidInput(
                    "KeePass export cannot yet preserve multiple URLs, OTP, or recovery codes; use native backup",
                ));
            }
            entry.username = std::str::from_utf8(login.username.expose())
                .map_err(|_| ClientError::InvalidInput("KeePass requires a UTF-8 username"))?
                .to_owned();
            entry.password = Some(vaelguard_import_kdbx::SecretBytes::from_slice(
                login.password.expose(),
            ));
            entry.url = login
                .urls
                .first()
                .map_or_else(String::new, |u| u.as_str().to_owned());
            entry.notes = Some(vaelguard_import_kdbx::SecretText::new(
                std::str::from_utf8(login.notes.expose())
                    .map_err(|_| ClientError::InvalidInput("KeePass requires UTF-8 notes"))?,
            ));
            &login.custom_fields
        }
        Payload::Note(note) => {
            if !note.tags.is_empty() {
                return Err(ClientError::InvalidInput(
                    "KeePass export cannot preserve encrypted note tags; use native backup",
                ));
            }
            entry.notes = Some(vaelguard_import_kdbx::SecretText::new(
                std::str::from_utf8(note.body.expose())
                    .map_err(|_| ClientError::InvalidInput("KeePass requires UTF-8 notes"))?,
            ));
            &note.custom_fields
        }
        _ => {
            return Err(ClientError::InvalidInput(
                "KeePass cannot preserve this payload; use native backup",
            ));
        }
    };
    for field in fields {
        if field.name == "vaelguard.secret" {
            return Err(ClientError::InvalidInput(
                "KeePass custom field name conflicts with the secret extension",
            ));
        }
        entry.custom_fields.push(KdbxCustomField {
            key: field.name.clone(),
            value: KdbxFieldValue::Bytes(vaelguard_import_kdbx::SecretBytes::from_slice(
                field.value.expose(),
            )),
        });
    }
    Ok(entry)
}
