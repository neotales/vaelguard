//! Secret CRUD, reveal, unified fields, tags, attachments, versions,
//! TOTP/HOTP, passkeys, SSH-secret support, and `vg://` resolution.
//!
//! Sealing follows the server conventions exactly: `VGPM2` bodies
//! (`Value`/`Notes`/`Field`) under `ContextAad::secret_{value,notes,field}`,
//! raw attachment envelopes under `secret_attachment`, fresh `seal_id` per
//! cell, and history snapshots written by the store in the same transaction.

use std::collections::HashSet;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use sha2::{Digest, Sha256};
use vaelguard_core::api::{CreateSecretDto, SecretFieldDto, SecretFieldUpdateDto, UpdateSecretDto};
use vaelguard_core::{
    ActorKind, AttachmentKey, CanonicalSelector, CreateSecretRequest, FieldKey, FieldStorage,
    FieldTypeHint, Id, MAX_AGGREGATE_FIELDS_BYTES, MAX_FIELDS_PER_SECRET, MAX_PAYLOAD_BYTES,
    MAX_TAGS_PER_SECRET, MAX_USERNAME_BYTES, PatchField, ROOT_UUID, SecretAddressWrite,
    SecretBytes, SecretKey, SecretText, StatefulFieldAdvanceRequest, TemplateFieldTarget,
    TemplateState, Timestamp, UpdateSecretRequest, VaultAttachment, VaultAttachmentBlob,
    VaultAttachmentMeta, VaultSecret, VaultSecretField, VaultSecretTag, VaultSecretVersion,
    VaultSecretVersionMeta, VaultStore, VgAuthority, VgUri, parse_rfc3339_micros, resolve_selector,
    slot_for_optional, validate_field_value, validate_icon_id, validate_plaintext_url,
    validate_uuid_v7,
};
use vaelguard_seal::{OtpAlgorithm, OtpAuthUri, OtpKind, SshSignatureOutput};
use zeroize::Zeroizing;

use super::lifecycle::validate_field_text_fips;
use super::{LocalVaultClient, now_micros};
use crate::error::ClientError;

/// One decrypted/plaintext custom field of a revealed secret (sanitized `Debug`).
#[derive(Clone, PartialEq, Eq)]
pub struct RevealedLocalField {
    /// Immutable field identifier.
    pub field_id: Id,
    /// Immutable field key.
    pub field_key: String,
    /// Optional display label.
    pub label: Option<String>,
    /// Value type hint.
    pub type_hint: FieldTypeHint,
    /// Whether the field is stored sealed.
    pub encrypted: bool,
    /// Decrypted (or plaintext) field value.
    pub value: SecretText,
}

impl fmt::Debug for RevealedLocalField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealedLocalField")
            .field("field_id", &self.field_id)
            .field("field_key", &self.field_key)
            .field("label", &self.label)
            .field("type_hint", &self.type_hint)
            .field("encrypted", &self.encrypted)
            .field("value", &"[redacted]")
            .finish()
    }
}

/// Fully revealed secret: primary value, notes, and all custom fields in
/// zeroizing buffers (sanitized `Debug`).
pub struct RevealedLocalSecret {
    /// Secret identifier.
    pub secret_id: Id,
    /// Revealed snapshot `row_version`.
    pub row_version: u64,
    /// Primary plaintext value.
    pub value: SecretBytes,
    /// Plaintext notes, when present.
    pub notes: Option<SecretText>,
    /// Decrypted/plaintext custom fields.
    pub fields: Vec<RevealedLocalField>,
}

impl fmt::Debug for RevealedLocalSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealedLocalSecret")
            .field("secret_id", &self.secret_id)
            .field("row_version", &self.row_version)
            .field("value", &"[redacted]")
            .field("has_notes", &self.notes.is_some())
            .field("field_count", &self.fields.len())
            .finish()
    }
}

/// Public SSH identity derived from an `ssh`-typed secret without decrypting
/// any private key material (plaintext `public_key` field only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSshIdentity {
    /// Owning secret identifier.
    pub secret_id: Id,
    /// Canonical secret key string was not needed by agents beyond the id + title.
    pub key: SecretKey,
    /// Item title (leaf segment).
    pub title: String,
    /// Full `authorized_keys` public key line.
    pub public_key_line: String,
    /// Decoded SSH wire public blob.
    pub wire_public_blob: Vec<u8>,
    /// SSH algorithm name (first token of the public line).
    pub algorithm: String,
    /// Public-key comment (remaining tokens), possibly empty.
    pub comment: String,
}

/// Non-versioned metadata patch for [`LocalVaultClient::update_secret_metadata`].
#[derive(Debug, Clone, Default)]
pub struct LocalSecretMetadataPatch {
    /// Replacement addressing (`None` keeps the current group/leaf).
    pub address: Option<SecretAddressWrite>,
    /// Replacement URL patch.
    pub url: PatchField<String>,
    /// Replacement username patch.
    pub username: PatchField<String>,
    /// Replacement icon patch.
    pub icon_id: PatchField<String>,
    /// Replacement sort order.
    pub sort_order: Option<i64>,
    /// Replacement disabled flag.
    pub disabled: Option<bool>,
    /// Replacement expiry patch.
    pub expires_at: PatchField<Timestamp>,
}

fn invalid(msg: &'static str) -> ClientError {
    ClientError::InvalidInput(msg)
}

fn validate_username(username: Option<&str>) -> Result<Option<String>, ClientError> {
    match username {
        None => Ok(None),
        Some(u) => {
            if u.len() > MAX_USERNAME_BYTES || u.chars().any(char::is_control) {
                return Err(invalid("invalid username"));
            }
            Ok(Some(u.to_owned()))
        }
    }
}

fn validate_icon(icon_id: Option<&str>) -> Result<Option<String>, ClientError> {
    match icon_id {
        None => Ok(None),
        Some(i) => {
            validate_icon_id(i).map_err(|_| invalid("invalid icon id"))?;
            Ok(Some(i.to_owned()))
        }
    }
}

fn parse_expires(expires_at: Option<&str>) -> Result<Option<Timestamp>, ClientError> {
    match expires_at {
        None => Ok(None),
        Some(raw) => parse_rfc3339_micros(raw)
            .map(Some)
            .map_err(|_| invalid("invalid expires_at")),
    }
}

fn validate_url(
    url: Option<&str>,
) -> Result<(Option<String>, Option<vaelguard_core::UrlOrigin>), ClientError> {
    match url {
        None => Ok((None, None)),
        Some(u) => {
            let origin = validate_plaintext_url(u).map_err(|_| invalid("invalid url"))?;
            Ok((Some(u.to_owned()), origin))
        }
    }
}

fn validate_field_text(
    def: Option<&vaelguard_core::TemplateFieldDef>,
    hint: FieldTypeHint,
    text: &str,
) -> Result<(), ClientError> {
    if text.len() > hint.max_value_bytes() {
        return Err(invalid("invalid field value"));
    }
    let result = match def {
        Some(def) => def.validate_value(text),
        None => validate_field_value(hint, text, false),
    };
    result.map_err(|_| invalid("invalid field value"))
}

fn check_primary_value(
    template: &vaelguard_core::SecretTemplateManifest,
    plain: &[u8],
) -> Result<(), ClientError> {
    let Some(def) = template
        .fields
        .iter()
        .find(|f| f.target == TemplateFieldTarget::Value)
    else {
        return Ok(());
    };
    if def.required && plain.is_empty() {
        return Err(invalid("primary value is required"));
    }
    let text_only = matches!(
        def.type_hint,
        FieldTypeHint::Number
            | FieldTypeHint::Date
            | FieldTypeHint::Email
            | FieldTypeHint::Url
            | FieldTypeHint::Totp
            | FieldTypeHint::Hotp
            | FieldTypeHint::SshPublicKey
    );
    match std::str::from_utf8(plain) {
        Ok(text) => {
            if text_only {
                def.validate_value(text)
                    .map_err(|_| invalid("invalid field value"))?;
            }
            Ok(())
        }
        Err(_) => {
            if text_only {
                Err(invalid("invalid field value"))
            } else {
                Ok(())
            }
        }
    }
}

fn check_primary_value_fips(
    template: &vaelguard_core::SecretTemplateManifest,
    plain: &[u8],
) -> Result<(), ClientError> {
    let Some(def) = template
        .fields
        .iter()
        .find(|f| f.target == TemplateFieldTarget::Value)
    else {
        return Ok(());
    };
    if matches!(
        def.type_hint,
        FieldTypeHint::Totp | FieldTypeHint::Hotp | FieldTypeHint::Passkey
    ) && let Ok(text) = std::str::from_utf8(plain)
    {
        validate_field_text_fips(def.type_hint, text)?;
    }
    Ok(())
}

fn check_field_counts(rows: &[VaultSecretField]) -> Result<(), ClientError> {
    if rows.len() > MAX_FIELDS_PER_SECRET {
        return Err(invalid("too many custom fields"));
    }
    let mut seen: HashSet<&str> = HashSet::new();
    for row in rows {
        if !seen.insert(row.field_key.as_str()) {
            return Err(ClientError::Conflict);
        }
    }
    Ok(())
}

fn check_aggregate(total: usize) -> Result<(), ClientError> {
    if total > MAX_AGGREGATE_FIELDS_BYTES {
        return Err(invalid("aggregate field bytes exceeded"));
    }
    Ok(())
}

fn check_required_custom_fields(
    template: &vaelguard_core::SecretTemplateManifest,
    rows: &[VaultSecretField],
) -> Result<(), ClientError> {
    for def in &template.fields {
        if def.required
            && def.target == TemplateFieldTarget::Custom
            && !rows.iter().any(|r| r.field_key == def.field_key)
        {
            return Err(invalid("required custom field missing"));
        }
    }
    Ok(())
}

fn store_tags_for(
    vault_id: Id,
    secret_id: Id,
    tags: &[(String, String)],
) -> Result<Vec<VaultSecretTag>, ClientError> {
    if tags.len() > MAX_TAGS_PER_SECRET {
        return Err(invalid("too many tags"));
    }
    let mut out: Vec<VaultSecretTag> = Vec::with_capacity(tags.len());
    for (k, v) in tags {
        let parsed = VaultSecretTag::new(vault_id, secret_id, k.clone(), v.clone())
            .map_err(|_| invalid("invalid tag"))?;
        if !out.contains(&parsed) {
            out.push(parsed);
        }
    }
    Ok(out)
}

fn is_expired(secret: &VaultSecret, now: Timestamp) -> bool {
    secret.expires_at.is_some_and(|exp| exp <= now)
}

impl LocalVaultClient {
    async fn build_field_row(
        &self,
        secret_id: Id,
        template: &vaelguard_core::SecretTemplateManifest,
        dto: &SecretFieldDto,
        existing_by_key: Option<&VaultSecretField>,
    ) -> Result<(VaultSecretField, usize), ClientError> {
        let key_str = dto.name.as_str();
        let field_key = FieldKey::parse(key_str).map_err(|_| invalid("invalid field key"))?;
        if matches!(key_str, "value" | "username" | "url" | "notes") {
            return Err(invalid("reserved field key"));
        }
        if template.aliases.iter().any(|a| a.alias.as_str() == key_str) {
            return Err(invalid("field key collides with template alias"));
        }
        let def = template.field(key_str);
        if let Some(def) = def
            && def.target != TemplateFieldTarget::Custom
        {
            return Err(invalid("field key collides with template target"));
        }
        if let Some(def) = def {
            if dto.type_hint != def.type_hint {
                return Err(invalid("field type_hint mismatch"));
            }
            if dto.encrypted != (def.storage == FieldStorage::Sealed) {
                return Err(invalid("field storage mismatch"));
            }
        }
        if dto.type_hint.must_be_sealed() && !dto.encrypted {
            return Err(invalid("field type must be sealed"));
        }
        if let Some(existing) = existing_by_key
            && existing.storage == FieldStorage::Sealed
            && !dto.encrypted
        {
            return Err(invalid("cannot downgrade sealed field to plain"));
        }
        if dto
            .label
            .as_ref()
            .is_some_and(|l| l.len() > 1024 || l.chars().any(char::is_control))
        {
            return Err(invalid("invalid field label"));
        }
        if dto.sealed_value.is_some() {
            return Err(invalid("pre-sealed field values are not accepted locally"));
        }
        let field_id = dto
            .field_id
            .or_else(|| existing_by_key.map(|f| f.field_id))
            .unwrap_or_else(Id::now_v7);
        if !validate_uuid_v7(field_id) {
            return Err(invalid("invalid field id"));
        }
        let value = dto
            .value
            .as_ref()
            .ok_or(ClientError::InvalidInput("field value required"))?;
        let text = value.as_secret().as_str();
        validate_field_text(def, dto.type_hint, text)?;
        if self.fips_mode {
            validate_field_text_fips(dto.type_hint, text)?;
        }
        let plain_len = text.len();
        if dto.encrypted {
            let (key_id, epoch, dek) = self.current_dek().await?;
            let seal_id = Id::now_v7();
            let cipher =
                self.seal_field(&dek, key_id, epoch, secret_id, field_id, seal_id, text)?;
            Ok((
                VaultSecretField::sealed(
                    self.vault_id,
                    secret_id,
                    field_id,
                    field_key,
                    dto.label.clone(),
                    dto.type_hint,
                    dto.sort_order,
                    cipher,
                    seal_id,
                    key_id,
                    None,
                ),
                plain_len,
            ))
        } else {
            Ok((
                VaultSecretField::plain(
                    self.vault_id,
                    secret_id,
                    field_id,
                    field_key,
                    dto.label.clone(),
                    dto.type_hint,
                    dto.sort_order,
                    text.to_owned(),
                ),
                plain_len,
            ))
        }
    }

    /// Derive (and parity-check) the SSH `public_key` plain field for a new
    /// or updated `ssh` secret. Returns the field row to append when the
    /// caller did not supply a matching `public_key` field.
    #[allow(
        clippy::too_many_arguments,
        clippy::unused_async,
        clippy::unused_async_trait_impl
    )]
    async fn ssh_public_key_row(
        &self,
        secret_id: Id,
        template: &vaelguard_core::SecretTemplateManifest,
        private_pem: &[u8],
        passphrase: Option<&[u8]>,
        supplied_line: Option<&str>,
        existing_public: Option<String>,
    ) -> Result<Option<VaultSecretField>, ClientError> {
        let line = vaelguard_seal::derive_openssh_public_key_line(
            private_pem,
            passphrase,
            None,
            self.fips_mode,
        )?;
        let wire = {
            let token = line
                .split(' ')
                .filter(|p| !p.is_empty())
                .nth(1)
                .ok_or(ClientError::InvalidInput("invalid ssh public key"))?;
            B64.decode(token)
                .map_err(|_| ClientError::InvalidInput("invalid ssh public key"))?
        };
        let supplied = supplied_line.or(existing_public.as_deref());
        if let Some(supplied_line) = supplied {
            let matches =
                vaelguard_seal::openssh_public_key_matches(supplied_line, &wire).unwrap_or(false);
            if !matches {
                return Err(invalid("ssh public_key mismatch"));
            }
            return Ok(None);
        }
        // Materialize the derived plain field (ssh-agent reads it w/o decrypting).
        let _ = wire;
        let (label, sort_order) = match template.field("public_key") {
            Some(def) => (Some(def.label.clone()), def.sort_order),
            None => (Some("Public Key".to_owned()), 0),
        };
        let key = FieldKey::parse("public_key").map_err(|_| invalid("invalid field key"))?;
        let _ = wire;
        Ok(Some(VaultSecretField::plain(
            self.vault_id,
            secret_id,
            Id::now_v7(),
            key,
            label,
            FieldTypeHint::SshPublicKey,
            sort_order,
            line,
        )))
    }

    /// Create a secret (KV item) from a [`CreateSecretDto`], sealing value,
    /// notes, and encrypted fields in the same store transaction as the
    /// initial history snapshot, fields, and tags.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, retired/unknown template, invalid
    /// address/field/tag input, SSH public-key mismatch, or DB failure.
    #[allow(clippy::too_many_lines)]
    pub async fn create_secret(&self, dto: CreateSecretDto) -> Result<VaultSecret, ClientError> {
        let _ = self.require_mk()?;
        if dto.value_cipher.is_some()
            || dto.value_seal_id.is_some()
            || dto.value_key_id.is_some()
            || dto.notes_cipher.is_some()
            || dto.notes_seal_id.is_some()
            || dto.notes_key_id.is_some()
        {
            return Err(invalid("pre-sealed secret cells are not accepted locally"));
        }
        let address = dto.address()?;
        let now = now_micros()?;
        let secret_id = dto.id.unwrap_or_else(Id::now_v7);
        if !validate_uuid_v7(secret_id) || secret_id == ROOT_UUID {
            return Err(invalid("invalid secret id"));
        }
        let template = self
            .template_for(&dto.secret_type, dto.template_revision)
            .await?;
        if template.state != TemplateState::Published {
            return Err(ClientError::Conflict);
        }
        // Destination group resolution for header agreement (store re-checks).
        let dest_group_id = match &address {
            SecretAddressWrite::ByGroup { group_id, .. } => *group_id,
            SecretAddressWrite::ByKey { key, .. } => {
                let prefixes = self.group_prefix_map().await?;
                key.group_prefix().and_then(|prefix| {
                    prefixes
                        .iter()
                        .find(|(_, p)| *p == prefix.as_str())
                        .map(|(id, _)| *id)
                })
            }
        };
        if let SecretAddressWrite::ByGroup {
            group_id: Some(gid),
            ..
        } = &address
        {
            let _ = self
                .store
                .get_group(self.scope_id, self.vault_id, *gid)
                .await?;
        }
        let (url, url_origin) = validate_url(dto.url.as_deref())?;
        let username = validate_username(dto.username.as_deref())?;
        let icon_id = validate_icon(dto.icon_id.as_deref())?;
        let expires_at = parse_expires(dto.expires_at.as_deref())?;
        let tag_pairs: Vec<(String, String)> = dto
            .tags
            .iter()
            .map(|t| (t.key.clone(), t.value.clone()))
            .collect();
        let tags = store_tags_for(self.vault_id, secret_id, &tag_pairs)?;

        let (key_id, epoch, dek) = self.current_dek().await?;
        let plain: &[u8] = dto
            .value
            .as_ref()
            .map_or(&[][..], |v| v.as_secret().expose());
        if plain.len() > MAX_PAYLOAD_BYTES {
            return Err(invalid("primary value too large"));
        }
        check_primary_value(&template, plain)?;
        if self.fips_mode {
            check_primary_value_fips(&template, plain)?;
        }
        let value_seal_id = Id::now_v7();
        let value_cipher = self.seal_value(&dek, key_id, epoch, secret_id, value_seal_id, plain)?;

        let (notes_cipher, notes_seal_id, notes_key_id) = match &dto.notes {
            None => (None, None, None),
            Some(notes) => {
                let text = notes.as_secret().as_str();
                if text.len() > MAX_PAYLOAD_BYTES {
                    return Err(invalid("notes too large"));
                }
                let seal_id = Id::now_v7();
                let cipher = self.seal_notes(&dek, key_id, epoch, secret_id, seal_id, text)?;
                (Some(cipher), Some(seal_id), Some(key_id))
            }
        };

        let mut field_rows: Vec<VaultSecretField> = Vec::with_capacity(dto.fields.len() + 1);
        let mut aggregate: usize = 0;
        for fdto in &dto.fields {
            let (row, plain_len) = self
                .build_field_row(secret_id, &template, fdto, None)
                .await?;
            aggregate += plain_len;
            field_rows.push(row);
        }

        if dto.secret_type == "ssh" {
            let passphrase = dto
                .fields
                .iter()
                .find(|f| f.name == "passphrase")
                .and_then(|f| f.value.as_ref())
                .map(|v| v.as_secret().as_str().to_owned());
            let supplied = dto
                .fields
                .iter()
                .find(|f| f.name == "public_key")
                .and_then(|f| f.value.as_ref())
                .map(|v| v.as_secret().as_str().to_owned());
            let derived = self
                .ssh_public_key_row(
                    secret_id,
                    &template,
                    plain,
                    passphrase
                        .as_deref()
                        .filter(|p| !p.is_empty())
                        .map(str::as_bytes),
                    supplied.as_deref(),
                    None,
                )
                .await?;
            if let Some(row) = derived {
                aggregate += row.plain_value.as_deref().map_or(0, str::len);
                field_rows.push(row);
            }
        }

        check_field_counts(&field_rows)?;
        check_aggregate(aggregate)?;
        check_required_custom_fields(&template, &field_rows)?;

        let secret = VaultSecret {
            id: secret_id,
            vault_id: self.vault_id,
            group_id: dest_group_id,
            group_slot: slot_for_optional(dest_group_id),
            leaf_key: address.leaf_key().clone(),
            secret_type: dto.secret_type.clone(),
            template_revision: dto.template_revision,
            url,
            url_origin,
            username,
            sort_order: dto.sort_order,
            icon_id,
            row_version: 1,
            created_at: now,
            updated_at: now,
            deleted_at: None,
            expires_at,
            disabled: dto.disabled,
            created_by_kind: ActorKind::User,
            created_by_id: Some(self.scope_id),
            updated_by_kind: ActorKind::User,
            updated_by_id: Some(self.scope_id),
            value_cipher,
            value_seal_id,
            value_key_id: key_id,
            value_outer_key_id: None,
            notes_cipher,
            notes_seal_id,
            notes_key_id,
            notes_outer_key_id: None,
        };
        secret.validate()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "secret.create",
            Some("secret"),
            Some(secret_id),
            now,
        );
        self.store
            .create_secret(CreateSecretRequest {
                scope_id: self.scope_id,
                secret: secret.clone(),
                address,
                fields: field_rows,
                tags,
                audit: Some(audit),
            })
            .await?;
        Ok(secret)
    }

    /// Update a secret from an [`UpdateSecretDto`] (CAS on its
    /// `expected_row_version`), writing a new history snapshot.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, trashed secret, stale version, invalid
    /// input, SSH parity failure, or DB failure.
    #[allow(clippy::too_many_lines, clippy::single_match_else)]
    pub async fn update_secret(
        &self,
        secret_id: Id,
        dto: UpdateSecretDto,
    ) -> Result<VaultSecret, ClientError> {
        let _ = self.require_mk()?;
        if dto.value_cipher.is_some()
            || dto.value_seal_id.is_some()
            || dto.value_key_id.is_some()
            || dto.notes_cipher.is_some()
            || dto.notes_seal_id.is_some()
            || dto.notes_key_id.is_some()
        {
            return Err(invalid("pre-sealed secret cells are not accepted locally"));
        }
        let existing = self.get_secret(secret_id).await?;
        if existing.deleted_at.is_some() {
            return Err(ClientError::Conflict);
        }
        let expected = dto.expected_row_version;
        let now = now_micros()?;
        let address = dto.address()?;
        let new_type = dto
            .secret_type
            .clone()
            .unwrap_or_else(|| existing.secret_type.clone());
        let new_revision = dto.template_revision.unwrap_or(existing.template_revision);
        let template_changed =
            new_type != existing.secret_type || new_revision != existing.template_revision;
        let template = self.template_for(&new_type, new_revision).await?;
        if template_changed && template.state != TemplateState::Published {
            return Err(ClientError::Conflict);
        }

        let mut updated = existing.clone();
        if let Some(addr) = &address {
            match addr {
                SecretAddressWrite::ByGroup { group_id, leaf_key } => {
                    updated.group_id = *group_id;
                    updated.group_slot = slot_for_optional(*group_id);
                    updated.leaf_key = leaf_key.clone();
                }
                SecretAddressWrite::ByKey { key, .. } => {
                    updated.leaf_key = key.leaf_key().clone();
                }
            }
        }
        updated.secret_type = new_type.clone();
        updated.template_revision = new_revision;

        match &dto.url {
            PatchField::Unchanged => {}
            PatchField::Clear => {
                updated.url = None;
                updated.url_origin = None;
            }
            PatchField::Set(u) => {
                let (url, origin) = validate_url(Some(u.as_str()))?;
                updated.url = url;
                updated.url_origin = origin;
            }
        }
        match &dto.username {
            PatchField::Unchanged => {}
            PatchField::Clear => updated.username = None,
            PatchField::Set(u) => updated.username = validate_username(Some(u.as_str()))?,
        }
        match &dto.icon_id {
            PatchField::Unchanged => {}
            PatchField::Clear => updated.icon_id = None,
            PatchField::Set(i) => updated.icon_id = validate_icon(Some(i.as_str()))?,
        }
        match &dto.expires_at {
            PatchField::Unchanged => {}
            PatchField::Clear => updated.expires_at = None,
            PatchField::Set(e) => updated.expires_at = parse_expires(Some(e.as_str()))?,
        }
        if let Some(sort_order) = dto.sort_order {
            updated.sort_order = sort_order;
        }
        if let Some(disabled) = dto.disabled {
            updated.disabled = disabled;
        }

        let (key_id, epoch, dek) = self.current_dek().await?;
        let mut effective_value_plain: Option<Zeroizing<Vec<u8>>> = None;
        if let Some(value) = dto.value.as_ref() {
            let plain = value.as_secret().expose();
            if plain.len() > MAX_PAYLOAD_BYTES {
                return Err(invalid("primary value too large"));
            }
            check_primary_value(&template, plain)?;
            if self.fips_mode {
                check_primary_value_fips(&template, plain)?;
            }
            let seal_id = Id::now_v7();
            let cipher = self.seal_value(&dek, key_id, epoch, secret_id, seal_id, plain)?;
            updated.value_cipher = cipher;
            updated.value_seal_id = seal_id;
            updated.value_key_id = key_id;
            updated.value_outer_key_id = None;
            effective_value_plain = Some(Zeroizing::new(plain.to_vec()));
        }
        match &dto.notes {
            PatchField::Unchanged => {}
            PatchField::Clear => {
                updated.notes_cipher = None;
                updated.notes_seal_id = None;
                updated.notes_key_id = None;
                updated.notes_outer_key_id = None;
            }
            PatchField::Set(notes) => {
                let text = notes.as_secret().as_str();
                if text.len() > MAX_PAYLOAD_BYTES {
                    return Err(invalid("notes too large"));
                }
                let seal_id = Id::now_v7();
                let cipher = self.seal_notes(&dek, key_id, epoch, secret_id, seal_id, text)?;
                updated.notes_cipher = Some(cipher);
                updated.notes_seal_id = Some(seal_id);
                updated.notes_key_id = Some(key_id);
                updated.notes_outer_key_id = None;
            }
        }

        let existing_fields = self.list_secret_fields(secret_id).await?;
        let fields_req: Option<Vec<VaultSecretField>> = match &dto.fields {
            None => None,
            Some(field_updates) => {
                let mut rows: Vec<VaultSecretField> = Vec::new();
                let mut aggregate = 0usize;
                for upd in field_updates {
                    match upd {
                        SecretFieldUpdateDto::Keep { field_key } => {
                            if let Some(row) = existing_fields
                                .iter()
                                .find(|f| f.field_key.as_str() == field_key.as_str())
                            {
                                aggregate += row
                                    .plain_value
                                    .as_deref()
                                    .map_or(0, str::len)
                                    .max(row.sealed_value.as_ref().map_or(0, Vec::len));
                                rows.push(row.clone());
                            }
                        }
                        SecretFieldUpdateDto::Clear { .. } => {}
                        SecretFieldUpdateDto::Set(fdto) => {
                            let existing_row = existing_fields
                                .iter()
                                .find(|f| f.field_key.as_str() == fdto.name.as_str());
                            let (row, plain_len) = self
                                .build_field_row(secret_id, &template, fdto, existing_row)
                                .await?;
                            aggregate += plain_len;
                            rows.push(row);
                        }
                    }
                }
                check_field_counts(&rows)?;
                check_aggregate(aggregate)?;
                check_required_custom_fields(&template, &rows)?;
                Some(rows)
            }
        };

        // SSH public-key parity against the effective private key.
        let mut fields_req = fields_req;
        if new_type == "ssh" {
            let passphrase: Option<String> = match &fields_req {
                Some(rows) => {
                    let mut pp = None;
                    for row in rows.iter().filter(|r| r.field_key.as_str() == "passphrase") {
                        pp = Some(self.field_text(secret_id, row).await?.as_str().to_owned());
                    }
                    pp
                }
                None => {
                    let mut pp = None;
                    for row in existing_fields
                        .iter()
                        .filter(|r| r.field_key.as_str() == "passphrase")
                    {
                        pp = Some(self.field_text(secret_id, row).await?.as_str().to_owned());
                    }
                    pp
                }
            };
            let private_bytes: Zeroizing<Vec<u8>> = match &effective_value_plain {
                Some(p) => p.clone(),
                None => self
                    .decrypt_value(
                        secret_id,
                        &updated.value_cipher,
                        updated.value_seal_id,
                        updated.value_key_id,
                    )
                    .await?
                    .expose()
                    .to_vec()
                    .into(),
            };
            let supplied_line: Option<String> = match &fields_req {
                Some(rows) => rows
                    .iter()
                    .find(|r| r.field_key.as_str() == "public_key")
                    .and_then(|r| r.plain_value.clone()),
                None => existing_fields
                    .iter()
                    .find(|r| r.field_key.as_str() == "public_key")
                    .and_then(|r| r.plain_value.clone()),
            };
            let derived = self
                .ssh_public_key_row(
                    secret_id,
                    &template,
                    &private_bytes,
                    passphrase
                        .as_deref()
                        .filter(|p| !p.is_empty())
                        .map(str::as_bytes),
                    supplied_line.as_deref(),
                    None,
                )
                .await?;
            if let Some(row) = derived {
                let rows = fields_req.get_or_insert_with(|| existing_fields.clone());
                // Replace any stale public_key row with the derived one.
                if let Some(pos) = rows
                    .iter()
                    .position(|r| r.field_key.as_str() == "public_key")
                {
                    rows[pos] = row;
                } else {
                    rows.push(row);
                }
            }
        }

        let tags_req: Option<Vec<VaultSecretTag>> = match &dto.tags {
            None => None,
            Some(tags) => {
                let pairs: Vec<(String, String)> = tags
                    .iter()
                    .map(|t| (t.key.clone(), t.value.clone()))
                    .collect();
                Some(store_tags_for(self.vault_id, secret_id, &pairs)?)
            }
        };

        updated.updated_at = now;
        updated.updated_by_kind = ActorKind::User;
        updated.updated_by_id = Some(self.scope_id);
        updated.validate()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "secret.update",
            Some("secret"),
            Some(secret_id),
            now,
        );
        self.store
            .update_secret(UpdateSecretRequest {
                scope_id: self.scope_id,
                vault_id: self.vault_id,
                secret_id,
                secret: updated,
                address,
                fields: fields_req,
                tags: tags_req,
                expected_row_version: expected,
                updated_by_kind: ActorKind::User,
                updated_by_id: Some(self.scope_id),
                now,
                audit: Some(audit),
            })
            .await?;
        self.get_secret(secret_id).await
    }

    /// Non-versioned metadata update (address/url/username/icon/sort/disabled/expiry)
    /// without resealing payloads or appending a history snapshot.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid input, stale version, or DB failure.
    #[allow(clippy::single_match)]
    pub async fn update_secret_metadata(
        &self,
        secret_id: Id,
        patch: LocalSecretMetadataPatch,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        // Validate patchable plaintext fields the same way as full updates.
        match &patch.url {
            PatchField::Set(u) => {
                validate_url(Some(u.as_str()))?;
            }
            _ => {}
        }
        match &patch.username {
            PatchField::Set(u) => {
                validate_username(Some(u.as_str()))?;
            }
            _ => {}
        }
        match &patch.icon_id {
            PatchField::Set(i) => {
                validate_icon_id(i).map_err(|_| invalid("invalid icon id"))?;
            }
            _ => {}
        }
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "secret.update_metadata",
            Some("secret"),
            Some(secret_id),
            now,
        );
        Ok(self
            .store
            .update_secret_metadata(vaelguard_core::UpdateSecretMetadataRequest {
                scope_id: self.scope_id,
                vault_id: self.vault_id,
                secret_id,
                address: patch.address,
                url: patch.url,
                username: patch.username,
                icon_id: patch.icon_id,
                sort_order: patch.sort_order,
                disabled: patch.disabled,
                expires_at: patch.expires_at,
                expected_row_version,
                now,
                audit: Some(audit),
            })
            .await?)
    }

    /// Fetch a secret header by id.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn get_secret(&self, secret_id: Id) -> Result<VaultSecret, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .get_secret(self.scope_id, self.vault_id, secret_id)
            .await?)
    }

    /// Fetch a live secret by canonical key (2-seek lookup).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn get_secret_by_key(&self, key: &SecretKey) -> Result<VaultSecret, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .get_secret_by_key(self.scope_id, self.vault_id, key)
            .await?)
    }

    /// List secrets ordered by `(group_slot, sort_order, id)`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_secrets(
        &self,
        include_trashed: bool,
    ) -> Result<Vec<VaultSecret>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .list_secrets(self.scope_id, self.vault_id, include_trashed)
            .await?)
    }

    /// List secrets in one group (`None` = root).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_secrets_in_group(
        &self,
        group_id: Option<Id>,
        include_trashed: bool,
    ) -> Result<Vec<VaultSecret>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .list_secrets_in_group(self.scope_id, self.vault_id, group_id, include_trashed)
            .await?)
    }

    /// Reorder sibling secrets in one group. Returns `sync_seq`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn reorder_secrets(
        &self,
        group_id: Option<Id>,
        ordered_ids: &[Id],
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "secret.reorder",
            Some("secret"),
            ordered_ids.first().copied(),
            now,
        );
        Ok(self
            .store
            .reorder_secrets(
                self.scope_id,
                self.vault_id,
                group_id,
                ordered_ids,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Soft-delete (trash) a secret, retaining its address slot until purge.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, stale version, or DB failure.
    pub async fn trash_secret(
        &self,
        secret_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "secret.trash",
            Some("secret"),
            Some(secret_id),
            now,
        );
        Ok(self
            .store
            .trash_secret(
                self.scope_id,
                self.vault_id,
                secret_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Restore a trashed secret. Returns `sync_seq`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, stale version, or DB failure.
    pub async fn restore_secret(
        &self,
        secret_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "secret.restore",
            Some("secret"),
            Some(secret_id),
            now,
        );
        Ok(self
            .store
            .restore_secret(
                self.scope_id,
                self.vault_id,
                secret_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Permanently purge a secret and all of its history. Returns `sync_seq`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, stale version, or DB failure.
    pub async fn purge_secret(
        &self,
        secret_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "secret.purge",
            Some("secret"),
            Some(secret_id),
            now,
        );
        Ok(self
            .store
            .purge_secret(
                self.scope_id,
                self.vault_id,
                secret_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Set or clear a secret's icon without resealing. Returns `sync_seq`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid icon, stale version, or DB failure.
    pub async fn set_secret_icon(
        &self,
        secret_id: Id,
        icon_id: Option<&str>,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        if let Some(icon) = icon_id {
            validate_icon_id(icon).map_err(|_| invalid("invalid icon id"))?;
        }
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "secret.update_metadata",
            Some("secret"),
            Some(secret_id),
            now,
        );
        Ok(self
            .store
            .set_secret_icon(
                self.scope_id,
                self.vault_id,
                secret_id,
                icon_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    #[allow(clippy::too_many_arguments)]
    async fn reveal_from_cells(
        &self,
        secret_id: Id,
        row_version: u64,
        value_cipher: &[u8],
        value_seal_id: Id,
        value_key_id: Id,
        notes: Option<(&[u8], Id, Id)>,
        fields: Vec<VaultSecretField>,
    ) -> Result<RevealedLocalSecret, ClientError> {
        let value = self
            .decrypt_value(secret_id, value_cipher, value_seal_id, value_key_id)
            .await?;
        let notes = match notes {
            None => None,
            Some((cipher, seal_id, key_id)) => Some(
                self.decrypt_notes(secret_id, cipher, seal_id, key_id)
                    .await?,
            ),
        };
        let mut out_fields = Vec::with_capacity(fields.len());
        for field in &fields {
            let text = self.field_text(secret_id, field).await?;
            out_fields.push(RevealedLocalField {
                field_id: field.field_id,
                field_key: field.field_key.as_str().to_owned(),
                label: field.label.clone(),
                type_hint: field.type_hint,
                encrypted: field.storage == FieldStorage::Sealed,
                value: text,
            });
        }
        Ok(RevealedLocalSecret {
            secret_id,
            row_version,
            value,
            notes,
            fields: out_fields,
        })
    }

    /// Reveal a live secret: decrypt value, notes, and every custom field.
    ///
    /// # Errors
    /// Returns [`ClientError::NotFound`] for trashed secrets, [`ClientError::Locked`] if locked.
    pub async fn reveal_secret(&self, secret_id: Id) -> Result<RevealedLocalSecret, ClientError> {
        let secret = self.get_secret(secret_id).await?;
        if secret.deleted_at.is_some() {
            return Err(ClientError::NotFound);
        }
        let fields = self.list_secret_fields(secret_id).await?;
        let notes = match (
            &secret.notes_cipher,
            secret.notes_seal_id,
            secret.notes_key_id,
        ) {
            (Some(c), Some(s), Some(k)) => Some((c.as_slice(), s, k)),
            _ => None,
        };
        self.reveal_from_cells(
            secret_id,
            secret.row_version,
            &secret.value_cipher,
            secret.value_seal_id,
            secret.value_key_id,
            notes,
            fields,
        )
        .await
    }

    // -- Unified fields ---------------------------------------------------------

    /// Insert or replace one custom field and snapshot the resulting version.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid/reserved field key, stale version, or DB failure.
    pub async fn put_secret_field(
        &self,
        secret_id: Id,
        dto: SecretFieldDto,
    ) -> Result<VaultSecretField, ClientError> {
        let secret = self.get_secret(secret_id).await?;
        if secret.deleted_at.is_some() {
            return Err(ClientError::Conflict);
        }
        let template = self
            .template_for(&secret.secret_type, secret.template_revision)
            .await?;
        let existing_fields = self.list_secret_fields(secret_id).await?;
        let existing = existing_fields
            .iter()
            .find(|f| f.field_key.as_str() == dto.name.as_str());
        let (row, _len) = self
            .build_field_row(secret_id, &template, &dto, existing)
            .await?;
        let mut rows: Vec<VaultSecretField> = existing_fields
            .into_iter()
            .filter(|f| f.field_key != row.field_key)
            .collect();
        rows.push(row.clone());
        check_field_counts(&rows)?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "secret.field.put",
            Some("secret"),
            Some(secret_id),
            now,
        );
        self.store
            .put_secret_field(
                self.scope_id,
                self.vault_id,
                secret_id,
                &row,
                secret.row_version,
                now,
                Some(audit),
            )
            .await?;
        Ok(row)
    }

    /// Delete one custom field by immutable `field_id`. Returns `sync_seq`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, stale version, or DB failure.
    pub async fn delete_secret_field(
        &self,
        secret_id: Id,
        field_id: Id,
    ) -> Result<u64, ClientError> {
        let secret = self.get_secret(secret_id).await?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "secret.field.delete",
            Some("secret"),
            Some(secret_id),
            now,
        );
        Ok(self
            .store
            .delete_secret_field(
                self.scope_id,
                self.vault_id,
                secret_id,
                field_id,
                secret.row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Fetch one custom field by key.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid key, or DB failure.
    pub async fn get_secret_field(
        &self,
        secret_id: Id,
        field_key: &str,
    ) -> Result<VaultSecretField, ClientError> {
        let _ = self.require_mk()?;
        let key = FieldKey::parse(field_key).map_err(|_| invalid("invalid field key"))?;
        Ok(self
            .store
            .get_secret_field(self.scope_id, self.vault_id, secret_id, &key)
            .await?)
    }

    /// List custom fields of a secret in `(sort_order, field_id)` order.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_secret_fields(
        &self,
        secret_id: Id,
    ) -> Result<Vec<VaultSecretField>, ClientError> {
        Ok(self
            .store
            .list_secret_fields(self.scope_id, self.vault_id, secret_id)
            .await?)
    }

    /// Find live secret ids whose *plain* field exactly matches `plain_value`
    /// (SHA-256 digest index + bytewise recheck).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid key, or DB failure.
    pub async fn find_secret_ids_by_field(
        &self,
        field_key: &str,
        plain_value: &str,
    ) -> Result<Vec<Id>, ClientError> {
        let _ = self.require_mk()?;
        let key = FieldKey::parse(field_key).map_err(|_| invalid("invalid field key"))?;
        let digest: [u8; 32] = Sha256::digest(plain_value.as_bytes()).into();
        let candidates = self
            .store
            .find_secret_ids_by_field(self.scope_id, self.vault_id, &key, &digest)
            .await?;
        let mut out = Vec::new();
        for secret_id in candidates {
            if let Ok(field) = self
                .store
                .get_secret_field(self.scope_id, self.vault_id, secret_id, &key)
                .await
                && field.plain_value.as_deref() == Some(plain_value)
            {
                out.push(secret_id);
            }
        }
        Ok(out)
    }

    // -- Tags ---------------------------------------------------------------------

    /// Replace all strict `key=value` tags of a secret. Returns `sync_seq`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, bare/invalid tag, stale version, or DB failure.
    pub async fn set_secret_tags(
        &self,
        secret_id: Id,
        tags: &[String],
    ) -> Result<u64, ClientError> {
        let secret = self.get_secret(secret_id).await?;
        let mut pairs: Vec<(String, String)> = Vec::new();
        for raw in tags {
            let parsed =
                VaultSecretTag::parse_pair(raw.trim()).map_err(|_| invalid("invalid tag pair"))?;
            if !pairs.contains(&(parsed.tag_key.clone(), parsed.tag_value.clone())) {
                pairs.push((parsed.tag_key, parsed.tag_value));
            }
        }
        let rows = store_tags_for(self.vault_id, secret_id, &pairs)?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "secret.tags.set",
            Some("secret"),
            Some(secret_id),
            now,
        );
        Ok(self
            .store
            .set_secret_tags(
                self.scope_id,
                self.vault_id,
                secret_id,
                &rows,
                secret.row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// List tag rows of a secret.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_secret_tags(
        &self,
        secret_id: Id,
    ) -> Result<Vec<VaultSecretTag>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .list_secret_tags(self.scope_id, self.vault_id, secret_id)
            .await?)
    }

    /// Find live secret ids matching `(tag_key, optional tag_value)`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn find_secret_ids_by_tag(
        &self,
        tag_key: &str,
        tag_value: Option<&str>,
    ) -> Result<Vec<Id>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .find_secret_ids_by_tag(self.scope_id, self.vault_id, tag_key, tag_value)
            .await?)
    }

    // -- Attachments --------------------------------------------------------------

    /// Store an encrypted attachment (raw `VG01` attachment envelope, no `VGPM2`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid name, oversize plaintext, or DB failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn put_secret_attachment(
        &self,
        secret_id: Id,
        name: &str,
        filename: Option<String>,
        media_type: Option<String>,
        sort_order: i64,
        plaintext: &[u8],
    ) -> Result<VaultAttachmentMeta, ClientError> {
        let secret = self.get_secret(secret_id).await?;
        if secret.deleted_at.is_some() {
            return Err(ClientError::Conflict);
        }
        let name_key =
            AttachmentKey::parse(name).map_err(|_| invalid("invalid attachment name"))?;
        if (plaintext.len() as u64) > vaelguard_core::MAX_ATTACHMENT_BYTES {
            return Err(invalid("attachment too large"));
        }
        if let Some(f) = &filename
            && f.len() > 255
        {
            return Err(invalid("invalid attachment filename"));
        }
        let attachment_id = Id::now_v7();
        let seal_id = Id::now_v7();
        let (key_id, epoch, dek) = self.current_dek().await?;
        let ciphertext = self.seal_attachment(
            &dek,
            key_id,
            epoch,
            secret_id,
            attachment_id,
            seal_id,
            plaintext,
        )?;
        let meta = VaultAttachmentMeta {
            vault_id: self.vault_id,
            secret_id,
            attachment_id,
            name: name_key,
            filename,
            media_type,
            sort_order,
            byte_len: plaintext.len() as u64,
            seal_id,
        };
        let attachment = VaultAttachment {
            meta: meta.clone(),
            blob: VaultAttachmentBlob {
                vault_id: self.vault_id,
                secret_id,
                attachment_id,
                seal_id,
                key_id,
                outer_key_id: None,
                ciphertext,
            },
        };
        attachment.validate()?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "secret.attachment.put",
            Some("secret"),
            Some(secret_id),
            now,
        );
        self.store
            .put_secret_attachment(
                self.scope_id,
                self.vault_id,
                &attachment,
                secret.row_version,
                Some(audit),
            )
            .await?;
        Ok(meta)
    }

    /// List attachment metadata (no ciphertext) for a secret.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_secret_attachments(
        &self,
        secret_id: Id,
    ) -> Result<Vec<VaultAttachmentMeta>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .list_secret_attachments(self.scope_id, self.vault_id, secret_id)
            .await?)
    }

    /// Fetch a full encrypted attachment by id.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn get_secret_attachment(
        &self,
        secret_id: Id,
        attachment_id: Id,
    ) -> Result<VaultAttachment, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .get_secret_attachment(self.scope_id, self.vault_id, secret_id, attachment_id)
            .await?)
    }

    /// Fetch a full encrypted attachment by stable selector name.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid name, or DB failure.
    pub async fn get_secret_attachment_by_name(
        &self,
        secret_id: Id,
        name: &str,
    ) -> Result<VaultAttachment, ClientError> {
        let _ = self.require_mk()?;
        let key = AttachmentKey::parse(name).map_err(|_| invalid("invalid attachment name"))?;
        Ok(self
            .store
            .get_secret_attachment_by_name(self.scope_id, self.vault_id, secret_id, &key)
            .await?)
    }

    /// Decrypt an attachment's plaintext bytes.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB/seal failure.
    pub async fn reveal_secret_attachment(
        &self,
        secret_id: Id,
        attachment_id: Id,
    ) -> Result<SecretBytes, ClientError> {
        let att = self.get_secret_attachment(secret_id, attachment_id).await?;
        self.decrypt_attachment(
            secret_id,
            att.meta.attachment_id,
            &att.blob.ciphertext,
            att.meta.seal_id,
            att.blob.key_id,
        )
        .await
    }

    /// Delete an attachment manifest. Returns `sync_seq`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, stale version, or DB failure.
    pub async fn delete_secret_attachment(
        &self,
        secret_id: Id,
        attachment_id: Id,
    ) -> Result<u64, ClientError> {
        let secret = self.get_secret(secret_id).await?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "secret.attachment.delete",
            Some("secret"),
            Some(secret_id),
            now,
        );
        Ok(self
            .store
            .delete_secret_attachment(
                self.scope_id,
                self.vault_id,
                secret_id,
                attachment_id,
                secret.row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    // -- Versions -------------------------------------------------------------------

    /// List version history metadata (non-ciphertext), newest first.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_secret_versions(
        &self,
        secret_id: Id,
    ) -> Result<Vec<VaultSecretVersionMeta>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .list_secret_version_meta(self.scope_id, self.vault_id, secret_id)
            .await?)
    }

    /// Fetch one full version snapshot by `row_version`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn get_secret_version(
        &self,
        secret_id: Id,
        row_version: u64,
    ) -> Result<VaultSecretVersion, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .get_secret_version(self.scope_id, self.vault_id, secret_id, row_version)
            .await?)
    }

    /// Reveal one historical version (value, notes, and field snapshots).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB/seal failure.
    pub async fn reveal_secret_version(
        &self,
        secret_id: Id,
        row_version: u64,
    ) -> Result<RevealedLocalSecret, ClientError> {
        let version = self.get_secret_version(secret_id, row_version).await?;
        let version_fields = self
            .store
            .list_secret_version_fields(self.scope_id, self.vault_id, secret_id, row_version)
            .await
            .unwrap_or_default();
        let live_fields: Vec<VaultSecretField> = version_fields
            .into_iter()
            .map(|f| VaultSecretField {
                vault_id: f.vault_id,
                secret_id: f.secret_id,
                field_id: f.field_id,
                field_key: f.field_key,
                label: f.label,
                type_hint: f.type_hint,
                sort_order: f.sort_order,
                storage: f.storage,
                plain_value: f.plain_value,
                plain_digest: f.plain_digest,
                sealed_value: f.sealed_value,
                seal_id: f.seal_id,
                key_id: f.key_id,
                outer_key_id: f.outer_key_id,
            })
            .collect();
        let notes = match (
            &version.notes_cipher,
            version.notes_seal_id,
            version.notes_key_id,
        ) {
            (Some(c), Some(s), Some(k)) => Some((c.as_slice(), s, k)),
            _ => None,
        };
        self.reveal_from_cells(
            secret_id,
            version.row_version,
            &version.value_cipher,
            version.value_seal_id,
            version.value_key_id,
            notes,
            live_fields,
        )
        .await
    }

    /// Restore a historical version as a new live version (CAS-guarded).
    /// The store preserves current stateful-field state (HOTP counters and
    /// recovery-code consumption are never rewound).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, stale version, or DB failure.
    pub async fn restore_secret_version(
        &self,
        secret_id: Id,
        row_version: u64,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "secret.version.restore",
            Some("secret"),
            Some(secret_id),
            now,
        );
        Ok(self
            .store
            .restore_secret_version(
                self.scope_id,
                self.vault_id,
                secret_id,
                row_version,
                expected_row_version,
                ActorKind::User,
                Some(self.scope_id),
                now,
                Some(audit),
            )
            .await?)
    }

    // -- TOTP / HOTP ---------------------------------------------------------------

    async fn find_typed_field(
        &self,
        secret_id: Id,
        hint: FieldTypeHint,
        preferred_key: &str,
    ) -> Result<(VaultSecretField, SecretText), ClientError> {
        let fields = self.list_secret_fields(secret_id).await?;
        let field = fields
            .iter()
            .find(|f| f.field_key.as_str() == preferred_key && f.type_hint == hint)
            .or_else(|| fields.iter().find(|f| f.type_hint == hint))
            .ok_or(ClientError::NotFound)?;
        let text = self.field_text(secret_id, field).await?;
        Ok((field.clone(), text))
    }

    #[allow(clippy::unused_self)]
    fn parse_totp_text(&self, text: &SecretText) -> Result<TotpParsed, ClientError> {
        let raw = text.as_str();
        if raw.starts_with("otpauth://") {
            let uri = OtpAuthUri::parse(raw)?;
            if uri.kind != OtpKind::Totp {
                return Err(invalid("field is not a totp uri"));
            }
            Ok(TotpParsed {
                alg: uri.alg,
                secret: SecretBytes::from_slice(uri.secret.expose()),
                digits: uri.digits,
                period_secs: uri.period_secs.unwrap_or(30),
            })
        } else {
            let decoded = base32_decode(raw).map_err(|_| invalid("invalid totp secret"))?;
            Ok(TotpParsed {
                alg: OtpAlgorithm::Sha1,
                secret: SecretBytes::from_slice(&decoded),
                digits: 6,
                period_secs: 30,
            })
        }
    }

    /// Compute the current RFC 6238 TOTP code from the secret's `totp` field.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, missing/invalid TOTP field, or FIPS refusal.
    pub async fn compute_secret_totp(
        &self,
        secret_id: Id,
        unix_secs: u64,
    ) -> Result<vaelguard_seal::TotpCode, ClientError> {
        let _ = self.require_mk()?;
        let (_field, text) = self
            .find_typed_field(secret_id, FieldTypeHint::Totp, "totp")
            .await?;
        let parsed = self.parse_totp_text(&text)?;
        Ok(vaelguard_seal::compute_totp_fips(
            parsed.alg,
            &parsed.secret,
            unix_secs,
            parsed.period_secs,
            parsed.digits,
            self.fips_mode,
        )?)
    }

    /// Compute the RFC 4226 HOTP code and atomically advance the counter
    /// (CAS via `advance_stateful_field`) *before* returning the code.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, missing/invalid HOTP field, counter
    /// overflow, stale version, or FIPS refusal.
    pub async fn compute_and_advance_secret_hotp(
        &self,
        secret_id: Id,
    ) -> Result<SecretText, ClientError> {
        let _ = self.require_mk()?;
        let secret = self.get_secret(secret_id).await?;
        let (field, text) = self
            .find_typed_field(secret_id, FieldTypeHint::Hotp, "hotp")
            .await?;
        let raw = text.as_str();
        let uri =
            OtpAuthUri::parse(raw).map_err(|_| invalid("hotp field is not a valid otpauth uri"))?;
        if uri.kind != OtpKind::Hotp {
            return Err(invalid("field is not a hotp uri"));
        }
        let counter = uri.counter.ok_or(ClientError::NotFound)?;
        let code = vaelguard_seal::compute_hotp_fips(
            uri.alg,
            &uri.secret,
            counter,
            uri.digits,
            self.fips_mode,
        )?;
        let new_counter = counter.checked_add(1).ok_or(ClientError::Conflict)?;
        let new_uri = bump_hotp_counter(raw, new_counter)
            .ok_or(ClientError::InvalidInput("invalid hotp uri"))?;

        let now = now_micros()?;
        let (key_id, epoch, dek) = self.current_dek().await?;
        let seal_id = Id::now_v7();
        let cipher = self.seal_field(
            &dek,
            key_id,
            epoch,
            secret_id,
            field.field_id,
            seal_id,
            &new_uri,
        )?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "secret.hotp.advance",
            Some("secret_field"),
            Some(field.field_id),
            now,
        );
        self.store
            .advance_stateful_field(StatefulFieldAdvanceRequest {
                scope_id: self.scope_id,
                vault_id: self.vault_id,
                secret_id,
                field_id: field.field_id,
                plain_value: None,
                plain_digest: None,
                sealed_value: Some(cipher),
                seal_id: Some(seal_id),
                key_id: Some(key_id),
                outer_key_id: None,
                expected_row_version: secret.row_version,
                now,
                audit: Some(audit),
            })
            .await?;
        Ok(code)
    }

    // -- Passkeys --------------------------------------------------------------------

    /// List active secrets carrying a `passkey` field for RP `rp_id`.
    ///
    /// Passkey fields are sealed, so this decrypts each candidate's passkey
    /// field locally and matches the relying-party id inside its JSON body.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid `rp_id`, or DB failure.
    pub async fn list_passkey_secrets_by_rp(
        &self,
        rp_id: &str,
    ) -> Result<Vec<VaultSecret>, ClientError> {
        let _ = self.require_mk()?;
        vaelguard_core::validate_rp_id(rp_id).map_err(|_| invalid("invalid rp_id"))?;
        let now = now_micros()?;
        let secrets = self.list_secrets(false).await?;
        let mut out = Vec::new();
        for secret in secrets {
            if secret.disabled || is_expired(&secret, now) {
                continue;
            }
            let fields = self.list_secret_fields(secret.id).await?;
            for field in fields
                .iter()
                .filter(|f| f.type_hint == FieldTypeHint::Passkey)
            {
                let text = self.field_text(secret.id, field).await?;
                if passkey_rp_matches(text.as_str(), rp_id) {
                    out.push(secret.clone());
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Alias for [`Self::list_passkey_secrets_by_rp`].
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid `rp_id`, or DB failure.
    pub async fn list_passkeys_by_rp(&self, rp_id: &str) -> Result<Vec<VaultSecret>, ClientError> {
        self.list_passkey_secrets_by_rp(rp_id).await
    }

    // -- SSH secrets -------------------------------------------------------------------

    /// List SSH identities from active, non-disabled `ssh` secrets by reading
    /// only plaintext `public_key` fields (never decrypting private keys).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    ///
    /// # Panics
    /// Panics if a stored leaf key fails [`SecretKey::parse`] (a corrupt vault invariant).
    pub async fn list_ssh_secret_identities(&self) -> Result<Vec<LocalSshIdentity>, ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        let secrets = self.list_secrets(false).await?;
        let prefixes = self.group_prefix_map().await?;
        let mut out = Vec::new();
        for secret in secrets {
            if secret.secret_type != "ssh"
                || secret.deleted_at.is_some()
                || secret.disabled
                || is_expired(&secret, now)
            {
                continue;
            }
            let fields = self.list_secret_fields(secret.id).await?;
            let Some(public_field) = fields
                .iter()
                .find(|f| f.field_key.as_str() == "public_key" && f.storage == FieldStorage::Plain)
            else {
                continue;
            };
            let Some(line) = public_field.plain_value.as_deref() else {
                continue;
            };
            let mut tokens = line.split_whitespace();
            let (Some(algorithm), Some(blob_b64)) = (tokens.next(), tokens.next()) else {
                continue;
            };
            let Ok(wire) = B64.decode(blob_b64) else {
                continue;
            };
            let comment = tokens.collect::<Vec<_>>().join(" ");
            let key = Self::secret_key_for(&secret, &prefixes)
                .unwrap_or_else(|| SecretKey::parse(secret.leaf_key.as_str()).expect("leaf key"));
            out.push(LocalSshIdentity {
                secret_id: secret.id,
                key,
                title: secret.leaf_key.as_str().to_owned(),
                public_key_line: line.to_owned(),
                wire_public_blob: wire,
                algorithm: algorithm.to_owned(),
                comment,
            });
        }
        Ok(out)
    }

    /// Sign `data` with an `ssh`-typed secret, enforcing `public_key` parity
    /// and FIPS policy inside the seal crate, and appending a redacted
    /// `ssh.sign` audit entry. Private key material never leaves this call.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, ineligible secret, wrong passphrase
    /// (via seal auth failure), or FIPS refusal.
    pub async fn sign_ssh_secret(
        &self,
        secret_id: Id,
        data: &[u8],
    ) -> Result<SshSignatureOutput, ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        let secret = self.get_secret(secret_id).await?;
        if secret.secret_type != "ssh"
            || secret.deleted_at.is_some()
            || secret.disabled
            || is_expired(&secret, now)
        {
            return Err(ClientError::NotFound);
        }
        let private_key = self
            .decrypt_value(
                secret_id,
                &secret.value_cipher,
                secret.value_seal_id,
                secret.value_key_id,
            )
            .await?;
        let fields = self.list_secret_fields(secret_id).await?;
        let public_line = fields
            .iter()
            .find(|f| f.field_key.as_str() == "public_key" && f.storage == FieldStorage::Plain)
            .and_then(|f| f.plain_value.clone())
            .ok_or(ClientError::NotFound)?;
        let passphrase: Option<SecretText> =
            match fields.iter().find(|f| f.field_key.as_str() == "passphrase") {
                Some(field) => Some(self.field_text(secret_id, field).await?),
                None => None,
            };
        let pp_bytes = passphrase
            .as_ref()
            .filter(|p| !p.is_empty())
            .map(SecretText::as_bytes);
        let output = vaelguard_seal::sign_ssh_message(
            private_key.expose(),
            pp_bytes,
            &public_line,
            data,
            self.fips_mode,
        )?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "ssh.sign",
            Some("secret"),
            Some(secret_id),
            now,
        );
        self.store.append_audit(audit).await?;
        Ok(output)
    }

    // -- vg:// resolution ---------------------------------------------------------------

    /// Resolve a `vg://` URI against the singleton vault.
    ///
    /// Rejects remote `~<mount>` authorities, requires the vault slug to match
    /// the singleton vault, and resolves `#selector` through the pinned
    /// template (aliases canonicalized before any field access).
    ///
    /// # Errors
    /// Returns [`ClientError::Unsupported`] for mounts, [`ClientError::NotFound`]
    /// for missing/mismatched targets, or [`ClientError`] on lock/seal failure.
    #[allow(clippy::too_many_lines)]
    pub async fn resolve_vg_uri(&self, uri: &VgUri) -> Result<SecretBytes, ClientError> {
        let _ = self.require_mk()?;
        let slug = match uri.authority() {
            VgAuthority::Vault(slug) => slug.as_str().to_owned(),
            VgAuthority::Mount(_) => {
                return Err(ClientError::Unsupported(
                    "remote mount URIs are not supported by a local vault",
                ));
            }
        };
        let vault = self.vault().await?;
        if slug != vault.slug.as_str() {
            return Err(ClientError::NotFound);
        }
        let now = now_micros()?;
        let secret = self
            .store
            .get_secret_by_key(self.scope_id, self.vault_id, uri.key())
            .await?;
        if secret.deleted_at.is_some() {
            return Err(ClientError::NotFound);
        }
        if secret.disabled || is_expired(&secret, now) {
            return Err(ClientError::Forbidden);
        }
        let template = self
            .template_for(&secret.secret_type, secret.template_revision)
            .await?;
        let fields = self.list_secret_fields(secret.id).await?;
        let custom_keys: Vec<FieldKey> = fields.iter().map(|f| f.field_key.clone()).collect();
        let canonical = resolve_selector(&template, uri.selector(), &custom_keys)
            .map_err(|_| ClientError::NotFound)?;

        let result = match &canonical {
            CanonicalSelector::Value => {
                self.decrypt_value(
                    secret.id,
                    &secret.value_cipher,
                    secret.value_seal_id,
                    secret.value_key_id,
                )
                .await?
            }
            CanonicalSelector::Notes => {
                let (cipher, seal_id, key_id) = (
                    secret
                        .notes_cipher
                        .as_deref()
                        .ok_or(ClientError::NotFound)?,
                    secret.notes_seal_id.ok_or(ClientError::NotFound)?,
                    secret.notes_key_id.ok_or(ClientError::NotFound)?,
                );
                let text = self
                    .decrypt_notes(secret.id, cipher, seal_id, key_id)
                    .await?;
                SecretBytes::from_slice(text.as_bytes())
            }
            CanonicalSelector::Username => {
                let username = secret.username.as_deref().ok_or(ClientError::NotFound)?;
                SecretBytes::from_slice(username.as_bytes())
            }
            CanonicalSelector::Url => {
                let url = secret.url.as_deref().ok_or(ClientError::NotFound)?;
                SecretBytes::from_slice(url.as_bytes())
            }
            CanonicalSelector::CustomField(key) => {
                let field = fields
                    .iter()
                    .find(|f| &f.field_key == key)
                    .ok_or(ClientError::NotFound)?;
                if field.type_hint == FieldTypeHint::Totp {
                    let code = self
                        .compute_secret_totp(secret.id, now.unix_timestamp().max(0).cast_unsigned())
                        .await?;
                    SecretBytes::from_slice(code.code.as_bytes())
                } else {
                    let text = self.field_text(secret.id, field).await?;
                    SecretBytes::from_slice(text.as_bytes())
                }
            }
            CanonicalSelector::Attachment(name) => {
                let att = self
                    .store
                    .get_secret_attachment_by_name(self.scope_id, self.vault_id, secret.id, name)
                    .await?;
                self.decrypt_attachment(
                    secret.id,
                    att.meta.attachment_id,
                    &att.blob.ciphertext,
                    att.meta.seal_id,
                    att.blob.key_id,
                )
                .await?
            }
        };

        let audit = self.make_audit(
            Some(self.vault_id),
            "vg.resolve",
            Some("secret"),
            Some(secret.id),
            now,
        );
        self.store.append_audit(audit).await?;
        Ok(result)
    }
}

struct TotpParsed {
    alg: OtpAlgorithm,
    secret: SecretBytes,
    digits: u8,
    period_secs: u16,
}

fn base32_decode(input: &str) -> Result<Vec<u8>, ClientError> {
    fn value_of(b: u8) -> Result<u32, ClientError> {
        match b {
            b'A'..=b'Z' => Ok(u32::from(b - b'A')),
            b'a'..=b'z' => Ok(u32::from(b - b'a')),
            b'2'..=b'7' => Ok(u32::from(b - b'2') + 26),
            _ => Err(ClientError::InvalidInput("invalid totp secret")),
        }
    }
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let trimmed = match cleaned.iter().position(|b| *b == b'=') {
        Some(pos) => &cleaned[..pos],
        None => &cleaned[..],
    };
    let mut out = Vec::with_capacity(trimmed.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in trimmed {
        acc = (acc << 5) | value_of(b)?;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xFF).unwrap_or(0));
        }
    }
    if out.is_empty() || out.len() > 128 {
        return Err(ClientError::InvalidInput("invalid totp secret"));
    }
    Ok(out)
}

fn bump_hotp_counter(uri: &str, new_counter: u64) -> Option<String> {
    let qpos = uri.find('?')?;
    let (head, query) = uri.split_at(qpos + 1);
    let mut parts: Vec<String> = Vec::new();
    let mut replaced = false;
    for pair in query.split('&') {
        if let Some((k, _v)) = pair.split_once('=')
            && k == "counter"
        {
            parts.push(format!("counter={new_counter}"));
            replaced = true;
        } else {
            parts.push(pair.to_owned());
        }
    }
    if !replaced {
        return None;
    }
    Some(format!("{head}{}", parts.join("&")))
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
    // Fallback: `rp_id=<value>` line form.
    text.lines().any(|line| {
        line.trim()
            .strip_prefix("rp_id=")
            .is_some_and(|v| v.trim() == rp_id)
    })
}
