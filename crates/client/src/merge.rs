//! Non-destructive `.vgdb` and `VGA2` archive merge engine (Mark 2 singleton vaults).
//!
//! Enforces:
//! - Monotonic standalone-key revocation (`revoked_at` wins under EVERY strategy)
//! - Monotonic HOTP counter (`max(local, incoming)` on `hotp` fields)
//! - Group matching by `full_prefix`, secret matching by [`SecretKey`],
//!   cert/key matching by `name`, template matching by `(secret_type, revision)`
//! - Re-validation of icons via `validate_and_normalize_icon`
//! - Re-sealing of secrets, attachments, certs, and keys under the destination
//!   DEK with fresh seal ids (via the destination [`LocalVaultClient`])
//! - UTF-8-safe conflict key truncation (`<= 1024` bytes)
//! - Clean `"vault.merge"` audit entry in the destination DB (never copies
//!   foreign `vault_audit` rows)
//!
//! [`SecretKey`]: vaelguard_core::SecretKey

use std::collections::{HashMap, HashSet};

use sha2::{Digest, Sha256};
use vaelguard_core::api::{
    Base64Bytes, CreateCertDto, CreateGroupDto, CreateSecretDto, SecretFieldDto,
    SecretFieldUpdateDto, SecretTagDto, UpdateCertDto, UpdateSecretDto, WireSecretBytes,
    WireSecretText,
};
use vaelguard_core::{
    FieldTypeHint, Id, KeyBody, KeyBodyFormat, KeyVisibility, MAX_SECRET_KEY_BYTES, PatchField,
    SecretBytes, SecretKey, SecretText, StoreError, Timestamp, VaultCertMeta, VaultGroup, VaultKey,
    VaultKeyMeta, VaultSecret, VaultStore, Vgpm2Codec, Vgpm2Payload, floor_micros,
    format_rfc3339_micros, is_builtin_icon, validate_and_normalize_icon,
};

use crate::archive::{
    Vga2Archive, Vga2CertRecord, Vga2FieldRecord, Vga2KeyRecord, Vga2SecretRecord, Vga2Tag,
    build_vga2_archive_from_vault,
};
use crate::error::ClientError;
use crate::local::LocalVaultClient;
use crate::sync::SyncConflict;

/// Conflict resolution strategy for [`merge_vgdb`] and [`merge_vga2_archive`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MergeStrategy {
    /// Keep destination at its key and save the diverging incoming entry at `<key>-conflict-<ts>`.
    #[default]
    KeepBoth,
    /// Keep the entry with the newer `updated_at` at its key and save the older as a conflict copy.
    PreferNewer,
    /// Keep destination at its key and save the diverging incoming entry at `<key>-conflict-<ts>`.
    PreferLocal,
    /// Overwrite with incoming (preserving destination as a conflict copy + version history).
    PreferIncoming,
}

/// Summary report returned by [`merge_vgdb`] and [`merge_vga2_archive`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MergeReport {
    /// Number of newly created secrets in the destination vault.
    pub created: usize,
    /// Number of existing secrets overwritten/updated in the destination vault.
    pub updated: usize,
    /// Number of identical entries deduplicated/skipped.
    pub skipped: usize,
    /// Diverging secrets preserved as `<key>-conflict-<ts>` copies.
    pub conflicts: Vec<SyncConflict>,
    /// Number of groups created in the destination vault.
    pub groups_created: usize,
    /// Number of custom icons imported into the destination vault.
    pub icons_imported: usize,
    /// Number of attachments re-sealed and imported into the destination vault.
    pub attachments_imported: usize,
    /// Number of standalone certs created/updated in the destination vault.
    pub certs_imported: usize,
    /// Number of standalone keys created/updated in the destination vault.
    pub keys_imported: usize,
    /// Number of secret templates published into the destination vault.
    pub templates_imported: usize,
}

/// UTF-8-safe conflict key builder guaranteed to fit within `1024` bytes and pass [`SecretKey::parse`].
///
/// # Errors
/// Returns [`ClientError::Conflict`] if 100 collision suffixes all collide with existing keys.
pub fn build_conflict_key<S: std::hash::BuildHasher>(
    base_key: &str,
    ts_secs: i64,
    existing_keys: &HashSet<String, S>,
) -> Result<String, ClientError> {
    for suffix_idx in 0..=100usize {
        let suffix = if suffix_idx == 0 {
            format!("-conflict-{ts_secs}")
        } else {
            format!("-conflict-{ts_secs}-{suffix_idx}")
        };
        let max_base = MAX_SECRET_KEY_BYTES.saturating_sub(suffix.len());
        let mut end = base_key.len().min(max_base);
        while end > 0 && !base_key.is_char_boundary(end) {
            end -= 1;
        }
        let mut prefix = base_key[..end].trim_end_matches('/');
        if prefix.is_empty() {
            prefix = "item";
        }
        // Avoid trailing `/.` or `/..` segments after truncation.
        while prefix.ends_with("/.") || prefix.ends_with("/..") || prefix == "." || prefix == ".." {
            if let Some(pos) = prefix.rfind('/') {
                prefix = &prefix[..pos];
            } else {
                prefix = "item";
                break;
            }
        }
        let candidate = format!("{prefix}{suffix}");
        if !existing_keys.contains(&candidate) && SecretKey::parse(&candidate).is_ok() {
            return Ok(candidate);
        }
    }
    Err(ClientError::Conflict)
}

/// Alias for [`build_conflict_key`] (Mark 1 name retained for callers).
///
/// # Errors
/// Returns [`ClientError::Conflict`] if all collision suffixes collide.
pub fn build_conflict_path<S: std::hash::BuildHasher>(
    base_key: &str,
    ts_secs: i64,
    existing_keys: &HashSet<String, S>,
) -> Result<String, ClientError> {
    build_conflict_key(base_key, ts_secs, existing_keys)
}

/// Merge the singleton vault of unlocked source `src` into unlocked destination `dst`.
///
/// Never copies foreign `vault_audit` rows; appends a single `"vault.merge"` audit entry in `dst`.
///
/// # Errors
/// Returns [`ClientError`] on lock, decryption, or DB failure.
pub async fn merge_vgdb(
    dst: &LocalVaultClient,
    src: &LocalVaultClient,
    strategy: MergeStrategy,
) -> Result<MergeReport, ClientError> {
    merge_vgdb_with_options(dst, src, strategy, false).await
}

/// Merge the singleton vault of `src` into `dst` with optional strict `require_fips` enforcement.
///
/// # Errors
/// Returns [`ClientError::FipsDisallowed`] when `dst` is FIPS and `src` is non-FIPS (or
/// `require_fips` is `true` and either DB is non-FIPS), or [`ClientError`] on lock/DB errors.
pub async fn merge_vgdb_with_options(
    dst: &LocalVaultClient,
    src: &LocalVaultClient,
    strategy: MergeStrategy,
    require_fips: bool,
) -> Result<MergeReport, ClientError> {
    let _ = dst.require_mk()?;
    let _ = src.require_mk()?;
    if require_fips && (!dst.is_fips_mode() || !src.is_fips_mode()) {
        return Err(ClientError::FipsDisallowed(
            "FIPS mode requires both source and destination vaults to be FIPS",
        ));
    }
    if dst.is_fips_mode() && !src.is_fips_mode() {
        return Err(ClientError::FipsDisallowed(
            "cannot merge non-FIPS vault into a FIPS vault",
        ));
    }
    let archive = build_vga2_archive_from_vault(src).await?;
    merge_vga2_archive_inner(dst, &archive, strategy).await
}

/// Merge a decoded [`Vga2Archive`] into the singleton vault of `dst`.
///
/// # Errors
/// Returns [`ClientError`] on lock, FIPS-mode refusal, invalid data, or DB failure.
pub async fn merge_vga2_archive(
    dst: &LocalVaultClient,
    archive: &Vga2Archive,
    strategy: MergeStrategy,
) -> Result<MergeReport, ClientError> {
    if dst.is_fips_mode() {
        return Err(ClientError::FipsDisallowed(
            "VGA2 archive merge is disallowed in FIPS mode",
        ));
    }
    merge_vga2_archive_inner(dst, archive, strategy).await
}

#[allow(clippy::too_many_lines)]
async fn merge_vga2_archive_inner(
    dst: &LocalVaultClient,
    archive: &Vga2Archive,
    strategy: MergeStrategy,
) -> Result<MergeReport, ClientError> {
    let _ = dst.require_mk()?;
    let batch = dst.begin_batch()?;
    let mut report = MergeReport::default();
    let vault_id = dst.vault_id();
    let now = floor_micros(Timestamp::now_utc())?;
    let ts_secs = now.unix_timestamp();

    // 1. Icons (re-validate custom PNG bytes and deduplicate by SHA-256).
    let icon_map = merge_icons(dst, archive, &mut report).await?;

    // 2. Templates (immutable revisions; publish only when absent, skip divergences).
    merge_templates(dst, archive, &mut report).await?;

    // 3. Groups (matched by full_prefix; ancestors materialized on demand).
    // Secret addressing below is by full key, so the returned id map is not
    // needed beyond guaranteeing the group tree exists in the destination.
    let _group_map = merge_groups(dst, archive, &icon_map, &mut report).await?;

    // Certification/key interdependency: keys first so certs can map `key_id`.
    let key_map = merge_keys(dst, archive, strategy, ts_secs, &mut report).await?;

    // 4. Certs (matched by name).
    merge_certs(dst, archive, strategy, ts_secs, &key_map, &mut report).await?;

    // 5. Secrets (matched by SecretKey; monotonic HOTP; conflict copies).
    let mut secret_id_map: HashMap<Id, Id> = HashMap::new();
    let prefixes = dst.group_prefix_map().await?;
    let dst_secrets = dst.list_secrets(true).await?;
    let mut by_key: HashMap<String, VaultSecret> = HashMap::new();
    let mut existing_keys: HashSet<String> = HashSet::new();
    for secret in dst_secrets {
        if let Some(key) = LocalVaultClient::secret_key_for(&secret, &prefixes) {
            existing_keys.insert(key.as_str().to_owned());
            by_key.insert(key.as_str().to_owned(), secret);
        }
    }

    for src in &archive.secrets {
        let src_key_str = src.key.as_str().to_owned();
        let mapped_icon = map_icon_ref(src.icon_id.as_deref(), &icon_map).map(str::to_owned);
        let mut src_fields = src.fields.clone();

        let Some(dst_secret) = by_key.get(&src_key_str).cloned() else {
            let self_hotp = hotp_max_from_record(&src_fields);
            apply_hotp_to_record_fields(&mut src_fields, self_hotp);
            let created = create_secret_from_record(
                dst,
                src,
                &src_key_str,
                mapped_icon.as_deref(),
                &src_fields,
            )
            .await?;
            existing_keys.insert(src_key_str.clone());
            by_key.insert(src_key_str, created.clone());
            secret_id_map.insert(src.id, created.id);
            report.created += 1;
            continue;
        };

        // Destination secret exists at this key: compare content fingerprints
        // (with HOTP counters already advanced to the monotonic maximum).
        let dst_fields = dst_field_dtos(dst, dst_secret.id).await?;
        let max_hotp = [
            hotp_max_from_dtos(&dst_fields),
            hotp_max_from_record(&src_fields),
        ]
        .into_iter()
        .flatten()
        .max();
        apply_hotp_to_record_fields(&mut src_fields, max_hotp);
        let mut dst_fields_adj: Vec<SecretFieldDto> =
            dst_fields.iter().map(clone_field_dto).collect();
        apply_hotp_to_dtos(&mut dst_fields_adj, max_hotp);

        // Trashed destination rows cannot be revealed; they never compare
        // equal and are handled by the restore-then-update path below.
        let dst_fp = if dst_secret.deleted_at.is_some() {
            None
        } else {
            Some(dst_secret_fingerprint(dst, &dst_secret, &dst_fields_adj).await?)
        };
        let src_fp = src_secret_fingerprint(src, mapped_icon.as_deref(), &src_fields);
        if dst_fp == Some(src_fp) {
            secret_id_map.insert(src.id, dst_secret.id);
            report.skipped += 1;
            continue;
        }

        let choose_incoming = match strategy {
            MergeStrategy::KeepBoth | MergeStrategy::PreferLocal => false,
            MergeStrategy::PreferIncoming => true,
            MergeStrategy::PreferNewer => src.updated_at > dst_secret.updated_at,
        };

        if choose_incoming {
            // Preserve the displaced destination version as a conflict copy
            // (only when it is live; a trashed row has nothing to preserve).
            if dst_secret.deleted_at.is_none() {
                let conflict_key = build_conflict_key(&src_key_str, ts_secs, &existing_keys)?;
                let _snap = create_secret_from_local(dst, &dst_secret, &conflict_key).await?;
                existing_keys.insert(conflict_key.clone());
                report.conflicts.push(SyncConflict {
                    key: parse_key(&src_key_str)?,
                    conflict_key: parse_key(&conflict_key)?,
                    path: src_key_str.clone(),
                    conflict_path: conflict_key,
                });
            }
            // Restore first when the destination row is trashed, then update in place.
            let mut current = dst_secret.clone();
            if current.deleted_at.is_some() {
                let _ = dst.restore_secret(current.id, current.row_version).await?;
                current = dst.get_secret(current.id).await?;
            }
            let updated =
                update_secret_from_record(dst, &current, src, mapped_icon.as_deref(), &src_fields)
                    .await?;
            by_key.insert(src_key_str.clone(), updated);
            secret_id_map.insert(src.id, dst_secret.id);
            report.updated += 1;
        } else {
            // Keep destination at the key; advance its HOTP counter monotonically.
            if dst_secret.deleted_at.is_none() {
                advance_dst_hotp(dst, &dst_secret, &dst_fields, max_hotp).await?;
            }
            let conflict_key = build_conflict_key(&src_key_str, ts_secs, &existing_keys)?;
            let created = create_secret_from_record(
                dst,
                src,
                &conflict_key,
                mapped_icon.as_deref(),
                &src_fields,
            )
            .await?;
            existing_keys.insert(conflict_key.clone());
            secret_id_map.insert(src.id, created.id);
            report.conflicts.push(SyncConflict {
                key: parse_key(&src_key_str)?,
                conflict_key: parse_key(&conflict_key)?,
                path: src_key_str.clone(),
                conflict_path: conflict_key,
            });
        }
    }

    // 6. Attachments (re-seal under destination DEK; deduplicate by name + SHA-256).
    for att in &archive.attachments {
        let Some(&dst_secret_id) = secret_id_map.get(&att.secret_id) else {
            continue;
        };
        let existing = dst.list_secret_attachments(dst_secret_id).await?;
        let mut skip = false;
        for meta in &existing {
            if meta.name.as_str() == att.name {
                let data = dst
                    .reveal_secret_attachment(dst_secret_id, meta.attachment_id)
                    .await?;
                let digest: [u8; 32] = Sha256::digest(data.expose()).into();
                skip = digest == att.sha256;
                break;
            }
        }
        if skip {
            continue;
        }
        match dst
            .put_secret_attachment(
                dst_secret_id,
                &att.name,
                att.filename.clone(),
                att.media_type.clone(),
                att.sort_order,
                att.data.expose(),
            )
            .await
        {
            Ok(_) => report.attachments_imported += 1,
            Err(ClientError::Store(StoreError::Conflict)) => {}
            Err(e) => return Err(e),
        }
    }

    // 7. Clean destination audit entry (never copy foreign audit rows).
    let audit = dst.make_audit(
        Some(vault_id),
        "vault.merge",
        Some("vault"),
        Some(vault_id),
        now,
    );
    dst.store().append_audit(audit).await?;

    if let Some(guard) = batch {
        guard.finish().await?;
    }

    Ok(report)
}

fn parse_key(raw: &str) -> Result<SecretKey, ClientError> {
    SecretKey::parse(raw).map_err(ClientError::from)
}

async fn merge_icons(
    dst: &LocalVaultClient,
    archive: &Vga2Archive,
    report: &mut MergeReport,
) -> Result<HashMap<String, String>, ClientError> {
    let mut existing = dst.list_icons().await?;
    let mut map = HashMap::new();
    for ic in &archive.icons {
        match ic.kind {
            vaelguard_core::VaultIconKind::BuiltIn => {
                if is_builtin_icon(&ic.id) {
                    map.insert(ic.id.clone(), ic.id.clone());
                }
            }
            vaelguard_core::VaultIconKind::CustomPng => {
                let Some(raw) = &ic.png_bytes else {
                    continue;
                };
                let norm = validate_and_normalize_icon(raw).map_err(|_| ClientError::Decode)?;
                if let Some(found) = existing.iter().find(|e| e.sha256 == Some(norm.sha256)) {
                    map.insert(ic.id.clone(), found.id.clone());
                } else {
                    let stored = dst.upsert_custom_icon(raw).await?;
                    map.insert(ic.id.clone(), stored.id.clone());
                    existing.push(stored);
                    report.icons_imported += 1;
                }
            }
        }
    }
    Ok(map)
}

fn map_icon_ref<'a>(
    src_icon_id: Option<&'a str>,
    icon_map: &'a HashMap<String, String>,
) -> Option<&'a str> {
    let ic = src_icon_id?;
    if is_builtin_icon(ic) {
        Some(ic)
    } else {
        icon_map.get(ic).map(String::as_str)
    }
}

async fn merge_templates(
    dst: &LocalVaultClient,
    archive: &Vga2Archive,
    report: &mut MergeReport,
) -> Result<(), ClientError> {
    for rec in &archive.templates {
        let dto = &rec.dto;
        match dst.get_template(&dto.secret_type, dto.revision).await {
            Ok(existing) => {
                let existing_dto = vaelguard_core::api::TemplateDto::from_manifest(&existing);
                if existing_dto == *dto {
                    continue;
                }
                // Published revisions are immutable: a diverging revision with
                // the same coordinates is never overwritten.
                report.skipped += 1;
            }
            Err(ClientError::Store(StoreError::NotFound)) => {
                let manifest = dto.to_manifest().map_err(|_| ClientError::Decode)?;
                dst.publish_template(&manifest).await?;
                report.templates_imported += 1;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

async fn merge_groups(
    dst: &LocalVaultClient,
    archive: &Vga2Archive,
    icon_map: &HashMap<String, String>,
    report: &mut MergeReport,
) -> Result<HashMap<Id, Id>, ClientError> {
    let mut by_prefix: HashMap<String, Id> = HashMap::new();
    for g in dst.list_groups().await? {
        by_prefix.insert(g.full_prefix.as_str().to_owned(), g.id);
    }
    let mut records: Vec<&crate::archive::Vga2GroupRecord> = archive.groups.iter().collect();
    records.sort_by_key(|g| g.full_prefix.matches('/').count());

    let mut map: HashMap<Id, Id> = HashMap::new();
    for rec in records {
        // Materialize any missing ancestors so the parent chain always exists.
        let created_ancestors = ensure_group_chain(dst, &rec.full_prefix, &mut by_prefix).await?;
        report.groups_created += created_ancestors;
        if let Some(&existing_id) = by_prefix.get(&rec.full_prefix) {
            map.insert(rec.id, existing_id);
            continue;
        }
        let parent_id = rec
            .full_prefix
            .rsplit_once('/')
            .and_then(|(parent, _)| by_prefix.get(parent).copied());
        let created: VaultGroup = dst
            .create_group(CreateGroupDto {
                id: None,
                parent_id,
                name: rec.name.clone(),
                slug: Some(rec.slug.clone()),
                icon_id: map_icon_ref(rec.icon_id.as_deref(), icon_map).map(str::to_owned),
                sort_order: rec.sort_order,
            })
            .await?;
        by_prefix.insert(rec.full_prefix.clone(), created.id);
        map.insert(rec.id, created.id);
        report.groups_created += 1;
    }
    Ok(map)
}

/// Ensure every ancestor prefix of `full_prefix` exists in `by_prefix`, creating
/// missing groups (named by their leaf segment). Returns the number created.
async fn ensure_group_chain(
    dst: &LocalVaultClient,
    full_prefix: &str,
    by_prefix: &mut HashMap<String, Id>,
) -> Result<usize, ClientError> {
    let segments: Vec<&str> = full_prefix.split('/').collect();
    let mut created = 0usize;
    let mut prefix = String::new();
    let mut parent_id: Option<Id> = None;
    for seg in &segments {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        if let Some(&id) = by_prefix.get(&prefix) {
            parent_id = Some(id);
            continue;
        }
        // Only ancestors are auto-created here; the leaf itself is created by
        // the caller with its real display name. Detect the leaf by checking
        // whether this prefix equals the full target.
        if prefix == full_prefix {
            break;
        }
        let group = dst
            .create_group(CreateGroupDto {
                id: None,
                parent_id,
                name: (*seg).to_owned(),
                slug: Some((*seg).to_owned()),
                icon_id: None,
                sort_order: 0,
            })
            .await?;
        by_prefix.insert(prefix.clone(), group.id);
        parent_id = Some(group.id);
        created += 1;
    }
    Ok(created)
}

// -- Secrets -------------------------------------------------------------------------

/// Manual clone for [`SecretFieldDto`] (the wire DTO intentionally has no `Clone`).
fn clone_field_dto(f: &SecretFieldDto) -> SecretFieldDto {
    SecretFieldDto {
        field_id: f.field_id,
        name: f.name.clone(),
        label: f.label.clone(),
        type_hint: f.type_hint,
        encrypted: f.encrypted,
        sort_order: f.sort_order,
        value: f.value.as_ref().map(WireSecretText::duplicate),
        sealed_value: f.sealed_value.clone(),
        seal_id: f.seal_id,
        key_id: f.key_id,
        outer_key_id: f.outer_key_id,
    }
}

fn record_field_to_dto(f: &Vga2FieldRecord) -> SecretFieldDto {
    SecretFieldDto {
        field_id: Some(f.field_id),
        name: f.name.clone(),
        label: f.label.clone(),
        type_hint: f.type_hint,
        encrypted: f.encrypted,
        sort_order: f.sort_order,
        value: Some(WireSecretText::new(f.value.clone())),
        sealed_value: None,
        seal_id: None,
        key_id: None,
        outer_key_id: None,
    }
}

async fn create_secret_from_record(
    dst: &LocalVaultClient,
    src: &Vga2SecretRecord,
    key: &str,
    icon_id: Option<&str>,
    fields: &[Vga2FieldRecord],
) -> Result<VaultSecret, ClientError> {
    let dto = CreateSecretDto {
        id: None,
        group_id: None,
        leaf_key: None,
        key: Some(key.to_owned()),
        create_missing_groups: true,
        secret_type: src.secret_type.clone(),
        template_revision: src.template_revision,
        url: src.url.clone(),
        username: src.username.clone(),
        icon_id: icon_id.map(str::to_owned),
        sort_order: src.sort_order,
        disabled: src.disabled,
        expires_at: match src.expires_at {
            Some(ts) => Some(format_rfc3339_micros(ts)?),
            None => None,
        },
        value: Some(WireSecretBytes::new(SecretBytes::from_slice(
            src.value.expose(),
        ))),
        notes: src.notes.as_ref().map(|n| WireSecretText::new(n.clone())),
        fields: fields.iter().map(record_field_to_dto).collect(),
        tags: src.tags.iter().map(Vga2Tag::to_dto).collect(),
        ..CreateSecretDto::default()
    };
    dst.create_secret(dto).await
}

async fn create_secret_from_local(
    dst: &LocalVaultClient,
    current: &VaultSecret,
    conflict_key: &str,
) -> Result<VaultSecret, ClientError> {
    let revealed = dst.reveal_secret(current.id).await?;
    let field_dtos = dst_field_dtos(dst, current.id).await?;
    let tags = dst
        .list_secret_tags(current.id)
        .await?
        .into_iter()
        .map(|t| SecretTagDto {
            key: t.tag_key,
            value: t.tag_value,
        })
        .collect();
    let dto = CreateSecretDto {
        id: None,
        group_id: None,
        leaf_key: None,
        key: Some(conflict_key.to_owned()),
        create_missing_groups: true,
        secret_type: current.secret_type.clone(),
        template_revision: current.template_revision,
        url: current.url.clone(),
        username: current.username.clone(),
        icon_id: current.icon_id.clone(),
        sort_order: current.sort_order,
        disabled: current.disabled,
        expires_at: match current.expires_at {
            Some(ts) => Some(format_rfc3339_micros(ts)?),
            None => None,
        },
        value: Some(WireSecretBytes::new(revealed.value)),
        notes: revealed.notes.map(WireSecretText::new),
        fields: field_dtos,
        tags,
        ..CreateSecretDto::default()
    };
    dst.create_secret(dto).await
}

async fn update_secret_from_record(
    dst: &LocalVaultClient,
    current: &VaultSecret,
    src: &Vga2SecretRecord,
    icon_id: Option<&str>,
    fields: &[Vga2FieldRecord],
) -> Result<VaultSecret, ClientError> {
    let dto = UpdateSecretDto {
        expected_row_version: current.row_version,
        group_id: None,
        leaf_key: None,
        key: Some(src.key.as_str().to_owned()),
        create_missing_groups: true,
        secret_type: Some(src.secret_type.clone()),
        template_revision: Some(src.template_revision),
        url: patch_opt_string(current.url.as_ref(), src.url.clone()),
        username: patch_opt_string(current.username.as_ref(), src.username.clone()),
        icon_id: patch_opt_string(current.icon_id.as_ref(), icon_id.map(str::to_owned)),
        sort_order: Some(src.sort_order),
        disabled: Some(src.disabled),
        expires_at: match src.expires_at {
            Some(ts) => PatchField::Set(format_rfc3339_micros(ts)?),
            None => PatchField::Clear,
        },
        value: Some(WireSecretBytes::new(SecretBytes::from_slice(
            src.value.expose(),
        ))),
        notes: match &src.notes {
            Some(n) => PatchField::Set(WireSecretText::new(n.clone())),
            None => PatchField::Clear,
        },
        fields: Some(
            fields
                .iter()
                .map(|f| SecretFieldUpdateDto::Set(Box::new(record_field_to_dto(f))))
                .collect(),
        ),
        tags: Some(src.tags.iter().map(Vga2Tag::to_dto).collect()),
        ..UpdateSecretDto::default()
    };
    dst.update_secret(current.id, dto).await
}

fn patch_opt_string(current: Option<&String>, incoming: Option<String>) -> PatchField<String> {
    if current == incoming.as_ref() {
        PatchField::Unchanged
    } else {
        match incoming {
            Some(v) => PatchField::Set(v),
            None => PatchField::Clear,
        }
    }
}

/// Destination field DTOs with revealed plaintext values (for fingerprints/copies).
async fn dst_field_dtos(
    dst: &LocalVaultClient,
    secret_id: Id,
) -> Result<Vec<SecretFieldDto>, ClientError> {
    let mut out = Vec::new();
    for row in dst.list_secret_fields(secret_id).await? {
        let text = dst.field_text(secret_id, &row).await?;
        out.push(SecretFieldDto {
            field_id: Some(row.field_id),
            name: row.field_key.as_str().to_owned(),
            label: row.label.clone(),
            type_hint: row.type_hint,
            encrypted: row.storage == vaelguard_core::FieldStorage::Sealed,
            sort_order: row.sort_order,
            value: Some(WireSecretText::new(text)),
            sealed_value: None,
            seal_id: None,
            key_id: None,
            outer_key_id: None,
        });
    }
    Ok(out)
}

fn hash_update(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn hash_opt_str(hasher: &mut Sha256, value: Option<&String>) {
    match value {
        Some(v) => {
            hasher.update([1u8]);
            hash_update(hasher, v.as_bytes());
        }
        None => hasher.update([0u8]),
    }
}

#[allow(clippy::too_many_arguments)]
fn fingerprint_parts(
    secret_type: &str,
    template_revision: i64,
    url: Option<&String>,
    username: Option<&String>,
    icon_id: Option<&str>,
    sort_order: i64,
    disabled: bool,
    expires_at: Option<Timestamp>,
    value: &[u8],
    notes: Option<&str>,
    mut fields: Vec<(String, Option<String>, String, bool, i64, String)>,
    mut tags: Vec<(String, String)>,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"vaelguard-merge-secret-v2\0");
    hash_update(&mut h, secret_type.as_bytes());
    h.update(template_revision.to_le_bytes());
    hash_opt_str(&mut h, url);
    hash_opt_str(&mut h, username);
    hash_opt_str(&mut h, icon_id.map(str::to_owned).as_ref());
    h.update(sort_order.to_le_bytes());
    h.update([u8::from(disabled)]);
    match expires_at {
        Some(ts) => {
            h.update([1u8]);
            let micros = vaelguard_core::timestamp_to_unix_micros(ts).unwrap_or(0);
            h.update(micros.to_le_bytes());
        }
        None => h.update([0u8]),
    }
    hash_update(&mut h, value);
    hash_opt_str(&mut h, notes.map(str::to_owned).as_ref());
    fields.sort();
    for (name, label, hint, encrypted, sort, text) in &fields {
        hash_update(&mut h, name.as_bytes());
        hash_opt_str(&mut h, label.as_ref());
        hash_update(&mut h, hint.as_bytes());
        h.update([u8::from(*encrypted)]);
        h.update(sort.to_le_bytes());
        hash_update(&mut h, text.as_bytes());
    }
    tags.sort();
    for (k, v) in &tags {
        hash_update(&mut h, k.as_bytes());
        hash_update(&mut h, v.as_bytes());
    }
    h.finalize().into()
}

async fn dst_secret_fingerprint(
    dst: &LocalVaultClient,
    secret: &VaultSecret,
    field_dtos: &[SecretFieldDto],
) -> Result<[u8; 32], ClientError> {
    let revealed = dst.reveal_secret(secret.id).await?;
    let tags = dst
        .list_secret_tags(secret.id)
        .await?
        .into_iter()
        .map(|t| (t.tag_key, t.tag_value))
        .collect();
    let fields = field_dtos
        .iter()
        .map(|f| {
            (
                f.name.clone(),
                f.label.clone(),
                f.type_hint.as_str().to_owned(),
                f.encrypted,
                f.sort_order,
                f.value
                    .as_ref()
                    .map_or_else(String::new, |v| v.as_secret().as_str().to_owned()),
            )
        })
        .collect();
    Ok(fingerprint_parts(
        &secret.secret_type,
        secret.template_revision,
        secret.url.as_ref(),
        secret.username.as_ref(),
        secret.icon_id.as_deref(),
        secret.sort_order,
        secret.disabled,
        secret.expires_at,
        revealed.value.expose(),
        revealed.notes.as_ref().map(SecretText::as_str),
        fields,
        tags,
    ))
}

fn src_secret_fingerprint(
    src: &Vga2SecretRecord,
    icon_id: Option<&str>,
    fields: &[Vga2FieldRecord],
) -> [u8; 32] {
    let field_parts = fields
        .iter()
        .map(|f| {
            (
                f.name.clone(),
                f.label.clone(),
                f.type_hint.as_str().to_owned(),
                f.encrypted,
                f.sort_order,
                f.value.as_str().to_owned(),
            )
        })
        .collect();
    fingerprint_parts(
        &src.secret_type,
        src.template_revision,
        src.url.as_ref(),
        src.username.as_ref(),
        icon_id,
        src.sort_order,
        src.disabled,
        src.expires_at,
        src.value.expose(),
        src.notes.as_ref().map(SecretText::as_str),
        field_parts,
        src.tags
            .iter()
            .map(|t| (t.key.clone(), t.value.clone()))
            .collect(),
    )
}

// -- Monotonic HOTP ----------------------------------------------------------------------

fn hotp_counter(text: &str) -> Option<u64> {
    let query = text.split('?').nth(1)?;
    for pair in query.split('&') {
        if let Some(v) = pair.strip_prefix("counter=") {
            return v.parse::<u64>().ok();
        }
    }
    None
}

fn with_hotp_counter(text: &str, counter: u64) -> String {
    let Some(qpos) = text.find('?') else {
        return text.to_owned();
    };
    let (head, query) = text.split_at(qpos + 1);
    let parts: Vec<String> = query
        .split('&')
        .map(|pair| {
            if pair.starts_with("counter=") {
                format!("counter={counter}")
            } else {
                pair.to_owned()
            }
        })
        .collect();
    format!("{head}{}", parts.join("&"))
}

fn hotp_max_from_record(fields: &[Vga2FieldRecord]) -> Option<u64> {
    fields
        .iter()
        .filter(|f| f.type_hint == FieldTypeHint::Hotp)
        .filter_map(|f| hotp_counter(f.value.as_str()))
        .max()
}

fn hotp_max_from_dtos(fields: &[SecretFieldDto]) -> Option<u64> {
    fields
        .iter()
        .filter(|f| f.type_hint == FieldTypeHint::Hotp)
        .filter_map(|f| {
            f.value
                .as_ref()
                .and_then(|v| hotp_counter(v.as_secret().as_str()))
        })
        .max()
}

fn apply_hotp_to_record_fields(fields: &mut [Vga2FieldRecord], max_counter: Option<u64>) {
    let Some(max) = max_counter else {
        return;
    };
    for f in fields.iter_mut() {
        if f.type_hint == FieldTypeHint::Hotp
            && hotp_counter(f.value.as_str()).is_some_and(|c| c < max)
        {
            f.value = SecretText::new(with_hotp_counter(f.value.as_str(), max));
        }
    }
}

fn apply_hotp_to_dtos(fields: &mut [SecretFieldDto], max_counter: Option<u64>) {
    let Some(max) = max_counter else {
        return;
    };
    for f in fields.iter_mut() {
        if f.type_hint == FieldTypeHint::Hotp
            && let Some(v) = &f.value
            && hotp_counter(v.as_secret().as_str()).is_some_and(|c| c < max)
        {
            let adjusted = with_hotp_counter(v.as_secret().as_str(), max);
            f.value = Some(WireSecretText::from_str_slice(&adjusted));
        }
    }
}

async fn advance_dst_hotp(
    dst: &LocalVaultClient,
    dst_secret: &VaultSecret,
    dst_fields: &[SecretFieldDto],
    max_counter: Option<u64>,
) -> Result<(), ClientError> {
    let Some(max) = max_counter else {
        return Ok(());
    };
    for f in dst_fields {
        if f.type_hint != FieldTypeHint::Hotp {
            continue;
        }
        let Some(value) = &f.value else {
            continue;
        };
        if hotp_counter(value.as_secret().as_str()).is_some_and(|c| c < max) {
            let mut dto = clone_field_dto(f);
            dto.value = Some(WireSecretText::from_str_slice(&with_hotp_counter(
                value.as_secret().as_str(),
                max,
            )));
            let _ = dst.put_secret_field(dst_secret.id, dto).await?;
            return Ok(());
        }
    }
    Ok(())
}

// -- Keys (direct store writes preserve exact VGPM2 bodies) ----------------------------

fn decode_key_body(rec: &Vga2KeyRecord) -> Result<Option<KeyBody>, ClientError> {
    match &rec.body_bytes {
        None => Ok(None),
        Some(raw) => {
            match Vgpm2Codec::decode_expected(raw.expose(), vaelguard_core::vgpm2_tag::KEY) {
                Ok(Vgpm2Payload::Key(body)) => Ok(Some(body)),
                _ => Err(ClientError::Decode),
            }
        }
    }
}

fn placeholder_key_body(rec: &Vga2KeyRecord) -> KeyBody {
    KeyBody {
        key_usage: rec.key_usage,
        visibility: rec.visibility,
        algorithm: rec.algorithm.clone(),
        format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(b"revoked-key")),
    }
}

async fn create_key_direct(
    dst: &LocalVaultClient,
    rec: &Vga2KeyRecord,
    name: &str,
) -> Result<VaultKeyMeta, ClientError> {
    let body = decode_key_body(rec)?;
    let (dek_id, epoch, dek) = dst.current_dek().await?;
    let key_id = Id::now_v7();
    let (private_cipher, seal_id, key_id_dek) = if rec.visibility == KeyVisibility::Private {
        let body = match body {
            Some(b) => b,
            None => placeholder_key_body(rec),
        };
        let seal_id = Id::now_v7();
        let cipher = dst.seal_key(&dek, dek_id, epoch, key_id, seal_id, body)?;
        (Some(cipher), Some(seal_id), Some(dek_id))
    } else {
        (None, None, None)
    };
    let key = VaultKey {
        vault_id: dst.vault_id(),
        id: key_id,
        name: name.to_owned(),
        description: rec.description.clone(),
        key_usage: rec.key_usage,
        key_kind: rec.key_kind,
        visibility: rec.visibility,
        algorithm: rec.algorithm.clone(),
        fingerprint: rec.fingerprint.clone(),
        public_blob: rec.public_blob.clone(),
        comment: rec.comment.clone(),
        private_cipher,
        seal_id,
        key_id_dek,
        outer_key_id: None,
        revoked_at: rec.revoked_at,
        disabled: rec.disabled,
        expires_at: rec.expires_at,
        deleted_at: None,
        created_at: rec.created_at,
        updated_at: rec.updated_at,
        row_version: 1,
    };
    key.validate()?;
    let audit = dst.make_audit(
        Some(dst.vault_id()),
        "key.create",
        Some("key"),
        Some(key_id),
        rec.updated_at,
    );
    dst.store()
        .create_key(dst.scope_id(), &key, Some(audit))
        .await?;
    Ok(key.meta())
}

async fn update_key_direct(
    dst: &LocalVaultClient,
    current: &VaultKey,
    rec: &Vga2KeyRecord,
) -> Result<VaultKeyMeta, ClientError> {
    let mut updated = current.clone();
    updated.description = rec.description.clone();
    updated.key_usage = rec.key_usage;
    updated.key_kind = rec.key_kind;
    updated.visibility = rec.visibility;
    updated.algorithm = rec.algorithm.clone();
    updated.fingerprint = rec.fingerprint.clone();
    updated.public_blob = rec.public_blob.clone();
    updated.comment = rec.comment.clone();
    updated.disabled = rec.disabled;
    updated.expires_at = rec.expires_at;
    if rec.visibility == KeyVisibility::Private
        && let Some(body) = decode_key_body(rec)?
    {
        let (dek_id, epoch, dek) = dst.current_dek().await?;
        let seal_id = Id::now_v7();
        updated.private_cipher =
            Some(dst.seal_key(&dek, dek_id, epoch, current.id, seal_id, body)?);
        updated.seal_id = Some(seal_id);
        updated.key_id_dek = Some(dek_id);
        updated.outer_key_id = None;
    }
    updated.updated_at = rec.updated_at;
    updated.validate()?;
    let audit = dst.make_audit(
        Some(dst.vault_id()),
        "key.update",
        Some("key"),
        Some(current.id),
        rec.updated_at,
    );
    dst.store()
        .update_key(dst.scope_id(), &updated, current.row_version, Some(audit))
        .await?;
    dst.get_key_meta(current.id).await
}

fn key_meta_equal(a: &VaultKeyMeta, rec: &Vga2KeyRecord) -> bool {
    a.name == rec.name
        && a.description == rec.description
        && a.key_usage == rec.key_usage
        && a.key_kind == rec.key_kind
        && a.visibility == rec.visibility
        && a.algorithm == rec.algorithm
        && a.fingerprint == rec.fingerprint
        && a.public_blob == rec.public_blob
        && a.comment == rec.comment
        && a.disabled == rec.disabled
        && a.expires_at == rec.expires_at
}

fn conflict_domain_name(name: &str, ts_secs: i64) -> String {
    let suffix = format!("-conflict-{ts_secs}");
    let max_base = 128usize.saturating_sub(suffix.len());
    let mut end = name.len().min(max_base);
    while end > 0 && !name.is_char_boundary(end) {
        end -= 1;
    }
    let base = name[..end].trim_end();
    if base.is_empty() {
        format!("item{suffix}")
    } else {
        format!("{base}{suffix}")
    }
}

async fn merge_keys(
    dst: &LocalVaultClient,
    archive: &Vga2Archive,
    strategy: MergeStrategy,
    ts_secs: i64,
    report: &mut MergeReport,
) -> Result<HashMap<Id, Id>, ClientError> {
    let mut by_name: HashMap<String, VaultKeyMeta> = HashMap::new();
    for meta in dst.list_keys(true).await? {
        by_name.insert(meta.name.clone(), meta);
    }
    let mut map: HashMap<Id, Id> = HashMap::new();

    for rec in &archive.keys {
        let src_revoked = rec.revoked_at.is_some() && rec.visibility == KeyVisibility::Private;
        let Some(current_meta) = by_name.get(&rec.name).cloned() else {
            let created = create_key_direct(dst, rec, &rec.name).await?;
            by_name.insert(rec.name.clone(), created.clone());
            map.insert(rec.id, created.id);
            report.keys_imported += 1;
            continue;
        };
        let dst_revoked =
            current_meta.revoked_at.is_some() && current_meta.visibility == KeyVisibility::Private;

        // Monotonic revocation: an incoming revocation always applies; a
        // destination revocation is never undone.
        if src_revoked && !dst_revoked {
            let _ = dst
                .revoke_key(current_meta.id, current_meta.row_version)
                .await?;
            report.keys_imported += 1;
            map.insert(rec.id, current_meta.id);
            if let Ok(fresh) = dst.get_key_meta(current_meta.id).await {
                by_name.insert(rec.name.clone(), fresh);
            }
            continue;
        }
        if dst_revoked {
            report.skipped += 1;
            map.insert(rec.id, current_meta.id);
            continue;
        }

        // Equality: metadata plus (for private keys) the revealed body bytes.
        let body_equal = if rec.visibility == KeyVisibility::Private {
            match (decode_key_body(rec), dst.reveal_key(current_meta.id).await) {
                (Ok(Some(src_body)), Ok(dst_body)) => {
                    let src_enc = Vgpm2Codec::encode(&Vgpm2Payload::Key(src_body))?;
                    let dst_enc = Vgpm2Codec::encode(&Vgpm2Payload::Key(dst_body))?;
                    Sha256::digest(src_enc.expose()) == Sha256::digest(dst_enc.expose())
                }
                _ => rec.body_bytes.is_none(),
            }
        } else {
            true
        };
        if key_meta_equal(&current_meta, rec) && body_equal {
            report.skipped += 1;
            map.insert(rec.id, current_meta.id);
            continue;
        }

        let choose_incoming = match strategy {
            MergeStrategy::KeepBoth | MergeStrategy::PreferLocal => false,
            MergeStrategy::PreferIncoming => true,
            MergeStrategy::PreferNewer => rec.updated_at > current_meta.updated_at,
        };
        if choose_incoming {
            // Preserve the destination key under a conflict name first.
            let conflict_name = conflict_domain_name(&rec.name, ts_secs);
            if !by_name.contains_key(&conflict_name) {
                let snap_rec = Vga2KeyRecord {
                    id: current_meta.id,
                    name: current_meta.name.clone(),
                    description: current_meta.description.clone(),
                    key_usage: current_meta.key_usage,
                    key_kind: current_meta.key_kind,
                    visibility: current_meta.visibility,
                    algorithm: current_meta.algorithm.clone(),
                    fingerprint: current_meta.fingerprint.clone(),
                    public_blob: current_meta.public_blob.clone(),
                    comment: current_meta.comment.clone(),
                    disabled: current_meta.disabled,
                    revoked_at: current_meta.revoked_at,
                    expires_at: current_meta.expires_at,
                    created_at: current_meta.created_at,
                    updated_at: current_meta.updated_at,
                    row_version: current_meta.row_version,
                    body_bytes: match dst.reveal_key(current_meta.id).await {
                        Ok(body) => Some(Vgpm2Codec::encode(&Vgpm2Payload::Key(body))?),
                        Err(_) => None,
                    },
                };
                let _ = create_key_direct(dst, &snap_rec, &conflict_name).await?;
            }
            // Re-fetch to pick up the current row_version after the snapshot write.
            let current = dst.get_key(current_meta.id).await?;
            let updated = update_key_direct(dst, &current, rec).await?;
            by_name.insert(rec.name.clone(), updated);
            map.insert(rec.id, current_meta.id);
            report.keys_imported += 1;
        } else {
            let conflict_name = conflict_domain_name(&rec.name, ts_secs);
            let created = create_key_direct(dst, rec, &conflict_name).await?;
            map.insert(rec.id, created.id);
            report.keys_imported += 1;
        }
    }
    Ok(map)
}

// -- Certs -------------------------------------------------------------------------------

fn cert_create_dto(
    rec: &Vga2CertRecord,
    name: &str,
    key_id: Option<Id>,
) -> Result<CreateCertDto, ClientError> {
    Ok(CreateCertDto {
        id: None,
        name: name.to_owned(),
        description: rec.description.clone(),
        encoding: rec.encoding,
        fingerprint: Some(rec.fingerprint.clone()),
        subject: rec.subject.clone(),
        issuer: rec.issuer.clone(),
        serial: rec.serial.clone(),
        not_before: format_rfc3339_micros(rec.not_before)?,
        not_after: format_rfc3339_micros(rec.not_after)?,
        key_id,
        leaf: Some(Base64Bytes(rec.leaf.clone())),
        chain: rec.chain.iter().map(|c| Base64Bytes(c.clone())).collect(),
        cert_cipher: None,
        seal_id: None,
        key_id_dek: None,
        outer_key_id: None,
        disabled: rec.disabled,
        expires_at: match rec.expires_at {
            Some(ts) => Some(format_rfc3339_micros(ts)?),
            None => None,
        },
    })
}

fn cert_meta_equal(a: &VaultCertMeta, rec: &Vga2CertRecord) -> bool {
    a.name == rec.name
        && a.description == rec.description
        && a.encoding == rec.encoding
        && a.fingerprint == rec.fingerprint
        && a.subject == rec.subject
        && a.issuer == rec.issuer
        && a.serial == rec.serial
        && a.not_before == rec.not_before
        && a.not_after == rec.not_after
        && a.disabled == rec.disabled
        && a.expires_at == rec.expires_at
}

async fn merge_certs(
    dst: &LocalVaultClient,
    archive: &Vga2Archive,
    strategy: MergeStrategy,
    ts_secs: i64,
    key_map: &HashMap<Id, Id>,
    report: &mut MergeReport,
) -> Result<(), ClientError> {
    let mut by_name: HashMap<String, VaultCertMeta> = HashMap::new();
    for meta in dst.list_certs(true).await? {
        by_name.insert(meta.name.clone(), meta);
    }

    for rec in &archive.certs {
        let mapped_key_id = rec.key_id.and_then(|kid| key_map.get(&kid).copied());
        let Some(current_meta) = by_name.get(&rec.name).cloned() else {
            let created = dst
                .create_cert(cert_create_dto(rec, &rec.name, mapped_key_id)?)
                .await?;
            by_name.insert(rec.name.clone(), created);
            report.certs_imported += 1;
            continue;
        };
        let body = dst.reveal_cert(current_meta.id).await?;
        let body_equal = body.leaf == rec.leaf && body.chain == rec.chain;
        if cert_meta_equal(&current_meta, rec) && body_equal && current_meta.key_id == mapped_key_id
        {
            report.skipped += 1;
            continue;
        }
        let choose_incoming = match strategy {
            MergeStrategy::KeepBoth | MergeStrategy::PreferLocal => false,
            MergeStrategy::PreferIncoming => true,
            MergeStrategy::PreferNewer => rec.updated_at > current_meta.updated_at,
        };
        if choose_incoming {
            // Preserve the destination cert under a conflict name first.
            let conflict_name = conflict_domain_name(&rec.name, ts_secs);
            if !by_name.contains_key(&conflict_name) {
                let snap = Vga2CertRecord {
                    id: current_meta.id,
                    name: current_meta.name.clone(),
                    description: current_meta.description.clone(),
                    encoding: current_meta.encoding,
                    fingerprint: current_meta.fingerprint.clone(),
                    subject: current_meta.subject.clone(),
                    issuer: current_meta.issuer.clone(),
                    serial: current_meta.serial.clone(),
                    not_before: current_meta.not_before,
                    not_after: current_meta.not_after,
                    key_id: current_meta.key_id,
                    disabled: current_meta.disabled,
                    expires_at: current_meta.expires_at,
                    created_at: current_meta.created_at,
                    updated_at: current_meta.updated_at,
                    row_version: current_meta.row_version,
                    leaf: body.leaf.clone(),
                    chain: body.chain.clone(),
                };
                let _ = dst
                    .create_cert(cert_create_dto(&snap, &conflict_name, snap.key_id)?)
                    .await?;
            }
            let fresh = dst.get_cert_meta(current_meta.id).await?;
            let dto = UpdateCertDto {
                expected_row_version: fresh.row_version,
                name: Some(rec.name.clone()),
                description: rec.description.clone(),
                encoding: Some(rec.encoding),
                fingerprint: Some(rec.fingerprint.clone()),
                subject: Some(rec.subject.clone()),
                issuer: Some(rec.issuer.clone()),
                serial: Some(rec.serial.clone()),
                not_before: Some(format_rfc3339_micros(rec.not_before)?),
                not_after: Some(format_rfc3339_micros(rec.not_after)?),
                key_id: mapped_key_id,
                leaf: Some(Base64Bytes(rec.leaf.clone())),
                chain: Some(rec.chain.iter().map(|c| Base64Bytes(c.clone())).collect()),
                cert_cipher: None,
                seal_id: None,
                key_id_dek: None,
                outer_key_id: None,
                disabled: Some(rec.disabled),
                expires_at: match rec.expires_at {
                    Some(ts) => Some(format_rfc3339_micros(ts)?),
                    None => None,
                },
            };
            let updated = dst.update_cert(current_meta.id, dto).await?;
            by_name.insert(rec.name.clone(), updated);
            report.certs_imported += 1;
        } else {
            let conflict_name = conflict_domain_name(&rec.name, ts_secs);
            let _ = dst
                .create_cert(cert_create_dto(rec, &conflict_name, mapped_key_id)?)
                .await?;
            report.certs_imported += 1;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflict_key_is_utf8_safe_and_bounded() {
        // Valid near-limit key: seven 128-byte groups + a 121-byte leaf = 1024 bytes.
        let group = "é".repeat(64); // 128 bytes at 2 bytes/char
        let mut long_base = (0..7).map(|_| group.as_str()).collect::<Vec<_>>().join("/");
        long_base.push('/');
        long_base.push_str(&"x".repeat(121));
        assert_eq!(long_base.len(), MAX_SECRET_KEY_BYTES);
        assert!(SecretKey::parse(&long_base).is_ok());
        let mut existing = HashSet::new();
        let candidate = build_conflict_key(&long_base, 1_700_000_000, &existing).unwrap();
        assert!(candidate.len() <= MAX_SECRET_KEY_BYTES);
        assert!(SecretKey::parse(&candidate).is_ok());
        existing.insert(candidate.clone());
        let second = build_conflict_key(&long_base, 1_700_000_000, &existing).unwrap();
        assert_ne!(candidate, second);
        assert!(SecretKey::parse(&second).is_ok());
    }

    #[test]
    fn conflict_key_appends_timestamp_suffix() {
        let existing = HashSet::new();
        let candidate = build_conflict_key("prod/db", 42, &existing).unwrap();
        assert_eq!(candidate, "prod/db-conflict-42");
        assert_eq!(
            build_conflict_path("prod/db", 42, &existing).unwrap(),
            candidate
        );
    }

    #[test]
    fn hotp_counter_parse_and_replace() {
        let uri = "otpauth://hotp/x?secret=ABC&counter=7";
        assert_eq!(hotp_counter(uri), Some(7));
        assert_eq!(
            with_hotp_counter(uri, 9),
            "otpauth://hotp/x?secret=ABC&counter=9"
        );
        assert_eq!(hotp_counter("otpauth://totp/x?secret=ABC"), None);
    }
}
