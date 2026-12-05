//! Non-destructive `.vgdb` and `VGA1` archive merge engine.
//!
//! Enforces:
//! - Monotonic key revocation (`revoked_at IS NOT NULL` wins under EVERY strategy)
//! - Monotonic HOTP counter (`max(local, incoming)`)
//! - Segmented folder path matching (supports `/` inside folder names)
//! - Re-validation of icons via `validate_and_normalize_icon`
//! - Re-sealing of entries and attachments under destination vault DEK with fresh nonces
//! - UTF-8-safe conflict path truncation (`<= 1024` bytes)
//! - Clean `"vault.merge"` audit entry in destination DB (never copies foreign `vault_audit` rows)

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use sha2::{Digest, Sha256};
use vaelguard_core::api::{Base64Bytes, CertMetaInputDto, KeyMetaInputDto};
use vaelguard_core::{
    Id, KeyBytes, MAX_FOLDER_DEPTH, MAX_VAULT_PATH_BYTES, Payload, PayloadCodec, SecretText,
    StoreError, Timestamp, VaultIconKind, VaultPath, VaultSecret, VaultSecretKind, VaultSlug,
    VaultStore, floor_micros, format_rfc3339_micros, is_builtin_icon,
};

use crate::archive::{
    Vga1Archive, Vga1FolderRecord, Vga1SecretRecord, build_vga1_archive_from_vault,
};
use crate::error::ClientError;
use crate::local::LocalVaultClient;
use crate::sync::SyncConflict;

type AttCache<'a> = HashMap<Id, Vec<(Cow<'a, str>, [u8; 32], u64)>>;

/// Conflict resolution strategy for [`merge_vgdb`] and [`merge_vga1_archive`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MergeStrategy {
    /// Keep local at `<path>` and save diverging incoming entry at `<path>-conflict-<ts>`.
    #[default]
    KeepBoth,
    /// Keep the entry with the newer `updated_at` timestamp at `<path>` and save older as conflict copy.
    PreferNewer,
    /// Keep local at `<path>` and save diverging incoming entry at `<path>-conflict-<ts>`.
    PreferLocal,
    /// Overwrite `<path>` with incoming (preserving local as conflict copy + version history).
    PreferIncoming,
}

/// Summary report returned by [`merge_vgdb`] and [`merge_vga1_archive`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MergeReport {
    /// Number of newly created items in destination vault.
    pub created: usize,
    /// Number of existing items overwritten/updated in destination vault.
    pub updated: usize,
    /// Number of identical items deduplicated/skipped.
    pub skipped: usize,
    /// Diverging items preserved as `<path>-conflict-<ts>` copies.
    pub conflicts: Vec<SyncConflict>,
    /// Number of folders created in destination vault.
    pub folders_created: usize,
    /// Number of custom icons imported into destination vault.
    pub icons_imported: usize,
    /// Number of attachments re-sealed and imported into destination vault.
    pub attachments_imported: usize,
    /// Number of item links imported into destination vault.
    pub links_imported: usize,
}

/// UTF-8-safe conflict path builder guaranteed to fit within `1024` bytes and pass [`VaultPath::parse`].
///
/// # Errors
/// Returns [`ClientError::Conflict`] if 100 collision suffixes all collide with existing paths.
pub fn build_conflict_path<S: std::hash::BuildHasher>(
    base_path: &str,
    ts_secs: i64,
    existing_paths: &HashSet<String, S>,
) -> Result<String, ClientError> {
    for suffix_idx in 0..=100usize {
        let suffix = if suffix_idx == 0 {
            format!("-conflict-{ts_secs}")
        } else {
            format!("-conflict-{ts_secs}-{suffix_idx}")
        };
        let max_base = MAX_VAULT_PATH_BYTES.saturating_sub(suffix.len());
        let mut end = base_path.len().min(max_base);
        while end > 0 && !base_path.is_char_boundary(end) {
            end -= 1;
        }
        let mut prefix = base_path[..end].trim_end_matches('/');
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
        if !existing_paths.contains(&candidate) && VaultPath::parse(&candidate).is_ok() {
            return Ok(candidate);
        }
    }
    Err(ClientError::Conflict)
}

/// Merge `vault_slug` from unlocked source `src` `.vgdb` into unlocked destination `dst` `.vgdb`.
///
/// Never copies foreign `vault_audit` rows; appends a single `"vault.merge"` audit entry in `dst`.
///
/// # Errors
/// Returns [`ClientError`] on lock, missing source vault, decryption, or DB failure.
pub async fn merge_vgdb(
    dst: &LocalVaultClient,
    src: &LocalVaultClient,
    vault_slug: &str,
    strategy: MergeStrategy,
) -> Result<MergeReport, ClientError> {
    merge_vgdb_with_options(dst, src, vault_slug, strategy, false).await
}

/// Merge `vault_slug` from unlocked source `src` `.vgdb` into unlocked destination `dst` `.vgdb`
/// with optional strict `require_fips` policy enforcement.
///
/// # Errors
/// Returns [`ClientError::FipsDisallowed`] when `dst` is FIPS and `src` is non-FIPS (or
/// `require_fips` is `true` and either DB is non-FIPS), or [`ClientError`] on lock/DB errors.
pub async fn merge_vgdb_with_options(
    dst: &LocalVaultClient,
    src: &LocalVaultClient,
    vault_slug: &str,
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
    let src_vault = src.get_vault_by_slug(vault_slug).await?;
    let archive = build_vga1_archive_from_vault(src, src_vault.id).await?;
    merge_vga1_archive_inner(dst, &archive, vault_slug, strategy).await
}

/// Merge a decoded [`Vga1Archive`] into `vault_slug` inside `dst`.
///
/// Creates the destination vault if `vault_slug` does not yet exist in `dst`.
///
/// # Errors
/// Returns [`ClientError`] on lock, `FIPS_MODE` refusal, invalid data, or DB failure.
pub async fn merge_vga1_archive(
    dst: &LocalVaultClient,
    archive: &Vga1Archive,
    vault_slug: &str,
    strategy: MergeStrategy,
) -> Result<MergeReport, ClientError> {
    if dst.is_fips_mode() {
        return Err(ClientError::FipsDisallowed(
            "VGA1 archive merge is disallowed in FIPS mode",
        ));
    }
    merge_vga1_archive_inner(dst, archive, vault_slug, strategy).await
}

#[allow(clippy::too_many_lines)]
async fn merge_vga1_archive_inner(
    dst: &LocalVaultClient,
    archive: &Vga1Archive,
    vault_slug: &str,
    strategy: MergeStrategy,
) -> Result<MergeReport, ClientError> {
    let _ = dst.require_mk()?;
    let batch = dst.begin_batch()?;
    let mut report = MergeReport::default();

    let dst_vault = match dst.get_vault_by_slug(vault_slug).await {
        Ok(v) => v,
        Err(ClientError::Store(StoreError::NotFound)) => {
            dst.create_vault(
                vault_slug,
                &archive.vault.name,
                archive.vault.description.as_deref(),
                archive.vault.kind,
            )
            .await?
        }
        Err(e) => return Err(e),
    };

    // 1. Icons (re-validate custom PNG bytes and deduplicate by SHA-256).
    let icon_map = merge_icons(dst, dst_vault.id, archive, &mut report).await?;

    // 2. Folders (segmented path matching, topological parent-first order).
    let folder_map = merge_folders(dst, dst_vault.id, archive, &icon_map, &mut report).await?;

    // 3. Secrets (dedup, conflict resolution, monotonic key revocation, monotonic HOTP counter).
    let mut item_id_map: HashMap<Id, Id> = HashMap::new();
    let dst_items = dst
        .store()
        .list_secrets(dst.tenant_id(), dst_vault.id, false)
        .await?;
    let mut by_kind_path: HashMap<(VaultSecretKind, String), VaultSecret> = HashMap::new();
    let mut existing_paths: HashSet<String> = HashSet::new();
    for it in dst_items {
        existing_paths.insert(it.path.as_str().to_owned());
        by_kind_path.insert((it.secret_kind, it.path.as_str().to_owned()), it);
    }

    let now = floor_micros(Timestamp::now_utc())?;
    let ts_secs = now.unix_timestamp();

    for src_item in &archive.items {
        let mapped_folder_id = src_item
            .folder_id
            .and_then(|fid| folder_map.get(&fid).copied());
        let mapped_icon_id = map_icon_ref(src_item.icon_id.as_deref(), &icon_map);
        let src_payload = PayloadCodec::decode_for_secret_kind(
            src_item.payload_bytes.expose(),
            src_item.secret_kind,
        )?;
        dst.validate_payload_for_fips(&src_payload)?;
        let src_revoked = src_item
            .key_meta
            .as_ref()
            .and_then(|km| km.revoked_at)
            .is_some();

        let key = (src_item.secret_kind, src_item.path.as_str().to_owned());
        let Some(dst_item) = by_kind_path.get(&key).cloned() else {
            let created = create_merged_secret(
                dst,
                dst_vault.id,
                mapped_folder_id,
                src_item.path.as_str(),
                mapped_icon_id,
                src_item,
                src_payload,
            )
            .await?;
            existing_paths.insert(created.path.as_str().to_owned());
            by_kind_path.insert(key, created.clone());
            item_id_map.insert(src_item.id, created.id);
            report.created += 1;
            continue;
        };

        // Destination secret exists at (secret_kind, path).
        let dst_dek = dst
            .unwrap_vault_dek(dst_vault.id, dst_item.dek_epoch)
            .await?;
        let dst_summary = LocalVaultClient::secret_to_summary_with_limits(
            &dst_item,
            &dst_dek,
            &dst.open_limits(),
        )?;
        let dst_tags = dst.list_secret_tags(dst_vault.id, dst_item.id).await?;

        let (dst_key_meta, dst_revoked) = if dst_item.secret_kind == VaultSecretKind::Key {
            match dst
                .store()
                .read_key_meta(dst.tenant_id(), dst_vault.id, dst_item.id)
                .await
            {
                Ok(km) => {
                    let rev = km.revoked_at.is_some();
                    (Some(km), rev)
                }
                Err(StoreError::NotFound) => (None, false),
                Err(e) => return Err(e.into()),
            }
        } else {
            (None, false)
        };

        // Monotonic key revocation: incoming revocation ALWAYS applies to destination.
        if src_revoked && !dst_revoked {
            let km_ver = dst_key_meta.as_ref().map_or(1, |km| km.row_version);
            let _ = dst
                .revoke_key_secret(dst_vault.id, dst_item.id, km_ver)
                .await?;
        }
        let effectively_revoked = dst_revoked || src_revoked;

        let dst_payload_opt = match dst
            .reveal_secret_payload_raw(dst_vault.id, dst_item.id, None, false)
            .await
        {
            Ok(p) => Some(p),
            Err(ClientError::KeyRevoked) => None,
            Err(e) => return Err(e),
        };

        // Monotonic HOTP counter across both versions.
        let src_hotp_counter = extract_hotp_counter(&src_payload);
        let dst_hotp_counter = dst_payload_opt.as_ref().and_then(extract_hotp_counter);
        let max_hotp = match (dst_hotp_counter, src_hotp_counter) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        let same_payload = match &dst_payload_opt {
            Some(dp) => {
                let dst_bytes = PayloadCodec::encode(dp)?;
                Sha256::digest(dst_bytes.expose())
                    == Sha256::digest(src_item.payload_bytes.expose())
            }
            None => effectively_revoked && dst_item.secret_kind == VaultSecretKind::Key,
        };

        let dst_cert_meta = if dst_item.secret_kind == VaultSecretKind::Certificate {
            match dst
                .store()
                .read_cert_meta(dst.tenant_id(), dst_vault.id, dst_item.id)
                .await
            {
                Ok(cm) => Some(cm),
                Err(StoreError::NotFound) => None,
                Err(e) => return Err(e.into()),
            }
        } else {
            None
        };

        let same_meta = secrets_metadata_equal(
            &dst_item,
            &dst_summary,
            &dst_tags,
            dst_key_meta.as_ref(),
            dst_cert_meta.as_ref(),
            src_item,
            mapped_folder_id,
            mapped_icon_id,
        );

        if same_payload && same_meta {
            item_id_map.insert(src_item.id, dst_item.id);
            if src_revoked && !dst_revoked {
                report.updated += 1;
            } else {
                report.skipped += 1;
            }
            continue;
        }

        // If destination key is already revoked, NEVER overwrite/unrevoke it; record conflict or skip.
        if effectively_revoked && dst_item.secret_kind == VaultSecretKind::Key {
            if src_revoked && !dst_revoked {
                report.updated += 1;
            } else {
                report.skipped += 1;
            }
            item_id_map.insert(src_item.id, dst_item.id);
            continue;
        }

        let choose_incoming = match strategy {
            MergeStrategy::KeepBoth | MergeStrategy::PreferLocal => false,
            MergeStrategy::PreferIncoming => true,
            MergeStrategy::PreferNewer => src_item.updated_at > dst_item.updated_at,
        };

        if choose_incoming {
            // Preserve displaced local version as a conflict snapshot.
            if let Some(dp) = dst_payload_opt {
                let conflict_path =
                    build_conflict_path(dst_item.path.as_str(), ts_secs, &existing_paths)?;
                let mut dst_key_in = dst_key_meta.as_ref().map(|km| KeyMetaInputDto {
                    key_usage: km.key_usage,
                    key_kind: km.key_kind,
                    visibility: km.visibility,
                    algorithm: km.algorithm.clone(),
                    fingerprint: km.fingerprint.clone(),
                    public_blob: km.public_blob.clone().map(Base64Bytes),
                    comment: km.comment.clone(),
                });
                let mut dst_cert_in = None;
                if dst_item.secret_kind == VaultSecretKind::Certificate
                    && let Ok(cm) = dst
                        .store()
                        .read_cert_meta(dst.tenant_id(), dst_vault.id, dst_item.id)
                        .await
                {
                    dst_cert_in = Some(CertMetaInputDto {
                        encoding: Some(cm.encoding),
                        fingerprint: Some(cm.fingerprint),
                        subject: cm.subject,
                        issuer: cm.issuer,
                        serial: cm.serial,
                        not_before: format_rfc3339_micros(cm.not_before)?,
                        not_after: format_rfc3339_micros(cm.not_after)?,
                    });
                }
                let _ = dst_key_in.as_mut();
                let snap_payload = apply_hotp_counter(dp, max_hotp);
                let snap = dst
                    .create_secret_payload(
                        dst_vault.id,
                        dst_item.folder_id,
                        &conflict_path,
                        dst_summary.title.as_deref(),
                        dst_summary.tags.clone(),
                        dst_summary.summary.as_deref(),
                        dst_item.icon_id.as_deref(),
                        dst_item.disabled,
                        dst_item.expires_at,
                        snap_payload,
                        dst_key_in.as_ref(),
                        dst_cert_in.as_ref(),
                    )
                    .await?;
                if !dst_tags.is_empty() {
                    let tag_pairs: Vec<(&str, Option<&str>)> = dst_tags
                        .iter()
                        .map(|t| (t.tag_key.as_str(), t.tag_value.as_deref()))
                        .collect();
                    let _ = dst
                        .set_secret_tags(dst_vault.id, snap.id, &tag_pairs)
                        .await?;
                }
                existing_paths.insert(conflict_path.clone());
                report.conflicts.push(SyncConflict {
                    secret_kind: dst_item.secret_kind,
                    path: dst_item.path.as_str().to_owned(),
                    conflict_path,
                });
            }

            let winning_payload = apply_hotp_counter(src_payload, max_hotp);
            let meta_tags: Vec<&str> = src_item.meta_tags.iter().map(SecretText::as_str).collect();
            let key_meta_in = src_item.key_meta_input();
            let cert_meta_in = src_item.cert_meta_input()?;
            let mut updated_item = dst
                .update_secret_payload_with_tags(
                    dst_vault.id,
                    dst_item.id,
                    mapped_folder_id,
                    src_item.path.as_str(),
                    (!src_item.title.is_empty()).then_some(src_item.title.as_str()),
                    &meta_tags,
                    (!src_item.summary.is_empty()).then_some(src_item.summary.as_str()),
                    winning_payload,
                    key_meta_in.as_ref(),
                    cert_meta_in.as_ref(),
                    dst_item.row_version,
                )
                .await?;
            if updated_item.icon_id.as_deref() != mapped_icon_id {
                let _ = dst
                    .set_secret_icon(
                        dst_vault.id,
                        updated_item.id,
                        mapped_icon_id,
                        updated_item.row_version,
                    )
                    .await?;
                updated_item.row_version += 1;
            }
            if updated_item.disabled != src_item.disabled
                || updated_item.expires_at != src_item.expires_at
            {
                let _ = dst
                    .set_secret_status(
                        dst_vault.id,
                        updated_item.id,
                        src_item.disabled,
                        src_item.expires_at,
                        updated_item.row_version,
                    )
                    .await?;
            }
            let tag_pairs: Vec<(&str, Option<&str>)> = src_item
                .tags
                .iter()
                .map(|t| (t.tag_key.as_str(), t.tag_value.as_deref()))
                .collect();
            let _ = dst
                .set_secret_tags(dst_vault.id, dst_item.id, &tag_pairs)
                .await?;
            item_id_map.insert(src_item.id, dst_item.id);
            report.updated += 1;
        } else {
            // Keep local at `<path>`, write incoming to `<path>-conflict-<ts>`.
            // Also if destination has HOTP and incoming had a higher HOTP counter, advance destination counter monotonically.
            if let (Some(dp), Some(max_c), Some(dst_c)) =
                (dst_payload_opt, max_hotp, dst_hotp_counter)
                && max_c > dst_c
            {
                let advanced = apply_hotp_counter(dp, Some(max_c));
                let _ = dst
                    .update_secret_payload(
                        dst_vault.id,
                        dst_item.id,
                        dst_item.folder_id,
                        dst_item.path.as_str(),
                        dst_summary.title.as_deref(),
                        dst_summary.tags.clone(),
                        dst_summary.summary.as_deref(),
                        advanced,
                        None,
                        None,
                        dst_item.row_version,
                    )
                    .await?;
            }

            let conflict_path =
                build_conflict_path(src_item.path.as_str(), ts_secs, &existing_paths)?;
            let incoming_payload = apply_hotp_counter(src_payload, max_hotp);
            let created_conflict = create_merged_secret(
                dst,
                dst_vault.id,
                mapped_folder_id,
                &conflict_path,
                mapped_icon_id,
                src_item,
                incoming_payload,
            )
            .await?;
            existing_paths.insert(conflict_path.clone());
            item_id_map.insert(src_item.id, created_conflict.id);
            report.conflicts.push(SyncConflict {
                secret_kind: src_item.secret_kind,
                path: src_item.path.as_str().to_owned(),
                conflict_path,
            });
        }
    }

    // 4. Attachments (re-seal with fresh IDs and ContextAad::attachment; deduplicate by filename+sha256).
    let mut att_cache: AttCache<'_> = HashMap::new();
    for att in &archive.attachments {
        let Some(&dst_item_id) = item_id_map.get(&att.secret_id) else {
            continue;
        };
        let cached = match att_cache.entry(dst_item_id) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                let metas = dst
                    .list_secret_attachments(dst_vault.id, dst_item_id)
                    .await?;
                let list = metas
                    .into_iter()
                    .map(|ea| {
                        (
                            Cow::Owned(ea.filename.as_str().to_owned()),
                            ea.sha256,
                            ea.byte_len,
                        )
                    })
                    .collect();
                e.insert(list)
            }
        };
        let att_len = att.data.len() as u64;
        let already_exists = cached.iter().any(|(fname, sha, len)| {
            *sha == att.sha256 && *len == att_len && fname.as_ref() == att.filename.as_str()
        });
        if already_exists {
            continue;
        }
        let _ = dst
            .put_secret_attachment(
                dst_vault.id,
                dst_item_id,
                att.filename.as_str(),
                &att.content_type,
                &att.data,
            )
            .await?;
        cached.push((Cow::Borrowed(att.filename.as_str()), att.sha256, att_len));
        report.attachments_imported += 1;
    }

    // 5. Links (remap item IDs; skip duplicates).
    for l in &archive.links {
        let (Some(&src_id), Some(&tgt_id)) =
            (item_id_map.get(&l.source_id), item_id_map.get(&l.target_id))
        else {
            continue;
        };
        match dst
            .create_link(
                dst_vault.id,
                l.link_kind,
                src_id,
                l.source_kind,
                tgt_id,
                l.target_kind,
            )
            .await
        {
            Ok(_) => report.links_imported += 1,
            Err(ClientError::Store(StoreError::Conflict)) => {}
            Err(e) => return Err(e),
        }
    }

    // 6. Clean destination audit entry (never copy foreign audit rows).
    let audit = dst.make_audit(
        Some(dst_vault.id),
        "vault.merge",
        Some("vault"),
        Some(dst_vault.id),
        now,
    );
    dst.store().append_audit(audit).await?;

    if let Some(guard) = batch {
        guard.finish().await?;
    }

    Ok(report)
}

async fn merge_icons(
    dst: &LocalVaultClient,
    dst_vault_id: Id,
    archive: &Vga1Archive,
    report: &mut MergeReport,
) -> Result<HashMap<String, String>, ClientError> {
    let mut existing = dst.list_icons(dst_vault_id).await?;
    let mut map = HashMap::new();
    for ic in &archive.icons {
        match ic.kind {
            VaultIconKind::BuiltIn => {
                if is_builtin_icon(&ic.id) {
                    map.insert(ic.id.clone(), ic.id.clone());
                }
            }
            VaultIconKind::CustomPng => {
                let Some(raw) = &ic.bytes else {
                    continue;
                };
                let norm = vaelguard_core::validate_and_normalize_icon(raw)
                    .map_err(|_| ClientError::Decode)?;
                if let Some(found) = existing.iter().find(|e| e.sha256 == Some(norm.sha256)) {
                    map.insert(ic.id.clone(), found.id.clone());
                } else {
                    let stored = dst
                        .upsert_custom_icon(
                            dst_vault_id,
                            ic.slug.as_ref().map(VaultSlug::as_str),
                            raw,
                        )
                        .await?;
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

async fn load_dst_folders_by_id(
    dst: &LocalVaultClient,
    dst_vault_id: Id,
) -> Result<HashMap<Id, (Option<Id>, String)>, ClientError> {
    let dst_folders = dst
        .store()
        .list_folders(dst.tenant_id(), dst_vault_id, false)
        .await?;
    let mut dst_by_id: HashMap<Id, (Option<Id>, String)> = HashMap::new();
    if !dst_folders.is_empty() {
        let key_slots = dst
            .store()
            .list_key_slots(dst.tenant_id(), dst_vault_id)
            .await?;
        let mut dek_cache: HashMap<u32, KeyBytes> = HashMap::new();
        for f in &dst_folders {
            let dek = dst.unwrap_vault_dek_cached(&key_slots, &mut dek_cache, f.dek_epoch)?;
            let dto = LocalVaultClient::folder_to_dto_with_limits(f, dek, &dst.open_limits())?;
            if let Some(name) = dto.name {
                dst_by_id.insert(f.id, (f.parent_id, name));
            }
        }
    }
    Ok(dst_by_id)
}

async fn merge_folders(
    dst: &LocalVaultClient,
    dst_vault_id: Id,
    archive: &Vga1Archive,
    icon_map: &HashMap<String, String>,
    report: &mut MergeReport,
) -> Result<HashMap<Id, Id>, ClientError> {
    let dst_by_id = load_dst_folders_by_id(dst, dst_vault_id).await?;
    let mut dst_by_segments: HashMap<Vec<Cow<'_, str>>, Id> = HashMap::new();
    for &fid in dst_by_id.keys() {
        let mut segs: Vec<Cow<'_, str>> = Vec::new();
        let mut cur = Some(fid);
        let mut visited = HashSet::new();
        while let Some(id) = cur {
            if visited.len() >= MAX_FOLDER_DEPTH || !visited.insert(id) {
                return Err(ClientError::Store(StoreError::Corrupt));
            }
            if let Some((parent, name)) = dst_by_id.get(&id) {
                segs.push(Cow::Borrowed(name.as_str()));
                cur = *parent;
            } else {
                break;
            }
        }
        segs.reverse();
        dst_by_segments.insert(segs, fid);
    }

    let src_by_id: HashMap<Id, &Vga1FolderRecord> =
        archive.folders.iter().map(|f| (f.id, f)).collect();
    let mut folder_map: HashMap<Id, Id> = HashMap::new();
    let mut remaining: Vec<&Vga1FolderRecord> = archive.folders.iter().collect();

    // Topological pass (max `MAX_FOLDER_DEPTH` depth).
    for _ in 0..MAX_FOLDER_DEPTH {
        if remaining.is_empty() {
            break;
        }
        let mut next_remaining = Vec::new();
        let mut progressed = false;
        for f in remaining {
            if f.parent_id == Some(f.id) {
                return Err(ClientError::InvalidInput("folder cycle in archive"));
            }
            let parent_ready = match f.parent_id {
                None => true,
                Some(pid) => folder_map.contains_key(&pid) || !src_by_id.contains_key(&pid),
            };
            if !parent_ready {
                next_remaining.push(f);
                continue;
            }
            progressed = true;
            let segs = folder_segments_src(f.id, &src_by_id)?;
            if let Some(&existing_id) = dst_by_segments.get(&segs) {
                folder_map.insert(f.id, existing_id);
                continue;
            }
            let mapped_parent = f.parent_id.and_then(|pid| folder_map.get(&pid).copied());
            let icon_text = (!f.icon.is_empty()).then_some(f.icon.as_str());
            let notes_text = (!f.notes.is_empty()).then_some(f.notes.as_str());
            let created = dst
                .create_group(
                    dst_vault_id,
                    mapped_parent,
                    f.name.as_str(),
                    icon_text,
                    notes_text,
                )
                .await?;
            if let Some(mapped_icon) = map_icon_ref(f.icon_id.as_deref(), icon_map) {
                let _ = dst
                    .set_group_icon(
                        dst_vault_id,
                        created.id,
                        Some(mapped_icon),
                        created.row_version,
                    )
                    .await?;
            }
            dst_by_segments.insert(segs, created.id);
            folder_map.insert(f.id, created.id);
            report.folders_created += 1;
        }
        if !progressed {
            return Err(ClientError::InvalidInput("folder cycle in archive"));
        }
        remaining = next_remaining;
    }

    if !remaining.is_empty() {
        return Err(ClientError::InvalidInput(
            "folder nesting exceeds max depth or contains cycle",
        ));
    }

    Ok(folder_map)
}

fn folder_segments_src<'a>(
    id: Id,
    map: &HashMap<Id, &'a Vga1FolderRecord>,
) -> Result<Vec<Cow<'a, str>>, ClientError> {
    let mut segs = Vec::new();
    let mut cur = Some(id);
    let mut visited = HashSet::new();
    while let Some(fid) = cur {
        if visited.len() >= MAX_FOLDER_DEPTH || !visited.insert(fid) {
            return Err(ClientError::InvalidInput(
                "folder cycle or max depth exceeded in archive",
            ));
        }
        let Some(rec) = map.get(&fid) else { break };
        segs.push(Cow::Borrowed(rec.name.as_str()));
        cur = rec.parent_id;
    }
    segs.reverse();
    Ok(segs)
}

async fn create_merged_secret(
    dst: &LocalVaultClient,
    dst_vault_id: Id,
    folder_id: Option<Id>,
    path: &str,
    icon_id: Option<&str>,
    src_item: &Vga1SecretRecord,
    payload: Payload,
) -> Result<VaultSecret, ClientError> {
    let meta_tags: Vec<&str> = src_item.meta_tags.iter().map(SecretText::as_str).collect();
    let key_meta_in = src_item.key_meta_input();
    let cert_meta_in = src_item.cert_meta_input()?;
    let key_revoked_at = src_item.key_meta.as_ref().and_then(|km| km.revoked_at);
    let created = dst
        .create_secret_payload_with_revoked_at(
            dst_vault_id,
            folder_id,
            path,
            (!src_item.title.is_empty()).then_some(src_item.title.as_str()),
            &meta_tags,
            (!src_item.summary.is_empty()).then_some(src_item.summary.as_str()),
            icon_id,
            src_item.disabled,
            src_item.expires_at,
            payload,
            key_meta_in.as_ref(),
            cert_meta_in.as_ref(),
            key_revoked_at,
        )
        .await?;
    if !src_item.tags.is_empty() {
        let tag_pairs: Vec<(&str, Option<&str>)> = src_item
            .tags
            .iter()
            .map(|t| (t.tag_key.as_str(), t.tag_value.as_deref()))
            .collect();
        let _ = dst
            .set_secret_tags(dst_vault_id, created.id, &tag_pairs)
            .await?;
    }
    Ok(created)
}

#[allow(clippy::too_many_arguments)]
fn secrets_metadata_equal(
    dst_item: &VaultSecret,
    dst_summary: &vaelguard_core::api::SecretSummaryDto,
    dst_tags: &[vaelguard_core::VaultSecretTag],
    dst_key_meta: Option<&vaelguard_core::VaultKeyMeta>,
    dst_cert_meta: Option<&vaelguard_core::VaultCertMeta>,
    src_item: &Vga1SecretRecord,
    mapped_folder_id: Option<Id>,
    mapped_icon_id: Option<&str>,
) -> bool {
    let dst_title = dst_summary.title.as_deref().unwrap_or("");
    let dst_sum = dst_summary.summary.as_deref().unwrap_or("");
    if dst_title != src_item.title.as_str()
        || dst_sum != src_item.summary.as_str()
        || dst_item.disabled != src_item.disabled
        || dst_item.expires_at != src_item.expires_at
        || dst_item.folder_id != mapped_folder_id
        || dst_item.icon_id.as_deref() != mapped_icon_id
    {
        return false;
    }

    let mut dst_meta_tags: Vec<&str> = dst_summary.tags.iter().map(String::as_str).collect();
    let mut src_meta_tags: Vec<&str> = src_item
        .meta_tags
        .iter()
        .map(vaelguard_core::SecretText::as_str)
        .collect();
    dst_meta_tags.sort_unstable();
    src_meta_tags.sort_unstable();
    if dst_meta_tags != src_meta_tags {
        return false;
    }

    let key_meta_eq = match (dst_key_meta, src_item.key_meta.as_ref()) {
        (None, None) => true,
        (Some(d), Some(s)) => {
            d.key_usage == s.key_usage
                && d.visibility == s.visibility
                && d.algorithm == s.algorithm
                && d.fingerprint == s.fingerprint
                && d.public_blob == s.public_blob
                && d.comment == s.comment
                && d.revoked_at == s.revoked_at
        }
        _ => false,
    };
    if !key_meta_eq {
        return false;
    }

    let cert_meta_eq = match (dst_cert_meta, src_item.cert_meta.as_ref()) {
        (None, None) => true,
        (Some(d), Some(s)) => {
            d.encoding == s.encoding
                && d.fingerprint == s.fingerprint
                && d.subject == s.subject
                && d.issuer == s.issuer
                && d.serial == s.serial
                && d.not_before == s.not_before
                && d.not_after == s.not_after
        }
        _ => false,
    };
    if !cert_meta_eq {
        return false;
    }

    let mut dst_tag_set: Vec<(&str, Option<&str>)> = dst_tags
        .iter()
        .map(|t| (t.tag_key.as_str(), t.tag_value.as_deref()))
        .collect();
    let mut src_tag_set: Vec<(&str, Option<&str>)> = src_item
        .tags
        .iter()
        .map(|t| (t.tag_key.as_str(), t.tag_value.as_deref()))
        .collect();
    dst_tag_set.sort_unstable();
    src_tag_set.sort_unstable();
    dst_tag_set == src_tag_set
}

const fn extract_hotp_counter(payload: &Payload) -> Option<u64> {
    match payload {
        Payload::Extended { hotp: Some(h), .. } => Some(h.counter),
        _ => None,
    }
}

fn apply_hotp_counter(payload: Payload, counter: Option<u64>) -> Payload {
    let Some(c) = counter else {
        return payload;
    };
    match payload {
        Payload::Extended {
            inner,
            custom_fields,
            hotp: Some(mut h),
            urls,
            notes,
        } => {
            h.counter = c;
            Payload::Extended {
                inner,
                custom_fields,
                hotp: Some(h),
                urls,
                notes,
            }
        }
        other => other,
    }
}
