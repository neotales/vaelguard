//! Cross-vault metadata-only search, with no payload reveal calls.
#![forbid(unsafe_code)]

use super::api::{Api, num, text};
use super::{SlotOverride, TargetMode, open_local, resolve_target_mode};
use crate::factors::UnlockPasswordOverride;
use clap::ArgMatches;
use vaelguard::error::CliError;
use vaelguard_access::{SearchHitDto, SearchResponseDto, SearchTagDto};
use vaelguard_core::{Timestamp, VaultSecretKind, parse_rfc3339_micros};

/// Search metadata locally or remotely.
pub async fn handle(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    if text(args, "q").is_some_and(|s| s.len() > 256 || s.chars().any(char::is_control)) {
        return Err(CliError::InvalidArgs(
            "--q must be at most 256 bytes without controls".into(),
        ));
    }
    let result = if resolve_target_mode(root)? == TargetMode::Remote {
        let mut query = Vec::new();
        for key in ["q", "kind", "backend", "folder", "tag", "status", "sort"] {
            if let Some(value) = text(args, key) {
                query.push((key, value.into()));
            }
        }
        if let Some(v) = text(root, "vault") {
            query.push(("vault", v.into()));
        }
        if let Some(days) = num(args, "expiring") {
            query.push(("expiring_within_days", days.to_string()));
        }
        if let Some(limit) = num(args, "limit") {
            query.push(("limit", limit.to_string()));
        }
        Api::new(root, true)?
            .get::<SearchResponseDto>(&["search"], &query)
            .await?
    } else {
        local_search(root, args).await?
    };
    crate::output::emit(json, &result, |r| {
        let rows = r
            .hits
            .iter()
            .map(|h| {
                vec![
                    format!("{}:{}", h.source, h.source_name),
                    serde_json::to_value(h.kind)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default(),
                    h.path.clone(),
                    h.status.clone(),
                    h.expires_at.clone().unwrap_or_else(|| "-".into()),
                    h.uri.clone(),
                ]
            })
            .collect::<Vec<_>>();
        crate::output::table(
            &["SOURCE", "KIND", "PATH", "STATUS", "EXPIRES", "URI"],
            &rows,
        );
        if r.incomplete {
            eprintln!(
                "Remote results are bounded; narrow --backend or --folder for more specific results."
            );
        }
    })
}

#[allow(clippy::too_many_lines)]
async fn local_search(root: &ArgMatches, args: &ArgMatches) -> Result<SearchResponseDto, CliError> {
    let local = open_local(
        root,
        None,
        SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    let mut rows = Vec::new();
    let now = Timestamp::now_utc();
    let needle = text(args, "q").unwrap_or("").to_lowercase();
    for vault in local.list_vaults().await? {
        if text(args, "backend").is_some()
            || text(root, "vault")
                .is_some_and(|v| v != vault.slug.as_str() && v != vault.id.to_string())
        {
            continue;
        }
        for entry in local.list_secrets(vault.id, None, true, None).await? {
            let kind = if entry.secret_kind == VaultSecretKind::Certificate {
                "cert"
            } else {
                entry.secret_kind.as_str()
            };
            if text(args, "kind")
                .is_some_and(|k| k != "*" && k != kind && !(k == "certificate" && kind == "cert"))
            {
                continue;
            }
            if let Some(folder) = text(args, "folder") {
                if let Ok(id) = vaelguard_core::Id::parse_str(folder) {
                    if entry.folder_id != Some(id) {
                        continue;
                    }
                } else if entry.path != folder && !entry.path.starts_with(&format!("{folder}/")) {
                    continue;
                }
            }
            let detail = local.get_secret(vault.id, entry.id).await?;
            let expiry = detail
                .cert_meta
                .as_ref()
                .map(|c| c.not_after.as_str())
                .or(entry.expires_at.as_deref())
                .map(parse_rfc3339_micros)
                .transpose()?;
            let status = if entry.deleted_at.is_some() {
                "trashed"
            } else if detail
                .key_meta
                .as_ref()
                .is_some_and(|k| k.revoked_at.is_some())
            {
                "revoked"
            } else if entry.disabled {
                "disabled"
            } else if expiry.is_some_and(|e| e <= now) {
                "expired"
            } else {
                "live"
            };
            if text(args, "status").is_some_and(|s| s != status) {
                continue;
            }
            if let Some(days) = num(args, "expiring") {
                let end = now + std::time::Duration::from_secs(days * 86400);
                if !expiry.is_some_and(|e| e > now && e <= end) {
                    continue;
                }
            }
            let tags: Vec<SearchTagDto> = local
                .list_secret_tags(vault.id, entry.id)
                .await?
                .into_iter()
                .map(|t| SearchTagDto {
                    key: t.tag_key,
                    value: t.tag_value,
                })
                .collect();
            if let Some(raw) = text(args, "tag") {
                let (key, value) = raw
                    .split_once('=')
                    .map_or((raw, None), |(k, v)| (k, Some(v)));
                if !tags
                    .iter()
                    .any(|t| t.key == key && value.is_none_or(|v| t.value.as_deref() == Some(v)))
                {
                    continue;
                }
            }
            let mut matched = Vec::new();
            for (name, value) in [
                ("path", Some(entry.path.as_str())),
                ("title", entry.title.as_deref()),
                (
                    "subject",
                    detail.cert_meta.as_ref().map(|c| c.subject.as_str()),
                ),
                (
                    "issuer",
                    detail.cert_meta.as_ref().map(|c| c.issuer.as_str()),
                ),
                (
                    "fingerprint",
                    detail.key_meta.as_ref().map(|k| k.fingerprint.as_str()),
                ),
                (
                    "algorithm",
                    detail.key_meta.as_ref().map(|k| k.algorithm.as_str()),
                ),
            ] {
                if !needle.is_empty() && value.is_some_and(|v| v.to_lowercase().contains(&needle)) {
                    matched.push(name.into());
                }
            }
            if !needle.is_empty()
                && tags.iter().any(|t| {
                    t.key.to_lowercase().contains(&needle)
                        || t.value
                            .as_ref()
                            .is_some_and(|v| v.to_lowercase().contains(&needle))
                })
            {
                matched.push("tag".into());
            }
            if !needle.is_empty() && matched.is_empty() {
                continue;
            }
            let segment = match entry.secret_kind {
                VaultSecretKind::Certificate => "certificates",
                VaultSecretKind::Key => "keys",
                VaultSecretKind::Login => "logins",
                VaultSecretKind::Note => "notes",
                VaultSecretKind::Passkey => "passkeys",
                VaultSecretKind::Secret => "secrets",
            };
            let hit = SearchHitDto {
                source: "vault".into(),
                source_id: Some(vault.id.to_string()),
                source_name: vault.slug.as_str().into(),
                kind: serde_json::from_value(serde_json::json!(kind))
                    .map_err(|_| CliError::Json("invalid kind".into()))?,
                id: entry.id.to_string(),
                uri: format!("vg://{}/{segment}/{}", vault.slug.as_str(), entry.path),
                path: entry.path,
                title: entry.title,
                tags,
                expires_at: expiry
                    .map(vaelguard_core::format_rfc3339_micros)
                    .transpose()?,
                status: status.into(),
                matched,
            };
            rows.push((hit, entry.updated_at, expiry));
        }
    }
    rows.sort_by(|a, b| {
        let order = match text(args, "sort").unwrap_or("path") {
            "updated" => b.1.cmp(&a.1),
            "expiry" => a.2.is_none().cmp(&b.2.is_none()).then(a.2.cmp(&b.2)),
            "kind" => a.0.uri.split('/').nth(3).cmp(&b.0.uri.split('/').nth(3)),
            _ => a.0.path.cmp(&b.0.path),
        };
        order
            .then(a.0.path.cmp(&b.0.path))
            .then(a.0.source_name.cmp(&b.0.source_name))
            .then(a.0.id.cmp(&b.0.id))
    });
    rows.truncate(usize::try_from(num(args, "limit").unwrap_or(50)).unwrap_or(50));
    Ok(SearchResponseDto {
        hits: rows.into_iter().map(|r| r.0).collect(),
        incomplete: false,
    })
}
