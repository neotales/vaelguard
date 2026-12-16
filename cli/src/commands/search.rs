//! Cross-vault metadata-only search, with no payload reveal calls (Mark 2).
#![forbid(unsafe_code)]

use super::api::{num, text};
use super::{SlotOverride, TargetMode, open_local, resolve_local_group_id, resolve_target_mode};
use crate::factors::UnlockPasswordOverride;
use clap::ArgMatches;
use serde::Serialize;
use vaelguard::error::CliError;
use vaelguard_client::{RemoteSearchQuery, RemoteSearchResponse};
use vaelguard_core::{Timestamp, format_rfc3339_micros, parse_rfc3339_micros};

struct SearchRow {
    hit: SearchHitOut,
    updated: Timestamp,
    expiry: Option<Timestamp>,
}

#[derive(Serialize)]
struct SearchHitOut {
    source: String,
    kind: String,
    key: String,
    status: String,
    expires_at: Option<String>,
    vault: Option<String>,
}

#[derive(Serialize)]
struct SearchOut {
    hits: Vec<SearchHitOut>,
    incomplete: bool,
}

/// Search metadata locally or remotely.
pub async fn handle(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    if text(args, "q").is_some_and(|s| s.len() > 256 || s.chars().any(char::is_control)) {
        return Err(CliError::InvalidArgs(
            "--q must be at most 256 bytes without controls".into(),
        ));
    }
    let result = if resolve_target_mode(root)? == TargetMode::Remote {
        let client = super::connect_remote(root, true)?;
        let query = RemoteSearchQuery {
            query: text(args, "q").unwrap_or("").to_owned(),
            kind: text(args, "kind").map(str::to_owned),
            vault: text(root, "vault").map(str::to_owned),
            backend: text(args, "backend").map(str::to_owned),
            group: text(args, "group")
                .or_else(|| text(args, "folder"))
                .map(str::to_owned),
            secret_type: None,
            url_origin: None,
            tag: text(args, "tag").map(str::to_owned),
            status: text(args, "status").map(str::to_owned),
            expiring_within_days: num(args, "expiring")
                .map(|n| u32::try_from(n).unwrap_or(u32::MAX)),
            sort: text(args, "sort").map(str::to_owned),
            limit: num(args, "limit").map(|n| usize::try_from(n).unwrap_or(usize::MAX)),
        };
        let resp: RemoteSearchResponse = client.search(&query).await?;
        SearchOut {
            hits: resp
                .hits
                .into_iter()
                .map(|h| SearchHitOut {
                    source: "remote".into(),
                    kind: h.secret_type,
                    key: h.key,
                    status: "live".into(),
                    expires_at: None,
                    vault: h.vault_id.map(|v| v.to_string()),
                })
                .collect(),
            incomplete: resp.incomplete,
        }
    } else {
        local_search(root, args).await?
    };
    crate::output::emit(json, &result, |r| {
        let rows = r
            .hits
            .iter()
            .map(|h| {
                vec![
                    h.source.clone(),
                    h.kind.clone(),
                    h.key.clone(),
                    h.status.clone(),
                    h.expires_at.clone().unwrap_or_else(|| "-".into()),
                ]
            })
            .collect::<Vec<_>>();
        crate::output::table(&["SOURCE", "KIND", "KEY", "STATUS", "EXPIRES"], &rows);
        if r.incomplete {
            eprintln!(
                "Remote results may be bounded; narrow --backend or --group for more specific results."
            );
        }
    })
}

#[allow(clippy::too_many_lines)]
async fn local_search(root: &ArgMatches, args: &ArgMatches) -> Result<SearchOut, CliError> {
    let local = open_local(
        root,
        None,
        SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    let group_arg = text(args, "group").or_else(|| text(args, "folder"));
    let group_filter = match group_arg {
        Some(g) => resolve_local_group_id(&local, Some(g)).await?,
        None => None,
    };
    let group_prefix_filter = match group_arg {
        Some(g) if vaelguard_core::Id::parse_str(g).is_err() && g != "root" => {
            Some(g.trim_matches('/').to_owned())
        }
        _ => None,
    };
    let now = Timestamp::now_utc();
    let needle = text(args, "q").unwrap_or("").to_lowercase();
    let kind_filter = text(args, "kind");
    let status_filter = text(args, "status");
    let expiring_days = num(args, "expiring");
    let tag_filter = text(args, "tag");
    let sort = text(args, "sort").unwrap_or("path");

    let mut rows: Vec<SearchRow> = Vec::new();

    let want_secrets = !matches!(kind_filter, Some("cert" | "certificate" | "key"));
    if want_secrets {
        let groups = local.list_groups().await?;
        for row in local.list_secrets(true).await? {
            let prefix = row
                .group_id
                .and_then(|gid| groups.iter().find(|g| g.id == gid))
                .map(|g| g.full_prefix.as_str().to_owned());
            let key = match &prefix {
                Some(p) => format!("{p}/{}", row.leaf_key.as_str()),
                None => row.leaf_key.as_str().to_owned(),
            };
            let kind_ok = match kind_filter {
                None | Some("*" | "secret" | "secrets") => true,
                Some(k) => {
                    let lowered = k.to_ascii_lowercase();
                    let want = match lowered.as_str() {
                        "note" | "notes" | "passkey" | "pk" | "login" => "login",
                        other => other,
                    };
                    row.secret_type == want
                }
            };
            if !kind_ok {
                continue;
            }
            if group_arg.is_some() && row.group_id != group_filter {
                let prefix_match = group_prefix_filter
                    .as_ref()
                    .is_some_and(|gp| prefix.as_deref() == Some(gp.as_str()));
                if !prefix_match {
                    continue;
                }
            }
            let status = if row.deleted_at.is_some() {
                "trashed"
            } else if row.disabled {
                "disabled"
            } else if row.expires_at.is_some_and(|e| e <= now) {
                "expired"
            } else {
                "live"
            };
            if status_filter.is_some_and(|s| s != status) {
                continue;
            }
            if let Some(days) = expiring_days {
                let end = now + std::time::Duration::from_secs(days * 86400);
                if !row.expires_at.is_some_and(|e| e > now && e <= end) {
                    continue;
                }
            }
            let tags = local.list_secret_tags(row.id).await?;
            if let Some(raw) = tag_filter {
                let (key, value) = raw
                    .split_once('=')
                    .map_or((raw, None), |(k, v)| (k, Some(v)));
                if !tags
                    .iter()
                    .any(|t| t.tag_key == key && value.is_none_or(|v| t.tag_value == v))
                {
                    continue;
                }
            }
            if !needle.is_empty() {
                let haystacks: Vec<String> = [
                    Some(key.clone()),
                    Some(row.leaf_key.as_str().to_owned()),
                    row.username.clone(),
                    row.url.clone(),
                    Some(row.secret_type.clone()),
                ]
                .into_iter()
                .flatten()
                .chain(
                    tags.iter()
                        .map(|t| format!("{}={}", t.tag_key, t.tag_value)),
                )
                .collect();
                if !haystacks.iter().any(|h| h.to_lowercase().contains(&needle)) {
                    continue;
                }
            }
            rows.push(SearchRow {
                hit: SearchHitOut {
                    source: "local".into(),
                    kind: row.secret_type.clone(),
                    key,
                    status: status.into(),
                    expires_at: row.expires_at.map(format_rfc3339_micros).transpose()?,
                    vault: Some(local.vault_id().to_string()),
                },
                updated: row.updated_at,
                expiry: row.expires_at,
            });
        }
    }

    match kind_filter.map(str::to_ascii_lowercase).as_deref() {
        Some("cert" | "certificate" | "certs" | "certificates") => {
            for cert in local.list_certs(true).await? {
                let status = if cert.deleted_at.is_some() {
                    "trashed"
                } else if cert.disabled {
                    "disabled"
                } else if cert.expires_at.is_some_and(|e| e <= now) || cert.not_after <= now {
                    "expired"
                } else {
                    "live"
                };
                if status_filter.is_some_and(|s| s != status) {
                    continue;
                }
                if !needle.is_empty()
                    && !cert.name.to_lowercase().contains(&needle)
                    && !cert.subject.to_lowercase().contains(&needle)
                    && !cert.issuer.to_lowercase().contains(&needle)
                    && !cert.fingerprint.to_lowercase().contains(&needle)
                {
                    continue;
                }
                rows.push(SearchRow {
                    hit: SearchHitOut {
                        source: "local".into(),
                        kind: "cert".into(),
                        key: cert.name.clone(),
                        status: status.into(),
                        expires_at: Some(format_rfc3339_micros(cert.not_after)?),
                        vault: Some(local.vault_id().to_string()),
                    },
                    updated: cert.updated_at,
                    expiry: Some(cert.not_after),
                });
            }
        }
        Some("key" | "keys") => {
            for key_row in local.list_keys(true).await? {
                let status = if key_row.deleted_at.is_some() {
                    "trashed"
                } else if key_row.revoked_at.is_some() {
                    "revoked"
                } else if key_row.disabled {
                    "disabled"
                } else if key_row.expires_at.is_some_and(|e| e <= now) {
                    "expired"
                } else {
                    "live"
                };
                if status_filter.is_some_and(|s| s != status) {
                    continue;
                }
                if !needle.is_empty()
                    && !key_row.name.to_lowercase().contains(&needle)
                    && !key_row.algorithm.to_lowercase().contains(&needle)
                    && !key_row.fingerprint.to_lowercase().contains(&needle)
                {
                    continue;
                }
                rows.push(SearchRow {
                    hit: SearchHitOut {
                        source: "local".into(),
                        kind: "key".into(),
                        key: key_row.name.clone(),
                        status: status.into(),
                        expires_at: key_row.expires_at.map(format_rfc3339_micros).transpose()?,
                        vault: Some(local.vault_id().to_string()),
                    },
                    updated: key_row.updated_at,
                    expiry: key_row.expires_at,
                });
            }
        }
        _ => {}
    }

    let _ = parse_rfc3339_micros("2000-01-01T00:00:00Z");
    rows.sort_by(|a, b| {
        let order = match sort {
            "updated" => b.updated.cmp(&a.updated),
            "expiry" => a
                .expiry
                .is_none()
                .cmp(&b.expiry.is_none())
                .then(a.expiry.cmp(&b.expiry)),
            "kind" => a.hit.kind.cmp(&b.hit.kind),
            _ => a.hit.key.cmp(&b.hit.key),
        };
        order.then(a.hit.key.cmp(&b.hit.key))
    });
    let limit = usize::try_from(num(args, "limit").unwrap_or(50)).unwrap_or(50);
    rows.truncate(limit);
    Ok(SearchOut {
        hits: rows.into_iter().map(|r| r.hit).collect(),
        incomplete: false,
    })
}
