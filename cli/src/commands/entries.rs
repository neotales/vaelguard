//! Succinct root entry commands (`ls`, `show`, `get`, `set`, `mv`, `rm`, `gen`, `otp`, `leak`).

use std::collections::{HashMap, HashSet};
use std::io::{IsTerminal as _, Write as _};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::ArgMatches;
use serde::Serialize;
use vaelguard::error::CliError;
use vaelguard::fs_safe::read_bounded_regular_file;
use vaelguard_client::{
    ClientError, LocalVaultClient, RevealedLocalSecret, check_password_offline,
};
use vaelguard_core::api::{
    CreateSecretDto, RevealSecretRequestDto, SecretFieldDto, SecretFieldUpdateDto,
    SecretSummaryDto, SecretTagDto, UpdateSecretDto, WireSecretBytes, WireSecretText,
};
use vaelguard_core::{
    FieldTypeHint, Id, PatchField, PathSegment, SecretAddressWrite, SecretBytes, SecretKey,
    SecretText, VaultSecret, format_rfc3339_micros,
};
use vaelguard_daemon::{DaemonRequest, DaemonResponse};
use vaelguard_seal::{
    BreachHashSplit, BreachResult, MAX_HIBP_RANGE_BODY_BYTES, PassphraseGenConfig,
    PasswordGenConfig, generate_passphrase, generate_password, parse_hibp_range_response,
    sha1_prefix_and_suffix,
};
use zeroize::Zeroizing;

use crate::commands::{
    TargetClient, TargetMode, copy_to_clipboard, ensure_local_only, open_local, open_target,
    resolve_daemon_vault_slug, resolve_local_db_context, resolve_local_group_id,
    resolve_local_secret, resolve_remote_group_id, resolve_remote_secret, resolve_remote_vault,
    resolve_target_mode, try_connect_unlocked_daemon,
};
use crate::factors::{
    MAX_SECRET_STDIN_BYTES, UnlockPasswordOverride, prompt_secret_bytes, read_env_secret_bytes,
    read_env_secret_text, read_stdin_bytes,
};
use crate::output::{emit, write_raw_stdout};

#[derive(Serialize)]
struct ShowCustomFieldMeta {
    name: String,
    kind: &'static str,
}

#[derive(Serialize)]
struct ShowAttachmentMeta {
    id: Id,
    name: String,
    filename: Option<String>,
    content_type: Option<String>,
    byte_len: u64,
}

#[derive(Serialize)]
#[allow(clippy::struct_excessive_bools)]
struct ShowMetadataOut {
    id: Id,
    vault_id: Id,
    secret_type: String,
    key: String,
    leaf_key: String,
    url: Option<String>,
    username: Option<String>,
    icon_id: Option<String>,
    group: Option<String>,
    group_id: Option<Id>,
    tags: Vec<String>,
    custom_fields: Vec<ShowCustomFieldMeta>,
    attachments: Vec<ShowAttachmentMeta>,
    totp_field_present: bool,
    hotp_counter_present: bool,
    passkey_credential_present: bool,
    row_version: u64,
    disabled: bool,
    expires_at: Option<String>,
}

#[derive(Serialize)]
struct ClipOut {
    copied: bool,
    ttl_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    entropy_bits: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remaining_secs: Option<u16>,
}

#[derive(Serialize)]
struct GenOut {
    mode: &'static str,
    secret: WireSecretText,
    entropy_bits: f64,
}

#[derive(Serialize)]
struct OtpOut {
    kind: &'static str,
    code: WireSecretText,
    #[serde(skip_serializing_if = "Option::is_none")]
    remaining_secs: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    period_secs: Option<u16>,
}

#[derive(Serialize)]
struct LeakSecretOut {
    secret_id: Id,
    key: String,
    secret_type: String,
    compromised: bool,
    count: u64,
}

#[derive(Serialize)]
struct MvOut {
    id: Id,
    leaf_key: String,
    row_version: u64,
    sync_seq: u64,
}

#[derive(Serialize)]
struct RmOut {
    secret_id: Id,
    purged: bool,
}

/// A revealed secret normalized across local/remote clients for field extraction.
pub struct RevealedView {
    /// Primary value bytes.
    pub value: SecretBytes,
    /// Plaintext notes, when present.
    pub notes: Option<SecretText>,
    /// Plaintext username header, when present.
    pub username: Option<String>,
    /// Plaintext URL header, when present.
    pub url: Option<String>,
    /// Custom fields as `(field_key, value)` pairs.
    pub fields: Vec<(String, SecretText)>,
}

/// Extract a field value from a revealed view.
///
/// Selector semantics (Mark 2): `None`/`value` = primary value; `username`/`url`/`notes`
/// = common targets; otherwise a custom field key (template aliases resolved by callers).
///
/// # Errors
/// Returns [`CliError::InvalidArgs`] when the selector is unknown.
pub fn extract_revealed_field(
    view: &RevealedView,
    field: Option<&str>,
) -> Result<SecretBytes, CliError> {
    match field {
        None | Some("value") => Ok(SecretBytes::from_slice(view.value.expose())),
        Some("username") => match &view.username {
            Some(u) => Ok(SecretBytes::from_slice(u.as_bytes())),
            None => Err(CliError::InvalidArgs("secret has no username".to_owned())),
        },
        Some("url") => match &view.url {
            Some(u) => Ok(SecretBytes::from_slice(u.as_bytes())),
            None => Err(CliError::InvalidArgs("secret has no url".to_owned())),
        },
        Some("notes" | "note") => match &view.notes {
            Some(n) => Ok(SecretBytes::from_slice(n.as_bytes())),
            None => Err(CliError::InvalidArgs("secret has no notes".to_owned())),
        },
        Some(name) => view
            .fields
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| SecretBytes::from_slice(v.as_bytes()))
            .ok_or_else(|| CliError::InvalidArgs(format!("unknown field '{name}'"))),
    }
}

async fn reveal_local_view(
    local: &LocalVaultClient,
    row: &VaultSecret,
    version: Option<u64>,
) -> Result<RevealedView, CliError> {
    let revealed: RevealedLocalSecret = match version {
        Some(v) => local.reveal_secret_version(row.id, v).await?,
        None => local.reveal_secret(row.id).await?,
    };
    Ok(RevealedView {
        value: revealed.value,
        notes: revealed.notes,
        username: row.username.clone(),
        url: row.url.clone(),
        fields: revealed
            .fields
            .into_iter()
            .map(|f| (f.field_key, f.value))
            .collect(),
    })
}

async fn full_key_string(local: &LocalVaultClient, row: &VaultSecret) -> String {
    match local.list_groups().await {
        Ok(groups) => {
            let prefix = row
                .group_id
                .and_then(|gid| groups.iter().find(|g| g.id == gid))
                .map(|g| &g.full_prefix);
            row.key(prefix).map_or_else(
                |_| row.leaf_key.as_str().to_owned(),
                |k| k.as_str().to_owned(),
            )
        }
        Err(_) => row.leaf_key.as_str().to_owned(),
    }
}

/// Handle `vaelguard ls [query]`.
pub async fn handle_ls(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    let query = args.get_one::<String>("query").map(String::as_str);
    let group_arg = args.get_one::<String>("group").map(String::as_str);
    let tag_arg = args.get_one::<String>("tag").map(String::as_str);
    let kind_arg = args.get_one::<String>("kind").map(String::as_str);
    let include_deleted = args.get_flag("include-deleted");

    if resolve_target_mode(root)? == TargetMode::Remote {
        let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
        let TargetClient::Remote(remote) = target else {
            unreachable!();
        };
        let vault_ref = root.get_one::<String>("vault").map(String::as_str);
        let vault_dto = resolve_remote_vault(&remote, vault_ref).await?;
        return ls_remote(
            root,
            &remote,
            vault_dto.id,
            kind_arg,
            include_deleted,
            query,
            group_arg,
            tag_arg,
            json,
        )
        .await;
    }

    // Passwordless daemon fast path: when the daemon already holds this
    // `.vgdb` unlocked and no unlock factors were supplied, list through it
    // instead of requiring a fresh direct unlock.
    let is_cert_or_key = matches!(
        kind_arg.map(str::to_ascii_lowercase).as_deref(),
        Some("cert" | "certs" | "certificate" | "certificates" | "key" | "keys")
    );
    if !is_cert_or_key
        && let Ok((db_path, _, _)) = resolve_local_db_context(root)
        && let Some((mut client, canon)) = try_connect_unlocked_daemon(root, &db_path).await
    {
        let vault_slug = resolve_daemon_vault_slug(root, &mut client, &canon).await?;
        let DaemonResponse::SecretsList(mut items) = client
            .request(&DaemonRequest::ListSecrets {
                db_path: canon,
                vault_slug,
                secret_type: None,
                include_deleted,
                query: None,
            })
            .await?
        else {
            return Err(CliError::Io(
                "unexpected daemon ListSecrets response".to_owned(),
            ));
        };
        if let Some(t) = tag_arg {
            items.retain(|s| s.tags.iter().any(|tag| tag.as_pair() == t || tag.key == t));
        }
        if let Some(g) = group_arg {
            // Direct children only: the remainder after `<group>/` has no `/`.
            let prefix = format!("{}/", g.trim_matches('/'));
            items.retain(|s| {
                s.key
                    .strip_prefix(&prefix)
                    .is_some_and(|rest| !rest.contains('/'))
            });
        }
        if let Some(k) = kind_arg
            && !matches!(k.to_ascii_lowercase().as_str(), "secret" | "secrets")
        {
            let want = normalize_kind_filter(k);
            items.retain(|s| s.secret_type == want);
        }
        if let Some(q) = query {
            items.retain(|s| s.leaf_key.contains(q));
        }
        return emit_secret_table(json, &items);
    }

    let local = open_local(
        root,
        None,
        crate::commands::SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    ls_local(
        &local,
        kind_arg,
        include_deleted,
        query,
        group_arg,
        tag_arg,
        json,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn ls_remote(
    root: &ArgMatches,
    remote: &vaelguard_client::RemoteClient,
    vault_id: Id,
    kind_arg: Option<&str>,
    include_deleted: bool,
    query: Option<&str>,
    group_arg: Option<&str>,
    tag_arg: Option<&str>,
    json: bool,
) -> Result<(), CliError> {
    let _ = root;
    match kind_arg.map(str::to_ascii_lowercase).as_deref() {
        Some("cert" | "certs" | "certificate" | "certificates") => {
            let certs = remote.list_certs(vault_id, include_deleted).await?;
            let rows: Vec<_> = certs
                .iter()
                .filter(|c| query.is_none_or(|q| c.name.contains(q)))
                .map(|c| {
                    vec![
                        c.id.to_string(),
                        "cert".to_owned(),
                        c.name.clone(),
                        c.fingerprint.clone(),
                        c.row_version.to_string(),
                    ]
                })
                .collect();
            if json {
                return emit(true, &certs, |_| {});
            }
            crate::output::table(&["ID", "KIND", "NAME", "FINGERPRINT", "VERSION"], &rows);
            return Ok(());
        }
        Some("key" | "keys") => {
            let keys = remote.list_keys(vault_id, include_deleted).await?;
            let rows: Vec<_> = keys
                .iter()
                .filter(|k| query.is_none_or(|q| k.name.contains(q)))
                .map(|k| {
                    vec![
                        k.id.to_string(),
                        "key".to_owned(),
                        k.name.clone(),
                        k.algorithm.clone(),
                        k.row_version.to_string(),
                    ]
                })
                .collect();
            if json {
                return emit(true, &keys, |_| {});
            }
            crate::output::table(&["ID", "KIND", "NAME", "ALGORITHM", "VERSION"], &rows);
            return Ok(());
        }
        _ => {}
    }
    let mut items = remote.list_secrets(vault_id, include_deleted).await?;
    if let Some(t) = tag_arg {
        items.retain(|s| s.tags.iter().any(|tag| tag.as_pair() == t || tag.key == t));
    }
    if let Some(g) = group_arg {
        let gid = resolve_remote_group_id(remote, vault_id, Some(g)).await?;
        items.retain(|s| s.group_id == gid);
    }
    if let Some(k) = kind_arg
        && !matches!(k.to_ascii_lowercase().as_str(), "secret" | "secrets")
    {
        let want = normalize_kind_filter(k);
        items.retain(|s| s.secret_type == want);
    }
    if let Some(q) = query {
        items.retain(|s| s.key.contains(q) || s.leaf_key.contains(q));
    }
    emit_secret_table(json, &items)
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
async fn ls_local(
    local: &LocalVaultClient,
    kind_arg: Option<&str>,
    include_deleted: bool,
    query: Option<&str>,
    group_arg: Option<&str>,
    tag_arg: Option<&str>,
    json: bool,
) -> Result<(), CliError> {
    match kind_arg.map(str::to_ascii_lowercase).as_deref() {
        Some("cert" | "certs" | "certificate" | "certificates") => {
            let certs = local.list_certs(include_deleted).await?;
            let rows: Vec<_> = certs
                .iter()
                .filter(|c| query.is_none_or(|q| c.name.contains(q)))
                .map(|c| {
                    vec![
                        c.id.to_string(),
                        "cert".to_owned(),
                        c.name.clone(),
                        c.fingerprint.clone(),
                        c.row_version.to_string(),
                    ]
                })
                .collect();
            if json {
                let values: Vec<serde_json::Value> = certs
                    .iter()
                    .map(|c| {
                        serde_json::json!({
                            "id": c.id, "name": c.name, "subject": c.subject,
                            "issuer": c.issuer, "fingerprint": c.fingerprint,
                            "row_version": c.row_version,
                        })
                    })
                    .collect();
                return emit(true, &values, |_| {});
            }
            crate::output::table(&["ID", "KIND", "NAME", "FINGERPRINT", "VERSION"], &rows);
            return Ok(());
        }
        Some("key" | "keys") => {
            let keys = local.list_keys(include_deleted).await?;
            let rows: Vec<_> = keys
                .iter()
                .filter(|k| query.is_none_or(|q| k.name.contains(q)))
                .map(|k| {
                    vec![
                        k.id.to_string(),
                        "key".to_owned(),
                        k.name.clone(),
                        k.algorithm.clone(),
                        k.row_version.to_string(),
                    ]
                })
                .collect();
            if json {
                let values: Vec<serde_json::Value> = keys
                    .iter()
                    .map(|k| {
                        serde_json::json!({
                            "id": k.id, "name": k.name, "algorithm": k.algorithm,
                            "key_usage": k.key_usage.as_str(),
                            "fingerprint": k.fingerprint,
                            "row_version": k.row_version,
                        })
                    })
                    .collect();
                return emit(true, &values, |_| {});
            }
            crate::output::table(&["ID", "KIND", "NAME", "ALGORITHM", "VERSION"], &rows);
            return Ok(());
        }
        _ => {}
    }
    let mut rows = local.list_secrets(include_deleted).await?;
    if let Some(t) = tag_arg {
        let (k, v_opt) = parse_kv_opt(t)?;
        let matching: HashSet<Id> = local
            .find_secret_ids_by_tag(k, v_opt)
            .await?
            .into_iter()
            .collect();
        rows.retain(|s| matching.contains(&s.id));
    }
    if let Some(g) = group_arg {
        let gid = resolve_local_group_id(local, Some(g)).await?;
        rows.retain(|s| s.group_id == gid);
    }
    if let Some(k) = kind_arg
        && !matches!(k.to_ascii_lowercase().as_str(), "secret" | "secrets")
    {
        let want = normalize_kind_filter(k);
        rows.retain(|s| s.secret_type == want);
    }
    if let Some(q) = query {
        rows.retain(|s| s.leaf_key.as_str().contains(q));
    }
    // Project to summaries for display (never serialize cipher cells).
    let groups = local.list_groups().await?;
    let mut summaries = Vec::with_capacity(rows.len());
    for row in &rows {
        let prefix = row
            .group_id
            .and_then(|gid| groups.iter().find(|g| g.id == gid))
            .map(|g| &g.full_prefix);
        let key = row.key(prefix).map_or_else(
            |_| row.leaf_key.as_str().to_owned(),
            |k| k.as_str().to_owned(),
        );
        let tags = local
            .list_secret_tags(row.id)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|t| SecretTagDto {
                key: t.tag_key,
                value: t.tag_value,
            })
            .collect();
        summaries.push(SecretSummaryDto {
            id: row.id,
            vault_id: row.vault_id,
            group_id: row.group_id,
            leaf_key: row.leaf_key.as_str().to_owned(),
            key,
            secret_type: row.secret_type.clone(),
            template_revision: row.template_revision,
            url: row.url.clone(),
            url_origin: row.url_origin.as_ref().map(|u| u.as_str().to_owned()),
            username: row.username.clone(),
            icon_id: row.icon_id.clone(),
            sort_order: row.sort_order,
            tags,
            disabled: row.disabled,
            expires_at: row.expires_at.map(format_rfc3339_micros).transpose()?,
            deleted_at: row.deleted_at.map(format_rfc3339_micros).transpose()?,
            created_at: format_rfc3339_micros(row.created_at)?,
            updated_at: format_rfc3339_micros(row.updated_at)?,
            row_version: row.row_version,
        });
    }
    emit_secret_table(json, &summaries)
}

fn normalize_kind_filter(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "login" | "logins" | "note" | "notes" | "passkey" | "passkeys" | "pk" => "login".to_owned(),
        other => other.to_owned(),
    }
}

fn emit_secret_table(json: bool, items: &[SecretSummaryDto]) -> Result<(), CliError> {
    emit(json, &items, |list| {
        let rows = list
            .iter()
            .map(|it| {
                vec![
                    it.id.to_string(),
                    it.secret_type.clone(),
                    it.key.clone(),
                    it.leaf_key.clone(),
                    it.row_version.to_string(),
                ]
            })
            .collect::<Vec<_>>();
        crate::output::table(&["ID", "TYPE", "KEY", "LEAF", "VERSION"], &rows);
    })
}

/// Handle `vaelguard show <path-or-id>` (complete redacted metadata, ZERO secret bytes).
#[allow(clippy::too_many_lines)]
pub async fn handle_show(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    let secret_ref = required_str(args, "secret")?;

    if resolve_target_mode(root)? == TargetMode::Remote {
        let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
        let TargetClient::Remote(remote) = target else {
            unreachable!();
        };
        let vault_ref = root.get_one::<String>("vault").map(String::as_str);
        let vault_dto = resolve_remote_vault(&remote, vault_ref).await?;
        let summary = resolve_remote_secret(&remote, vault_dto.id, secret_ref).await?;
        let detail = remote.get_secret(vault_dto.id, summary.id).await?;
        let out = ShowMetadataOut {
            id: summary.id,
            vault_id: summary.vault_id,
            secret_type: summary.secret_type.clone(),
            key: summary.key.clone(),
            leaf_key: summary.leaf_key.clone(),
            url: summary.url.clone(),
            username: summary.username.clone(),
            icon_id: summary.icon_id.clone(),
            group: None,
            group_id: summary.group_id,
            tags: summary.tags.iter().map(SecretTagDto::as_pair).collect(),
            custom_fields: detail
                .fields
                .iter()
                .map(|f| ShowCustomFieldMeta {
                    name: f.name.clone(),
                    kind: type_hint_kind(f.type_hint),
                })
                .collect(),
            attachments: detail
                .attachments
                .iter()
                .map(|a| ShowAttachmentMeta {
                    id: a.attachment_id,
                    name: a.name.clone(),
                    filename: a.filename.clone(),
                    content_type: a.media_type.clone(),
                    byte_len: a.byte_len,
                })
                .collect(),
            totp_field_present: detail.fields.iter().any(|f| f.name == "totp"),
            hotp_counter_present: detail.fields.iter().any(|f| f.name == "hotp"),
            passkey_credential_present: detail.fields.iter().any(|f| f.name == "passkey"),
            row_version: summary.row_version,
            disabled: summary.disabled,
            expires_at: summary.expires_at.clone(),
        };
        return emit_show_out(json, &out);
    }

    let local = open_local(
        root,
        None,
        crate::commands::SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    let row = resolve_local_secret(&local, secret_ref).await?;
    let groups = local.list_groups().await?;
    let group_path = row
        .group_id
        .and_then(|gid| groups.iter().find(|g| g.id == gid))
        .map(|g| g.full_prefix.as_str().to_owned());
    let fields = local.list_secret_fields(row.id).await?;
    let totp_field_present = fields.iter().any(|f| f.field_key.as_str() == "totp");
    let hotp_counter_present = fields.iter().any(|f| f.field_key.as_str() == "hotp");
    let passkey_credential_present = fields.iter().any(|f| f.field_key.as_str() == "passkey");
    let tags = local
        .list_secret_tags(row.id)
        .await?
        .into_iter()
        .map(|t| format!("{}={}", t.tag_key, t.tag_value))
        .collect();
    let attachments = local
        .list_secret_attachments(row.id)
        .await?
        .into_iter()
        .map(|a| ShowAttachmentMeta {
            id: a.attachment_id,
            name: a.name.as_str().to_owned(),
            filename: a.filename.clone(),
            content_type: a.media_type.clone(),
            byte_len: a.byte_len,
        })
        .collect();
    let out = ShowMetadataOut {
        id: row.id,
        vault_id: row.vault_id,
        secret_type: row.secret_type.clone(),
        key: full_key_string(&local, &row).await,
        leaf_key: row.leaf_key.as_str().to_owned(),
        url: row.url.clone(),
        username: row.username.clone(),
        icon_id: row.icon_id.clone(),
        group: group_path,
        group_id: row.group_id,
        tags,
        custom_fields: fields
            .iter()
            .map(|f| ShowCustomFieldMeta {
                name: f.field_key.as_str().to_owned(),
                kind: type_hint_kind(f.type_hint),
            })
            .collect(),
        attachments,
        totp_field_present,
        hotp_counter_present,
        passkey_credential_present,
        row_version: row.row_version,
        disabled: row.disabled,
        expires_at: row.expires_at.map(format_rfc3339_micros).transpose()?,
    };
    emit_show_out(json, &out)
}

const fn type_hint_kind(hint: FieldTypeHint) -> &'static str {
    match hint {
        FieldTypeHint::Text => "text",
        FieldTypeHint::Secret | FieldTypeHint::Password => "hidden",
        FieldTypeHint::Date => "date",
        FieldTypeHint::Number => "number",
        FieldTypeHint::Totp => "totp",
        FieldTypeHint::Hotp => "hotp",
        FieldTypeHint::Url => "url",
        FieldTypeHint::Email => "email",
        FieldTypeHint::Multiline => "multiline",
        FieldTypeHint::Passkey => "passkey",
        FieldTypeHint::RecoveryCodes => "recovery_codes",
        FieldTypeHint::SshPublicKey => "ssh_public_key",
    }
}

fn emit_show_out(json: bool, out: &ShowMetadataOut) -> Result<(), CliError> {
    emit(json, out, |v| {
        println!(
            "id={} type={} key={} row_version={}",
            v.id, v.secret_type, v.key, v.row_version
        );
        if let Some(ref group) = v.group {
            println!("group={group}");
        }
        if let Some(ref icon) = v.icon_id {
            println!("icon={icon}");
        }
        if !v.tags.is_empty() {
            println!("tags={}", v.tags.join(","));
        }
        if !v.custom_fields.is_empty() {
            let names: Vec<String> = v
                .custom_fields
                .iter()
                .map(|c| format!("{}({})", c.name, c.kind))
                .collect();
            println!("custom_fields={}", names.join(","));
        }
        if !v.attachments.is_empty() {
            for a in &v.attachments {
                println!(
                    "attachment: {} {} ({:?}, {} bytes)",
                    a.id, a.name, a.content_type, a.byte_len
                );
            }
        }
        if v.totp_field_present || v.hotp_counter_present || v.passkey_credential_present {
            println!(
                "fields: totp={} hotp={} passkey={}",
                v.totp_field_present, v.hotp_counter_present, v.passkey_credential_present
            );
        }
    })
}

/// Handle `vaelguard get <path-or-id>`.
pub async fn handle_get(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    let secret_ref = required_str(args, "secret")?;
    let field = args.get_one::<String>("field").map(String::as_str);
    let clip = args.get_flag("clip");
    let ttl = args.get_one::<u64>("ttl").copied();
    let version_str = args.get_one::<String>("version").map(String::as_str);
    let version = parse_version_num_opt(version_str)?;

    if resolve_target_mode(root)? == TargetMode::Remote {
        let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
        let TargetClient::Remote(remote) = target else {
            unreachable!();
        };
        let vault_ref = root.get_one::<String>("vault").map(String::as_str);
        let vault_dto = resolve_remote_vault(&remote, vault_ref).await?;
        let summary = resolve_remote_secret(&remote, vault_dto.id, secret_ref).await?;
        let revealed = remote
            .reveal_secret(
                vault_dto.id,
                summary.id,
                &RevealSecretRequestDto {
                    row_version: version,
                },
            )
            .await?;
        let view = RevealedView {
            value: SecretBytes::from_slice(revealed.value.as_secret().expose()),
            notes: revealed
                .notes
                .as_ref()
                .map(|n| SecretText::new(n.as_secret().as_str())),
            username: summary.username.clone(),
            url: summary.url.clone(),
            fields: revealed
                .fields
                .into_iter()
                .filter_map(|f| {
                    f.value
                        .map(|v| (f.name, SecretText::new(v.as_secret().as_str())))
                })
                .collect(),
        };
        return emit_revealed_view(root, &view, field, clip, ttl, json).await;
    }

    // Passwordless daemon fast path (see `handle_ls`).
    if let Ok((db_path, _, _)) = resolve_local_db_context(root)
        && let Some((mut client, canon)) = try_connect_unlocked_daemon(root, &db_path).await
    {
        let vault_slug = resolve_daemon_vault_slug(root, &mut client, &canon).await?;
        let DaemonResponse::SecretsList(summaries) = client
            .request(&DaemonRequest::ListSecrets {
                db_path: canon.clone(),
                vault_slug: vault_slug.clone(),
                secret_type: None,
                include_deleted: false,
                query: None,
            })
            .await?
        else {
            return Err(CliError::Io(
                "unexpected daemon ListSecrets response".to_owned(),
            ));
        };
        let summary = resolve_daemon_secret_summary(&summaries, secret_ref)?;
        let DaemonResponse::RevealedSecret(revealed) = client
            .request(&DaemonRequest::RevealSecret {
                db_path: canon,
                vault_slug,
                secret_id: summary.id,
                version_num: version,
            })
            .await?
        else {
            return Err(CliError::Io(
                "unexpected daemon RevealSecret response".to_owned(),
            ));
        };
        let view = RevealedView {
            value: revealed.value,
            notes: revealed.notes,
            username: summary.username.clone(),
            url: summary.url.clone(),
            fields: revealed
                .fields
                .into_iter()
                .map(|f| (f.field_key, f.value))
                .collect(),
        };
        return emit_revealed_view(root, &view, field, clip, ttl, json).await;
    }

    let local = open_local(
        root,
        None,
        crate::commands::SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    let row = resolve_local_secret(&local, secret_ref).await?;
    let view = reveal_local_view(&local, &row, version).await?;
    emit_revealed_view(root, &view, field, clip, ttl, json).await
}

/// Resolve a daemon secret summary by UUID, full key, or unique leaf segment.
fn resolve_daemon_secret_summary<'a>(
    summaries: &'a [SecretSummaryDto],
    secret_ref: &str,
) -> Result<&'a SecretSummaryDto, CliError> {
    if let Ok(id) = Id::parse_str(secret_ref)
        && let Some(found) = summaries.iter().find(|s| s.id == id)
    {
        return Ok(found);
    }
    if let Some(found) = summaries.iter().find(|s| s.key == secret_ref) {
        return Ok(found);
    }
    let leaf_matches: Vec<&SecretSummaryDto> = summaries
        .iter()
        .filter(|s| s.leaf_key == secret_ref)
        .collect();
    match leaf_matches.len() {
        1 => Ok(leaf_matches.into_iter().next().expect("single match")),
        0 => Err(CliError::Client(ClientError::NotFound)),
        _ => Err(CliError::InvalidArgs(format!(
            "multiple entries share leaf '{secret_ref}'; pass the full key or secret UUID"
        ))),
    }
}

fn parse_version_num_opt(version_str: Option<&str>) -> Result<Option<u64>, CliError> {
    let Some(raw) = version_str else {
        return Ok(None);
    };
    if raw.eq_ignore_ascii_case("latest") {
        return Ok(None);
    }
    if let Ok(id) = Id::parse_str(raw) {
        let _ = id;
        return Err(CliError::InvalidArgs(
            "version UUIDs are not supported; pass the integer row_version from 'version ls'"
                .to_owned(),
        ));
    }
    let n = raw.parse::<u64>().map_err(|_| {
        CliError::InvalidArgs(format!("invalid --version '{raw}'; expected integer"))
    })?;
    if n == 0 {
        return Err(CliError::InvalidArgs("version must be >= 1".to_owned()));
    }
    Ok(Some(n))
}

async fn emit_revealed_view(
    root: &ArgMatches,
    view: &RevealedView,
    field: Option<&str>,
    clip: bool,
    ttl: Option<u64>,
    json: bool,
) -> Result<(), CliError> {
    let bytes = extract_revealed_field(view, field)?;
    if clip {
        let text = SecretText::from_utf8(bytes.expose()).map_err(|_| {
            CliError::InvalidArgs("secret bytes are not valid UTF-8 for clipboard".to_owned())
        })?;
        let copied = copy_to_clipboard(root, &text, ttl).await?;
        let out = ClipOut {
            copied: true,
            ttl_secs: copied.ttl_secs,
            entropy_bits: None,
            remaining_secs: None,
        };
        emit(json, &out, |v| {
            println!("Copied to clipboard (ttl={}s)", v.ttl_secs);
        })?;
        return copied.wait_local_clear().await;
    }

    if json {
        #[derive(Serialize)]
        struct GetJsonOut {
            utf8: Option<WireSecretText>,
            base64: WireSecretBytes,
        }
        let utf8 = SecretText::from_utf8(bytes.expose())
            .ok()
            .map(WireSecretText::new);
        let out = GetJsonOut {
            utf8,
            base64: WireSecretBytes::new(bytes),
        };
        return emit(true, &out, |_| {});
    }

    write_raw_stdout(bytes.expose())
}

/// Handle `vaelguard set [path]`.
#[allow(clippy::too_many_lines)]
pub async fn handle_set(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    ensure_local_only(root, "set")?;
    let path_opt = args.get_one::<String>("path").map(String::as_str);
    let title = args.get_one::<String>("title").map(String::as_str);
    if path_opt.is_none() && title.is_none() {
        return Err(CliError::InvalidArgs(
            "specify <PATH> or --title (to derive canonical path)".to_owned(),
        ));
    }
    let icon = args.get_one::<String>("icon").map(String::as_str);
    let group_arg = args.get_one::<String>("group").map(String::as_str);
    let kind_arg = args.get_one::<String>("kind").map(String::as_str);
    let secret_type = match kind_arg.map(str::to_ascii_lowercase).as_deref() {
        None | Some("secret" | "secrets" | "login" | "logins" | "note" | "notes") => {
            "login".to_owned()
        }
        Some(
            "key" | "keys" | "cert" | "certs" | "certificate" | "certificates" | "passkey"
            | "passkeys",
        ) => {
            return Err(CliError::InvalidArgs(
                "succinct 'set' supports secret/note/login entries; use cert/key/passkey commands for other kinds"
                    .to_owned(),
            ));
        }
        Some(other) => other.to_owned(),
    };
    let is_note = matches!(
        kind_arg.map(str::to_ascii_lowercase).as_deref(),
        Some("note" | "notes")
    );

    let use_stdin = args.get_flag("stdin");
    let file_path = args.get_one::<PathBuf>("file");
    let env_var = args.get_one::<String>("env");
    let use_gen = args.get_flag("gen");
    let field_args: Vec<&String> = args
        .get_many::<String>("field")
        .map_or_default(Iterator::collect);
    let tag_args: Vec<&String> = args
        .get_many::<String>("tag")
        .map_or_default(Iterator::collect);
    let url_args: Vec<&String> = args
        .get_many::<String>("url")
        .map_or_default(Iterator::collect);
    let note_text = args
        .get_one::<String>("note")
        .map(|name| read_env_secret_text(name))
        .transpose()?;

    // `-F/--field` custom fields may accompany any primary-value source; a
    // field-only invocation leaves the primary empty (templates that require
    // a primary value then fail closed in the client with a clear error).
    let value_modes = usize::from(use_stdin)
        + usize::from(file_path.is_some())
        + usize::from(env_var.is_some())
        + usize::from(use_gen);
    if value_modes > 1 {
        return Err(CliError::InvalidArgs(
            "specify at most one of --stdin, --file, --env, or --gen".to_owned(),
        ));
    }

    // Primary value bytes.
    let value_bytes: SecretBytes = if is_note {
        if !field_args.is_empty() || use_gen {
            return Err(CliError::InvalidArgs(
                "note secrets require --stdin, --file, or --env".to_owned(),
            ));
        }
        if let Some(var) = env_var {
            read_env_secret_bytes(var)?
        } else if use_stdin {
            read_stdin_bytes(false, MAX_SECRET_STDIN_BYTES)?
        } else if let Some(fp) = file_path {
            SecretBytes::from_zeroizing(read_bounded_regular_file(fp, 1024 * 1024, "note file")?)
        } else {
            return Err(CliError::InvalidArgs(
                "note body required (--stdin, --file, or --env)".to_owned(),
            ));
        }
    } else if let Some(var) = env_var {
        read_env_secret_bytes(var)?
    } else if use_stdin {
        read_stdin_bytes(false, MAX_SECRET_STDIN_BYTES)?
    } else if let Some(fp) = file_path {
        SecretBytes::from_zeroizing(read_bounded_regular_file(fp, 1024 * 1024, "secret file")?)
    } else if use_gen {
        let generated = generate_password(&PasswordGenConfig::default())?;
        SecretBytes::from_slice(generated.value.as_bytes())
    } else if !field_args.is_empty() {
        SecretBytes::from_slice(b"")
    } else if std::io::stdin().is_terminal() {
        prompt_secret_bytes("Secret value: ")?
    } else {
        return Err(CliError::InvalidArgs(
            "secret value required (--stdin, --file, --env, --gen, or -F KEY=ENV)".to_owned(),
        ));
    };

    let username = args.get_one::<String>("username").cloned();
    if secret_type == "login"
        && !is_note
        && args
            .get_one::<String>("kind")
            .is_some_and(|k| k.eq_ignore_ascii_case("login"))
    {
        match &username {
            Some(u) if !u.trim().is_empty() && u.len() <= 1024 => {}
            _ => {
                return Err(CliError::InvalidArgs(
                    "login username is required and must be non-empty (1..=1024 bytes)".to_owned(),
                ));
            }
        }
    }

    // Custom fields from -F KEY=ENV (values are text from env vars).
    let mut fields: Vec<SecretFieldDto> = Vec::new();
    for raw in &field_args {
        let (k, v) = raw.split_once('=').ok_or_else(|| {
            CliError::InvalidArgs("-F/--field entries must be KEY=ENV".to_owned())
        })?;
        if k.is_empty() {
            return Err(CliError::InvalidArgs(
                "-F/--field key must not be empty".to_owned(),
            ));
        }
        let text = read_env_secret_text(v)?;
        fields.push(SecretFieldDto {
            name: k.to_owned(),
            value: Some(WireSecretText::new(text)),
            encrypted: true,
            ..SecretFieldDto::default()
        });
    }

    // OTP URI field (login template totp/hotp custom fields).
    let mut otp_field: Option<(String, FieldTypeHint, String)> = None;
    if let Some(otp_var) = args.get_one::<String>("totp-uri") {
        let raw_uri = read_env_secret_text(otp_var)?;
        let parsed = vaelguard_seal::OtpAuthUri::parse(raw_uri.as_str())?;
        let (key, hint) = match parsed.kind {
            vaelguard_seal::OtpKind::Totp => ("totp", FieldTypeHint::Totp),
            vaelguard_seal::OtpKind::Hotp => ("hotp", FieldTypeHint::Hotp),
        };
        otp_field = Some((key.to_owned(), hint, raw_uri.as_str().to_owned()));
    }
    if let Some((key, hint, uri)) = &otp_field {
        fields.push(SecretFieldDto {
            name: key.clone(),
            type_hint: *hint,
            value: Some(WireSecretText::from_str_slice(uri)),
            encrypted: true,
            ..SecretFieldDto::default()
        });
    }

    let url = url_args.first().map(|s| (*s).clone());
    let local = open_local(
        root,
        None,
        crate::commands::SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;

    let group_id = resolve_local_group_id(&local, group_arg).await?;
    let key_str = if let Some(p) = path_opt {
        p.trim_matches('/').to_owned()
    } else {
        let title_str = title.expect("checked");
        let leaf = PathSegment::parse(title_str)?;
        match group_id {
            Some(gid) => {
                let groups = local.list_groups().await?;
                let prefix = groups
                    .iter()
                    .find(|g| g.id == gid)
                    .map_or_default(|g| g.full_prefix.as_str().to_owned());
                if prefix.is_empty() {
                    leaf.as_str().to_owned()
                } else {
                    format!("{prefix}/{}", leaf.as_str())
                }
            }
            None => leaf.as_str().to_owned(),
        }
    };
    let _ = SecretKey::parse(&key_str)?;

    // Mark 2 notes are login-typed entries whose body is the primary value
    // (the login template requires a non-empty primary); --note on secrets
    // still populates the separate notes field.
    let notes_wire: Option<WireSecretText> = if is_note {
        let _text = SecretText::from_utf8(value_bytes.expose())
            .map_err(|_| CliError::InvalidArgs("note body must be valid UTF-8".to_owned()))?;
        None
    } else {
        note_text
            .as_ref()
            .map(|n| WireSecretText::new(SecretText::new(n.as_str())))
    };

    let existing = match SecretKey::parse(&key_str) {
        Ok(k) => local.get_secret_by_key(&k).await.ok(),
        Err(_) => None,
    };

    let saved_summary;
    if let Some(existing_row) = &existing {
        let expected = existing_row.row_version;
        let existing_fields = local.list_secret_fields(existing_row.id).await?;
        let mut field_updates: Vec<SecretFieldUpdateDto> = Vec::new();
        let provided: HashSet<String> = fields.iter().map(|f| f.name.clone()).collect();
        for ef in &existing_fields {
            if !provided.contains(ef.field_key.as_str()) {
                field_updates.push(SecretFieldUpdateDto::keep(ef.field_key.as_str()));
            }
        }
        for f in fields {
            field_updates.push(SecretFieldUpdateDto::set(f));
        }
        let dto = UpdateSecretDto {
            expected_row_version: expected,
            group_id: None,
            leaf_key: None,
            key: Some(key_str.clone()),
            create_missing_groups: false,
            secret_type: Some(secret_type.clone()),
            template_revision: None,
            url: match &url {
                Some(u) => PatchField::Set(u.clone()),
                None => PatchField::Unchanged,
            },
            username: match &username {
                Some(u) => PatchField::Set(u.clone()),
                None => PatchField::Unchanged,
            },
            icon_id: match icon {
                Some(ic) => PatchField::Set(ic.to_owned()),
                None => PatchField::Unchanged,
            },
            sort_order: None,
            disabled: None,
            expires_at: PatchField::Unchanged,
            value: Some(WireSecretBytes::new(value_bytes)),
            notes: match &notes_wire {
                Some(n) => PatchField::Set(n.duplicate()),
                None => PatchField::Unchanged,
            },
            fields: Some(field_updates),
            tags: None,
            value_cipher: None,
            value_seal_id: None,
            value_key_id: None,
            value_outer_key_id: None,
            notes_cipher: None,
            notes_seal_id: None,
            notes_key_id: None,
            notes_outer_key_id: None,
        };
        let updated = local.update_secret(existing_row.id, dto).await?;
        saved_summary = (
            updated.id,
            full_key_string(&local, &updated).await,
            updated.row_version,
        );
    } else {
        let dto = CreateSecretDto {
            id: None,
            group_id: None,
            leaf_key: None,
            key: Some(key_str.clone()),
            create_missing_groups: true,
            secret_type: secret_type.clone(),
            template_revision: 1,
            url,
            username,
            icon_id: icon.map(str::to_owned),
            sort_order: 0,
            disabled: false,
            expires_at: None,
            value: Some(WireSecretBytes::new(value_bytes)),
            notes: notes_wire,
            fields,
            tags: Vec::new(),
            value_cipher: None,
            value_seal_id: None,
            value_key_id: None,
            value_outer_key_id: None,
            notes_cipher: None,
            notes_seal_id: None,
            notes_key_id: None,
            notes_outer_key_id: None,
        };
        let created = local.create_secret(dto).await?;
        saved_summary = (
            created.id,
            full_key_string(&local, &created).await,
            created.row_version,
        );
    }

    if !tag_args.is_empty() {
        let pairs: Vec<String> = tag_args.iter().map(|s| (*s).clone()).collect();
        let _ = local.set_secret_tags(saved_summary.0, &pairs).await?;
    }

    emit(json, &saved_summary, |s| {
        println!("Saved secret {} (key={}, v{})", s.0, s.1, s.2);
    })
}

/// Handle `vaelguard mv <path-or-id> [-g/--group <group>] [--title <title>]`.
pub async fn handle_mv(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    ensure_local_only(root, "mv")?;
    let secret_ref = required_str(args, "secret")?;
    let group_arg = args.get_one::<String>("group").map(String::as_str);
    let title_arg = args.get_one::<String>("title").map(String::as_str);
    if group_arg.is_none() && title_arg.is_none() {
        return Err(CliError::InvalidArgs(
            "specify --group and/or --title to move or rename an entry".to_owned(),
        ));
    }

    let local = open_local(
        root,
        None,
        crate::commands::SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    let row = resolve_local_secret(&local, secret_ref).await?;

    let target_group = match group_arg {
        Some(raw) if raw == "/" || raw.eq_ignore_ascii_case("root") => None,
        Some(raw) => resolve_local_group_id(&local, Some(raw)).await?,
        None => row.group_id,
    };
    let new_leaf = match title_arg {
        Some(t) => PathSegment::parse(t)?,
        None => row.leaf_key.clone(),
    };
    let address = SecretAddressWrite::ByGroup {
        group_id: target_group,
        leaf_key: new_leaf.clone(),
    };
    let new_version = local
        .update_secret_metadata(
            row.id,
            vaelguard_client::LocalSecretMetadataPatch {
                address: Some(address),
                url: PatchField::Unchanged,
                username: PatchField::Unchanged,
                icon_id: PatchField::Unchanged,
                sort_order: None,
                disabled: None,
                expires_at: PatchField::Unchanged,
            },
            row.row_version,
        )
        .await?;
    let updated = local.get_secret(row.id).await?;
    let out = MvOut {
        id: updated.id,
        leaf_key: updated.leaf_key.as_str().to_owned(),
        row_version: updated.row_version,
        sync_seq: new_version,
    };
    emit(json, &out, |s| {
        println!(
            "Moved secret {} -> key={} (row_version={}, sync={})",
            s.id, s.leaf_key, s.row_version, s.sync_seq
        );
    })
}

/// Handle `vaelguard rm <path-or-id>`.
pub async fn handle_rm(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    ensure_local_only(root, "rm")?;
    let secret_ref = required_str(args, "secret")?;
    let yes = args.get_flag("yes");
    let purge = args.get_flag("purge");
    let expected = args.get_one::<u64>("expected-row-version").copied();

    if !yes && std::io::stdin().is_terminal() {
        eprint!(
            "Delete '{secret_ref}'{}? [y/N]: ",
            if purge { " (PERMANENT PURGE)" } else { "" }
        );
        let _ = std::io::stderr().flush();
        let mut ans = String::new();
        std::io::stdin()
            .read_line(&mut ans)
            .map_err(|e| CliError::Io(format!("failed reading confirmation: {}", e.kind())))?;
        if !matches!(ans.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            return Err(CliError::InvalidArgs("aborted by user".to_owned()));
        }
    }

    let local = open_local(
        root,
        None,
        crate::commands::SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    let row = if purge {
        crate::commands::resolve_local_secret_with_deleted(&local, secret_ref, true).await?
    } else {
        resolve_local_secret(&local, secret_ref).await?
    };
    let ver = expected.unwrap_or(row.row_version);
    if purge {
        local.purge_secret(row.id, ver).await?;
    } else {
        local.trash_secret(row.id, ver).await?;
    }
    emit(
        json,
        &RmOut {
            secret_id: row.id,
            purged: purge,
        },
        |v| {
            println!(
                "{} {}",
                if v.purged { "Purged" } else { "Trashed" },
                v.secret_id
            );
        },
    )
}

/// Handle `vaelguard gen` (password or diceware passphrase).
pub async fn handle_gen(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    let clip = args.get_flag("clip");
    let ttl = args.get_one::<u64>("ttl").copied();

    let (mode, generated) = if let Some(&words) = args.get_one::<usize>("words") {
        let sep_str = args.get_one::<String>("sep").map_or("-", String::as_str);
        let mut chars = sep_str.chars();
        let sep = chars
            .next()
            .ok_or_else(|| CliError::InvalidArgs("--sep must not be empty".to_owned()))?;
        if chars.next().is_some() {
            return Err(CliError::InvalidArgs(
                "--sep must be a single character".to_owned(),
            ));
        }
        let cfg = PassphraseGenConfig {
            words,
            separator: sep,
            capitalize: args.get_flag("capitalize"),
            include_number: args.get_flag("include-number"),
        };
        ("passphrase", generate_passphrase(&cfg)?)
    } else {
        let length = *args.get_one::<usize>("length").unwrap_or(&24);
        let u = args.get_flag("upper");
        let l = args.get_flag("lower");
        let d = args.get_flag("digits");
        let s = args.get_flag("symbols");
        let any_explicit = u || l || d || s;
        let cfg = PasswordGenConfig {
            length,
            upper: if any_explicit { u } else { true },
            lower: if any_explicit { l } else { true },
            digits: if any_explicit { d } else { true },
            symbols: if any_explicit { s } else { true },
            exclude_ambiguous: args.get_flag("no-ambiguous"),
        };
        ("password", generate_password(&cfg)?)
    };

    if clip {
        let copied = copy_to_clipboard(root, &generated.value, ttl).await?;
        let out = ClipOut {
            copied: true,
            ttl_secs: copied.ttl_secs,
            entropy_bits: Some(generated.entropy_bits),
            remaining_secs: None,
        };
        emit(json, &out, |v| {
            println!(
                "Copied {mode} to clipboard (ttl={}s, entropy={:.1} bits)",
                v.ttl_secs,
                v.entropy_bits.unwrap_or(0.0)
            );
        })?;
        return copied.wait_local_clear().await;
    }

    if json {
        let out = GenOut {
            mode,
            secret: WireSecretText::new(generated.value),
            entropy_bits: generated.entropy_bits,
        };
        return emit(true, &out, |_| {});
    }

    {
        let mut stdout = std::io::stdout().lock();
        stdout
            .write_all(generated.value.as_bytes())
            .and_then(|()| stdout.write_all(b"\n"))
            .and_then(|()| stdout.flush())
            .map_err(|e| CliError::Io(format!("failed writing stdout: {}", e.kind())))?;
    }
    eprintln!("entropy: {:.1} bits", generated.entropy_bits);
    Ok(())
}

/// Handle `vaelguard otp <path-or-id>`.
pub async fn handle_otp(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    ensure_local_only(root, "otp")?;
    let secret_ref = required_str(args, "secret")?;
    let clip = args.get_flag("clip");
    let ttl = args.get_one::<u64>("ttl").copied();
    let is_hotp = args.get_flag("hotp");
    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CliError::Io("system clock before unix epoch".to_owned()))?
        .as_secs();

    let local = open_local(
        root,
        None,
        crate::commands::SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    let row = resolve_local_secret(&local, secret_ref).await?;
    let (code, remaining_secs, period_secs) = if is_hotp {
        (
            local.compute_and_advance_secret_hotp(row.id).await?,
            None,
            None,
        )
    } else {
        let totp = local.compute_secret_totp(row.id, unix_secs).await?;
        (totp.code, Some(totp.remaining_secs), Some(totp.period_secs))
    };

    finish_otp(
        root,
        code,
        remaining_secs,
        period_secs,
        is_hotp,
        clip,
        ttl,
        json,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn finish_otp(
    root: &ArgMatches,
    code: SecretText,
    remaining_secs: Option<u16>,
    period_secs: Option<u16>,
    is_hotp: bool,
    clip: bool,
    ttl: Option<u64>,
    json: bool,
) -> Result<(), CliError> {
    if clip {
        let copied = copy_to_clipboard(root, &code, ttl).await?;
        let out = ClipOut {
            copied: true,
            ttl_secs: copied.ttl_secs,
            entropy_bits: None,
            remaining_secs,
        };
        emit(json, &out, |v| {
            if let Some(rem) = v.remaining_secs {
                println!(
                    "Copied TOTP code to clipboard (ttl={}s, remaining={}s)",
                    v.ttl_secs, rem
                );
            } else {
                println!("Copied HOTP code to clipboard (ttl={}s)", v.ttl_secs);
            }
        })?;
        return copied.wait_local_clear().await;
    }

    if json {
        let out = OtpOut {
            kind: if is_hotp { "hotp" } else { "totp" },
            code: WireSecretText::new(code),
            remaining_secs,
            period_secs,
        };
        return emit(true, &out, |_| {});
    }

    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(code.as_bytes())
        .map_err(|e| CliError::Io(format!("failed writing stdout: {}", e.kind())))?;
    if let (Some(rem), Some(per)) = (remaining_secs, period_secs) {
        writeln!(stdout, " ({rem}s/{per}s)")
    } else {
        writeln!(stdout, " (hotp)")
    }
    .and_then(|()| stdout.flush())
    .map_err(|e| CliError::Io(format!("failed writing stdout: {}", e.kind())))
}

const HIBP_RANGE_BASE: &str = "https://api.pwnedpasswords.com/range/";
const HIBP_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const HIBP_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Handle `vaelguard leak [path-or-id | --all]`.
pub async fn handle_leak(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    ensure_local_only(root, "leak")?;
    if root.get_flag("fips") {
        return Err(CliError::Client(ClientError::FipsDisallowed(
            "SHA-1 breach checks are disallowed in FIPS mode",
        )));
    }
    let secret_ref = args.get_one::<String>("secret").map(String::as_str);
    let all = args.get_flag("all");
    let hashlist = args.get_one::<PathBuf>("hashlist");
    let online = args.get_flag("online");

    if secret_ref.is_some() == all {
        return Err(CliError::InvalidArgs(
            "specify either <path-or-id> or --all".to_owned(),
        ));
    }
    if hashlist.is_some() == online {
        return Err(CliError::InvalidArgs(
            "specify either --hashlist <FILE> (offline) or --online (opt-in HIBP)".to_owned(),
        ));
    }

    let local = open_local(
        root,
        None,
        crate::commands::SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    if local.is_fips_mode() {
        return Err(CliError::Client(ClientError::FipsDisallowed(
            "SHA-1 breach checks are disallowed in FIPS mode",
        )));
    }

    let targets: Vec<VaultSecret> = if let Some(ref_str) = secret_ref {
        vec![resolve_local_secret(&local, ref_str).await?]
    } else {
        local
            .list_secrets(false)
            .await?
            .into_iter()
            .filter(|it| matches!(it.secret_type.as_str(), "login" | "api_key"))
            .collect()
    };

    let http_client = if online {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        Some(
            reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(HIBP_CONNECT_TIMEOUT)
                .timeout(HIBP_REQUEST_TIMEOUT)
                .build()
                .map_err(|_| CliError::Client(ClientError::Transport))?,
        )
    } else {
        None
    };
    let mut prefix_cache: HashMap<String, Zeroizing<Vec<u8>>> = HashMap::new();

    let mut results = Vec::new();
    for row in targets {
        let view = reveal_local_view(&local, &row, None).await?;
        let Some(pw) =
            (!view.value.is_empty()).then(|| SecretBytes::from_slice(view.value.expose()))
        else {
            continue;
        };
        let res = if let Some(hl) = hashlist {
            check_password_offline(&pw, hl)?
        } else {
            let split = sha1_prefix_and_suffix(&pw);
            check_split_online_hibp_cached(
                http_client.as_ref().expect("http client"),
                HIBP_RANGE_BASE,
                &split,
                &mut prefix_cache,
            )
            .await?
        };
        results.push(LeakSecretOut {
            secret_id: row.id,
            key: full_key_string(&local, &row).await,
            secret_type: row.secret_type.clone(),
            compromised: res.compromised,
            count: res.count,
        });
    }

    emit(json, &results, |list| {
        for r in list {
            if r.compromised {
                println!("LEAKED ({}x)\t{}\t{}", r.count, r.secret_type, r.key);
            } else {
                println!("OK\t{}\t{}", r.secret_type, r.key);
            }
        }
    })
}

async fn check_split_online_hibp_cached(
    client: &reqwest::Client,
    base_url: &str,
    split: &BreachHashSplit,
    prefix_cache: &mut HashMap<String, Zeroizing<Vec<u8>>>,
) -> Result<BreachResult, CliError> {
    let prefix = split.prefix();
    if !prefix_cache.contains_key(prefix) {
        let url = format!("{base_url}{prefix}");
        let mut resp = client
            .get(&url)
            .header("Add-Padding", "true")
            .header("User-Agent", "vaelguard-cli")
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    CliError::Client(ClientError::Timeout("hibp request timed out"))
                } else {
                    CliError::Client(ClientError::Transport)
                }
            })?;
        let status = resp.status().as_u16();
        if status != 200 {
            return Err(CliError::Client(ClientError::HttpStatus(status)));
        }
        if let Some(cl) = resp.content_length()
            && cl > MAX_HIBP_RANGE_BODY_BYTES as u64
        {
            return Err(CliError::Client(ClientError::Decode));
        }
        let mut body = Zeroizing::new(Vec::new());
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|_| CliError::Client(ClientError::Transport))?
        {
            if body
                .len()
                .checked_add(chunk.len())
                .is_none_or(|n| n > MAX_HIBP_RANGE_BODY_BYTES)
            {
                return Err(CliError::Client(ClientError::Decode));
            }
            body.extend_from_slice(&chunk);
        }
        prefix_cache.insert(prefix.to_owned(), body);
    }

    let cached_body = prefix_cache
        .get(prefix)
        .expect("cached prefix body present");
    let count = parse_hibp_range_response(split.suffix_str(), cached_body)?;
    Ok(BreachResult {
        compromised: count.is_some(),
        count: count.unwrap_or(0),
    })
}

fn parse_kv_opt(raw: &str) -> Result<(&str, Option<&str>), CliError> {
    if let Some((k, v)) = raw.split_once('=') {
        if k.is_empty() {
            return Err(CliError::InvalidArgs(
                "tag key must not be empty".to_owned(),
            ));
        }
        Ok((k, Some(v)))
    } else if raw.is_empty() {
        Err(CliError::InvalidArgs(
            "tag key must not be empty".to_owned(),
        ))
    } else {
        Ok((raw, None))
    }
}

fn required_str<'a>(args: &'a ArgMatches, id: &str) -> Result<&'a str, CliError> {
    args.get_one::<String>(id)
        .map(String::as_str)
        .ok_or_else(|| CliError::InvalidArgs(format!("missing required argument '{id}'")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::extract::Path as AxumPath;
    use axum::routing::get;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn hibp_online_prefix_cache_deduplicates_fetches() {
        let pw1 = SecretBytes::from_slice(b"probe-password-1");
        let split1 = sha1_prefix_and_suffix(&pw1);
        let pw2 = SecretBytes::from_slice(b"probe-password-2");
        let split2 = sha1_prefix_and_suffix(&pw2);

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let suf1 = split1.suffix_str().to_owned();
        let app = Router::new().route(
            "/{prefix}",
            get(move |AxumPath(_p): AxumPath<String>| {
                let hits_inner = Arc::clone(&hits_clone);
                let suf = suf1.clone();
                async move {
                    hits_inner.fetch_add(1, Ordering::SeqCst);
                    format!("{suf}:42\r\n00000000000000000000000000000000000:0\r\n")
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("client");
        let base = format!("http://{addr}/");
        let mut cache = HashMap::new();

        let r1 = check_split_online_hibp_cached(&client, &base, &split1, &mut cache)
            .await
            .expect("first");
        let r1_again = check_split_online_hibp_cached(&client, &base, &split1, &mut cache)
            .await
            .expect("cached");
        assert!(r1.compromised && r1.count == 42);
        assert_eq!(r1, r1_again);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        if split2.prefix() != split1.prefix() {
            let _ = check_split_online_hibp_cached(&client, &base, &split2, &mut cache)
                .await
                .expect("second prefix");
            assert_eq!(hits.load(Ordering::SeqCst), 2);
        }
    }
}
