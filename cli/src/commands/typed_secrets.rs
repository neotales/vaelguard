//! Typed secret commands (`secret`, `cert`, `key`, typed templates, `template`,
//! `member-share`, `version`) and `resolve` (Mark 2).

use std::collections::HashSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use clap::ArgMatches;
use serde::Serialize;
use vaelguard::error::CliError;
use vaelguard::fs_safe::read_bounded_regular_file;
use vaelguard::key_import::{
    infer_cert_export_format, infer_key_export_format, load_certificate, load_key,
    parse_cert_encoding, parse_cert_export_format, parse_key_export_format, parse_key_kind,
    parse_key_usage, parse_key_visibility,
};
use vaelguard_client::{ClientError, LocalVaultClient, RemoteClient};
use vaelguard_core::api::{
    CertSummaryDto, CreateCertDto, CreateKeyDto, CreateSecretDto, KeySummaryDto,
    MemberShareCreateDto, MemberShareRedeemDto, PatchField, RevealSecretRequestDto, SecretFieldDto,
    SecretFieldUpdateDto, SecretSummaryDto, SecretTagDto, TemplateDto, UpdateCertDto,
    UpdateSecretDto, WireSecretBytes, WireSecretText,
};
use vaelguard_core::{
    FieldStorage, FieldTypeHint, Id, KeyKind, KeyUsage, PathSegment, SecretBytes, SecretKey,
    SecretTemplateManifest, SecretText, ShareDomain, VgUri,
};
use vaelguard_seal::MAX_CRYPTO_FILE_BYTES;

use crate::commands::entries::{RevealedView, extract_revealed_field};
use crate::commands::{
    TargetClient, ensure_local_only, open_target, resolve_local_group_id, resolve_local_secret,
    resolve_remote_group_id, resolve_remote_secret, resolve_remote_vault,
};
use crate::factors::{
    MAX_PASSWORD_STDIN_BYTES, MAX_SECRET_STDIN_BYTES, PasswordSource, UnlockPasswordOverride,
    read_env_secret_bytes, read_env_secret_text, read_stdin_bytes, read_stdin_text,
};
use crate::output::{emit, write_raw_stdout};

const MAX_NOTE_FILE_BYTES: usize = 1024 * 1024;
const MAX_TEMPLATE_FILE_BYTES: usize = 1024 * 1024;

#[derive(Serialize)]
struct VersionRowOut {
    row_version: u64,
    secret_type: String,
    recorded_at: String,
}

#[derive(Serialize)]
struct TypedOut {
    id: Id,
    key: String,
    secret_type: String,
    row_version: u64,
}

#[derive(Serialize)]
struct DeleteOut {
    id: Id,
    purged: bool,
}

#[derive(Serialize)]
struct ExportOut {
    id: Id,
    export_file: String,
    format: String,
}

#[derive(Serialize)]
struct RevokeOut {
    id: Id,
    revoked: bool,
}

fn cert_meta_json(c: &vaelguard_core::VaultCertMeta) -> serde_json::Value {
    serde_json::json!({
        "id": c.id,
        "vault_id": c.vault_id,
        "name": c.name,
        "description": c.description,
        "encoding": c.encoding.as_str(),
        "fingerprint": c.fingerprint,
        "subject": c.subject,
        "issuer": c.issuer,
        "serial": c.serial,
        "not_before": vaelguard_core::format_rfc3339_micros(c.not_before).unwrap_or_default(),
        "not_after": vaelguard_core::format_rfc3339_micros(c.not_after).unwrap_or_default(),
        "key_id": c.key_id,
        "disabled": c.disabled,
        "row_version": c.row_version,
    })
}

fn key_meta_json(k: &vaelguard_core::VaultKeyMeta) -> serde_json::Value {
    serde_json::json!({
        "id": k.id,
        "vault_id": k.vault_id,
        "name": k.name,
        "description": k.description,
        "key_usage": k.key_usage.as_str(),
        "key_kind": k.key_kind.map(vaelguard_core::KeyKind::as_str),
        "visibility": k.visibility.as_str(),
        "algorithm": k.algorithm,
        "fingerprint": k.fingerprint,
        "comment": k.comment,
        "disabled": k.disabled,
        "revoked_at": k.revoked_at.map(|t| vaelguard_core::format_rfc3339_micros(t).unwrap_or_default()),
        "row_version": k.row_version,
    })
}

#[derive(Serialize)]
struct ResolveJsonOut {
    uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    utf8: Option<WireSecretText>,
    base64: WireSecretBytes,
}

/// Normalize a CLI template name to the Mark 2 `secret_type` (`social_security` -> `ssn`).
pub fn normalize_secret_type(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "social_security" | "social-security" | "ssn" => "ssn".to_owned(),
        "api-key" | "api_key" | "apikey" => "api_key".to_owned(),
        "credit-card" | "credit_card" => "credit_card".to_owned(),
        "bank-account" | "bank_account" => "bank_account".to_owned(),
        other => other.to_owned(),
    }
}

/// Write addressing for a secret upsert.
enum Addressing {
    Tree {
        group_id: Option<Id>,
        leaf_key: String,
    },
    Flat {
        key: String,
        create_missing_groups: bool,
    },
}

impl Addressing {
    fn apply_to_create(&self, dto: &mut CreateSecretDto) {
        match self {
            Self::Tree { group_id, leaf_key } => {
                dto.group_id = *group_id;
                dto.leaf_key = Some(leaf_key.clone());
            }
            Self::Flat {
                key,
                create_missing_groups,
            } => {
                dto.key = Some(key.clone());
                dto.create_missing_groups = *create_missing_groups;
            }
        }
    }

    fn apply_to_update(&self, dto: &mut UpdateSecretDto) {
        match self {
            Self::Tree { group_id, leaf_key } => {
                dto.group_id = *group_id;
                dto.leaf_key = Some(leaf_key.clone());
            }
            Self::Flat {
                key,
                create_missing_groups,
            } => {
                dto.key = Some(key.clone());
                dto.create_missing_groups = *create_missing_groups;
            }
        }
    }
}

async fn resolve_addressing(
    target: &TargetClient,
    vault_ref: Option<&str>,
    path_opt: Option<&str>,
    title_opt: Option<&str>,
    group_opt: Option<&str>,
) -> Result<Addressing, CliError> {
    let group_id = match (target, group_opt) {
        (TargetClient::Local(local), Some(g)) => resolve_local_group_id(local, Some(g)).await?,
        (TargetClient::Remote(remote), Some(g)) => {
            let vault = resolve_remote_vault(remote, vault_ref).await?;
            resolve_remote_group_id(remote, vault.id, Some(g)).await?
        }
        _ => None,
    };

    if let Some(p) = path_opt {
        let trimmed = p.trim_matches('/');
        if group_opt.is_some() {
            let leaf = trimmed.rsplit('/').next().unwrap_or(trimmed).to_owned();
            let _ = PathSegment::parse(&leaf)?;
            return Ok(Addressing::Tree {
                group_id,
                leaf_key: leaf,
            });
        }
        let _ = SecretKey::parse(trimmed)?;
        return Ok(Addressing::Flat {
            key: trimmed.to_owned(),
            create_missing_groups: true,
        });
    }

    let title = title_opt.ok_or_else(|| {
        CliError::InvalidArgs("specify a PATH positional argument or --title".to_owned())
    })?;
    let leaf = PathSegment::parse(title)?.as_str().to_owned();
    if group_opt.is_some() {
        Ok(Addressing::Tree {
            group_id,
            leaf_key: leaf,
        })
    } else {
        Ok(Addressing::Flat {
            key: leaf,
            create_missing_groups: true,
        })
    }
}

async fn template_manifest(
    target: &TargetClient,
    secret_type: &str,
) -> Result<SecretTemplateManifest, CliError> {
    match target {
        TargetClient::Local(local) => Ok(local.get_template(secret_type, 1).await?),
        TargetClient::Remote(remote) => {
            let dto = remote.get_template(secret_type, 1).await?;
            Ok(dto
                .to_manifest()
                .map_err(|_| CliError::InvalidArgs("invalid template manifest".to_owned()))?)
        }
    }
}

/// Build a template-conformant field DTO (hint/encryption from the manifest def when present).
fn conform_field(
    manifest: &SecretTemplateManifest,
    name: &str,
    value: SecretText,
    encrypted_default: bool,
) -> SecretFieldDto {
    let (type_hint, encrypted) = match manifest.field(name) {
        Some(def) => (def.type_hint, def.storage == FieldStorage::Sealed),
        None => (FieldTypeHint::Text, encrypted_default),
    };
    SecretFieldDto {
        field_id: None,
        name: name.to_owned(),
        label: None,
        type_hint,
        encrypted,
        sort_order: 0,
        value: Some(WireSecretText::new(value)),
        sealed_value: None,
        seal_id: None,
        key_id: None,
        outer_key_id: None,
    }
}

/// Upsert a typed secret; returns a uniform summary projection.
///
/// # Errors
/// Propagates client errors (sanitized).
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
async fn upsert_typed(
    target: &TargetClient,
    vault_ref: Option<&str>,
    secret_type: &str,
    addressing: Addressing,
    value: Option<SecretBytes>,
    notes: Option<SecretText>,
    username: Option<String>,
    url: Option<String>,
    fields: Vec<SecretFieldDto>,
    tags: Vec<SecretTagDto>,
) -> Result<TypedOut, CliError> {
    match target {
        TargetClient::Local(local) => {
            let key_for_lookup = match &addressing {
                Addressing::Flat { key, .. } => Some(SecretKey::parse(key)?),
                Addressing::Tree { group_id, leaf_key } => {
                    let leaf = PathSegment::parse(leaf_key)?;
                    let prefix = match group_id {
                        Some(gid) => local
                            .list_groups()
                            .await?
                            .into_iter()
                            .find(|g| g.id == *gid)
                            .map(|g| g.full_prefix),
                        None => None,
                    };
                    Some(SecretKey::from_parts(prefix.as_ref(), &leaf)?)
                }
            };
            let existing = match &key_for_lookup {
                Some(k) => local.get_secret_by_key(k).await.ok(),
                None => None,
            };
            if let Some(row) = existing {
                let existing_fields = local.list_secret_fields(row.id).await?;
                let provided_names: HashSet<String> =
                    fields.iter().map(|f| f.name.clone()).collect();
                let mut field_updates: Vec<SecretFieldUpdateDto> = Vec::new();
                for ef in &existing_fields {
                    if !provided_names.contains(ef.field_key.as_str()) {
                        field_updates.push(SecretFieldUpdateDto::keep(ef.field_key.as_str()));
                    }
                }
                for f in fields {
                    field_updates.push(SecretFieldUpdateDto::set(f));
                }
                let mut dto = UpdateSecretDto {
                    expected_row_version: row.row_version,
                    group_id: None,
                    leaf_key: None,
                    key: None,
                    create_missing_groups: false,
                    secret_type: Some(secret_type.to_owned()),
                    template_revision: Some(1),
                    url: match &url {
                        Some(u) => PatchField::Set(u.clone()),
                        None => PatchField::Unchanged,
                    },
                    username: match &username {
                        Some(u) => PatchField::Set(u.clone()),
                        None => PatchField::Unchanged,
                    },
                    icon_id: PatchField::Unchanged,
                    sort_order: None,
                    disabled: None,
                    expires_at: PatchField::Unchanged,
                    value: value.map(WireSecretBytes::new),
                    notes: match &notes {
                        Some(n) => {
                            PatchField::Set(WireSecretText::new(SecretText::new(n.as_str())))
                        }
                        None => PatchField::Unchanged,
                    },
                    fields: Some(field_updates),
                    tags: Some(tags),
                    value_cipher: None,
                    value_seal_id: None,
                    value_key_id: None,
                    value_outer_key_id: None,
                    notes_cipher: None,
                    notes_seal_id: None,
                    notes_key_id: None,
                    notes_outer_key_id: None,
                };
                addressing.apply_to_update(&mut dto);
                let updated = local.update_secret(row.id, dto).await?;
                let key = full_key(updated.leaf_key.as_str(), local, &updated).await;
                return Ok(TypedOut {
                    id: updated.id,
                    key,
                    secret_type: secret_type.to_owned(),
                    row_version: updated.row_version,
                });
            }
            let mut dto = CreateSecretDto {
                secret_type: secret_type.to_owned(),
                template_revision: 1,
                url,
                username,
                value: value.map(WireSecretBytes::new),
                notes: notes.map(WireSecretText::new),
                fields,
                tags,
                ..CreateSecretDto::default()
            };
            addressing.apply_to_create(&mut dto);
            let created = local.create_secret(dto).await?;
            let key = full_key(created.leaf_key.as_str(), local, &created).await;
            Ok(TypedOut {
                id: created.id,
                key,
                secret_type: secret_type.to_owned(),
                row_version: created.row_version,
            })
        }
        TargetClient::Remote(remote) => {
            let vault = resolve_remote_vault(remote, vault_ref).await?;
            let key_str = match &addressing {
                Addressing::Flat { key, .. } => key.clone(),
                Addressing::Tree { group_id, leaf_key } => {
                    let groups = remote.list_groups(vault.id).await?;
                    let prefix = group_id
                        .and_then(|gid| groups.iter().find(|g| g.id == gid))
                        .map(|g| g.full_prefix.clone());
                    match prefix {
                        Some(p) if !p.is_empty() => format!("{p}/{leaf_key}"),
                        _ => leaf_key.clone(),
                    }
                }
            };
            let existing = remote
                .list_secrets(vault.id, false)
                .await?
                .into_iter()
                .find(|s| s.key == key_str);
            if let Some(summary) = existing {
                let detail = remote.get_secret(vault.id, summary.id).await?;
                let provided_names: HashSet<String> =
                    fields.iter().map(|f| f.name.clone()).collect();
                let mut field_updates: Vec<SecretFieldUpdateDto> = Vec::new();
                for ef in &detail.fields {
                    if !provided_names.contains(&ef.name) {
                        field_updates.push(SecretFieldUpdateDto::keep(ef.name.clone()));
                    }
                }
                for f in fields {
                    field_updates.push(SecretFieldUpdateDto::set(f));
                }
                let mut dto = UpdateSecretDto {
                    expected_row_version: summary.row_version,
                    group_id: None,
                    leaf_key: None,
                    key: None,
                    create_missing_groups: false,
                    secret_type: Some(secret_type.to_owned()),
                    template_revision: Some(1),
                    url: match &url {
                        Some(u) => PatchField::Set(u.clone()),
                        None => PatchField::Unchanged,
                    },
                    username: match &username {
                        Some(u) => PatchField::Set(u.clone()),
                        None => PatchField::Unchanged,
                    },
                    icon_id: PatchField::Unchanged,
                    sort_order: None,
                    disabled: None,
                    expires_at: PatchField::Unchanged,
                    value: value.map(WireSecretBytes::new),
                    notes: match &notes {
                        Some(n) => {
                            PatchField::Set(WireSecretText::new(SecretText::new(n.as_str())))
                        }
                        None => PatchField::Unchanged,
                    },
                    fields: Some(field_updates),
                    tags: Some(tags),
                    value_cipher: None,
                    value_seal_id: None,
                    value_key_id: None,
                    value_outer_key_id: None,
                    notes_cipher: None,
                    notes_seal_id: None,
                    notes_key_id: None,
                    notes_outer_key_id: None,
                };
                addressing.apply_to_update(&mut dto);
                let updated = remote.update_secret(vault.id, summary.id, &dto).await?;
                return Ok(TypedOut {
                    id: updated.id,
                    key: updated.key,
                    secret_type: secret_type.to_owned(),
                    row_version: updated.row_version,
                });
            }
            let mut dto = CreateSecretDto {
                secret_type: secret_type.to_owned(),
                template_revision: 1,
                url,
                username,
                value: value.map(WireSecretBytes::new),
                notes: notes.map(WireSecretText::new),
                fields,
                tags,
                ..CreateSecretDto::default()
            };
            addressing.apply_to_create(&mut dto);
            let created = remote.create_secret(vault.id, &dto).await?;
            Ok(TypedOut {
                id: created.id,
                key: created.key,
                secret_type: secret_type.to_owned(),
                row_version: created.row_version,
            })
        }
    }
}

async fn full_key(
    _leaf: &str,
    local: &LocalVaultClient,
    row: &vaelguard_core::VaultSecret,
) -> String {
    let groups = local.list_groups().await.unwrap_or_default();
    let prefix = row
        .group_id
        .and_then(|gid| groups.iter().find(|g| g.id == gid))
        .map(|g| &g.full_prefix);
    row.key(prefix).map_or_else(
        |_| row.leaf_key.as_str().to_owned(),
        |k| k.as_str().to_owned(),
    )
}

/// Reveal a secret (local or remote) into a [`RevealedView`].
async fn reveal_view(
    target: &TargetClient,
    vault_ref: Option<&str>,
    name_or_id: &str,
    version: Option<u64>,
) -> Result<RevealedView, CliError> {
    match target {
        TargetClient::Local(local) => {
            let row = resolve_local_secret(local, name_or_id).await?;
            let revealed = match version {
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
        TargetClient::Remote(remote) => {
            let vault = resolve_remote_vault(remote, vault_ref).await?;
            let summary = resolve_remote_secret(remote, vault.id, name_or_id).await?;
            let revealed = remote
                .reveal_secret(
                    vault.id,
                    summary.id,
                    &RevealSecretRequestDto {
                        row_version: version,
                    },
                )
                .await?;
            Ok(RevealedView {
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
            })
        }
    }
}

fn parse_version_arg(raw: Option<&str>) -> Result<Option<u64>, CliError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.eq_ignore_ascii_case("latest") {
        return Ok(None);
    }
    let n = raw.parse::<u64>().map_err(|_| {
        CliError::InvalidArgs(format!(
            "invalid --version '{raw}'; expected integer row_version"
        ))
    })?;
    if n == 0 {
        return Err(CliError::InvalidArgs("version must be >= 1".to_owned()));
    }
    Ok(Some(n))
}

fn read_primary_value(args: &ArgMatches) -> Result<Option<SecretBytes>, CliError> {
    let value_env = args.try_get_one::<String>("value-env").ok().flatten();
    let value_stdin = args
        .try_get_one::<bool>("value-stdin")
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false);
    let file_arg = args.try_get_one::<PathBuf>("file").ok().flatten();
    let modes = usize::from(value_env.is_some())
        + usize::from(value_stdin)
        + usize::from(file_arg.is_some());
    if modes > 1 {
        return Err(CliError::InvalidArgs(
            "specify at most one of --value-env, --value-stdin, or --file".to_owned(),
        ));
    }
    if let Some(var) = value_env {
        Ok(Some(read_env_secret_bytes(var)?))
    } else if value_stdin {
        Ok(Some(read_stdin_bytes(false, MAX_SECRET_STDIN_BYTES)?))
    } else if let Some(fp) = file_arg {
        Ok(Some(SecretBytes::from_zeroizing(
            read_bounded_regular_file(fp, 1024 * 1024, "secret value file")?,
        )))
    } else {
        Ok(None)
    }
}

fn parse_kv_env_fields(args: &ArgMatches) -> Result<Vec<(String, SecretText)>, CliError> {
    let mut out = Vec::new();
    let kv_args: Vec<&String> = args
        .try_get_many::<String>("kv")
        .ok()
        .flatten()
        .map_or_default(Iterator::collect);
    let field_args: Vec<&String> = args
        .try_get_many::<String>("field")
        .ok()
        .flatten()
        .map_or_default(Iterator::collect);
    for raw in kv_args.iter().chain(field_args.iter()) {
        let (k, v) = raw.split_once('=').ok_or_else(|| {
            CliError::InvalidArgs("--kv/--field entries must be KEY=ENV".to_owned())
        })?;
        if k.is_empty() {
            return Err(CliError::InvalidArgs(
                "--kv key name must not be empty".to_owned(),
            ));
        }
        out.push((k.to_owned(), read_env_secret_text(v)?));
    }
    Ok(out)
}

fn parse_tags(args: &ArgMatches) -> Result<Vec<SecretTagDto>, CliError> {
    let mut out = Vec::new();
    if let Some(vals) = args.try_get_many::<String>("tag").ok().flatten() {
        for raw in vals {
            out.push(SecretTagDto::parse_pair(raw).map_err(|_| {
                CliError::InvalidArgs(format!("invalid tag '{raw}'; expected key=value"))
            })?);
        }
    }
    Ok(out)
}

/// Handle `vaelguard secret <subcommand>`.
pub async fn handle_secret(
    root: &ArgMatches,
    sub: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
    let vault_ref = vault_ref_of(root);
    match sub.subcommand() {
        Some(("list", args)) => handle_secret_list(&target, vault_ref, args, json, None).await,
        Some(("get", args)) => handle_secret_get(&target, vault_ref, args, json).await,
        Some(("set", args)) => handle_secret_set(&target, vault_ref, args, json).await,
        Some(("reveal", args)) => handle_secret_reveal(&target, vault_ref, args, json).await,
        Some(("versions", args)) => handle_versions(&target, vault_ref, args, json).await,
        Some(("version-get", args)) => handle_version_get(&target, vault_ref, args, json).await,
        Some(("version-restore", args)) => {
            handle_version_restore(&target, vault_ref, args, json).await
        }
        Some(("delete", args)) => handle_secret_delete(&target, vault_ref, args, json).await,
        _ => Err(CliError::InvalidArgs(
            "unknown secret subcommand".to_owned(),
        )),
    }
}

async fn handle_secret_list(
    target: &TargetClient,
    vault_ref: Option<&str>,
    args: &ArgMatches,
    json: bool,
    type_filter: Option<&str>,
) -> Result<(), CliError> {
    let include_deleted = args.get_flag("include-deleted");
    let query = args.get_one::<String>("query").map(String::as_str);
    let summaries: Vec<SecretSummaryDto> = match target {
        TargetClient::Local(local) => {
            let groups = local.list_groups().await?;
            let mut out = Vec::new();
            for row in local.list_secrets(include_deleted).await? {
                let prefix = row
                    .group_id
                    .and_then(|gid| groups.iter().find(|g| g.id == gid))
                    .map(|g| &g.full_prefix);
                let key = row.key(prefix).map_or_else(
                    |_| row.leaf_key.as_str().to_owned(),
                    |k| k.as_str().to_owned(),
                );
                if query.is_none_or(|q| key.contains(q))
                    && type_filter.is_none_or(|t| row.secret_type == t)
                {
                    out.push(SecretSummaryDto {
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
                        tags: Vec::new(),
                        disabled: row.disabled,
                        expires_at: row
                            .expires_at
                            .map(vaelguard_core::format_rfc3339_micros)
                            .transpose()?,
                        deleted_at: row
                            .deleted_at
                            .map(vaelguard_core::format_rfc3339_micros)
                            .transpose()?,
                        created_at: vaelguard_core::format_rfc3339_micros(row.created_at)?,
                        updated_at: vaelguard_core::format_rfc3339_micros(row.updated_at)?,
                        row_version: row.row_version,
                    });
                }
            }
            out
        }
        TargetClient::Remote(remote) => {
            let vault = resolve_remote_vault(remote, vault_ref).await?;
            let mut items = remote.list_secrets(vault.id, include_deleted).await?;
            if let Some(q) = query {
                items.retain(|s| s.key.contains(q) || s.leaf_key.contains(q));
            }
            if let Some(t) = type_filter {
                items.retain(|s| s.secret_type == t);
            }
            items
        }
    };
    emit(json, &summaries, |list| {
        for s in list {
            println!("{}\t{}\t{}\tv{}", s.id, s.secret_type, s.key, s.row_version);
        }
    })
}

async fn handle_secret_get(
    target: &TargetClient,
    vault_ref: Option<&str>,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let name_or_id = required_str(args, "name-or-id")?;
    match target {
        TargetClient::Local(local) => {
            let row = resolve_local_secret(local, name_or_id).await?;
            let key = full_key(row.leaf_key.as_str(), local, &row).await;
            let out = TypedOut {
                id: row.id,
                key,
                secret_type: row.secret_type.clone(),
                row_version: row.row_version,
            };
            emit(json, &out, |v| {
                println!(
                    "id={} type={} key={} row_version={}",
                    v.id, v.secret_type, v.key, v.row_version
                );
            })
        }
        TargetClient::Remote(remote) => {
            let vault = resolve_remote_vault(remote, vault_ref).await?;
            let summary = resolve_remote_secret(remote, vault.id, name_or_id).await?;
            emit(json, &summary, |s| {
                println!(
                    "id={} type={} key={} row_version={}",
                    s.id, s.secret_type, s.key, s.row_version
                );
            })
        }
    }
}

async fn handle_secret_set(
    target: &TargetClient,
    vault_ref: Option<&str>,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let secret_type = normalize_secret_type(
        args.get_one::<String>("type")
            .map_or("login", String::as_str),
    );
    let manifest = template_manifest(target, &secret_type).await?;
    let value = read_primary_value(args)?;
    let kv_fields = parse_kv_env_fields(args)?;
    let mut fields: Vec<SecretFieldDto> = Vec::new();
    for (k, v) in kv_fields {
        // Skip primary-target fields (value/username/url/notes) — handled as headers.
        if matches!(k.as_str(), "value" | "username" | "url" | "notes") {
            continue;
        }
        fields.push(conform_field(&manifest, &k, v, true));
    }
    let urls: Vec<&String> = args
        .get_many::<String>("url")
        .map_or_default(Iterator::collect);
    let url = urls.first().map(|s| (*s).clone());
    let username = args.get_one::<String>("username").cloned();
    let notes = args
        .get_one::<String>("note")
        .map(|name| read_env_secret_text(name))
        .transpose()?;
    let tags = parse_tags(args)?;
    let addressing = resolve_addressing(
        target,
        vault_ref,
        args.get_one::<String>("key")
            .or_else(|| args.get_one::<String>("path"))
            .map(String::as_str),
        args.get_one::<String>("title").map(String::as_str),
        args.get_one::<String>("group").map(String::as_str),
    )
    .await?;
    let out = upsert_typed(
        target,
        vault_ref,
        &secret_type,
        addressing,
        value,
        notes,
        username,
        url,
        fields,
        tags,
    )
    .await?;
    emit(json, &out, |v| {
        println!("Saved {} {} (key={})", v.secret_type, v.id, v.key);
    })
}

async fn handle_secret_reveal(
    target: &TargetClient,
    vault_ref: Option<&str>,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let name_or_id = required_str(args, "name-or-id")?;
    let version = parse_version_arg(args.get_one::<String>("version").map(String::as_str))?;
    let field = args
        .try_get_one::<String>("field")
        .ok()
        .flatten()
        .map(String::as_str);
    let view = reveal_view(target, vault_ref, name_or_id, version).await?;
    let bytes = extract_revealed_field(&view, field)?;
    if json {
        #[derive(Serialize)]
        struct RevealOut {
            utf8: Option<WireSecretText>,
            base64: WireSecretBytes,
        }
        let utf8 = SecretText::from_utf8(bytes.expose())
            .ok()
            .map(WireSecretText::new);
        return emit(
            true,
            &RevealOut {
                utf8,
                base64: WireSecretBytes::new(bytes),
            },
            |_| {},
        );
    }
    if field.is_none() && !view.fields.is_empty() {
        // Print primary value followed by each custom field as NAME=VALUE lines
        // (values are text fields in Mark 2; non-UTF8 primary falls back to raw).
        let mut stdout = std::io::stdout().lock();
        stdout
            .write_all(view.value.expose())
            .and_then(|()| stdout.write_all(b"\n"))
            .map_err(|e| CliError::Io(format!("failed writing stdout: {}", e.kind())))?;
        for (k, v) in &view.fields {
            stdout
                .write_all(k.as_bytes())
                .and_then(|()| stdout.write_all(b"="))
                .and_then(|()| stdout.write_all(v.as_bytes()))
                .and_then(|()| stdout.write_all(b"\n"))
                .map_err(|e| CliError::Io(format!("failed writing stdout: {}", e.kind())))?;
        }
        return stdout
            .flush()
            .map_err(|e| CliError::Io(format!("failed flushing stdout: {}", e.kind())));
    }
    write_raw_stdout(bytes.expose())
}

async fn handle_versions(
    target: &TargetClient,
    vault_ref: Option<&str>,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let name_or_id = required_str(args, "name-or-id")?;
    let out: Vec<VersionRowOut> = match target {
        TargetClient::Local(local) => {
            let row = resolve_local_secret(local, name_or_id).await?;
            local
                .list_secret_versions(row.id)
                .await?
                .into_iter()
                .map(|m| VersionRowOut {
                    row_version: m.row_version,
                    secret_type: m.secret_type,
                    recorded_at: vaelguard_core::format_rfc3339_micros(m.recorded_at)
                        .unwrap_or_default(),
                })
                .collect()
        }
        TargetClient::Remote(remote) => {
            let vault = resolve_remote_vault(remote, vault_ref).await?;
            let summary = resolve_remote_secret(remote, vault.id, name_or_id).await?;
            remote
                .list_secret_versions(vault.id, summary.id)
                .await?
                .versions
                .into_iter()
                .map(|v| VersionRowOut {
                    row_version: v.row_version,
                    secret_type: v.secret_type,
                    recorded_at: v.recorded_at,
                })
                .collect()
        }
    };
    emit(json, &out, |list| {
        for v in list {
            println!("v{}\t{}\t{}", v.row_version, v.secret_type, v.recorded_at);
        }
    })
}

fn parse_row_version(raw: &str) -> Result<u64, CliError> {
    let n: u64 = raw.parse().map_err(|_| {
        CliError::InvalidArgs(format!(
            "invalid version '{raw}'; expected integer row_version"
        ))
    })?;
    if n == 0 {
        return Err(CliError::InvalidArgs("version must be >= 1".to_owned()));
    }
    Ok(n)
}

async fn handle_version_get(
    target: &TargetClient,
    vault_ref: Option<&str>,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let name_or_id = required_str(args, "name-or-id")?;
    let version_raw = required_str(args, "version")?;
    let version = parse_row_version(version_raw)?;
    let view = reveal_view(target, vault_ref, name_or_id, Some(version)).await?;
    if json {
        #[derive(Serialize)]
        struct VersionOut {
            version: u64,
            utf8: Option<WireSecretText>,
            base64: WireSecretBytes,
        }
        let bytes = SecretBytes::from_slice(view.value.expose());
        let utf8 = SecretText::from_utf8(bytes.expose())
            .ok()
            .map(WireSecretText::new);
        return emit(
            true,
            &VersionOut {
                version,
                utf8,
                base64: WireSecretBytes::new(bytes),
            },
            |_| {},
        );
    }
    write_raw_stdout(view.value.expose())
}

async fn handle_version_restore(
    target: &TargetClient,
    vault_ref: Option<&str>,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let name_or_id = required_str(args, "name-or-id")?;
    let version_raw = required_str(args, "version")?;
    let version = parse_row_version(version_raw)?;
    let expected = args.get_one::<u64>("expected-row-version").copied();
    match target {
        TargetClient::Local(local) => {
            let row = resolve_local_secret(local, name_or_id).await?;
            let exp = expected.unwrap_or(row.row_version);
            let new_version = local.restore_secret_version(row.id, version, exp).await?;
            let updated = local.get_secret(row.id).await?;
            let out = TypedOut {
                id: updated.id,
                key: full_key(updated.leaf_key.as_str(), local, &updated).await,
                secret_type: updated.secret_type.clone(),
                row_version: new_version,
            };
            emit(json, &out, |v| {
                println!("Restored version {} -> row_version={}", v.id, v.row_version);
            })
        }
        TargetClient::Remote(remote) => {
            let vault = resolve_remote_vault(remote, vault_ref).await?;
            let summary = resolve_remote_secret(remote, vault.id, name_or_id).await?;
            let resp = remote
                .restore_secret_version(vault.id, summary.id, version, expected)
                .await?;
            let out = TypedOut {
                id: summary.id,
                key: summary.key.clone(),
                secret_type: summary.secret_type.clone(),
                row_version: resp.sync_seq,
            };
            emit(json, &out, |v| {
                println!("Restored version {} (sync_seq={})", v.id, v.row_version);
            })
        }
    }
}

async fn handle_secret_delete(
    target: &TargetClient,
    vault_ref: Option<&str>,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let name_or_id = required_str(args, "name-or-id")?;
    let purge = args.get_flag("purge");
    let expected = args.get_one::<u64>("expected-row-version").copied();
    let id = match target {
        TargetClient::Local(local) => {
            let row = resolve_local_secret(local, name_or_id).await?;
            let ver = expected.unwrap_or(row.row_version);
            if purge {
                local.purge_secret(row.id, ver).await?;
            } else {
                local.trash_secret(row.id, ver).await?;
            }
            row.id
        }
        TargetClient::Remote(remote) => {
            let vault = resolve_remote_vault(remote, vault_ref).await?;
            let summary = resolve_remote_secret(remote, vault.id, name_or_id).await?;
            remote
                .delete_secret(vault.id, summary.id, purge, expected)
                .await?;
            summary.id
        }
    };
    emit(json, &DeleteOut { id, purged: purge }, |v| {
        println!(
            "{} secret {}",
            if v.purged { "Purged" } else { "Trashed" },
            v.id
        );
    })
}

/// Handle `vaelguard cert <subcommand>`.
pub async fn handle_cert(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
    match sub.subcommand() {
        Some(("list", args)) => handle_cert_list(&target, vault_ref_of(root), args, json).await,
        Some(("get", args)) => handle_cert_get(&target, vault_ref_of(root), args, json).await,
        Some(("import", args)) => handle_cert_import(&target, root, args, json).await,
        Some(("export", args)) => handle_cert_export(&target, root, args, json).await,
        Some(("reveal", args)) => handle_cert_reveal(&target, vault_ref_of(root), args, json).await,
        Some(("link-key", args)) => {
            handle_cert_link_key(&target, vault_ref_of(root), args, json).await
        }
        Some(("versions" | "version-get" | "version-restore", _)) => Err(CliError::InvalidArgs(
            "standalone certificates do not have version history in Mark 2".to_owned(),
        )),
        _ => Err(CliError::InvalidArgs("unknown cert subcommand".to_owned())),
    }
}

async fn resolve_local_cert(
    local: &LocalVaultClient,
    name_or_id: &str,
) -> Result<vaelguard_core::VaultCertMeta, CliError> {
    if let Ok(id) = Id::parse_str(name_or_id) {
        return Ok(local.get_cert_meta(id).await?);
    }
    let certs = local.list_certs(false).await?;
    certs
        .into_iter()
        .find(|c| c.name == name_or_id)
        .ok_or(CliError::Client(ClientError::NotFound))
}

async fn resolve_remote_cert(
    remote: &RemoteClient,
    vault_id: Id,
    name_or_id: &str,
) -> Result<CertSummaryDto, CliError> {
    if let Ok(id) = Id::parse_str(name_or_id) {
        return Ok(remote.get_cert(vault_id, id).await?.cert);
    }
    remote
        .list_certs(vault_id, false)
        .await?
        .into_iter()
        .find(|c| c.name == name_or_id)
        .ok_or(CliError::Client(ClientError::NotFound))
}

async fn handle_cert_list(
    target: &TargetClient,
    vault_ref: Option<&str>,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let include_deleted = args.get_flag("include-deleted");
    let query = args.get_one::<String>("query").map(String::as_str);
    let rows: Vec<String> = match target {
        TargetClient::Local(local) => local
            .list_certs(include_deleted)
            .await?
            .into_iter()
            .filter(|c| query.is_none_or(|q| c.name.contains(q)))
            .map(|c| format!("{}\t{}\t{}\tv{}", c.id, c.name, c.subject, c.row_version))
            .collect(),
        TargetClient::Remote(remote) => {
            let vault = resolve_remote_vault(remote, vault_ref).await?;
            remote
                .list_certs(vault.id, include_deleted)
                .await?
                .into_iter()
                .filter(|c| query.is_none_or(|q| c.name.contains(q)))
                .map(|c| format!("{}\t{}\t{}\tv{}", c.id, c.name, c.subject, c.row_version))
                .collect()
        }
    };
    if json {
        return emit(true, &rows, |_| {});
    }
    for r in &rows {
        println!("{r}");
    }
    Ok(())
}

async fn handle_cert_get(
    target: &TargetClient,
    vault_ref: Option<&str>,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let name_or_id = required_str(args, "name-or-id")?;
    match target {
        TargetClient::Local(local) => {
            let meta = resolve_local_cert(local, name_or_id).await?;
            let out = cert_meta_json(&meta);
            emit(json, &out, |_| {
                println!(
                    "id={} name={} subject={} issuer={} serial={} fp={}",
                    meta.id, meta.name, meta.subject, meta.issuer, meta.serial, meta.fingerprint
                );
            })
        }
        TargetClient::Remote(remote) => {
            let vault = resolve_remote_vault(remote, vault_ref).await?;
            let summary = resolve_remote_cert(remote, vault.id, name_or_id).await?;
            emit(json, &summary, |c| {
                println!(
                    "id={} name={} subject={} issuer={} serial={} fp={}",
                    c.id, c.name, c.subject, c.issuer, c.serial, c.fingerprint
                );
            })
        }
    }
}

fn derive_entry_name(
    path_opt: Option<&str>,
    title_opt: Option<&str>,
    file: &Path,
) -> Result<String, CliError> {
    if let Some(t) = title_opt
        && !t.trim().is_empty()
    {
        return Ok(t.to_owned());
    }
    if let Some(p) = path_opt
        && !p.trim().is_empty()
    {
        let last = p.trim_matches('/').rsplit('/').next().unwrap_or(p);
        if !last.is_empty() {
            return Ok(last.to_owned());
        }
    }
    file.file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            CliError::InvalidArgs("specify --title or a PATH positional argument".to_owned())
        })
}

fn is_pfx_file(file: &Path) -> bool {
    file.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("pfx") || e.eq_ignore_ascii_case("p12"))
}

async fn handle_cert_import(
    target: &TargetClient,
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let vault_ref = vault_ref_of(root);
    let file = args
        .get_one::<PathBuf>("file")
        .ok_or_else(|| CliError::InvalidArgs("--file / --import-file is required".to_owned()))?;
    let passphrase = read_optional_passphrase(args)?;
    let entry_name = derive_entry_name(
        args.get_one::<String>("path").map(String::as_str),
        args.get_one::<String>("title").map(String::as_str),
        file,
    )?;

    // Bundle/PFX/passphrase imports go through the local bundle importer.
    if let TargetClient::Local(local) = target
        && (is_pfx_file(file) || passphrase.is_some())
    {
        let raw = read_bounded_regular_file(file, MAX_CRYPTO_FILE_BYTES, "certificate bundle")?;
        let passphrase_for_link = passphrase.as_ref().map(|pp| SecretText::new(pp.as_str()));
        let outcome = local
            .import_key_or_cert_bundle(&entry_name, &raw, None, passphrase)
            .await?;
        // `--passphrase-secret <key>` links an existing secret entry as the
        // bundle passphrase holder: upsert it with the passphrase actually
        // used to open the bundle (creating it under the flat key if absent).
        if let (Some(pp_secret), Some(pp_text)) = (
            args.get_one::<String>("passphrase-secret"),
            passphrase_for_link,
        ) {
            let key = pp_secret.trim_matches('/').to_owned();
            let _ = SecretKey::parse(&key)?;
            upsert_typed(
                target,
                vault_ref,
                "login",
                Addressing::Flat {
                    key,
                    create_missing_groups: true,
                },
                Some(SecretBytes::from_slice(pp_text.as_bytes())),
                None,
                None,
                None,
                Vec::new(),
                Vec::new(),
            )
            .await?;
        }
        return match (outcome.certificate, outcome.key) {
            (Some(cert), _) => {
                let out = cert_meta_json(&cert);
                emit(json, &out, |_| {
                    println!("Imported certificate {} (name={})", cert.id, cert.name);
                })
            }
            (None, Some(key)) => {
                let out = key_meta_json(&key);
                emit(json, &out, |_| {
                    println!("Imported key {} (name={})", key.id, key.name);
                })
            }
            (None, None) => Err(CliError::Client(ClientError::NotFound)),
        };
    }

    let encoding_opt = args
        .get_one::<String>("encoding")
        .map(|raw| parse_cert_encoding(raw))
        .transpose()?;
    let parsed = load_certificate(file, encoding_opt)?;
    let mut dto: CreateCertDto = parsed.into_create_dto(entry_name.clone());
    if let Some(s) = args.get_one::<String>("subject") {
        dto.subject = s.clone();
    }
    if let Some(s) = args.get_one::<String>("issuer") {
        dto.issuer = s.clone();
    }
    if let Some(s) = args.get_one::<String>("serial") {
        dto.serial = s.clone();
    }
    if let Some(s) = args.get_one::<String>("not-before") {
        dto.not_before = s.clone();
    }
    if let Some(s) = args.get_one::<String>("not-after") {
        dto.not_after = s.clone();
    }

    match target {
        TargetClient::Local(local) => {
            let meta = local.create_cert(dto).await?;
            let out = cert_meta_json(&meta);
            emit(json, &out, |_| {
                println!("Imported certificate {} (name={})", meta.id, meta.name);
            })
        }
        TargetClient::Remote(remote) => {
            let vault = resolve_remote_vault(remote, vault_ref).await?;
            let detail = remote.create_cert(vault.id, &dto).await?;
            emit(json, &detail.cert, |c| {
                println!("Imported certificate {} (name={})", c.id, c.name);
            })
        }
    }
}

async fn handle_cert_export(
    target: &TargetClient,
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    ensure_local_only(root, "cert export")?;
    let TargetClient::Local(local) = target else {
        return Err(CliError::InvalidArgs(
            "cert export operates on local .vgdb databases".to_owned(),
        ));
    };
    let name_or_id = required_str(args, "name-or-id")?;
    let dest = args
        .get_one::<PathBuf>("export-file")
        .ok_or_else(|| CliError::InvalidArgs("--export-file is required".to_owned()))?;
    let format = match args.get_one::<String>("format").map(String::as_str) {
        Some(raw) => parse_cert_export_format(raw)?,
        None => infer_cert_export_format(dest),
    };
    let passphrase = read_optional_passphrase(args)?;
    let meta = resolve_local_cert(local, name_or_id).await?;
    local
        .export_key_or_cert(meta.id, format, passphrase.as_ref(), dest)
        .await?;
    let out = ExportOut {
        id: meta.id,
        export_file: dest.display().to_string(),
        format: format!("{format:?}"),
    };
    emit(json, &out, |v| {
        println!(
            "Exported certificate {} -> {} ({})",
            v.id, v.export_file, v.format
        );
    })
}

async fn handle_cert_reveal(
    target: &TargetClient,
    vault_ref: Option<&str>,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let name_or_id = required_str(args, "name-or-id")?;
    if let Some(v) = args.get_one::<String>("version")
        && !v.eq_ignore_ascii_case("latest")
    {
        return Err(CliError::InvalidArgs(
            "standalone certificates do not have versions; omit --version".to_owned(),
        ));
    }
    match target {
        TargetClient::Local(local) => {
            let meta = resolve_local_cert(local, name_or_id).await?;
            let body = local.reveal_cert(meta.id).await?;
            if json {
                #[derive(Serialize)]
                struct CertRevealJson {
                    encoding: String,
                    leaf_base64: String,
                    chain_base64: Vec<String>,
                }
                use base64::Engine as _;
                let out = CertRevealJson {
                    encoding: body.encoding.as_str().to_owned(),
                    leaf_base64: base64::engine::general_purpose::STANDARD.encode(&body.leaf),
                    chain_base64: body
                        .chain
                        .iter()
                        .map(|c| base64::engine::general_purpose::STANDARD.encode(c))
                        .collect(),
                };
                return emit(true, &out, |_| {});
            }
            let mut stdout = std::io::stdout().lock();
            stdout
                .write_all(&body.leaf)
                .map_err(|e| CliError::Io(format!("failed writing stdout: {}", e.kind())))?;
            if body.encoding == vaelguard_core::CertEncoding::Pem && !body.leaf.ends_with(b"\n") {
                stdout
                    .write_all(b"\n")
                    .map_err(|e| CliError::Io(format!("failed writing stdout: {}", e.kind())))?;
            }
            for c in &body.chain {
                stdout
                    .write_all(c)
                    .map_err(|e| CliError::Io(format!("failed writing stdout: {}", e.kind())))?;
                if body.encoding == vaelguard_core::CertEncoding::Pem && !c.ends_with(b"\n") {
                    stdout.write_all(b"\n").map_err(|e| {
                        CliError::Io(format!("failed writing stdout: {}", e.kind()))
                    })?;
                }
            }
            stdout
                .flush()
                .map_err(|e| CliError::Io(format!("failed flushing stdout: {}", e.kind())))
        }
        TargetClient::Remote(remote) => {
            let vault = resolve_remote_vault(remote, vault_ref).await?;
            let summary = resolve_remote_cert(remote, vault.id, name_or_id).await?;
            let detail = remote.reveal_cert(vault.id, summary.id).await?;
            if json {
                return emit(true, &detail, |_| {});
            }
            let mut stdout = std::io::stdout().lock();
            if let Some(leaf) = &detail.leaf {
                stdout
                    .write_all(&leaf.0)
                    .map_err(|e| CliError::Io(format!("failed writing stdout: {}", e.kind())))?;
            }
            for c in &detail.chain {
                stdout
                    .write_all(&c.0)
                    .map_err(|e| CliError::Io(format!("failed writing stdout: {}", e.kind())))?;
            }
            stdout
                .flush()
                .map_err(|e| CliError::Io(format!("failed flushing stdout: {}", e.kind())))
        }
    }
}

fn update_cert_dto(expected: u64, key_id: Id) -> UpdateCertDto {
    UpdateCertDto {
        expected_row_version: expected,
        name: None,
        description: None,
        encoding: None,
        fingerprint: None,
        subject: None,
        issuer: None,
        serial: None,
        not_before: None,
        not_after: None,
        key_id: Some(key_id),
        leaf: None,
        chain: None,
        cert_cipher: None,
        seal_id: None,
        key_id_dek: None,
        outer_key_id: None,
        disabled: None,
        expires_at: None,
    }
}

async fn handle_cert_link_key(
    target: &TargetClient,
    vault_ref: Option<&str>,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let cert_ref = required_str(args, "cert-id")?;
    let key_ref = required_str(args, "key-id")?;
    match target {
        TargetClient::Local(local) => {
            let cert = resolve_local_cert(local, cert_ref).await?;
            let key = resolve_local_key(local, key_ref).await?;
            let updated = local
                .update_cert(cert.id, update_cert_dto(cert.row_version, key.id))
                .await?;
            let out = cert_meta_json(&updated);
            let updated_id = updated.id;
            emit(json, &out, |_| {
                println!("Linked cert {} -> key {}", updated_id, key.id);
            })
        }
        TargetClient::Remote(remote) => {
            let vault = resolve_remote_vault(remote, vault_ref).await?;
            let cert = resolve_remote_cert(remote, vault.id, cert_ref).await?;
            let key = resolve_remote_key(remote, vault.id, key_ref).await?;
            let updated = remote
                .update_cert(
                    vault.id,
                    cert.id,
                    &update_cert_dto(cert.row_version, key.id),
                )
                .await?;
            emit(json, &updated.cert, |c| {
                println!("Linked cert {} -> key {}", c.id, key.id);
            })
        }
    }
}

async fn resolve_local_key(
    local: &LocalVaultClient,
    name_or_id: &str,
) -> Result<vaelguard_core::VaultKeyMeta, CliError> {
    if let Ok(id) = Id::parse_str(name_or_id) {
        return Ok(local.get_key_meta(id).await?);
    }
    local
        .list_keys(false)
        .await?
        .into_iter()
        .find(|k| k.name == name_or_id)
        .ok_or(CliError::Client(ClientError::NotFound))
}

async fn resolve_remote_key(
    remote: &RemoteClient,
    vault_id: Id,
    name_or_id: &str,
) -> Result<KeySummaryDto, CliError> {
    if let Ok(id) = Id::parse_str(name_or_id) {
        return Ok(remote.get_key(vault_id, id).await?);
    }
    remote
        .list_keys(vault_id, false)
        .await?
        .into_iter()
        .find(|k| k.name == name_or_id)
        .ok_or(CliError::Client(ClientError::NotFound))
}

/// Handle `vaelguard key <subcommand>`.
pub async fn handle_key(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
    match sub.subcommand() {
        Some(("list", args)) => handle_key_list(&target, vault_ref_of(root), args, json).await,
        Some(("get", args)) => handle_key_get(&target, vault_ref_of(root), args, json).await,
        Some(("generate", args)) => handle_key_generate(&target, root, args, json).await,
        Some(("import", args)) => handle_key_import(&target, root, args, json).await,
        Some(("export", args)) => handle_key_export(&target, root, args, json).await,
        Some(("reveal", args)) => handle_key_reveal(&target, vault_ref_of(root), args, json).await,
        Some(("revoke", args)) => handle_key_revoke(&target, vault_ref_of(root), args, json).await,
        Some(("versions" | "version-get" | "version-restore", _)) => Err(CliError::InvalidArgs(
            "standalone keys do not have version history in Mark 2".to_owned(),
        )),
        _ => Err(CliError::InvalidArgs("unknown key subcommand".to_owned())),
    }
}

async fn handle_key_list(
    target: &TargetClient,
    vault_ref: Option<&str>,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let include_deleted = args.get_flag("include-deleted");
    let query = args.get_one::<String>("query").map(String::as_str);
    let rows: Vec<String> = match target {
        TargetClient::Local(local) => local
            .list_keys(include_deleted)
            .await?
            .into_iter()
            .filter(|k| query.is_none_or(|q| k.name.contains(q)))
            .map(|k| format!("{}\t{}\t{}\tv{}", k.id, k.name, k.algorithm, k.row_version))
            .collect(),
        TargetClient::Remote(remote) => {
            let vault = resolve_remote_vault(remote, vault_ref).await?;
            remote
                .list_keys(vault.id, include_deleted)
                .await?
                .into_iter()
                .filter(|k| query.is_none_or(|q| k.name.contains(q)))
                .map(|k| format!("{}\t{}\t{}\tv{}", k.id, k.name, k.algorithm, k.row_version))
                .collect()
        }
    };
    if json {
        return emit(true, &rows, |_| {});
    }
    for r in &rows {
        println!("{r}");
    }
    Ok(())
}

async fn handle_key_get(
    target: &TargetClient,
    vault_ref: Option<&str>,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let name_or_id = required_str(args, "name-or-id")?;
    match target {
        TargetClient::Local(local) => {
            let meta = resolve_local_key(local, name_or_id).await?;
            let out = key_meta_json(&meta);
            emit(json, &out, |_| {
                println!(
                    "id={} name={} usage={} kind={} alg={} fp={} revoked={}",
                    meta.id,
                    meta.name,
                    meta.key_usage.as_str(),
                    meta.key_kind.map_or("-", |kk| kk.as_str()),
                    meta.algorithm,
                    meta.fingerprint,
                    meta.revoked_at.map_or("no", |_| "yes")
                );
            })
        }
        TargetClient::Remote(remote) => {
            let vault = resolve_remote_vault(remote, vault_ref).await?;
            let summary = resolve_remote_key(remote, vault.id, name_or_id).await?;
            emit(json, &summary, |k| {
                println!(
                    "id={} name={} usage={} kind={} alg={} fp={} revoked={}",
                    k.id,
                    k.name,
                    k.key_usage.as_str(),
                    k.key_kind.map_or("-", |kk| kk.as_str()),
                    k.algorithm,
                    k.fingerprint,
                    k.revoked_at.as_deref().unwrap_or("no")
                );
            })
        }
    }
}

fn default_usage_for_key_kind(key_kind: KeyKind) -> KeyUsage {
    match key_kind {
        KeyKind::Ed25519 => KeyUsage::Ssh,
        KeyKind::X25519 => KeyUsage::Age,
        KeyKind::Symmetric128 | KeyKind::Symmetric192 | KeyKind::Symmetric256 => {
            KeyUsage::Symmetric
        }
        KeyKind::EcP256
        | KeyKind::EcP384
        | KeyKind::EcP521
        | KeyKind::Rsa2048
        | KeyKind::Rsa3072
        | KeyKind::Rsa4096 => KeyUsage::Tls,
    }
}

async fn handle_key_generate(
    target: &TargetClient,
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    ensure_local_only(root, "key generate")?;
    let TargetClient::Local(local) = target else {
        return Err(CliError::InvalidArgs(
            "key generate operates on local .vgdb databases".to_owned(),
        ));
    };
    let entry_name = derive_entry_name(
        args.get_one::<String>("path").map(String::as_str),
        args.get_one::<String>("title").map(String::as_str),
        Path::new("key"),
    )?;
    let key_kind = parse_key_kind(required_str(args, "key-kind")?)?;
    let usage = match args.get_one::<String>("usage").map(String::as_str) {
        Some(raw) => parse_key_usage(raw)?,
        None => default_usage_for_key_kind(key_kind),
    };
    let comment = args.get_one::<String>("comment").map_or("", String::as_str);
    let meta = local
        .generate_and_store_key(&entry_name, key_kind, usage, comment)
        .await?;
    let out = key_meta_json(&meta);
    emit(json, &out, |_| {
        println!(
            "Generated key {} (name={}, kind={}, usage={})",
            meta.id,
            meta.name,
            meta.key_kind.map_or("-", |kk| kk.as_str()),
            meta.key_usage.as_str()
        );
    })
}

async fn handle_key_import(
    target: &TargetClient,
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let vault_ref = vault_ref_of(root);
    if args.get_flag("generate") {
        if args.get_one::<String>("key-kind").is_none() {
            return Err(CliError::InvalidArgs(
                "--key-kind is required when --generate is set".to_owned(),
            ));
        }
        return handle_key_generate(target, root, args, json).await;
    }

    let file = args
        .get_one::<PathBuf>("file")
        .ok_or_else(|| CliError::InvalidArgs("--file / --import-file is required".to_owned()))?;
    let entry_name = derive_entry_name(
        args.get_one::<String>("path").map(String::as_str),
        args.get_one::<String>("title").map(String::as_str),
        file,
    )?;
    let passphrase = read_optional_passphrase(args)?;
    let usage_opt = args
        .get_one::<String>("usage")
        .map(|raw| parse_key_usage(raw))
        .transpose()?;

    if let TargetClient::Local(local) = target
        && (is_pfx_file(file) || passphrase.is_some() || usage_opt.is_none())
    {
        let raw = read_bounded_regular_file(file, MAX_CRYPTO_FILE_BYTES, "key bundle")?;
        let outcome = local
            .import_key_or_cert_bundle(&entry_name, &raw, usage_opt, passphrase)
            .await?;
        return match (outcome.key, outcome.certificate) {
            (Some(key), _) => {
                let out = key_meta_json(&key);
                emit(json, &out, |_| {
                    println!("Imported key {} (name={})", key.id, key.name);
                })
            }
            (None, Some(cert)) => {
                let out = cert_meta_json(&cert);
                emit(json, &out, |_| {
                    println!("Imported certificate {} (name={})", cert.id, cert.name);
                })
            }
            (None, None) => Err(CliError::Client(ClientError::NotFound)),
        };
    }

    let usage = usage_opt.ok_or_else(|| CliError::InvalidArgs("--usage is required".to_owned()))?;
    let algorithm = args.get_one::<String>("algorithm").map_or(
        match usage {
            KeyUsage::Ssh => "ssh-ed25519",
            KeyUsage::Tls => "ec-p256",
            KeyUsage::Age => "age-x25519",
            _ => "generic",
        },
        String::as_str,
    );
    let visibility = parse_key_visibility(
        args.get_one::<String>("visibility")
            .map_or("private", String::as_str),
    )?;
    let public_file = args.get_one::<PathBuf>("public-file").map(PathBuf::as_path);
    let comment = args.get_one::<String>("comment").map(String::as_str);
    let parsed = load_key(file, public_file, usage, visibility, algorithm, comment)?;
    let mut dto: CreateKeyDto = parsed.into_create_dto(entry_name.clone());
    if let Some(raw_kind) = args.get_one::<String>("key-kind") {
        dto.key_kind = Some(parse_key_kind(raw_kind)?);
    }
    match target {
        TargetClient::Local(local) => {
            let meta = local.create_key(dto).await?;
            let out = key_meta_json(&meta);
            emit(json, &out, |_| {
                println!("Imported key {} (name={})", meta.id, meta.name);
            })
        }
        TargetClient::Remote(remote) => {
            let vault = resolve_remote_vault(remote, vault_ref).await?;
            let summary = remote.create_key(vault.id, &dto).await?;
            emit(json, &summary, |k| {
                println!("Imported key {} (name={})", k.id, k.name);
            })
        }
    }
}

async fn handle_key_export(
    target: &TargetClient,
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    ensure_local_only(root, "key export")?;
    let TargetClient::Local(local) = target else {
        return Err(CliError::InvalidArgs(
            "key export operates on local .vgdb databases".to_owned(),
        ));
    };
    let name_or_id = required_str(args, "name-or-id")?;
    let dest = args
        .get_one::<PathBuf>("export-file")
        .ok_or_else(|| CliError::InvalidArgs("--export-file is required".to_owned()))?;
    let passphrase = read_optional_passphrase(args)?;
    let meta = resolve_local_key(local, name_or_id).await?;
    let format = match args.get_one::<String>("format").map(String::as_str) {
        Some(raw) => parse_key_export_format(raw)?,
        None => infer_key_export_format(dest, passphrase.is_some(), Some(meta.key_usage)),
    };
    local
        .export_key_or_cert(meta.id, format, passphrase.as_ref(), dest)
        .await?;
    let out = ExportOut {
        id: meta.id,
        export_file: dest.display().to_string(),
        format: format!("{format:?}"),
    };
    emit(json, &out, |v| {
        println!("Exported key {} -> {} ({})", v.id, v.export_file, v.format);
    })
}

async fn handle_key_reveal(
    target: &TargetClient,
    vault_ref: Option<&str>,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let name_or_id = required_str(args, "name-or-id")?;
    if let Some(v) = args.get_one::<String>("version")
        && !v.eq_ignore_ascii_case("latest")
    {
        return Err(CliError::InvalidArgs(
            "standalone keys do not have versions; omit --version".to_owned(),
        ));
    }
    match target {
        TargetClient::Local(local) => {
            let meta = resolve_local_key(local, name_or_id).await?;
            let body = local.reveal_key(meta.id).await?;
            if let vaelguard_core::KeyBodyFormat::GenericRaw(bytes) = &body.format {
                if json {
                    #[derive(Serialize)]
                    struct KeyRevealJson {
                        base64: WireSecretBytes,
                    }
                    return emit(
                        true,
                        &KeyRevealJson {
                            base64: WireSecretBytes::new(SecretBytes::from_slice(bytes.expose())),
                        },
                        |_| {},
                    );
                }
                write_raw_stdout(bytes.expose())
            } else {
                // Structured (Unified/SshParsed) plaintext is exported via `key export`;
                // reveal prints redacted metadata only.
                #[derive(Serialize)]
                struct KeyMetaJson {
                    algorithm: String,
                    has_private: bool,
                }
                emit(
                    json,
                    &KeyMetaJson {
                        algorithm: body.algorithm.clone(),
                        has_private: true,
                    },
                    |v| {
                        println!(
                            "key: alg={} (structured material; use 'key export' to write PEM material)",
                            v.algorithm
                        );
                    },
                )
            }
        }
        TargetClient::Remote(remote) => {
            let vault = resolve_remote_vault(remote, vault_ref).await?;
            let summary = resolve_remote_key(remote, vault.id, name_or_id).await?;
            let detail = remote.reveal_key(vault.id, summary.id).await?;
            match &detail.private_key {
                Some(bytes) => {
                    if json {
                        return emit(true, &detail, |_| {});
                    }
                    write_raw_stdout(bytes.as_secret().expose())
                }
                None => emit(json, &detail, |_| {
                    println!("key has no plaintext private material (public or sealed)");
                }),
            }
        }
    }
}

async fn handle_key_revoke(
    target: &TargetClient,
    vault_ref: Option<&str>,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let name_or_id = required_str(args, "name-or-id")?;
    let expected = args.get_one::<u64>("expected-row-version").copied();
    let id = match target {
        TargetClient::Local(local) => {
            let meta = resolve_local_key(local, name_or_id).await?;
            let ver = expected.unwrap_or(meta.row_version);
            local.revoke_key(meta.id, ver).await?;
            meta.id
        }
        TargetClient::Remote(remote) => {
            let vault = resolve_remote_vault(remote, vault_ref).await?;
            let summary = resolve_remote_key(remote, vault.id, name_or_id).await?;
            remote.revoke_key(vault.id, summary.id, expected).await?;
            summary.id
        }
    };
    emit(json, &RevokeOut { id, revoked: true }, |v| {
        println!("Revoked key {}", v.id);
    })
}

/// Handle typed template commands (`login`, `note`, `ssh`, `device`, `wifi`,
/// `database`, `credit-card`, `bank-account`, `ssn`, `apikey`).
pub async fn handle_typed(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    let (command, args) = sub
        .subcommand()
        .ok_or_else(|| CliError::InvalidArgs("typed subcommand required".to_owned()))?;
    let command_name = root.subcommand().map_or("", |(n, _)| n);
    let secret_type = typed_command_type(command_name);
    match command {
        "list" => {
            let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
            handle_secret_list(&target, vault_ref_of(root), args, json, Some(&secret_type)).await
        }
        "get" => {
            let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
            handle_secret_get(&target, vault_ref_of(root), args, json).await
        }
        "set" => handle_typed_set(root, args, &secret_type, command_name, json).await,
        "reveal" => {
            let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
            handle_secret_reveal(&target, vault_ref_of(root), args, json).await
        }
        "versions" => {
            let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
            handle_versions(&target, vault_ref_of(root), args, json).await
        }
        "version-get" => {
            let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
            handle_version_get(&target, vault_ref_of(root), args, json).await
        }
        "version-restore" => {
            let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
            handle_version_restore(&target, vault_ref_of(root), args, json).await
        }
        _ => Err(CliError::InvalidArgs("unknown typed subcommand".to_owned())),
    }
}

fn typed_command_type(command_name: &str) -> String {
    match command_name {
        "login" | "note" => "login".to_owned(),
        "ssh" => "ssh".to_owned(),
        "device" => "device".to_owned(),
        "wifi" => "wifi".to_owned(),
        "database" => "database".to_owned(),
        "credit-card" => "credit_card".to_owned(),
        "bank-account" => "bank_account".to_owned(),
        "ssn" | "social-security" => "ssn".to_owned(),
        "apikey" => "api_key".to_owned(),
        other => normalize_secret_type(other),
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_typed_set(
    root: &ArgMatches,
    args: &ArgMatches,
    secret_type: &str,
    command_name: &str,
    json: bool,
) -> Result<(), CliError> {
    // Login keeps the Mark 1 password disambiguation (unlock vs login password).
    if command_name == "login" {
        let (override_, source) = split_login_set_passwords(root)?;
        let target = open_target(root, &override_).await?;
        let username = required_str(args, "username")?;
        if username.trim().is_empty() {
            return Err(CliError::InvalidArgs(
                "login --username cannot be empty or whitespace".to_owned(),
            ));
        }
        let password = match source {
            PasswordSource::Env(var) => {
                SecretBytes::from_slice(read_env_secret_text(&var)?.as_bytes())
            }
            PasswordSource::Stdin => read_stdin_bytes(true, MAX_PASSWORD_STDIN_BYTES)?,
        };
        let manifest = template_manifest(&target, "login").await?;
        let kv_fields = parse_kv_env_fields(args)?;
        let mut fields: Vec<SecretFieldDto> = Vec::new();
        for (k, v) in kv_fields {
            if !matches!(
                k.as_str(),
                "value" | "password" | "username" | "url" | "notes"
            ) {
                fields.push(conform_field(&manifest, &k, v, true));
            }
        }
        let urls: Vec<&String> = args
            .get_many::<String>("url")
            .map_or_default(Iterator::collect);
        let notes = args
            .get_one::<String>("notes")
            .map(|name| read_env_secret_text(name))
            .transpose()?;
        let addressing = resolve_addressing(
            &target,
            vault_ref_of(root),
            args.get_one::<String>("path").map(String::as_str),
            args.get_one::<String>("title").map(String::as_str),
            args.get_one::<String>("group").map(String::as_str),
        )
        .await?;
        let out = upsert_typed(
            &target,
            vault_ref_of(root),
            "login",
            addressing,
            Some(password),
            notes,
            Some(username.to_owned()),
            urls.first().map(|u| (*u).clone()),
            fields,
            Vec::new(),
        )
        .await?;
        return emit(json, &out, |v| {
            println!("Saved login {} (key={})", v.id, v.key);
        });
    }

    if command_name == "note" {
        let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
        let path = required_str(args, "path")?;
        let body_file = args.get_one::<PathBuf>("body-file");
        let body_stdin = args.get_flag("body-stdin");
        if body_file.is_some() == body_stdin {
            return Err(CliError::InvalidArgs(
                "specify exactly one of --body-file or --body-stdin".to_owned(),
            ));
        }
        let body_text = if let Some(file) = body_file {
            let raw = read_bounded_regular_file(file, MAX_NOTE_FILE_BYTES, "note body file")?;
            SecretText::from_utf8(&raw).map_err(|_| {
                CliError::InvalidArgs("note body file must be valid UTF-8".to_owned())
            })?
        } else {
            read_stdin_text(false, MAX_SECRET_STDIN_BYTES)?
        };
        let tags = parse_tags(args)?;
        let addressing = resolve_addressing(
            &target,
            vault_ref_of(root),
            Some(path),
            args.get_one::<String>("title").map(String::as_str),
            None,
        )
        .await?;
        let out = upsert_typed(
            &target,
            vault_ref_of(root),
            "login",
            addressing,
            Some(SecretBytes::from_slice(body_text.as_bytes())),
            None,
            None,
            None,
            Vec::new(),
            tags,
        )
        .await?;
        return emit(json, &out, |v| {
            println!("Saved note {} (key={})", v.id, v.key);
        });
    }

    // Generic typed set for ssh/device/wifi/database/credit-card/bank-account/ssn/api_key.
    let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
    let manifest = template_manifest(&target, secret_type).await?;
    let value = read_primary_value(args)?;
    let kv_fields = parse_kv_env_fields(args)?;
    let mut fields: Vec<SecretFieldDto> = Vec::new();
    for (k, v) in kv_fields {
        if matches!(k.as_str(), "value" | "username" | "url" | "notes") {
            continue;
        }
        fields.push(conform_field(&manifest, &k, v, true));
    }
    let username = args.get_one::<String>("username").cloned();
    let urls: Vec<&String> = args
        .get_many::<String>("url")
        .map_or_default(Iterator::collect);
    let addressing = resolve_addressing(
        &target,
        vault_ref_of(root),
        args.get_one::<String>("path").map(String::as_str),
        args.get_one::<String>("title").map(String::as_str),
        args.get_one::<String>("group").map(String::as_str),
    )
    .await?;
    let out = upsert_typed(
        &target,
        vault_ref_of(root),
        secret_type,
        addressing,
        value,
        None,
        username,
        urls.first().map(|u| (*u).clone()),
        fields,
        parse_tags(args)?,
    )
    .await?;
    emit(json, &out, |v| {
        println!("Saved {} {} (key={})", v.secret_type, v.id, v.key);
    })
}

/// Disambiguate `--password-env` / `--password-stdin` between local DB unlock and `login set`.
fn split_login_set_passwords(
    root: &ArgMatches,
) -> Result<(UnlockPasswordOverride, PasswordSource), CliError> {
    let mut events: Vec<(usize, PasswordSource)> = Vec::new();
    if let (Some(indices), Some(vars)) = (
        root.indices_of("password-env"),
        root.get_many::<String>("password-env"),
    ) {
        for (idx, var) in indices.zip(vars) {
            events.push((idx, PasswordSource::Env(var.clone())));
        }
    }
    if root.get_count("password-stdin") > 0
        && let Some(indices) = root.indices_of("password-stdin")
    {
        for idx in indices {
            events.push((idx, PasswordSource::Stdin));
        }
    }
    events.sort_by_key(|(idx, _)| *idx);

    if events.is_empty() {
        return Err(CliError::InvalidArgs(
            "login set requires --password-env <VAR> or --password-stdin for the login password"
                .to_owned(),
        ));
    }

    let is_local = root.contains_id("local-db")
        && (root.value_source("local-db") == Some(clap::parser::ValueSource::CommandLine)
            || !root.contains_id("server"));

    let unlock_pw_env = root.get_one::<String>("unlock-password-env");
    let unlock_pw_stdin = root.get_flag("unlock-password-stdin");
    if unlock_pw_env.is_some() && unlock_pw_stdin {
        return Err(CliError::InvalidArgs(
            "cannot combine --unlock-password-env and --unlock-password-stdin".to_owned(),
        ));
    }

    if let Some(var) = unlock_pw_env {
        if events.len() > 1 {
            return Err(CliError::InvalidArgs(
                "expected a single --password-env or --password-stdin for login set".to_owned(),
            ));
        }
        return Ok((
            UnlockPasswordOverride::Force(PasswordSource::Env(var.clone())),
            events.pop().expect("len == 1").1,
        ));
    }

    if unlock_pw_stdin {
        if events.len() > 1 {
            return Err(CliError::InvalidArgs(
                "expected a single --password-env or --password-stdin for login set".to_owned(),
            ));
        }
        return Ok((
            UnlockPasswordOverride::Force(PasswordSource::Stdin),
            events.pop().expect("len == 1").1,
        ));
    }

    if !is_local {
        if events.len() > 1 {
            return Err(CliError::InvalidArgs(
                "expected a single --password-env or --password-stdin for login set".to_owned(),
            ));
        }
        return Ok((
            UnlockPasswordOverride::UseGlobalFlags,
            events.pop().expect("len == 1").1,
        ));
    }

    match events.len() {
        1 => Ok((
            UnlockPasswordOverride::SkipGlobalPassword,
            events.pop().expect("len == 1").1,
        )),
        2 => {
            let secret_pw = events.pop().expect("2nd").1;
            let unlock_pw = events.pop().expect("1st").1;
            Ok((UnlockPasswordOverride::Force(unlock_pw), secret_pw))
        }
        _ => Err(CliError::InvalidArgs(
            "too many --password-env/--password-stdin flags; use --unlock-password-env + --password-env"
                .to_owned(),
        )),
    }
}

/// Handle `vaelguard template <ls|get|create|retire>`.
pub async fn handle_template(
    root: &ArgMatches,
    sub: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
    match sub.subcommand() {
        Some(("ls" | "list", _)) => {
            let dtos: Vec<TemplateDto> = match &target {
                TargetClient::Local(local) => local
                    .list_templates(false)
                    .await?
                    .iter()
                    .map(TemplateDto::from_manifest)
                    .collect(),
                TargetClient::Remote(remote) => remote.list_templates(false).await?,
            };
            emit(json, &dtos, |list| {
                for t in list {
                    println!(
                        "{}\tr{}\t{}\tfields={}",
                        t.secret_type,
                        t.revision,
                        t.display_name,
                        t.fields.len()
                    );
                }
            })
        }
        Some(("get", args)) => {
            let secret_type = normalize_secret_type(required_str(args, "secret-type")?);
            let revision = args.get_one::<i64>("revision").copied().unwrap_or(1);
            let dto = match &target {
                TargetClient::Local(local) => {
                    TemplateDto::from_manifest(&local.get_template(&secret_type, revision).await?)
                }
                TargetClient::Remote(remote) => remote.get_template(&secret_type, revision).await?,
            };
            emit(json, &dto, |t| {
                println!("{} rev{}: {}", t.secret_type, t.revision, t.display_name);
                for f in &t.fields {
                    println!(
                        "  {} ({:?}, {:?}, {:?}) required={}",
                        f.field_key, f.target, f.type_hint, f.storage, f.required
                    );
                }
            })
        }
        Some(("create" | "publish", args)) => {
            let file = args
                .get_one::<PathBuf>("file")
                .ok_or_else(|| CliError::InvalidArgs("--file is required".to_owned()))?;
            let raw = read_bounded_regular_file(file, MAX_TEMPLATE_FILE_BYTES, "template file")?;
            let dto: TemplateDto = serde_json::from_slice(&raw).map_err(|_| {
                CliError::InvalidArgs("template file is not a valid TemplateDto JSON".to_owned())
            })?;
            match &target {
                TargetClient::Local(local) => {
                    let manifest = dto.to_manifest().map_err(|_| {
                        CliError::InvalidArgs("invalid template manifest".to_owned())
                    })?;
                    vaelguard_core::validate_template_manifest(&manifest).map_err(|_| {
                        CliError::InvalidArgs("template manifest failed validation".to_owned())
                    })?;
                    local.publish_template(&manifest).await?;
                }
                TargetClient::Remote(remote) => {
                    remote.publish_template(&dto).await?;
                }
            }
            emit(json, &dto, |t| {
                println!("Published template {} rev{}", t.secret_type, t.revision);
            })
        }
        Some(("retire", args)) => {
            let secret_type = normalize_secret_type(required_str(args, "secret-type")?);
            let revision = args.get_one::<i64>("revision").copied().unwrap_or(1);
            match &target {
                TargetClient::Local(local) => {
                    local.retire_template(&secret_type, revision).await?;
                }
                TargetClient::Remote(remote) => {
                    remote.retire_template(&secret_type, revision).await?;
                }
            }
            emit(
                json,
                &serde_json::json!({"secret_type": secret_type, "revision": revision, "retired": true}),
                |_| println!("Retired template {secret_type} rev{revision}"),
            )
        }
        _ => Err(CliError::InvalidArgs(
            "unknown template subcommand".to_owned(),
        )),
    }
}

/// Handle `vaelguard member-share <create|revoke|redeem|ls>`.
#[allow(clippy::too_many_lines)]
pub async fn handle_member_share(
    root: &ArgMatches,
    sub: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let TargetClient::Remote(remote) =
        open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?
    else {
        return Err(CliError::InvalidArgs(
            "member-share operates on remote --server vaults".to_owned(),
        ));
    };
    match sub.subcommand() {
        Some(("create", args)) => {
            let recipient = parse_id_arg(args, "recipient")?;
            let domain = match required_str(args, "domain")?.to_ascii_lowercase().as_str() {
                "secret" => ShareDomain::Secret,
                "cert" | "certificate" => ShareDomain::Cert,
                "key" => ShareDomain::Key,
                other => {
                    return Err(CliError::InvalidArgs(format!(
                        "invalid --domain '{other}'; expected secret, cert, or key"
                    )));
                }
            };
            let item_id = parse_id_arg(args, "item")?;
            let vault = resolve_remote_vault(
                &remote,
                args.get_one::<String>("vault")
                    .map(String::as_str)
                    .or_else(|| root.get_one::<String>("vault").map(String::as_str)),
            )
            .await?;
            let pinned = match args.get_one::<u64>("pinned-row-version").copied() {
                Some(v) => v,
                None => match domain {
                    ShareDomain::Secret => {
                        remote
                            .get_secret(vault.id, item_id)
                            .await?
                            .secret
                            .row_version
                    }
                    ShareDomain::Cert => remote.get_cert(vault.id, item_id).await?.cert.row_version,
                    ShareDomain::Key => remote.get_key(vault.id, item_id).await?.row_version,
                },
            };
            let projection: Vec<String> = args
                .get_many::<String>("projection")
                .map_or_else(|| vec!["value".to_owned()], |vals| vals.cloned().collect());
            let dto = MemberShareCreateDto {
                recipient_principal_id: recipient,
                vault_id: vault.id,
                domain,
                item_id,
                pinned_row_version: pinned,
                projection,
                ttl_secs: args.get_one::<u64>("ttl").copied(),
                max_views: args.get_one::<u64>("max-views").copied(),
                expires_at: args.get_one::<String>("expires-at").cloned(),
            };
            let created = remote.create_member_share(&dto).await?;
            // The share token is shown exactly once (explicit share creation).
            emit(json, &created, |c| {
                println!(
                    "Created member-share {} (expires={}, pinned_row_version={})",
                    c.share_id, c.expires_at, c.pinned_row_version
                );
                println!("Share token (shown once): {}", c.token.as_secret().as_str());
            })
        }
        Some(("revoke", args)) => {
            let share_id = parse_id_arg(args, "id")?;
            remote.revoke_member_share(share_id).await?;
            emit(
                json,
                &serde_json::json!({"share_id": share_id, "revoked": true}),
                |_| println!("Revoked member-share {share_id}"),
            )
        }
        Some(("redeem", args)) => {
            let token_env = required_str(args, "token-env")?;
            let token = read_env_secret_text(token_env)?;
            let resp = remote
                .redeem_member_share(&MemberShareRedeemDto {
                    token: WireSecretText::new(token),
                })
                .await?;
            if json {
                return emit(true, &resp, |_| {});
            }
            if let Some(value) = &resp.value {
                write_raw_stdout(value.as_secret().expose())?;
            } else if let Some(leaf) = &resp.leaf {
                write_raw_stdout(&leaf.0)?;
            } else if let Some(blob) = &resp.public_blob {
                write_raw_stdout(&blob.0)?;
            } else {
                println!("Redeemed share {} (no value in projection)", resp.share_id);
            }
            Ok(())
        }
        Some(("ls" | "list", _)) => {
            let shares = remote.list_member_shares().await?;
            let values: Vec<serde_json::Value> = shares
                .iter()
                .map(|s| {
                    serde_json::json!({
                        "share_id": s.share_id,
                        "vault_id": s.vault_id,
                        "domain": format!("{:?}", s.domain),
                        "item_id": s.item_id,
                        "expires_at": s.expires_at,
                    })
                })
                .collect();
            emit(json, &values, |list| {
                for s in list {
                    println!(
                        "{}\tvault={} domain={} item={} expires={}",
                        s["share_id"], s["vault_id"], s["domain"], s["item_id"], s["expires_at"]
                    );
                }
            })
        }
        _ => Err(CliError::InvalidArgs(
            "unknown member-share subcommand".to_owned(),
        )),
    }
}

fn parse_id_arg(args: &ArgMatches, id: &str) -> Result<Id, CliError> {
    let raw = required_str(args, id)?;
    Id::parse_str(raw).map_err(|_| CliError::InvalidArgs(format!("invalid --{id} UUID")))
}

/// Handle `vaelguard version <ls|get|restore>`.
pub async fn handle_version(
    root: &ArgMatches,
    sub: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
    let vault_ref = vault_ref_of(root);
    match sub.subcommand() {
        Some(("ls" | "list", args)) => {
            let name_or_id = required_str(args, "secret")?;
            let out: Vec<VersionRowOut> = match &target {
                TargetClient::Local(local) => {
                    let row = resolve_local_secret(local, name_or_id).await?;
                    local
                        .list_secret_versions(row.id)
                        .await?
                        .into_iter()
                        .map(|m| VersionRowOut {
                            row_version: m.row_version,
                            secret_type: m.secret_type,
                            recorded_at: vaelguard_core::format_rfc3339_micros(m.recorded_at)
                                .unwrap_or_default(),
                        })
                        .collect()
                }
                TargetClient::Remote(remote) => {
                    let vault = resolve_remote_vault(remote, vault_ref).await?;
                    let summary = resolve_remote_secret(remote, vault.id, name_or_id).await?;
                    remote
                        .list_secret_versions(vault.id, summary.id)
                        .await?
                        .versions
                        .into_iter()
                        .map(|v| VersionRowOut {
                            row_version: v.row_version,
                            secret_type: v.secret_type,
                            recorded_at: v.recorded_at,
                        })
                        .collect()
                }
            };
            emit(json, &out, |list| {
                for v in list {
                    println!("v{}\t{}\t{}", v.row_version, v.secret_type, v.recorded_at);
                }
            })
        }
        Some(("get", args)) => {
            let name_or_id = required_str(args, "secret")?;
            let version_raw = required_str(args, "version")?;
            let version = parse_row_version(version_raw)?;
            let view = reveal_view(&target, vault_ref, name_or_id, Some(version)).await?;
            write_raw_stdout(view.value.expose())
        }
        Some(("restore", args)) => {
            let name_or_id = required_str(args, "secret")?;
            let version_raw = required_str(args, "version")?;
            let version = parse_row_version(version_raw)?;
            let expected = args.get_one::<u64>("expected-row-version").copied();
            match &target {
                TargetClient::Local(local) => {
                    let row = resolve_local_secret(local, name_or_id).await?;
                    let exp = expected.unwrap_or(row.row_version);
                    let new_version = local.restore_secret_version(row.id, version, exp).await?;
                    emit(
                        json,
                        &serde_json::json!({"secret_id": row.id, "row_version": new_version}),
                        |_| println!("Restored secret {} to row_version={new_version}", row.id),
                    )
                }
                TargetClient::Remote(remote) => {
                    let vault = resolve_remote_vault(remote, vault_ref).await?;
                    let summary = resolve_remote_secret(remote, vault.id, name_or_id).await?;
                    let resp = remote
                        .restore_secret_version(vault.id, summary.id, version, expected)
                        .await?;
                    emit(
                        json,
                        &serde_json::json!({"secret_id": summary.id, "sync_seq": resp.sync_seq}),
                        |_| {
                            println!(
                                "Restored secret {} (sync_seq={})",
                                summary.id, resp.sync_seq
                            );
                        },
                    )
                }
            }
        }
        _ => Err(CliError::InvalidArgs(
            "unknown version subcommand".to_owned(),
        )),
    }
}

/// Handle `vaelguard resolve <vg://(<vault>|~<mount>)/<key>[#<selector>]>`.
pub async fn handle_resolve(
    root: &ArgMatches,
    sub: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let raw_uri = required_str(sub, "uri")?;
    let uri = VgUri::parse(raw_uri)?;
    let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
    let secret = match &target {
        TargetClient::Local(local) => local.resolve_vg_uri(&uri).await?,
        TargetClient::Remote(remote) => remote.resolve_vg_uri(&uri).await?,
    };
    if json {
        let utf8 = std::str::from_utf8(secret.expose())
            .ok()
            .map(SecretText::new)
            .map(WireSecretText::new);
        let out = ResolveJsonOut {
            uri: uri.to_string(),
            utf8,
            base64: WireSecretBytes::new(secret),
        };
        emit(true, &out, |_| {})
    } else {
        write_raw_stdout(secret.expose())
    }
}

fn read_optional_passphrase(args: &ArgMatches) -> Result<Option<SecretText>, CliError> {
    let pp_literal = args.get_one::<String>("passphrase");
    let pp_env = args.get_one::<String>("passphrase-env");
    let pp_stdin = args.get_flag("passphrase-stdin");
    let count =
        usize::from(pp_literal.is_some()) + usize::from(pp_env.is_some()) + usize::from(pp_stdin);
    if count > 1 {
        return Err(CliError::InvalidArgs(
            "specify at most one of --passphrase, --passphrase-env, or --passphrase-stdin"
                .to_owned(),
        ));
    }
    if let Some(raw) = pp_literal {
        return Ok(Some(read_env_secret_text(raw)?));
    }
    if let Some(var) = pp_env {
        return Ok(Some(read_env_secret_text(var)?));
    }
    if pp_stdin {
        return Ok(Some(read_stdin_text(true, MAX_PASSWORD_STDIN_BYTES)?));
    }
    Ok(None)
}

fn vault_ref_of(root: &ArgMatches) -> Option<&str> {
    root.get_one::<String>("vault").map(String::as_str)
}

fn required_str<'a>(args: &'a ArgMatches, id: &str) -> Result<&'a str, CliError> {
    args.get_one::<String>(id)
        .map(String::as_str)
        .ok_or_else(|| CliError::InvalidArgs(format!("missing required argument '{id}'")))
}
