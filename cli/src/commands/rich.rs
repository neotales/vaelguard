//! Rich L2 entry & organization commands (`group`, `tag`, `field`, `files`, `icon`, `passkey`).

use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};

use clap::ArgMatches;
use ed25519_dalek::SigningKey;
use p256::SecretKey as P256SecretKey;
use serde::Serialize;
use vaelguard::error::CliError;
use vaelguard::fs_safe::{read_bounded_regular_file, write_regular_file_0600};
use vaelguard_client::{ClientError, LocalVaultClient};
use vaelguard_core::api::{FolderDto, WireSecretBytes};
use vaelguard_core::{
    BUILTIN_ICONS, CustomField, CustomFieldKind, Id, KeyBytes, MAX_ATTACHMENT_BYTES,
    MAX_ICON_BYTES, MAX_PAYLOAD_BYTES, PasskeyAlg, PasskeyBody, Payload, SecretBytes, SecretText,
    Vault, VaultIconKind, VaultPath, VaultSecretKind,
};
use zeroize::Zeroizing;

use crate::commands::{
    SlotOverride, build_folder_path_map, copy_to_clipboard, ensure_local_only, open_local,
    resolve_any_local_secret, resolve_local_group, resolve_local_vault,
};
use crate::factors::{
    MAX_SECRET_STDIN_BYTES, UnlockPasswordOverride, prompt_secret_bytes, read_env_secret_bytes,
    read_stdin_bytes,
};
use crate::output::{emit, write_raw_stdout};

#[derive(Serialize)]
struct GroupOut {
    id: Id,
    parent_id: Option<Id>,
    path: String,
    name: Option<String>,
    icon: Option<String>,
    row_version: u64,
}

#[derive(Serialize)]
struct MvGroupOut {
    group_id: Id,
    new_parent_id: Option<Id>,
    sync_seq: u64,
}

#[derive(Serialize)]
struct RmGroupOut {
    group_id: Id,
    sync_seq: u64,
}

#[derive(Serialize)]
struct TagOut {
    secret_id: Id,
    path: String,
    key: String,
    value: Option<String>,
}

#[derive(Serialize)]
struct RmTagOut<'a> {
    secret_id: Id,
    removed_key: &'a str,
    sync_seq: u64,
}

#[derive(Serialize)]
struct FieldMetaOut {
    name: String,
    kind: &'static str,
}

#[derive(Serialize)]
struct ClipFieldOut {
    copied: bool,
    ttl_secs: u64,
}

#[derive(Serialize)]
struct FieldValOut<'a> {
    name: &'a str,
    value: WireSecretBytes,
}

#[derive(Serialize)]
struct SetFieldOut<'a> {
    secret_id: Id,
    field: &'a str,
    kind: &'static str,
    row_version: u64,
}

#[derive(Serialize)]
struct RmFieldOut<'a> {
    secret_id: Id,
    removed: &'a str,
    row_version: u64,
}

#[derive(Serialize)]
struct AttachmentMetaOut {
    id: Id,
    secret_id: Id,
    filename: String,
    content_type: String,
    byte_len: u64,
    sha256: String,
}

#[derive(Serialize)]
struct GetFileOut {
    id: Id,
    filename: String,
    out_path: String,
    byte_len: u64,
}

#[derive(Serialize)]
struct RmFileOut {
    attachment_id: Id,
    sync_seq: u64,
}

#[derive(Serialize)]
struct IconOut {
    id: String,
    kind: &'static str,
    slug: Option<String>,
    width: Option<u16>,
    height: Option<u16>,
}

#[derive(Serialize)]
struct SetIconOut {
    target_kind: &'static str,
    target_id: Id,
    icon_id: String,
    sync_seq: u64,
}

#[derive(Serialize)]
struct RmIconOut {
    icon_id: String,
    deleted: bool,
}

#[derive(Serialize)]
struct PasskeyMetaOut {
    id: Id,
    path: String,
    rp_id: String,
    rp_name: String,
    user_name: String,
    alg: &'static str,
    credential_id_hex: String,
    sign_count: u32,
}

#[derive(Serialize)]
struct RmPkOut {
    secret_id: Id,
    purged: bool,
    sync_seq: u64,
}

/// Handle `vaelguard group <subcommand>`.
pub async fn handle_group(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    ensure_local_only(root, "group")?;
    let local = open_local(
        root,
        None,
        SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    let vault = resolve_local_vault(root, &local).await?;

    match sub.subcommand() {
        Some(("ls", args)) => handle_group_ls(&local, &vault, args, json).await,
        Some(("add", args)) => handle_group_add(&local, &vault, args, json).await,
        Some(("mv", args)) => handle_group_mv(&local, &vault, args, json).await,
        Some(("rename", args)) => handle_group_rename(&local, &vault, args, json).await,
        Some(("rm", args)) => handle_group_rm(&local, &vault, args, json).await,
        _ => Err(CliError::InvalidArgs("unknown group subcommand".to_owned())),
    }
}

async fn handle_group_ls(
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let include_deleted = args.get_flag("include-deleted");
    let groups = local.list_groups(vault.id, include_deleted).await?;
    let path_map = build_folder_path_map(&groups);
    let out: Vec<GroupOut> = groups
        .into_iter()
        .map(|g| GroupOut {
            path: path_map.get(&g.id).cloned().unwrap_or_default(),
            id: g.id,
            parent_id: g.parent_id,
            name: g.name,
            icon: g.icon,
            row_version: g.row_version,
        })
        .collect();
    emit(json, &out, |list| {
        for g in list {
            println!(
                "{}\t{}\ticon={}\tv{}",
                g.id,
                g.path,
                g.icon.as_deref().unwrap_or("-"),
                g.row_version
            );
        }
    })
}

async fn handle_group_add(
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let raw_path = required_str(args, "path")?;
    let parent_arg = args.get_one::<String>("parent").map(String::as_str);
    let icon = args.get_one::<String>("icon").map(String::as_str);
    let note_secret = args
        .get_one::<String>("notes")
        .map(|name| crate::factors::read_env_secret_text(name))
        .transpose()?;
    let notes = note_secret.as_ref().map(SecretText::as_str);

    let created: FolderDto = if let Some(p_arg) = parent_arg {
        let parent = resolve_local_group(local, vault.id, p_arg).await?;
        local
            .create_group(vault.id, Some(parent.id), raw_path, icon, notes)
            .await?
    } else {
        create_nested_groups(local, vault.id, raw_path, icon, notes).await?
    };

    let groups = local.list_groups(vault.id, false).await?;
    let path_map = build_folder_path_map(&groups);
    let out = GroupOut {
        path: path_map
            .get(&created.id)
            .cloned()
            .unwrap_or_else(|| created.name.clone().unwrap_or_default()),
        id: created.id,
        parent_id: created.parent_id,
        name: created.name,
        icon: created.icon,
        row_version: created.row_version,
    };
    emit(json, &out, |g| {
        println!("Created group {} (path={})", g.id, g.path);
    })
}

async fn handle_group_mv(
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let src_arg = required_str(args, "src")?;
    let dst_arg = required_str(args, "dst-parent")?;
    let new_name_opt = args.get_one::<String>("name").map(String::as_str);
    let src = resolve_local_group(local, vault.id, src_arg).await?;
    let dst_id = if dst_arg == "/" || dst_arg.eq_ignore_ascii_case("root") {
        None
    } else {
        Some(resolve_local_group(local, vault.id, dst_arg).await?.id)
    };
    let final_name = new_name_opt.or(src.name.as_deref()).unwrap_or("group");
    let seq = local
        .rename_or_move_folder(
            vault.id,
            src.id,
            dst_id,
            final_name,
            src.icon.as_deref(),
            src.notes.as_deref(),
            src.row_version,
        )
        .await?;
    emit(
        json,
        &MvGroupOut {
            group_id: src.id,
            new_parent_id: dst_id,
            sync_seq: seq,
        },
        |v| println!("Moved group {} (sync_seq={})", v.group_id, v.sync_seq),
    )
}

async fn handle_group_rename(
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let src_arg = required_str(args, "src")?;
    let new_name = required_str(args, "name")?;
    let src = resolve_local_group(local, vault.id, src_arg).await?;
    let seq = local
        .rename_or_move_folder(
            vault.id,
            src.id,
            src.parent_id,
            new_name,
            src.icon.as_deref(),
            src.notes.as_deref(),
            src.row_version,
        )
        .await?;
    emit(
        json,
        &MvGroupOut {
            group_id: src.id,
            new_parent_id: src.parent_id,
            sync_seq: seq,
        },
        |v| println!("Renamed group {} (sync_seq={})", v.group_id, v.sync_seq),
    )
}

async fn handle_group_rm(
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let target = required_str(args, "path")?;
    let grp = resolve_local_group(local, vault.id, target).await?;
    let seq = local.trash_group(vault.id, grp.id, grp.row_version).await?;
    emit(
        json,
        &RmGroupOut {
            group_id: grp.id,
            sync_seq: seq,
        },
        |v| println!("Trashed group {} (sync_seq={})", v.group_id, v.sync_seq),
    )
}

async fn create_nested_groups(
    local: &LocalVaultClient,
    vault_id: Id,
    raw_path: &str,
    icon: Option<&str>,
    notes: Option<&str>,
) -> Result<FolderDto, CliError> {
    let segments: Vec<&str> = raw_path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if segments.is_empty() {
        return Err(CliError::InvalidArgs(
            "group path must not be empty".to_owned(),
        ));
    }
    let mut existing = local.list_groups(vault_id, false).await?;
    let mut cur_parent: Option<Id> = None;
    let mut last_created: Option<FolderDto> = None;

    for (idx, seg) in segments.iter().enumerate() {
        let is_last = idx + 1 == segments.len();
        if let Some(found) = existing
            .iter()
            .find(|g| g.parent_id == cur_parent && g.name.as_deref() == Some(*seg))
            .cloned()
        {
            if is_last {
                return Err(CliError::Client(ClientError::Conflict));
            }
            cur_parent = Some(found.id);
        } else {
            let created = local
                .create_group(
                    vault_id,
                    cur_parent,
                    seg,
                    if is_last { icon } else { None },
                    if is_last { notes } else { None },
                )
                .await?;
            cur_parent = Some(created.id);
            existing.push(created.clone());
            last_created = Some(created);
        }
    }
    last_created.ok_or(CliError::Client(ClientError::Conflict))
}

/// Handle `vaelguard tag <subcommand>`.
pub async fn handle_tag(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    ensure_local_only(root, "tag")?;
    let local = open_local(
        root,
        None,
        SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    let vault = resolve_local_vault(root, &local).await?;

    match sub.subcommand() {
        Some(("ls", args)) => handle_tag_ls(&local, &vault, args, json).await,
        Some(("set", args)) => handle_tag_set(&local, &vault, args, json).await,
        Some(("rm", args)) => handle_tag_rm(&local, &vault, args, json).await,
        _ => Err(CliError::InvalidArgs("unknown tag subcommand".to_owned())),
    }
}

async fn handle_tag_ls(
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let entry_opt = args.get_one::<String>("entry").map(String::as_str);
    let mut out = Vec::new();
    if let Some(entry) = entry_opt {
        let detail = resolve_any_local_secret(local, vault.id, entry, None).await?;
        for t in local.list_secret_tags(vault.id, detail.secret.id).await? {
            out.push(TagOut {
                secret_id: detail.secret.id,
                path: detail.secret.path.clone(),
                key: t.tag_key,
                value: t.tag_value,
            });
        }
    } else {
        for it in local.list_secrets(vault.id, None, false, None).await? {
            for t in local.list_secret_tags(vault.id, it.id).await? {
                out.push(TagOut {
                    secret_id: it.id,
                    path: it.path.clone(),
                    key: t.tag_key,
                    value: t.tag_value,
                });
            }
        }
    }
    emit(json, &out, |list| {
        for t in list {
            match &t.value {
                Some(v) => println!("{}\t{}={v}", t.path, t.key),
                None => println!("{}\t{}", t.path, t.key),
            }
        }
    })
}

async fn handle_tag_set(
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let entry = required_str(args, "entry")?;
    let kvs: Vec<&String> = args
        .get_many::<String>("kv")
        .map_or_default(Iterator::collect);
    let detail = resolve_any_local_secret(local, vault.id, entry, None).await?;

    let mut existing: Vec<(String, Option<String>)> = local
        .list_secret_tags(vault.id, detail.secret.id)
        .await?
        .into_iter()
        .map(|t| (t.tag_key, t.tag_value))
        .collect();

    for raw in kvs {
        let (k, v) = parse_kv(raw)?;
        if let Some(slot) = existing.iter_mut().find(|(ek, _)| ek == k) {
            slot.1 = v.map(str::to_owned);
        } else {
            existing.push((k.to_owned(), v.map(str::to_owned)));
        }
    }

    let refs: Vec<(&str, Option<&str>)> = existing
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_deref()))
        .collect();
    let seq = local
        .set_secret_tags(vault.id, detail.secret.id, &refs)
        .await?;
    let out: Vec<TagOut> = existing
        .into_iter()
        .map(|(key, value)| TagOut {
            secret_id: detail.secret.id,
            path: detail.secret.path.clone(),
            key,
            value,
        })
        .collect();
    emit(json, &out, |_| {
        println!("Updated tags on {} (sync_seq={seq})", detail.secret.path);
    })
}

async fn handle_tag_rm(
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let entry = required_str(args, "entry")?;
    let key = required_str(args, "key")?;
    let detail = resolve_any_local_secret(local, vault.id, entry, None).await?;
    let existing = local.list_secret_tags(vault.id, detail.secret.id).await?;
    let before = existing.len();
    let remaining: Vec<(String, Option<String>)> = existing
        .into_iter()
        .filter(|t| t.tag_key != key)
        .map(|t| (t.tag_key, t.tag_value))
        .collect();
    if remaining.len() == before {
        return Err(CliError::Client(ClientError::NotFound));
    }
    let refs: Vec<(&str, Option<&str>)> = remaining
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_deref()))
        .collect();
    let seq = local
        .set_secret_tags(vault.id, detail.secret.id, &refs)
        .await?;
    emit(
        json,
        &RmTagOut {
            secret_id: detail.secret.id,
            removed_key: key,
            sync_seq: seq,
        },
        |v| println!("Removed tag '{}' (sync_seq={})", v.removed_key, v.sync_seq),
    )
}

/// Handle `vaelguard field <subcommand>`.
pub async fn handle_field(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    ensure_local_only(root, "field")?;
    let local = open_local(
        root,
        None,
        SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    let vault = resolve_local_vault(root, &local).await?;

    match sub.subcommand() {
        Some(("ls", args)) => handle_field_ls(&local, &vault, args, json).await,
        Some(("get", args)) => handle_field_get(root, &local, &vault, args, json).await,
        Some(("set", args)) => handle_field_set(&local, &vault, args, json).await,
        Some(("rm", args)) => handle_field_rm(&local, &vault, args, json).await,
        _ => Err(CliError::InvalidArgs("unknown field subcommand".to_owned())),
    }
}

async fn handle_field_ls(
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let entry = required_str(args, "entry")?;
    let detail = resolve_any_local_secret(local, vault.id, entry, None).await?;
    let fields = local
        .get_secret_custom_fields(vault.id, detail.secret.id)
        .await?;
    let out: Vec<FieldMetaOut> = fields
        .into_iter()
        .map(|f| FieldMetaOut {
            name: f.name,
            kind: match f.kind {
                CustomFieldKind::Text => "text",
                CustomFieldKind::Hidden => "hidden",
            },
        })
        .collect();
    emit(json, &out, |list| {
        for f in list {
            println!("{}\t{}", f.name, f.kind);
        }
    })
}

async fn handle_field_get(
    root: &ArgMatches,
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let entry = required_str(args, "entry")?;
    let name = required_str(args, "name")?;
    let clip = args.get_flag("clip");
    let ttl = args.get_one::<u64>("ttl").copied();
    let detail = resolve_any_local_secret(local, vault.id, entry, None).await?;
    let fields = local
        .get_secret_custom_fields(vault.id, detail.secret.id)
        .await?;
    let found = fields
        .into_iter()
        .find(|f| f.name == name)
        .ok_or(CliError::Client(ClientError::NotFound))?;
    if clip {
        let text = SecretText::from_utf8(found.value.expose()).map_err(|_| {
            CliError::InvalidArgs("field value is not valid UTF-8 for clipboard".to_owned())
        })?;
        let copied = copy_to_clipboard(root, &text, ttl).await?;
        emit(
            json,
            &ClipFieldOut {
                copied: true,
                ttl_secs: copied.ttl_secs,
            },
            |v| println!("Copied field '{name}' to clipboard (ttl={}s)", v.ttl_secs),
        )?;
        return copied.wait_local_clear().await;
    }
    if json {
        emit(
            true,
            &FieldValOut {
                name,
                value: WireSecretBytes::new(found.value),
            },
            |_| {},
        )
    } else {
        write_raw_stdout(found.value.expose())
    }
}

async fn handle_field_set(
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let entry = required_str(args, "entry")?;
    let name = required_str(args, "name")?;
    let protected = args.get_flag("protected");
    let env_var = args.get_one::<String>("env");
    let use_stdin = args.get_flag("stdin");
    let file_path = args.get_one::<PathBuf>("file");
    let modes =
        usize::from(env_var.is_some()) + usize::from(use_stdin) + usize::from(file_path.is_some());
    if modes > 1 {
        return Err(CliError::InvalidArgs(
            "specify at most one of --env, --stdin, or --file".to_owned(),
        ));
    }
    let value = if let Some(var) = env_var {
        read_env_secret_bytes(var)?
    } else if use_stdin {
        read_stdin_bytes(false, MAX_SECRET_STDIN_BYTES)?
    } else if let Some(fp) = file_path {
        SecretBytes::from_zeroizing(read_bounded_regular_file(
            fp,
            MAX_PAYLOAD_BYTES,
            "custom field file",
        )?)
    } else if std::io::stdin().is_terminal() {
        prompt_secret_bytes("Field value: ")?
    } else {
        return Err(CliError::InvalidArgs(
            "field value required (--env, --stdin, or --file)".to_owned(),
        ));
    };
    let kind = if protected {
        CustomFieldKind::Hidden
    } else {
        CustomFieldKind::Text
    };

    let detail = resolve_any_local_secret(local, vault.id, entry, None).await?;
    let mut fields = local
        .get_secret_custom_fields(vault.id, detail.secret.id)
        .await?;
    if let Some(slot) = fields.iter_mut().find(|f| f.name == name) {
        slot.kind = kind;
        slot.value = value;
    } else {
        fields.push(CustomField {
            name: name.to_owned(),
            kind,
            value,
        });
    }
    let updated = local
        .set_secret_custom_fields(
            vault.id,
            detail.secret.id,
            fields,
            detail.secret.row_version,
        )
        .await?;
    emit(
        json,
        &SetFieldOut {
            secret_id: updated.id,
            field: name,
            kind: if protected { "hidden" } else { "text" },
            row_version: updated.row_version,
        },
        |v| {
            println!(
                "Saved custom field '{}' (row_version={})",
                v.field, v.row_version
            );
        },
    )
}

async fn handle_field_rm(
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let entry = required_str(args, "entry")?;
    let name = required_str(args, "name")?;
    let detail = resolve_any_local_secret(local, vault.id, entry, None).await?;
    let mut fields = local
        .get_secret_custom_fields(vault.id, detail.secret.id)
        .await?;
    let before = fields.len();
    fields.retain(|f| f.name != name);
    if fields.len() == before {
        return Err(CliError::Client(ClientError::NotFound));
    }
    let updated = local
        .set_secret_custom_fields(
            vault.id,
            detail.secret.id,
            fields,
            detail.secret.row_version,
        )
        .await?;
    emit(
        json,
        &RmFieldOut {
            secret_id: updated.id,
            removed: name,
            row_version: updated.row_version,
        },
        |v| {
            println!(
                "Removed custom field '{}' (row_version={})",
                v.removed, v.row_version
            );
        },
    )
}

/// Handle `vaelguard files <subcommand>`.
pub async fn handle_files(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    ensure_local_only(root, "files")?;
    let local = open_local(
        root,
        None,
        SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    let vault = resolve_local_vault(root, &local).await?;

    match sub.subcommand() {
        Some(("ls", args)) => handle_files_ls(&local, &vault, args, json).await,
        Some(("add", args)) => handle_files_add(&local, &vault, args, json).await,
        Some(("get", args)) => handle_files_get(&local, &vault, args, json).await,
        Some(("rm", args)) => handle_files_rm(&local, &vault, args, json).await,
        _ => Err(CliError::InvalidArgs("unknown files subcommand".to_owned())),
    }
}

async fn handle_files_ls(
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let entry = required_str(args, "entry")?;
    let detail = resolve_any_local_secret(local, vault.id, entry, None).await?;
    let metas = local
        .list_secret_attachments(vault.id, detail.secret.id)
        .await?;
    let out: Vec<AttachmentMetaOut> = metas
        .into_iter()
        .map(|m| AttachmentMetaOut {
            id: m.id,
            secret_id: m.secret_id,
            filename: m.filename.as_str().to_owned(),
            content_type: m.content_type,
            byte_len: m.byte_len,
            sha256: hex::encode(m.sha256),
        })
        .collect();
    emit(json, &out, |list| {
        for a in list {
            println!(
                "{}\t{}\t{}\t{}B\t{}",
                a.id, a.filename, a.content_type, a.byte_len, a.sha256
            );
        }
    })
}

async fn handle_files_add(
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let entry = required_str(args, "entry")?;
    let file_path = args
        .get_one::<PathBuf>("file")
        .ok_or_else(|| CliError::InvalidArgs("file path required".to_owned()))?;
    let filename = if let Some(n) = args.get_one::<String>("name") {
        n.clone()
    } else {
        file_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| CliError::InvalidArgs("cannot determine filename".to_owned()))?
            .to_owned()
    };
    let mime = args
        .get_one::<String>("mime")
        .map_or_else(|| guess_mime(&filename), String::as_str);
    let max_bytes = usize::try_from(MAX_ATTACHMENT_BYTES).unwrap_or(16_777_216);
    let bytes = read_bounded_regular_file(file_path, max_bytes, "attachment file")?;
    let secret = SecretBytes::from_zeroizing(bytes);
    let detail = resolve_any_local_secret(local, vault.id, entry, None).await?;
    let meta = local
        .put_secret_attachment(vault.id, detail.secret.id, &filename, mime, &secret)
        .await?;
    let out = AttachmentMetaOut {
        id: meta.id,
        secret_id: meta.secret_id,
        filename: meta.filename.as_str().to_owned(),
        content_type: meta.content_type,
        byte_len: meta.byte_len,
        sha256: hex::encode(meta.sha256),
    };
    emit(json, &out, |a| {
        println!(
            "Attached {} ({}, {} bytes, id={})",
            a.filename, a.content_type, a.byte_len, a.id
        );
    })
}

async fn handle_files_get(
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let entry = required_str(args, "entry")?;
    let file_ref = required_str(args, "file-id")?;
    let out_path = args
        .get_one::<PathBuf>("out")
        .ok_or_else(|| CliError::InvalidArgs("--out is required".to_owned()))?;
    let detail = resolve_any_local_secret(local, vault.id, entry, None).await?;
    let att_id = resolve_attachment_id(local, vault.id, detail.secret.id, file_ref).await?;
    let (meta, plaintext) = local.get_secret_attachment(vault.id, att_id).await?;
    write_regular_file_0600(out_path, plaintext.expose(), "attachment output")?;
    let out = GetFileOut {
        id: meta.id,
        filename: meta.filename.as_str().to_owned(),
        out_path: out_path.display().to_string(),
        byte_len: meta.byte_len,
    };
    emit(json, &out, |v| {
        println!(
            "Saved {} ({} bytes) -> {}",
            v.filename, v.byte_len, v.out_path
        );
    })
}

async fn handle_files_rm(
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let entry = required_str(args, "entry")?;
    let file_ref = required_str(args, "file-id")?;
    let detail = resolve_any_local_secret(local, vault.id, entry, None).await?;
    let att_id = resolve_attachment_id(local, vault.id, detail.secret.id, file_ref).await?;
    let seq = local.delete_secret_attachment(vault.id, att_id).await?;
    emit(
        json,
        &RmFileOut {
            attachment_id: att_id,
            sync_seq: seq,
        },
        |v| {
            println!(
                "Deleted attachment {} (sync_seq={})",
                v.attachment_id, v.sync_seq
            );
        },
    )
}

async fn resolve_attachment_id(
    local: &LocalVaultClient,
    vault_id: Id,
    secret_id: Id,
    file_ref: &str,
) -> Result<Id, CliError> {
    if let Ok(id) = Id::parse_str(file_ref) {
        return Ok(id);
    }
    let metas = local.list_secret_attachments(vault_id, secret_id).await?;
    let matches: Vec<_> = metas
        .into_iter()
        .filter(|m| m.filename.as_str() == file_ref)
        .collect();
    match matches.len() {
        0 => Err(CliError::Client(ClientError::NotFound)),
        1 => Ok(matches[0].id),
        _ => Err(CliError::InvalidArgs(format!(
            "multiple attachments named '{file_ref}'; pass attachment UUID"
        ))),
    }
}

fn guess_mime(filename: &str) -> &'static str {
    let Some(ext) = Path::new(filename).extension().and_then(|e| e.to_str()) else {
        return "application/octet-stream";
    };
    if ext.eq_ignore_ascii_case("txt") || ext.eq_ignore_ascii_case("md") {
        "text/plain"
    } else if ext.eq_ignore_ascii_case("json") {
        "application/json"
    } else if ext.eq_ignore_ascii_case("png") {
        "image/png"
    } else if ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg") {
        "image/jpeg"
    } else if ext.eq_ignore_ascii_case("pem") || ext.eq_ignore_ascii_case("crt") {
        "application/x-pem-file"
    } else {
        "application/octet-stream"
    }
}

/// Handle `vaelguard icon <subcommand>`.
pub async fn handle_icon(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    ensure_local_only(root, "icon")?;
    let local = open_local(
        root,
        None,
        SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    let vault = resolve_local_vault(root, &local).await?;

    match sub.subcommand() {
        Some(("ls", _)) => handle_icon_ls(&local, &vault, json).await,
        Some(("add", args)) => handle_icon_add(&local, &vault, args, json).await,
        Some(("set", args)) => handle_icon_set(&local, &vault, args, json).await,
        Some(("rm", args)) => handle_icon_rm(&local, &vault, args, json).await,
        _ => Err(CliError::InvalidArgs("unknown icon subcommand".to_owned())),
    }
}

async fn handle_icon_ls(
    local: &LocalVaultClient,
    vault: &Vault,
    json: bool,
) -> Result<(), CliError> {
    let custom = local.list_icons(vault.id).await?;
    let mut out: Vec<IconOut> = custom
        .into_iter()
        .map(|ic| IconOut {
            id: ic.id,
            kind: match ic.kind {
                VaultIconKind::BuiltIn => "builtin",
                VaultIconKind::CustomPng => "custom_png",
            },
            slug: ic.slug.map(|s| s.as_str().to_owned()),
            width: ic.width,
            height: ic.height,
        })
        .collect();
    for slug in BUILTIN_ICONS {
        if !out.iter().any(|i| i.id == slug) {
            out.push(IconOut {
                id: slug.to_owned(),
                kind: "builtin",
                slug: Some(slug.to_owned()),
                width: None,
                height: None,
            });
        }
    }
    emit(json, &out, |list| {
        for ic in list {
            println!(
                "{}\t{}\tslug={}",
                ic.id,
                ic.kind,
                ic.slug.as_deref().unwrap_or("-")
            );
        }
    })
}

async fn handle_icon_add(
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let slug = required_str(args, "slug")?;
    let file_path = args
        .get_one::<PathBuf>("file")
        .ok_or_else(|| CliError::InvalidArgs("icon file path required".to_owned()))?;
    let bytes = read_bounded_regular_file(file_path, MAX_ICON_BYTES, "icon file")?;
    let icon = local
        .upsert_custom_icon(vault.id, Some(slug), &bytes)
        .await?;
    let out = IconOut {
        id: icon.id,
        kind: "custom_png",
        slug: icon.slug.map(|s| s.as_str().to_owned()),
        width: icon.width,
        height: icon.height,
    };
    emit(json, &out, |ic| {
        println!(
            "Saved custom icon {} (slug={}, {}x{})",
            ic.id,
            ic.slug.as_deref().unwrap_or("-"),
            ic.width.unwrap_or(0),
            ic.height.unwrap_or(0)
        );
    })
}

async fn handle_icon_set(
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let target = required_str(args, "target")?;
    let icon_ref = required_str(args, "icon-id")?;
    let force_group = args.get_flag("group");

    let resolved_icon = resolve_icon_ref(local, vault.id, icon_ref).await?;
    let (kind, target_id, seq) = if force_group {
        let grp = resolve_local_group(local, vault.id, target).await?;
        let seq = local
            .set_group_icon(vault.id, grp.id, Some(&resolved_icon), grp.row_version)
            .await?;
        ("group", grp.id, seq)
    } else {
        match resolve_any_local_secret(local, vault.id, target, None).await {
            Ok(detail) => {
                let seq = local
                    .set_secret_icon(
                        vault.id,
                        detail.secret.id,
                        Some(&resolved_icon),
                        detail.secret.row_version,
                    )
                    .await?;
                ("secret", detail.secret.id, seq)
            }
            Err(CliError::Client(ClientError::NotFound)) => {
                let grp = resolve_local_group(local, vault.id, target).await?;
                let seq = local
                    .set_group_icon(vault.id, grp.id, Some(&resolved_icon), grp.row_version)
                    .await?;
                ("group", grp.id, seq)
            }
            Err(e) => return Err(e),
        }
    };
    emit(
        json,
        &SetIconOut {
            target_kind: kind,
            target_id,
            icon_id: resolved_icon,
            sync_seq: seq,
        },
        |v| {
            println!(
                "Set icon {} on {} {} (sync_seq={})",
                v.icon_id, v.target_kind, v.target_id, v.sync_seq
            );
        },
    )
}

async fn handle_icon_rm(
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let icon_ref = required_str(args, "icon-id")?;
    let resolved_icon = resolve_icon_ref(local, vault.id, icon_ref).await?;
    local.delete_icon(vault.id, &resolved_icon).await?;
    emit(
        json,
        &RmIconOut {
            icon_id: resolved_icon,
            deleted: true,
        },
        |v| println!("Deleted icon {}", v.icon_id),
    )
}

/// Resolve a custom icon slug or ID to its canonical icon ID.
pub async fn resolve_icon_ref(
    local: &LocalVaultClient,
    vault_id: Id,
    icon_ref: &str,
) -> Result<String, CliError> {
    let icons = local.list_icons(vault_id).await?;
    if let Some(found) = icons
        .into_iter()
        .find(|ic| ic.id == icon_ref || ic.slug.as_ref().is_some_and(|s| s.as_str() == icon_ref))
    {
        return Ok(found.id);
    }
    Ok(icon_ref.to_owned())
}

/// Handle `vaelguard passkey <subcommand>`.
pub async fn handle_passkey(
    root: &ArgMatches,
    sub: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    ensure_local_only(root, "passkey")?;
    let local = open_local(
        root,
        None,
        SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    let vault = resolve_local_vault(root, &local).await?;

    match sub.subcommand() {
        Some(("ls", args)) => handle_passkey_ls(&local, &vault, args, json).await,
        Some(("add", args)) => handle_passkey_add(&local, &vault, args, json).await,
        Some(("show", args)) => handle_passkey_show(&local, &vault, args, json).await,
        Some(("rm", args)) => handle_passkey_rm(&local, &vault, args, json).await,
        _ => Err(CliError::InvalidArgs(
            "unknown passkey subcommand".to_owned(),
        )),
    }
}

async fn handle_passkey_ls(
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    if let Some(rp) = args.get_one::<String>("rp") {
        let items = local.list_passkeys_by_rp(vault.id, rp).await?;
        let mut out = Vec::with_capacity(items.len());
        for it in items {
            let detail = local.get_secret(vault.id, it.id).await?;
            out.push(detail.secret);
        }
        emit(json, &out, |list| {
            for it in list {
                println!("{}\t{}\tv{}", it.id, it.path, it.current_version_num);
            }
        })
    } else {
        let items = local
            .list_secrets(vault.id, Some(VaultSecretKind::Passkey), false, None)
            .await?;
        emit(json, &items, |list| {
            for it in list {
                println!("{}\t{}\tv{}", it.id, it.path, it.current_version_num);
            }
        })
    }
}

async fn handle_passkey_add(
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let path = required_str(args, "path")?;
    let _ = VaultPath::parse(path)?;
    let rp = required_str(args, "rp")?;
    let user = required_str(args, "user")?;
    let rp_name = args.get_one::<String>("rp-name").map_or(rp, String::as_str);
    let title = args.get_one::<String>("title").map(String::as_str);
    let alg_str = args
        .get_one::<String>("alg")
        .map_or("es256", String::as_str);
    let alg = match alg_str.to_ascii_lowercase().as_str() {
        "es256" => PasskeyAlg::Es256,
        "ed25519" => PasskeyAlg::Ed25519,
        _ => {
            return Err(CliError::InvalidArgs(format!(
                "invalid --alg '{alg_str}'; expected es256 or ed25519"
            )));
        }
    };
    if local.is_fips_mode() && alg == PasskeyAlg::Ed25519 {
        return Err(CliError::Client(ClientError::FipsDisallowed(
            "Ed25519 passkeys are disallowed in FIPS mode",
        )));
    }
    let folder_id = if let Some(g) = args.get_one::<String>("group") {
        Some(resolve_local_group(local, vault.id, g).await?.id)
    } else {
        None
    };

    let (private_key, public_key) = generate_passkey_keypair(alg)?;
    let mut user_handle_raw = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *user_handle_raw).map_err(|_| CliError::Io("rng failure".to_owned()))?;
    let mut cred_id_raw = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *cred_id_raw).map_err(|_| CliError::Io("rng failure".to_owned()))?;
    let cred_hex = hex::encode(*cred_id_raw);

    let body = PasskeyBody {
        rp_id: SecretText::new(rp),
        rp_name: SecretText::new(rp_name),
        user_name: SecretText::new(user),
        user_handle: SecretBytes::from_slice(&*user_handle_raw),
        credential_id: SecretBytes::from_slice(&*cred_id_raw),
        alg,
        private_key,
        public_key,
        sign_count: 0,
        backup_eligible: true,
        backup_state: false,
        custom_fields: Vec::new(),
    };
    let item = local
        .create_passkey(vault.id, folder_id, path, title, body)
        .await?;
    let out = PasskeyMetaOut {
        id: item.id,
        path: item.path.as_str().to_owned(),
        rp_id: rp.to_owned(),
        rp_name: rp_name.to_owned(),
        user_name: user.to_owned(),
        alg: match alg {
            PasskeyAlg::Es256 => "es256",
            PasskeyAlg::Ed25519 => "ed25519",
        },
        credential_id_hex: cred_hex,
        sign_count: 0,
    };
    emit(json, &out, |pk| {
        println!(
            "Created passkey {} (path={}, rp={}, user={}, alg={})",
            pk.id, pk.path, pk.rp_id, pk.user_name, pk.alg
        );
    })
}

async fn handle_passkey_show(
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let secret_ref = required_str(args, "path")?;
    let detail =
        resolve_any_local_secret(local, vault.id, secret_ref, Some(VaultSecretKind::Passkey))
            .await?;
    let payload = local
        .reveal_secret_payload(vault.id, detail.secret.id, None)
        .await?;
    let Payload::Passkey(pk) = payload else {
        return Err(CliError::Client(ClientError::Decode));
    };
    let out = PasskeyMetaOut {
        id: detail.secret.id,
        path: detail.secret.path,
        rp_id: pk.rp_id.as_str().to_owned(),
        rp_name: pk.rp_name.as_str().to_owned(),
        user_name: pk.user_name.as_str().to_owned(),
        alg: match pk.alg {
            PasskeyAlg::Es256 => "es256",
            PasskeyAlg::Ed25519 => "ed25519",
        },
        credential_id_hex: hex::encode(pk.credential_id.expose()),
        sign_count: pk.sign_count,
    };
    emit(json, &out, |p| {
        println!(
            "id={} path={} rp={} user={} alg={} cred={} sign_count={}",
            p.id, p.path, p.rp_id, p.user_name, p.alg, p.credential_id_hex, p.sign_count
        );
    })
}

async fn handle_passkey_rm(
    local: &LocalVaultClient,
    vault: &Vault,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let secret_ref = required_str(args, "path")?;
    let purge = args.get_flag("purge");
    let detail =
        resolve_any_local_secret(local, vault.id, secret_ref, Some(VaultSecretKind::Passkey))
            .await?;
    let seq = if purge {
        local
            .purge_secret(vault.id, detail.secret.id, detail.secret.row_version)
            .await?
    } else {
        local
            .trash_secret(vault.id, detail.secret.id, detail.secret.row_version)
            .await?
    };
    emit(
        json,
        &RmPkOut {
            secret_id: detail.secret.id,
            purged: purge,
            sync_seq: seq,
        },
        |v| {
            println!(
                "{} passkey {} (sync_seq={})",
                if v.purged { "Purged" } else { "Trashed" },
                v.secret_id,
                v.sync_seq
            );
        },
    )
}

fn generate_passkey_keypair(alg: PasskeyAlg) -> Result<(KeyBytes, Vec<u8>), CliError> {
    match alg {
        PasskeyAlg::Es256 => {
            let mut raw = Zeroizing::new([0u8; 32]);
            for _ in 0..32 {
                getrandom::fill(&mut *raw).map_err(|_| CliError::Io("rng failure".to_owned()))?;
                if let Ok(sk) = P256SecretKey::from_slice(&*raw) {
                    let pub_bytes = sk.public_key().to_sec1_bytes().to_vec();
                    return Ok((KeyBytes::from_zeroizing(raw), pub_bytes));
                }
            }
            Err(CliError::Io(
                "failed generating P-256 passkey keypair".to_owned(),
            ))
        }
        PasskeyAlg::Ed25519 => {
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *seed).map_err(|_| CliError::Io("rng failure".to_owned()))?;
            let sk = SigningKey::from_bytes(&seed);
            let pub_bytes = sk.verifying_key().as_bytes().to_vec();
            Ok((KeyBytes::from_zeroizing(seed), pub_bytes))
        }
    }
}

fn parse_kv(raw: &str) -> Result<(&str, Option<&str>), CliError> {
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
