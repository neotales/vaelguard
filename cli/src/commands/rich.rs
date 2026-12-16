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
use vaelguard_core::api::{
    CreateGroupDto, ParentIdPatch, SecretFieldDto, UpdateGroupDto, WireSecretText,
};
use vaelguard_core::{
    BUILTIN_ICONS, FieldStorage, FieldTypeHint, Id, KeyBytes, MAX_ATTACHMENT_BYTES, MAX_ICON_BYTES,
    SecretBytes, SecretText, VaultGroup, validate_rp_id,
};
use zeroize::Zeroizing;

use crate::commands::{
    SlotOverride, copy_to_clipboard, ensure_local_only, open_local, resolve_local_group_id,
    resolve_local_secret,
};
use crate::factors::{
    MAX_SECRET_STDIN_BYTES, UnlockPasswordOverride, prompt_secret_bytes, read_env_secret_text,
    read_stdin_bytes,
};
use crate::output::{emit, write_raw_stdout};

#[derive(Serialize)]
struct GroupOut {
    id: Id,
    parent_id: Option<Id>,
    path: String,
    name: String,
    slug: String,
    icon: Option<String>,
    row_version: u64,
}

#[derive(Serialize)]
struct MvGroupOut {
    group_id: Id,
    new_parent_id: Option<Id>,
}

#[derive(Serialize)]
struct RmGroupOut {
    group_id: Id,
}

#[derive(Serialize)]
struct TagOut {
    secret_id: Id,
    key: String,
    value: String,
}

#[derive(Serialize)]
struct RmTagOut<'a> {
    secret_id: Id,
    removed_key: &'a str,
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
struct SetFieldOut<'a> {
    secret_id: Id,
    field: &'a str,
    kind: &'static str,
}

#[derive(Serialize)]
struct RmFieldOut<'a> {
    secret_id: Id,
    removed: &'a str,
}

#[derive(Serialize)]
struct AttachmentMetaOut {
    id: Id,
    secret_id: Id,
    name: String,
    filename: Option<String>,
    content_type: Option<String>,
    byte_len: u64,
}

#[derive(Serialize)]
struct GetFileOut {
    id: Id,
    name: String,
    out_path: String,
    byte_len: u64,
}

#[derive(Serialize)]
struct RmFileOut {
    attachment_id: Id,
}

#[derive(Serialize)]
struct IconOut {
    id: String,
    kind: &'static str,
    width: Option<u16>,
    height: Option<u16>,
}

#[derive(Serialize)]
struct SetIconOut {
    target_kind: &'static str,
    target_id: Id,
    icon_id: String,
}

#[derive(Serialize)]
struct RmIconOut {
    icon_id: String,
    deleted: bool,
}

#[derive(Serialize)]
struct PasskeyMetaOut {
    id: Id,
    key: String,
    rp_id: String,
    rp_name: String,
    user_name: String,
    alg: String,
    credential_id_hex: String,
}

#[derive(Serialize)]
struct RmPkOut {
    secret_id: Id,
    purged: bool,
}

fn group_to_out(g: &VaultGroup) -> GroupOut {
    GroupOut {
        id: g.id,
        parent_id: g.parent_id,
        path: g.full_prefix.as_str().to_owned(),
        name: g.name.clone(),
        slug: g.slug.as_str().to_owned(),
        icon: g.icon_id.clone(),
        row_version: g.row_version,
    }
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

    match sub.subcommand() {
        Some(("ls", _args)) => {
            let groups = local.list_groups().await?;
            let out: Vec<GroupOut> = groups.iter().map(group_to_out).collect();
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
        Some(("add", args)) => handle_group_add(&local, args, json).await,
        Some(("mv", args)) => handle_group_mv(&local, args, json).await,
        Some(("rename", args)) => handle_group_rename(&local, args, json).await,
        Some(("rm", args)) => handle_group_rm(&local, args, json).await,
        _ => Err(CliError::InvalidArgs("unknown group subcommand".to_owned())),
    }
}

async fn handle_group_add(
    local: &LocalVaultClient,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let raw_path = required_str(args, "path")?;
    let parent_arg = args.get_one::<String>("parent").map(String::as_str);
    let icon = args.get_one::<String>("icon").cloned();
    if args.contains_id("notes") && args.get_one::<String>("notes").is_some() {
        return Err(CliError::InvalidArgs(
            "Mark 2 groups do not carry notes; store notes on a secret instead".to_owned(),
        ));
    }

    let created = if let Some(p_arg) = parent_arg {
        let parent_id = resolve_local_group_id(local, Some(p_arg)).await?;
        local
            .create_group(CreateGroupDto {
                id: None,
                parent_id,
                name: raw_path.rsplit('/').next().unwrap_or(raw_path).to_owned(),
                slug: None,
                icon_id: icon,
                sort_order: 0,
            })
            .await?
    } else {
        create_nested_groups(local, raw_path, icon).await?
    };

    let out = group_to_out(&created);
    emit(json, &out, |g| {
        println!("Created group {} (path={})", g.id, g.path);
    })
}

async fn handle_group_mv(
    local: &LocalVaultClient,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let src_arg = required_str(args, "src")?;
    let dst_arg = required_str(args, "dst-parent")?;
    let new_name_opt = args.get_one::<String>("name").cloned();
    let src_id = resolve_local_group_id(local, Some(src_arg))
        .await?
        .ok_or(CliError::Client(ClientError::NotFound))?;
    let src = local.get_group(src_id).await?;
    let dst_id = if dst_arg == "/" || dst_arg.eq_ignore_ascii_case("root") {
        None
    } else {
        resolve_local_group_id(local, Some(dst_arg)).await?
    };
    if let Some(name) = &new_name_opt {
        local
            .update_group(
                src.id,
                UpdateGroupDto {
                    expected_row_version: src.row_version,
                    parent_id: ParentIdPatch::Set(dst_id),
                    name: Some(name.clone()),
                    slug: None,
                    icon_id: None,
                    sort_order: None,
                },
            )
            .await?;
    } else {
        local.move_group(src.id, dst_id, src.row_version).await?;
    }
    emit(
        json,
        &MvGroupOut {
            group_id: src.id,
            new_parent_id: dst_id,
        },
        |v| println!("Moved group {}", v.group_id),
    )
}

async fn handle_group_rename(
    local: &LocalVaultClient,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let src_arg = required_str(args, "src")?;
    let new_name = required_str(args, "name")?;
    let src_id = resolve_local_group_id(local, Some(src_arg))
        .await?
        .ok_or(CliError::Client(ClientError::NotFound))?;
    let src = local.get_group(src_id).await?;
    local
        .update_group(
            src.id,
            UpdateGroupDto {
                expected_row_version: src.row_version,
                parent_id: ParentIdPatch::Keep,
                name: Some(new_name.to_owned()),
                // Rename cascades: updating the slug rewrites descendant
                // full_prefixes (and therefore descendant secret keys).
                slug: Some(new_name.to_owned()),
                icon_id: None,
                sort_order: None,
            },
        )
        .await?;
    emit(
        json,
        &MvGroupOut {
            group_id: src.id,
            new_parent_id: src.parent_id,
        },
        |v| println!("Renamed group {}", v.group_id),
    )
}

async fn handle_group_rm(
    local: &LocalVaultClient,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let target = required_str(args, "path")?;
    let gid = resolve_local_group_id(local, Some(target))
        .await?
        .ok_or(CliError::Client(ClientError::NotFound))?;
    let grp = local.get_group(gid).await?;
    local.delete_group(gid, grp.row_version).await?;
    emit(json, &RmGroupOut { group_id: gid }, |v| {
        println!("Deleted group {}", v.group_id);
    })
}

async fn create_nested_groups(
    local: &LocalVaultClient,
    raw_path: &str,
    icon: Option<String>,
) -> Result<VaultGroup, CliError> {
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
    let mut existing = local.list_groups().await?;
    let mut cur_parent: Option<Id> = None;
    let mut last_created: Option<VaultGroup> = None;

    for (idx, seg) in segments.iter().enumerate() {
        let is_last = idx + 1 == segments.len();
        if let Some(found) = existing
            .iter()
            .find(|g| g.parent_id == cur_parent && g.slug.as_str() == *seg)
            .cloned()
        {
            if is_last {
                return Err(CliError::Client(ClientError::Conflict));
            }
            cur_parent = Some(found.id);
        } else {
            let created = local
                .create_group(CreateGroupDto {
                    id: None,
                    parent_id: cur_parent,
                    name: (*seg).to_owned(),
                    slug: None,
                    icon_id: if is_last { icon.clone() } else { None },
                    sort_order: 0,
                })
                .await?;
            cur_parent = Some(created.id);
            existing.push(created.clone());
            last_created = Some(created);
        }
    }
    last_created.ok_or(CliError::Client(ClientError::Conflict))
}

/// Handle `vaelguard tag <subcommand>`.
#[allow(clippy::too_many_lines)]
pub async fn handle_tag(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    ensure_local_only(root, "tag")?;
    let local = open_local(
        root,
        None,
        SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;

    match sub.subcommand() {
        Some(("ls", args)) => {
            let entry_opt = args.get_one::<String>("entry").map(String::as_str);
            let mut out = Vec::new();
            if let Some(entry) = entry_opt {
                let row = resolve_local_secret(&local, entry).await?;
                for t in local.list_secret_tags(row.id).await? {
                    out.push(TagOut {
                        secret_id: row.id,
                        key: t.tag_key,
                        value: t.tag_value,
                    });
                }
            } else {
                for row in local.list_secrets(false).await? {
                    for t in local.list_secret_tags(row.id).await? {
                        out.push(TagOut {
                            secret_id: row.id,
                            key: t.tag_key,
                            value: t.tag_value,
                        });
                    }
                }
            }
            emit(json, &out, |list| {
                for t in list {
                    println!("{}\t{}={}", t.secret_id, t.key, t.value);
                }
            })
        }
        Some(("set", args)) => {
            let entry = required_str(args, "entry")?;
            let kvs: Vec<&String> = args
                .get_many::<String>("kv")
                .map_or_default(Iterator::collect);
            let row = resolve_local_secret(&local, entry).await?;
            let mut pairs: Vec<String> = local
                .list_secret_tags(row.id)
                .await?
                .into_iter()
                .map(|t| format!("{}={}", t.tag_key, t.tag_value))
                .collect();
            for raw in kvs {
                let pair = vaelguard_core::api::SecretTagDto::parse_pair(raw).map_err(|_| {
                    CliError::InvalidArgs(format!("invalid tag pair '{raw}'; expected key=value"))
                })?;
                let canonical = pair.as_pair();
                let key = pair.key.clone();
                pairs.retain(|p| !p.starts_with(&format!("{key}=")));
                pairs.push(canonical);
            }
            local.set_secret_tags(row.id, &pairs).await?;
            let out: Vec<TagOut> = local
                .list_secret_tags(row.id)
                .await?
                .into_iter()
                .map(|t| TagOut {
                    secret_id: row.id,
                    key: t.tag_key,
                    value: t.tag_value,
                })
                .collect();
            emit(json, &out, |_| {
                println!("Updated tags on {}", row.id);
            })
        }
        Some(("rm", args)) => {
            let entry = required_str(args, "entry")?;
            let key = required_str(args, "key")?;
            let row = resolve_local_secret(&local, entry).await?;
            let existing = local.list_secret_tags(row.id).await?;
            let before = existing.len();
            let pairs: Vec<String> = existing
                .into_iter()
                .filter(|t| t.tag_key != key)
                .map(|t| format!("{}={}", t.tag_key, t.tag_value))
                .collect();
            if pairs.len() == before {
                return Err(CliError::Client(ClientError::NotFound));
            }
            local.set_secret_tags(row.id, &pairs).await?;
            emit(
                json,
                &RmTagOut {
                    secret_id: row.id,
                    removed_key: key,
                },
                |v| println!("Removed tag '{}' from {}", v.removed_key, v.secret_id),
            )
        }
        _ => Err(CliError::InvalidArgs("unknown tag subcommand".to_owned())),
    }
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

    match sub.subcommand() {
        Some(("ls", args)) => {
            let entry = required_str(args, "entry")?;
            let row = resolve_local_secret(&local, entry).await?;
            let fields = local.list_secret_fields(row.id).await?;
            let out: Vec<FieldMetaOut> = fields
                .iter()
                .map(|f| FieldMetaOut {
                    name: f.field_key.as_str().to_owned(),
                    kind: type_hint_kind(f.type_hint),
                })
                .collect();
            emit(json, &out, |list| {
                for f in list {
                    println!("{}\t{}", f.name, f.kind);
                }
            })
        }
        Some(("get", args)) => {
            let entry = required_str(args, "entry")?;
            let name = required_str(args, "name")?;
            let clip = args.get_flag("clip");
            let ttl = args.get_one::<u64>("ttl").copied();
            let row = resolve_local_secret(&local, entry).await?;
            let revealed = local.reveal_secret(row.id).await?;
            let found = revealed
                .fields
                .iter()
                .find(|f| f.field_key == name)
                .ok_or(CliError::Client(ClientError::NotFound))?;
            if clip {
                let copied = copy_to_clipboard(root, &found.value, ttl).await?;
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
            write_raw_stdout(found.value.as_bytes())
        }
        Some(("set", args)) => handle_field_set(&local, args, json).await,
        Some(("rm", args)) => {
            let entry = required_str(args, "entry")?;
            let name = required_str(args, "name")?;
            let row = resolve_local_secret(&local, entry).await?;
            let fields = local.list_secret_fields(row.id).await?;
            let target = fields
                .iter()
                .find(|f| f.field_key.as_str() == name)
                .ok_or(CliError::Client(ClientError::NotFound))?;
            local.delete_secret_field(row.id, target.field_id).await?;
            emit(
                json,
                &RmFieldOut {
                    secret_id: row.id,
                    removed: name,
                },
                |v| println!("Removed custom field '{}' from {}", v.removed, v.secret_id),
            )
        }
        _ => Err(CliError::InvalidArgs("unknown field subcommand".to_owned())),
    }
}

async fn handle_field_set(
    local: &LocalVaultClient,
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
    let value_text: SecretText = if let Some(var) = env_var {
        read_env_secret_text(var)?
    } else if use_stdin {
        let bytes = read_stdin_bytes(false, MAX_SECRET_STDIN_BYTES)?;
        SecretText::from_utf8(bytes.expose())
            .map_err(|_| CliError::InvalidArgs("field value from stdin must be UTF-8".to_owned()))?
    } else if let Some(fp) = file_path {
        let raw = read_bounded_regular_file(fp, 1024 * 1024, "custom field file")?;
        SecretText::from_utf8(&raw)
            .map_err(|_| CliError::InvalidArgs("field file must be valid UTF-8".to_owned()))?
    } else if std::io::stdin().is_terminal() {
        let bytes = prompt_secret_bytes("Field value: ")?;
        SecretText::from_utf8(bytes.expose())
            .map_err(|_| CliError::InvalidArgs("field value must be UTF-8".to_owned()))?
    } else {
        return Err(CliError::InvalidArgs(
            "field value required (--env, --stdin, or --file)".to_owned(),
        ));
    };

    let row = resolve_local_secret(local, entry).await?;
    // Conform type_hint/encryption to the template definition when the field is one.
    let (type_hint, encrypted) = match local
        .get_template(&row.secret_type, row.template_revision)
        .await
    {
        Ok(manifest) => match manifest.field(name) {
            Some(def) => (def.type_hint, def.storage == FieldStorage::Sealed),
            None => (FieldTypeHint::Text, protected),
        },
        Err(_) => (FieldTypeHint::Text, protected),
    };
    local
        .put_secret_field(
            row.id,
            SecretFieldDto {
                field_id: None,
                name: name.to_owned(),
                label: None,
                type_hint,
                encrypted,
                sort_order: 0,
                value: Some(WireSecretText::new(value_text)),
                sealed_value: None,
                seal_id: None,
                key_id: None,
                outer_key_id: None,
            },
        )
        .await?;
    emit(
        json,
        &SetFieldOut {
            secret_id: row.id,
            field: name,
            kind: type_hint_kind(type_hint),
        },
        |v| {
            println!(
                "Saved custom field '{}' ({}) on {}",
                v.field, v.kind, v.secret_id
            );
        },
    )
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

/// Handle `vaelguard files <subcommand>`.
#[allow(clippy::too_many_lines)]
pub async fn handle_files(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    ensure_local_only(root, "files")?;
    let local = open_local(
        root,
        None,
        SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;

    match sub.subcommand() {
        Some(("ls", args)) => {
            let entry = required_str(args, "entry")?;
            let row = resolve_local_secret(&local, entry).await?;
            let metas = local.list_secret_attachments(row.id).await?;
            let out: Vec<AttachmentMetaOut> = metas
                .iter()
                .map(|m| AttachmentMetaOut {
                    id: m.attachment_id,
                    secret_id: m.secret_id,
                    name: m.name.as_str().to_owned(),
                    filename: m.filename.clone(),
                    content_type: m.media_type.clone(),
                    byte_len: m.byte_len,
                })
                .collect();
            emit(json, &out, |list| {
                for a in list {
                    println!(
                        "{}\t{}\t{:?}\t{}B",
                        a.id,
                        a.name,
                        a.filename.as_deref().unwrap_or("-"),
                        a.byte_len
                    );
                }
            })
        }
        Some(("add", args)) => {
            let entry = required_str(args, "entry")?;
            let file_path = args
                .get_one::<PathBuf>("file")
                .ok_or_else(|| CliError::InvalidArgs("file path required".to_owned()))?;
            let name = args.get_one::<String>("name").cloned().unwrap_or_else(|| {
                file_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("attachment")
                    .to_owned()
            });
            let mime: Option<String> = args
                .get_one::<String>("mime")
                .cloned()
                .or_else(|| Some(guess_mime(&name).to_owned()));
            let max_bytes = usize::try_from(MAX_ATTACHMENT_BYTES).unwrap_or(16_777_216);
            let bytes = read_bounded_regular_file(file_path, max_bytes, "attachment file")?;
            let secret = SecretBytes::from_zeroizing(bytes);
            let row = resolve_local_secret(&local, entry).await?;
            let filename = file_path
                .file_name()
                .and_then(|s| s.to_str())
                .map(str::to_owned);
            let meta = local
                .put_secret_attachment(row.id, &name, filename, mime, 0, secret.expose())
                .await?;
            let out = AttachmentMetaOut {
                id: meta.attachment_id,
                secret_id: meta.secret_id,
                name: meta.name.as_str().to_owned(),
                filename: meta.filename.clone(),
                content_type: meta.media_type.clone(),
                byte_len: meta.byte_len,
            };
            emit(json, &out, |a| {
                println!("Attached {} ({} bytes, id={})", a.name, a.byte_len, a.id);
            })
        }
        Some(("get", args)) => {
            let entry = required_str(args, "entry")?;
            let file_ref = required_str(args, "file-id")?;
            let out_path = args
                .get_one::<PathBuf>("out")
                .ok_or_else(|| CliError::InvalidArgs("--out is required".to_owned()))?;
            let row = resolve_local_secret(&local, entry).await?;
            let att_id = resolve_attachment_id(&local, row.id, file_ref).await?;
            let plaintext = local.reveal_secret_attachment(row.id, att_id).await?;
            write_regular_file_0600(out_path, plaintext.expose(), "attachment output")?;
            let out = GetFileOut {
                id: att_id,
                name: file_ref.to_owned(),
                out_path: out_path.display().to_string(),
                byte_len: plaintext.len() as u64,
            };
            emit(json, &out, |v| {
                println!(
                    "Saved attachment {} ({} bytes) -> {}",
                    v.id, v.byte_len, v.out_path
                );
            })
        }
        Some(("rm", args)) => {
            let entry = required_str(args, "entry")?;
            let file_ref = required_str(args, "file-id")?;
            let row = resolve_local_secret(&local, entry).await?;
            let att_id = resolve_attachment_id(&local, row.id, file_ref).await?;
            local.delete_secret_attachment(row.id, att_id).await?;
            emit(
                json,
                &RmFileOut {
                    attachment_id: att_id,
                },
                |v| println!("Deleted attachment {}", v.attachment_id),
            )
        }
        _ => Err(CliError::InvalidArgs("unknown files subcommand".to_owned())),
    }
}

async fn resolve_attachment_id(
    local: &LocalVaultClient,
    secret_id: Id,
    file_ref: &str,
) -> Result<Id, CliError> {
    if let Ok(id) = Id::parse_str(file_ref) {
        return Ok(id);
    }
    let metas = local.list_secret_attachments(secret_id).await?;
    let matches: Vec<_> = metas
        .iter()
        .filter(|m| m.name.as_str() == file_ref || m.filename.as_deref() == Some(file_ref))
        .collect();
    match matches.len() {
        0 => Err(CliError::Client(ClientError::NotFound)),
        1 => Ok(matches[0].attachment_id),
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
#[allow(clippy::too_many_lines)]
pub async fn handle_icon(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    ensure_local_only(root, "icon")?;
    let local = open_local(
        root,
        None,
        SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;

    match sub.subcommand() {
        Some(("ls", _)) => {
            let custom = local.list_icons().await?;
            let mut out: Vec<IconOut> = custom
                .iter()
                .map(|ic| IconOut {
                    id: ic.id.clone(),
                    kind: match ic.kind {
                        vaelguard_core::VaultIconKind::BuiltIn => "builtin",
                        vaelguard_core::VaultIconKind::CustomPng => "custom_png",
                    },
                    width: ic.width,
                    height: ic.height,
                })
                .collect();
            for slug in BUILTIN_ICONS {
                if !out.iter().any(|i| i.id == slug) {
                    out.push(IconOut {
                        id: slug.to_owned(),
                        kind: "builtin",
                        width: None,
                        height: None,
                    });
                }
            }
            emit(json, &out, |list| {
                for ic in list {
                    println!("{}\t{}", ic.id, ic.kind);
                }
            })
        }
        Some(("add", args)) => {
            let _slug = required_str(args, "slug")?;
            let file_path = args
                .get_one::<PathBuf>("file")
                .ok_or_else(|| CliError::InvalidArgs("icon file path required".to_owned()))?;
            let bytes = read_bounded_regular_file(file_path, MAX_ICON_BYTES, "icon file")?;
            let icon = local.upsert_custom_icon(&bytes).await?;
            let out = IconOut {
                id: icon.id.clone(),
                kind: "custom_png",
                width: icon.width,
                height: icon.height,
            };
            emit(json, &out, |ic| {
                println!(
                    "Saved custom icon {} ({}x{})",
                    ic.id,
                    ic.width.unwrap_or(0),
                    ic.height.unwrap_or(0)
                );
            })
        }
        Some(("set", args)) => {
            let target = required_str(args, "target")?;
            let icon_ref = required_str(args, "icon-id")?;
            let force_group = args.get_flag("group");
            let resolved_icon = resolve_icon_ref(&local, icon_ref).await?;
            let (kind, target_id) = if force_group {
                let gid = resolve_local_group_id(&local, Some(target))
                    .await?
                    .ok_or(CliError::Client(ClientError::NotFound))?;
                let grp = local.get_group(gid).await?;
                local
                    .set_group_icon(gid, Some(&resolved_icon), grp.row_version)
                    .await?;
                ("group", gid)
            } else {
                match resolve_local_secret(&local, target).await {
                    Ok(row) => {
                        local
                            .set_secret_icon(row.id, Some(&resolved_icon), row.row_version)
                            .await?;
                        ("secret", row.id)
                    }
                    Err(CliError::Client(ClientError::NotFound)) => {
                        let gid = resolve_local_group_id(&local, Some(target))
                            .await?
                            .ok_or(CliError::Client(ClientError::NotFound))?;
                        let grp = local.get_group(gid).await?;
                        local
                            .set_group_icon(gid, Some(&resolved_icon), grp.row_version)
                            .await?;
                        ("group", gid)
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
                },
                |v| {
                    println!(
                        "Set icon {} on {} {}",
                        v.icon_id, v.target_kind, v.target_id
                    );
                },
            )
        }
        Some(("rm", args)) => {
            let icon_ref = required_str(args, "icon-id")?;
            let resolved_icon = resolve_icon_ref(&local, icon_ref).await?;
            local.delete_icon(&resolved_icon).await?;
            emit(
                json,
                &RmIconOut {
                    icon_id: resolved_icon,
                    deleted: true,
                },
                |v| println!("Deleted icon {}", v.icon_id),
            )
        }
        _ => Err(CliError::InvalidArgs("unknown icon subcommand".to_owned())),
    }
}

/// Resolve a custom icon slug or ID to its canonical icon ID.
pub async fn resolve_icon_ref(
    local: &LocalVaultClient,
    icon_ref: &str,
) -> Result<String, CliError> {
    let icons = local.list_icons().await?;
    if let Some(found) = icons.iter().find(|ic| ic.id == icon_ref) {
        return Ok(found.id.clone());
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

    match sub.subcommand() {
        Some(("ls", args)) => {
            let rows = match args.get_one::<String>("rp") {
                Some(rp) => local.list_passkey_secrets_by_rp(rp).await?,
                None => local
                    .list_secrets(false)
                    .await?
                    .into_iter()
                    .filter(|s| s.secret_type == "login")
                    .collect(),
            };
            let mut out = Vec::with_capacity(rows.len());
            for row in &rows {
                if let Ok(meta) = passkey_meta(&local, row).await {
                    out.push(meta);
                }
            }
            emit(json, &out, |list| {
                for pk in list {
                    println!(
                        "{}\t{}\trp={} user={} alg={}",
                        pk.id, pk.key, pk.rp_id, pk.user_name, pk.alg
                    );
                }
            })
        }
        Some(("add", args)) => handle_passkey_add(&local, args, json).await,
        Some(("show", args)) => {
            let secret_ref = required_str(args, "path")?;
            let row = resolve_local_secret(&local, secret_ref).await?;
            let meta = passkey_meta(&local, &row).await?;
            emit(json, &meta, |p| {
                println!(
                    "id={} key={} rp={} user={} alg={} cred={}",
                    p.id, p.key, p.rp_id, p.user_name, p.alg, p.credential_id_hex
                );
            })
        }
        Some(("rm", args)) => {
            let secret_ref = required_str(args, "path")?;
            let purge = args.get_flag("purge");
            let row = resolve_local_secret(&local, secret_ref).await?;
            if purge {
                local.purge_secret(row.id, row.row_version).await?;
            } else {
                local.trash_secret(row.id, row.row_version).await?;
            }
            emit(
                json,
                &RmPkOut {
                    secret_id: row.id,
                    purged: purge,
                },
                |v| {
                    println!(
                        "{} passkey {}",
                        if v.purged { "Purged" } else { "Trashed" },
                        v.secret_id
                    );
                },
            )
        }
        _ => Err(CliError::InvalidArgs(
            "unknown passkey subcommand".to_owned(),
        )),
    }
}

async fn passkey_meta(
    local: &LocalVaultClient,
    row: &vaelguard_core::VaultSecret,
) -> Result<PasskeyMetaOut, CliError> {
    let revealed = local.reveal_secret(row.id).await?;
    let field = revealed
        .fields
        .iter()
        .find(|f| f.field_key == "passkey")
        .ok_or(CliError::Client(ClientError::NotFound))?;
    let value: serde_json::Value = serde_json::from_str(field.value.as_str())
        .map_err(|_| CliError::InvalidArgs("stored passkey field is not valid JSON".to_owned()))?;
    let get_str = |keys: &[&str]| {
        keys.iter()
            .find_map(|k| value.get(*k).and_then(serde_json::Value::as_str))
            .unwrap_or_default()
            .to_owned()
    };
    Ok(PasskeyMetaOut {
        id: row.id,
        key: row.leaf_key.as_str().to_owned(),
        rp_id: get_str(&["rp_id", "rpId"]),
        rp_name: get_str(&["rp_name", "rpName"]),
        user_name: get_str(&["user_name", "userName", "username"]),
        alg: get_str(&["alg", "algorithm"]),
        credential_id_hex: get_str(&["credential_id", "credential_id_hex"]),
    })
}

#[allow(clippy::too_many_lines)]
async fn handle_passkey_add(
    local: &LocalVaultClient,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let path = required_str(args, "path")?;
    let rp = required_str(args, "rp")?;
    let user = required_str(args, "user")?;
    validate_rp_id(rp)
        .map_err(|_| CliError::InvalidArgs("invalid --rp relying-party id".to_owned()))?;
    let rp_name = args.get_one::<String>("rp-name").map_or(rp, String::as_str);
    let _title = args.get_one::<String>("title").map(String::as_str);
    let alg_str = args
        .get_one::<String>("alg")
        .map_or("es256", String::as_str);
    let (alg_label, key_kind) = match alg_str.to_ascii_lowercase().as_str() {
        "es256" => ("es256", vaelguard_core::KeyKind::EcP256),
        "ed25519" => ("ed25519", vaelguard_core::KeyKind::Ed25519),
        _ => {
            return Err(CliError::InvalidArgs(format!(
                "invalid --alg '{alg_str}'; expected es256 or ed25519"
            )));
        }
    };
    if local.is_fips_mode() && alg_label == "ed25519" {
        return Err(CliError::Client(ClientError::FipsDisallowed(
            "Ed25519 passkeys are disallowed in FIPS mode",
        )));
    }
    let _ = key_kind;
    let _group_id =
        resolve_local_group_id(local, args.get_one::<String>("group").map(String::as_str)).await?;

    let (private_key, public_key_hex) = generate_passkey_keypair(alg_label)?;
    let mut user_handle_raw = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *user_handle_raw).map_err(|_| CliError::Io("rng failure".to_owned()))?;
    let mut cred_id_raw = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *cred_id_raw).map_err(|_| CliError::Io("rng failure".to_owned()))?;
    let cred_hex = hex::encode(*cred_id_raw);
    let user_handle_hex = hex::encode(*user_handle_raw);

    let body_json = serde_json::json!({
        "rp_id": rp,
        "rp_name": rp_name,
        "user_name": user,
        "user_handle_hex": user_handle_hex,
        "credential_id_hex": cred_hex,
        "alg": alg_label,
        "public_key_hex": public_key_hex,
        "private_key_hex": hex::encode(private_key.expose()),
        "sign_count": 0,
    });

    let key_str = path.trim_matches('/').to_owned();
    let dto = vaelguard_core::api::CreateSecretDto {
        id: None,
        group_id: None,
        leaf_key: None,
        key: Some(key_str.clone()),
        create_missing_groups: true,
        secret_type: "login".to_owned(),
        template_revision: 1,
        url: None,
        username: Some(user.to_owned()),
        icon_id: None,
        sort_order: 0,
        disabled: false,
        expires_at: None,
        // The passkey JSON is both the primary value (the login template
        // requires a non-empty primary) and the sealed `passkey` field.
        value: Some(vaelguard_core::api::WireSecretBytes::new(
            SecretBytes::from_slice(body_json.to_string().as_bytes()),
        )),
        notes: None,
        fields: vec![SecretFieldDto {
            field_id: None,
            name: "passkey".to_owned(),
            label: None,
            type_hint: FieldTypeHint::Passkey,
            encrypted: true,
            sort_order: 0,
            value: Some(WireSecretText::from_str_slice(&body_json.to_string())),
            sealed_value: None,
            seal_id: None,
            key_id: None,
            outer_key_id: None,
        }],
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
    let out = PasskeyMetaOut {
        id: created.id,
        key: key_str,
        rp_id: rp.to_owned(),
        rp_name: rp_name.to_owned(),
        user_name: user.to_owned(),
        alg: alg_label.to_owned(),
        credential_id_hex: cred_hex,
    };
    emit(json, &out, |pk| {
        println!(
            "Created passkey {} (key={}, rp={}, user={}, alg={})",
            pk.id, pk.key, pk.rp_id, pk.user_name, pk.alg
        );
    })
}

fn generate_passkey_keypair(alg: &str) -> Result<(KeyBytes, String), CliError> {
    if alg == "es256" {
        let mut raw = Zeroizing::new([0u8; 32]);
        for _ in 0..32 {
            getrandom::fill(&mut *raw).map_err(|_| CliError::Io("rng failure".to_owned()))?;
            if let Ok(sk) = P256SecretKey::from_slice(&*raw) {
                let pub_bytes = sk.public_key().to_sec1_bytes().to_vec();
                return Ok((KeyBytes::from_zeroizing(raw), hex::encode(pub_bytes)));
            }
        }
        Err(CliError::Io(
            "failed generating P-256 passkey keypair".to_owned(),
        ))
    } else {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed).map_err(|_| CliError::Io("rng failure".to_owned()))?;
        let sk = SigningKey::from_bytes(&seed);
        let pub_bytes = sk.verifying_key().as_bytes().to_vec();
        Ok((KeyBytes::from_zeroizing(seed), hex::encode(pub_bytes)))
    }
}

fn required_str<'a>(args: &'a ArgMatches, id: &str) -> Result<&'a str, CliError> {
    args.get_one::<String>(id)
        .map(String::as_str)
        .ok_or_else(|| CliError::InvalidArgs(format!("missing required argument '{id}'")))
}
