//! Succinct root entry commands (`ls`, `show`, `get`, `set`, `rm`, `gen`, `otp`, `leak`).

use std::collections::{HashMap, HashSet};
use std::io::{IsTerminal as _, Write as _};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use clap::ArgMatches;
use serde::Serialize;
use vaelguard::error::CliError;
use vaelguard::fs_safe::read_bounded_regular_file;
use vaelguard_client::{ClientError, LocalVaultClient, extract_vg_field_from_payload};
use vaelguard_core::api::{
    CertMetaDto, KeyMetaDto, RevealSecretResponseDto, SecretDetailDto, SecretLinkDto,
    SecretSummaryDto, VaultPayloadDto, WireSecretBytes, WireSecretText,
};
use vaelguard_core::{
    CustomFieldKind, HotpConfig, Id, LoginBody, MAX_PAYLOAD_BYTES, NoteBody, Payload, PayloadCodec,
    SecretBody, SecretBytes, SecretField, SecretText, StoreError, TotpConfig, VaultPath,
    VaultSecretKind, VaultStore as _, parse_rfc3339_micros,
};
use vaelguard_daemon::{DaemonError, DaemonRequest, DaemonResponse};
use vaelguard_seal::{
    BreachHashSplit, BreachResult, MAX_HIBP_RANGE_BODY_BYTES, OtpAuthUri, OtpKind,
    PassphraseGenConfig, PasswordGenConfig, generate_passphrase, generate_password,
    parse_hibp_range_response, sha1_prefix_and_suffix,
};
use zeroize::Zeroizing;

use crate::commands::rich::resolve_icon_ref;
use crate::commands::{
    LocalOrDaemon, TargetClient, TargetMode, build_folder_path_map, copy_to_clipboard,
    ensure_local_only, open_local, open_local_or_daemon, open_target, parse_secret_kind,
    resolve_any_daemon_secret, resolve_any_daemon_secret_with_deleted, resolve_any_local_secret,
    resolve_any_local_secret_with_deleted, resolve_daemon_vault_slug, resolve_local_group,
    resolve_local_vault, resolve_remote_vault, resolve_remote_vault_ref, resolve_target_mode,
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
    filename: String,
    content_type: String,
    byte_len: u64,
}

#[derive(Serialize)]
struct ShowKvTag {
    key: String,
    value: Option<String>,
}

#[derive(Serialize)]
struct ShowPasskeyMeta {
    rp_id: String,
    rp_name: String,
    user_name: String,
    alg: &'static str,
    sign_count: u32,
}

#[derive(Serialize)]
struct ShowMetadataOut {
    id: Id,
    vault_id: Id,
    kind: VaultSecretKind,
    path: String,
    title: Option<String>,
    summary: Option<String>,
    icon_id: Option<String>,
    group: Option<String>,
    folder_id: Option<Id>,
    kv_tags: Vec<ShowKvTag>,
    meta_tags: Vec<String>,
    custom_fields: Vec<ShowCustomFieldMeta>,
    kv_field_names: Vec<String>,
    attachments: Vec<ShowAttachmentMeta>,
    has_totp: bool,
    has_hotp: bool,
    passkey: Option<ShowPasskeyMeta>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_kind: Option<vaelguard_core::KeyKind>,
    key_meta: Option<KeyMetaDto>,
    cert_meta: Option<CertMetaDto>,
    links: Vec<SecretLinkDto>,
    version: u64,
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
    path: String,
    kind: VaultSecretKind,
    compromised: bool,
    count: u64,
}

#[derive(Serialize)]
struct RmOut {
    secret_id: Id,
    purged: bool,
}

/// Handle `vaelguard ls [query]`.
pub async fn handle_ls(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    let query = args.get_one::<String>("query").map(String::as_str);
    let group_arg = args.get_one::<String>("group").map(String::as_str);
    let tag_arg = args.get_one::<String>("tag").map(String::as_str);
    let kind_opt = args
        .get_one::<String>("kind")
        .map(|s| parse_secret_kind(s))
        .transpose()?;
    let include_deleted = args.get_flag("include-deleted");

    if resolve_target_mode(root)? == TargetMode::Remote {
        let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
        let TargetClient::Remote(remote) = target else {
            unreachable!();
        };
        let vault_ref = resolve_remote_vault_ref(root, &remote).await?;
        let vault_dto = resolve_remote_vault(&remote, Some(&vault_ref)).await?;
        let items = remote
            .list_items(vault_dto.id, kind_opt, include_deleted, query)
            .await?;
        return emit_secret_table(json, &items);
    }

    // Group/tag filtering uses LocalVaultClient APIs when non-UUID group or tag filter is given.
    let needs_local_rich =
        tag_arg.is_some() || group_arg.is_some_and(|g| Id::parse_str(g).is_err());

    let items = if needs_local_rich {
        let local = open_local(
            root,
            None,
            crate::commands::SlotOverride::FromGlobal,
            &UnlockPasswordOverride::UseGlobalFlags,
        )
        .await?;
        list_local_filtered(
            &local,
            root,
            kind_opt,
            include_deleted,
            query,
            group_arg,
            tag_arg,
        )
        .await?
    } else {
        match open_local_or_daemon(root, &UnlockPasswordOverride::UseGlobalFlags).await? {
            LocalOrDaemon::Daemon {
                mut client,
                db_path,
            } => {
                let vault_slug = resolve_daemon_vault_slug(root, &mut client, &db_path).await?;
                let DaemonResponse::SecretsList(mut list) = client
                    .request(&DaemonRequest::ListSecrets {
                        db_path,
                        vault_slug,
                        kind: kind_opt,
                        include_deleted,
                        query: query.map(str::to_owned),
                    })
                    .await?
                else {
                    return Err(CliError::Io(
                        "unexpected daemon ListSecrets response".to_owned(),
                    ));
                };
                if let Some(g_id_str) = group_arg {
                    let g_id = Id::parse_str(g_id_str)
                        .map_err(|_| CliError::InvalidArgs("invalid group UUID".to_owned()))?;
                    list.retain(|i| i.folder_id == Some(g_id));
                }
                list
            }
            LocalOrDaemon::Local(local) => {
                list_local_filtered(
                    &local,
                    root,
                    kind_opt,
                    include_deleted,
                    query,
                    group_arg,
                    tag_arg,
                )
                .await?
            }
        }
    };

    emit_secret_table(json, &items)
}

async fn list_local_filtered(
    local: &LocalVaultClient,
    root: &ArgMatches,
    kind_opt: Option<VaultSecretKind>,
    include_deleted: bool,
    query: Option<&str>,
    group_arg: Option<&str>,
    tag_arg: Option<&str>,
) -> Result<Vec<SecretSummaryDto>, CliError> {
    let vault = resolve_local_vault(root, local).await?;
    let mut list = local
        .list_secrets(vault.id, kind_opt, include_deleted, query)
        .await?;
    if let Some(g_raw) = group_arg {
        let grp = resolve_local_group(local, vault.id, g_raw).await?;
        list.retain(|i| i.folder_id == Some(grp.id));
    }
    if let Some(t_raw) = tag_arg {
        let (k, v_opt) = parse_kv_opt(t_raw)?;
        let matching_ids: HashSet<Id> = local
            .find_secret_ids_by_tag(vault.id, k, v_opt)
            .await?
            .into_iter()
            .collect();
        list.retain(|i| matching_ids.contains(&i.id));
    }
    Ok(list)
}

fn emit_secret_table(json: bool, items: &[SecretSummaryDto]) -> Result<(), CliError> {
    emit(json, &items, |list| {
        let rows = list
            .iter()
            .map(|it| {
                vec![
                    it.id.to_string(),
                    it.secret_kind.as_str().into(),
                    it.path.clone(),
                    it.title.clone().unwrap_or_else(|| "-".into()),
                    it.current_version_num.to_string(),
                ]
            })
            .collect::<Vec<_>>();
        crate::output::table(&["ID", "KIND", "PATH", "TITLE", "VERSION"], &rows);
    })
}

/// Handle `vaelguard show <path-or-id>` (complete redacted metadata, ZERO secret bytes).
#[allow(clippy::too_many_lines)]
pub async fn handle_show(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    let secret_ref = required_str(args, "secret")?;
    let kind_opt = args
        .get_one::<String>("kind")
        .map(|s| parse_secret_kind(s))
        .transpose()?;

    if resolve_target_mode(root)? == TargetMode::Remote {
        let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
        let TargetClient::Remote(remote) = target else {
            unreachable!();
        };
        let vault_ref = resolve_remote_vault_ref(root, &remote).await?;
        let kind = kind_opt.ok_or_else(|| {
            CliError::InvalidArgs("--kind is required for remote 'show'".to_owned())
        })?;
        let detail = remote
            .get_by_name_or_id(&vault_ref, kind, secret_ref)
            .await?;
        let out = show_from_detail(&detail, None, None, Vec::new(), Vec::new());
        return emit_show_out(json, &out);
    }

    let out = match open_local_or_daemon(root, &UnlockPasswordOverride::UseGlobalFlags).await? {
        LocalOrDaemon::Daemon {
            mut client,
            db_path,
        } => {
            let vault_slug = resolve_daemon_vault_slug(root, &mut client, &db_path).await?;
            let detail =
                resolve_any_daemon_secret(&mut client, &db_path, &vault_slug, secret_ref, kind_opt)
                    .await?;
            let mut out = show_from_detail(&detail, None, None, Vec::new(), Vec::new());
            match client
                .request(&DaemonRequest::RevealSecret {
                    db_path,
                    vault_slug,
                    secret_id: detail.secret.id,
                    version_num: None,
                })
                .await
            {
                Ok(DaemonResponse::RevealedPayload { payload_bytes, .. }) => {
                    let payload = PayloadCodec::decode(payload_bytes.expose())?;
                    populate_redacted_payload_meta(&mut out, payload);
                }
                Ok(_) => {
                    return Err(CliError::Io(
                        "unexpected daemon RevealSecret response".to_owned(),
                    ));
                }
                Err(DaemonError::Forbidden(_)) => {}
                Err(e) => return Err(e.into()),
            }
            out
        }
        LocalOrDaemon::Local(local) => {
            let vault = resolve_local_vault(root, &local).await?;
            let detail = resolve_any_local_secret(&local, vault.id, secret_ref, kind_opt).await?;
            let raw_secret = local
                .store()
                .get_secret(local.tenant_id(), vault.id, detail.secret.id)
                .await?;
            let groups = local.list_groups(vault.id, false).await?;
            let folder_map = build_folder_path_map(&groups);
            let group_path = detail
                .secret
                .folder_id
                .and_then(|fid| folder_map.get(&fid).cloned());
            let kv_tags: Vec<ShowKvTag> = local
                .list_secret_tags(vault.id, detail.secret.id)
                .await?
                .into_iter()
                .map(|t| ShowKvTag {
                    key: t.tag_key,
                    value: t.tag_value,
                })
                .collect();
            let attachments: Vec<ShowAttachmentMeta> = local
                .list_secret_attachments(vault.id, detail.secret.id)
                .await?
                .into_iter()
                .map(|a| ShowAttachmentMeta {
                    id: a.id,
                    filename: a.filename.as_str().to_owned(),
                    content_type: a.content_type,
                    byte_len: a.byte_len,
                })
                .collect();

            let mut out = show_from_detail(
                &detail,
                raw_secret.icon_id,
                group_path,
                kv_tags,
                attachments,
            );

            match local
                .reveal_secret_payload(vault.id, detail.secret.id, None)
                .await
            {
                Ok(payload) => populate_redacted_payload_meta(&mut out, payload),
                Err(ClientError::KeyRevoked) => {}
                Err(e) => return Err(e.into()),
            }
            out
        }
    };

    emit_show_out(json, &out)
}

fn show_from_detail(
    detail: &SecretDetailDto,
    icon_id: Option<String>,
    group: Option<String>,
    kv_tags: Vec<ShowKvTag>,
    attachments: Vec<ShowAttachmentMeta>,
) -> ShowMetadataOut {
    ShowMetadataOut {
        id: detail.secret.id,
        vault_id: detail.secret.vault_id,
        kind: detail.secret.secret_kind,
        path: detail.secret.path.clone(),
        title: detail.secret.title.clone(),
        summary: detail.secret.summary.clone(),
        icon_id,
        group,
        folder_id: detail.secret.folder_id,
        kv_tags,
        meta_tags: detail.secret.tags.clone(),
        custom_fields: Vec::new(),
        kv_field_names: detail.field_manifest.clone().unwrap_or_default(),
        attachments,
        has_totp: false,
        has_hotp: false,
        passkey: None,
        key_kind: detail.secret.key_kind,
        key_meta: detail.key_meta.clone(),
        cert_meta: detail.cert_meta.clone(),
        links: detail.links.clone(),
        version: detail.secret.current_version_num,
        row_version: detail.secret.row_version,
        disabled: detail.secret.disabled,
        expires_at: detail.secret.expires_at.clone(),
    }
}

fn populate_redacted_payload_meta(out: &mut ShowMetadataOut, payload: Payload) {
    match payload {
        Payload::Extended {
            inner,
            custom_fields,
            hotp,
            ..
        } => {
            out.has_hotp = hotp.is_some();
            for cf in custom_fields {
                out.custom_fields.push(ShowCustomFieldMeta {
                    name: cf.name,
                    kind: custom_kind_str(cf.kind),
                });
            }
            populate_redacted_payload_meta(out, *inner);
        }
        Payload::Secret(SecretBody::KvFields(fields)) => {
            out.kv_field_names = fields.into_iter().map(|f| f.name).collect();
        }
        Payload::Login(l) => {
            out.has_totp = l.totp.is_some();
            for cf in l.custom_fields {
                out.custom_fields.push(ShowCustomFieldMeta {
                    name: cf.name,
                    kind: custom_kind_str(cf.kind),
                });
            }
        }
        Payload::Note(n) => {
            for cf in n.custom_fields {
                out.custom_fields.push(ShowCustomFieldMeta {
                    name: cf.name,
                    kind: custom_kind_str(cf.kind),
                });
            }
        }
        Payload::Passkey(pk) => {
            out.passkey = Some(ShowPasskeyMeta {
                rp_id: pk.rp_id.as_str().to_owned(),
                rp_name: pk.rp_name.as_str().to_owned(),
                user_name: pk.user_name.as_str().to_owned(),
                alg: match pk.alg {
                    vaelguard_core::PasskeyAlg::Es256 => "es256",
                    vaelguard_core::PasskeyAlg::Ed25519 => "ed25519",
                },
                sign_count: pk.sign_count,
            });
            for cf in pk.custom_fields {
                out.custom_fields.push(ShowCustomFieldMeta {
                    name: cf.name,
                    kind: custom_kind_str(cf.kind),
                });
            }
        }
        _ => {}
    }
}

const fn custom_kind_str(k: CustomFieldKind) -> &'static str {
    match k {
        CustomFieldKind::Text => "text",
        CustomFieldKind::Hidden => "hidden",
    }
}

fn emit_show_out(json: bool, out: &ShowMetadataOut) -> Result<(), CliError> {
    emit(json, out, |v| {
        println!(
            "id={} kind={} path={} v{} row_version={}",
            v.id,
            v.kind.as_str(),
            v.path,
            v.version,
            v.row_version
        );
        if let Some(ref title) = v.title {
            println!("title={title}");
        }
        if let Some(ref group) = v.group {
            println!("group={group}");
        }
        if let Some(ref icon) = v.icon_id {
            println!("icon={icon}");
        }
        if !v.kv_tags.is_empty() {
            let formatted: Vec<String> = v
                .kv_tags
                .iter()
                .map(|t| match &t.value {
                    Some(val) => format!("{}={val}", t.key),
                    None => t.key.clone(),
                })
                .collect();
            println!("tags={}", formatted.join(","));
        }
        if !v.kv_field_names.is_empty() {
            println!("kv_fields={}", v.kv_field_names.join(","));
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
                    "attachment: {} {} ({}, {} bytes)",
                    a.id, a.filename, a.content_type, a.byte_len
                );
            }
        }
        if v.has_totp || v.has_hotp {
            println!("otp: totp={} hotp={}", v.has_totp, v.has_hotp);
        }
        if let Some(ref pk) = v.passkey {
            println!(
                "passkey: rp={} user={} alg={} sign_count={}",
                pk.rp_id, pk.user_name, pk.alg, pk.sign_count
            );
        }
        if let Some(ref km) = v.key_meta {
            println!(
                "key: usage={} kind={} alg={} fp={} revoked={}",
                km.key_usage.as_str(),
                v.key_kind.map_or("-", |kk| kk.as_str()),
                km.algorithm,
                km.fingerprint,
                km.revoked_at.as_deref().unwrap_or("no")
            );
        }
        if let Some(ref cm) = v.cert_meta {
            println!(
                "cert: subject={} issuer={} fp={} expires={}",
                cm.subject, cm.issuer, cm.fingerprint, cm.not_after
            );
        }
    })
}

async fn fetch_remote_payload(
    root: &ArgMatches,
    secret_ref: &str,
    version_str: Option<&str>,
    kind_opt: Option<VaultSecretKind>,
) -> Result<Payload, CliError> {
    let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
    let TargetClient::Remote(remote) = target else {
        unreachable!();
    };
    let vault_ref = resolve_remote_vault_ref(root, &remote).await?;
    let kind = kind_opt
        .ok_or_else(|| CliError::InvalidArgs("--kind is required for remote 'get'".to_owned()))?;
    let resp = match version_str {
        Some(ver) => {
            remote
                .reveal_version(&vault_ref, kind, secret_ref, ver)
                .await?
        }
        None => {
            remote
                .reveal_by_name_or_id(&vault_ref, kind, secret_ref, None)
                .await?
        }
    };
    let RevealSecretResponseDto::ServerSealed { payload, .. } = resp else {
        return Err(CliError::InvalidArgs(
            "client_e2ee_double secrets require client vault DEK".to_owned(),
        ));
    };
    Ok(payload.into_payload()?)
}

/// Handle `vaelguard get <path-or-id>`.
pub async fn handle_get(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    let secret_ref = required_str(args, "secret")?;
    let field = args.get_one::<String>("field").map(String::as_str);
    let clip = args.get_flag("clip");
    let ttl = args.get_one::<u64>("ttl").copied();
    let version_str = args.get_one::<String>("version").map(String::as_str);
    let kind_opt = args
        .get_one::<String>("kind")
        .map(|s| parse_secret_kind(s))
        .transpose()?;

    if resolve_target_mode(root)? == TargetMode::Remote {
        let domain_payload = fetch_remote_payload(root, secret_ref, version_str, kind_opt).await?;
        return emit_revealed_payload(root, domain_payload, field, clip, ttl, json).await;
    }

    let version_is_uuid = version_str.is_some_and(|raw| Id::parse_str(raw).is_ok());
    let payload = if version_is_uuid {
        let local = open_local(
            root,
            None,
            crate::commands::SlotOverride::FromGlobal,
            &UnlockPasswordOverride::UseGlobalFlags,
        )
        .await?;
        let vault = resolve_local_vault(root, &local).await?;
        let detail = resolve_any_local_secret(&local, vault.id, secret_ref, kind_opt).await?;
        let vid = Id::parse_str(version_str.expect("uuid version")).expect("valid uuid");
        let ver_num = local
            .list_secret_versions(vault.id, detail.secret.id)
            .await?
            .into_iter()
            .find(|v| v.id == vid)
            .ok_or(CliError::Client(ClientError::NotFound))?
            .version_num;
        local
            .reveal_secret_payload(vault.id, detail.secret.id, Some(ver_num))
            .await?
    } else {
        match open_local_or_daemon(root, &UnlockPasswordOverride::UseGlobalFlags).await? {
            LocalOrDaemon::Daemon {
                mut client,
                db_path,
            } => {
                let vault_slug = resolve_daemon_vault_slug(root, &mut client, &db_path).await?;
                let detail = resolve_any_daemon_secret(
                    &mut client,
                    &db_path,
                    &vault_slug,
                    secret_ref,
                    kind_opt,
                )
                .await?;
                let ver_num = parse_version_num_opt(version_str)?;
                let DaemonResponse::RevealedPayload { payload_bytes, .. } = client
                    .request(&DaemonRequest::RevealSecret {
                        db_path,
                        vault_slug,
                        secret_id: detail.secret.id,
                        version_num: ver_num,
                    })
                    .await?
                else {
                    return Err(CliError::Io(
                        "unexpected daemon RevealSecret response".to_owned(),
                    ));
                };
                PayloadCodec::decode(payload_bytes.expose())?
            }
            LocalOrDaemon::Local(local) => {
                let vault = resolve_local_vault(root, &local).await?;
                let detail =
                    resolve_any_local_secret(&local, vault.id, secret_ref, kind_opt).await?;
                let ver_num = parse_version_num_opt(version_str)?;
                local
                    .reveal_secret_payload(vault.id, detail.secret.id, ver_num)
                    .await?
            }
        }
    };

    emit_revealed_payload(root, payload, field, clip, ttl, json).await
}

fn parse_version_num_opt(version_str: Option<&str>) -> Result<Option<u64>, CliError> {
    let Some(raw) = version_str else {
        return Ok(None);
    };
    if raw.eq_ignore_ascii_case("latest") {
        return Ok(None);
    }
    let n = raw.parse::<u64>().map_err(|_| {
        CliError::InvalidArgs(format!("invalid --version '{raw}'; expected integer"))
    })?;
    if n == 0 {
        return Err(CliError::InvalidArgs("version must be >= 1".to_owned()));
    }
    Ok(Some(n))
}

async fn emit_revealed_payload(
    root: &ArgMatches,
    payload: Payload,
    field: Option<&str>,
    clip: bool,
    ttl: Option<u64>,
    json: bool,
) -> Result<(), CliError> {
    if field.is_none()
        && !clip
        && let Payload::Secret(SecretBody::KvFields(ref fields)) = payload
        && fields.len() > 1
    {
        if json {
            let dto = VaultPayloadDto::from_payload(payload)?;
            return emit(true, &dto, |_| {});
        }
        let mut stdout = std::io::stdout().lock();
        for f in fields {
            let raw = f.value.expose();
            stdout
                .write_all(f.name.as_bytes())
                .and_then(|()| stdout.write_all(b"="))
                .map_err(|e| CliError::Io(format!("failed writing stdout: {}", e.kind())))?;
            if std::str::from_utf8(raw).is_ok() {
                stdout.write_all(raw)
            } else {
                let b64 = Zeroizing::new(B64.encode(raw));
                stdout.write_all(b64.as_bytes())
            }
            .and_then(|()| stdout.write_all(b"\n"))
            .map_err(|e| CliError::Io(format!("failed writing stdout: {}", e.kind())))?;
        }
        return stdout
            .flush()
            .map_err(|e| CliError::Io(format!("failed flushing stdout: {}", e.kind())));
    }

    let bytes = extract_vg_field_from_payload(payload, field)?;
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
    let kind = args
        .get_one::<String>("kind")
        .map(|s| parse_secret_kind(s))
        .transpose()?
        .unwrap_or(VaultSecretKind::Secret);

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
    let url_args: Vec<SecretText> = args.get_many::<String>("url").map_or_else(Vec::new, |vs| {
        vs.map(|u| SecretText::new(u.as_str())).collect()
    });
    let note = args
        .get_one::<String>("note")
        .map(|name| read_env_secret_text(name))
        .transpose()?;
    let note_arg = note.as_ref().map(SecretText::as_str);

    let value_modes = usize::from(use_stdin)
        + usize::from(file_path.is_some())
        + usize::from(env_var.is_some())
        + usize::from(use_gen)
        + usize::from(!field_args.is_empty());
    if value_modes > 1 {
        return Err(CliError::InvalidArgs(
            "specify at most one of --stdin, --file, --env, --gen, or -F/--field".to_owned(),
        ));
    }

    let payload = match kind {
        VaultSecretKind::Secret => {
            let inner_secret = if let Some(var) = env_var {
                SecretBody::Opaque(read_env_secret_bytes(var)?)
            } else if use_stdin {
                SecretBody::Opaque(read_stdin_bytes(false, MAX_SECRET_STDIN_BYTES)?)
            } else if let Some(fp) = file_path {
                let raw = read_bounded_regular_file(fp, MAX_PAYLOAD_BYTES, "secret file")?;
                SecretBody::Opaque(SecretBytes::from_zeroizing(raw))
            } else if use_gen {
                let generated = generate_password(&PasswordGenConfig::default())?;
                SecretBody::Opaque(SecretBytes::from_slice(generated.value.as_bytes()))
            } else if !field_args.is_empty() {
                let mut fields = Vec::with_capacity(field_args.len());
                for raw in &field_args {
                    let (k, v) = raw.split_once('=').ok_or_else(|| {
                        CliError::InvalidArgs("-F/--field entries must be KEY=ENV".to_owned())
                    })?;
                    if k.is_empty() {
                        return Err(CliError::InvalidArgs(
                            "-F/--field key must not be empty".to_owned(),
                        ));
                    }
                    fields.push(SecretField {
                        name: k.to_owned(),
                        value: read_env_secret_bytes(v)?,
                    });
                }
                SecretBody::KvFields(fields)
            } else if std::io::stdin().is_terminal() {
                let pw = prompt_secret_bytes("Secret value: ")?;
                SecretBody::Opaque(pw)
            } else {
                return Err(CliError::InvalidArgs(
                    "secret value required (--stdin, --file, --env, --gen, or -F KEY=ENV)"
                        .to_owned(),
                ));
            };
            let notes_bytes = SecretBytes::from_slice(note_arg.unwrap_or("").as_bytes());
            if url_args.is_empty() && notes_bytes.is_empty() {
                Payload::Secret(inner_secret)
            } else {
                Payload::Extended {
                    inner: Box::new(Payload::Secret(inner_secret)),
                    custom_fields: Vec::new(),
                    hotp: None,
                    urls: url_args,
                    notes: notes_bytes,
                }
            }
        }
        VaultSecretKind::Note => {
            if !field_args.is_empty() || use_gen {
                return Err(CliError::InvalidArgs(
                    "note secrets require --stdin, --file, or --env".to_owned(),
                ));
            }
            let body = if let Some(var) = env_var {
                read_env_secret_bytes(var)?
            } else if use_stdin {
                read_stdin_bytes(false, MAX_SECRET_STDIN_BYTES)?
            } else if let Some(fp) = file_path {
                SecretBytes::from_zeroizing(read_bounded_regular_file(
                    fp,
                    MAX_PAYLOAD_BYTES,
                    "note file",
                )?)
            } else {
                return Err(CliError::InvalidArgs(
                    "note body required (--stdin, --file, or --env)".to_owned(),
                ));
            };
            Payload::Note(NoteBody {
                body,
                tags: Vec::new(),
                custom_fields: Vec::new(),
            })
        }
        VaultSecretKind::Login => {
            if !field_args.is_empty() {
                return Err(CliError::InvalidArgs(
                    "login secrets do not accept -F/--field; use 'field set' after creating"
                        .to_owned(),
                ));
            }
            let username = args
                .get_one::<String>("username")
                .map_or("", String::as_str);
            if username.trim().is_empty() || username.len() > 1024 {
                return Err(CliError::InvalidArgs(
                    "login username is required and must be non-empty (1..=1024 bytes)".to_owned(),
                ));
            }
            let password = if let Some(var) = env_var {
                read_env_secret_bytes(var)?
            } else if use_stdin {
                read_stdin_bytes(true, MAX_SECRET_STDIN_BYTES)?
            } else if use_gen {
                let generated = generate_password(&PasswordGenConfig::default())?;
                SecretBytes::from_slice(generated.value.as_bytes())
            } else if let Some(fp) = file_path {
                SecretBytes::from_zeroizing(read_bounded_regular_file(
                    fp,
                    MAX_PAYLOAD_BYTES,
                    "password file",
                )?)
            } else if std::io::stdin().is_terminal() {
                prompt_secret_bytes("Login password: ")?
            } else {
                return Err(CliError::InvalidArgs(
                    "login password required (--stdin, --file, --env, or --gen)".to_owned(),
                ));
            };
            let mut totp_cfg = None;
            let mut hotp_cfg = None;
            if let Some(otp_var) = args.get_one::<String>("totp-uri") {
                let raw_uri = read_env_secret_text(otp_var)?;
                let parsed = OtpAuthUri::parse(raw_uri.as_str())?;
                match parsed.kind {
                    OtpKind::Totp => {
                        totp_cfg = Some(TotpConfig {
                            alg: parsed.alg.into(),
                            digits: parsed.digits,
                            period_secs: parsed.period_secs.unwrap_or(30),
                            secret: parsed.secret,
                        });
                    }
                    OtpKind::Hotp => {
                        hotp_cfg = Some(HotpConfig {
                            alg: parsed.alg.into(),
                            digits: parsed.digits,
                            counter: parsed.counter.unwrap_or(0),
                            secret: parsed.secret,
                        });
                    }
                }
            }
            let login_payload = Payload::Login(LoginBody {
                username: SecretBytes::from_slice(username.as_bytes()),
                password,
                totp: totp_cfg,
                urls: url_args,
                recovery_codes: Vec::new(),
                custom_fields: Vec::new(),
                notes: SecretBytes::from_slice(note_arg.unwrap_or("").as_bytes()),
            });
            if let Some(h) = hotp_cfg {
                Payload::Extended {
                    inner: Box::new(login_payload),
                    custom_fields: Vec::new(),
                    hotp: Some(h),
                    urls: Vec::new(),
                    notes: SecretBytes::new(Vec::new()),
                }
            } else {
                login_payload
            }
        }
        _ => {
            return Err(CliError::InvalidArgs(
                "succinct 'set' supports secret, note, or login; use cert/key/passkey commands for other kinds".to_owned(),
            ));
        }
    };

    // Daemon fast path when explicit path is given and no group-path lookup, KV tags, or custom icon slug resolution are needed.
    let can_use_daemon = path_opt.is_some()
        && tag_args.is_empty()
        && group_arg.is_none_or(|g| Id::parse_str(g).is_ok())
        && icon.is_none();

    let local = if can_use_daemon {
        let explicit_path = VaultPath::parse(path_opt.expect("checked"))?;
        match open_local_or_daemon(root, &UnlockPasswordOverride::UseGlobalFlags).await? {
            LocalOrDaemon::Daemon {
                mut client,
                db_path,
            } => {
                let vault_slug = resolve_daemon_vault_slug(root, &mut client, &db_path).await?;
                let folder_id = group_arg
                    .map(Id::parse_str)
                    .transpose()
                    .map_err(|_| CliError::InvalidArgs("invalid group UUID".to_owned()))?;
                let DaemonResponse::SecretsList(existing_list) = client
                    .request(&DaemonRequest::ListSecrets {
                        db_path: db_path.clone(),
                        vault_slug: vault_slug.clone(),
                        kind: Some(kind),
                        include_deleted: false,
                        query: None,
                    })
                    .await?
                else {
                    return Err(CliError::Io("unexpected daemon response".to_owned()));
                };
                let existing = existing_list
                    .into_iter()
                    .find(|i| i.path == explicit_path.as_str());
                let expires_at = existing
                    .as_ref()
                    .and_then(|e| e.expires_at.as_deref())
                    .map(parse_rfc3339_micros)
                    .transpose()?;
                let payload_bytes = PayloadCodec::encode(&payload)?;
                let DaemonResponse::PutSecretResult(summary) = client
                    .request(&DaemonRequest::PutSecret {
                        db_path,
                        vault_slug,
                        secret_id: existing.as_ref().map(|e| e.id),
                        folder_id: folder_id
                            .or_else(|| existing.as_ref().and_then(|e| e.folder_id)),
                        path: explicit_path.as_str().to_owned(),
                        title: title
                            .map(str::to_owned)
                            .or_else(|| existing.as_ref().and_then(|e| e.title.clone())),
                        tags: existing.as_ref().map_or_else(Vec::new, |e| e.tags.clone()),
                        summary: existing.as_ref().and_then(|e| e.summary.clone()),
                        icon_id: None,
                        disabled: existing.as_ref().is_some_and(|e| e.disabled),
                        expires_at,
                        payload_bytes,
                        expected_row_version: existing.as_ref().map(|e| e.row_version),
                        key_meta: None,
                        cert_meta: None,
                    })
                    .await?
                else {
                    return Err(CliError::Io(
                        "unexpected daemon PutSecret response".to_owned(),
                    ));
                };
                return emit(json, &summary, |s| {
                    println!(
                        "Saved {} {} (path={}, v{})",
                        s.secret_kind.as_str(),
                        s.id,
                        s.path,
                        s.current_version_num
                    );
                });
            }
            LocalOrDaemon::Local(local) => local,
        }
    } else {
        open_local(
            root,
            None,
            crate::commands::SlotOverride::FromGlobal,
            &UnlockPasswordOverride::UseGlobalFlags,
        )
        .await?
    };

    let vault = resolve_local_vault(root, &local).await?;
    let resolved_folder_id = if let Some(g_raw) = group_arg {
        Some(resolve_local_group(&local, vault.id, g_raw).await?.id)
    } else {
        None
    };
    let parsed_path = if let Some(p) = path_opt {
        VaultPath::parse(p)?
    } else {
        let title_str = title.ok_or_else(|| {
            CliError::InvalidArgs("--title is required when <PATH> is omitted".to_owned())
        })?;
        local
            .derive_unique_path(vault.id, resolved_folder_id, kind, title_str)
            .await?
    };
    let resolved_icon = if let Some(ic) = icon {
        Some(resolve_icon_ref(&local, vault.id, ic).await?)
    } else {
        None
    };

    let secret = match local
        .store()
        .get_secret_by_path(local.tenant_id(), vault.id, kind, &parsed_path)
        .await
    {
        Ok(existing) => {
            let detail = local.get_secret(vault.id, existing.id).await?;
            let merged_title = title.map(str::to_owned).or(detail.secret.title);
            let folder_id = resolved_folder_id.or(existing.folder_id);
            let updated = local
                .update_secret_payload(
                    vault.id,
                    existing.id,
                    folder_id,
                    parsed_path.as_str(),
                    merged_title.as_deref(),
                    detail.secret.tags,
                    detail.secret.summary.as_deref(),
                    payload,
                    None,
                    None,
                    existing.row_version,
                )
                .await?;
            if let Some(ref ic_id) = resolved_icon {
                let _ = local
                    .set_secret_icon(
                        vault.id,
                        updated.id,
                        Some(ic_id.as_str()),
                        updated.row_version,
                    )
                    .await?;
            }
            updated
        }
        Err(StoreError::NotFound) => {
            local
                .create_secret_payload(
                    vault.id,
                    resolved_folder_id,
                    parsed_path.as_str(),
                    title,
                    Vec::new(),
                    None,
                    resolved_icon.as_deref(),
                    false,
                    None,
                    payload,
                    None,
                    None,
                )
                .await?
        }
        Err(e) => return Err(e.into()),
    };

    if !tag_args.is_empty() {
        let mut pairs: Vec<(&str, Option<&str>)> = Vec::with_capacity(tag_args.len());
        for raw in &tag_args {
            pairs.push(parse_kv_opt(raw)?);
        }
        let _ = local.set_secret_tags(vault.id, secret.id, &pairs).await?;
    }

    let summary = local.get_secret(vault.id, secret.id).await?.secret;
    emit(json, &summary, |s| {
        println!(
            "Saved {} {} (path={}, v{})",
            s.secret_kind.as_str(),
            s.id,
            s.path,
            s.current_version_num
        );
    })
}

/// Handle `vaelguard mv <path-or-id> [-g/--group <group>] [--title <title>]`.
pub async fn handle_mv(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    ensure_local_only(root, "mv")?;
    let secret_ref = required_str(args, "secret")?;
    let group_arg = args.get_one::<String>("group").map(String::as_str);
    let title_arg = args.get_one::<String>("title").map(String::as_str);
    let kind_opt = args
        .get_one::<String>("kind")
        .map(|s| parse_secret_kind(s))
        .transpose()?;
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
    let vault = resolve_local_vault(root, &local).await?;
    let detail = resolve_any_local_secret(&local, vault.id, secret_ref, kind_opt).await?;

    let target_folder_id = match group_arg {
        Some(raw) if raw == "/" || raw.eq_ignore_ascii_case("root") => None,
        Some(raw) => Some(resolve_local_group(&local, vault.id, raw).await?.id),
        None => detail.secret.folder_id,
    };
    let fallback_slug = detail
        .secret
        .path
        .rsplit('/')
        .next()
        .unwrap_or("item")
        .to_owned();
    let new_title = title_arg
        .map(str::to_owned)
        .or_else(|| detail.secret.title.clone().filter(|t| !t.trim().is_empty()))
        .unwrap_or(fallback_slug);

    let updated = local
        .move_or_rename_secret(
            vault.id,
            detail.secret.id,
            target_folder_id,
            &new_title,
            detail.secret.row_version,
        )
        .await?;
    emit(json, &updated, |s| {
        println!(
            "Moved {} {} -> path={} (row_version={})",
            s.secret_kind.as_str(),
            s.id,
            s.path,
            s.row_version
        );
    })
}

/// Handle `vaelguard rm <path-or-id>`.
#[allow(clippy::too_many_lines)]
pub async fn handle_rm(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    ensure_local_only(root, "rm")?;
    let secret_ref = required_str(args, "secret")?;
    let yes = args.get_flag("yes");
    let purge = args.get_flag("purge");
    let expected = args.get_one::<u64>("expected-row-version").copied();
    let kind_opt = args
        .get_one::<String>("kind")
        .map(|s| parse_secret_kind(s))
        .transpose()?;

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

    let secret_id =
        match open_local_or_daemon(root, &UnlockPasswordOverride::UseGlobalFlags).await? {
            LocalOrDaemon::Daemon {
                mut client,
                db_path,
            } => {
                let vault_slug = resolve_daemon_vault_slug(root, &mut client, &db_path).await?;
                let detail = match resolve_any_daemon_secret_with_deleted(
                    &mut client,
                    &db_path,
                    &vault_slug,
                    secret_ref,
                    kind_opt,
                    false,
                )
                .await
                {
                    Ok(d) => d,
                    Err(
                        CliError::Daemon(DaemonError::NotFound(_))
                        | CliError::Client(ClientError::NotFound),
                    ) if purge => {
                        resolve_any_daemon_secret_with_deleted(
                            &mut client,
                            &db_path,
                            &vault_slug,
                            secret_ref,
                            kind_opt,
                            true,
                        )
                        .await?
                    }
                    Err(e) => return Err(e),
                };
                let ver = expected.unwrap_or(detail.secret.row_version);
                client
                    .request(&DaemonRequest::DeleteSecret {
                        db_path,
                        vault_slug,
                        secret_id: detail.secret.id,
                        expected_row_version: ver,
                        purge,
                    })
                    .await?;
                detail.secret.id
            }
            LocalOrDaemon::Local(local) => {
                let vault = resolve_local_vault(root, &local).await?;
                let detail = match resolve_any_local_secret_with_deleted(
                    &local, vault.id, secret_ref, kind_opt, false,
                )
                .await
                {
                    Ok(d) => d,
                    Err(CliError::Client(ClientError::NotFound)) if purge => {
                        resolve_any_local_secret_with_deleted(
                            &local, vault.id, secret_ref, kind_opt, true,
                        )
                        .await?
                    }
                    Err(e) => return Err(e),
                };
                let ver = expected.unwrap_or(detail.secret.row_version);
                if purge {
                    let _ = local.purge_secret(vault.id, detail.secret.id, ver).await?;
                } else {
                    let _ = local.trash_secret(vault.id, detail.secret.id, ver).await?;
                }
                detail.secret.id
            }
        };

    emit(
        json,
        &RmOut {
            secret_id,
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
#[allow(clippy::too_many_lines)]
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

    let (code, remaining_secs, period_secs) =
        match open_local_or_daemon(root, &UnlockPasswordOverride::UseGlobalFlags).await? {
            LocalOrDaemon::Daemon {
                mut client,
                db_path,
            } => {
                let vault_slug = resolve_daemon_vault_slug(root, &mut client, &db_path).await?;
                let detail = resolve_any_daemon_secret(
                    &mut client,
                    &db_path,
                    &vault_slug,
                    secret_ref,
                    Some(VaultSecretKind::Login),
                )
                .await?;
                let DaemonResponse::Otp {
                    code,
                    remaining_secs,
                    period_secs,
                } = client
                    .request(&DaemonRequest::ComputeOtp {
                        db_path,
                        vault_slug,
                        secret_id: detail.secret.id,
                        is_hotp,
                        unix_secs,
                    })
                    .await?
                else {
                    return Err(CliError::Io(
                        "unexpected daemon ComputeOtp response".to_owned(),
                    ));
                };
                (code, remaining_secs, period_secs)
            }
            LocalOrDaemon::Local(local) => {
                let vault = resolve_local_vault(root, &local).await?;
                let detail = resolve_any_local_secret(
                    &local,
                    vault.id,
                    secret_ref,
                    Some(VaultSecretKind::Login),
                )
                .await?;
                if is_hotp {
                    let code = local
                        .compute_and_advance_secret_hotp(vault.id, detail.secret.id)
                        .await?;
                    (code, None, None)
                } else {
                    let totp = local
                        .compute_secret_totp(vault.id, detail.secret.id, unix_secs)
                        .await?;
                    (totp.code, Some(totp.remaining_secs), Some(totp.period_secs))
                }
            }
        };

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

async fn collect_leak_targets(
    local: &LocalVaultClient,
    vault_id: Id,
    secret_ref: Option<&str>,
) -> Result<Vec<SecretSummaryDto>, CliError> {
    if let Some(ref_str) = secret_ref {
        return Ok(vec![
            resolve_any_local_secret(local, vault_id, ref_str, None)
                .await?
                .secret,
        ]);
    }
    Ok(local
        .list_secrets(vault_id, None, false, None)
        .await?
        .into_iter()
        .filter(|it| {
            matches!(
                it.secret_kind,
                VaultSecretKind::Login | VaultSecretKind::Secret
            )
        })
        .collect())
}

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
    let vault = resolve_local_vault(root, &local).await?;
    let targets = collect_leak_targets(&local, vault.id, secret_ref).await?;

    let http_client = if online {
        // Workspace intentionally standardizes on the `ring` rustls provider (no OpenSSL / aws-lc-rs).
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
    for summary in targets {
        let payload = local
            .reveal_secret_payload(vault.id, summary.id, None)
            .await?;
        let pw_opt = extract_password_for_breach(payload);
        let Some(pw) = pw_opt else {
            continue;
        };
        let res = if let Some(hl) = hashlist {
            local.check_password_offline_in_mode(&pw, hl)?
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
            secret_id: summary.id,
            path: summary.path,
            kind: summary.secret_kind,
            compromised: res.compromised,
            count: res.count,
        });
    }

    emit(json, &results, |list| {
        for r in list {
            if r.compromised {
                println!("LEAKED ({}x)\t{}\t{}", r.count, r.kind.as_str(), r.path);
            } else {
                println!("OK\t{}\t{}", r.kind.as_str(), r.path);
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

fn extract_password_for_breach(payload: Payload) -> Option<SecretBytes> {
    match payload {
        Payload::Extended { inner, .. } => extract_password_for_breach(*inner),
        Payload::Login(l) => (!l.password.is_empty()).then_some(l.password),
        Payload::Secret(SecretBody::Opaque(b)) => (!b.is_empty()).then_some(b),
        Payload::Secret(SecretBody::KvFields(fields)) => {
            if let Some(pw) = fields.iter().find(|f| f.name == "password") {
                return (!pw.value.is_empty()).then(|| SecretBytes::from_slice(pw.value.expose()));
            }
            if fields.len() == 1 && !fields[0].value.is_empty() {
                return Some(SecretBytes::from_slice(fields[0].value.expose()));
            }
            None
        }
        _ => None,
    }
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

        // Repeated check for the same 5-char prefix hits cache on the second call.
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
