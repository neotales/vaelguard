//! Typed secret commands (`secret`, `cert`, `key`, `login`, `note`) and `resolve`.

use std::io::Write as _;
use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use clap::ArgMatches;
use serde::Serialize;
use vaelguard::error::CliError;
use vaelguard::fs_safe::read_bounded_regular_file;
use vaelguard::key_import::{
    load_certificate_payload, load_key_payload, parse_cert_encoding, parse_key_usage,
    parse_key_visibility,
};
use vaelguard_client::{ClientError, LocalVaultClient, RemoteClient};
use vaelguard_core::api::{
    CertMetaInputDto, CreateSecretLinkRequestDto, CreateSecretRequestDto, KeyMetaInputDto,
    LoginPayloadDto, NotePayloadDto, RevealSecretResponseDto, SecretFieldDto, SecretLinkDto,
    SecretPayloadDto, SecretSummaryDto, SecretVersionMetaDto, SyncSeqResponseDto,
    UpdateSecretRequestDto, VaultPayloadDto, WireSecretBytes, WireSecretText,
};
use vaelguard_core::{
    CertEncoding, Id, KeyUsage, SecretLinkKind, SecretText, StoreError, VaultPath, VaultSecretKind,
    VaultStore as _, VgUri, format_rfc3339_micros,
};
use zeroize::Zeroizing;

use crate::commands::{
    TargetClient, open_target, resolve_local_secret, resolve_local_vault, resolve_remote_vault,
    resolve_remote_vault_ref,
};
use crate::factors::{
    MAX_PASSWORD_STDIN_BYTES, MAX_SECRET_STDIN_BYTES, PasswordSource, UnlockPasswordOverride,
    read_env_secret_bytes, read_env_secret_text, read_stdin_bytes, read_stdin_text,
};
use crate::output::{emit, write_raw_stdout};

const MAX_NOTE_FILE_BYTES: usize = 1024 * 1024;

#[derive(Serialize)]
struct DeleteSecretOut {
    secret_id: Id,
    purged: bool,
    sync_seq: u64,
}

#[derive(Serialize)]
struct RevokeKeyOut {
    secret_id: Id,
    revoked: bool,
    sync_seq: u64,
}

#[derive(Serialize)]
struct ResolveJsonOut {
    uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    utf8: Option<WireSecretText>,
    base64: WireSecretBytes,
}

/// Handle `vaelguard secret <subcommand>`.
pub async fn handle_secret(
    root: &ArgMatches,
    sub: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
    match sub.subcommand() {
        Some(("list", args)) => {
            handle_list(&target, root, VaultSecretKind::Secret, args, json).await
        }
        Some(("get", args)) => handle_get(&target, root, VaultSecretKind::Secret, args, json).await,
        Some(("set", args)) => handle_secret_set(&target, root, args, json).await,
        Some(("reveal", args)) => handle_secret_reveal(&target, root, args, json).await,
        Some(("versions", args)) => handle_secret_versions(&target, root, args, json).await,
        Some(("delete", args)) => handle_secret_delete(&target, root, args, json).await,
        _ => Err(CliError::InvalidArgs(
            "unknown secret subcommand".to_owned(),
        )),
    }
}

async fn handle_secret_set(
    target: &TargetClient,
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let path = required_str(args, "path")?;
    let title = args.get_one::<String>("title").cloned();
    let value_env = args.get_one::<String>("value-env");
    let value_stdin = args.get_flag("value-stdin");
    let kv_args: Vec<&String> = args
        .get_many::<String>("kv")
        .map_or_default(Iterator::collect);

    let modes = usize::from(value_env.is_some())
        + usize::from(value_stdin)
        + usize::from(!kv_args.is_empty());
    if modes != 1 {
        return Err(CliError::InvalidArgs(
            "specify exactly one of --value-env, --value-stdin, or --kv".to_owned(),
        ));
    }

    let secret_payload = if let Some(var) = value_env {
        SecretPayloadDto::Opaque {
            value: WireSecretBytes::new(read_env_secret_bytes(var)?),
            urls: Vec::new(),
            notes: WireSecretText::default(),
            custom_fields: Vec::new(),
        }
    } else if value_stdin {
        SecretPayloadDto::Opaque {
            value: WireSecretBytes::new(read_stdin_bytes(false, MAX_SECRET_STDIN_BYTES)?),
            urls: Vec::new(),
            notes: WireSecretText::default(),
            custom_fields: Vec::new(),
        }
    } else {
        let mut fields = Vec::with_capacity(kv_args.len());
        for raw in kv_args {
            let (k, v) = raw
                .split_once('=')
                .ok_or_else(|| CliError::InvalidArgs("--kv entries must be KEY=VAL".to_owned()))?;
            if k.is_empty() {
                return Err(CliError::InvalidArgs(
                    "--kv key name must not be empty".to_owned(),
                ));
            }
            fields.push(SecretFieldDto {
                name: k.to_owned(),
                value: WireSecretBytes::new(vaelguard_core::SecretBytes::from_slice(v.as_bytes())),
            });
        }
        SecretPayloadDto::KvFields {
            fields,
            urls: Vec::new(),
            notes: WireSecretText::default(),
            custom_fields: Vec::new(),
        }
    };

    let summary = upsert_secret(
        target,
        root,
        VaultSecretKind::Secret,
        path,
        title,
        VaultPayloadDto::Secret(secret_payload),
        None,
        None,
    )
    .await?;
    emit_secret_summary(json, &summary)
}

async fn handle_secret_reveal(
    target: &TargetClient,
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let name_or_id = required_str(args, "name-or-id")?;
    let version = args.get_one::<String>("version").map(String::as_str);
    let field = args.get_one::<String>("field").map(String::as_str);
    let payload =
        reveal_payload(target, root, VaultSecretKind::Secret, name_or_id, version).await?;
    let VaultPayloadDto::Secret(secret) = payload else {
        return Err(CliError::Client(ClientError::Decode));
    };
    match (secret, field) {
        (SecretPayloadDto::Opaque { .. }, Some(_)) => Err(CliError::InvalidArgs(
            "opaque secret does not support --field".to_owned(),
        )),
        (
            SecretPayloadDto::Opaque {
                value,
                urls,
                notes,
                custom_fields,
            },
            None,
        ) => {
            if json {
                let wrap = VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
                    value,
                    urls,
                    notes,
                    custom_fields,
                });
                emit(true, &wrap, |_| {})
            } else {
                write_raw_stdout(value.as_secret().expose())
            }
        }
        (SecretPayloadDto::KvFields { fields, .. }, Some(target_field)) => {
            let found = fields
                .into_iter()
                .find(|f| f.name == target_field)
                .ok_or(CliError::Client(ClientError::NotFound))?;
            if json {
                #[derive(Serialize)]
                struct FieldOut<'a> {
                    field: &'a str,
                    value: WireSecretBytes,
                }
                emit(
                    true,
                    &FieldOut {
                        field: target_field,
                        value: found.value,
                    },
                    |_| {},
                )
            } else {
                write_raw_stdout(found.value.as_secret().expose())
            }
        }
        (
            SecretPayloadDto::KvFields {
                fields,
                urls,
                notes,
                custom_fields,
            },
            None,
        ) => {
            if json {
                let wrap = VaultPayloadDto::Secret(SecretPayloadDto::KvFields {
                    fields,
                    urls,
                    notes,
                    custom_fields,
                });
                emit(true, &wrap, |_| {})
            } else {
                let mut stdout = std::io::stdout().lock();
                for f in fields {
                    let raw = f.value.as_secret().expose();
                    stdout
                        .write_all(f.name.as_bytes())
                        .and_then(|()| stdout.write_all(b"="))
                        .map_err(|e| {
                            CliError::Io(format!("failed writing stdout: {}", e.kind()))
                        })?;
                    if std::str::from_utf8(raw).is_ok() {
                        stdout.write_all(raw)
                    } else {
                        let b64 = Zeroizing::new(B64.encode(raw));
                        stdout.write_all(b64.as_bytes())
                    }
                    .and_then(|()| stdout.write_all(b"\n"))
                    .map_err(|e| CliError::Io(format!("failed writing stdout: {}", e.kind())))?;
                }
                stdout
                    .flush()
                    .map_err(|e| CliError::Io(format!("failed flushing stdout: {}", e.kind())))
            }
        }
    }
}

async fn handle_secret_versions(
    target: &TargetClient,
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let name_or_id = required_str(args, "name-or-id")?;
    let versions = match target {
        TargetClient::Local(local) => {
            let vault = resolve_local_vault(root, local).await?;
            let detail =
                resolve_local_secret(local, vault.id, VaultSecretKind::Secret, name_or_id).await?;
            let metas = local
                .list_secret_versions(vault.id, detail.secret.id)
                .await?;
            let mut dtos = Vec::with_capacity(metas.len());
            for m in metas {
                dtos.push(SecretVersionMetaDto {
                    id: m.id,
                    secret_id: m.secret_id,
                    version_num: m.version_num,
                    dek_id: m.dek_id,
                    dek_epoch: m.dek_epoch,
                    field_manifest: m.field_manifest,
                    created_at: format_rfc3339_micros(m.created_at)?,
                });
            }
            dtos
        }
        TargetClient::Remote(remote) => {
            let vault_ref = resolve_remote_vault_ref(root, remote).await?;
            remote
                .list_versions_by_name_or_id(&vault_ref, VaultSecretKind::Secret, name_or_id)
                .await?
                .versions
        }
    };
    emit(json, &versions, |list| {
        for v in list {
            println!("v{}\t{}\t{}", v.version_num, v.id, v.created_at);
        }
    })
}

async fn handle_secret_delete(
    target: &TargetClient,
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let name_or_id = required_str(args, "name-or-id")?;
    let purge = args.get_flag("purge");
    let expected = args.get_one::<u64>("expected-row-version").copied();
    let (secret_id, sync_seq) = match target {
        TargetClient::Local(local) => {
            let vault = resolve_local_vault(root, local).await?;
            let detail =
                resolve_local_secret(local, vault.id, VaultSecretKind::Secret, name_or_id).await?;
            let row_ver = expected.unwrap_or(detail.secret.row_version);
            let seq = if purge {
                local
                    .purge_secret(vault.id, detail.secret.id, row_ver)
                    .await?
            } else {
                local
                    .trash_secret(vault.id, detail.secret.id, row_ver)
                    .await?
            };
            (detail.secret.id, seq)
        }
        TargetClient::Remote(remote) => {
            let vault_ref = resolve_remote_vault_ref(root, remote).await?;
            let detail = remote
                .get_by_name_or_id(&vault_ref, VaultSecretKind::Secret, name_or_id)
                .await?;
            let SyncSeqResponseDto { sync_seq } = remote
                .delete_by_name_or_id(
                    &vault_ref,
                    VaultSecretKind::Secret,
                    name_or_id,
                    purge,
                    expected,
                )
                .await?;
            (detail.secret.id, sync_seq)
        }
    };
    emit(
        json,
        &DeleteSecretOut {
            secret_id,
            purged: purge,
            sync_seq,
        },
        |out| {
            let verb = if out.purged { "Purged" } else { "Trashed" };
            println!(
                "{verb} secret {} (sync_seq={})",
                out.secret_id, out.sync_seq
            );
        },
    )
}

/// Handle `vaelguard cert <subcommand>`.
pub async fn handle_cert(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
    match sub.subcommand() {
        Some(("list", args)) => {
            handle_list(&target, root, VaultSecretKind::Certificate, args, json).await
        }
        Some(("get", args)) => {
            handle_get(&target, root, VaultSecretKind::Certificate, args, json).await
        }
        Some(("import", args)) => handle_cert_import(&target, root, args, json).await,
        Some(("reveal", args)) => {
            let name_or_id = required_str(args, "name-or-id")?;
            let version = args.get_one::<String>("version").map(String::as_str);
            let payload = reveal_payload(
                &target,
                root,
                VaultSecretKind::Certificate,
                name_or_id,
                version,
            )
            .await?;
            let VaultPayloadDto::Certificate(cert) = payload else {
                return Err(CliError::Client(ClientError::Decode));
            };
            if json {
                emit(true, &cert, |_| {})
            } else if cert.encoding == CertEncoding::Pem && !cert.chain.is_empty() {
                let mut stdout = std::io::stdout().lock();
                stdout
                    .write_all(&cert.leaf.0)
                    .map_err(|e| CliError::Io(format!("failed writing stdout: {}", e.kind())))?;
                if !cert.leaf.0.ends_with(b"\n") {
                    stdout.write_all(b"\n").map_err(|e| {
                        CliError::Io(format!("failed writing stdout: {}", e.kind()))
                    })?;
                }
                for link_cert in &cert.chain {
                    stdout.write_all(&link_cert.0).map_err(|e| {
                        CliError::Io(format!("failed writing stdout: {}", e.kind()))
                    })?;
                    if !link_cert.0.ends_with(b"\n") {
                        stdout.write_all(b"\n").map_err(|e| {
                            CliError::Io(format!("failed writing stdout: {}", e.kind()))
                        })?;
                    }
                }
                stdout
                    .flush()
                    .map_err(|e| CliError::Io(format!("failed flushing stdout: {}", e.kind())))
            } else {
                write_raw_stdout(&cert.leaf.0)
            }
        }
        Some(("link-key", args)) => handle_cert_link_key(&target, root, args, json).await,
        _ => Err(CliError::InvalidArgs("unknown cert subcommand".to_owned())),
    }
}

async fn handle_cert_import(
    target: &TargetClient,
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let path = required_str(args, "path")?;
    let file = args
        .get_one::<PathBuf>("file")
        .ok_or_else(|| CliError::InvalidArgs("--file is required".to_owned()))?;
    let encoding_opt = args
        .get_one::<String>("encoding")
        .map(|raw| parse_cert_encoding(raw))
        .transpose()?;
    let cert_payload = load_certificate_payload(file, encoding_opt)?;
    let cert_meta = CertMetaInputDto {
        encoding: Some(cert_payload.encoding),
        fingerprint: None,
        subject: required_str(args, "subject")?.to_owned(),
        issuer: required_str(args, "issuer")?.to_owned(),
        serial: required_str(args, "serial")?.to_owned(),
        not_before: required_str(args, "not-before")?.to_owned(),
        not_after: required_str(args, "not-after")?.to_owned(),
    };
    let title = args.get_one::<String>("title").cloned();
    let summary = upsert_secret(
        target,
        root,
        VaultSecretKind::Certificate,
        path,
        title,
        VaultPayloadDto::Certificate(cert_payload),
        None,
        Some(cert_meta),
    )
    .await?;
    emit_secret_summary(json, &summary)
}

async fn handle_cert_link_key(
    target: &TargetClient,
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let cert_ref = required_str(args, "cert-id")?;
    let key_ref = required_str(args, "key-id")?;
    let link = match target {
        TargetClient::Local(local) => {
            let vault = resolve_local_vault(root, local).await?;
            let cert =
                resolve_local_secret(local, vault.id, VaultSecretKind::Certificate, cert_ref)
                    .await?;
            let key = resolve_local_secret(local, vault.id, VaultSecretKind::Key, key_ref).await?;
            let l = local
                .create_link(
                    vault.id,
                    SecretLinkKind::CertKey,
                    cert.secret.id,
                    VaultSecretKind::Certificate,
                    key.secret.id,
                    VaultSecretKind::Key,
                )
                .await?;
            SecretLinkDto {
                link_kind: l.link_kind,
                source_id: l.source_id,
                source_kind: l.source_kind,
                target_id: l.target_id,
                target_kind: l.target_kind,
                created_at: format_rfc3339_micros(l.created_at)?,
            }
        }
        TargetClient::Remote(remote) => {
            let vault_arg = root.get_one::<String>("vault").map(String::as_str);
            let vault = resolve_remote_vault(remote, vault_arg).await?;
            let cert = remote
                .get_by_name_or_id(&vault.slug, VaultSecretKind::Certificate, cert_ref)
                .await?;
            let key = remote
                .get_by_name_or_id(&vault.slug, VaultSecretKind::Key, key_ref)
                .await?;
            remote
                .create_link(
                    vault.id,
                    &CreateSecretLinkRequestDto {
                        link_kind: SecretLinkKind::CertKey,
                        source_id: cert.secret.id,
                        source_kind: VaultSecretKind::Certificate,
                        target_id: key.secret.id,
                        target_kind: VaultSecretKind::Key,
                    },
                )
                .await?
        }
    };
    emit(json, &link, |l| {
        println!("Linked cert {} -> key {}", l.source_id, l.target_id);
    })
}

/// Handle `vaelguard key <subcommand>`.
pub async fn handle_key(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
    match sub.subcommand() {
        Some(("list", args)) => handle_list(&target, root, VaultSecretKind::Key, args, json).await,
        Some(("get", args)) => handle_get(&target, root, VaultSecretKind::Key, args, json).await,
        Some(("import", args)) => handle_key_import(&target, root, args, json).await,
        Some(("reveal", args)) => handle_key_reveal(&target, root, args, json).await,
        Some(("revoke", args)) => handle_key_revoke(&target, root, args, json).await,
        _ => Err(CliError::InvalidArgs("unknown key subcommand".to_owned())),
    }
}

async fn handle_key_import(
    target: &TargetClient,
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let path = required_str(args, "path")?;
    let file = args
        .get_one::<PathBuf>("file")
        .ok_or_else(|| CliError::InvalidArgs("--file is required".to_owned()))?;
    let usage = parse_key_usage(required_str(args, "usage")?)?;
    let algorithm = required_str(args, "algorithm")?;
    let visibility = parse_key_visibility(required_str(args, "visibility")?)?;
    let public_file = args.get_one::<PathBuf>("public-file").map(PathBuf::as_path);
    let comment = args.get_one::<String>("comment").map(String::as_str);
    let title = args.get_one::<String>("title").cloned();

    let fips_active =
        root.get_flag("fips") || matches!(target, TargetClient::Local(l) if l.is_fips_mode());
    if fips_active {
        if usage == KeyUsage::Age {
            return Err(CliError::Client(ClientError::FipsDisallowed(
                "age keys are disallowed in FIPS mode",
            )));
        }
        let alg_lower = algorithm.to_ascii_lowercase();
        if alg_lower.contains("ed25519") || alg_lower.contains("x25519") || alg_lower == "age" {
            return Err(CliError::Client(ClientError::FipsDisallowed(
                "Ed25519/X25519/age keys are disallowed in FIPS mode",
            )));
        }
    }

    let key_payload = load_key_payload(file, public_file, usage, visibility, algorithm, comment)?;
    if fips_active
        && matches!(
            key_payload.body,
            vaelguard_core::api::KeyFormatDto::SshParsed {
                alg: vaelguard_core::api::SshKeyAlgDto::Ed25519,
                ..
            }
        )
    {
        return Err(CliError::Client(ClientError::FipsDisallowed(
            "Ed25519 SSH keys are disallowed in FIPS mode",
        )));
    }
    let summary = upsert_secret(
        target,
        root,
        VaultSecretKind::Key,
        path,
        title,
        VaultPayloadDto::Key(key_payload),
        None,
        None,
    )
    .await?;
    emit_secret_summary(json, &summary)
}

async fn handle_key_reveal(
    target: &TargetClient,
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let name_or_id = required_str(args, "name-or-id")?;
    let version = args.get_one::<String>("version").map(String::as_str);
    let payload = reveal_payload(target, root, VaultSecretKind::Key, name_or_id, version).await?;
    let VaultPayloadDto::Key(key) = payload else {
        return Err(CliError::Client(ClientError::Decode));
    };
    if json {
        emit(true, &key, |_| {})
    } else {
        match key.body {
            vaelguard_core::api::KeyFormatDto::GenericRaw { bytes } => {
                write_raw_stdout(bytes.as_secret().expose())
            }
            other @ (vaelguard_core::api::KeyFormatDto::SshParsed { .. }
            | vaelguard_core::api::KeyFormatDto::Unified { .. }) => {
                let wrap = vaelguard_core::api::KeyPayloadDto {
                    key_usage: key.key_usage,
                    visibility: key.visibility,
                    algorithm: key.algorithm,
                    body: other,
                };
                emit(true, &wrap, |_| {})
            }
        }
    }
}

async fn handle_key_revoke(
    target: &TargetClient,
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let name_or_id = required_str(args, "name-or-id")?;
    let expected = args.get_one::<u64>("expected-row-version").copied();
    let (secret_id, sync_seq) = match target {
        TargetClient::Local(local) => {
            let vault = resolve_local_vault(root, local).await?;
            let detail =
                resolve_local_secret(local, vault.id, VaultSecretKind::Key, name_or_id).await?;
            let row_ver = match expected {
                Some(v) => v,
                None => {
                    detail
                        .key_meta
                        .ok_or(CliError::Client(ClientError::NotFound))?
                        .row_version
                }
            };
            let seq = local
                .revoke_key_secret(vault.id, detail.secret.id, row_ver)
                .await?;
            (detail.secret.id, seq)
        }
        TargetClient::Remote(remote) => {
            let vault_ref = resolve_remote_vault_ref(root, remote).await?;
            let detail = remote
                .get_by_name_or_id(&vault_ref, VaultSecretKind::Key, name_or_id)
                .await?;
            let SyncSeqResponseDto { sync_seq } = remote
                .revoke_key_by_name_or_id(&vault_ref, name_or_id, expected)
                .await?;
            (detail.secret.id, sync_seq)
        }
    };
    emit(
        json,
        &RevokeKeyOut {
            secret_id,
            revoked: true,
            sync_seq,
        },
        |out| println!("Revoked key {} (sync_seq={})", out.secret_id, out.sync_seq),
    )
}

/// Handle `vaelguard login <subcommand>`.
pub async fn handle_login(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    match sub.subcommand() {
        Some(("list", args)) => {
            let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
            handle_list(&target, root, VaultSecretKind::Login, args, json).await
        }
        Some(("get", args)) => {
            let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
            handle_get(&target, root, VaultSecretKind::Login, args, json).await
        }
        Some(("set", args)) => {
            let (unlock_pw_override, secret_pw_source) = split_login_set_passwords(root)?;
            let target = open_target(root, &unlock_pw_override).await?;

            let path = required_str(args, "path")?;
            let username = required_str(args, "username")?;
            let title = args.get_one::<String>("title").cloned();
            let urls: Vec<WireSecretText> = args
                .get_many::<String>("url")
                .map_or_default(|iter| iter.map(|u| WireSecretText::from_str_slice(u)).collect());
            let notes = args.get_one::<String>("notes").map_or("", String::as_str);

            let secret_password = match secret_pw_source {
                PasswordSource::Env(var) => read_env_secret_text(&var)?,
                PasswordSource::Stdin => read_stdin_text(true, MAX_PASSWORD_STDIN_BYTES)?,
            };

            let login_payload = LoginPayloadDto {
                username: WireSecretText::from_str_slice(username),
                password: WireSecretText::new(secret_password),
                totp: None,
                hotp: None,
                urls,
                recovery_codes: Vec::new(),
                custom_fields: Vec::new(),
                notes: WireSecretText::from_str_slice(notes),
            };
            let summary = upsert_secret(
                &target,
                root,
                VaultSecretKind::Login,
                path,
                title,
                VaultPayloadDto::Login(login_payload),
                None,
                None,
            )
            .await?;
            emit_secret_summary(json, &summary)
        }
        Some(("reveal", args)) => {
            let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
            let name_or_id = required_str(args, "name-or-id")?;
            let version = args.get_one::<String>("version").map(String::as_str);
            let payload =
                reveal_payload(&target, root, VaultSecretKind::Login, name_or_id, version).await?;
            let VaultPayloadDto::Login(login) = payload else {
                return Err(CliError::Client(ClientError::Decode));
            };
            emit(json, &login, |l| {
                println!("username: {}", l.username.as_secret().as_str());
                println!("password: {}", l.password.as_secret().as_str());
                for u in &l.urls {
                    println!("url: {}", u.as_secret().as_str());
                }
                if !l.notes.as_secret().is_empty() {
                    println!("notes: {}", l.notes.as_secret().as_str());
                }
            })
        }
        _ => Err(CliError::InvalidArgs("unknown login subcommand".to_owned())),
    }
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

/// Handle `vaelguard note <subcommand>`.
pub async fn handle_note(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
    match sub.subcommand() {
        Some(("list", args)) => handle_list(&target, root, VaultSecretKind::Note, args, json).await,
        Some(("get", args)) => handle_get(&target, root, VaultSecretKind::Note, args, json).await,
        Some(("set", args)) => {
            let path = required_str(args, "path")?;
            let title = args.get_one::<String>("title").cloned();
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
            let tags: Vec<WireSecretText> = args
                .get_many::<String>("tag")
                .map_or_default(|iter| iter.map(|t| WireSecretText::from_str_slice(t)).collect());
            let summary = upsert_secret(
                &target,
                root,
                VaultSecretKind::Note,
                path,
                title,
                VaultPayloadDto::Note(NotePayloadDto {
                    body: WireSecretText::new(body_text),
                    tags,
                    custom_fields: Vec::new(),
                }),
                None,
                None,
            )
            .await?;
            emit_secret_summary(json, &summary)
        }
        Some(("reveal", args)) => {
            let name_or_id = required_str(args, "name-or-id")?;
            let version = args.get_one::<String>("version").map(String::as_str);
            let payload =
                reveal_payload(&target, root, VaultSecretKind::Note, name_or_id, version).await?;
            let VaultPayloadDto::Note(note) = payload else {
                return Err(CliError::Client(ClientError::Decode));
            };
            if json {
                emit(true, &note, |_| {})
            } else {
                write_raw_stdout(note.body.as_secret().as_bytes())
            }
        }
        _ => Err(CliError::InvalidArgs("unknown note subcommand".to_owned())),
    }
}

/// Handle `vaelguard resolve <vg://vault/kind/path[#field]>`.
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

async fn handle_list(
    target: &TargetClient,
    root: &ArgMatches,
    kind: VaultSecretKind,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let include_deleted = args.get_flag("include-deleted");
    let query = args.get_one::<String>("query").map(String::as_str);
    let secrets = match target {
        TargetClient::Local(local) => {
            let vault = resolve_local_vault(root, local).await?;
            local
                .list_secrets(vault.id, Some(kind), include_deleted, query)
                .await?
        }
        TargetClient::Remote(remote) => {
            let vault_ref = resolve_remote_vault_ref(root, remote).await?;
            remote
                .list_by_kind(&vault_ref, kind, include_deleted, query)
                .await?
        }
    };
    emit(json, &secrets, |list| {
        for secret in list {
            println!(
                "{}\t{}\t{}\tv{}\trow={}",
                secret.id,
                secret.path,
                secret.title.as_deref().unwrap_or(""),
                secret.current_version_num,
                secret.row_version
            );
        }
    })
}

async fn handle_get(
    target: &TargetClient,
    root: &ArgMatches,
    kind: VaultSecretKind,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let name_or_id = required_str(args, "name-or-id")?;
    let detail = match target {
        TargetClient::Local(local) => {
            let vault = resolve_local_vault(root, local).await?;
            resolve_local_secret(local, vault.id, kind, name_or_id).await?
        }
        TargetClient::Remote(remote) => {
            let vault_ref = resolve_remote_vault_ref(root, remote).await?;
            remote
                .get_by_name_or_id(&vault_ref, kind, name_or_id)
                .await?
        }
    };
    emit(json, &detail, |d| {
        println!(
            "id={} kind={} path={} version={} row_version={}",
            d.secret.id,
            d.secret.secret_kind.as_str(),
            d.secret.path,
            d.secret.current_version_num,
            d.secret.row_version
        );
        if let Some(ref km) = d.key_meta {
            println!(
                "key: usage={} visibility={} alg={} fp={} revoked={}",
                km.key_usage.as_str(),
                km.visibility.as_str(),
                km.algorithm,
                km.fingerprint,
                km.revoked_at.as_deref().unwrap_or("no")
            );
        }
        if let Some(ref cm) = d.cert_meta {
            println!(
                "cert: encoding={} subject={} issuer={} serial={} fp={}",
                cm.encoding.as_str(),
                cm.subject,
                cm.issuer,
                cm.serial,
                cm.fingerprint
            );
        }
    })
}

#[allow(clippy::too_many_arguments)]
async fn upsert_secret(
    target: &TargetClient,
    root: &ArgMatches,
    kind: VaultSecretKind,
    path: &str,
    title: Option<String>,
    payload: VaultPayloadDto,
    key_meta: Option<KeyMetaInputDto>,
    cert_meta: Option<CertMetaInputDto>,
) -> Result<SecretSummaryDto, CliError> {
    match target {
        TargetClient::Local(local) => {
            upsert_local_secret(local, root, kind, path, title, payload, key_meta, cert_meta).await
        }
        TargetClient::Remote(remote) => {
            upsert_remote_secret(
                remote, root, kind, path, title, payload, key_meta, cert_meta,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn upsert_local_secret(
    local: &LocalVaultClient,
    root: &ArgMatches,
    kind: VaultSecretKind,
    path: &str,
    title: Option<String>,
    payload: VaultPayloadDto,
    key_meta: Option<KeyMetaInputDto>,
    cert_meta: Option<CertMetaInputDto>,
) -> Result<SecretSummaryDto, CliError> {
    let vault = resolve_local_vault(root, local).await?;
    let parsed_path = VaultPath::parse(path)?;
    match local
        .store()
        .get_secret_by_path(local.tenant_id(), vault.id, kind, &parsed_path)
        .await
    {
        Ok(existing) => {
            let detail = local.get_secret(vault.id, existing.id).await?;
            let merged_title = title.or(detail.secret.title);
            Ok(local
                .update_secret(
                    vault.id,
                    existing.id,
                    UpdateSecretRequestDto {
                        expected_row_version: existing.row_version,
                        version_id: None,
                        path: path.to_owned(),
                        folder_id: existing.folder_id,
                        title: merged_title,
                        tags: detail.secret.tags,
                        summary: detail.secret.summary,
                        payload: Some(payload),
                        inner_ciphertext: None,
                        inner_metadata_cipher: None,
                        dek_id: None,
                        dek_epoch: None,
                        key_meta,
                        cert_meta,
                        login_index: Vec::new(),
                    },
                )
                .await?)
        }
        Err(StoreError::NotFound) => Ok(local
            .create_secret(
                vault.id,
                CreateSecretRequestDto {
                    id: None,
                    version_id: None,
                    secret_kind: kind,
                    path: path.to_owned(),
                    folder_id: None,
                    title,
                    tags: Vec::new(),
                    summary: None,
                    disabled: false,
                    expires_at: None,
                    payload: Some(payload),
                    inner_ciphertext: None,
                    inner_metadata_cipher: None,
                    dek_id: None,
                    dek_epoch: None,
                    key_meta,
                    cert_meta,
                    login_index: Vec::new(),
                },
            )
            .await?),
        Err(e) => Err(e.into()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn upsert_remote_secret(
    remote: &RemoteClient,
    root: &ArgMatches,
    kind: VaultSecretKind,
    path: &str,
    title: Option<String>,
    payload: VaultPayloadDto,
    key_meta: Option<KeyMetaInputDto>,
    cert_meta: Option<CertMetaInputDto>,
) -> Result<SecretSummaryDto, CliError> {
    let vault_ref = resolve_remote_vault_ref(root, remote).await?;
    match remote.get_by_name_or_id(&vault_ref, kind, path).await {
        Ok(detail) => {
            let merged_title = title.or(detail.secret.title);
            Ok(remote
                .update_by_name_or_id(
                    &vault_ref,
                    kind,
                    path,
                    &UpdateSecretRequestDto {
                        expected_row_version: detail.secret.row_version,
                        version_id: None,
                        path: path.to_owned(),
                        folder_id: detail.secret.folder_id,
                        title: merged_title,
                        tags: detail.secret.tags,
                        summary: detail.secret.summary,
                        payload: Some(payload),
                        inner_ciphertext: None,
                        inner_metadata_cipher: None,
                        dek_id: None,
                        dek_epoch: None,
                        key_meta,
                        cert_meta,
                        login_index: Vec::new(),
                    },
                )
                .await?)
        }
        Err(ClientError::NotFound) => Ok(remote
            .create_by_kind(
                &vault_ref,
                kind,
                &CreateSecretRequestDto {
                    id: None,
                    version_id: None,
                    secret_kind: kind,
                    path: path.to_owned(),
                    folder_id: None,
                    title,
                    tags: Vec::new(),
                    summary: None,
                    disabled: false,
                    expires_at: None,
                    payload: Some(payload),
                    inner_ciphertext: None,
                    inner_metadata_cipher: None,
                    dek_id: None,
                    dek_epoch: None,
                    key_meta,
                    cert_meta,
                    login_index: Vec::new(),
                },
            )
            .await?),
        Err(e) => Err(e.into()),
    }
}

async fn reveal_payload(
    target: &TargetClient,
    root: &ArgMatches,
    kind: VaultSecretKind,
    name_or_id: &str,
    version: Option<&str>,
) -> Result<VaultPayloadDto, CliError> {
    match target {
        TargetClient::Local(local) => {
            let vault = resolve_local_vault(root, local).await?;
            let detail = resolve_local_secret(local, vault.id, kind, name_or_id).await?;
            let ver_num = parse_local_version(local, vault.id, detail.secret.id, version).await?;
            Ok(local
                .reveal_secret(vault.id, detail.secret.id, ver_num)
                .await?)
        }
        TargetClient::Remote(remote) => {
            let vault_ref = resolve_remote_vault_ref(root, remote).await?;
            let resp = match version {
                Some(ver) => {
                    remote
                        .reveal_version(&vault_ref, kind, name_or_id, ver)
                        .await?
                }
                None => {
                    remote
                        .reveal_by_name_or_id(&vault_ref, kind, name_or_id, None)
                        .await?
                }
            };
            match resp {
                RevealSecretResponseDto::ServerSealed { payload, .. } => Ok(payload),
                RevealSecretResponseDto::ClientE2eeDouble { .. } => Err(CliError::InvalidArgs(
                    "client_e2ee_double secrets require client vault DEK".to_owned(),
                )),
            }
        }
    }
}

async fn parse_local_version(
    local: &LocalVaultClient,
    vault_id: Id,
    secret_id: Id,
    version: Option<&str>,
) -> Result<Option<u64>, CliError> {
    let Some(raw) = version else {
        return Ok(None);
    };
    if raw.eq_ignore_ascii_case("latest") {
        return Ok(None);
    }
    if let Ok(num) = raw.parse::<u64>() {
        if num == 0 {
            return Err(CliError::InvalidArgs(
                "version number must be >= 1".to_owned(),
            ));
        }
        return Ok(Some(num));
    }
    if let Ok(ver_id) = Id::parse_str(raw) {
        let versions = local.list_secret_versions(vault_id, secret_id).await?;
        let found = versions
            .into_iter()
            .find(|v| v.id == ver_id)
            .ok_or(CliError::Client(ClientError::NotFound))?;
        return Ok(Some(found.version_num));
    }
    Err(CliError::InvalidArgs(format!(
        "invalid --version '{raw}'; expected integer, 'latest', or UUID"
    )))
}

fn emit_secret_summary(json: bool, summary: &SecretSummaryDto) -> Result<(), CliError> {
    emit(json, summary, |s| {
        println!(
            "Saved {} {} (path={}, v{}, row_version={})",
            s.secret_kind.as_str(),
            s.id,
            s.path,
            s.current_version_num,
            s.row_version
        );
    })
}

fn required_str<'a>(args: &'a ArgMatches, id: &str) -> Result<&'a str, CliError> {
    args.get_one::<String>(id)
        .map(String::as_str)
        .ok_or_else(|| CliError::InvalidArgs(format!("missing required argument '{id}'")))
}
