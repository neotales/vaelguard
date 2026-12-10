//! Local and remote KDBX transfer; credentials never enter argv or diagnostic text.
#![forbid(unsafe_code)]

use super::api::{Api, show, text};
use super::{SlotOverride, TargetMode, open_local, resolve_local_vault, resolve_target_mode};
use crate::factors::{
    MAX_PASSWORD_STDIN_BYTES, UnlockPasswordOverride, read_env_secret_text, read_stdin_text,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use clap::ArgMatches;
use reqwest::Method;
use serde::Serialize;
use serde_json::json;
use std::path::PathBuf;
use vaelguard::{
    error::CliError,
    fs_safe::{read_bounded_regular_file, write_new_file_0600},
};
use vaelguard_core::api::WireSecretText;
use vaelguard_core::{LoginBody, NoteBody, Payload, SecretBody, SecretBytes, Timestamp};
use vaelguard_import_kdbx::{self as keepass, KdbxBundle, KdbxCredentialsInput, KdbxEntry};
use zeroize::Zeroizing;

#[derive(Serialize)]
pub(super) struct Upload {
    bytes: WireSecretText,
    password: WireSecretText,
    keyfile: Option<WireSecretText>,
}

#[derive(Serialize)]
struct Import {
    vault_id: vaelguard_core::Id,
    #[serde(flatten)]
    upload: Upload,
}
#[derive(Serialize)]
struct Export {
    vault_id: vaelguard_core::Id,
    password: WireSecretText,
}

#[derive(Default)]
struct ExportBudget {
    bytes: usize,
    entries: usize,
}
impl ExportBudget {
    fn account(&mut self, payload: &Payload, path: &str, tags: &[String]) -> Result<(), CliError> {
        let encoded = vaelguard_core::PayloadCodec::encode(payload)?;
        let added = encoded
            .expose()
            .len()
            .saturating_add(path.len())
            .saturating_add(tags.iter().map(String::len).sum::<usize>());
        self.bytes = self.bytes.saturating_add(added);
        self.entries += 1;
        if self.bytes > 32 * 1024 * 1024 || self.entries > 10_000 {
            return Err(CliError::InvalidArgs("KDBX export exceeds the CLI budget (32 MiB or 10000 entries); split the vault first".into()));
        }
        Ok(())
    }
}

fn credentials(root: &ArgMatches) -> Result<KdbxCredentialsInput, CliError> {
    let envs: Vec<_> = root
        .get_many::<String>("password-env")
        .map_or_else(Vec::new, Iterator::collect);
    let stdin = root.get_count("password-stdin");
    if envs.len() + usize::from(stdin > 0) != 1 || stdin > 1 {
        return Err(CliError::InvalidArgs(
            "specify exactly one --password-env or --password-stdin for KDBX".into(),
        ));
    }
    let password = if let Some(name) = envs.first() {
        read_env_secret_text(name)?
    } else {
        read_stdin_text(true, MAX_PASSWORD_STDIN_BYTES)?
    };
    let files: Vec<_> = root
        .get_many::<PathBuf>("keyfile")
        .map_or_else(Vec::new, Iterator::collect);
    if files.len() > 1 {
        return Err(CliError::InvalidArgs(
            "KDBX accepts at most one --keyfile".into(),
        ));
    }
    let keyfile = files
        .first()
        .map(|p| read_bounded_regular_file(p, 1024 * 1024, "KDBX keyfile"))
        .transpose()?;
    Ok(KdbxCredentialsInput::new(
        Some(Zeroizing::new(password.as_bytes().to_vec())),
        keyfile,
    ))
}

fn encoded(bytes: &[u8]) -> WireSecretText {
    let mut text = Zeroizing::new(String::new());
    STANDARD.encode_string(bytes, &mut text);
    WireSecretText::from_str_slice(&text)
}
fn read_source(args: &ArgMatches) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let file = args
        .get_one::<PathBuf>("file")
        .ok_or_else(|| CliError::InvalidArgs("--file is required".into()))?;
    read_bounded_regular_file(
        file,
        usize::try_from(keepass::MAX_KDBX_INPUT_BYTES).map_err(|_| transfer_error())?,
        "KDBX input",
    )
}
fn upload_from(bytes: &[u8], creds: &KdbxCredentialsInput) -> Result<Upload, CliError> {
    let password =
        std::str::from_utf8(creds.password().unwrap_or_default()).map_err(|_| transfer_error())?;
    Ok(Upload {
        bytes: encoded(bytes),
        password: WireSecretText::from_str_slice(password),
        keyfile: creds.keyfile().map(encoded),
    })
}
pub(super) fn upload(root: &ArgMatches, args: &ArgMatches) -> Result<Upload, CliError> {
    upload_from(&read_source(args)?, &credentials(root)?)
}
fn transfer_error() -> CliError {
    CliError::InvalidArgs(
        "KDBX transfer failed: invalid credentials, limits, or unsupported entry shape".into(),
    )
}

/// Transfer a KDBX document into or out of the selected vault.
#[allow(clippy::too_many_lines)]
pub async fn handle(
    root: &ArgMatches,
    sub: &ArgMatches,
    json_output: bool,
) -> Result<(), CliError> {
    if root.get_flag("fips") {
        return Err(CliError::InvalidArgs(
            "KDBX Argon2id transfer is disallowed under --fips".into(),
        ));
    }
    let (command, args) = sub
        .subcommand()
        .ok_or_else(|| CliError::InvalidArgs("KDBX command required".into()))?;
    let creds = credentials(root)?;
    if resolve_target_mode(root)? == TargetMode::Remote {
        let api = Api::new(root, true)?;
        let vaults: vaelguard_core::api::ListVaultsResponseDto = api.get(&["vaults"], &[]).await?;
        let vault = if let Some(wanted) = text(root, "vault") {
            vaults
                .vaults
                .into_iter()
                .find(|v| v.slug == wanted || v.id.to_string() == wanted)
        } else if vaults.vaults.len() == 1 {
            vaults.vaults.into_iter().next()
        } else {
            None
        }
        .ok_or_else(|| CliError::InvalidArgs("select an accessible vault with --vault".into()))?;
        if command == "import" {
            let source = read_source(args)?;
            let bundle = keepass::import_bytes(&source, &creds, &keepass::server_limits())
                .map_err(|_| transfer_error())?;
            for meta in bundle.list() {
                let entry = bundle.get(&meta.path).map_err(|_| transfer_error())?;
                if !entry.username.is_empty() && entry.username.trim().is_empty() {
                    return Err(CliError::InvalidArgs(
                        "remote import cannot preserve a whitespace-only username".into(),
                    ));
                }
            }
            let result = api
                .json(
                    Method::POST,
                    &["kdbx", "import"],
                    &[],
                    Some(&Import {
                        vault_id: vault.id,
                        upload: upload_from(&source, &creds)?,
                    }),
                )
                .await?;
            return show(json_output, &result);
        }
        if creds.keyfile().is_some() {
            return Err(CliError::InvalidArgs(
                "remote KDBX export does not support --keyfile; use local export".into(),
            ));
        }
        let password = std::str::from_utf8(creds.password().unwrap_or_default())
            .map_err(|_| transfer_error())?;
        // The current server converter has a path-only namespace and supports
        // fewer shapes than native storage. Verify its output against the
        // permitted source material before publishing a successful export.
        eprintln!(
            "KDBX exports supported payloads only. The server exposes no attachment inventory; this is not a full vault backup."
        );
        let expected = remote_snapshot(&api, vault.id).await?;
        let bytes = api
            .bytes(
                Method::POST,
                &["kdbx", "export"],
                &[],
                Some(&Export {
                    vault_id: vault.id,
                    password: WireSecretText::from_str_slice(password),
                }),
            )
            .await?;
        let actual = keepass::import_bytes(&bytes, &creds, &keepass::server_limits())
            .map_err(|_| transfer_error())?;
        verify_export(&expected, &actual)?;
        let out = args
            .get_one::<PathBuf>("out")
            .ok_or_else(|| CliError::InvalidArgs("--out required".into()))?;
        write_new_file_0600(out, &bytes)?;
        return show(
            json_output,
            &json!({"out":out,"exported":true,"scope":"supported_payloads","attachment_inventory":"unavailable"}),
        );
    }
    // Do not accidentally use the KDBX keyfile/password to unlock the local database.
    let mut unlock = root.clone();
    unlock.remove_many::<String>("password-env");
    unlock.remove_one::<u8>("password-stdin");
    unlock.remove_many::<PathBuf>("keyfile");
    let local = open_local(
        &unlock,
        None,
        SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    if local.is_fips_mode() {
        return Err(CliError::InvalidArgs(
            "KDBX Argon2id transfer is disallowed for a FIPS vault".into(),
        ));
    }
    let vault = resolve_local_vault(root, &local).await?;
    if command == "import" {
        let file = args
            .get_one::<PathBuf>("file")
            .ok_or_else(|| CliError::InvalidArgs("--file required".into()))?;
        let bytes = read_bounded_regular_file(
            file,
            usize::try_from(keepass::MAX_KDBX_INPUT_BYTES).map_err(|_| transfer_error())?,
            "KDBX input",
        )?;
        let bundle = keepass::import_bytes(&bytes, &creds, &keepass::server_limits())
            .map_err(|_| transfer_error())?;
        // Preflight every entry before mutating the destination.
        let mut entries = Vec::new();
        for meta in bundle.list() {
            vaelguard_core::VaultPath::parse(&meta.path)?;
            let entry = bundle.get(&meta.path).map_err(|_| transfer_error())?;
            entries.push((meta.path, entry, from_entry(entry)?));
        }
        let count = entries.len();
        for (path, entry, payload) in entries {
            let expiry = entry
                .expires_unix
                .map(Timestamp::from_unix_timestamp)
                .transpose()
                .map_err(|_| transfer_error())?;
            let created = local
                .create_secret_payload(
                    vault.id,
                    None,
                    &path,
                    Some(&entry.title),
                    entry.tags.clone(),
                    None,
                    None,
                    false,
                    expiry,
                    payload,
                    None,
                    None,
                )
                .await?;
            if !entry.tags.is_empty() {
                let tags: Vec<_> = entry
                    .tags
                    .iter()
                    .map(|tag| {
                        tag.split_once('=')
                            .map_or((tag.as_str(), None), |(key, value)| (key, Some(value)))
                    })
                    .collect();
                local.set_secret_tags(vault.id, created.id, &tags).await?;
            }
        }
        show(json_output, &json!({"imported":count}))
    } else {
        let mut bundle = KdbxBundle::new("Vaelguard export");
        let mut budget = ExportBudget::default();
        for summary in local.list_secrets(vault.id, None, false, None).await? {
            if summary.disabled
                || summary
                    .expires_at
                    .as_deref()
                    .map(vaelguard_core::parse_rfc3339_micros)
                    .transpose()?
                    .is_some_and(|t| t <= Timestamp::now_utc())
            {
                continue;
            }
            // Refuse unsupported attachment/link shapes rather than silently dropping material.
            if !local
                .list_secret_attachments(vault.id, summary.id)
                .await?
                .is_empty()
                || !local
                    .list_links(vault.id, Some(summary.id))
                    .await?
                    .is_empty()
            {
                return Err(transfer_error());
            }
            let payload = local
                .reveal_secret_payload(vault.id, summary.id, None)
                .await?;
            let mut tags = summary.tags;
            for tag in local.list_secret_tags(vault.id, summary.id).await? {
                let tag = tag.tag_value.map_or_else(
                    || tag.tag_key.clone(),
                    |value| format!("{}={value}", tag.tag_key),
                );
                if !tags.contains(&tag) {
                    tags.push(tag);
                }
            }
            budget.account(&payload, &summary.path, &tags)?;
            let mut entry = to_entry(&summary.path, payload)?;
            entry.id = *summary.id.as_bytes();
            entry.tags = tags;
            entry.expires_unix = summary
                .expires_at
                .as_deref()
                .map(vaelguard_core::parse_rfc3339_micros)
                .transpose()?
                .map(Timestamp::unix_timestamp);
            insert_unique(&mut bundle, &summary.path, entry)?;
        }
        let bytes =
            Zeroizing::new(keepass::export_bytes(&bundle, &creds).map_err(|_| transfer_error())?);
        let out = args
            .get_one::<PathBuf>("out")
            .ok_or_else(|| CliError::InvalidArgs("--out required".into()))?;
        write_new_file_0600(out, &bytes)?;
        show(json_output, &json!({"out":out,"exported":true}))
    }
}

fn insert_unique(bundle: &mut KdbxBundle, path: &str, entry: KdbxEntry) -> Result<(), CliError> {
    if bundle.get(path).is_ok() {
        return Err(CliError::InvalidArgs("KDBX cannot represent same-path entries of different kinds; rename one before exporting".into()));
    }
    bundle.upsert(path, entry).map_err(|_| transfer_error())
}

async fn remote_snapshot(api: &Api, vault: vaelguard_core::Id) -> Result<KdbxBundle, CliError> {
    let mut expected = KdbxBundle::new("Export verification");
    let mut budget = ExportBudget::default();
    let vault = vault.to_string();
    let summaries: vaelguard_core::api::ListItemsResponseDto =
        api.get(&["vaults", &vault, "items"], &[]).await?;
    for summary in summaries.items {
        if summary.disabled
            || summary
                .expires_at
                .as_deref()
                .map(vaelguard_core::parse_rfc3339_micros)
                .transpose()?
                .is_some_and(|t| t <= Timestamp::now_utc())
        {
            continue;
        }
        let id = summary.id.to_string();
        let route = [
            "vaults",
            vault.as_str(),
            summary.secret_kind.uri_segment(),
            id.as_str(),
        ];
        let detail: vaelguard_core::api::SecretDetailDto = api.get(&route, &[]).await?;
        if !detail.links.is_empty() {
            return Err(transfer_error());
        }
        let response: vaelguard_core::api::RevealSecretResponseDto = api
            .json(
                Method::POST,
                &[route.as_slice(), &["reveal"]].concat(),
                &[],
                Some(&vaelguard_core::api::RevealSecretRequestDto { version_num: None }),
            )
            .await?;
        let vaelguard_core::api::RevealSecretResponseDto::ServerSealed { payload, .. } = response
        else {
            return Err(transfer_error());
        };
        let payload = payload.into_payload()?;
        budget.account(&payload, &summary.path, &summary.tags)?;
        let mut entry = to_entry(&summary.path, payload)?;
        entry.id = *summary.id.as_bytes();
        entry.tags = summary.tags;
        entry.expires_unix = summary
            .expires_at
            .as_deref()
            .map(vaelguard_core::parse_rfc3339_micros)
            .transpose()?
            .map(Timestamp::unix_timestamp);
        insert_unique(&mut expected, &summary.path, entry)?;
    }
    Ok(expected)
}

fn verify_export(expected: &KdbxBundle, actual: &KdbxBundle) -> Result<(), CliError> {
    let expected_rows = expected.list();
    if expected_rows.len() != actual.list().len() {
        return Err(transfer_error());
    }
    for meta in expected_rows {
        let source = expected.get(&meta.path).map_err(|_| transfer_error())?;
        let result = actual.get(&meta.path).map_err(|_| transfer_error())?;
        let same = source.id == result.id
            && source.username == result.username
            && source.url == result.url
            && source
                .password
                .as_ref()
                .map_or(&[][..], keepass::SecretBytes::expose)
                == result
                    .password
                    .as_ref()
                    .map_or(&[][..], keepass::SecretBytes::expose)
            && source
                .notes
                .as_ref()
                .map_or("", keepass::SecretText::as_str)
                == result
                    .notes
                    .as_ref()
                    .map_or("", keepass::SecretText::as_str)
            && source.tags == result.tags
            && source.expires_unix == result.expires_unix
            && source.custom_fields.len() == result.custom_fields.len()
            && source.custom_fields.iter().all(|s| {
                result
                    .custom_fields
                    .iter()
                    .any(|r| s.key == r.key && s.value.as_bytes() == r.value.as_bytes())
            })
            && source.attachments.is_empty()
            && result.attachments.is_empty()
            && source.otp.is_none()
            && result.otp.is_none();
        if !same {
            return Err(CliError::InvalidArgs(
                "remote KDBX export was not lossless or changed concurrently; no file was written"
                    .into(),
            ));
        }
    }
    Ok(())
}

fn from_entry(e: &KdbxEntry) -> Result<Payload, CliError> {
    if e.otp.is_some() || !e.attachments.is_empty() {
        return Err(transfer_error());
    }
    let fields: Vec<_> = e
        .custom_fields
        .iter()
        .map(|f| vaelguard_core::CustomField {
            name: f.key.clone(),
            kind: vaelguard_core::CustomFieldKind::Hidden,
            value: SecretBytes::from_slice(f.value.as_bytes()),
        })
        .collect();
    let notes = SecretBytes::from_slice(e.notes.as_ref().map_or(&[], |n| n.as_str().as_bytes()));
    if !e.username.is_empty() {
        Ok(Payload::Login(LoginBody {
            username: SecretBytes::from_slice(e.username.as_bytes()),
            password: SecretBytes::from_slice(
                e.password
                    .as_ref()
                    .map_or(&[], keepass::SecretBytes::expose),
            ),
            totp: None,
            urls: if e.url.is_empty() {
                vec![]
            } else {
                vec![vaelguard_core::SecretText::new(&e.url)]
            },
            recovery_codes: vec![],
            custom_fields: fields,
            notes,
        }))
    } else if e.password.is_none() && e.url.is_empty() {
        Ok(Payload::Note(NoteBody {
            body: notes,
            tags: vec![],
            custom_fields: fields,
        }))
    } else {
        if fields.is_empty() && notes.is_empty() && e.url.is_empty() {
            return Ok(Payload::Secret(SecretBody::Opaque(
                SecretBytes::from_slice(
                    e.password
                        .as_ref()
                        .map_or(&[], keepass::SecretBytes::expose),
                ),
            )));
        }
        Ok(Payload::Extended {
            inner: Box::new(Payload::Secret(SecretBody::Opaque(
                SecretBytes::from_slice(
                    e.password
                        .as_ref()
                        .map_or(&[], keepass::SecretBytes::expose),
                ),
            ))),
            custom_fields: fields,
            hotp: None,
            urls: if e.url.is_empty() {
                vec![]
            } else {
                vec![vaelguard_core::SecretText::new(&e.url)]
            },
            notes,
        })
    }
}
fn custom(fields: Vec<vaelguard_core::CustomField>) -> Vec<keepass::KdbxCustomField> {
    fields
        .into_iter()
        .map(|f| keepass::KdbxCustomField {
            key: f.name,
            value: keepass::KdbxFieldValue::Bytes(keepass::SecretBytes::from_slice(
                f.value.expose(),
            )),
        })
        .collect()
}
fn to_entry(path: &str, payload: Payload) -> Result<KdbxEntry, CliError> {
    let mut e = KdbxEntry::new(path.rsplit('/').next().unwrap_or("entry"));
    match payload {
        Payload::Secret(SecretBody::Opaque(b)) => {
            e.password = Some(keepass::SecretBytes::from_slice(b.expose()));
        }
        Payload::Login(l) => {
            if l.totp.is_some() || l.urls.len() > 1 || !l.recovery_codes.is_empty() {
                return Err(transfer_error());
            }
            e.username =
                String::from_utf8(l.username.expose().to_vec()).map_err(|_| transfer_error())?;
            e.password = Some(keepass::SecretBytes::from_slice(l.password.expose()));
            e.notes = Some(keepass::SecretText::new(
                std::str::from_utf8(l.notes.expose()).map_err(|_| transfer_error())?,
            ));
            e.url = l
                .urls
                .first()
                .map_or_else(String::new, |u| u.as_str().into());
            e.custom_fields = custom(l.custom_fields);
        }
        Payload::Note(n) => {
            if !n.tags.is_empty() {
                return Err(transfer_error());
            }
            e.notes = Some(keepass::SecretText::new(
                std::str::from_utf8(n.body.expose()).map_err(|_| transfer_error())?,
            ));
            e.custom_fields = custom(n.custom_fields);
        }
        Payload::Extended {
            inner,
            custom_fields,
            hotp,
            urls,
            notes,
        } => {
            if hotp.is_some() || urls.len() > 1 {
                return Err(transfer_error());
            }
            e = to_entry(path, *inner)?;
            e.custom_fields.extend(custom(custom_fields));
            if !urls.is_empty() {
                if !e.url.is_empty() {
                    return Err(transfer_error());
                }
                e.url = urls[0].as_str().into();
            }
            if !notes.is_empty() {
                if e.notes.as_ref().is_some_and(|n| !n.is_empty()) {
                    return Err(transfer_error());
                }
                e.notes = Some(keepass::SecretText::new(
                    std::str::from_utf8(notes.expose()).map_err(|_| transfer_error())?,
                ));
            }
        }
        _ => return Err(transfer_error()),
    }
    Ok(e)
}
