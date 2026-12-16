//! Local and remote KDBX transfer; credentials never enter argv or diagnostic text.
#![forbid(unsafe_code)]

use super::api::{Api, show, text};
use super::{SlotOverride, TargetClient, TargetMode, open_local, open_target, resolve_target_mode};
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
use vaelguard_core::api::{
    CreateSecretDto, RevealSecretRequestDto, WireSecretBytes, WireSecretText,
};
use vaelguard_core::{SecretBytes, SecretKey, SecretText, Timestamp};
use vaelguard_import_kdbx::{self as keepass, KdbxBundle, KdbxCredentialsInput, KdbxEntry};
use zeroize::Zeroizing;

struct PendingImport {
    path: String,
    data: EntryData,
    tags: Vec<String>,
    expires_unix: Option<i64>,
}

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
    fn account(&mut self, value_len: usize, path: &str, tags: &[String]) -> Result<(), CliError> {
        let added = value_len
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

/// Normalized KDBX entry data extracted from a Mark 2 secret.
struct EntryData {
    password: SecretBytes,
    username: Option<String>,
    url: Option<String>,
    notes: Option<SecretText>,
    fields: Vec<(String, SecretText)>,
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
        eprintln!(
            "KDBX exports supported payloads only. The server exposes no attachment inventory; this is not a full vault backup."
        );
        let expected = remote_snapshot(root, vault.id).await?;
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
        let mut pending: Vec<PendingImport> = Vec::new();
        let manifest = local
            .get_template("login", 1)
            .await
            .map_err(|_| transfer_error())?;
        for meta in bundle.list() {
            let _ = SecretKey::parse(&meta.path)?;
            let entry = bundle.get(&meta.path).map_err(|_| transfer_error())?;
            let data = from_entry(entry)?;
            // Validate conformance of every custom field before mutating.
            for (name, value) in &data.fields {
                let hint = manifest
                    .field(name)
                    .map_or(vaelguard_core::FieldTypeHint::Text, |d| d.type_hint);
                let () = vaelguard_core::validate_field_value(hint, value.as_str(), false)
                    .map_err(|_| transfer_error())?;
            }
            pending.push(PendingImport {
                path: meta.path.clone(),
                data,
                tags: entry.tags.clone(),
                expires_unix: entry.expires_unix,
            });
        }
        let count = pending.len();
        for item in pending {
            let expiry = item
                .expires_unix
                .map(Timestamp::from_unix_timestamp)
                .transpose()
                .map_err(|_| transfer_error())?;
            let fields: Vec<vaelguard_core::api::SecretFieldDto> = item
                .data
                .fields
                .iter()
                .map(|(name, value)| {
                    let (type_hint, encrypted) = match manifest.field(name) {
                        Some(def) => (
                            def.type_hint,
                            def.storage == vaelguard_core::FieldStorage::Sealed,
                        ),
                        None => (vaelguard_core::FieldTypeHint::Text, true),
                    };
                    vaelguard_core::api::SecretFieldDto {
                        field_id: None,
                        name: name.clone(),
                        label: None,
                        type_hint,
                        encrypted,
                        sort_order: 0,
                        value: Some(WireSecretText::new(SecretText::new(value.as_str()))),
                        sealed_value: None,
                        seal_id: None,
                        key_id: None,
                        outer_key_id: None,
                    }
                })
                .collect();
            let tags: Vec<vaelguard_core::api::SecretTagDto> = item
                .tags
                .iter()
                .filter_map(|tag| vaelguard_core::api::SecretTagDto::parse_pair(tag).ok())
                .collect();
            let dto = CreateSecretDto {
                key: Some(item.path.clone()),
                create_missing_groups: true,
                secret_type: "login".to_owned(),
                template_revision: 1,
                url: item.data.url.clone(),
                username: item.data.username.clone(),
                value: Some(WireSecretBytes::new(SecretBytes::from_slice(
                    item.data.password.expose(),
                ))),
                notes: item.data.notes.clone().map(WireSecretText::new),
                expires_at: expiry
                    .map(vaelguard_core::format_rfc3339_micros)
                    .transpose()?,
                fields,
                tags,
                ..CreateSecretDto::default()
            };
            local.create_secret(dto).await?;
        }
        show(json_output, &json!({"imported":count}))
    } else {
        let mut bundle = KdbxBundle::new("Vaelguard export");
        let mut budget = ExportBudget::default();
        let groups = local.list_groups().await?;
        for row in local.list_secrets(false).await? {
            if row.disabled || row.expires_at.is_some_and(|t| t <= Timestamp::now_utc()) {
                continue;
            }
            if !local.list_secret_attachments(row.id).await?.is_empty() {
                return Err(transfer_error());
            }
            let revealed = local.reveal_secret(row.id).await?;
            let data = EntryData {
                password: SecretBytes::from_slice(revealed.value.expose()),
                username: row.username.clone(),
                url: row.url.clone(),
                notes: revealed.notes.clone(),
                fields: revealed
                    .fields
                    .into_iter()
                    .map(|f| (f.field_key, f.value))
                    .collect(),
            };
            let tags: Vec<String> = local
                .list_secret_tags(row.id)
                .await?
                .into_iter()
                .map(|t| format!("{}={}", t.tag_key, t.tag_value))
                .collect();
            let prefix = row
                .group_id
                .and_then(|gid| groups.iter().find(|g| g.id == gid))
                .map(|g| g.full_prefix.as_str().to_owned());
            let key = match &prefix {
                Some(p) => format!("{p}/{}", row.leaf_key.as_str()),
                None => row.leaf_key.as_str().to_owned(),
            };
            budget.account(data.password.len(), &key, &tags)?;
            let mut entry = to_entry(&key, &data);
            entry.id = *row.id.as_bytes();
            entry.tags = tags;
            entry.expires_unix = row.expires_at.map(Timestamp::unix_timestamp);
            insert_unique(&mut bundle, &key, entry)?;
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

async fn remote_snapshot(
    root: &ArgMatches,
    vault_id: vaelguard_core::Id,
) -> Result<KdbxBundle, CliError> {
    let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
    let TargetClient::Remote(remote) = &target else {
        return Err(transfer_error());
    };
    let mut expected = KdbxBundle::new("Export verification");
    let mut budget = ExportBudget::default();
    for summary in remote.list_secrets(vault_id, false).await? {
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
        if !remote
            .list_secret_attachments(vault_id, summary.id)
            .await?
            .is_empty()
        {
            return Err(transfer_error());
        }
        let revealed = remote
            .reveal_secret(
                vault_id,
                summary.id,
                &RevealSecretRequestDto { row_version: None },
            )
            .await?;
        let data = EntryData {
            password: SecretBytes::from_slice(revealed.value.as_secret().expose()),
            username: summary.username.clone(),
            url: summary.url.clone(),
            notes: revealed
                .notes
                .as_ref()
                .map(|n| SecretText::new(n.as_secret().as_str())),
            fields: revealed
                .fields
                .into_iter()
                .filter_map(|f| {
                    f.value
                        .map(|v| (f.name, SecretText::new(v.as_secret().as_str())))
                })
                .collect(),
        };
        let tags: Vec<String> = summary
            .tags
            .iter()
            .map(vaelguard_core::SecretTagDto::as_pair)
            .collect();
        budget.account(data.password.len(), &summary.key, &tags)?;
        let mut entry = to_entry(&summary.key, &data);
        entry.id = *summary.id.as_bytes();
        entry.tags = tags;
        entry.expires_unix = summary
            .expires_at
            .as_deref()
            .map(vaelguard_core::parse_rfc3339_micros)
            .transpose()?
            .map(Timestamp::unix_timestamp);
        insert_unique(&mut expected, &summary.key, entry)?;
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

fn from_entry(e: &KdbxEntry) -> Result<EntryData, CliError> {
    if e.otp.is_some() || !e.attachments.is_empty() {
        return Err(transfer_error());
    }
    let mut fields: Vec<(String, SecretText)> = Vec::with_capacity(e.custom_fields.len());
    for f in &e.custom_fields {
        let text = f.value.as_text().ok_or_else(transfer_error)?.to_owned();
        fields.push((f.key.clone(), SecretText::new(text)));
    }
    let notes = e.notes.as_ref().map(|n| SecretText::new(n.as_str()));
    let password = SecretBytes::from_slice(
        e.password
            .as_ref()
            .map_or(&[][..], keepass::SecretBytes::expose),
    );
    let url = if e.url.is_empty() {
        None
    } else {
        Some(e.url.clone())
    };
    if !e.username.is_empty() {
        if e.username.trim().is_empty() {
            return Err(transfer_error());
        }
        Ok(EntryData {
            password,
            username: Some(e.username.clone()),
            url,
            notes,
            fields,
        })
    } else if e.password.is_none() && url.is_none() {
        // Note-shaped entry: body becomes the primary value.
        let body = notes
            .as_ref()
            .map_or_else(Vec::new, |n| n.as_bytes().to_vec());
        Ok(EntryData {
            password: SecretBytes::from_slice(&body),
            username: None,
            url: None,
            notes: None,
            fields,
        })
    } else {
        Ok(EntryData {
            password,
            username: None,
            url,
            notes,
            fields,
        })
    }
}

fn to_entry(path: &str, data: &EntryData) -> KdbxEntry {
    let mut e = KdbxEntry::new(path.rsplit('/').next().unwrap_or("entry"));
    e.username = data.username.clone().unwrap_or_default();
    e.url = data.url.clone().unwrap_or_default();
    e.password = Some(keepass::SecretBytes::from_slice(data.password.expose()));
    if let Some(notes) = &data.notes {
        e.notes = Some(keepass::SecretText::new(notes.as_str()));
    }
    e.custom_fields = data
        .fields
        .iter()
        .map(|(k, v)| keepass::KdbxCustomField {
            key: k.clone(),
            value: keepass::KdbxFieldValue::Bytes(keepass::SecretBytes::from_slice(v.as_bytes())),
            protected: true,
        })
        .collect();
    e
}
