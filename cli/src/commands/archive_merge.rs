//! Encrypted `age` archive export/import (`export`/`import`) and `.vgdb` merge (`merge`).

use std::io::IsTerminal as _;
use std::path::PathBuf;

use clap::ArgMatches;
use serde::Serialize;
use vaelguard::error::CliError;
use vaelguard::fs_safe::{ensure_bounded_regular_file, read_bounded_regular_file};
use vaelguard_client::{
    AgeExportTarget, AgeImportIdentity, ClientError, LocalVaultClient, MAX_ARCHIVE_BYTES,
    MergeReport, MergeStrategy, decode_vga1_archive, decrypt_age_bytes, export_vault_age,
    merge_vga1_archive, merge_vgdb_with_options, validate_config_path,
};
use vaelguard_core::SecretText;
use vaelguard_seal::MAX_LOCAL_FACTORS;

use crate::commands::{SlotOverride, ensure_local_only, open_local, resolve_local_vault};
use crate::factors::{
    MAX_PASSWORD_STDIN_BYTES, OwnedFactor, UnlockPasswordOverride, prompt_secret_bytes,
    prompt_secret_text, read_env_hex_32, read_env_secret_bytes, read_env_secret_text,
    read_stdin_text,
};
use crate::output::emit;

const MAX_IDENTITY_FILE_BYTES: usize = 64 * 1024;
const MAX_AGE_ARCHIVE_READ_BYTES: usize = MAX_ARCHIVE_BYTES + 24 * 1024 * 1024;
const MAX_MERGE_VGDB_BYTES: u64 = (MAX_ARCHIVE_BYTES as u64) + 64 * 1024 * 1024;
const MAX_KEYFILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Serialize)]
struct ExportOut {
    vault_slug: String,
    out_path: String,
    armored: bool,
}

#[derive(Serialize)]
struct MergeConflictSummaryOut {
    secret_kind: String,
    path: String,
    conflict_path: String,
}

#[derive(Serialize)]
struct MergeReportOut {
    created: usize,
    updated: usize,
    skipped: usize,
    conflicts: Vec<MergeConflictSummaryOut>,
    folders_created: usize,
    icons_imported: usize,
    attachments_imported: usize,
    links_imported: usize,
}

impl From<MergeReport> for MergeReportOut {
    fn from(r: MergeReport) -> Self {
        Self {
            created: r.created,
            updated: r.updated,
            skipped: r.skipped,
            conflicts: r
                .conflicts
                .into_iter()
                .map(|c| MergeConflictSummaryOut {
                    secret_kind: c.secret_kind.as_str().to_owned(),
                    path: c.path,
                    conflict_path: c.conflict_path,
                })
                .collect(),
            folders_created: r.folders_created,
            icons_imported: r.icons_imported,
            attachments_imported: r.attachments_imported,
            links_imported: r.links_imported,
        }
    }
}

/// Handle `vaelguard export <out.age>`.
pub async fn handle_export(
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    ensure_local_only(root, "export")?;
    if root.get_flag("fips") {
        return Err(CliError::Client(ClientError::FipsDisallowed(
            "age archive export is disallowed in FIPS mode",
        )));
    }
    let out_path = args
        .get_one::<PathBuf>("out")
        .ok_or_else(|| CliError::InvalidArgs("output .age path is required".to_owned()))?;
    let armored = args.get_flag("armor");
    let recipients: Vec<String> = args
        .get_many::<String>("recipient")
        .map_or_else(Vec::new, |vs| vs.cloned().collect());
    let pass_env = args.get_one::<String>("passphrase-env");
    let pass_stdin = args.get_flag("passphrase-stdin");

    let mode_count = usize::from(!recipients.is_empty())
        + usize::from(pass_env.is_some())
        + usize::from(pass_stdin);
    if mode_count > 1 {
        return Err(CliError::InvalidArgs(
            "specify only one of --recipient, --passphrase-env, or --passphrase-stdin".to_owned(),
        ));
    }

    let target = if !recipients.is_empty() {
        let all_x25519 = recipients.iter().all(|r| r.trim().starts_with("age1"));
        let all_ssh = recipients.iter().all(|r| r.trim().starts_with("ssh-"));
        if all_x25519 {
            AgeExportTarget::X25519Recipients(recipients)
        } else if all_ssh {
            AgeExportTarget::SshRecipients(recipients)
        } else {
            return Err(CliError::InvalidArgs(
                "recipients must all be age1... X25519 keys or all ssh-... keys".to_owned(),
            ));
        }
    } else if let Some(var) = pass_env {
        AgeExportTarget::Passphrase(read_env_secret_text(var)?)
    } else if pass_stdin {
        AgeExportTarget::Passphrase(read_stdin_text(true, MAX_PASSWORD_STDIN_BYTES)?)
    } else if std::io::stdin().is_terminal() {
        let p1 = prompt_secret_text("Export age passphrase: ")?;
        let p2 = prompt_secret_text("Confirm export age passphrase: ")?;
        if p1 != p2 {
            return Err(CliError::InvalidArgs("passphrases do not match".to_owned()));
        }
        AgeExportTarget::Passphrase(p1)
    } else {
        return Err(CliError::InvalidArgs(
            "export target required: pass -r/--recipient, --passphrase-env, or --passphrase-stdin"
                .to_owned(),
        ));
    };

    let local = open_local(
        root,
        None,
        SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    let vault = resolve_local_vault(root, &local).await?;
    export_vault_age(&local, vault.id, out_path, &target, armored).await?;

    let out = ExportOut {
        vault_slug: vault.slug.as_str().to_owned(),
        out_path: out_path.display().to_string(),
        armored,
    };
    emit(json, &out, |v| {
        println!(
            "Exported vault '{}' -> {} (armored={})",
            v.vault_slug, v.out_path, v.armored
        );
    })
}

/// Handle `vaelguard import <in.age>`.
pub async fn handle_import(
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    ensure_local_only(root, "import")?;
    if root.get_flag("fips") {
        return Err(CliError::Client(ClientError::FipsDisallowed(
            "age archive import is disallowed in FIPS mode",
        )));
    }
    let in_path = args
        .get_one::<PathBuf>("in")
        .ok_or_else(|| CliError::InvalidArgs("input .age path is required".to_owned()))?;
    let strategy = parse_merge_strategy(
        args.get_one::<String>("strategy")
            .map_or("keep-both", String::as_str),
    )?;

    let id_file = args.get_one::<PathBuf>("identity");
    let id_env = args.get_one::<String>("identity-env");
    let pass_env = args.get_one::<String>("passphrase-env");
    let pass_stdin = args.get_flag("passphrase-stdin");

    let mode_count = usize::from(id_file.is_some())
        + usize::from(id_env.is_some())
        + usize::from(pass_env.is_some())
        + usize::from(pass_stdin);
    if mode_count > 1 {
        return Err(CliError::InvalidArgs(
            "specify only one of --identity, --identity-env, --passphrase-env, or --passphrase-stdin".to_owned(),
        ));
    }

    let identity = if let Some(path) = id_file {
        let bytes = read_bounded_regular_file(path, MAX_IDENTITY_FILE_BYTES, "age identity file")?;
        let text = std::str::from_utf8(&bytes).map_err(|_| {
            CliError::InvalidArgs("age identity file must be valid UTF-8".to_owned())
        })?;
        if let Some(key_line) = text
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with("AGE-SECRET-KEY-1") || l.starts_with("AGE-SECRET-KEY-PQ-1"))
        {
            AgeImportIdentity::X25519Identity(SecretText::from_utf8(key_line.as_bytes()).map_err(
                |_| CliError::InvalidArgs("age identity file must be valid UTF-8".to_owned()),
            )?)
        } else {
            AgeImportIdentity::SshIdentityText(SecretText::from_utf8(&bytes).map_err(|_| {
                CliError::InvalidArgs("SSH identity file must be valid UTF-8".to_owned())
            })?)
        }
    } else if let Some(var) = id_env {
        let sec = read_env_secret_text(var)?;
        let trimmed = sec.as_str().trim();
        if trimmed.starts_with("AGE-SECRET-KEY-1") || trimmed.starts_with("AGE-SECRET-KEY-PQ-1") {
            AgeImportIdentity::X25519Identity(sec)
        } else {
            AgeImportIdentity::SshIdentityText(sec)
        }
    } else if let Some(var) = pass_env {
        AgeImportIdentity::Passphrase(read_env_secret_text(var)?)
    } else if pass_stdin {
        AgeImportIdentity::Passphrase(read_stdin_text(true, MAX_PASSWORD_STDIN_BYTES)?)
    } else if std::io::stdin().is_terminal() {
        AgeImportIdentity::Passphrase(prompt_secret_text("Import age passphrase: ")?)
    } else {
        return Err(CliError::InvalidArgs(
            "import identity required: pass -i/--identity, --identity-env, --passphrase-env, or --passphrase-stdin".to_owned(),
        ));
    };

    let encrypted = read_bounded_regular_file(in_path, MAX_AGE_ARCHIVE_READ_BYTES, "age archive")?;
    let plaintext = decrypt_age_bytes(&encrypted, &identity)?;
    let archive = decode_vga1_archive(plaintext.expose())?;

    let local = open_local(
        root,
        None,
        SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    let vault = resolve_local_vault(root, &local).await?;
    let report = merge_vga1_archive(&local, &archive, vault.slug.as_str(), strategy).await?;
    emit_merge_report(json, report)
}

/// Handle `vaelguard merge <other.vgdb>` and `vaelguard db merge <other.vgdb>`.
pub async fn handle_merge(
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    ensure_local_only(root, "merge")?;
    let other_path = args
        .get_one::<PathBuf>("other")
        .ok_or_else(|| CliError::InvalidArgs("other .vgdb path is required".to_owned()))?;
    validate_config_path(other_path)?;
    ensure_bounded_regular_file(other_path, MAX_MERGE_VGDB_BYTES, "merge source .vgdb")?;
    let strategy = parse_merge_strategy(
        args.get_one::<String>("strategy")
            .map_or("keep-both", String::as_str),
    )?;

    let dst = open_local(
        root,
        None,
        SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    let vault = resolve_local_vault(root, &dst).await?;

    let other_factors = collect_other_vgdb_factors(args)?;
    let other_inputs: Vec<_> = other_factors.iter().map(OwnedFactor::as_input).collect();
    let litestream = root.get_flag("litestream");
    let require_fips = root.get_flag("fips") || dst.is_fips_mode();
    let src = LocalVaultClient::unlock_with_options(
        other_path,
        None,
        &other_inputs,
        litestream,
        require_fips,
    )
    .await?;

    let report =
        merge_vgdb_with_options(&dst, &src, vault.slug.as_str(), strategy, require_fips).await?;
    emit_merge_report(json, report)
}

fn collect_other_vgdb_factors(args: &ArgMatches) -> Result<Vec<OwnedFactor>, CliError> {
    let mut factors = Vec::new();
    if let Some(var) = args.get_one::<String>("other-password-env") {
        factors.push(OwnedFactor::Password(read_env_secret_bytes(var)?));
    }
    if let Some(kfs) = args.get_many::<PathBuf>("other-keyfile") {
        for p in kfs {
            ensure_bounded_regular_file(p, MAX_KEYFILE_BYTES, "other keyfile")?;
            factors.push(OwnedFactor::KeyFilePath(p.clone()));
        }
    }
    if let Some(vars) = args.get_many::<String>("other-recovery-key-env") {
        for v in vars {
            factors.push(OwnedFactor::Recovery(read_env_hex_32(v)?));
        }
    }
    if factors.is_empty() {
        if std::io::stdin().is_terminal() {
            factors.push(OwnedFactor::Password(prompt_secret_bytes(
                "Source .vgdb password: ",
            )?));
        } else {
            return Err(CliError::InvalidArgs(
                "source .vgdb unlock factor required (--other-password-env, --other-keyfile, or --other-recovery-key-env)".to_owned(),
            ));
        }
    }
    if factors.len() > MAX_LOCAL_FACTORS {
        return Err(CliError::InvalidArgs(format!(
            "at most {MAX_LOCAL_FACTORS} unlock factors are supported"
        )));
    }
    Ok(factors)
}

fn parse_merge_strategy(raw: &str) -> Result<MergeStrategy, CliError> {
    match raw.to_ascii_lowercase().as_str() {
        "keep-both" => Ok(MergeStrategy::KeepBoth),
        "prefer-newer" => Ok(MergeStrategy::PreferNewer),
        "prefer-local" => Ok(MergeStrategy::PreferLocal),
        "prefer-incoming" => Ok(MergeStrategy::PreferIncoming),
        _ => Err(CliError::InvalidArgs(format!(
            "invalid --strategy '{raw}'; expected keep-both, prefer-newer, prefer-local, or prefer-incoming"
        ))),
    }
}

fn emit_merge_report(json: bool, report: MergeReport) -> Result<(), CliError> {
    let out = MergeReportOut::from(report);
    emit(json, &out, |r| {
        println!(
            "Merged: created={} updated={} skipped={} conflicts={} folders={} icons={} attachments={} links={}",
            r.created,
            r.updated,
            r.skipped,
            r.conflicts.len(),
            r.folders_created,
            r.icons_imported,
            r.attachments_imported,
            r.links_imported
        );
        for c in &r.conflicts {
            println!(
                "  conflict ({}): {} -> {}",
                c.secret_kind, c.path, c.conflict_path
            );
        }
    })
}
