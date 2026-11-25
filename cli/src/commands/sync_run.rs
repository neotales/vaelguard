//! `vaelsguard sync` and `vaelsguard run` command handlers.

use std::ffi::OsStr;
use std::process::{Command, ExitStatus};

use clap::ArgMatches;
use serde::Serialize;
use vaelsguard::error::CliError;
use vaelsguard_client::sync_vault;
use vaelsguard_core::{Id, SecretBytes, VgUri};

use crate::commands::{
    SlotOverride, TargetClient, connect_remote, open_local, open_target, resolve_remote_vault,
};
use crate::factors::UnlockPasswordOverride;
use crate::output::emit;

#[derive(Serialize)]
struct SyncConflictOut {
    item_kind: String,
    path: String,
    conflict_path: String,
}

#[derive(Serialize)]
struct SyncOut {
    local_vault_id: Id,
    remote_vault_id: Id,
    pulled: usize,
    pushed: usize,
    conflicts: Vec<SyncConflictOut>,
    last_pushed_seq: u64,
    last_pulled_seq: u64,
}

/// Handle `vaelsguard sync`.
pub async fn handle_sync(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    let local_vault_arg = sub
        .get_one::<String>("local-vault")
        .ok_or_else(|| CliError::InvalidArgs("--local-vault is required".to_owned()))?;
    let remote_vault_arg = sub
        .get_one::<String>("remote-vault")
        .ok_or_else(|| CliError::InvalidArgs("--remote-vault is required".to_owned()))?;

    let local = open_local(
        root,
        None,
        SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    let remote = connect_remote(root, true)?;

    let local_vault = if let Ok(id) = Id::parse_str(local_vault_arg) {
        local.get_vault(id).await?
    } else {
        local.get_vault_by_slug(local_vault_arg).await?
    };
    let remote_vault = resolve_remote_vault(&remote, Some(remote_vault_arg)).await?;

    let report = sync_vault(&local, local_vault.id, &remote, remote_vault.id).await?;
    let out = SyncOut {
        local_vault_id: local_vault.id,
        remote_vault_id: remote_vault.id,
        pulled: report.pulled,
        pushed: report.pushed,
        conflicts: report
            .conflicts
            .into_iter()
            .map(|c| SyncConflictOut {
                item_kind: c.item_kind.as_str().to_owned(),
                path: c.path,
                conflict_path: c.conflict_path,
            })
            .collect(),
        last_pushed_seq: report.last_pushed_seq,
        last_pulled_seq: report.last_pulled_seq,
    };

    emit(json, &out, |r| {
        println!(
            "Synced: pulled={} pushed={} conflicts={} (last_pulled_seq={}, last_pushed_seq={})",
            r.pulled,
            r.pushed,
            r.conflicts.len(),
            r.last_pulled_seq,
            r.last_pushed_seq
        );
        for c in &r.conflicts {
            println!(
                "  conflict ({}): {} -> preserved local copy at {}",
                c.item_kind, c.path, c.conflict_path
            );
        }
    })
}

/// Handle `vaelsguard run --env NAME=vg://... -- <cmd> [args...]`.
pub async fn handle_run(root: &ArgMatches, sub: &ArgMatches) -> Result<(), CliError> {
    let env_specs: Vec<&String> = sub
        .get_many::<String>("env")
        .map_or_default(Iterator::collect);
    if env_specs.is_empty() {
        return Err(CliError::InvalidArgs(
            "at least one --env NAME=vg://... mapping is required".to_owned(),
        ));
    }

    let factor_env_vars = collect_factor_env_var_names(root);
    let mut parsed_mappings: Vec<(String, VgUri)> = Vec::with_capacity(env_specs.len());
    for spec in env_specs {
        let (name, raw_uri) = spec.split_once('=').ok_or_else(|| {
            CliError::InvalidArgs(
                "--env must be in NAME=vg://vault/kind/path[#field] format".to_owned(),
            )
        })?;
        if name.is_empty() || name.contains('\0') || name.contains('=') {
            return Err(CliError::InvalidArgs(
                "invalid environment variable name in --env".to_owned(),
            ));
        }
        if is_scrubbed_env_dest(name, &factor_env_vars) {
            return Err(CliError::InvalidArgs(format!(
                "refusing --env destination '{name}' because VAELSGUARD_* and factor env vars are scrubbed"
            )));
        }
        let uri = VgUri::parse(raw_uri)?;
        parsed_mappings.push((name.to_owned(), uri));
    }

    let mut cmd_parts: Vec<&String> = sub
        .get_many::<String>("cmd")
        .map_or_default(Iterator::collect);
    if cmd_parts.is_empty() {
        return Err(CliError::InvalidArgs("missing command after --".to_owned()));
    }
    let program = cmd_parts.remove(0).clone();
    let args: Vec<String> = cmd_parts.into_iter().cloned().collect();

    let mut resolved: Vec<(String, SecretBytes)> = Vec::with_capacity(parsed_mappings.len());
    {
        let mut target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
        for (name, uri) in &parsed_mappings {
            let secret = match &target {
                TargetClient::Local(local) => local.resolve_vg_uri(uri).await?,
                TargetClient::Remote(remote) => remote.resolve_vg_uri(uri).await?,
            };
            if secret.expose().contains(&0) {
                return Err(CliError::InvalidArgs(format!(
                    "resolved secret for env var {name} contains NUL byte"
                )));
            }
            resolved.push((name.clone(), secret));
        }
        if let TargetClient::Local(ref mut local) = target {
            local.lock();
        }
    }

    let mut child = Command::new(&program);
    child.args(&args);

    // Scrub ALL VAELSGUARD_* variables so the child never inherits API keys, passwords, or KEKs.
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("VAELSGUARD_")
        {
            child.env_remove(key);
        }
    }

    // Scrub any custom-named factor env vars passed on the CLI before applying --env injections.
    for var_name in factor_env_vars {
        child.env_remove(var_name);
    }

    for (name, secret) in &resolved {
        let val = bytes_to_os_str(secret.expose())?;
        child.env(name, val);
    }

    let status = child
        .status()
        .map_err(|e| CliError::Io(format!("failed executing '{program}': {}", e.kind())))?;

    drop(resolved);

    if status.success() {
        Ok(())
    } else {
        Err(CliError::ChildExit(extract_exit_code(status)))
    }
}

fn is_scrubbed_env_dest(name: &str, factor_env_vars: &[&str]) -> bool {
    name.as_bytes()
        .get(..11)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"VAELSGUARD_"))
        || factor_env_vars.contains(&name)
}

fn collect_factor_env_var_names(root: &ArgMatches) -> Vec<&str> {
    let mut vars = Vec::new();
    for flag in [
        "password-env",
        "keyring-key-env",
        "fido2-prf-env",
        "recovery-key-env",
    ] {
        if let Some(vals) = root.get_many::<String>(flag) {
            vars.extend(vals.map(String::as_str));
        }
    }
    if let Some(val) = root.get_one::<String>("unlock-password-env") {
        vars.push(val.as_str());
    }
    vars
}

#[cfg(unix)]
fn extract_exit_code(status: ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt as _;
    status.code().unwrap_or_else(|| {
        status
            .signal()
            .map_or(1, |sig| 128_i32.saturating_add(sig))
            .clamp(1, 255)
    })
}

#[cfg(not(unix))]
fn extract_exit_code(status: ExitStatus) -> i32 {
    status.code().unwrap_or(1)
}

#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)]
fn bytes_to_os_str(bytes: &[u8]) -> Result<&OsStr, CliError> {
    use std::os::unix::ffi::OsStrExt as _;
    Ok(OsStr::from_bytes(bytes))
}

#[cfg(not(unix))]
fn bytes_to_os_str(bytes: &[u8]) -> Result<&OsStr, CliError> {
    let s = std::str::from_utf8(bytes).map_err(|_| {
        CliError::InvalidArgs("secret bytes must be valid UTF-8 on this OS".to_owned())
    })?;
    Ok(OsStr::new(s))
}
