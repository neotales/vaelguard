//! `vaelsguard sync` and `vaelsguard exec` (`x` / `run`) command handlers.

use std::ffi::OsStr;
use std::io::Write as _;
use std::process::{Command, ExitStatus};

use clap::ArgMatches;
use clap::parser::ValueSource;
use serde::Serialize;
use vaelsguard::error::CliError;
use vaelsguard_client::{extract_vg_field_from_payload, sync_vault};
use vaelsguard_core::{Id, PayloadCodec, SecretBytes, VgUri};
use vaelsguard_daemon::exec::validate_target_env_var;
use vaelsguard_daemon::protocol::AgentEnvBinding;
use vaelsguard_daemon::{DaemonClient, DaemonRequest, DaemonResponse};

use crate::commands::{
    LocalOrDaemon, SlotOverride, TargetClient, TargetMode, connect_remote, open_local,
    open_local_or_daemon, open_target, resolve_local_db_context, resolve_remote_vault,
    resolve_target_mode,
};
use crate::factors::{UnlockPasswordOverride, read_env_secret_text};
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

/// Handle `vaelsguard exec|x|run (-B|--env) NAME=vg://... [--token-env VAR] -- <cmd> [args...]`.
#[allow(clippy::too_many_lines)]
pub async fn handle_run(root: &ArgMatches, sub: &ArgMatches) -> Result<(), CliError> {
    let mut env_specs: Vec<&String> = sub
        .get_many::<String>("bind")
        .map_or_default(Iterator::collect);
    if let Some(legacy) = sub.get_many::<String>("env") {
        env_specs.extend(legacy);
    }
    if env_specs.is_empty() {
        return Err(CliError::InvalidArgs(
            "at least one -B/--bind or --env NAME=vg://... mapping is required".to_owned(),
        ));
    }

    let factor_env_vars = collect_factor_env_var_names(root, sub);
    let mut parsed_mappings: Vec<(String, VgUri, String)> = Vec::with_capacity(env_specs.len());
    for spec in env_specs {
        let (name, raw_uri) = spec.split_once('=').ok_or_else(|| {
            CliError::InvalidArgs(
                "--bind/--env must be in NAME=vg://vault/kind/path[#field] format".to_owned(),
            )
        })?;
        if name.is_empty() || name.contains('\0') || name.contains('=') {
            return Err(CliError::InvalidArgs(
                "invalid environment variable name in --bind/--env".to_owned(),
            ));
        }
        if is_scrubbed_env_dest(name, &factor_env_vars) {
            return Err(CliError::InvalidArgs(format!(
                "refusing destination '{name}': blocked by loader/interpreter/vault security policy"
            )));
        }
        let uri = VgUri::parse(raw_uri)?;
        parsed_mappings.push((name.to_owned(), uri, raw_uri.to_owned()));
    }

    let mut cmd_parts: Vec<&String> = sub
        .get_many::<String>("cmd")
        .map_or_default(Iterator::collect);
    if cmd_parts.is_empty() {
        return Err(CliError::InvalidArgs("missing command after --".to_owned()));
    }
    let program = cmd_parts.remove(0).clone();
    let args: Vec<String> = cmd_parts.into_iter().cloned().collect();

    // Agent-delegated execution over agent.sock (`can_use` without `can_reveal`).
    if let Some(tok_var) = sub.get_one::<String>("token-env") {
        let token = read_env_secret_text(tok_var)?;
        let (db_path, _, _) = resolve_local_db_context(root)?;
        let vault_slug = if root.value_source("vault") == Some(ValueSource::CommandLine)
            || std::env::var_os("VAELSGUARD_VAULT").is_some_and(|v| !v.is_empty())
        {
            root.get_one::<String>("vault")
                .cloned()
                .ok_or_else(|| CliError::InvalidArgs("--vault required".to_owned()))?
        } else {
            parsed_mappings[0].1.vault_slug.as_str().to_owned()
        };
        let timeout_secs = *sub.get_one::<u64>("timeout").unwrap_or(&60);
        let bindings: Vec<AgentEnvBinding> = parsed_mappings
            .into_iter()
            .map(|(env_var, _, vg_uri)| AgentEnvBinding { env_var, vg_uri })
            .collect();

        let runtime_dir = crate::commands::resolve_runtime_dir(root)?;
        let mut agent = DaemonClient::connect_agent(&runtime_dir).await?;
        let DaemonResponse::ExecOutput(out) = agent
            .request(&DaemonRequest::AgentExec {
                db_path,
                vault_slug,
                token,
                bindings,
                program,
                args,
                extra_env: Vec::new(),
                cwd: None,
                timeout_secs,
            })
            .await?
        else {
            return Err(CliError::Io(
                "unexpected daemon AgentExec response".to_owned(),
            ));
        };

        if !out.stdout.is_empty() {
            let mut stdout = std::io::stdout().lock();
            stdout
                .write_all(&out.stdout)
                .and_then(|()| stdout.flush())
                .map_err(|e| CliError::Io(format!("failed writing stdout: {}", e.kind())))?;
        }
        if !out.stderr.is_empty() {
            let mut stderr = std::io::stderr().lock();
            stderr
                .write_all(&out.stderr)
                .and_then(|()| stderr.flush())
                .map_err(|e| CliError::Io(format!("failed writing stderr: {}", e.kind())))?;
        }

        return match out.exit_code {
            Some(0) => Ok(()),
            Some(code) => Err(CliError::ChildExit(code)),
            None => Err(CliError::ChildExit(1)),
        };
    }

    // Direct local (or daemon-unlocked) / remote injection with full VAELSGUARD_* scrubbing.
    let mut resolved: Vec<(String, SecretBytes)> = Vec::with_capacity(parsed_mappings.len());
    if resolve_target_mode(root)? == TargetMode::Local {
        match open_local_or_daemon(root, &UnlockPasswordOverride::UseGlobalFlags).await? {
            LocalOrDaemon::Daemon {
                mut client,
                db_path,
            } => {
                for (name, uri, _) in &parsed_mappings {
                    let vault_slug = uri.vault_slug.as_str().to_owned();
                    let detail = crate::commands::resolve_any_daemon_item(
                        &mut client,
                        &db_path,
                        &vault_slug,
                        uri.path.as_str(),
                        Some(uri.kind),
                    )
                    .await?;
                    if detail.item.disabled {
                        return Err(CliError::Client(vaelsguard_client::ClientError::Forbidden));
                    }
                    let DaemonResponse::RevealedPayload { payload_bytes, .. } = client
                        .request(&DaemonRequest::RevealItem {
                            db_path: db_path.clone(),
                            vault_slug,
                            item_id: detail.item.id,
                            version_num: None,
                        })
                        .await?
                    else {
                        return Err(CliError::Io(
                            "unexpected daemon RevealItem response".to_owned(),
                        ));
                    };
                    let payload = PayloadCodec::decode(payload_bytes.expose())?;
                    let secret = extract_vg_field_from_payload(payload, uri.field.as_deref())?;
                    if secret.expose().contains(&0) {
                        return Err(CliError::InvalidArgs(format!(
                            "resolved secret for env var {name} contains NUL byte"
                        )));
                    }
                    resolved.push((name.clone(), secret));
                }
            }
            LocalOrDaemon::Local(mut local) => {
                for (name, uri, _) in &parsed_mappings {
                    let secret = local.resolve_vg_uri(uri).await?;
                    if secret.expose().contains(&0) {
                        return Err(CliError::InvalidArgs(format!(
                            "resolved secret for env var {name} contains NUL byte"
                        )));
                    }
                    resolved.push((name.clone(), secret));
                }
                local.lock();
            }
        }
    } else {
        let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
        let TargetClient::Remote(remote) = target else {
            unreachable!();
        };
        for (name, uri, _) in &parsed_mappings {
            let secret = remote.resolve_vg_uri(uri).await?;
            if secret.expose().contains(&0) {
                return Err(CliError::InvalidArgs(format!(
                    "resolved secret for env var {name} contains NUL byte"
                )));
            }
            resolved.push((name.clone(), secret));
        }
    }

    let mut child = Command::new(&program);
    child.args(&args);

    // Scrub all loader, interpreter, shell-startup, tool-injection, and vault variables
    // (case-insensitive) so the child never inherits credentials, tokens, or execution hijacks.
    for (key, _) in std::env::vars_os() {
        let key_str = key.to_string_lossy();
        if is_scrubbed_inherited_env(&key_str) {
            child.env_remove(key);
        }
    }

    // Scrub any custom-named factor or token env vars passed on the CLI before applying --env/--bind injections.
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

const SCRUBBED_INHERITED_EXACT: &[&str] = &[
    "BASH_ENV",
    "ENV",
    "CDPATH",
    "GLOBIGNORE",
    "IFS",
    "SHELLOPTS",
    "BASHOPTS",
    "PS4",
    "PROMPT_COMMAND",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "RUBYOPT",
    "RUBYLIB",
    "PSQLRC",
    "PGPASSFILE",
    "CURL_HOME",
    "WGETRC",
    "SSLKEYLOGFILE",
    "OPENSSL_CONF",
    "OPENSSL_ENGINES",
    "OPENSSL_MODULES",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "GCONV_PATH",
    "GETCONF_DIR",
    "HOSTALIASES",
    "LOCALDOMAIN",
    "LOCPATH",
    "NLSPATH",
    "RES_OPTIONS",
    "GLIBC_TUNABLES",
    "MALLOC_CHECK_",
    "ZDOTDIR",
    "SSH_ASKPASS",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "GOENV",
];

const SCRUBBED_INHERITED_PREFIXES: &[&str] = &[
    "LD_",
    "DYLD_",
    "PYTHON",
    "NODE_",
    "PERL",
    "RUBY",
    "PHP_",
    "LUA_",
    "GIT_",
    "VAELSGUARD_",
    "VG_",
    "VGC_",
    "NPM_CONFIG_",
];

fn is_scrubbed_inherited_env(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    SCRUBBED_INHERITED_EXACT.contains(&upper.as_str())
        || SCRUBBED_INHERITED_PREFIXES
            .iter()
            .any(|pfx| upper.starts_with(pfx))
}

fn is_scrubbed_env_dest(name: &str, factor_env_vars: &[&str]) -> bool {
    validate_target_env_var(name).is_err() || factor_env_vars.contains(&name)
}

fn collect_factor_env_var_names<'a>(root: &'a ArgMatches, sub: &'a ArgMatches) -> Vec<&'a str> {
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
    if let Some(val) = sub.get_one::<String>("token-env") {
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
