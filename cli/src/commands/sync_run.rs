//! `vaelguard sync` and `vaelguard exec` (`x` / `run`) command handlers.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

use clap::ArgMatches;
use clap::parser::ValueSource;
use serde::Serialize;
use vaelguard::error::CliError;
use vaelguard_client::{
    ClientError, DotenvValue, extract_vg_field_from_payload, read_dotenv_file, sync_vault,
};
use vaelguard_core::{
    Id, PayloadCodec, SecretBytes, Timestamp, VgUri, floor_micros, parse_rfc3339_micros,
};
use vaelguard_daemon::exec::{validate_extra_env_pair, validate_target_env_var};
use vaelguard_daemon::protocol::AgentEnvBinding;
use vaelguard_daemon::{DaemonClient, DaemonError, DaemonRequest, DaemonResponse};

use crate::commands::{
    LocalOrDaemon, SlotOverride, TargetClient, TargetMode, connect_remote, open_local,
    open_local_or_daemon, open_target, resolve_local_db_context, resolve_remote_vault,
    resolve_target_mode,
};
use crate::factors::{UnlockPasswordOverride, read_env_secret_text};
use crate::output::emit;

#[derive(Serialize)]
struct ExecOut {
    exit_code: i32,
    stdout: vaelguard_core::api::WireSecretBytes,
    stderr: vaelguard_core::api::WireSecretBytes,
}

fn emit_exec_json(
    code: i32,
    stdout: zeroize::Zeroizing<Vec<u8>>,
    stderr: zeroize::Zeroizing<Vec<u8>>,
) -> Result<(), CliError> {
    emit(
        true,
        &ExecOut {
            exit_code: code,
            stdout: vaelguard_core::api::WireSecretBytes::new(SecretBytes::from_zeroizing(stdout)),
            stderr: vaelguard_core::api::WireSecretBytes::new(SecretBytes::from_zeroizing(stderr)),
        },
        |_| {},
    )
}

#[derive(Serialize)]
struct SyncConflictOut {
    secret_kind: String,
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

enum PendingValue {
    VgUri { uri: VgUri, raw: String },
    Literal(SecretBytes),
}

struct ParsedExecTokens {
    implicit_env_files: Vec<PathBuf>,
    implicit_bindings: Vec<(String, String)>,
    program: String,
    args: Vec<String>,
}

/// Handle `vaelguard sync`.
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
                secret_kind: c.secret_kind.as_str().to_owned(),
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
                c.secret_kind, c.path, c.conflict_path
            );
        }
    })
}

/// Handle `vaelguard exec|x|run`.
#[allow(clippy::too_many_lines)]
pub async fn handle_run(root: &ArgMatches, sub: &ArgMatches) -> Result<(), CliError> {
    let explicit_terminator = sub.get_flag("explicit-terminator");
    let cmd_parts: Vec<String> = sub
        .get_many::<String>("cmd")
        .map_or_default(|vs| vs.cloned().collect());
    let parsed_tokens = tokenize_exec_cmd(explicit_terminator, cmd_parts)?;

    let factor_env_vars = collect_factor_env_var_names(root, sub);
    let agent_mode = sub.contains_id("token-env");

    // Precedence (last write wins):
    // 1. Explicit -E / --env-file
    // 2. Implicit positional .env files
    // 3. Explicit -e / --env and -B / --bind (in CLI index order)
    // 4. Implicit positional KEY=VALUE bindings
    let mut merged: BTreeMap<String, PendingValue> = BTreeMap::new();

    if let Some(explicit_files) = sub.get_many::<PathBuf>("env-file") {
        for path in explicit_files {
            ingest_dotenv_file(path, &factor_env_vars, agent_mode, &mut merged)?;
        }
    }

    for path in &parsed_tokens.implicit_env_files {
        ingest_dotenv_file(path, &factor_env_vars, agent_mode, &mut merged)?;
    }

    for spec in collect_ordered_explicit_env_specs(sub) {
        let (name, raw_val) = spec.split_once('=').ok_or_else(|| {
            CliError::InvalidArgs(
                "-e/--env/-B/--bind must be in NAME=VALUE or NAME=vg://vault/kind/path[#field] format"
                    .to_owned(),
            )
        })?;
        ingest_raw_binding(name, raw_val, &factor_env_vars, agent_mode, &mut merged)?;
    }

    for (name, raw_val) in &parsed_tokens.implicit_bindings {
        ingest_raw_binding(name, raw_val, &factor_env_vars, agent_mode, &mut merged)?;
    }

    let program = parsed_tokens.program;
    let args = parsed_tokens.args;

    // Agent-delegated execution over agent.sock (`can_use` without `can_reveal`).
    if let Some(tok_var) = sub.get_one::<String>("token-env") {
        let token = read_env_secret_text(tok_var)?;
        let mut bindings: Vec<AgentEnvBinding> = Vec::new();
        let mut extra_env: Vec<(String, String)> = Vec::new();
        let mut first_vault_slug: Option<String> = None;

        for (env_var, val) in merged {
            match val {
                PendingValue::VgUri { uri, raw } => {
                    if first_vault_slug.is_none() {
                        first_vault_slug = Some(uri.vault_slug.as_str().to_owned());
                    }
                    bindings.push(AgentEnvBinding {
                        env_var,
                        vg_uri: raw,
                    });
                }
                PendingValue::Literal(sec) => {
                    let s = std::str::from_utf8(sec.expose()).map_err(|_| {
                        CliError::InvalidArgs(format!(
                            "literal env var '{env_var}' must be valid UTF-8"
                        ))
                    })?;
                    validate_extra_env_pair(&env_var, s)?;
                    extra_env.push((env_var, s.to_owned()));
                }
            }
        }

        let Some(default_vault_slug) = first_vault_slug else {
            return Err(CliError::Daemon(DaemonError::InvalidInput(
                "AgentExec requires 1..=32 vg:// secret bindings",
            )));
        };

        let (db_path, _, _) = resolve_local_db_context(root)?;
        let vault_slug = if root.value_source("vault") == Some(ValueSource::CommandLine)
            || std::env::var_os("VAELGUARD_VAULT").is_some_and(|v| !v.is_empty())
        {
            root.get_one::<String>("vault")
                .cloned()
                .ok_or_else(|| CliError::InvalidArgs("--vault required".to_owned()))?
        } else {
            default_vault_slug
        };
        let timeout_secs = *sub.get_one::<u64>("timeout").unwrap_or(&60);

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
                extra_env,
                cwd: None,
                timeout_secs,
                require_fips: root.get_flag("fips"),
            })
            .await?
        else {
            return Err(CliError::Io(
                "unexpected daemon AgentExec response".to_owned(),
            ));
        };

        if root.get_flag("json") {
            let code = out.exit_code.unwrap_or(1);
            emit_exec_json(code, out.stdout, out.stderr)?;
            return if code == 0 {
                Ok(())
            } else {
                Err(CliError::ChildExit(code))
            };
        }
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

    // Direct human mode: resolve vg:// bindings (if any) and retain literal SecretBytes without bare Strings.
    let has_vg_uris = merged
        .values()
        .any(|v| matches!(v, PendingValue::VgUri { .. }));
    let mut resolved: Vec<(String, SecretBytes)> = Vec::with_capacity(merged.len());

    if has_vg_uris {
        if resolve_target_mode(root)? == TargetMode::Local {
            match open_local_or_daemon(root, &UnlockPasswordOverride::UseGlobalFlags).await? {
                LocalOrDaemon::Daemon {
                    mut client,
                    db_path,
                } => {
                    let now = floor_micros(Timestamp::now_utc())?;
                    for (name, val) in merged {
                        match val {
                            PendingValue::Literal(sec) => {
                                if sec.expose().contains(&0) {
                                    return Err(CliError::InvalidArgs(format!(
                                        "env var {name} contains NUL byte"
                                    )));
                                }
                                resolved.push((name, sec));
                            }
                            PendingValue::VgUri { uri, .. } => {
                                let vault_slug = uri.vault_slug.as_str().to_owned();
                                let detail = crate::commands::resolve_any_daemon_secret(
                                    &mut client,
                                    &db_path,
                                    &vault_slug,
                                    uri.path.as_str(),
                                    Some(uri.kind),
                                )
                                .await?;
                                if detail.secret.disabled {
                                    return Err(CliError::Client(ClientError::Forbidden));
                                }
                                if let Some(ref exp_str) = detail.secret.expires_at {
                                    let exp = parse_rfc3339_micros(exp_str)?;
                                    if exp <= now {
                                        return Err(CliError::Client(ClientError::Forbidden));
                                    }
                                }
                                let DaemonResponse::RevealedPayload { payload_bytes, .. } = client
                                    .request(&DaemonRequest::RevealSecret {
                                        db_path: db_path.clone(),
                                        vault_slug,
                                        secret_id: detail.secret.id,
                                        version_num: None,
                                    })
                                    .await?
                                else {
                                    return Err(CliError::Io(
                                        "unexpected daemon RevealSecret response".to_owned(),
                                    ));
                                };
                                let payload = PayloadCodec::decode(payload_bytes.expose())?;
                                let secret =
                                    extract_vg_field_from_payload(payload, uri.field.as_deref())?;
                                if secret.expose().contains(&0) {
                                    return Err(CliError::InvalidArgs(format!(
                                        "resolved secret for env var {name} contains NUL byte"
                                    )));
                                }
                                resolved.push((name, secret));
                            }
                        }
                    }
                }
                LocalOrDaemon::Local(mut local) => {
                    for (name, val) in merged {
                        match val {
                            PendingValue::Literal(sec) => {
                                if sec.expose().contains(&0) {
                                    return Err(CliError::InvalidArgs(format!(
                                        "env var {name} contains NUL byte"
                                    )));
                                }
                                resolved.push((name, sec));
                            }
                            PendingValue::VgUri { uri, .. } => {
                                let secret = local.resolve_vg_uri(&uri).await?;
                                if secret.expose().contains(&0) {
                                    return Err(CliError::InvalidArgs(format!(
                                        "resolved secret for env var {name} contains NUL byte"
                                    )));
                                }
                                resolved.push((name, secret));
                            }
                        }
                    }
                    local.lock();
                }
            }
        } else {
            let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
            let TargetClient::Remote(remote) = target else {
                unreachable!();
            };
            for (name, val) in merged {
                match val {
                    PendingValue::Literal(sec) => {
                        if sec.expose().contains(&0) {
                            return Err(CliError::InvalidArgs(format!(
                                "env var {name} contains NUL byte"
                            )));
                        }
                        resolved.push((name, sec));
                    }
                    PendingValue::VgUri { uri, .. } => {
                        let secret = remote.resolve_vg_uri(&uri).await?;
                        if secret.expose().contains(&0) {
                            return Err(CliError::InvalidArgs(format!(
                                "resolved secret for env var {name} contains NUL byte"
                            )));
                        }
                        resolved.push((name, secret));
                    }
                }
            }
        }
    } else {
        for (name, val) in merged {
            if let PendingValue::Literal(sec) = val {
                if sec.expose().contains(&0) {
                    return Err(CliError::InvalidArgs(format!(
                        "env var {name} contains NUL byte"
                    )));
                }
                resolved.push((name, sec));
            }
        }
    }

    let mut child = Command::new(&program);
    child.args(&args);

    // Scrub all loader, interpreter, shell-startup, tool-injection, and vault variables
    // (case-insensitive) plus any factor/token env vars so the child never inherits credentials.
    for (key, _) in std::env::vars_os() {
        let key_str = key.to_string_lossy();
        if is_scrubbed_inherited_env(&key_str)
            || factor_env_vars
                .iter()
                .any(|f| f.eq_ignore_ascii_case(&key_str))
        {
            child.env_remove(key);
        }
    }

    match std::env::var("__VAELGUARD_EXPORTED") {
        Ok(raw) => {
            for tracked in vaelguard_client::parse_exported_env_names(&raw)? {
                child.env_remove(&tracked);
            }
        }
        Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(CliError::InvalidArgs(
                "__VAELGUARD_EXPORTED is not valid UTF-8".to_owned(),
            ));
        }
    }

    for (name, secret) in &resolved {
        let val = bytes_to_os_str(secret.expose())?;
        child.env(name, val);
    }

    if root.get_flag("json") {
        let output = child
            .output()
            .map_err(|e| CliError::Io(format!("failed executing child: {}", e.kind())))?;
        let code = extract_exit_code(output.status);
        emit_exec_json(
            code,
            zeroize::Zeroizing::new(output.stdout),
            zeroize::Zeroizing::new(output.stderr),
        )?;
        return if code == 0 {
            Ok(())
        } else {
            Err(CliError::ChildExit(code))
        };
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

fn tokenize_exec_cmd(
    explicit_terminator: bool,
    cmd_parts: Vec<String>,
) -> Result<ParsedExecTokens, CliError> {
    if cmd_parts.is_empty() {
        return Err(CliError::InvalidArgs(
            "missing command to execute".to_owned(),
        ));
    }

    if explicit_terminator {
        let mut iter = cmd_parts.into_iter();
        let program = iter
            .next()
            .ok_or_else(|| CliError::InvalidArgs("missing command to execute".to_owned()))?;
        return Ok(ParsedExecTokens {
            implicit_env_files: Vec::new(),
            implicit_bindings: Vec::new(),
            program,
            args: iter.collect(),
        });
    }

    let mut implicit_env_files = Vec::new();
    let mut implicit_bindings = Vec::new();
    let mut iter = cmd_parts.into_iter();

    while let Some(tok) = iter.next() {
        if tok == "--" {
            let program = iter
                .next()
                .ok_or_else(|| CliError::InvalidArgs("missing command after --".to_owned()))?;
            return Ok(ParsedExecTokens {
                implicit_env_files,
                implicit_bindings,
                program,
                args: iter.collect(),
            });
        }
        if let Some((k, v)) = parse_env_binding_token(&tok) {
            implicit_bindings.push((k.to_owned(), v.to_owned()));
            continue;
        }
        if is_dotenv_path_token(&tok) {
            implicit_env_files.push(PathBuf::from(tok));
            continue;
        }
        return Ok(ParsedExecTokens {
            implicit_env_files,
            implicit_bindings,
            program: tok,
            args: iter.collect(),
        });
    }

    Err(CliError::InvalidArgs(
        "missing command to execute".to_owned(),
    ))
}

fn parse_env_binding_token(tok: &str) -> Option<(&str, &str)> {
    let (key, val) = tok.split_once('=')?;
    if !is_valid_env_key_syntax(key) {
        return None;
    }
    Some((key, val))
}

fn is_valid_env_key_syntax(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn is_dotenv_path_token(tok: &str) -> bool {
    if tok.starts_with('-') {
        return false;
    }
    let Some(name) = Path::new(tok).file_name().and_then(OsStr::to_str) else {
        return false;
    };
    name == ".env"
        || name.starts_with(".env.")
        || Path::new(name).extension().is_some_and(|ext| ext == "env")
}

fn collect_ordered_explicit_env_specs(sub: &ArgMatches) -> Vec<&str> {
    let mut ordered: Vec<(usize, &str)> = Vec::new();
    for id in ["bind", "env"] {
        if let (Some(indices), Some(vals)) = (sub.indices_of(id), sub.get_many::<String>(id)) {
            for (idx, val) in indices.zip(vals) {
                ordered.push((idx, val.as_str()));
            }
        }
    }
    ordered.sort_by_key(|(idx, _)| *idx);
    ordered.into_iter().map(|(_, val)| val).collect()
}

fn ingest_dotenv_file(
    path: &Path,
    factor_env_vars: &[&str],
    agent_mode: bool,
    merged: &mut BTreeMap<String, PendingValue>,
) -> Result<(), CliError> {
    let entries = read_dotenv_file(path)?;
    for entry in entries {
        validate_binding_dest(&entry.key, factor_env_vars)?;
        match entry.value {
            DotenvValue::VgUri(uri) => {
                let raw = uri.to_string();
                merged.insert(entry.key, PendingValue::VgUri { uri, raw });
            }
            DotenvValue::Literal(text) => {
                if agent_mode {
                    validate_extra_env_pair(&entry.key, text.as_str())?;
                }
                let sec = SecretBytes::from_slice(text.as_str().as_bytes());
                if sec.expose().contains(&0) {
                    return Err(CliError::InvalidArgs(format!(
                        "env var '{}' value contains NUL byte",
                        entry.key
                    )));
                }
                merged.insert(entry.key, PendingValue::Literal(sec));
            }
        }
    }
    Ok(())
}

fn ingest_raw_binding(
    name: &str,
    raw_val: &str,
    factor_env_vars: &[&str],
    agent_mode: bool,
    merged: &mut BTreeMap<String, PendingValue>,
) -> Result<(), CliError> {
    validate_binding_dest(name, factor_env_vars)?;
    if raw_val.contains('\0') {
        return Err(CliError::InvalidArgs(format!(
            "env var '{name}' value contains NUL byte"
        )));
    }
    if raw_val.starts_with("vg://") {
        let uri = VgUri::parse(raw_val)?;
        merged.insert(
            name.to_owned(),
            PendingValue::VgUri {
                uri,
                raw: raw_val.to_owned(),
            },
        );
    } else {
        if agent_mode {
            validate_extra_env_pair(name, raw_val)?;
        }
        let sec = SecretBytes::from_slice(raw_val.as_bytes());
        merged.insert(name.to_owned(), PendingValue::Literal(sec));
    }
    Ok(())
}

fn validate_binding_dest(name: &str, factor_env_vars: &[&str]) -> Result<(), CliError> {
    if name.is_empty() || name.contains('\0') || name.contains('=') {
        return Err(CliError::InvalidArgs(
            "invalid environment variable name in exec binding".to_owned(),
        ));
    }
    if is_scrubbed_env_dest(name, factor_env_vars) {
        return Err(CliError::InvalidArgs(format!(
            "refusing destination '{name}': blocked by loader/interpreter/vault security policy"
        )));
    }
    Ok(())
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
    "FPATH",
    "DOTNET_STARTUP_HOOKS",
    "COR_PROFILER",
    "CORECLR_PROFILER",
    "SHELL",
    "PWD",
    "OLDPWD",
    "SHLVL",
    "PSMODULEPATH",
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
    "VAELGUARD_",
    "__VAELGUARD_",
    "BASH_FUNC_",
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
    validate_target_env_var(name).is_err()
        || factor_env_vars.iter().any(|f| f.eq_ignore_ascii_case(name))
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
    for flag in ["access-token-env", "api-key"] {
        if let Some(val) = root.get_one::<String>(flag) {
            vars.push(val.as_str());
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenize_implicit_and_explicit_terminator() {
        let implicit = tokenize_exec_cmd(
            false,
            vec![
                "../.env".to_owned(),
                ".env.local".to_owned(),
                "prod.env".to_owned(),
                "FOO=bar".to_owned(),
                "API=vg://default/secrets/app#key".to_owned(),
                "mycmd".to_owned(),
                "K=V".to_owned(),
                ".env".to_owned(),
                "--flag".to_owned(),
            ],
        )
        .expect("implicit");
        assert_eq!(
            implicit.implicit_env_files,
            vec![
                PathBuf::from("../.env"),
                PathBuf::from(".env.local"),
                PathBuf::from("prod.env"),
            ]
        );
        assert_eq!(
            implicit.implicit_bindings,
            vec![
                ("FOO".to_owned(), "bar".to_owned()),
                ("API".to_owned(), "vg://default/secrets/app#key".to_owned()),
            ]
        );
        assert_eq!(implicit.program, "mycmd");
        assert_eq!(implicit.args, vec!["K=V", ".env", "--flag"]);

        let explicit = tokenize_exec_cmd(true, vec!["app.env".to_owned(), "--arg".to_owned()])
            .expect("explicit");
        assert_eq!(explicit.implicit_env_files.len(), 0);
        assert_eq!(explicit.implicit_bindings.len(), 0);
        assert_eq!(explicit.program, "app.env");
        assert_eq!(explicit.args, vec!["--arg"]);

        let explicit_kv = tokenize_exec_cmd(true, vec!["FOO=bar".to_owned()]).expect("explicit kv");
        assert_eq!(explicit_kv.program, "FOO=bar");
        assert_eq!(explicit_kv.args.len(), 0);
    }

    #[test]
    fn scrubbed_dest_rejects_factor_vars_case_insensitively() {
        let factors = vec!["Custom_Pass"];
        assert!(is_scrubbed_env_dest("custom_pass", &factors));
        assert!(is_scrubbed_env_dest("CUSTOM_PASS", &factors));
        assert!(is_scrubbed_env_dest("__VAELGUARD_EXPORTED", &factors));
        assert!(is_scrubbed_env_dest("BASH_FUNC_foo", &factors));
        assert!(is_scrubbed_env_dest("DOTNET_STARTUP_HOOKS", &factors));
        assert!(is_scrubbed_inherited_env("PSModulePath"));
        assert!(is_scrubbed_inherited_env("PSMODULEPATH"));
        assert!(!is_scrubbed_env_dest("APP_API_KEY", &factors));
    }
}
