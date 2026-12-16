//! `vaelguard shell` (`sh`) subcommands: directory hooks, non-interactive `500 ms` daemon
//! `export`, `shell_trust.json` management, and 7-shell dynamic completions from `build_cli()`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{ArgMatches, Command};
use serde::Serialize;
use vaelguard::cli::build_cli;
use vaelguard::error::CliError;
use vaelguard_client::{
    MAX_EXPORTED_VARS_BYTES, SHELL_CONFIG_FILENAME, ShellTrustStatus, default_shell_trust_path,
    discover_shell_config, load_shell_trust_store, parse_exported_env_names,
    parse_shell_config_toml, read_bounded_shell_config_bytes, save_shell_trust_store,
    validate_shell_env_var,
};
use vaelguard_core::api::SecretSummaryDto;
use vaelguard_core::{
    SecretBytes, Timestamp, VgSelector, VgUri, floor_micros, parse_rfc3339_micros,
};
use vaelguard_daemon::{DaemonClient, DaemonRequest, DaemonResponse};
use zeroize::Zeroizing;

use crate::commands::{load_config_best_effort, resolve_local_db_context, resolve_runtime_dir};
use crate::output::emit;

const SHELL_EXPORT_TIMEOUT: Duration = Duration::from_millis(500);
const SHELL_STATUS_TIMEOUT: Duration = Duration::from_millis(200);
const BINARY_NAMES: [&str; 4] = ["vaelguard", "vg", "vguard", "vgd"];

/// Closed set of supported shells for `vaelguard shell`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellKind {
    Bash,
    Sh,
    Zsh,
    Fish,
    Nushell,
    Pwsh,
    Powershell,
}

impl ShellKind {
    /// Parse a shell name from CLI arguments.
    pub fn parse(raw: &str) -> Result<Self, CliError> {
        match raw.to_ascii_lowercase().as_str() {
            "bash" => Ok(Self::Bash),
            "sh" => Ok(Self::Sh),
            "zsh" => Ok(Self::Zsh),
            "fish" => Ok(Self::Fish),
            "nushell" | "nu" => Ok(Self::Nushell),
            "pwsh" => Ok(Self::Pwsh),
            "powershell" => Ok(Self::Powershell),
            _ => Err(CliError::InvalidArgs(format!(
                "unsupported shell '{raw}'; expected bash, sh, zsh, fish, nushell (nu), pwsh, or powershell"
            ))),
        }
    }

    const fn cli_name(self) -> &'static str {
        match self {
            Self::Bash => "bash",
            Self::Sh => "sh",
            Self::Zsh => "zsh",
            Self::Fish => "fish",
            Self::Nushell => "nushell",
            Self::Pwsh => "pwsh",
            Self::Powershell => "powershell",
        }
    }

    const fn uses_json(self) -> bool {
        matches!(self, Self::Nushell | Self::Pwsh | Self::Powershell)
    }
}

#[derive(Serialize)]
struct TrustBindingSummaryOut {
    name: String,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    vg_uri: Option<String>,
}

#[derive(Serialize)]
struct ShellTrustOut {
    config_path: String,
    sha256_hex: String,
    trusted_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    db: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vault: Option<String>,
    bindings: Vec<TrustBindingSummaryOut>,
}

#[derive(Serialize)]
struct ShellUntrustOut {
    all: bool,
    removed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
}

#[derive(Serialize)]
struct ShellStatusOut {
    cwd: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    config_path: Option<String>,
    trust_status: &'static str,
    exported_vars: Vec<String>,
    exported_vars_valid: bool,
    daemon_running: bool,
    daemon_fips_only: bool,
    unlocked_dbs: Vec<String>,
}

/// Handle `vaelguard shell <subcommand>`.
pub async fn handle_shell(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    match sub.subcommand() {
        Some(("hook", args)) => {
            let shell = ShellKind::parse(required_shell_arg(args)?)?;
            let script = if root.get_flag("fips") {
                render_hook_script_with_fips(shell, true)
            } else {
                render_hook_script(shell)
            };
            if json {
                emit(true, &serde_json::json!({"script":script}), |_| {})
            } else {
                write_stdout_bytes(script.as_bytes())
            }
        }
        Some(("export", args)) => {
            let shell = ShellKind::parse(required_shell_arg(args)?)?;
            handle_shell_export(root, if json { ShellKind::Nushell } else { shell }).await
        }
        Some(("trust", args)) => handle_shell_trust(args, json),
        Some(("untrust", args)) => handle_shell_untrust(args, json),
        Some(("status", args)) => handle_shell_status(root, args, json).await,
        Some(("completion", args)) => {
            let shell = ShellKind::parse(required_shell_arg(args)?)?;
            let script = render_completion_script(shell);
            if json {
                emit(true, &serde_json::json!({"script":script}), |_| {})
            } else {
                write_stdout_bytes(script.as_bytes())
            }
        }
        _ => Err(CliError::InvalidArgs("unknown shell subcommand".to_owned())),
    }
}

fn required_shell_arg(args: &ArgMatches) -> Result<&str, CliError> {
    args.get_one::<String>("shell")
        .map(String::as_str)
        .ok_or_else(|| CliError::InvalidArgs("shell argument is required".to_owned()))
}

fn write_stdout_bytes(bytes: &[u8]) -> Result<(), CliError> {
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(bytes)
        .and_then(|()| stdout.flush())
        .map_err(|e| CliError::Io(format!("failed writing stdout: {}", e.kind())))
}

/// Emit directory-change hook script for all 7 supported shells.
#[must_use]
pub fn render_hook_script(shell: ShellKind) -> String {
    render_hook_script_with_fips(shell, false)
}

/// Emit directory-change hook script for all 7 supported shells, propagating `--fips` when `fips`
/// is `true`.
#[must_use]
pub fn render_hook_script_with_fips(shell: ShellKind, fips: bool) -> String {
    let fips_flag = if fips { " --fips" } else { "" };
    match shell {
        ShellKind::Bash => [
            "_vaelguard_hook() {",
            "  local _vg_rc=$?",
            "  local _vg_out",
            &format!("  _vg_out=\"$(command vaelguard{fips_flag} shell export bash || true)\""),
            "  if [ -n \"$_vg_out\" ]; then",
            "    eval \"$_vg_out\" || true",
            "  fi",
            "  return \"$_vg_rc\"",
            "}",
            "case \";${PROMPT_COMMAND:-};\" in",
            "  *\";_vaelguard_hook;\"*) ;;",
            "  *) PROMPT_COMMAND=\"_vaelguard_hook${PROMPT_COMMAND:+;${PROMPT_COMMAND}}\" ;;",
            "esac",
            "",
        ]
        .join("\n"),
        ShellKind::Sh => [
            "_vaelguard_hook() {",
            "  _vg_rc=$?",
            &format!("  _vg_out=\"$(command vaelguard{fips_flag} shell export sh || true)\""),
            "  if [ -n \"$_vg_out\" ]; then",
            "    eval \"$_vg_out\" || true",
            "  fi",
            "  return \"$_vg_rc\"",
            "}",
            "cd() {",
            "  command cd \"$@\" || return $?",
            "  _vaelguard_hook",
            "}",
            "_vaelguard_hook",
            "",
        ]
        .join("\n"),
        ShellKind::Zsh => [
            "_vaelguard_hook() {",
            "  local _vg_rc=$?",
            "  local _vg_out",
            &format!("  _vg_out=\"$(command vaelguard{fips_flag} shell export zsh || true)\""),
            "  if [[ -n \"$_vg_out\" ]]; then",
            "    eval \"$_vg_out\" || true",
            "  fi",
            "  return \"$_vg_rc\"",
            "}",
            "autoload -Uz add-zsh-hook",
            "add-zsh-hook chpwd _vaelguard_hook",
            "add-zsh-hook precmd _vaelguard_hook",
            "",
        ]
        .join("\n"),
        ShellKind::Fish => [
            "function _vaelguard_hook --on-variable PWD --on-event fish_prompt",
            "  set -l _vg_rc $status",
            &format!(
                "  set -l _vg_out (command vaelguard{fips_flag} shell export fish | string collect)"
            ),
            "  if test -n \"$_vg_out\"",
            "    eval $_vg_out",
            "  end",
            "  return $_vg_rc",
            "end",
            "",
        ]
        .join("\n"),
        ShellKind::Nushell => [
            "# Vaelguard Nushell env.hooks.pwd directory injection hook (zero eval)",
            "$env.config = ($env.config | upsert hooks.env_change.PWD {|config|",
            "  let existing = ($config | get -o hooks.env_change.PWD | default [])",
            "  $existing | append {|before, after|",
            &format!("    let raw = (^vaelguard{fips_flag} shell export nushell | str trim)"),
            "    if ($raw | is-empty) { return }",
            "    let diff = ($raw | from json)",
            "    for k in ($diff.unset | default []) {",
            "      if ($k in $env) { hide-env $k }",
            "    }",
            "    let set_map = ($diff.set | default {})",
            "    if ($set_map | columns | is-not-empty) {",
            "      load-env $set_map",
            "    }",
            "  }",
            "})",
            "",
        ]
        .join("\n"),
        ShellKind::Pwsh | ShellKind::Powershell => render_pwsh_hook(shell.cli_name(), fips_flag),
    }
}

fn render_pwsh_hook(shell_arg: &str, fips_flag: &str) -> String {
    [
        "function global:_VaelguardUpdateEnv {",
        "  $prevExit = $LASTEXITCODE",
        "  $prevOk = $?",
        "  try {",
        &format!("    $raw = (& vaelguard{fips_flag} shell export {shell_arg} | Out-String)"),
        "    if ([string]::IsNullOrWhiteSpace($raw)) { return }",
        "    $diff = $raw | ConvertFrom-Json",
        "    if ($null -ne $diff.unset) {",
        "      foreach ($k in $diff.unset) {",
        "        if ($k -is [string] -and $k -match '^[A-Za-z_][A-Za-z0-9_]*$') {",
        "          Remove-Item -LiteralPath \"Env:$k\" -ErrorAction SilentlyContinue",
        "        }",
        "      }",
        "    }",
        "    if ($null -ne $diff.set) {",
        "      foreach ($p in $diff.set.PSObject.Properties) {",
        "        $k = $p.Name",
        "        if ($k -match '^[A-Za-z_][A-Za-z0-9_]*$') {",
        "          $v = [string]$p.Value",
        "          Set-Item -LiteralPath \"Env:$k\" -Value $v",
        "        }",
        "      }",
        "    }",
        "  } finally {",
        "    $global:LASTEXITCODE = $prevExit",
        "  }",
        "}",
        "if (-not (Get-Variable -Name _VaelguardOrigPrompt -Scope Global -ErrorAction SilentlyContinue)) {",
        "  $global:_VaelguardOrigPrompt = $function:prompt",
        "}",
        "function global:prompt {",
        "  _VaelguardUpdateEnv",
        "  if ($null -ne $global:_VaelguardOrigPrompt) {",
        "    & $global:_VaelguardOrigPrompt",
        "  } else {",
        "    \"PS $($executionContext.SessionState.Path.CurrentLocation)> \"",
        "  }",
        "}",
        "",
    ]
    .join("\n")
}

#[allow(clippy::too_many_lines)]
async fn handle_shell_export(root: &ArgMatches, shell: ShellKind) -> Result<(), CliError> {
    let prev_exported = match std::env::var("__VAELGUARD_EXPORTED") {
        Ok(raw) => parse_exported_env_names(&raw)?,
        Err(std::env::VarError::NotPresent) => Vec::new(),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(CliError::InvalidArgs(
                "__VAELGUARD_EXPORTED is not valid UTF-8".to_owned(),
            ));
        }
    };

    let Ok(cwd) = std::env::current_dir() else {
        return emit_unset_only(shell, &prev_exported);
    };

    let cfg_path_opt = match discover_shell_config(&cwd) {
        Ok(opt) => opt,
        Err(err) => {
            eprintln!("vaelguard: refusing directory config: {err}");
            return emit_unset_only(shell, &prev_exported);
        }
    };

    let Some(cfg_path) = cfg_path_opt else {
        if prev_exported.is_empty() && !root.get_flag("json") {
            return Ok(());
        }
        return emit_unset_only(shell, &prev_exported);
    };

    let raw_bytes = match read_bounded_shell_config_bytes(&cfg_path) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("vaelguard: cannot read .vaelguard.toml: {err}");
            return emit_unset_only(shell, &prev_exported);
        }
    };

    let trust_store = match default_shell_trust_path().and_then(|p| load_shell_trust_store(&p)) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("vaelguard: cannot load shell_trust.json: {err}");
            return emit_unset_only(shell, &prev_exported);
        }
    };

    match trust_store.check_bytes(&cfg_path, &raw_bytes) {
        ShellTrustStatus::Trusted => {}
        ShellTrustStatus::Untrusted => {
            eprintln!(
                "vaelguard: untrusted {} (run 'vaelguard shell trust')",
                sanitize_for_terminal(&cfg_path.display().to_string())
            );
            return emit_unset_only(shell, &prev_exported);
        }
        ShellTrustStatus::Modified => {
            eprintln!(
                "vaelguard: {} modified since trusted (run 'vaelguard shell trust')",
                sanitize_for_terminal(&cfg_path.display().to_string())
            );
            return emit_unset_only(shell, &prev_exported);
        }
    }

    let dir_cfg = match parse_shell_config_toml(&raw_bytes) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("vaelguard: invalid .vaelguard.toml: {err}");
            return emit_unset_only(shell, &prev_exported);
        }
    };

    let mut set_map: BTreeMap<String, SecretBytes> = BTreeMap::new();
    let mut vg_bindings: Vec<(String, VgUri)> = Vec::new();

    for (key, val) in &dir_cfg.env {
        validate_shell_env_var(key)?;
        if val.as_bytes().contains(&0) {
            return Err(CliError::InvalidArgs(format!(
                "shell env var '{key}' value contains NUL byte"
            )));
        }
        if val.starts_with("vg://") {
            vg_bindings.push((key.clone(), VgUri::parse(val)?));
        } else {
            set_map.insert(key.clone(), SecretBytes::from_slice(val.as_bytes()));
        }
    }

    if !vg_bindings.is_empty() {
        let Some(db_path) = resolve_shell_db_path(root, dir_cfg.db.as_deref()) else {
            eprintln!("vaelguard: vault db not configured/unlocked (run 'vaelguard unlock')");
            return emit_unset_only(shell, &prev_exported);
        };
        let Ok(canon_db) = std::fs::canonicalize(&db_path) else {
            eprintln!("vaelguard: vault db unavailable; clearing exported secrets");
            return emit_unset_only(shell, &prev_exported);
        };
        let Ok(runtime_dir) = resolve_runtime_dir(root) else {
            return emit_unset_only(shell, &prev_exported);
        };
        let require_fips = root.get_flag("fips");

        match tokio::time::timeout(
            SHELL_EXPORT_TIMEOUT,
            resolve_shell_vg_via_daemon(&runtime_dir, &canon_db, require_fips, &vg_bindings),
        )
        .await
        {
            Ok(Ok(resolved)) => {
                for (k, sec) in resolved {
                    set_map.insert(k, sec);
                }
            }
            Ok(Err(reason)) => {
                eprintln!("vaelguard: {reason}");
                return emit_unset_only(shell, &prev_exported);
            }
            Err(_) => {
                eprintln!("vaelguard: daemon export timed out (500ms); clearing exported secrets");
                return emit_unset_only(shell, &prev_exported);
            }
        }
    }

    emit_shell_diff(shell, &prev_exported, &set_map)
}

#[allow(clippy::too_many_lines)]
async fn resolve_shell_vg_via_daemon(
    runtime_dir: &Path,
    canon_db: &Path,
    require_fips: bool,
    vg_bindings: &[(String, VgUri)],
) -> Result<Vec<(String, SecretBytes)>, &'static str> {
    let mut client = DaemonClient::connect_human_with_timeout(runtime_dir, SHELL_EXPORT_TIMEOUT)
        .await
        .map_err(|_| "daemon stopped or unreachable; clearing exported secrets")?;

    let DaemonResponse::Ping(status) = client
        .request_with_timeout(&DaemonRequest::Ping, SHELL_EXPORT_TIMEOUT)
        .await
        .map_err(|_| "daemon Ping failed; clearing exported secrets")?
    else {
        return Err("unexpected daemon Ping response");
    };

    if !status.unlocked_dbs.iter().any(|p| p == canon_db) {
        return Err("target vault locked in daemon; run 'vaelguard unlock'");
    }
    if require_fips
        && (!status.fips_only || !status.dbs.iter().any(|d| d.path == canon_db && d.fips_mode))
    {
        return Err("daemon or target DB does not satisfy --fips");
    }

    let DaemonResponse::Vaults(vaults) = client
        .request_with_timeout(
            &DaemonRequest::ListVaults {
                db_path: canon_db.to_path_buf(),
            },
            SHELL_EXPORT_TIMEOUT,
        )
        .await
        .map_err(|_| "daemon ListVaults failed")?
    else {
        return Err("unexpected daemon ListVaults response");
    };
    let vault_slugs: HashSet<String> = vaults.into_iter().map(|v| v.slug).collect();

    let now = floor_micros(Timestamp::now_utc()).map_err(|_| "clock error")?;
    let mut secrets_cache: HashMap<String, Vec<SecretSummaryDto>> = HashMap::new();
    let mut out = Vec::with_capacity(vg_bindings.len());

    for (env_key, uri) in vg_bindings {
        validate_shell_env_var(env_key).map_err(|_| "blocked env var name")?;
        let vault_slug = uri.authority().slug().to_owned();
        if !vault_slugs.contains(&vault_slug) {
            return Err("target vault not found in unlocked DB");
        }
        if uri.authority().is_mount() {
            return Err("remote mount URIs are not resolvable via the local daemon");
        }

        if !secrets_cache.contains_key(&vault_slug) {
            let DaemonResponse::SecretsList(secrets) = client
                .request_with_timeout(
                    &DaemonRequest::ListSecrets {
                        db_path: canon_db.to_path_buf(),
                        vault_slug: vault_slug.clone(),
                        secret_type: None,
                        include_deleted: false,
                        query: None,
                    },
                    SHELL_EXPORT_TIMEOUT,
                )
                .await
                .map_err(|_| "daemon ListSecrets failed")?
            else {
                return Err("unexpected daemon ListSecrets response");
            };
            secrets_cache.insert(vault_slug.clone(), secrets);
        }

        let key_str = uri.key().as_str();
        let secrets = secrets_cache
            .get(&vault_slug)
            .ok_or("missing secrets cache entry")?;
        let summary = secrets
            .iter()
            .find(|it| it.key == key_str)
            .ok_or("secret not found")?;
        if summary.disabled {
            return Err("referenced secret is disabled");
        }
        if let Some(ref exp_str) = summary.expires_at {
            let exp = parse_rfc3339_micros(exp_str).map_err(|_| "invalid expiry timestamp")?;
            if exp <= now {
                return Err("referenced secret is expired");
            }
        }

        let DaemonResponse::RevealedSecret(revealed) = client
            .request_with_timeout(
                &DaemonRequest::RevealSecret {
                    db_path: canon_db.to_path_buf(),
                    vault_slug,
                    secret_id: summary.id,
                    version_num: None,
                },
                SHELL_EXPORT_TIMEOUT,
            )
            .await
            .map_err(|_| "daemon RevealSecret failed")?
        else {
            return Err("unexpected daemon RevealSecret response");
        };

        let secret = match uri.selector() {
            None => SecretBytes::from_slice(revealed.value.expose()),
            Some(VgSelector::Field(field_key)) => {
                let name = field_key.as_str();
                match name {
                    "value" => SecretBytes::from_slice(revealed.value.expose()),
                    "username" => match &summary.username {
                        Some(u) => SecretBytes::from_slice(u.as_bytes()),
                        None => return Err("secret has no username"),
                    },
                    "url" => match &summary.url {
                        Some(u) => SecretBytes::from_slice(u.as_bytes()),
                        None => return Err("secret has no url"),
                    },
                    "notes" => match &revealed.notes {
                        Some(n) => SecretBytes::from_slice(n.as_bytes()),
                        None => return Err("secret has no notes"),
                    },
                    other => match revealed.fields.iter().find(|f| f.field_key == other) {
                        Some(f) => SecretBytes::from_slice(f.value.as_bytes()),
                        None => return Err("secret field extraction failed"),
                    },
                }
            }
            Some(VgSelector::Attachment(_)) => {
                return Err("attachment selectors are not supported in shell export");
            }
        };
        if secret.expose().contains(&0) || std::str::from_utf8(secret.expose()).is_err() {
            return Err("secret value must be NUL-free valid UTF-8 for shell export");
        }
        out.push((env_key.clone(), secret));
    }

    Ok(out)
}

fn resolve_shell_db_path(root: &ArgMatches, cfg_db: Option<&str>) -> Option<PathBuf> {
    if let Some(raw) = cfg_db {
        let cfg = load_config_best_effort();
        if let Some(profile) = cfg.databases.get(raw) {
            return Some(profile.path.clone());
        }
        return Some(PathBuf::from(raw));
    }
    resolve_local_db_context(root).ok().map(|(p, _, _)| p)
}

fn emit_unset_only(shell: ShellKind, prev_exported: &[String]) -> Result<(), CliError> {
    if prev_exported.is_empty() && !shell.uses_json() {
        return Ok(());
    }
    let empty: BTreeMap<String, SecretBytes> = BTreeMap::new();
    emit_shell_diff(shell, prev_exported, &empty)
}

fn emit_shell_diff(
    shell: ShellKind,
    prev_exported: &[String],
    set_map: &BTreeMap<String, SecretBytes>,
) -> Result<(), CliError> {
    for k in set_map.keys() {
        validate_shell_env_var(k)?;
    }
    for k in prev_exported {
        validate_shell_env_var(k)?;
    }

    let unset_keys: Vec<String> = prev_exported
        .iter()
        .filter(|prev| !set_map.contains_key(prev.as_str()))
        .cloned()
        .collect();

    let exported_csv: String = set_map.keys().cloned().collect::<Vec<_>>().join(",");
    if exported_csv.len() > MAX_EXPORTED_VARS_BYTES {
        return Err(CliError::InvalidArgs(
            "exported variable list exceeds 16 KiB __VAELGUARD_EXPORTED limit".to_owned(),
        ));
    }
    let had_prev_exported = !prev_exported.is_empty();
    let has_new_exported = !set_map.is_empty();

    let capacity = estimate_shell_diff_capacity(
        shell,
        set_map,
        &unset_keys,
        &exported_csv,
        has_new_exported,
        had_prev_exported,
    );
    let mut buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(capacity));

    if shell.uses_json() {
        encode_shell_diff_json(
            &mut buf,
            set_map,
            &unset_keys,
            &exported_csv,
            has_new_exported,
            had_prev_exported,
        )?;
    } else if shell == ShellKind::Fish {
        encode_shell_diff_fish(
            &mut buf,
            set_map,
            &unset_keys,
            &exported_csv,
            has_new_exported,
            had_prev_exported,
        )?;
    } else {
        encode_shell_diff_posix(
            &mut buf,
            set_map,
            &unset_keys,
            &exported_csv,
            has_new_exported,
            had_prev_exported,
        )?;
    }

    write_stdout_bytes(&buf)
}

fn estimate_shell_diff_capacity(
    shell: ShellKind,
    set_map: &BTreeMap<String, SecretBytes>,
    unset_keys: &[String],
    exported_csv: &str,
    has_new_exported: bool,
    had_prev_exported: bool,
) -> usize {
    let mut cap = 64usize;
    if shell.uses_json() {
        for (k, sec) in set_map {
            // Worst-case JSON string escape (`\u00xx`, 6 bytes per byte) + quotes/colon/comma.
            cap = cap
                .saturating_add(k.len().saturating_mul(6))
                .saturating_add(sec.expose().len().saturating_mul(6))
                .saturating_add(8);
        }
        if has_new_exported {
            cap = cap
                .saturating_add(32)
                .saturating_add(exported_csv.len().saturating_mul(6));
        }
        for k in unset_keys {
            cap = cap
                .saturating_add(k.len().saturating_mul(6))
                .saturating_add(4);
        }
        if !has_new_exported && had_prev_exported {
            cap = cap.saturating_add(32);
        }
    } else if shell == ShellKind::Fish {
        for k in unset_keys {
            cap = cap.saturating_add(10).saturating_add(k.len());
        }
        for (k, sec) in set_map {
            cap = cap
                .saturating_add(16)
                .saturating_add(k.len())
                .saturating_add(sec.expose().len().saturating_mul(2));
        }
        if has_new_exported {
            cap = cap
                .saturating_add(40)
                .saturating_add(exported_csv.len().saturating_mul(2));
        } else if had_prev_exported {
            cap = cap.saturating_add(32);
        }
    } else {
        for k in unset_keys {
            cap = cap.saturating_add(10).saturating_add(k.len());
        }
        for (k, sec) in set_map {
            cap = cap
                .saturating_add(16)
                .saturating_add(k.len())
                .saturating_add(sec.expose().len().saturating_mul(4));
        }
        if has_new_exported {
            cap = cap
                .saturating_add(40)
                .saturating_add(exported_csv.len().saturating_mul(4));
        } else if had_prev_exported {
            cap = cap.saturating_add(36);
        }
    }
    cap
}

fn encode_shell_diff_json(
    buf: &mut Vec<u8>,
    set_map: &BTreeMap<String, SecretBytes>,
    unset_keys: &[String],
    exported_csv: &str,
    has_new_exported: bool,
    had_prev_exported: bool,
) -> Result<(), CliError> {
    buf.extend_from_slice(br#"{"set":{"#);
    let mut first_set = true;
    for (k, sec) in set_map {
        let val_str = std::str::from_utf8(sec.expose()).map_err(|_| {
            CliError::InvalidArgs(format!("env var '{k}' value is not valid UTF-8"))
        })?;
        if sec.expose().contains(&0) {
            return Err(CliError::InvalidArgs(format!(
                "env var '{k}' value contains NUL byte"
            )));
        }
        if !first_set {
            buf.push(b',');
        }
        first_set = false;
        serde_json::to_writer(&mut *buf, k)
            .map_err(|e| CliError::Json(format!("JSON encode failed: {e}")))?;
        buf.push(b':');
        serde_json::to_writer(&mut *buf, val_str)
            .map_err(|e| CliError::Json(format!("JSON encode failed: {e}")))?;
    }
    if has_new_exported {
        if !first_set {
            buf.push(b',');
        }
        buf.extend_from_slice(br#""__VAELGUARD_EXPORTED":"#);
        serde_json::to_writer(&mut *buf, exported_csv)
            .map_err(|e| CliError::Json(format!("JSON encode failed: {e}")))?;
    }
    buf.extend_from_slice(br#"},"unset":["#);
    let mut first_unset = true;
    for k in unset_keys {
        if !first_unset {
            buf.push(b',');
        }
        first_unset = false;
        serde_json::to_writer(&mut *buf, k)
            .map_err(|e| CliError::Json(format!("JSON encode failed: {e}")))?;
    }
    if !has_new_exported && had_prev_exported {
        if !first_unset {
            buf.push(b',');
        }
        buf.extend_from_slice(br#""__VAELGUARD_EXPORTED""#);
    }
    buf.extend_from_slice(b"]}\n");
    Ok(())
}

fn encode_shell_diff_fish(
    buf: &mut Vec<u8>,
    set_map: &BTreeMap<String, SecretBytes>,
    unset_keys: &[String],
    exported_csv: &str,
    has_new_exported: bool,
    had_prev_exported: bool,
) -> Result<(), CliError> {
    for k in unset_keys {
        let _ = writeln!(buf, "set -e {k};");
    }
    for (k, sec) in set_map {
        if sec.expose().contains(&0) || std::str::from_utf8(sec.expose()).is_err() {
            return Err(CliError::InvalidArgs(format!(
                "env var '{k}' value must be NUL-free valid UTF-8"
            )));
        }
        let _ = write!(buf, "set -gx {k} '");
        write_fish_single_quoted(buf, sec.expose());
        buf.extend_from_slice(b"';\n");
    }
    if has_new_exported {
        let _ = write!(buf, "set -gx __VAELGUARD_EXPORTED '");
        write_fish_single_quoted(buf, exported_csv.as_bytes());
        buf.extend_from_slice(b"';\n");
    } else if had_prev_exported {
        buf.extend_from_slice(b"set -e __VAELGUARD_EXPORTED;\n");
    }
    Ok(())
}

fn encode_shell_diff_posix(
    buf: &mut Vec<u8>,
    set_map: &BTreeMap<String, SecretBytes>,
    unset_keys: &[String],
    exported_csv: &str,
    has_new_exported: bool,
    had_prev_exported: bool,
) -> Result<(), CliError> {
    for k in unset_keys {
        let _ = writeln!(buf, "unset {k};");
    }
    for (k, sec) in set_map {
        if sec.expose().contains(&0) || std::str::from_utf8(sec.expose()).is_err() {
            return Err(CliError::InvalidArgs(format!(
                "env var '{k}' value must be NUL-free valid UTF-8"
            )));
        }
        let _ = write!(buf, "export {k}='");
        write_posix_single_quoted(buf, sec.expose());
        buf.extend_from_slice(b"';\n");
    }
    if has_new_exported {
        let _ = write!(buf, "export __VAELGUARD_EXPORTED='");
        write_posix_single_quoted(buf, exported_csv.as_bytes());
        buf.extend_from_slice(b"';\n");
    } else if had_prev_exported {
        buf.extend_from_slice(b"unset __VAELGUARD_EXPORTED;\n");
    }
    Ok(())
}

fn write_posix_single_quoted(out: &mut Vec<u8>, bytes: &[u8]) {
    for &b in bytes {
        if b == b'\'' {
            out.extend_from_slice(b"'\\''");
        } else {
            out.push(b);
        }
    }
}

fn write_fish_single_quoted(out: &mut Vec<u8>, bytes: &[u8]) {
    for &b in bytes {
        match b {
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\'' => out.extend_from_slice(b"\\'"),
            _ => out.push(b),
        }
    }
}

fn handle_shell_trust(args: &ArgMatches, json: bool) -> Result<(), CliError> {
    let target = args
        .get_one::<PathBuf>("path")
        .map_or_else(|| Path::new("."), PathBuf::as_path);
    let trust_path = default_shell_trust_path()?;
    let mut store = load_shell_trust_store(&trust_path)?;
    let now = floor_micros(Timestamp::now_utc())?;
    let (record, parsed_cfg) = store.trust_file(target, now)?;
    save_shell_trust_store(&trust_path, &store)?;

    let bindings: Vec<TrustBindingSummaryOut> = parsed_cfg
        .env
        .iter()
        .map(|(k, v)| {
            if v.starts_with("vg://") {
                TrustBindingSummaryOut {
                    name: sanitize_for_terminal(k),
                    kind: "vg_uri",
                    vg_uri: Some(sanitize_for_terminal(v)),
                }
            } else {
                TrustBindingSummaryOut {
                    name: sanitize_for_terminal(k),
                    kind: "literal",
                    vg_uri: None,
                }
            }
        })
        .collect();

    let out = ShellTrustOut {
        config_path: sanitize_for_terminal(&record.config_path.display().to_string()),
        sha256_hex: record.sha256_hex,
        trusted_at: record.trusted_at,
        db: parsed_cfg.db.as_deref().map(sanitize_for_terminal),
        vault: parsed_cfg.vault.as_deref().map(sanitize_for_terminal),
        bindings,
    };

    emit(json, &out, |v| {
        println!("Trusted {} (sha256={})", v.config_path, v.sha256_hex);
        if let Some(ref db) = v.db {
            println!("  db: {db}");
        }
        if let Some(ref vault) = v.vault {
            println!("  vault: {vault}");
        }
        for b in &v.bindings {
            if let Some(ref uri) = b.vg_uri {
                println!("  env {}: {uri}", b.name);
            } else {
                println!("  env {}: [literal redacted]", b.name);
            }
        }
    })
}

fn handle_shell_untrust(args: &ArgMatches, json: bool) -> Result<(), CliError> {
    let all = args.get_flag("all");
    let path_opt = args.get_one::<PathBuf>("path");
    if all && path_opt.is_some() {
        return Err(CliError::InvalidArgs(
            "cannot combine [path] with --all".to_owned(),
        ));
    }

    let trust_path = default_shell_trust_path()?;
    let mut store = load_shell_trust_store(&trust_path)?;
    let (removed, path_out) = if all {
        let had = !store.entries.is_empty();
        store.clear();
        (had, None)
    } else {
        let target = path_opt.map_or_else(|| Path::new("."), PathBuf::as_path);
        let removed = store.untrust_path(target);
        (
            removed,
            Some(sanitize_for_terminal(&target.display().to_string())),
        )
    };
    save_shell_trust_store(&trust_path, &store)?;

    let out = ShellUntrustOut {
        all,
        removed,
        path: path_out,
    };
    emit(json, &out, |v| {
        if v.all {
            println!("Cleared all trusted shell directories");
        } else if v.removed {
            println!("Untrusted {}", v.path.as_deref().unwrap_or("."));
        } else {
            println!(
                "No trust entry found for {}",
                v.path.as_deref().unwrap_or(".")
            );
        }
    })
}

async fn handle_shell_status(
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let target = match args.get_one::<PathBuf>("path") {
        Some(p) => p.clone(),
        None => std::env::current_dir()
            .map_err(|e| CliError::Io(format!("failed reading current_dir: {}", e.kind())))?,
    };

    let (config_path, trust_status) = match discover_shell_config(&target)? {
        Some(cfg_path) => {
            let raw = read_bounded_shell_config_bytes(&cfg_path)?;
            let trust_path = default_shell_trust_path()?;
            let store = load_shell_trust_store(&trust_path)?;
            let status_str = match store.check_bytes(&cfg_path, &raw) {
                ShellTrustStatus::Trusted => "trusted",
                ShellTrustStatus::Untrusted => "untrusted",
                ShellTrustStatus::Modified => "modified",
            };
            (
                Some(sanitize_for_terminal(&cfg_path.display().to_string())),
                status_str,
            )
        }
        None => (None, "none"),
    };

    let (exported_vars, exported_vars_valid) = match std::env::var("__VAELGUARD_EXPORTED") {
        Ok(raw) => match parse_exported_env_names(&raw) {
            Ok(names) => (names, true),
            Err(_) => (Vec::new(), false),
        },
        Err(_) => (Vec::new(), true),
    };

    let (daemon_running, daemon_fips_only, unlocked_dbs) = probe_daemon_status_brief(root).await;

    let out = ShellStatusOut {
        cwd: sanitize_for_terminal(&target.display().to_string()),
        config_path,
        trust_status,
        exported_vars,
        exported_vars_valid,
        daemon_running,
        daemon_fips_only,
        unlocked_dbs,
    };

    emit(json, &out, |s| {
        println!("cwd: {}", s.cwd);
        println!(
            "config: {} ({})",
            s.config_path
                .as_deref()
                .unwrap_or(&format!("no {SHELL_CONFIG_FILENAME} discovered")),
            s.trust_status
        );
        println!(
            "daemon: {} (fips_only={}, unlocked_dbs={})",
            if s.daemon_running {
                "running"
            } else {
                "stopped"
            },
            s.daemon_fips_only,
            s.unlocked_dbs.len()
        );
        if s.exported_vars_valid {
            if s.exported_vars.is_empty() {
                println!("exported_vars: (none)");
            } else {
                println!("exported_vars: {}", s.exported_vars.join(", "));
            }
        } else {
            println!("exported_vars: [invalid __VAELGUARD_EXPORTED]");
        }
    })
}

async fn probe_daemon_status_brief(root: &ArgMatches) -> (bool, bool, Vec<String>) {
    let Ok(runtime_dir) = resolve_runtime_dir(root) else {
        return (false, false, Vec::new());
    };
    let Ok(Ok(mut client)) = tokio::time::timeout(
        SHELL_STATUS_TIMEOUT,
        DaemonClient::connect_human_with_timeout(&runtime_dir, SHELL_STATUS_TIMEOUT),
    )
    .await
    else {
        return (false, false, Vec::new());
    };
    let Ok(Ok(DaemonResponse::Ping(status))) = tokio::time::timeout(
        SHELL_STATUS_TIMEOUT,
        client.request_with_timeout(&DaemonRequest::Ping, SHELL_STATUS_TIMEOUT),
    )
    .await
    else {
        return (false, false, Vec::new());
    };
    let dbs = status
        .unlocked_dbs
        .into_iter()
        .map(|p| sanitize_for_terminal(&p.display().to_string()))
        .collect();
    (true, status.fips_only, dbs)
}

fn sanitize_for_terminal(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() || c == '\x7f' {
                '?'
            } else {
                c
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Dynamic 7-shell completion generator walking `build_cli()` (zero extra deps)
// ---------------------------------------------------------------------------

struct CmdNode {
    path: Vec<String>,
    subcommands: Vec<String>,
    flags: Vec<String>,
    short_flags: Vec<char>,
}

fn collect_cmd_nodes(cmd: &Command, path: &[String], out: &mut Vec<CmdNode>) {
    let mut subcommands = Vec::new();
    for sub in cmd.get_subcommands() {
        if sub.is_hide_set() {
            continue;
        }
        subcommands.push(sub.get_name().to_owned());
        for alias in sub.get_visible_aliases() {
            subcommands.push(alias.to_owned());
        }
    }

    let mut flags = BTreeSet::new();
    let mut short_flags = BTreeSet::new();
    for arg in cmd.get_arguments() {
        if arg.is_hide_set() || arg.is_positional() {
            continue;
        }
        if let Some(long) = arg.get_long() {
            flags.insert(format!("--{long}"));
        }
        if let Some(short) = arg.get_short() {
            short_flags.insert(short);
        }
    }
    flags.insert("--help".to_owned());
    short_flags.insert('h');

    out.push(CmdNode {
        path: path.to_owned(),
        subcommands,
        flags: flags.into_iter().collect(),
        short_flags: short_flags.into_iter().collect(),
    });

    for sub in cmd.get_subcommands() {
        if sub.is_hide_set() {
            continue;
        }
        let mut child_path = path.to_owned();
        child_path.push(sub.get_name().to_owned());
        collect_cmd_nodes(sub, &child_path, out);
    }
}

/// Render a completion script for `shell` by walking `build_cli()`.
#[must_use]
pub fn render_completion_script(shell: ShellKind) -> String {
    let cli = build_cli();
    let mut nodes = Vec::new();
    collect_cmd_nodes(&cli, &[], &mut nodes);

    match shell {
        ShellKind::Bash => render_bash_completion(&nodes),
        ShellKind::Sh => render_sh_completion(&nodes),
        ShellKind::Zsh => render_zsh_completion(&cli),
        ShellKind::Fish => render_fish_completion(&cli),
        ShellKind::Nushell => render_nushell_completion(&cli),
        ShellKind::Pwsh | ShellKind::Powershell => render_pwsh_completion(&nodes),
    }
}

fn render_sh_completion(nodes: &[CmdNode]) -> String {
    use std::fmt::Write as _;
    let mut script = [
        "# POSIX sh does not support programmable tab completion.",
        "# Supported aliases: vaelguard, vg, vguard, vgd",
        ":",
        "",
    ]
    .join("\n");
    for node in nodes {
        if !node.path.is_empty() {
            let _ = writeln!(script, "# {}", node.path.join(" "));
        }
    }
    script
}

fn render_bash_completion(nodes: &[CmdNode]) -> String {
    use std::fmt::Write as _;
    let mut out = String::from(
        "_vaelguard_completions() {\n  local cur=\"${COMP_WORDS[COMP_CWORD]}\"\n  local path=\"\"\n  local i=1\n  while [ \"$i\" -lt \"$COMP_CWORD\" ]; do\n    case \"${COMP_WORDS[$i]}\" in\n      -*) ;;\n      *) path=\"${path:+${path}_}${COMP_WORDS[$i]}\" ;;\n    esac\n    i=$((i + 1))\n  done\n  local words=\"\"\n  case \"$path\" in\n",
    );
    for node in nodes {
        let key = node.path.join("_");
        let mut words: Vec<String> = node.subcommands.clone();
        words.extend(node.flags.iter().cloned());
        for s in &node.short_flags {
            words.push(format!("-{s}"));
        }
        let _ = writeln!(out, "    \"{key}\") words=\"{}\" ;;", words.join(" "));
    }
    out.push_str(
        "  esac\n  COMPREPLY=( $(compgen -W \"$words\" -- \"$cur\") )\n}\ncomplete -o default -F _vaelguard_completions vaelguard vg vguard vgd\n",
    );
    out
}

fn emit_zsh_fn(cmd: &Command, fn_name: &str, out: &mut String) {
    use std::fmt::Write as _;
    let _ = writeln!(out, "{fn_name}() {{");
    out.push_str("  local -a _cmds\n  _cmds=(\n");
    for sub in cmd.get_subcommands() {
        if sub.is_hide_set() {
            continue;
        }
        let about = sub
            .get_about()
            .map_or_default(|s| s.to_string().replace(['\'', ':'], " "));
        let _ = writeln!(out, "    '{}:{}'", sub.get_name(), about);
    }
    out.push_str("  )\n  _arguments -C \\\n");
    for arg in cmd.get_arguments() {
        if arg.is_hide_set() || arg.is_positional() {
            continue;
        }
        if let Some(long) = arg.get_long() {
            let _ = writeln!(out, "    '--{long}[{long}]' \\");
        }
    }
    if cmd.has_subcommands() {
        out.push_str("    '1:command:->cmds' \\\n    '*::arg:->args'\n");
        out.push_str("  case $state in\n    cmds)\n      _describe 'command' _cmds\n      ;;\n    args)\n      case $line[1] in\n");
        for sub in cmd.get_subcommands() {
            if sub.is_hide_set() {
                continue;
            }
            let child_fn = format!("{fn_name}_{}", sub.get_name().replace('-', "_"));
            let mut names = vec![sub.get_name().to_owned()];
            names.extend(sub.get_visible_aliases().map(str::to_owned));
            let _ = writeln!(out, "        {}) {child_fn} ;;", names.join("|"));
        }
        out.push_str("      esac\n      ;;\n  esac\n");
    } else {
        out.push_str("    '*:file:_files'\n");
    }
    out.push_str("}\n\n");
    for sub in cmd.get_subcommands() {
        if sub.is_hide_set() {
            continue;
        }
        let child_fn = format!("{fn_name}_{}", sub.get_name().replace('-', "_"));
        emit_zsh_fn(sub, &child_fn, out);
    }
}

fn render_zsh_completion(cli: &Command) -> String {
    let mut out = String::from("#compdef vaelguard vg vguard vgd\n\n");
    emit_zsh_fn(cli, "_vaelguard", &mut out);
    out.push_str("compdef _vaelguard vaelguard vg vguard vgd\n");
    out
}

fn emit_fish_cmd(cmd: &Command, bin: &str, ancestors: &[String], out: &mut String) {
    use std::fmt::Write as _;
    let cond = if ancestors.is_empty() {
        "__fish_use_subcommand".to_owned()
    } else {
        let chain: Vec<String> = ancestors
            .iter()
            .map(|a| format!("__fish_seen_subcommand_from {a}"))
            .collect();
        chain.join("; and ")
    };
    for arg in cmd.get_arguments() {
        if arg.is_hide_set() || arg.is_positional() {
            continue;
        }
        if let Some(long) = arg.get_long() {
            let short_opt = arg
                .get_short()
                .map_or_else(String::new, |s| format!(" -s {s}"));
            let _ = writeln!(out, "complete -c {bin} -n '{cond}' -l {long}{short_opt}");
        }
    }
    for sub in cmd.get_subcommands() {
        if sub.is_hide_set() {
            continue;
        }
        let _ = writeln!(
            out,
            "complete -c {bin} -f -n '{cond}' -a '{}'",
            sub.get_name()
        );
        for alias in sub.get_visible_aliases() {
            let _ = writeln!(out, "complete -c {bin} -f -n '{cond}' -a '{alias}'");
        }
        let mut next = ancestors.to_vec();
        next.push(sub.get_name().to_owned());
        emit_fish_cmd(sub, bin, &next, out);
    }
}

fn render_fish_completion(cli: &Command) -> String {
    let mut out = String::new();
    for bin in BINARY_NAMES {
        emit_fish_cmd(cli, bin, &[], &mut out);
    }
    out
}

fn emit_nu_cmd(cmd: &Command, prefix: &str, out: &mut String) {
    use std::fmt::Write as _;
    let _ = writeln!(out, "export extern \"{prefix}\" [");
    for arg in cmd.get_arguments() {
        if arg.is_hide_set() || arg.is_positional() {
            continue;
        }
        if let Some(long) = arg.get_long() {
            let short_part = arg
                .get_short()
                .map_or_else(String::new, |s| format!("(-{s})"));
            let ty = if matches!(
                arg.get_action(),
                clap::ArgAction::Set | clap::ArgAction::Append
            ) {
                ": string"
            } else {
                ""
            };
            let _ = writeln!(out, "  --{long}{short_part}{ty}");
        }
    }
    out.push_str("  ...rest: string\n]\n");
    for sub in cmd.get_subcommands() {
        if sub.is_hide_set() {
            continue;
        }
        let child = format!("{prefix} {}", sub.get_name());
        emit_nu_cmd(sub, &child, out);
    }
}

fn render_nushell_completion(cli: &Command) -> String {
    let mut out = String::new();
    for bin in BINARY_NAMES {
        emit_nu_cmd(cli, bin, &mut out);
    }
    out
}

fn render_pwsh_completion(nodes: &[CmdNode]) -> String {
    use std::fmt::Write as _;
    let mut out = String::from(
        "Register-ArgumentCompleter -Native -CommandName @('vaelguard', 'vg', 'vguard', 'vgd') -ScriptBlock {\n  param($wordToComplete, $commandAst, $cursorPosition)\n  $tokens = @()\n  for ($i = 1; $i -lt $commandAst.CommandElements.Count; $i++) {\n    $txt = $commandAst.CommandElements[$i].ToString()\n    if ($txt -notlike '-*' -and $txt -ne $wordToComplete) { $tokens += $txt }\n  }\n  $key = ($tokens -join ' ')\n  $map = @{\n",
    );
    for node in nodes {
        let key = node.path.join(" ");
        let mut words: Vec<String> = node.subcommands.clone();
        words.extend(node.flags.iter().cloned());
        for s in &node.short_flags {
            words.push(format!("-{s}"));
        }
        let quoted: Vec<String> = words.into_iter().map(|w| format!("'{w}'")).collect();
        let _ = writeln!(out, "    '{key}' = @({})", quoted.join(", "));
    }
    out.push_str(
        "  }\n  $cands = $map[$key]\n  if ($null -eq $cands) { return }\n  $cands | Where-Object { $_ -like \"$wordToComplete*\" } | ForEach-Object {\n    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n  }\n}\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_kind_aliases_parse() {
        assert_eq!(ShellKind::parse("bash").unwrap(), ShellKind::Bash);
        assert_eq!(ShellKind::parse("sh").unwrap(), ShellKind::Sh);
        assert_eq!(ShellKind::parse("zsh").unwrap(), ShellKind::Zsh);
        assert_eq!(ShellKind::parse("fish").unwrap(), ShellKind::Fish);
        assert_eq!(ShellKind::parse("nu").unwrap(), ShellKind::Nushell);
        assert_eq!(ShellKind::parse("nushell").unwrap(), ShellKind::Nushell);
        assert_eq!(ShellKind::parse("pwsh").unwrap(), ShellKind::Pwsh);
        assert_eq!(
            ShellKind::parse("powershell").unwrap(),
            ShellKind::Powershell
        );
        assert!(ShellKind::parse("tcsh").is_err());
    }

    #[test]
    fn hooks_and_completions_cover_all_7_shells_without_iex() {
        for shell in [
            ShellKind::Bash,
            ShellKind::Sh,
            ShellKind::Zsh,
            ShellKind::Fish,
            ShellKind::Nushell,
            ShellKind::Pwsh,
            ShellKind::Powershell,
        ] {
            let hook = render_hook_script(shell);
            assert_ne!(hook, "");
            assert!(!hook.contains("Invoke-Expression"));

            let comp = render_completion_script(shell);
            assert_ne!(comp, "");
            for bin in BINARY_NAMES {
                assert!(
                    comp.contains(bin),
                    "completion for {shell:?} missing binary {bin}"
                );
            }
        }

        let pwsh_hook = render_hook_script(ShellKind::Pwsh);
        assert!(pwsh_hook.contains("ConvertFrom-Json"));
        assert!(pwsh_hook.contains("Set-Item -LiteralPath \"Env:$k\""));
        assert!(pwsh_hook.contains("Remove-Item -LiteralPath \"Env:$k\""));
        assert!(pwsh_hook.contains("$LASTEXITCODE"));

        let nu_hook = render_hook_script(ShellKind::Nushell);
        assert!(nu_hook.contains("is-empty"));
        assert!(nu_hook.contains("from json"));
        assert!(nu_hook.contains("load-env"));
        assert!(nu_hook.contains("hide-env"));

        // M6: --fips propagates into all 7 shell hook scripts.
        for shell in [
            ShellKind::Bash,
            ShellKind::Sh,
            ShellKind::Zsh,
            ShellKind::Fish,
            ShellKind::Nushell,
            ShellKind::Pwsh,
            ShellKind::Powershell,
        ] {
            let fips_hook = render_hook_script_with_fips(shell, true);
            assert!(
                fips_hook.contains(&format!(
                    "vaelguard --fips shell export {}",
                    shell.cli_name()
                )),
                "missing --fips in hook for {shell:?}: {fips_hook}"
            );
        }
    }

    #[test]
    fn emit_shell_diff_rejects_oversized_exported_csv_before_output() {
        let mut set_map = BTreeMap::new();
        for i in 0..160 {
            let name = format!("VERY_LONG_EXPORTED_KEY_{i:03}_{}", "A".repeat(90));
            set_map.insert(name, SecretBytes::from_slice(b"val"));
        }
        let err = emit_shell_diff(ShellKind::Bash, &[], &set_map)
            .expect_err("oversized exported CSV must fail before emitting");
        assert!(matches!(err, CliError::InvalidArgs(_)));
    }

    #[test]
    fn estimate_shell_diff_capacity_avoids_reallocations_on_worst_case_escaping() {
        let mut set_map = BTreeMap::new();
        set_map.insert(
            "QUOTE_AND_NL".to_owned(),
            SecretBytes::from_slice(b"a'b'c\\d\ne\x01f'\"g"),
        );
        let unset = vec!["OLD_KEY".to_owned()];
        let csv = "QUOTE_AND_NL";

        for shell in [ShellKind::Bash, ShellKind::Fish, ShellKind::Pwsh] {
            let cap = estimate_shell_diff_capacity(shell, &set_map, &unset, csv, true, true);
            let mut buf = Zeroizing::new(Vec::with_capacity(cap));
            if shell.uses_json() {
                encode_shell_diff_json(&mut buf, &set_map, &unset, csv, true, true).unwrap();
            } else if shell == ShellKind::Fish {
                encode_shell_diff_fish(&mut buf, &set_map, &unset, csv, true, true).unwrap();
            } else {
                encode_shell_diff_posix(&mut buf, &set_map, &unset, csv, true, true).unwrap();
            }
            assert_eq!(
                buf.capacity(),
                cap,
                "buffer reallocated for {shell:?}: len={} cap={cap}",
                buf.len()
            );
        }
    }
}
