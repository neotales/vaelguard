//! Hardened `AgentExec` (`vg x`) runner and agent metadata/reveal handlers for `vgc_*` tokens.
//!
//! Security invariants:
//! - Rejects wildcards, relative paths, shells, and interpreters via [`AgentPolicyMatcher::validate_command_path`]
//!   AND verifies canonicalized symlink targets.
//! - Calls `cmd.env_clear()` and injects ONLY pinned safe `PATH`, allowlisted safe env vars, and
//!   explicitly authorized `vg://` secret bindings.
//! - Rejects any loader/interpreter/vault env var (`LD_*`, `DYLD_*`, `BASH_ENV`, `ENV`, `PYTHONPATH`,
//!   `NODE_OPTIONS`, `PERL5OPT`, `RUBYOPT`, `PSQLRC`, `VAELSGUARD_*`, `VG_*`, etc.) in both
//!   `extra_env` AND `-e` secret bindings.
//! - Evaluates `vgc_*` policy + increments `used_count` + writes `vault_audit` BEFORE spawning.
//! - Enforces `kill_on_drop(true)`, bounded timeout (`<= 300s`), and bounded stdout/stderr (`<= 256 KiB` each).

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use vaelsguard_client::{LocalVaultClient, extract_vg_field_from_payload};
use vaelsguard_core::api::ItemDetailDto;
use vaelsguard_core::{
    AgentCapability, AgentPolicyMatcher, Id, SecretBytes, SecretText, Timestamp, VaultStore, VgUri,
    floor_micros,
};
use zeroize::Zeroizing;

use crate::error::DaemonError;
use crate::protocol::{AgentEnvBinding, AgentExecOutput};

/// Maximum `AgentExec` child execution timeout in seconds (`300s`).
pub const MAX_EXEC_TIMEOUT_SECS: u64 = 300;
/// Maximum captured stdout or stderr bytes per `AgentExec` invocation (`256 KiB`).
pub const MAX_EXEC_OUTPUT_BYTES: usize = 262_144;

const PINNED_SAFE_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

const ALLOWLISTED_SAFE_ENV: &[&str] = &[
    "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TZ", "TMPDIR",
];

const BLOCKED_ENV_EXACT: &[&str] = &[
    "PATH",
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
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
];

const BLOCKED_ENV_PREFIXES: &[&str] = &[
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
];

/// Validate a target environment variable name and reject loader/interpreter/vault variables.
///
/// # Errors
/// Returns [`DaemonError::Forbidden`] or [`DaemonError::InvalidInput`] if invalid or blocked.
pub fn validate_target_env_var(name: &str) -> Result<(), DaemonError> {
    if name.is_empty() || name.len() > 128 {
        return Err(DaemonError::InvalidInput("invalid env var length"));
    }
    let bytes = name.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(DaemonError::InvalidInput("invalid env var characters"));
    }
    let upper = name.to_ascii_uppercase();
    if BLOCKED_ENV_EXACT.contains(&upper.as_str())
        || BLOCKED_ENV_PREFIXES
            .iter()
            .any(|pfx| upper.starts_with(pfx))
    {
        return Err(DaemonError::Forbidden(
            "env var blocked by loader/interpreter/vault security policy",
        ));
    }
    Ok(())
}

/// Validate a caller-supplied non-secret `extra_env` override against both the blocklist and strict allowlist.
///
/// # Errors
/// Returns [`DaemonError::Forbidden`] or [`DaemonError::InvalidInput`] if disallowed.
pub fn validate_extra_env_pair(name: &str, value: &str) -> Result<(), DaemonError> {
    validate_target_env_var(name)?;
    if !ALLOWLISTED_SAFE_ENV.contains(&name) {
        return Err(DaemonError::Forbidden(
            "caller env var not in safe allowlist",
        ));
    }
    if value.len() > 4096 || value.bytes().any(|b| b == 0) {
        return Err(DaemonError::InvalidInput("invalid env var value"));
    }
    Ok(())
}

/// Execute an allowlisted absolute binary with `vg://` secrets injected directly into child env
/// after verifying and consuming a `vgc_*` token (`can_use`).
///
/// # Errors
/// Returns [`DaemonError`] on policy denial, blocked env/program, missing item, or timeout.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub async fn execute_agent_exec(
    client: &LocalVaultClient,
    vault_slug: &str,
    token: &SecretText,
    bindings: &[AgentEnvBinding],
    program: &str,
    args: &[String],
    extra_env: &[(String, String)],
    cwd: Option<&PathBuf>,
    timeout_secs: u64,
) -> Result<AgentExecOutput, DaemonError> {
    if bindings.is_empty() || bindings.len() > 32 {
        return Err(DaemonError::InvalidInput(
            "AgentExec requires 1..=32 secret bindings",
        ));
    }
    if args.len() > 128
        || args
            .iter()
            .any(|a| a.len() > 4096 || a.bytes().any(|b| b == 0))
    {
        return Err(DaemonError::InvalidInput("invalid command arguments"));
    }
    if extra_env.len() > 64 {
        return Err(DaemonError::InvalidInput("too many extra env vars"));
    }
    if timeout_secs == 0 || timeout_secs > MAX_EXEC_TIMEOUT_SECS {
        return Err(DaemonError::InvalidInput("timeout_secs outside 1..=300"));
    }

    // 1. Validate command path (literal AND canonicalized target to block symlinks to shells/interpreters).
    AgentPolicyMatcher::validate_command_path(program)
        .map_err(|_| DaemonError::Forbidden("command path rejected by policy"))?;
    let canonical = std::fs::canonicalize(program)
        .map_err(|_| DaemonError::NotFound("executable path not found"))?;
    let canonical_str = canonical
        .to_str()
        .ok_or(DaemonError::InvalidInput("executable path must be UTF-8"))?;
    AgentPolicyMatcher::validate_command_path(canonical_str)
        .map_err(|_| DaemonError::Forbidden("canonical executable rejected by policy"))?;
    let meta = std::fs::symlink_metadata(&canonical)
        .map_err(|_| DaemonError::NotFound("executable metadata unavailable"))?;
    if !meta.file_type().is_file() {
        return Err(DaemonError::Forbidden("executable must be a regular file"));
    }

    // 2. Validate env names and extra_env allowlist BEFORE touching secrets.
    let mut seen_vars = std::collections::HashSet::with_capacity(bindings.len());
    for b in bindings {
        validate_target_env_var(&b.env_var)?;
        if !seen_vars.insert(b.env_var.as_str()) {
            return Err(DaemonError::InvalidInput("duplicate env var binding"));
        }
    }
    for (k, v) in extra_env {
        validate_extra_env_pair(k, v)?;
    }

    if let Some(dir) = cwd {
        let dir_meta = std::fs::metadata(dir)
            .map_err(|_| DaemonError::InvalidInput("invalid working directory"))?;
        if !dir_meta.is_dir() {
            return Err(DaemonError::InvalidInput("cwd is not a directory"));
        }
    }

    // 3. Resolve vault and items, checking active/unexpired state.
    let vault = client.get_vault_by_slug(vault_slug).await?;
    let now = floor_micros(Timestamp::now_utc())?;
    let mut parsed_bindings: Vec<(String, Id, Option<String>)> = Vec::with_capacity(bindings.len());
    for b in bindings {
        let uri = VgUri::parse(&b.vg_uri)?;
        if uri.vault_slug.as_str() != vault_slug {
            return Err(DaemonError::Forbidden(
                "cross-vault URI rejected for agent token",
            ));
        }
        let item = client
            .store()
            .get_item_by_path(client.tenant_id(), vault.id, uri.kind, &uri.path)
            .await
            .map_err(|e| match e {
                vaelsguard_core::StoreError::NotFound => DaemonError::Forbidden("access denied"),
                other => DaemonError::from(other),
            })?;
        if item.disabled || item.expires_at.is_some_and(|exp| exp <= now) {
            return Err(DaemonError::Forbidden("target item disabled or expired"));
        }
        parsed_bindings.push((b.env_var.clone(), item.id, uri.field));
    }

    // 4. Atomically evaluate policy (`can_use`, `allowed_commands`, `allowed_fields`) and consume 1 token use.
    let checks: Vec<(Id, AgentCapability, Option<&str>, Option<&str>)> = parsed_bindings
        .iter()
        .map(|(_, item_id, field)| {
            (
                *item_id,
                AgentCapability::UseSecret,
                field.as_deref(),
                Some(canonical_str),
            )
        })
        .collect();
    let _consume = client
        .verify_and_consume_agent_token_batch(vault.id, token, &checks)
        .await
        .map_err(|_| DaemonError::Forbidden("agent policy denied execution"))?;

    // 5. Decrypt secret values into zeroizing buffers only AFTER policy check + audit commit.
    let mut secret_envs: Vec<(String, Zeroizing<String>)> =
        Vec::with_capacity(parsed_bindings.len());
    for (env_var, item_id, field) in &parsed_bindings {
        let payload = client
            .reveal_item_payload_for_agent(vault.id, *item_id)
            .await?;
        let raw_bytes = extract_vg_field_from_payload(payload, field.as_deref())?;
        let text = std::str::from_utf8(raw_bytes.expose()).map_err(|_| {
            DaemonError::InvalidInput("secret field is not UTF-8 for env injection")
        })?;
        if text.bytes().any(|b| b == 0) {
            return Err(DaemonError::InvalidInput(
                "secret field contains NUL byte forbidden in env",
            ));
        }
        let mut z = Zeroizing::new(String::with_capacity(text.len()));
        z.push_str(text);
        secret_envs.push((env_var.clone(), z));
    }

    // 6. Spawn hardened child process with env_clear(), pinned PATH, kill_on_drop, and piped stdio.
    let mut cmd = tokio::process::Command::new(&canonical);
    cmd.env_clear()
        .env("PATH", PINNED_SAFE_PATH)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    for (k, v) in &secret_envs {
        cmd.env(k, v.as_str());
    }

    let mut child = cmd
        .spawn()
        .map_err(|_| DaemonError::Io("failed spawning allowlisted executable"))?;
    // Immediately drop/zeroize decrypted secret copies from daemon heap once passed to child spawn.
    drop(secret_envs);

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or(DaemonError::Io("missing child stdout"))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or(DaemonError::Io("missing child stderr"))?;

    let out_fut = async {
        let (out_res, err_res, status_res) = tokio::join!(
            read_bounded_stream(stdout_pipe, MAX_EXEC_OUTPUT_BYTES),
            read_bounded_stream(stderr_pipe, MAX_EXEC_OUTPUT_BYTES),
            child.wait(),
        );
        let (stdout, out_trunc) = out_res?;
        let (stderr, err_trunc) = err_res?;
        let status = status_res.map_err(|_| DaemonError::Io("failed waiting for child"))?;
        Ok::<AgentExecOutput, DaemonError>(AgentExecOutput {
            exit_code: status.code(),
            stdout,
            stderr,
            truncated: out_trunc || err_trunc,
        })
    };

    if let Ok(res) = Box::pin(tokio::time::timeout(
        Duration::from_secs(timeout_secs),
        out_fut,
    ))
    .await
    {
        res
    } else {
        let _ = child.kill().await;
        Err(DaemonError::Timeout("agent child execution timed out"))
    }
}

async fn read_bounded_stream<R: AsyncRead + Unpin>(
    mut stream: R,
    limit: usize,
) -> Result<(Vec<u8>, bool), DaemonError> {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|_| DaemonError::Io("failed reading child output"))?;
        if n == 0 {
            break;
        }
        if out.len() < limit {
            let take = n.min(limit - out.len());
            out.extend_from_slice(&buf[..take]);
            if take < n {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }
    Ok((out, truncated))
}

/// Evaluate `vgc_*` token for `AgentCapability::ReadMeta` and return non-secret item detail.
///
/// # Errors
/// Returns [`DaemonError::Forbidden`] if token or policy denies `ReadMeta`.
pub async fn execute_agent_read_meta(
    client: &LocalVaultClient,
    vault_slug: &str,
    token: &SecretText,
    vg_uri: &str,
) -> Result<ItemDetailDto, DaemonError> {
    let uri = VgUri::parse(vg_uri)?;
    if uri.vault_slug.as_str() != vault_slug {
        return Err(DaemonError::Forbidden(
            "cross-vault URI rejected for agent token",
        ));
    }
    let vault = client.get_vault_by_slug(vault_slug).await?;
    let item = client
        .store()
        .get_item_by_path(client.tenant_id(), vault.id, uri.kind, &uri.path)
        .await
        .map_err(|e| match e {
            vaelsguard_core::StoreError::NotFound => DaemonError::Forbidden("access denied"),
            other => DaemonError::from(other),
        })?;
    let now = floor_micros(Timestamp::now_utc())?;
    if item.disabled || item.expires_at.is_some_and(|exp| exp <= now) {
        return Err(DaemonError::Forbidden("target item disabled or expired"));
    }

    let _ = client
        .verify_and_consume_agent_token(
            vault.id,
            item.id,
            token,
            AgentCapability::ReadMeta,
            uri.field.as_deref(),
            None,
        )
        .await
        .map_err(|_| DaemonError::Forbidden("agent policy denied metadata read"))?;

    Ok(client.get_item(vault.id, item.id).await?)
}

/// Evaluate `vgc_*` token for `AgentCapability::ReadSecret` and reveal the requested field bytes.
///
/// `can_use = true, can_reveal = false` MUST fail with [`DaemonError::Forbidden`].
///
/// # Errors
/// Returns [`DaemonError::Forbidden`] if token or policy denies `ReadSecret`.
pub async fn execute_agent_reveal(
    client: &LocalVaultClient,
    vault_slug: &str,
    token: &SecretText,
    vg_uri: &str,
) -> Result<SecretBytes, DaemonError> {
    let uri = VgUri::parse(vg_uri)?;
    if uri.vault_slug.as_str() != vault_slug {
        return Err(DaemonError::Forbidden(
            "cross-vault URI rejected for agent token",
        ));
    }
    let vault = client.get_vault_by_slug(vault_slug).await?;
    let item = client
        .store()
        .get_item_by_path(client.tenant_id(), vault.id, uri.kind, &uri.path)
        .await
        .map_err(|e| match e {
            vaelsguard_core::StoreError::NotFound => DaemonError::Forbidden("access denied"),
            other => DaemonError::from(other),
        })?;
    let now = floor_micros(Timestamp::now_utc())?;
    if item.disabled || item.expires_at.is_some_and(|exp| exp <= now) {
        return Err(DaemonError::Forbidden("target item disabled or expired"));
    }

    let _ = client
        .verify_and_consume_agent_token(
            vault.id,
            item.id,
            token,
            AgentCapability::ReadSecret,
            uri.field.as_deref(),
            None,
        )
        .await
        .map_err(|_| DaemonError::Forbidden("agent policy denied secret reveal"))?;

    let payload = client
        .reveal_item_payload_for_agent(vault.id, item.id)
        .await?;
    Ok(extract_vg_field_from_payload(
        payload,
        uri.field.as_deref(),
    )?)
}
