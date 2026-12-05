//! Hardened `AgentExec` (`vg x`) runner and agent metadata/reveal handlers for `vgc_*` tokens.
//!
//! Security invariants:
//! - Rejects wildcards, relative paths, shells, and interpreters via [`AgentPolicyMatcher::validate_command_path`]
//!   AND verifies canonicalized symlink targets.
//! - Calls `cmd.env_clear()` and injects ONLY pinned safe `PATH`, allowlisted safe env vars, and
//!   explicitly authorized `vg://` secret bindings.
//! - Rejects any loader/interpreter/vault env var (`LD_*`, `DYLD_*`, `BASH_ENV`, `ENV`, `PYTHONPATH`,
//!   `NODE_OPTIONS`, `PERL5OPT`, `RUBYOPT`, `PSQLRC`, `VAELGUARD_*`, `VG_*`, etc.) in both
//!   `extra_env` AND `-e` secret bindings.
//! - Evaluates `vgc_*` policy + increments `used_count` + writes `vault_audit` BEFORE spawning.
//! - Enforces `kill_on_drop(true)`, bounded timeout (`<= 300s`), and bounded stdout/stderr (`<= 256 KiB` each).

use std::collections::HashSet;
use std::fmt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use vaelguard_client::{LocalVaultClient, extract_vg_field_from_payload};
use vaelguard_core::api::SecretDetailDto;
use vaelguard_core::{
    AgentCapability, AgentPolicyMatcher, Id, KeyBodyFormat, KeyVisibility, Payload, SecretBytes,
    SecretText, Timestamp, VaultSecretKind, VaultStore, VgUri, floor_micros,
};
use zeroize::Zeroizing;

use crate::error::DaemonError;
use crate::protocol::{AgentEnvBinding, AgentExecOutput, MAX_EXEC_COMBINED_OUTPUT_BYTES};

/// Maximum `AgentExec` child execution timeout in seconds (`300s`).
pub const MAX_EXEC_TIMEOUT_SECS: u64 = 300;
/// Maximum combined stdout + stderr bytes per `AgentExec` invocation (`MAX_FRAME_PAYLOAD_BYTES - 64`).
pub const MAX_EXEC_OUTPUT_BYTES: usize = MAX_EXEC_COMBINED_OUTPUT_BYTES;

#[cfg(not(windows))]
const PINNED_SAFE_PATH: &str = "/usr/local/bin:/usr/bin:/bin";
#[cfg(windows)]
const PINNED_SAFE_PATH: &str = r"C:\Windows\System32;C:\Windows";

const ALLOWLISTED_SAFE_ENV: &[&str] = &["LANG", "LC_ALL", "LC_CTYPE", "TERM", "TZ"];

const BLOCKED_ENV_EXACT: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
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
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "DOCKER_CONFIG",
    "KUBECONFIG",
    "SSH_ASKPASS",
    "CARGO_HOME",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "DENO_DIR",
    "BUN_INSTALL",
    "GOPATH",
    "GOENV",
    "FPATH",
    "DOTNET_STARTUP_HOOKS",
    "COR_PROFILER",
    "CORECLR_PROFILER",
    "SHELL",
    "PWD",
    "OLDPWD",
    "SHLVL",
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
    "VAELGUARD_",
    "__VAELGUARD_",
    "BASH_FUNC_",
    "VG_",
    "VGC_",
    "AWS_",
    "NPM_CONFIG_",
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
    if value.len() > 4096
        || value.bytes().any(|b| b < 0x20 || b == 0x7F)
        || value.chars().any(char::is_control)
    {
        return Err(DaemonError::InvalidInput("invalid env var value"));
    }
    if name == "TZ"
        && (value.starts_with(':')
            || value.starts_with('/')
            || value.contains("..")
            || value.contains('\\'))
    {
        return Err(DaemonError::Forbidden(
            "TZ filesystem path override is disallowed",
        ));
    }
    Ok(())
}

/// Pre-authorized, pre-decrypted `AgentExec` invocation ready to spawn AFTER releasing the
/// daemon `unlocked` state mutex.
pub struct PreparedAgentExec {
    canonical: PathBuf,
    args: Vec<String>,
    extra_env: Vec<(String, String)>,
    cwd: Option<PathBuf>,
    timeout_secs: u64,
    secret_envs: Vec<(String, Zeroizing<String>)>,
}

impl fmt::Debug for PreparedAgentExec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedAgentExec")
            .field("canonical", &self.canonical)
            .field("args_len", &self.args.len())
            .field("secret_envs_len", &self.secret_envs.len())
            .field("timeout_secs", &self.timeout_secs)
            .finish_non_exhaustive()
    }
}

/// Authenticate `vgc_*` token, validate command/env policies, consume 1 token use, and decrypt
/// authorized secret bindings into zeroizing buffers while holding the unlocked DB client.
///
/// Must be paired with [`spawn_and_wait_agent_exec`] AFTER dropping the daemon `unlocked` mutex.
///
/// # Errors
/// Returns [`DaemonError`] on policy denial, blocked env/program, missing item, or auth failure.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub async fn prepare_agent_exec(
    client: &LocalVaultClient,
    vault_slug: &str,
    token: &SecretText,
    bindings: &[AgentEnvBinding],
    program: &str,
    args: &[String],
    extra_env: &[(String, String)],
    cwd: Option<&PathBuf>,
    timeout_secs: u64,
) -> Result<PreparedAgentExec, DaemonError> {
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

    // 1. Pure syntactic validation BEFORE any filesystem or DB probes.
    AgentPolicyMatcher::validate_command_path(program)
        .map_err(|_| DaemonError::Forbidden("command path rejected by policy"))?;

    let mut seen_binding_vars = HashSet::with_capacity(bindings.len());
    for b in bindings {
        validate_target_env_var(&b.env_var)?;
        let upper = b.env_var.to_ascii_uppercase();
        if ALLOWLISTED_SAFE_ENV.contains(&upper.as_str()) {
            return Err(DaemonError::Forbidden(
                "secret binding cannot target allowlisted safe env var",
            ));
        }
        if !seen_binding_vars.insert(upper) {
            return Err(DaemonError::InvalidInput("duplicate env var binding"));
        }
    }
    let mut seen_extra_vars = HashSet::with_capacity(extra_env.len());
    for (k, v) in extra_env {
        validate_extra_env_pair(k, v)?;
        let upper = k.to_ascii_uppercase();
        if seen_binding_vars.contains(&upper) {
            return Err(DaemonError::InvalidInput(
                "secret binding collides with extra_env",
            ));
        }
        if !seen_extra_vars.insert(upper) {
            return Err(DaemonError::InvalidInput("duplicate extra_env var"));
        }
    }

    let mut parsed_uris = Vec::with_capacity(bindings.len());
    for b in bindings {
        let uri = VgUri::parse(&b.vg_uri)?;
        if uri.vault_slug.as_str() != vault_slug {
            return Err(DaemonError::Forbidden(
                "cross-vault URI rejected for agent token",
            ));
        }
        parsed_uris.push((b.env_var.clone(), uri));
    }

    // 2. Authenticate vgc_* token hash & active status BEFORE touching disk paths (canonicalize / metadata).
    let vault = client
        .get_vault_by_slug(vault_slug)
        .await
        .map_err(|_| DaemonError::Forbidden("access denied"))?;
    client
        .verify_agent_token_precheck(vault.id, token)
        .await
        .map_err(|_| DaemonError::Forbidden("access denied"))?;

    // 3. Canonicalize program (literal AND canonicalized target) and check cwd metadata AFTER auth.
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

    if let Some(dir) = cwd {
        let dir_meta = std::fs::metadata(dir)
            .map_err(|_| DaemonError::InvalidInput("invalid working directory"))?;
        if !dir_meta.is_dir() {
            return Err(DaemonError::InvalidInput("cwd is not a directory"));
        }
    }

    // 4. Resolve items, check active/unexpired state, and resolve policy field names (protecting Key private_key).
    let now = floor_micros(Timestamp::now_utc())?;
    let mut parsed_bindings: Vec<(String, Id, Option<String>, Option<String>)> =
        Vec::with_capacity(parsed_uris.len());
    for (env_var, uri) in parsed_uris {
        let item = client
            .store()
            .get_secret_by_path(client.tenant_id(), vault.id, uri.kind, &uri.path)
            .await
            .map_err(|_| DaemonError::Forbidden("access denied"))?;
        if item.disabled || item.expires_at.is_some_and(|exp| exp <= now) {
            return Err(DaemonError::Forbidden("access denied"));
        }
        let policy_field = if item.secret_kind == VaultSecretKind::Key {
            let km = client
                .store()
                .read_key_meta(client.tenant_id(), vault.id, item.id)
                .await
                .map_err(|_| DaemonError::Forbidden("access denied"))?;
            if km.visibility == KeyVisibility::Private && uri.field.as_deref() != Some("public_key")
            {
                Some("private_key".to_owned())
            } else {
                uri.field.clone()
            }
        } else {
            uri.field.clone()
        };
        parsed_bindings.push((env_var, item.id, uri.field, policy_field));
    }

    // 5. Atomically evaluate policy (`can_use`, `allowed_commands`, `allowed_fields`) and consume 1 token use.
    let checks: Vec<(Id, AgentCapability, Option<&str>, Option<&str>)> = parsed_bindings
        .iter()
        .map(|(_, item_id, _, policy_field)| {
            (
                *item_id,
                AgentCapability::UseSecret,
                policy_field.as_deref(),
                Some(canonical_str),
            )
        })
        .collect();
    let _consume = client
        .verify_and_consume_agent_token_batch(vault.id, token, &checks)
        .await
        .map_err(|_| DaemonError::Forbidden("access denied"))?;

    // 6. Decrypt secret values into zeroizing buffers only AFTER policy check + audit commit.
    let mut secret_envs: Vec<(String, Zeroizing<String>)> =
        Vec::with_capacity(parsed_bindings.len());
    for (env_var, secret_id, extract_field, policy_field) in &parsed_bindings {
        let payload = client
            .reveal_secret_payload_for_agent(vault.id, *secret_id)
            .await?;
        if payload_contains_private_key(&payload)
            && extract_field.as_deref() != Some("public_key")
            && policy_field.as_deref() != Some("private_key")
        {
            return Err(DaemonError::Forbidden("access denied"));
        }
        let raw_bytes = extract_vg_field_from_payload(payload, extract_field.as_deref())?;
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

    Ok(PreparedAgentExec {
        canonical,
        args: args.to_vec(),
        extra_env: extra_env.to_vec(),
        cwd: cwd.cloned(),
        timeout_secs,
        secret_envs,
    })
}

#[cfg(any(windows, test))]
fn windows_spawn_program_path(canonical_str: &str) -> &str {
    if let Some(stripped) = canonical_str.strip_prefix(r"\\?\") {
        let bytes = stripped.as_bytes();
        if stripped.len() < 260
            && bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
        {
            return stripped;
        }
    }
    canonical_str
}

/// Spawn the canonicalized executable from [`PreparedAgentExec`] with `env_clear()`, pinned `PATH`,
/// `kill_on_drop(true)`, and bounded combined stdout+stderr capture (`<= MAX_EXEC_OUTPUT_BYTES`).
///
/// Must be called AFTER dropping the daemon `unlocked` lock so concurrent requests never block.
///
/// # Errors
/// Returns [`DaemonError`] on spawn failure, stream read failure, or timeout.
pub async fn spawn_and_wait_agent_exec(
    prepared: PreparedAgentExec,
) -> Result<AgentExecOutput, DaemonError> {
    let PreparedAgentExec {
        canonical,
        args,
        extra_env,
        cwd,
        timeout_secs,
        secret_envs,
    } = prepared;

    #[cfg(windows)]
    let spawn_path: PathBuf = canonical
        .to_str()
        .map(windows_spawn_program_path)
        .map_or_else(|| canonical.clone(), PathBuf::from);
    #[cfg(not(windows))]
    let spawn_path = canonical;

    let mut cmd = tokio::process::Command::new(&spawn_path);
    cmd.env_clear()
        .env("PATH", PINNED_SAFE_PATH)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(dir) = cwd.as_ref() {
        cmd.current_dir(dir);
    }
    for (k, v) in &extra_env {
        cmd.env(k, v);
    }
    for (k, v) in &secret_envs {
        cmd.env(k, v.as_str());
    }

    let mut child = cmd
        .spawn()
        .map_err(|_| DaemonError::Io("failed spawning allowlisted executable"))?;
    // Immediately drop Command and decrypted secret copies from daemon heap once spawned.
    drop(cmd);
    drop(secret_envs);

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or(DaemonError::Io("missing child stdout"))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or(DaemonError::Io("missing child stderr"))?;
    let remaining_budget = Arc::new(AtomicUsize::new(MAX_EXEC_OUTPUT_BYTES));

    let out_fut = async {
        let (out_res, err_res, status_res) = tokio::join!(
            read_bounded_stream(stdout_pipe, Arc::clone(&remaining_budget)),
            read_bounded_stream(stderr_pipe, Arc::clone(&remaining_budget)),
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
        let _ = child.wait().await;
        Err(DaemonError::Timeout("agent child execution timed out"))
    }
}

/// Execute an allowlisted absolute binary with `vg://` secrets injected directly into child env
/// after verifying and consuming a `vgc_*` token (`can_use`).
///
/// # Errors
/// Returns [`DaemonError`] on policy denial, blocked env/program, missing item, or timeout.
#[allow(clippy::too_many_arguments)]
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
    let prepared = prepare_agent_exec(
        client,
        vault_slug,
        token,
        bindings,
        program,
        args,
        extra_env,
        cwd,
        timeout_secs,
    )
    .await?;
    spawn_and_wait_agent_exec(prepared).await
}

async fn read_bounded_stream<R: AsyncRead + Unpin>(
    mut stream: R,
    remaining_budget: Arc<AtomicUsize>,
) -> Result<(Zeroizing<Vec<u8>>, bool), DaemonError> {
    const CHUNK_CAP: usize = 8192;
    let mut chunks: Vec<Zeroizing<Box<[u8]>>> = Vec::new();
    let mut total_len: usize = 0;
    let mut truncated = false;
    let mut scratch = Zeroizing::new(vec![0u8; CHUNK_CAP].into_boxed_slice());
    loop {
        let n = stream
            .read(&mut scratch)
            .await
            .map_err(|_| DaemonError::Io("failed reading child output"))?;
        if n == 0 {
            break;
        }
        let mut take = 0usize;
        let _ = remaining_budget.try_update(Ordering::AcqRel, Ordering::Acquire, |avail| {
            let grant = n.min(avail);
            take = grant;
            Some(avail - grant)
        });
        if take > 0 {
            let mut chunk = Zeroizing::new(vec![0u8; take].into_boxed_slice());
            chunk.copy_from_slice(&scratch[..take]);
            chunks.push(chunk);
            total_len = total_len.saturating_add(take);
        }
        if take < n {
            truncated = true;
        }
    }
    let mut out = Zeroizing::new(Vec::with_capacity(total_len));
    for chunk in chunks {
        out.extend_from_slice(&chunk);
    }
    Ok((out, truncated))
}

fn payload_contains_private_key(payload: &Payload) -> bool {
    let inner = match payload {
        Payload::Extended { inner, .. } => inner.as_ref(),
        other => other,
    };
    match inner {
        Payload::Key(k) => {
            k.visibility == KeyVisibility::Private
                || matches!(
                    &k.format,
                    KeyBodyFormat::SshParsed {
                        private: Some(_),
                        ..
                    }
                )
                || matches!(
                    &k.format,
                    KeyBodyFormat::Unified(u) if u.private_key.is_some()
                )
        }
        _ => false,
    }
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
) -> Result<SecretDetailDto, DaemonError> {
    let uri = VgUri::parse(vg_uri)?;
    if uri.vault_slug.as_str() != vault_slug {
        return Err(DaemonError::Forbidden(
            "cross-vault URI rejected for agent token",
        ));
    }
    let vault = client
        .get_vault_by_slug(vault_slug)
        .await
        .map_err(|_| DaemonError::Forbidden("access denied"))?;
    client
        .verify_agent_token_precheck(vault.id, token)
        .await
        .map_err(|_| DaemonError::Forbidden("access denied"))?;
    let item = client
        .store()
        .get_secret_by_path(client.tenant_id(), vault.id, uri.kind, &uri.path)
        .await
        .map_err(|_| DaemonError::Forbidden("access denied"))?;
    let now = floor_micros(Timestamp::now_utc())?;
    if item.disabled || item.expires_at.is_some_and(|exp| exp <= now) {
        return Err(DaemonError::Forbidden("access denied"));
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
        .map_err(|_| DaemonError::Forbidden("access denied"))?;

    Ok(client.get_secret(vault.id, item.id).await?)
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
    let vault = client
        .get_vault_by_slug(vault_slug)
        .await
        .map_err(|_| DaemonError::Forbidden("access denied"))?;
    client
        .verify_agent_token_precheck(vault.id, token)
        .await
        .map_err(|_| DaemonError::Forbidden("access denied"))?;
    let item = client
        .store()
        .get_secret_by_path(client.tenant_id(), vault.id, uri.kind, &uri.path)
        .await
        .map_err(|_| DaemonError::Forbidden("access denied"))?;
    let now = floor_micros(Timestamp::now_utc())?;
    if item.disabled || item.expires_at.is_some_and(|exp| exp <= now) {
        return Err(DaemonError::Forbidden("access denied"));
    }

    let policy_field = if item.secret_kind == VaultSecretKind::Key {
        let km = client
            .store()
            .read_key_meta(client.tenant_id(), vault.id, item.id)
            .await
            .map_err(|_| DaemonError::Forbidden("access denied"))?;
        if km.visibility == KeyVisibility::Private && uri.field.as_deref() != Some("public_key") {
            Some("private_key".to_owned())
        } else {
            uri.field.clone()
        }
    } else {
        uri.field.clone()
    };

    let _ = client
        .verify_and_consume_agent_token(
            vault.id,
            item.id,
            token,
            AgentCapability::ReadSecret,
            policy_field.as_deref(),
            None,
        )
        .await
        .map_err(|_| DaemonError::Forbidden("access denied"))?;

    let payload = client
        .reveal_secret_payload_for_agent(vault.id, item.id)
        .await?;
    if payload_contains_private_key(&payload)
        && uri.field.as_deref() != Some("public_key")
        && policy_field.as_deref() != Some("private_key")
    {
        return Err(DaemonError::Forbidden("access denied"));
    }
    Ok(extract_vg_field_from_payload(
        payload,
        uri.field.as_deref(),
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vaelguard_core::{
        KeyBody, KeyBytes, KeyKind, KeyUsage, SshKeyAlg, SshPrivateKey, UnifiedKeyMaterial,
    };

    #[test]
    fn payload_contains_private_key_checks_decrypted_payload() {
        let priv_raw = Payload::Key(KeyBody {
            key_usage: KeyUsage::Signing,
            visibility: KeyVisibility::Private,
            algorithm: "ed25519".to_owned(),
            format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(b"secret")),
        });
        assert!(payload_contains_private_key(&priv_raw));

        let priv_ext = Payload::Extended {
            inner: Box::new(Payload::Key(KeyBody {
                key_usage: KeyUsage::Ssh,
                visibility: KeyVisibility::Private,
                algorithm: "ssh-ed25519".to_owned(),
                format: KeyBodyFormat::SshParsed {
                    alg: SshKeyAlg::Ed25519,
                    pub_blob: vec![1, 2, 3],
                    comment: String::new(),
                    private: Some(SshPrivateKey::Ed25519 {
                        seed: KeyBytes::new([0x11; 32]),
                    }),
                },
            })),
            custom_fields: vec![],
            hotp: None,
            urls: vec![],
            notes: SecretBytes::new(Vec::new()),
        };
        assert!(payload_contains_private_key(&priv_ext));

        let priv_unified = Payload::Key(KeyBody {
            key_usage: KeyUsage::Symmetric,
            visibility: KeyVisibility::Public,
            algorithm: "symmetric-256".to_owned(),
            format: KeyBodyFormat::Unified(UnifiedKeyMaterial {
                key_kind: KeyKind::Symmetric256,
                public_key: None,
                private_key: Some(SecretBytes::from_slice(&[0x42; 32])),
                comment: String::new(),
            }),
        });
        assert!(payload_contains_private_key(&priv_unified));

        let pub_only = Payload::Key(KeyBody {
            key_usage: KeyUsage::Ssh,
            visibility: KeyVisibility::Public,
            algorithm: "ssh-ed25519".to_owned(),
            format: KeyBodyFormat::SshParsed {
                alg: SshKeyAlg::Ed25519,
                pub_blob: vec![1, 2, 3],
                comment: String::new(),
                private: None,
            },
        });
        assert!(!payload_contains_private_key(&pub_only));
        assert!(matches!(
            validate_target_env_var("RUSTC_WORKSPACE_WRAPPER"),
            Err(DaemonError::Forbidden(_))
        ));
    }

    #[test]
    fn windows_spawn_program_path_strips_short_verbatim_drive_paths() {
        assert_eq!(
            windows_spawn_program_path(r"\\?\C:\Program Files\App\tool.exe"),
            r"C:\Program Files\App\tool.exe"
        );
        assert_eq!(
            windows_spawn_program_path(r"C:\Program Files\App\tool.exe"),
            r"C:\Program Files\App\tool.exe"
        );
        assert_eq!(
            windows_spawn_program_path(r"\\?\UNC\server\share\tool.exe"),
            r"\\?\UNC\server\share\tool.exe"
        );
        let long_path = format!(r"\\?\C:\{}\tool.exe", "a".repeat(255));
        assert_eq!(windows_spawn_program_path(&long_path), long_path);
    }
}
