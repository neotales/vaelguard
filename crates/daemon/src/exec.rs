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
use vaelguard_client::LocalVaultClient;
use vaelguard_core::api::SecretDetailDto;
use vaelguard_core::{
    AgentCapability, AgentPolicyMatcher, CanonicalSelector, Id, SecretBytes, SecretText, Timestamp,
    VaultSecret, VgAuthority, VgUri, floor_micros, resolve_selector,
};
use zeroize::Zeroizing;

use crate::error::DaemonError;
use crate::protocol::{AgentEnvBinding, AgentExecOutput, MAX_EXEC_COMBINED_OUTPUT_BYTES};
use crate::server::secret_detail_dto;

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
        require_uri_vault(&uri, vault_slug)?;
        parsed_uris.push((b.env_var.clone(), uri));
    }

    // 2. Authenticate vgc_* token hash & active status BEFORE touching disk paths (canonicalize / metadata).
    let vault = client
        .vault()
        .await
        .map_err(|_| DaemonError::Forbidden("access denied"))?;
    if vault.slug.as_str() != vault_slug {
        return Err(DaemonError::Forbidden("access denied"));
    }
    client
        .verify_agent_token_precheck(token)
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

    // 4. Resolve items by canonical `SecretKey`, check active/unexpired state,
    // and resolve the canonical selector for policy evaluation. The store
    // transaction then matches `group_id`/`include_subgroups`, `secret_id`,
    // `path_pattern`, tag key/value, `allowed_fields`, `can_use`, and
    // `allowed_commands` against this exact target. An `ssh` secret's primary
    // value is evaluated as `private_key` (excluded from `"*"`), preserving
    // the pre-Mark-2 wildcard guard for private key material.
    let now = floor_micros(Timestamp::now_utc())?;
    let mut parsed_bindings: Vec<(String, VgUri, Id, String)> =
        Vec::with_capacity(parsed_uris.len());
    for (env_var, uri) in parsed_uris {
        let (item, policy_field) = resolve_agent_target(client, &uri, true).await?;
        if item.disabled
            || item.deleted_at.is_some()
            || item.expires_at.is_some_and(|exp| exp <= now)
        {
            return Err(DaemonError::Forbidden("access denied"));
        }
        parsed_bindings.push((env_var, uri, item.id, policy_field));
    }

    // 5. Atomically evaluate policy (`can_use`, `allowed_commands`, `allowed_fields`) and consume 1 token use.
    let checks: Vec<(Id, AgentCapability, Option<&str>, Option<&str>)> = parsed_bindings
        .iter()
        .map(|(_, _, item_id, policy_field)| {
            (
                *item_id,
                AgentCapability::UseSecret,
                Some(policy_field.as_str()),
                Some(canonical_str),
            )
        })
        .collect();
    let _consume = client
        .verify_and_consume_agent_token_batch(token, &checks)
        .await
        .map_err(|_| DaemonError::Forbidden("access denied"))?;

    // 6. Decrypt secret values into zeroizing buffers only AFTER policy check + audit commit.
    // `resolve_vg_uri` is the exact decrypt path used by
    // `LocalVaultClient::resolve_vg_uri_for_agent` after its consume; doing the
    // consume here (with the `private_key` field mapping above) preserves the
    // wildcard guard that the client's canonical `value` name would bypass
    // for `ssh` secrets. Attachment selectors were already rejected above.
    let mut secret_envs: Vec<(String, Zeroizing<String>)> =
        Vec::with_capacity(parsed_bindings.len());
    for (env_var, uri, _, _) in &parsed_bindings {
        let raw_bytes = client.resolve_vg_uri(uri).await?;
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

/// Reject any non-`Vault` authority (including `~<mount>` URIs) and any
/// slug other than the caller-requested singleton vault slug.
fn require_uri_vault(uri: &VgUri, vault_slug: &str) -> Result<(), DaemonError> {
    match uri.authority() {
        VgAuthority::Vault(slug) if slug.as_str() == vault_slug => Ok(()),
        _ => Err(DaemonError::Forbidden(
            "cross-vault URI rejected for agent token",
        )),
    }
}

/// Canonical policy field name for a resolved selector.
///
/// For non-`ssh` secrets this is the canonical selector string (`value`,
/// `username`, `url`, `notes`, or the custom field key). For an `ssh`
/// secret's primary value it is `private_key`, which
/// [`AgentPolicyMatcher::allows_field`] excludes from `"*"` — preserving the
/// wildcard guard for private key material. Metadata reads pass
/// `map_private_key = false` (detail DTOs never carry the value).
fn policy_field_name(
    secret: &VaultSecret,
    canonical: &CanonicalSelector,
    map_private_key: bool,
) -> String {
    if map_private_key && secret.secret_type == "ssh" && *canonical == CanonicalSelector::Value {
        "private_key".to_owned()
    } else {
        canonical.to_string()
    }
}

/// Resolve a `vg://` target for an agent token: load the secret by canonical
/// `SecretKey`, reject trashed targets and attachment selectors, canonicalize
/// the selector through the pinned template, and map it to a policy field.
async fn resolve_agent_target(
    client: &LocalVaultClient,
    uri: &VgUri,
    map_private_key: bool,
) -> Result<(VaultSecret, String), DaemonError> {
    let item = client
        .get_secret_by_key(uri.key())
        .await
        .map_err(|_| DaemonError::Forbidden("access denied"))?;
    if item.deleted_at.is_some() {
        return Err(DaemonError::Forbidden("access denied"));
    }
    let template = client
        .get_template(&item.secret_type, item.template_revision)
        .await
        .map_err(|_| DaemonError::Forbidden("access denied"))?;
    let fields = client
        .list_secret_fields(item.id)
        .await
        .map_err(|_| DaemonError::Forbidden("access denied"))?;
    let custom_keys: Vec<vaelguard_core::FieldKey> =
        fields.iter().map(|f| f.field_key.clone()).collect();
    let canonical = resolve_selector(&template, uri.selector(), &custom_keys)
        .map_err(|_| DaemonError::Forbidden("access denied"))?;
    if matches!(canonical, CanonicalSelector::Attachment(_)) {
        return Err(DaemonError::Forbidden("access denied"));
    }
    let policy_field = policy_field_name(&item, &canonical, map_private_key);
    Ok((item, policy_field))
}

fn agent_target_is_active(item: &VaultSecret, now: vaelguard_core::Timestamp) -> bool {
    !item.disabled && item.deleted_at.is_none() && item.expires_at.is_none_or(|exp| exp > now)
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
    require_uri_vault(&uri, vault_slug)?;
    let vault = client
        .vault()
        .await
        .map_err(|_| DaemonError::Forbidden("access denied"))?;
    if vault.slug.as_str() != vault_slug {
        return Err(DaemonError::Forbidden("access denied"));
    }
    client
        .verify_agent_token_precheck(token)
        .await
        .map_err(|_| DaemonError::Forbidden("access denied"))?;
    // Metadata only: evaluate `allowed_fields` against the canonical selector
    // without the `private_key` mapping (detail DTOs carry no field values).
    let (item, policy_field) = resolve_agent_target(client, &uri, false).await?;
    let now = floor_micros(Timestamp::now_utc())?;
    if !agent_target_is_active(&item, now) {
        return Err(DaemonError::Forbidden("access denied"));
    }

    let _ = client
        .verify_and_consume_agent_token(
            item.id,
            token,
            AgentCapability::ReadMeta,
            Some(policy_field.as_str()),
            None,
        )
        .await
        .map_err(|_| DaemonError::Forbidden("access denied"))?;

    secret_detail_dto(client, &item).await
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
    require_uri_vault(&uri, vault_slug)?;
    let vault = client
        .vault()
        .await
        .map_err(|_| DaemonError::Forbidden("access denied"))?;
    if vault.slug.as_str() != vault_slug {
        return Err(DaemonError::Forbidden("access denied"));
    }
    client
        .verify_agent_token_precheck(token)
        .await
        .map_err(|_| DaemonError::Forbidden("access denied"))?;
    let (item, policy_field) = resolve_agent_target(client, &uri, true).await?;
    let now = floor_micros(Timestamp::now_utc())?;
    if !agent_target_is_active(&item, now) {
        return Err(DaemonError::Forbidden("access denied"));
    }

    let _ = client
        .verify_and_consume_agent_token(
            item.id,
            token,
            AgentCapability::ReadSecret,
            Some(policy_field.as_str()),
            None,
        )
        .await
        .map_err(|_| DaemonError::Forbidden("access denied"))?;

    // Exact equivalent of `resolve_vg_uri_for_agent`'s post-consume decrypt,
    // retaining the `private_key` policy-field mapping above.
    Ok(client.resolve_vg_uri(&uri).await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vaelguard_core::{FieldKey, PathSegment};

    fn secret_of_type(secret_type: &str) -> VaultSecret {
        let now = floor_micros(Timestamp::now_utc()).expect("now");
        VaultSecret {
            id: Id::now_v7(),
            vault_id: Id::now_v7(),
            group_id: None,
            group_slot: vaelguard_core::slot_for_optional(None),
            leaf_key: PathSegment::parse("item").expect("leaf"),
            secret_type: secret_type.to_owned(),
            template_revision: 1,
            url: None,
            url_origin: None,
            username: None,
            sort_order: 0,
            icon_id: None,
            row_version: 1,
            created_at: now,
            updated_at: now,
            deleted_at: None,
            expires_at: None,
            disabled: false,
            created_by_kind: vaelguard_core::ActorKind::User,
            created_by_id: None,
            updated_by_kind: vaelguard_core::ActorKind::User,
            updated_by_id: None,
            value_cipher: vec![1],
            value_seal_id: Id::now_v7(),
            value_key_id: Id::now_v7(),
            value_outer_key_id: None,
            notes_cipher: None,
            notes_seal_id: None,
            notes_key_id: None,
            notes_outer_key_id: None,
        }
    }

    #[test]
    fn policy_field_name_maps_ssh_value_to_private_key() {
        let ssh = secret_of_type("ssh");
        assert_eq!(
            policy_field_name(&ssh, &CanonicalSelector::Value, true),
            "private_key"
        );
        // Metadata reads keep the canonical name (no value is disclosed).
        assert_eq!(
            policy_field_name(&ssh, &CanonicalSelector::Value, false),
            "value"
        );
        let public_key =
            CanonicalSelector::CustomField(FieldKey::parse("public_key").expect("field key"));
        assert_eq!(policy_field_name(&ssh, &public_key, true), "public_key");

        let login = secret_of_type("login");
        assert_eq!(
            policy_field_name(&login, &CanonicalSelector::Value, true),
            "value"
        );
        assert_eq!(
            policy_field_name(&login, &CanonicalSelector::Username, true),
            "username"
        );

        // `"*"` must not satisfy the mapped `private_key` field, while an
        // explicit `private_key` allow does.
        assert!(!AgentPolicyMatcher::allows_field(
            &["*".to_owned()],
            Some("private_key")
        ));
        assert!(AgentPolicyMatcher::allows_field(
            &["private_key".to_owned()],
            Some("private_key")
        ));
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
