//! Pure agent authorization policy matcher and evaluator (`deny > allow`, fail-closed).

use std::collections::HashSet;

use crate::store::StoreError;
use crate::types::{GrantEffect, Id, VaultAgentPolicy, VaultAgentToken};
use crate::uri::VaultPath;

/// Maximum number of bound policy IDs per [`VaultAgentToken`] (`32`).
pub const MAX_AGENT_POLICIES_PER_TOKEN: usize = 32;
/// Maximum number of `allowed_fields` entries per [`VaultAgentPolicy`] (`64`).
pub const MAX_AGENT_ALLOWED_FIELDS: usize = 64;
/// Maximum number of `allowed_commands` entries per [`VaultAgentPolicy`] (`64`).
pub const MAX_AGENT_ALLOWED_COMMANDS: usize = 64;
/// Maximum byte length of `allowed_fields` JSON (`16 KiB`).
pub const MAX_AGENT_FIELDS_JSON_BYTES: usize = 16_384;
/// Maximum byte length of `allowed_commands` JSON (`16 KiB`).
pub const MAX_AGENT_COMMANDS_JSON_BYTES: usize = 16_384;
/// Maximum byte length of a `path_pattern` (`1024`).
pub const MAX_AGENT_PATH_PATTERN_BYTES: usize = 1024;
/// Maximum byte length of a command path (`1024`).
pub const MAX_AGENT_COMMAND_BYTES: usize = 1024;

const BANNED_SHELLS_AND_INTERPRETERS: &[&str] = &[
    "sh",
    "bash",
    "rbash",
    "dash",
    "zsh",
    "fish",
    "ash",
    "ksh",
    "mksh",
    "csh",
    "tcsh",
    "nu",
    "elvish",
    "busybox",
    "cmd",
    "powershell",
    "powershell_ise",
    "pwsh",
    "wscript",
    "cscript",
    "mshta",
    "env",
    "printenv",
    "py",
    "python",
    "python2",
    "python3",
    "wsl",
    "node",
    "nodejs",
    "perl",
    "ruby",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "php",
    "lua",
    "luajit",
    "deno",
    "bun",
    "expect",
    "tclsh",
    "xargs",
    "timeout",
    "stdbuf",
    "nohup",
];

const VERSIONED_INTERPRETER_PREFIXES: &[&str] = &[
    "python", "perl", "ruby", "node", "nodejs", "php", "lua", "luajit", "bash", "rbash", "zsh",
    "ksh", "mksh", "pwsh",
];

fn is_versioned_interpreter(stem: &str, base: &str) -> bool {
    let Some(rest) = stem.strip_prefix(base) else {
        return false;
    };
    let rest = rest.strip_prefix('-').unwrap_or(rest);
    rest.as_bytes().first().is_some_and(u8::is_ascii_digit)
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// Requested capability evaluated against [`VaultAgentPolicy`] rules.
///
/// `UseSecret` (`vg x`) NEVER implies `ReadSecret` (`reveal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AgentCapability {
    /// Inject secret into an allowlisted child command without revealing plaintext (`can_use`).
    UseSecret,
    /// Read non-secret item/folder metadata (`can_read_meta`).
    ReadMeta,
    /// Decrypt and return secret plaintext to caller (`can_reveal`).
    ReadSecret,
    /// Create or update vault items (`can_write`).
    Write,
}

impl AgentCapability {
    /// Stable audit/string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UseSecret => "use_secret",
            Self::ReadMeta => "read_meta",
            Self::ReadSecret => "read_secret",
            Self::Write => "write",
        }
    }

    const fn granted_by(self, policy: &VaultAgentPolicy) -> bool {
        match self {
            Self::UseSecret => policy.can_use,
            Self::ReadMeta => policy.can_read_meta,
            Self::ReadSecret => policy.can_reveal,
            Self::Write => policy.can_write,
        }
    }
}

/// Target secret context supplied to [`evaluate_agent_policies`].
#[derive(Debug, Clone)]
pub struct AgentPolicyEvalContext<'a> {
    /// Target tenant ID.
    pub tenant_id: Id,
    /// Target vault ID.
    pub vault_id: Id,
    /// Target secret ID (`None` only for vault/folder-level `ReadMeta` or `Write` checks).
    pub secret_id: Option<Id>,
    /// Target secret path (`None` only when `secret_id` is `None`).
    pub secret_path: Option<&'a VaultPath>,
    /// Target secret's direct `folder_id` followed by all upward ancestor folder IDs (`depth <= 64`,
    /// including trashed ancestors so trashing cannot detach a parent `deny`).
    pub folder_ancestors: &'a [Id],
    /// Indexed `(tag_key, tag_value)` pairs for the target secret (`""` for plain tags).
    pub tags: &'a [(String, String)],
    /// Requested capability.
    pub capability: AgentCapability,
    /// Requested field name (e.g. `"password"`, `"private_key"`, or `None` for primary/metadata).
    pub field_name: Option<&'a str>,
    /// Canonical absolute command path when `capability == AgentCapability::UseSecret`.
    pub command: Option<&'a str>,
}

/// Result of evaluating an agent token and its bound policies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentPolicyDecision {
    /// Whether access is granted (`Allow`) or denied (`Deny`).
    pub effect: GrantEffect,
    /// Policy ID that granted (for `Allow`) or denied/failed-closed (for `Deny`), if identifiable.
    pub matched_policy_id: Option<Id>,
}

fn validate_posix_command_path(cmd: &str) -> Result<&str, StoreError> {
    if !cmd.starts_with('/')
        || cmd.ends_with('/')
        || cmd.contains("//")
        || cmd.bytes().any(|b| b <= 0x20 || b == 0x7F)
        || cmd.chars().any(|c| c.is_control() || c.is_whitespace())
        || cmd.contains([
            '*', '?', '[', ']', '{', '}', '$', '`', ';', '&', '|', '<', '>', '(', ')', '\'', '"',
            '\\', '!', '~',
        ])
    {
        return Err(StoreError::Invalid);
    }
    for seg in cmd[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(StoreError::Invalid);
        }
    }
    Ok(cmd.rsplit('/').next().unwrap_or(""))
}

#[cfg(any(windows, test))]
fn validate_windows_command_path(cmd: &str) -> Result<&str, StoreError> {
    let rest = cmd.strip_prefix(r"\\?\").unwrap_or(cmd);
    let bytes = rest.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(StoreError::Invalid);
    }
    let tail = &rest[3..];
    if tail.is_empty()
        || tail.ends_with('\\')
        || tail.ends_with(' ')
        || tail.contains("\\\\")
        || tail.bytes().any(|b| b < 0x20 || b == 0x7F)
        || tail
            .chars()
            .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
        || tail.contains([
            '*', '?', '[', ']', '{', '}', '$', '`', ';', '&', '|', '<', '>', '(', ')', '\'', '"',
            '!', '~', '/', ':',
        ])
    {
        return Err(StoreError::Invalid);
    }
    for seg in tail.split('\\') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.ends_with('.') || seg.ends_with(' ') {
            return Err(StoreError::Invalid);
        }
    }
    Ok(tail.rsplit('\\').next().unwrap_or(""))
}

/// Stateless matcher helpers for [`VaultAgentPolicy`] predicates.
pub struct AgentPolicyMatcher;

impl AgentPolicyMatcher {
    /// Validate a non-regex `path_pattern` (`1..=1024` bytes; exact path, `"*"`, `"**"`,
    /// `"<prefix>/*"`, or `"<prefix>/**"`).
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] if the pattern contains `?`, control/NUL bytes,
    /// invalid segments, or unsupported wildcard positions.
    pub fn validate_path_pattern(pattern: &str) -> Result<(), StoreError> {
        if pattern.is_empty()
            || pattern.len() > MAX_AGENT_PATH_PATTERN_BYTES
            || pattern.bytes().any(|b| b < 0x20 || b == 0x7F)
            || pattern.chars().any(char::is_control)
            || pattern.contains(['?', '[', ']', '\\', '#'])
        {
            return Err(StoreError::Invalid);
        }
        if pattern == "*" || pattern == "**" {
            return Ok(());
        }
        if let Some(prefix) = pattern.strip_suffix("/**") {
            VaultPath::parse(prefix).map_err(|_| StoreError::Invalid)?;
            if prefix.contains('*') {
                return Err(StoreError::Invalid);
            }
            return Ok(());
        }
        if let Some(prefix) = pattern.strip_suffix("/*") {
            VaultPath::parse(prefix).map_err(|_| StoreError::Invalid)?;
            if prefix.contains('*') {
                return Err(StoreError::Invalid);
            }
            return Ok(());
        }
        if pattern.contains('*') {
            return Err(StoreError::Invalid);
        }
        VaultPath::parse(pattern).map_err(|_| StoreError::Invalid)?;
        Ok(())
    }

    /// Match a validated `path_pattern` against `path` in strict linear time (zero backtracking).
    #[must_use]
    pub fn matches_path(pattern: &str, path: &VaultPath) -> bool {
        if Self::validate_path_pattern(pattern).is_err() {
            return false;
        }
        let p = path.as_str();
        if pattern == "**" {
            return true;
        }
        if pattern == "*" {
            return !p.contains('/');
        }
        if let Some(prefix) = pattern.strip_suffix("/**") {
            return p == prefix
                || (p.starts_with(prefix) && p.as_bytes().get(prefix.len()) == Some(&b'/'));
        }
        if let Some(prefix) = pattern.strip_suffix("/*") {
            if let Some(rest) = p.strip_prefix(prefix).and_then(|r| r.strip_prefix('/')) {
                return !rest.is_empty() && !rest.contains('/');
            }
            return false;
        }
        p == pattern
    }

    /// Validate a canonical absolute executable path for `allowed_commands` or `AgentExec`.
    ///
    /// Bans wildcards (`*`, `?`), relative paths, shell metacharacters, traversal segments,
    /// whitespace (outside Windows drive paths), and default shells/interpreters/wrappers (`sh`,
    /// `bash*`, `dash`, `zsh*`, `fish`, `cmd`, `powershell`, `pwsh*`, `wscript`, `cscript`, `mshta`,
    /// `env`, `printenv`, `python*`, `node*`, `perl*`, `ruby*`, `php*`, `lua*`, `luajit*`, `deno`,
    /// `bun`, `expect`, `tclsh`, `xargs`, `timeout`, `stdbuf`, `nohup`, `awk`, with optional
    /// `.exe`/`.bat`/`.cmd`/`.ps1`/`.vbs`/`.wsf`/`.hta`/`.com` suffixes).
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] if validation fails.
    pub fn validate_command_path(cmd: &str) -> Result<(), StoreError> {
        if cmd.is_empty() || cmd.len() > MAX_AGENT_COMMAND_BYTES {
            return Err(StoreError::Invalid);
        }

        #[cfg(windows)]
        let basename = if cmd.starts_with('/') {
            validate_posix_command_path(cmd)?
        } else {
            validate_windows_command_path(cmd)?
        };

        #[cfg(not(windows))]
        let basename = validate_posix_command_path(cmd)?;

        if is_banned_command_basename(basename) {
            return Err(StoreError::Invalid);
        }
        Ok(())
    }

    /// Match whether `field_name` is permitted by `allowed_fields` for an `Allow` rule.
    ///
    /// `"private_key"` is **excluded** from `"*"` and must be explicitly listed.
    #[must_use]
    pub fn allows_field(allowed_fields: &[String], field_name: Option<&str>) -> bool {
        match field_name {
            Some("private_key") => allowed_fields.iter().any(|f| f == "private_key"),
            Some(name) => allowed_fields.iter().any(|f| f == name || f == "*"),
            None => allowed_fields.iter().any(|f| f == "*"),
        }
    }

    /// Match whether `field_name` is covered by a `Deny` rule's `allowed_fields`.
    ///
    /// An empty `allowed_fields` on a `Deny` rule OR `field_name: None` (whole-item access)
    /// denies **all** fields / item access.
    #[must_use]
    pub fn denies_field(denied_fields: &[String], field_name: Option<&str>) -> bool {
        if denied_fields.is_empty() {
            return true;
        }
        match field_name {
            Some(name) => denied_fields.iter().any(|f| f == name || f == "*"),
            None => true,
        }
    }

    /// Check whether `policy`'s scope predicates (`vault_id`, `folder_id`, `secret_id`,
    /// `path_pattern`, `tag_key`/`tag_value`) match `ctx`.
    #[must_use]
    pub fn matches_scope(policy: &VaultAgentPolicy, ctx: &AgentPolicyEvalContext<'_>) -> bool {
        if policy.tenant_id != ctx.tenant_id || policy.vault_id != ctx.vault_id {
            return false;
        }
        if let Some(target_secret) = policy.secret_id
            && ctx.secret_id != Some(target_secret)
        {
            return false;
        }
        if let Some(target_folder) = policy.folder_id {
            let folder_match = if policy.include_subfolders {
                ctx.folder_ancestors.contains(&target_folder)
            } else {
                ctx.folder_ancestors.first().copied() == Some(target_folder)
            };
            if !folder_match {
                return false;
            }
        }
        if let Some(pattern) = &policy.path_pattern {
            let Some(secret_path) = ctx.secret_path else {
                return false;
            };
            if !Self::matches_path(pattern, secret_path) {
                return false;
            }
        }
        if let Some(req_key) = &policy.tag_key {
            let tag_match = match &policy.tag_value {
                Some(req_val) => ctx.tags.iter().any(|(k, v)| k == req_key && v == req_val),
                None => ctx.tags.iter().any(|(k, _)| k == req_key),
            };
            if !tag_match {
                return false;
            }
        }
        true
    }
}

/// Validate all structural bounds of a [`VaultAgentPolicy`] before persistence.
///
/// # Errors
/// Returns [`StoreError::Invalid`] if any field, pattern, or command violates policy rules.
pub fn validate_agent_policy(policy: &VaultAgentPolicy) -> Result<(), StoreError> {
    if policy.name.is_empty()
        || policy.name.len() > 128
        || policy.name.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(StoreError::Invalid);
    }
    if policy
        .description
        .as_ref()
        .is_some_and(|d| d.len() > 512 || d.bytes().any(|b| b < 0x20 || b == 0x7F))
    {
        return Err(StoreError::Invalid);
    }
    if let Some(pat) = &policy.path_pattern {
        AgentPolicyMatcher::validate_path_pattern(pat)?;
    }
    if policy.tag_value.is_some() && policy.tag_key.is_none() {
        return Err(StoreError::Invalid);
    }
    if let Some(k) = &policy.tag_key {
        crate::types::validate_tag_key(k)?;
    }
    if let Some(v) = &policy.tag_value {
        crate::types::validate_tag_value(v)?;
    }
    validate_allowed_fields_slice(&policy.allowed_fields)?;
    validate_allowed_commands_slice(&policy.allowed_commands)?;
    Ok(())
}

/// Validate `allowed_fields` slice (`<= 64` entries, `1..=128` bytes each, no NUL/control).
///
/// # Errors
/// Returns [`StoreError::Invalid`] on bound or character violations.
pub fn validate_allowed_fields_slice(fields: &[String]) -> Result<(), StoreError> {
    if fields.len() > MAX_AGENT_ALLOWED_FIELDS {
        return Err(StoreError::Invalid);
    }
    for f in fields {
        if f.is_empty()
            || f.len() > 128
            || f.bytes().any(|b| b < 0x20 || b == 0x7F)
            || f.chars().any(char::is_control)
        {
            return Err(StoreError::Invalid);
        }
    }
    Ok(())
}

/// Validate `allowed_commands` slice (`<= 64` entries, canonical absolute non-shell paths).
///
/// # Errors
/// Returns [`StoreError::Invalid`] if any command fails validation.
pub fn validate_allowed_commands_slice(cmds: &[String]) -> Result<(), StoreError> {
    if cmds.len() > MAX_AGENT_ALLOWED_COMMANDS {
        return Err(StoreError::Invalid);
    }
    for cmd in cmds {
        AgentPolicyMatcher::validate_command_path(cmd)?;
    }
    Ok(())
}

/// Serialize `allowed_fields` into validated JSON (`<= 16_384` bytes).
///
/// # Errors
/// Returns [`StoreError::Invalid`] on bound or serialization failure.
pub fn encode_agent_allowed_fields(fields: &[String]) -> Result<String, StoreError> {
    validate_allowed_fields_slice(fields)?;
    let json = serde_json::to_string(fields).map_err(|_| StoreError::Invalid)?;
    if json.len() > MAX_AGENT_FIELDS_JSON_BYTES {
        return Err(StoreError::Invalid);
    }
    Ok(json)
}

/// Parse `vault_agent_policy.allowed_fields` JSON strictly, failing closed on corruption.
///
/// # Errors
/// Returns [`StoreError::CorruptAcl`] on malformed JSON or bound violations.
pub fn parse_agent_allowed_fields(json: &str) -> Result<Vec<String>, StoreError> {
    if json.len() < 2 || json.len() > MAX_AGENT_FIELDS_JSON_BYTES {
        return Err(StoreError::CorruptAcl);
    }
    let fields: Vec<String> = serde_json::from_str(json).map_err(|_| StoreError::CorruptAcl)?;
    validate_allowed_fields_slice(&fields).map_err(|_| StoreError::CorruptAcl)?;
    Ok(fields)
}

/// Serialize `allowed_commands` into validated JSON (`<= 16_384` bytes).
///
/// # Errors
/// Returns [`StoreError::Invalid`] on bound or validation failure.
pub fn encode_agent_allowed_commands(cmds: &[String]) -> Result<String, StoreError> {
    validate_allowed_commands_slice(cmds)?;
    let json = serde_json::to_string(cmds).map_err(|_| StoreError::Invalid)?;
    if json.len() > MAX_AGENT_COMMANDS_JSON_BYTES {
        return Err(StoreError::Invalid);
    }
    Ok(json)
}

/// Parse `vault_agent_policy.allowed_commands` JSON strictly, failing closed on corruption or
/// disallowed commands/wildcards/shells.
///
/// # Errors
/// Returns [`StoreError::CorruptAcl`] on malformed JSON or validation failure.
pub fn parse_agent_allowed_commands(json: &str) -> Result<Vec<String>, StoreError> {
    if json.len() < 2 || json.len() > MAX_AGENT_COMMANDS_JSON_BYTES {
        return Err(StoreError::CorruptAcl);
    }
    let cmds: Vec<String> = serde_json::from_str(json).map_err(|_| StoreError::CorruptAcl)?;
    validate_allowed_commands_slice(&cmds).map_err(|_| StoreError::CorruptAcl)?;
    Ok(cmds)
}

/// Evaluate `token.policy_ids` against `policies` and `ctx`, enforcing:
/// - Fail-closed if `token.policy_ids` is empty or any referenced policy is missing, wrong vault/tenant, or revoked.
/// - `UseSecret` NEVER implies `ReadSecret`.
/// - `allowed_commands` requires canonical absolute non-shell paths; banned shells/wildcards always fail.
/// - `"private_key"` is excluded from `"*"` in `allowed_fields`.
/// - Disabling a bound `Deny` policy fails closed (cannot silently lift a `Deny` rule).
/// - Strict `deny > allow`.
#[must_use]
pub fn evaluate_agent_policies(
    token: &VaultAgentToken,
    policies: &[VaultAgentPolicy],
    ctx: &AgentPolicyEvalContext<'_>,
) -> AgentPolicyDecision {
    if token.tenant_id != ctx.tenant_id
        || token.vault_id != ctx.vault_id
        || token.policy_ids.is_empty()
        || token.policy_ids.len() > MAX_AGENT_POLICIES_PER_TOKEN
    {
        return AgentPolicyDecision {
            effect: GrantEffect::Deny,
            matched_policy_id: None,
        };
    }

    if matches!(
        ctx.capability,
        AgentCapability::UseSecret | AgentCapability::ReadSecret
    ) && (ctx.secret_id.is_none() || ctx.secret_path.is_none())
    {
        return AgentPolicyDecision {
            effect: GrantEffect::Deny,
            matched_policy_id: None,
        };
    }

    if ctx.capability != AgentCapability::UseSecret && ctx.command.is_some() {
        return AgentPolicyDecision {
            effect: GrantEffect::Deny,
            matched_policy_id: None,
        };
    }

    if let Some(cmd) = ctx.command
        && AgentPolicyMatcher::validate_command_path(cmd).is_err()
    {
        return AgentPolicyDecision {
            effect: GrantEffect::Deny,
            matched_policy_id: None,
        };
    }

    if ctx.capability == AgentCapability::UseSecret && ctx.command.is_none() {
        return AgentPolicyDecision {
            effect: GrantEffect::Deny,
            matched_policy_id: None,
        };
    }

    let bound = match resolve_bound_policies(token, policies, ctx) {
        Ok(b) => b,
        Err(deny) => return deny,
    };

    if let Some(deny) = find_matching_deny(policies, ctx) {
        return deny;
    }

    match find_matching_allow(&bound, ctx) {
        Some(pol) => AgentPolicyDecision {
            effect: GrantEffect::Allow,
            matched_policy_id: Some(pol.id),
        },
        None => AgentPolicyDecision {
            effect: GrantEffect::Deny,
            matched_policy_id: None,
        },
    }
}

fn resolve_bound_policies<'a>(
    token: &VaultAgentToken,
    policies: &'a [VaultAgentPolicy],
    ctx: &AgentPolicyEvalContext<'_>,
) -> Result<Vec<&'a VaultAgentPolicy>, AgentPolicyDecision> {
    let mut bound = Vec::with_capacity(token.policy_ids.len());
    let mut seen = HashSet::with_capacity(token.policy_ids.len());
    for pid in &token.policy_ids {
        if !seen.insert(*pid) {
            return Err(AgentPolicyDecision {
                effect: GrantEffect::Deny,
                matched_policy_id: Some(*pid),
            });
        }
        let Some(pol) = policies
            .iter()
            .find(|p| p.id == *pid && p.tenant_id == ctx.tenant_id && p.vault_id == ctx.vault_id)
        else {
            return Err(AgentPolicyDecision {
                effect: GrantEffect::Deny,
                matched_policy_id: Some(*pid),
            });
        };
        if pol.revoked_at.is_some()
            || validate_agent_policy(pol).is_err()
            || (pol.disabled && pol.effect == GrantEffect::Deny)
        {
            return Err(AgentPolicyDecision {
                effect: GrantEffect::Deny,
                matched_policy_id: Some(pol.id),
            });
        }
        bound.push(pol);
    }
    Ok(bound)
}

fn command_paths_match(policy_cmd: &str, runtime_cmd: &str) -> bool {
    #[cfg(any(windows, test))]
    if !policy_cmd.starts_with('/') && !runtime_cmd.starts_with('/') {
        let a = policy_cmd.strip_prefix(r"\\?\").unwrap_or(policy_cmd);
        let b = runtime_cmd.strip_prefix(r"\\?\").unwrap_or(runtime_cmd);
        return a.eq_ignore_ascii_case(b);
    }
    policy_cmd == runtime_cmd
}

fn find_matching_deny(
    policies: &[VaultAgentPolicy],
    ctx: &AgentPolicyEvalContext<'_>,
) -> Option<AgentPolicyDecision> {
    for pol in policies {
        if pol.tenant_id == ctx.tenant_id
            && pol.vault_id == ctx.vault_id
            && pol.effect == GrantEffect::Deny
            && pol.revoked_at.is_none()
        {
            if validate_agent_policy(pol).is_err() {
                return Some(AgentPolicyDecision {
                    effect: GrantEffect::Deny,
                    matched_policy_id: Some(pol.id),
                });
            }
            if !pol.disabled
                && ((ctx.secret_path.is_none() && pol.path_pattern.is_some())
                    || (AgentPolicyMatcher::matches_scope(pol, ctx)
                        && ctx.capability.granted_by(pol)))
            {
                if ctx.secret_path.is_none() && pol.path_pattern.is_some() {
                    return Some(AgentPolicyDecision {
                        effect: GrantEffect::Deny,
                        matched_policy_id: Some(pol.id),
                    });
                }
                let field_denied = match ctx.capability {
                    AgentCapability::UseSecret | AgentCapability::ReadSecret => {
                        AgentPolicyMatcher::denies_field(&pol.allowed_fields, ctx.field_name)
                    }
                    AgentCapability::ReadMeta | AgentCapability::Write => true,
                };
                let cmd_denied = match ctx.command {
                    Some(cmd) => {
                        pol.allowed_commands.is_empty()
                            || pol
                                .allowed_commands
                                .iter()
                                .any(|c| command_paths_match(c, cmd))
                    }
                    None => true,
                };
                if field_denied && cmd_denied {
                    return Some(AgentPolicyDecision {
                        effect: GrantEffect::Deny,
                        matched_policy_id: Some(pol.id),
                    });
                }
            }
        }
    }
    None
}

fn find_matching_allow<'a>(
    bound: &[&'a VaultAgentPolicy],
    ctx: &AgentPolicyEvalContext<'_>,
) -> Option<&'a VaultAgentPolicy> {
    let mut allowing_policy: Option<&VaultAgentPolicy> = None;
    for &pol in bound {
        if pol.disabled
            || pol.effect != GrantEffect::Allow
            || !AgentPolicyMatcher::matches_scope(pol, ctx)
            || !ctx.capability.granted_by(pol)
        {
            continue;
        }
        let permitted = match ctx.capability {
            AgentCapability::UseSecret => {
                AgentPolicyMatcher::allows_field(&pol.allowed_fields, ctx.field_name)
                    && ctx.command.is_some_and(|cmd| {
                        pol.allowed_commands
                            .iter()
                            .any(|c| command_paths_match(c, cmd))
                    })
            }
            AgentCapability::ReadSecret => {
                AgentPolicyMatcher::allows_field(&pol.allowed_fields, ctx.field_name)
            }
            AgentCapability::ReadMeta | AgentCapability::Write => {
                ctx.field_name.is_none_or(|field| {
                    AgentPolicyMatcher::allows_field(&pol.allowed_fields, Some(field))
                })
            }
        };
        if permitted && allowing_policy.is_none_or(|prev| pol.priority > prev.priority) {
            allowing_policy = Some(pol);
        }
    }
    allowing_policy
}

fn is_banned_command_basename(basename: &str) -> bool {
    let lower = basename.to_ascii_lowercase();
    let stem = lower
        .strip_suffix(".exe")
        .or_else(|| lower.strip_suffix(".bat"))
        .or_else(|| lower.strip_suffix(".cmd"))
        .or_else(|| lower.strip_suffix(".ps1"))
        .or_else(|| lower.strip_suffix(".vbs"))
        .or_else(|| lower.strip_suffix(".wsf"))
        .or_else(|| lower.strip_suffix(".hta"))
        .or_else(|| lower.strip_suffix(".com"))
        .unwrap_or(&lower);
    BANNED_SHELLS_AND_INTERPRETERS.contains(&stem)
        || VERSIONED_INTERPRETER_PREFIXES
            .iter()
            .any(|base| is_versioned_interpreter(stem, base))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_command_path_validation_rules() {
        assert_eq!(
            validate_windows_command_path(r"C:\Program Files\PostgreSQL\16\bin\psql.exe"),
            Ok("psql.exe")
        );
        assert_eq!(
            validate_windows_command_path(r"\\?\C:\Users\dev\db-probe.exe"),
            Ok("db-probe.exe")
        );
        for bad in [
            r"\\server\share\tool.exe",
            r"\\?\UNC\server\share\tool.exe",
            r"C:\foo\..\bar.exe",
            r"C:\foo\*.exe",
            r"C:\foo\bar.exe ",
            r"C:\Windows\System32\cmd.exe.",
            r"C:\Program Files \App\tool.exe",
            r"C:\dir.\App\tool.exe",
            r"C:/foo/bar.exe",
            r"relative\tool.exe",
            r"C:tool.exe",
        ] {
            assert!(
                validate_windows_command_path(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
        for banned in [
            "cmd.exe",
            "CMD.EXE",
            "powershell.exe",
            "powershell_ise.exe",
            "pwsh.exe",
            "pwsh7.exe",
            "py.exe",
            "wsl.exe",
            "WSL.EXE",
            "wscript.exe",
            "cscript.exe",
            "mshta.exe",
            "python3.12.exe",
        ] {
            assert!(
                is_banned_command_basename(banned),
                "expected banned basename {banned}"
            );
        }
        assert!(!is_banned_command_basename("psql.exe"));
        assert!(!is_banned_command_basename("db-probe.exe"));
    }

    #[test]
    fn windows_verbatim_and_case_insensitive_command_matching() {
        assert!(command_paths_match(
            r"C:\Program Files\App\tool.exe",
            r"\\?\C:\program files\app\tool.exe"
        ));
        assert!(command_paths_match(
            r"\\?\C:\Program Files\App\tool.exe",
            r"C:\program files\app\tool.exe"
        ));
        assert!(!command_paths_match(
            r"C:\Program Files\App\tool.exe",
            r"\\?\C:\program files\app\other.exe"
        ));
        assert!(!command_paths_match("/usr/bin/tool", "/usr/bin/Tool"));

        let now = crate::Timestamp::from_unix_timestamp(1_700_000_000).unwrap();
        let tenant_id = Id::from_u128(1);
        let vault_id = Id::from_u128(2);
        let secret_id = Id::from_u128(3);
        let path = VaultPath::parse("app/db").unwrap();
        let allow = VaultAgentPolicy {
            id: Id::from_u128(10),
            tenant_id,
            vault_id,
            name: "allow-win".to_owned(),
            description: None,
            effect: GrantEffect::Allow,
            priority: 1,
            secret_id: None,
            folder_id: None,
            include_subfolders: false,
            path_pattern: Some("**".to_owned()),
            tag_key: None,
            tag_value: None,
            can_use: true,
            can_read_meta: false,
            can_reveal: false,
            can_write: false,
            allowed_fields: vec!["password".to_owned()],
            allowed_commands: vec![r"C:\Program Files\App\tool.exe".to_owned()],
            disabled: false,
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 0,
        };
        let ctx = AgentPolicyEvalContext {
            tenant_id,
            vault_id,
            secret_id: Some(secret_id),
            secret_path: Some(&path),
            folder_ancestors: &[],
            tags: &[],
            capability: AgentCapability::UseSecret,
            field_name: Some("password"),
            command: Some(r"\\?\C:\program files\app\tool.exe"),
        };
        assert_eq!(
            find_matching_allow(&[&allow], &ctx).map(|p| p.id),
            Some(allow.id)
        );
    }

    #[cfg(windows)]
    #[test]
    fn evaluate_agent_policies_matches_windows_verbatim_and_case() {
        let now = crate::Timestamp::from_unix_timestamp(1_700_000_000).unwrap();
        let tenant_id = Id::from_u128(1);
        let vault_id = Id::from_u128(2);
        let secret_id = Id::from_u128(3);
        let policy_id = Id::from_u128(10);
        let deny_id = Id::from_u128(11);
        let path = VaultPath::parse("app/db").unwrap();
        let allow = VaultAgentPolicy {
            id: policy_id,
            tenant_id,
            vault_id,
            name: "allow-win".to_owned(),
            description: None,
            effect: GrantEffect::Allow,
            priority: 1,
            secret_id: None,
            folder_id: None,
            include_subfolders: false,
            path_pattern: Some("**".to_owned()),
            tag_key: None,
            tag_value: None,
            can_use: true,
            can_read_meta: false,
            can_reveal: false,
            can_write: false,
            allowed_fields: vec!["password".to_owned()],
            allowed_commands: vec![r"C:\Program Files\App\tool.exe".to_owned()],
            disabled: false,
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 0,
        };
        let deny = VaultAgentPolicy {
            id: deny_id,
            name: "deny-win".to_owned(),
            effect: GrantEffect::Deny,
            allowed_commands: vec![r"C:\PROGRAM FILES\APP\TOOL.EXE".to_owned()],
            ..allow.clone()
        };
        let token = VaultAgentToken {
            id: Id::from_u128(20),
            tenant_id,
            vault_id,
            label: "tok".to_owned(),
            token_prefix: "vgc_test".to_owned(),
            token_hash: crate::KeyBytes::new([0u8; 32]),
            policy_ids: vec![policy_id],
            expires_at: None,
            max_uses: None,
            used_count: 0,
            last_used_at: None,
            created_at: now,
            revoked_at: None,
            row_version: 0,
        };
        let ctx = AgentPolicyEvalContext {
            tenant_id,
            vault_id,
            secret_id: Some(secret_id),
            secret_path: Some(&path),
            folder_ancestors: &[],
            tags: &[],
            capability: AgentCapability::UseSecret,
            field_name: Some("password"),
            command: Some(r"\\?\C:\program files\app\tool.exe"),
        };
        assert_eq!(
            evaluate_agent_policies(&token, std::slice::from_ref(&allow), &ctx),
            AgentPolicyDecision {
                effect: GrantEffect::Allow,
                matched_policy_id: Some(policy_id),
            }
        );
        assert_eq!(
            evaluate_agent_policies(&token, &[allow, deny], &ctx),
            AgentPolicyDecision {
                effect: GrantEffect::Deny,
                matched_policy_id: Some(deny_id),
            }
        );
    }
}
