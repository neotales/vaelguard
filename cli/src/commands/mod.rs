//! Subcommand dispatch and unified local/remote client resolution (Mark 2).

pub mod access_policy;
pub mod api;
pub mod archive_merge;
pub mod backend;
pub mod context;
pub mod daemon_cmd;
pub mod entries;
pub mod inject_cmd;
pub mod jit;
pub mod kdbx;
pub mod local;
pub mod pki;
pub mod rich;
pub mod search;
pub mod server;
pub mod shell_cmd;
pub mod ssh_agent;
pub mod sync_run;
pub mod typed_secrets;
pub mod vault;
pub mod wrap;

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::ArgMatches;
use clap::parser::ValueSource;
use vaelguard::error::CliError;
use vaelguard::fs_safe::ensure_existing_local_db_file;
use vaelguard_client::{
    ClientError, DetectedContainer, LocalVaultClient, MAX_CLIPBOARD_TTL_SECS,
    MIN_CLIPBOARD_TTL_SECS, RemoteClient, SystemClipboard, TimedClipboard, VaelguardConfig,
    default_config_path, default_vgdb_path, load_config, read_vgdb1_header_unverified,
    sniff_container_format,
};
use vaelguard_core::api::{SecretSummaryDto, VaultDto};
use vaelguard_core::{Id, SecretKey, SecretText, VaultSecret, format_rfc3339_micros};
use vaelguard_daemon::{DaemonClient, DaemonRequest, DaemonResponse, default_runtime_dir};

use crate::factors::{
    UnlockPasswordOverride, collect_unlock_factors, has_any_unlock_factor_flags, resolve_api_key,
};

/// How [`open_local`] selects the unlock slot ID.
#[derive(Debug, Clone, Copy)]
pub enum SlotOverride {
    /// Read optional `--slot-id` from global CLI flags.
    FromGlobal,
    /// Use an explicit slot ID override (`None` = factor-matched slot).
    Explicit(Option<Id>),
}

/// Resolved target backend for commands that support both local SQLite and remote HTTP.
pub enum TargetClient {
    /// Local single-user SQLite database (singleton Mark 2 vault).
    Local(LocalVaultClient),
    /// Remote `vaelguard-server` HTTP API.
    Remote(RemoteClient),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetMode {
    Local,
    Remote,
}

/// Load `config.json` from `default_config_path()`, returning defaults if missing or unresolvable.
pub fn load_config_best_effort() -> VaelguardConfig {
    let Ok(path) = default_config_path() else {
        return VaelguardConfig::default();
    };
    load_config(&path).unwrap_or_default()
}

/// Load `config.json` strictly, returning errors if malformed or unsafe.
pub fn load_config_strict() -> Result<(PathBuf, VaelguardConfig), CliError> {
    let path = default_config_path()?;
    let cfg = load_config(&path)?;
    Ok((path, cfg))
}

/// Resolve the daemon runtime socket directory:
/// `--socket-dir` -> `VAELGUARD_RUNTIME_DIR` -> `config.daemon_socket_dir` -> `default_runtime_dir()`.
pub fn resolve_runtime_dir(root: &ArgMatches) -> Result<PathBuf, CliError> {
    if let Some(dir) = root.get_one::<PathBuf>("socket-dir") {
        return Ok(dir.clone());
    }
    if let Some(env_dir) = std::env::var_os("VAELGUARD_RUNTIME_DIR")
        && !env_dir.is_empty()
    {
        return Ok(PathBuf::from(env_dir));
    }
    let cfg = load_config_best_effort();
    if let Some(dir) = cfg.daemon_socket_dir {
        return Ok(dir);
    }
    Ok(default_runtime_dir()?)
}

/// Resolve a database alias or path argument against `config.json`, falling back to active DB or `default.vgdb`.
pub fn resolve_alias_or_db_path(
    root: &ArgMatches,
    arg: Option<&str>,
) -> Result<(PathBuf, bool, Option<String>), CliError> {
    let (_, cfg) = load_config_strict()?;
    let litestream_flag = root.get_flag("litestream");

    if let Some(raw) = arg {
        if let Some(profile) = cfg.databases.get(raw) {
            return Ok((
                profile.path.clone(),
                litestream_flag || profile.litestream,
                profile.default_vault.clone(),
            ));
        }
        return Ok((PathBuf::from(raw), litestream_flag, None));
    }

    resolve_local_db_context(root)
}

/// Auto-resolve local DB path, litestream flag, and configured default vault:
/// `--local-db` / `VAELGUARD_LOCAL_DB` -> `config.json` `active_db` -> `default_vgdb_path()` if it exists.
pub fn resolve_local_db_context(
    root: &ArgMatches,
) -> Result<(PathBuf, bool, Option<String>), CliError> {
    let litestream_flag = root.get_flag("litestream");
    let cfg = load_config_best_effort();

    if let Some(explicit) = root.get_one::<PathBuf>("local-db") {
        let mut litestream = litestream_flag;
        let mut default_vault = None;
        if let Some(active) = cfg.active_db.as_deref()
            && let Some(profile) = cfg.databases.get(active)
            && paths_match(&profile.path, explicit)
        {
            litestream |= profile.litestream;
            default_vault = cfg
                .active_vault
                .clone()
                .or_else(|| profile.default_vault.clone());
        }
        return Ok((explicit.clone(), litestream, default_vault));
    }

    if let Some(active) = cfg.active_db.as_deref()
        && let Some(profile) = cfg.databases.get(active)
    {
        return Ok((
            profile.path.clone(),
            litestream_flag || profile.litestream,
            cfg.active_vault
                .clone()
                .or_else(|| profile.default_vault.clone()),
        ));
    }

    if let Ok(def_path) = default_vgdb_path()
        && std::fs::symlink_metadata(&def_path).is_ok()
    {
        return Ok((def_path, litestream_flag, cfg.active_vault));
    }

    Err(CliError::InvalidArgs(
        "local database required: specify --local-db (VAELGUARD_LOCAL_DB) or run 'vaelguard init'"
            .to_owned(),
    ))
}

pub fn paths_match(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

/// Decide whether the command targets local `.vgdb` or remote `--server`.
pub fn resolve_target_mode(matches: &ArgMatches) -> Result<TargetMode, CliError> {
    let has_local = matches.contains_id("local-db");
    let has_remote = matches.contains_id("server");

    match (has_local, has_remote) {
        (true, false) => Ok(TargetMode::Local),
        (false, true) => Ok(TargetMode::Remote),
        (false, false) => {
            if resolve_local_db_context(matches).is_ok() {
                Ok(TargetMode::Local)
            } else {
                Err(CliError::InvalidArgs(
                    "target required: specify --local-db (VAELGUARD_LOCAL_DB), --server (VAELGUARD_SERVER), or run 'vaelguard init'".to_owned(),
                ))
            }
        }
        (true, true) => {
            let local_cli = matches.value_source("local-db") == Some(ValueSource::CommandLine);
            let server_cli = matches.value_source("server") == Some(ValueSource::CommandLine);
            match (local_cli, server_cli) {
                (true, false) => Ok(TargetMode::Local),
                (false, true) => Ok(TargetMode::Remote),
                _ => Err(CliError::InvalidArgs(
                    "ambiguous target: specify either --local-db or --server, not both".to_owned(),
                )),
            }
        }
    }
}

/// Resolve a `--db` subcommand argument falling back to `--local-db` / `config.json` / `default.vgdb`.
pub fn resolve_local_db_path(root: &ArgMatches, sub: &ArgMatches) -> Result<PathBuf, CliError> {
    if let Some(p) = sub.get_one::<PathBuf>("db") {
        return Ok(p.clone());
    }
    if let Some(p) = root.get_one::<PathBuf>("local-db") {
        return Ok(p.clone());
    }
    resolve_local_db_context(root).map(|(p, _, _)| p)
}

/// Verify upfront that an existing `.vgdb` path satisfies `require_fips` before prompting/KDF.
pub fn ensure_vgdb_satisfies_fips(db_path: &Path) -> Result<(), CliError> {
    match sniff_container_format(db_path)? {
        DetectedContainer::PlainSqlite => Err(CliError::Client(ClientError::FipsDisallowed(
            "plaintext SQLite vault is disallowed in FIPS mode",
        ))),
        DetectedContainer::Vgdb1 => {
            let hdr = read_vgdb1_header_unverified(db_path)?;
            if !hdr.fips_mode() {
                return Err(CliError::Client(ClientError::FipsDisallowed(
                    "non-FIPS VGDB1 container refused under --fips",
                )));
            }
            Ok(())
        }
    }
}

/// Open and unlock a [`LocalVaultClient`].
pub async fn open_local(
    root: &ArgMatches,
    path_override: Option<PathBuf>,
    slot_override: SlotOverride,
    password_override: &UnlockPasswordOverride,
) -> Result<LocalVaultClient, CliError> {
    let (db_path, cfg_litestream) = if let Some(p) = path_override {
        (p, root.get_flag("litestream"))
    } else {
        let (p, ls, _) = resolve_local_db_context(root)?;
        (p, ls)
    };
    ensure_existing_local_db_file(&db_path)?;
    let require_fips = root.get_flag("fips");
    if require_fips {
        ensure_vgdb_satisfies_fips(&db_path)?;
    }
    let slot_id = match slot_override {
        SlotOverride::Explicit(s) => s,
        SlotOverride::FromGlobal => parse_first_slot_id(root)?,
    };
    let owned_factors = collect_unlock_factors(root, true, false, password_override)?;
    let inputs: Vec<_> = owned_factors
        .iter()
        .map(crate::factors::OwnedFactor::as_input)
        .collect();
    Ok(LocalVaultClient::unlock_with_options(
        &db_path,
        slot_id,
        &inputs,
        cfg_litestream,
        require_fips,
    )
    .await?)
}

/// Attempt to connect to a running daemon that already has `db_path` unlocked.
///
/// Used only when the caller supplied no unlock factors: an explicit
/// `--password-env`/`--keyfile`/etc. always wins and unlocks locally.
pub async fn try_connect_unlocked_daemon(
    root: &ArgMatches,
    db_path: &Path,
) -> Option<(DaemonClient, PathBuf)> {
    if has_any_unlock_factor_flags(root) {
        return None;
    }
    let canon = std::fs::canonicalize(db_path).ok()?;
    let runtime_dir = resolve_runtime_dir(root).ok()?;
    let mut client = DaemonClient::connect_human(&runtime_dir).await.ok()?;
    let DaemonResponse::Ping(status) = client.request(&DaemonRequest::Ping).await.ok()? else {
        return None;
    };
    if !status.unlocked_dbs.iter().any(|p| p == &canon) {
        return None;
    }
    if root.get_flag("fips")
        && !status.fips_only
        && !status.dbs.iter().any(|d| d.path == canon && d.fips_mode)
    {
        return None;
    }
    Some((client, canon))
}

/// Resolve the (singleton) vault slug for a daemon-unlocked `.vgdb`.
pub async fn resolve_daemon_vault_slug(
    root: &ArgMatches,
    client: &mut DaemonClient,
    db_path: &Path,
) -> Result<String, CliError> {
    if let Some(raw) = root.get_one::<String>("vault") {
        if let Ok(id) = Id::parse_str(raw) {
            let DaemonResponse::Vaults(vaults) = client
                .request(&DaemonRequest::ListVaults {
                    db_path: db_path.to_path_buf(),
                })
                .await?
            else {
                return Err(CliError::Io(
                    "unexpected daemon ListVaults response".to_owned(),
                ));
            };
            return vaults
                .into_iter()
                .find(|v| v.id == id)
                .map(|v| v.slug)
                .ok_or(CliError::Client(ClientError::NotFound));
        }
        return Ok(raw.clone());
    }
    if let Ok((_, _, Some(cfg_vault))) = resolve_local_db_context(root) {
        return Ok(cfg_vault);
    }
    let DaemonResponse::Vaults(vaults) = client
        .request(&DaemonRequest::ListVaults {
            db_path: db_path.to_path_buf(),
        })
        .await?
    else {
        return Err(CliError::Io(
            "unexpected daemon ListVaults response".to_owned(),
        ));
    };
    if vaults.len() == 1 {
        return Ok(vaults.into_iter().next().expect("single vault").slug);
    }
    Err(CliError::InvalidArgs(
        "--vault <slug-or-id> (or VAELGUARD_VAULT) is required".to_owned(),
    ))
}

pub fn parse_first_slot_id(root: &ArgMatches) -> Result<Option<Id>, CliError> {
    let Some(vals) = root.get_many::<String>("slot-id") else {
        return Ok(None);
    };
    let list: Vec<&String> = vals.collect();
    if list.len() > 1 {
        return Err(CliError::InvalidArgs(
            "at most one --slot-id unlock override is allowed".to_owned(),
        ));
    }
    let Some(first) = list.first() else {
        return Ok(None);
    };
    let id = Id::parse_str(first)
        .map_err(|_| CliError::InvalidArgs("invalid --slot-id UUID".to_owned()))?;
    Ok(Some(id))
}

/// Construct a [`RemoteClient`] targeting `--server` (`VAELGUARD_SERVER`).
pub fn connect_remote(root: &ArgMatches, require_auth: bool) -> Result<RemoteClient, CliError> {
    let server_url = root.get_one::<String>("server").ok_or_else(|| {
        CliError::InvalidArgs("--server (or VAELGUARD_SERVER) is required".to_owned())
    })?;
    let token = crate::factors::resolve_access_token(root)?;
    let api_key = resolve_api_key(root)?;
    if token.is_some() && api_key.is_some() {
        return Err(CliError::InvalidArgs(
            "choose an API key or an access token, not both".into(),
        ));
    }
    let api_key = token.or(api_key);
    match api_key {
        Some(key) => Ok(RemoteClient::with_api_key(server_url, key)?),
        None if !require_auth => Ok(RemoteClient::new(server_url)?),
        None => Err(CliError::InvalidArgs(
            "authentication required: set VAELGUARD_ACCESS_TOKEN or VAELGUARD_API_KEY, or use --api-key-file"
                .to_owned(),
        )),
    }
}

/// Open either [`TargetClient::Local`] or [`TargetClient::Remote`] based on flags/config.
pub async fn open_target(
    root: &ArgMatches,
    password_override: &UnlockPasswordOverride,
) -> Result<TargetClient, CliError> {
    match resolve_target_mode(root)? {
        TargetMode::Local => Ok(TargetClient::Local(
            open_local(root, None, SlotOverride::FromGlobal, password_override).await?,
        )),
        TargetMode::Remote => Ok(TargetClient::Remote(connect_remote(root, true)?)),
    }
}

/// Slug of the local singleton vault.
pub async fn local_vault_slug(local: &LocalVaultClient) -> Result<String, CliError> {
    Ok(local.vault().await?.slug.as_str().to_owned())
}

/// Project a local singleton [`vaelguard_core::Vault`] onto the wire [`VaultDto`].
///
/// # Errors
/// Returns [`CliError`] on timestamp formatting failure.
pub fn local_vault_to_dto(v: &vaelguard_core::Vault) -> Result<VaultDto, CliError> {
    Ok(VaultDto {
        id: v.id,
        scope_id: v.scope_id,
        slug: v.slug.as_str().to_owned(),
        name: v.name.clone(),
        description: v.description.clone(),
        vault_kind: v.vault_kind,
        encryption_mode: v.encryption_mode,
        current_inner_key_id: v.current_inner_key_id,
        current_outer_key_id: v.current_outer_key_id,
        rekey_required: v.rekey_required,
        sync_seq: v.sync_seq,
        created_at: format_rfc3339_micros(v.created_at)?,
        updated_at: format_rfc3339_micros(v.updated_at)?,
        deleted_at: v.deleted_at.map(format_rfc3339_micros).transpose()?,
        row_version: v.row_version,
    })
}

/// Resolve a remote vault full [`VaultDto`] by slug or UUID, falling back to the single accessible vault.
///
/// # Errors
/// Returns [`CliError`] when ambiguous or not found.
pub async fn resolve_remote_vault(
    remote: &RemoteClient,
    vault_ref: Option<&str>,
) -> Result<VaultDto, CliError> {
    let vaults = remote.list_vaults().await?;
    match vault_ref {
        Some(arg) => {
            if let Ok(id) = Id::parse_str(arg)
                && let Some(found) = vaults.iter().find(|v| v.id == id)
            {
                return Ok(found.clone());
            }
            vaults
                .into_iter()
                .find(|v| v.slug == arg)
                .ok_or(CliError::Client(ClientError::NotFound))
        }
        None => {
            if vaults.len() == 1 {
                Ok(vaults.into_iter().next().expect("single vault"))
            } else {
                Err(CliError::InvalidArgs(
                    "--vault <slug-or-id> (or VAELGUARD_VAULT) is required".to_owned(),
                ))
            }
        }
    }
}

/// Resolve a local secret by UUID, full secret key (`a/b/leaf`), or unique leaf segment.
///
/// # Errors
/// Returns not-found / ambiguity errors without echoing secret material.
pub async fn resolve_local_secret(
    local: &LocalVaultClient,
    name_or_id: &str,
) -> Result<VaultSecret, CliError> {
    resolve_local_secret_with_deleted(local, name_or_id, false).await
}

/// Resolve a local secret by UUID, full secret key (`a/b/leaf`), or unique leaf
/// segment, optionally including trashed entries (for `rm --purge`).
///
/// # Errors
/// Returns not-found / ambiguity errors without echoing secret material.
pub async fn resolve_local_secret_with_deleted(
    local: &LocalVaultClient,
    name_or_id: &str,
    include_deleted: bool,
) -> Result<VaultSecret, CliError> {
    if let Ok(id) = Id::parse_str(name_or_id) {
        return Ok(local.get_secret(id).await?);
    }
    if !include_deleted
        && let Ok(key) = SecretKey::parse(name_or_id)
        && let Ok(secret) = local.get_secret_by_key(&key).await
    {
        return Ok(secret);
    }
    let groups = local.list_groups().await?;
    let prefix_by_id: std::collections::HashMap<Id, String> = groups
        .iter()
        .map(|g| (g.id, g.full_prefix.as_str().to_owned()))
        .collect();
    let secrets = local.list_secrets(include_deleted).await?;
    // Full-key match first (covers trashed entries skipped above), then leaf.
    let groups_for_key = local.list_groups().await?;
    let by_full_key: Vec<&VaultSecret> = secrets
        .iter()
        .filter(|s| {
            let prefix = s
                .group_id
                .and_then(|gid| groups_for_key.iter().find(|g| g.id == gid))
                .map(|g| &g.full_prefix);
            s.key(prefix).is_ok_and(|k| k.as_str() == name_or_id)
        })
        .collect();
    if by_full_key.len() == 1 {
        return Ok(by_full_key.into_iter().next().expect("single").clone());
    }
    let leaf_matches: Vec<&VaultSecret> = secrets
        .iter()
        .filter(|s| s.leaf_key.as_str() == name_or_id)
        .collect();
    match leaf_matches.len() {
        1 => Ok(leaf_matches.into_iter().next().expect("single").clone()),
        0 => Err(CliError::Client(ClientError::NotFound)),
        _ => {
            let _ = prefix_by_id;
            Err(CliError::InvalidArgs(format!(
                "multiple entries share leaf '{name_or_id}'; pass the full key or secret UUID"
            )))
        }
    }
}

/// Resolve a remote secret summary by UUID, full key, or unique leaf segment.
///
/// # Errors
/// Returns not-found / ambiguity errors.
pub async fn resolve_remote_secret(
    remote: &RemoteClient,
    vault_id: Id,
    name_or_id: &str,
) -> Result<SecretSummaryDto, CliError> {
    if let Ok(id) = Id::parse_str(name_or_id) {
        let detail = remote.get_secret(vault_id, id).await?;
        return Ok(detail.secret);
    }
    let secrets = remote.list_secrets(vault_id, false).await?;
    if let Some(found) = secrets.iter().find(|s| s.key == name_or_id) {
        return Ok(found.clone());
    }
    let leaf_matches: Vec<&SecretSummaryDto> = secrets
        .iter()
        .filter(|s| s.leaf_key == name_or_id)
        .collect();
    match leaf_matches.len() {
        1 => Ok(leaf_matches.into_iter().next().expect("single").clone()),
        0 => Err(CliError::Client(ClientError::NotFound)),
        _ => Err(CliError::InvalidArgs(format!(
            "multiple entries share leaf '{name_or_id}'; pass the full key or secret UUID"
        ))),
    }
}

/// Resolve a local group argument (`None`/`root` = root, UUID, full prefix, or unique slug/name).
///
/// # Errors
/// Returns not-found / ambiguity errors.
pub async fn resolve_local_group_id(
    local: &LocalVaultClient,
    raw: Option<&str>,
) -> Result<Option<Id>, CliError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() || trimmed == "root" {
        return Ok(None);
    }
    let groups = local.list_groups().await?;
    if let Ok(id) = Id::parse_str(trimmed) {
        return groups
            .iter()
            .find(|g| g.id == id)
            .map(|g| Some(g.id))
            .ok_or(CliError::Client(ClientError::NotFound));
    }
    if let Some(found) = groups.iter().find(|g| g.full_prefix.as_str() == trimmed) {
        return Ok(Some(found.id));
    }
    let name_matches: Vec<_> = groups
        .iter()
        .filter(|g| g.name == trimmed || g.slug.as_str() == trimmed)
        .collect();
    match name_matches.len() {
        1 => Ok(Some(name_matches.into_iter().next().expect("single").id)),
        0 => Err(CliError::Client(ClientError::NotFound)),
        _ => Err(CliError::InvalidArgs(format!(
            "ambiguous group '{trimmed}'; specify full prefix or UUID"
        ))),
    }
}

/// Resolve a remote group argument (`None`/`root` = root, UUID, full prefix, or unique slug/name).
///
/// # Errors
/// Returns not-found / ambiguity errors.
pub async fn resolve_remote_group_id(
    remote: &RemoteClient,
    vault_id: Id,
    raw: Option<&str>,
) -> Result<Option<Id>, CliError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() || trimmed == "root" {
        return Ok(None);
    }
    let groups = remote.list_groups(vault_id).await?;
    if let Ok(id) = Id::parse_str(trimmed) {
        return groups
            .iter()
            .find(|g| g.id == id)
            .map(|g| Some(g.id))
            .ok_or(CliError::Client(ClientError::NotFound));
    }
    if let Some(found) = groups.iter().find(|g| g.full_prefix == trimmed) {
        return Ok(Some(found.id));
    }
    let name_matches: Vec<_> = groups
        .iter()
        .filter(|g| g.name == trimmed || g.slug == trimmed)
        .collect();
    match name_matches.len() {
        1 => Ok(Some(name_matches.into_iter().next().expect("single").id)),
        0 => Err(CliError::Client(ClientError::NotFound)),
        _ => Err(CliError::InvalidArgs(format!(
            "ambiguous group '{trimmed}'; specify full prefix or UUID"
        ))),
    }
}

/// Reject explicit `--server` on local-only commands.
pub fn ensure_local_only(root: &ArgMatches, cmd: &str) -> Result<(), CliError> {
    if root.value_source("server") == Some(ValueSource::CommandLine) {
        return Err(CliError::InvalidArgs(format!(
            "'{cmd}' operates on local .vgdb databases and does not accept --server"
        )));
    }
    Ok(())
}

/// Active clipboard copy lease returned by [`copy_to_clipboard`].
pub struct CopiedClipboard {
    /// Configured/clamped auto-clear TTL in seconds.
    pub ttl_secs: u64,
    local: Option<TimedClipboard>,
}

impl CopiedClipboard {
    /// When no daemon is running, wait for `ttl_secs` or `Ctrl+C` and clear the local clipboard.
    pub async fn wait_local_clear(self) -> Result<(), CliError> {
        let Some(clipboard) = self.local else {
            return Ok(());
        };
        eprintln!(
            "Copied to clipboard; auto-clearing in {}s (Ctrl+C to clear now; run 'vaelguard daemon start' for background auto-clear)",
            self.ttl_secs
        );
        let ttl = Duration::from_secs(self.ttl_secs);
        wait_and_clear_timed_clipboard(&clipboard, ttl, async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
    }
}

async fn wait_and_clear_timed_clipboard(
    clipboard: &TimedClipboard,
    ttl: Duration,
    cancel: impl Future<Output = ()>,
) -> Result<(), CliError> {
    tokio::select! {
        () = tokio::time::sleep(ttl) => {}
        () = cancel => {}
    }
    Ok(clipboard.clear_now().await?)
}

fn active_local_db_is_fips(root: &ArgMatches) -> bool {
    let Ok((db_path, _, _)) = resolve_local_db_context(root) else {
        return false;
    };
    matches!(
        sniff_container_format(&db_path),
        Ok(DetectedContainer::Vgdb1)
    ) && read_vgdb1_header_unverified(&db_path).is_ok_and(|hdr| hdr.fips_mode())
}

/// Copy `secret` to the daemon's timed clipboard (if running) or fallback to local [`TimedClipboard`].
pub async fn copy_to_clipboard(
    root: &ArgMatches,
    secret: &SecretText,
    ttl_override: Option<u64>,
) -> Result<CopiedClipboard, CliError> {
    let cfg = load_config_best_effort();
    let ttl = ttl_override
        .unwrap_or(cfg.clipboard_ttl_secs)
        .clamp(MIN_CLIPBOARD_TTL_SECS, MAX_CLIPBOARD_TTL_SECS);
    let require_fips = root.get_flag("fips");
    let use_fips_clipboard = require_fips || active_local_db_is_fips(root);

    if let Ok(runtime_dir) = resolve_runtime_dir(root)
        && let Ok(mut client) = DaemonClient::connect_human(&runtime_dir).await
    {
        let daemon_ok = if use_fips_clipboard {
            match client.request(&DaemonRequest::Ping).await {
                Ok(DaemonResponse::Ping(st)) => {
                    if require_fips {
                        st.fips_only
                    } else {
                        st.fips_only || st.dbs.iter().any(|d| d.fips_mode)
                    }
                }
                _ => false,
            }
        } else {
            true
        };
        if daemon_ok {
            client
                .request(&DaemonRequest::ClipboardSet {
                    secret: SecretText::new(secret.as_str()),
                    ttl_secs: Some(ttl),
                })
                .await?;
            return Ok(CopiedClipboard {
                ttl_secs: ttl,
                local: None,
            });
        }
    }

    let backend = Arc::new(SystemClipboard::new());
    let timed = TimedClipboard::new(backend)?;
    timed.set_secret(secret, Duration::from_secs(ttl)).await?;
    Ok(CopiedClipboard {
        ttl_secs: ttl,
        local: Some(timed),
    })
}

/// Dispatch the parsed CLI command tree.
#[allow(clippy::large_futures)]
pub async fn dispatch(matches: &ArgMatches) -> Result<(), CliError> {
    let json = matches.get_flag("json");
    match matches.subcommand() {
        Some(("search", sub)) => search::handle(matches, sub, json).await,
        Some(("access-policy", sub)) => access_policy::handle(matches, sub, json).await,
        Some(("backend", sub)) => backend::handle(matches, sub, json).await,
        Some(("kdbx", sub)) => kdbx::handle(matches, sub, json).await,
        Some(("pki", sub)) => pki::handle(matches, sub, json).await,
        Some(("jit", sub)) => jit::handle(matches, sub, json).await,
        Some(("wrap" | "unwrap", sub)) => wrap::handle(matches, sub, json).await,
        Some(("init", sub)) => context::handle_init(matches, sub, json).await,
        Some(("use", sub)) => context::handle_use(sub, json),
        Some(("db", sub)) => context::handle_db(matches, sub, json).await,
        Some(("ls", sub)) => entries::handle_ls(matches, sub, json).await,
        Some(("show", sub)) => entries::handle_show(matches, sub, json).await,
        Some(("get", sub)) => entries::handle_get(matches, sub, json).await,
        Some(("set", sub)) => entries::handle_set(matches, sub, json).await,
        Some(("mv", sub)) => entries::handle_mv(matches, sub, json).await,
        Some(("rm", sub)) => entries::handle_rm(matches, sub, json).await,
        Some(("gen", sub)) => entries::handle_gen(matches, sub, json).await,
        Some(("otp", sub)) => entries::handle_otp(matches, sub, json).await,
        Some(("leak", sub)) => entries::handle_leak(matches, sub, json).await,
        Some(("group", sub)) => rich::handle_group(matches, sub, json).await,
        Some(("tag", sub)) => rich::handle_tag(matches, sub, json).await,
        Some(("field", sub)) => rich::handle_field(matches, sub, json).await,
        Some(("files", sub)) => rich::handle_files(matches, sub, json).await,
        Some(("icon", sub)) => rich::handle_icon(matches, sub, json).await,
        Some(("passkey", sub)) => rich::handle_passkey(matches, sub, json).await,
        Some(("export" | "archive", sub)) => archive_merge::handle_export(matches, sub, json).await,
        Some(("import", sub)) => archive_merge::handle_import(matches, sub, json).await,
        Some(("merge", sub)) => archive_merge::handle_merge(matches, sub, json).await,
        Some(("policy", sub)) => daemon_cmd::handle_policy(matches, sub, json).await,
        Some(("exec", sub)) => sync_run::handle_run(matches, sub).await,
        Some(("inject", sub)) => inject_cmd::handle_inject(matches, sub).await,
        Some(("shell", sub)) => shell_cmd::handle_shell(matches, sub, json).await,
        Some(("daemon", sub)) => daemon_cmd::handle_daemon(matches, sub, json).await,
        Some(("ssh-agent", sub)) => ssh_agent::handle(matches, sub, json).await,
        Some(("unlock", sub)) => daemon_cmd::handle_unlock(matches, sub, json).await,
        Some(("lock", sub)) => daemon_cmd::handle_lock(matches, sub, json).await,
        Some(("local", sub)) => local::handle(matches, sub, json).await,
        Some(("server", sub)) => server::handle_server(matches, sub, json).await,
        Some(("api-key", sub)) => server::handle_api_key(matches, sub, json).await,
        Some(("role", sub)) => server::handle_role(matches, sub, json).await,
        Some(("vault", sub)) => vault::handle(matches, sub, json).await,
        Some(("secret", sub)) => typed_secrets::handle_secret(matches, sub, json).await,
        Some(("cert", sub)) => typed_secrets::handle_cert(matches, sub, json).await,
        Some(("key", sub)) => typed_secrets::handle_key(matches, sub, json).await,
        Some((
            "login" | "note" | "ssh" | "device" | "wifi" | "database" | "credit-card"
            | "bank-account" | "ssn" | "social-security" | "apikey",
            sub,
        )) => typed_secrets::handle_typed(matches, sub, json).await,
        Some(("template", sub)) => typed_secrets::handle_template(matches, sub, json).await,
        Some(("member-share", sub)) => typed_secrets::handle_member_share(matches, sub, json).await,
        Some(("version", sub)) => typed_secrets::handle_version(matches, sub, json).await,
        Some(("resolve", sub)) => typed_secrets::handle_resolve(matches, sub, json).await,
        Some(("sync", sub)) => sync_run::handle_sync(matches, sub, json).await,
        _ => Err(CliError::InvalidArgs("unknown subcommand".to_owned())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vaelguard_client::{ClipboardBackend as _, InMemoryClipboard};

    #[tokio::test]
    async fn local_timed_clipboard_clears_on_ttl_and_cancel() {
        let backend = Arc::new(InMemoryClipboard::new());
        let timed = TimedClipboard::new(backend.clone()).expect("timed");
        let sec = SecretText::new("temp-secret");

        timed
            .set_secret(&sec, Duration::from_millis(20))
            .await
            .expect("set");
        wait_and_clear_timed_clipboard(&timed, Duration::from_millis(20), std::future::pending())
            .await
            .expect("wait ttl");
        assert!(backend.get_text().await.expect("get").is_none());

        timed
            .set_secret(&sec, Duration::from_secs(60))
            .await
            .expect("set 2");
        wait_and_clear_timed_clipboard(&timed, Duration::from_secs(60), async {})
            .await
            .expect("cancel clear");
        assert!(backend.get_text().await.expect("get 2").is_none());
    }
}
