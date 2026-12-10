//! Subcommand dispatch and unified local/daemon/remote client resolution.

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
pub mod sync_run;
pub mod typed_secrets;
pub mod vault;
pub mod wrap;

use std::collections::HashMap;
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
use vaelguard_core::api::{FolderDto, SecretDetailDto, VaultDto};
use vaelguard_core::{Id, SecretText, Vault, VaultPath, VaultSecretKind, VaultStore as _};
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
    /// Local single-user SQLite database (`StoreKind::LocalSingleUser`).
    Local(LocalVaultClient),
    /// Remote `vaelguard-server` HTTP API.
    Remote(RemoteClient),
}

/// Local access backend: either an unlocked daemon session or a direct [`LocalVaultClient`].
pub enum LocalOrDaemon {
    /// Direct in-process unlocked database client.
    Local(LocalVaultClient),
    /// Transparently routed through a running `vaelguard-daemon` (`daemon.sock`).
    Daemon {
        /// Connected human IPC client.
        client: DaemonClient,
        /// Canonicalized `.vgdb` path key inside the daemon.
        db_path: PathBuf,
    },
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

fn paths_match(a: &Path, b: &Path) -> bool {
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

/// Attempt to connect to a running `vaelguard-daemon` that already has `db_path` unlocked.
pub async fn try_connect_unlocked_daemon(
    root: &ArgMatches,
    db_path: &Path,
) -> Option<(DaemonClient, PathBuf)> {
    if has_any_unlock_factor_flags(root) {
        return None;
    }
    let require_fips = root.get_flag("fips");
    let canon = std::fs::canonicalize(db_path).ok()?;
    let runtime_dir = resolve_runtime_dir(root).ok()?;
    let mut client = DaemonClient::connect_human(&runtime_dir).await.ok()?;
    let resp = client.request(&DaemonRequest::Ping).await.ok()?;
    match resp {
        DaemonResponse::Ping(status) if status.unlocked_dbs.iter().any(|p| p == &canon) => {
            if require_fips
                && (!status.fips_only || !status.dbs.iter().any(|d| d.path == canon && d.fips_mode))
            {
                return None;
            }
            Some((client, canon))
        }
        _ => None,
    }
}

/// Prefer a running daemon session with the target `.vgdb` unlocked; otherwise unlock locally.
pub async fn open_local_or_daemon(
    root: &ArgMatches,
    password_override: &UnlockPasswordOverride,
) -> Result<LocalOrDaemon, CliError> {
    let (db_path, litestream, _) = resolve_local_db_context(root)?;
    ensure_existing_local_db_file(&db_path)?;
    let require_fips = root.get_flag("fips");
    if require_fips {
        ensure_vgdb_satisfies_fips(&db_path)?;
    }
    if matches!(password_override, UnlockPasswordOverride::UseGlobalFlags)
        && let Some((client, canon)) = try_connect_unlocked_daemon(root, &db_path).await
    {
        return Ok(LocalOrDaemon::Daemon {
            client,
            db_path: canon,
        });
    }
    let slot_id = parse_first_slot_id(root)?;
    let owned_factors = collect_unlock_factors(root, true, false, password_override)?;
    let inputs: Vec<_> = owned_factors
        .iter()
        .map(crate::factors::OwnedFactor::as_input)
        .collect();
    let local =
        LocalVaultClient::unlock_with_options(&db_path, slot_id, &inputs, litestream, require_fips)
            .await?;
    Ok(LocalOrDaemon::Local(local))
}

fn parse_first_slot_id(root: &ArgMatches) -> Result<Option<Id>, CliError> {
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

/// Resolve the target vault in a [`LocalVaultClient`] from `--vault` (slug or UUID),
/// active config vault (when using the configured DB), or single-vault default.
pub async fn resolve_local_vault(
    root: &ArgMatches,
    local: &LocalVaultClient,
) -> Result<Vault, CliError> {
    if let Some(arg) = root.get_one::<String>("vault") {
        if let Ok(id) = Id::parse_str(arg) {
            return Ok(local.get_vault(id).await?);
        }
        return Ok(local.get_vault_by_slug(arg).await?);
    }
    if let Ok((_, _, Some(cfg_vault))) = resolve_local_db_context(root) {
        return Ok(local.get_vault_by_slug(&cfg_vault).await?);
    }
    let vaults = local.list_vaults().await?;
    if vaults.len() == 1 {
        return Ok(vaults.into_iter().next().expect("single vault"));
    }
    Err(CliError::InvalidArgs(
        "--vault <slug-or-id> (or VAELGUARD_VAULT) is required".to_owned(),
    ))
}

/// Resolve the target vault slug for a daemon-unlocked `.vgdb`.
pub async fn resolve_daemon_vault_slug(
    root: &ArgMatches,
    client: &mut DaemonClient,
    db_path: &Path,
) -> Result<String, CliError> {
    if let Some(arg) = root.get_one::<String>("vault") {
        if let Ok(id) = Id::parse_str(arg) {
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
        return Ok(arg.clone());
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

/// Resolve the target vault identifier (slug or UUID) for remote typed routes, or single-vault default.
pub async fn resolve_remote_vault_ref(
    root: &ArgMatches,
    remote: &RemoteClient,
) -> Result<String, CliError> {
    if let Some(arg) = root.get_one::<String>("vault") {
        return Ok(arg.clone());
    }
    let vaults = remote.list_vaults().await?;
    if vaults.len() == 1 {
        return Ok(vaults.into_iter().next().expect("single vault").slug);
    }
    Err(CliError::InvalidArgs(
        "--vault <slug-or-id> (or VAELGUARD_VAULT) is required".to_owned(),
    ))
}

/// Resolve a remote vault full [`VaultDto`] by slug or UUID.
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

/// Resolve a local secret of `kind` by UUID or path.
pub async fn resolve_local_secret(
    local: &LocalVaultClient,
    vault_id: Id,
    kind: VaultSecretKind,
    name_or_id: &str,
) -> Result<SecretDetailDto, CliError> {
    if let Ok(id) = Id::parse_str(name_or_id) {
        let detail = local.get_secret(vault_id, id).await?;
        if detail.secret.secret_kind != kind {
            return Err(CliError::Client(ClientError::NotFound));
        }
        return Ok(detail);
    }
    let path = VaultPath::parse(name_or_id)?;
    let secret = local
        .store()
        .get_secret_by_path(local.tenant_id(), vault_id, kind, &path)
        .await?;
    Ok(local.get_secret(vault_id, secret.id).await?)
}

/// Resolve a local secret across any kind (or constrained to `kind_opt`) by UUID or path.
pub async fn resolve_any_local_secret(
    local: &LocalVaultClient,
    vault_id: Id,
    name_or_id: &str,
    kind_opt: Option<VaultSecretKind>,
) -> Result<SecretDetailDto, CliError> {
    resolve_any_local_secret_with_deleted(local, vault_id, name_or_id, kind_opt, false).await
}

/// Resolve a local secret (optionally including trashed entries) by UUID or path.
pub async fn resolve_any_local_secret_with_deleted(
    local: &LocalVaultClient,
    vault_id: Id,
    name_or_id: &str,
    kind_opt: Option<VaultSecretKind>,
    include_deleted: bool,
) -> Result<SecretDetailDto, CliError> {
    if let Ok(id) = Id::parse_str(name_or_id) {
        let detail = local.get_secret(vault_id, id).await?;
        if let Some(k) = kind_opt
            && detail.secret.secret_kind != k
        {
            return Err(CliError::Client(ClientError::NotFound));
        }
        return Ok(detail);
    }
    if let Some(k) = kind_opt
        && !include_deleted
    {
        return resolve_local_secret(local, vault_id, k, name_or_id).await;
    }
    let parsed = VaultPath::parse(name_or_id)?;
    let secrets = local
        .list_secrets(vault_id, kind_opt, include_deleted, None)
        .await?;
    let matches: Vec<_> = secrets
        .into_iter()
        .filter(|i| i.path == parsed.as_str())
        .collect();
    match matches.len() {
        0 => Err(CliError::Client(ClientError::NotFound)),
        1 => Ok(local.get_secret(vault_id, matches[0].id).await?),
        _ => Err(CliError::InvalidArgs(format!(
            "multiple entry kinds share path '{}'; pass --kind or secret UUID",
            parsed.as_str()
        ))),
    }
}

/// Resolve a secret through a running daemon (`ListSecrets` + `GetSecret`).
pub async fn resolve_any_daemon_secret(
    client: &mut DaemonClient,
    db_path: &Path,
    vault_slug: &str,
    name_or_id: &str,
    kind_opt: Option<VaultSecretKind>,
) -> Result<SecretDetailDto, CliError> {
    resolve_any_daemon_secret_with_deleted(client, db_path, vault_slug, name_or_id, kind_opt, false)
        .await
}

/// Resolve a secret through a running daemon (optionally including trashed entries).
pub async fn resolve_any_daemon_secret_with_deleted(
    client: &mut DaemonClient,
    db_path: &Path,
    vault_slug: &str,
    name_or_id: &str,
    kind_opt: Option<VaultSecretKind>,
    include_deleted: bool,
) -> Result<SecretDetailDto, CliError> {
    if let Ok(id) = Id::parse_str(name_or_id) {
        let DaemonResponse::SecretDetail(detail) = client
            .request(&DaemonRequest::GetSecret {
                db_path: db_path.to_path_buf(),
                vault_slug: vault_slug.to_owned(),
                secret_id: id,
            })
            .await?
        else {
            return Err(CliError::Io(
                "unexpected daemon GetSecret response".to_owned(),
            ));
        };
        if let Some(k) = kind_opt
            && detail.secret.secret_kind != k
        {
            return Err(CliError::Client(ClientError::NotFound));
        }
        return Ok(detail);
    }

    let parsed = VaultPath::parse(name_or_id)?;
    let DaemonResponse::SecretsList(secrets) = client
        .request(&DaemonRequest::ListSecrets {
            db_path: db_path.to_path_buf(),
            vault_slug: vault_slug.to_owned(),
            kind: kind_opt,
            include_deleted,
            query: None,
        })
        .await?
    else {
        return Err(CliError::Io(
            "unexpected daemon ListSecrets response".to_owned(),
        ));
    };
    let matches: Vec<_> = secrets
        .into_iter()
        .filter(|i| i.path == parsed.as_str())
        .collect();
    let secret_id = match matches.len() {
        0 => return Err(CliError::Client(ClientError::NotFound)),
        1 => matches[0].id,
        _ => {
            return Err(CliError::InvalidArgs(format!(
                "multiple entry kinds share path '{}'; pass --kind or secret UUID",
                parsed.as_str()
            )));
        }
    };
    let DaemonResponse::SecretDetail(detail) = client
        .request(&DaemonRequest::GetSecret {
            db_path: db_path.to_path_buf(),
            vault_slug: vault_slug.to_owned(),
            secret_id,
        })
        .await?
    else {
        return Err(CliError::Io(
            "unexpected daemon GetSecret response".to_owned(),
        ));
    };
    Ok(detail)
}

/// Compute hierarchical `a/b/c` paths for a slice of [`FolderDto`]s.
#[must_use]
pub fn build_folder_path_map(folders: &[FolderDto]) -> HashMap<Id, String> {
    let by_id: HashMap<Id, &FolderDto> = folders.iter().map(|f| (f.id, f)).collect();
    let mut out = HashMap::with_capacity(folders.len());
    for f in folders {
        let mut parts = Vec::new();
        let mut cur = Some(f);
        let mut depth = 0usize;
        while let Some(node) = cur
            && depth < vaelguard_core::MAX_FOLDER_DEPTH
        {
            parts.push(node.name.as_deref().unwrap_or("?"));
            cur = node.parent_id.and_then(|pid| by_id.get(&pid).copied());
            depth += 1;
        }
        parts.reverse();
        out.insert(f.id, parts.join("/"));
    }
    out
}

/// Resolve a group by UUID, full `a/b` path, or unique leaf name.
pub async fn resolve_local_group(
    local: &LocalVaultClient,
    vault_id: Id,
    path_or_id: &str,
) -> Result<FolderDto, CliError> {
    let groups = local.list_groups(vault_id, false).await?;
    if let Ok(id) = Id::parse_str(path_or_id) {
        return groups
            .into_iter()
            .find(|g| g.id == id)
            .ok_or(CliError::Client(ClientError::NotFound));
    }
    let trimmed = path_or_id.trim_matches('/');
    let path_map = build_folder_path_map(&groups);
    if let Some(found) = groups
        .iter()
        .find(|g| path_map.get(&g.id).is_some_and(|p| p == trimmed))
    {
        return Ok(found.clone());
    }
    let name_matches: Vec<_> = groups
        .into_iter()
        .filter(|g| g.name.as_deref() == Some(trimmed))
        .collect();
    match name_matches.len() {
        1 => Ok(name_matches.into_iter().next().expect("single group")),
        0 => Err(CliError::Client(ClientError::NotFound)),
        _ => Err(CliError::InvalidArgs(format!(
            "ambiguous group name '{trimmed}'; specify full path or UUID"
        ))),
    }
}

/// Parse a secret kind string (`secret`, `login`, `key`, `cert`, `note`, `passkey`).
pub fn parse_secret_kind(raw: &str) -> Result<VaultSecretKind, CliError> {
    match raw.to_ascii_lowercase().as_str() {
        "secret" | "secrets" => Ok(VaultSecretKind::Secret),
        "login" | "logins" => Ok(VaultSecretKind::Login),
        "key" | "keys" => Ok(VaultSecretKind::Key),
        "cert" | "certs" | "certificate" | "certificates" => Ok(VaultSecretKind::Certificate),
        "note" | "notes" => Ok(VaultSecretKind::Note),
        "passkey" | "passkeys" | "pk" => Ok(VaultSecretKind::Passkey),
        _ => Err(CliError::InvalidArgs(format!(
            "invalid secret kind '{raw}'; expected secret, login, key, cert, note, or passkey"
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
        Some(("link", sub)) => typed_secrets::handle_link(matches, sub, json).await,
        Some(("gen", sub)) => entries::handle_gen(matches, sub, json).await,
        Some(("otp", sub)) => entries::handle_otp(matches, sub, json).await,
        Some(("leak", sub)) => entries::handle_leak(matches, sub, json).await,
        Some(("group", sub)) => rich::handle_group(matches, sub, json).await,
        Some(("tag", sub)) => rich::handle_tag(matches, sub, json).await,
        Some(("field", sub)) => rich::handle_field(matches, sub, json).await,
        Some(("files", sub)) => rich::handle_files(matches, sub, json).await,
        Some(("icon", sub)) => rich::handle_icon(matches, sub, json).await,
        Some(("passkey", sub)) => rich::handle_passkey(matches, sub, json).await,
        Some(("export", sub)) => archive_merge::handle_export(matches, sub, json).await,
        Some(("import", sub)) => archive_merge::handle_import(matches, sub, json).await,
        Some(("merge", sub)) => archive_merge::handle_merge(matches, sub, json).await,
        Some(("policy", sub)) => daemon_cmd::handle_policy(matches, sub, json).await,
        Some(("exec", sub)) => sync_run::handle_run(matches, sub).await,
        Some(("inject", sub)) => inject_cmd::handle_inject(matches, sub).await,
        Some(("shell", sub)) => shell_cmd::handle_shell(matches, sub, json).await,
        Some(("daemon", sub)) => daemon_cmd::handle_daemon(matches, sub, json).await,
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
        Some(("login", sub)) => typed_secrets::handle_login(matches, sub, json).await,
        Some(("note", sub)) => typed_secrets::handle_note(matches, sub, json).await,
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
