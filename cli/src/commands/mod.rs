//! Subcommand dispatch and unified local/remote client resolution.

pub mod items;
pub mod local;
pub mod server;
pub mod sync_run;
pub mod vault;

use std::path::PathBuf;

use clap::ArgMatches;
use clap::parser::ValueSource;
use vaelsguard::error::CliError;
use vaelsguard::fs_safe::ensure_existing_local_db_file;
use vaelsguard_client::{ClientError, LocalVaultClient, RemoteClient};
use vaelsguard_core::api::{ItemDetailDto, VaultDto};
use vaelsguard_core::{Id, Vault, VaultItemKind, VaultPath, VaultStore as _};

use crate::factors::{UnlockPasswordOverride, collect_unlock_factors, resolve_api_key};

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
    /// Remote `vaelsguard-server` HTTP API.
    Remote(RemoteClient),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetMode {
    Local,
    Remote,
}

/// Decide whether the command targets `--local-db` or `--server`.
pub fn resolve_target_mode(matches: &ArgMatches) -> Result<TargetMode, CliError> {
    let has_local = matches.contains_id("local-db");
    let has_remote = matches.contains_id("server");

    match (has_local, has_remote) {
        (true, false) => Ok(TargetMode::Local),
        (false, true) => Ok(TargetMode::Remote),
        (false, false) => Err(CliError::InvalidArgs(
            "target required: specify --local-db (VAELSGUARD_LOCAL_DB) or --server (VAELSGUARD_SERVER)"
                .to_owned(),
        )),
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

/// Resolve a `--db` subcommand argument falling back to global `--local-db`.
pub fn resolve_local_db_path(root: &ArgMatches, sub: &ArgMatches) -> Result<PathBuf, CliError> {
    if let Some(p) = sub.get_one::<PathBuf>("db") {
        return Ok(p.clone());
    }
    if let Some(p) = root.get_one::<PathBuf>("local-db") {
        return Ok(p.clone());
    }
    Err(CliError::InvalidArgs(
        "local database path required (--db or --local-db / VAELSGUARD_LOCAL_DB)".to_owned(),
    ))
}

/// Open and unlock a [`LocalVaultClient`].
pub async fn open_local(
    root: &ArgMatches,
    path_override: Option<PathBuf>,
    slot_override: SlotOverride,
    password_override: &UnlockPasswordOverride,
) -> Result<LocalVaultClient, CliError> {
    let db_path = match path_override {
        Some(p) => p,
        None => root
            .get_one::<PathBuf>("local-db")
            .cloned()
            .ok_or_else(|| {
                CliError::InvalidArgs(
                    "local database path required (--local-db / VAELSGUARD_LOCAL_DB)".to_owned(),
                )
            })?,
    };
    ensure_existing_local_db_file(&db_path)?;
    let slot_id = match slot_override {
        SlotOverride::Explicit(s) => s,
        SlotOverride::FromGlobal => parse_first_slot_id(root)?,
    };
    let litestream = root.get_flag("litestream");
    let owned_factors = collect_unlock_factors(root, true, false, password_override)?;
    let inputs: Vec<_> = owned_factors.iter().map(|f| f.as_input()).collect();
    Ok(LocalVaultClient::unlock(&db_path, slot_id, &inputs, litestream).await?)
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

/// Construct a [`RemoteClient`] targeting `--server` (`VAELSGUARD_SERVER`).
pub fn connect_remote(root: &ArgMatches, require_auth: bool) -> Result<RemoteClient, CliError> {
    let server_url = root.get_one::<String>("server").ok_or_else(|| {
        CliError::InvalidArgs("--server (or VAELSGUARD_SERVER) is required".to_owned())
    })?;
    let api_key = resolve_api_key(root)?;
    match api_key {
        Some(key) => Ok(RemoteClient::with_api_key(server_url, key)?),
        None if !require_auth => Ok(RemoteClient::new(server_url)?),
        None => Err(CliError::InvalidArgs(
            "authentication required: pass --api-key (VAELSGUARD_API_KEY) or --api-key-file"
                .to_owned(),
        )),
    }
}

/// Open either [`TargetClient::Local`] or [`TargetClient::Remote`] based on flags.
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

/// Resolve the target vault in a [`LocalVaultClient`] from `--vault` (slug or UUID) or single-vault default.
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
    let vaults = local.list_vaults().await?;
    if vaults.len() == 1 {
        return Ok(vaults.into_iter().next().expect("single vault"));
    }
    Err(CliError::InvalidArgs(
        "--vault <slug-or-id> (or VAELSGUARD_VAULT) is required".to_owned(),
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
        "--vault <slug-or-id> (or VAELSGUARD_VAULT) is required".to_owned(),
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
                    "--vault <slug-or-id> (or VAELSGUARD_VAULT) is required".to_owned(),
                ))
            }
        }
    }
}

/// Resolve a local item of `kind` by UUID or path.
pub async fn resolve_local_item(
    local: &LocalVaultClient,
    vault_id: Id,
    kind: VaultItemKind,
    name_or_id: &str,
) -> Result<ItemDetailDto, CliError> {
    if let Ok(id) = Id::parse_str(name_or_id) {
        let detail = local.get_item(vault_id, id).await?;
        if detail.item.item_kind != kind {
            return Err(CliError::Client(ClientError::NotFound));
        }
        return Ok(detail);
    }
    let path = VaultPath::parse(name_or_id)?;
    let item = local
        .store()
        .get_item_by_path(local.tenant_id(), vault_id, kind, &path)
        .await?;
    Ok(local.get_item(vault_id, item.id).await?)
}

/// Dispatch the parsed CLI command tree.
pub async fn dispatch(matches: &ArgMatches) -> Result<(), CliError> {
    let json = matches.get_flag("json");
    match matches.subcommand() {
        Some(("local", sub)) => local::handle(matches, sub, json).await,
        Some(("server", sub)) => server::handle_server(matches, sub, json).await,
        Some(("api-key", sub)) => server::handle_api_key(matches, sub, json).await,
        Some(("role", sub)) => server::handle_role(matches, sub, json).await,
        Some(("vault", sub)) => vault::handle(matches, sub, json).await,
        Some(("secret", sub)) => items::handle_secret(matches, sub, json).await,
        Some(("cert", sub)) => items::handle_cert(matches, sub, json).await,
        Some(("key", sub)) => items::handle_key(matches, sub, json).await,
        Some(("login", sub)) => items::handle_login(matches, sub, json).await,
        Some(("note", sub)) => items::handle_note(matches, sub, json).await,
        Some(("resolve", sub)) => items::handle_resolve(matches, sub, json).await,
        Some(("sync", sub)) => sync_run::handle_sync(matches, sub, json).await,
        Some(("run", sub)) => sync_run::handle_run(matches, sub).await,
        _ => Err(CliError::InvalidArgs("unknown subcommand".to_owned())),
    }
}
