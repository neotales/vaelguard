//! `vaelsguard vault ...` (`v ...`) command handlers (works with local DB, daemon, and `--server`).

use clap::ArgMatches;
use serde::Serialize;
use vaelsguard::error::CliError;
use vaelsguard_client::save_config;
use vaelsguard_core::api::{CreateVaultRequestDto, VaultDto};
use vaelsguard_core::{
    Id, Timestamp, Vault, VaultKind, VaultSlug, VaultStore as _, floor_micros,
    format_rfc3339_micros,
};
use vaelsguard_daemon::{DaemonRequest, DaemonResponse};

use crate::commands::{
    TargetClient, TargetMode, load_config_strict, open_target, resolve_local_db_context,
    resolve_remote_vault, resolve_target_mode, try_connect_unlocked_daemon,
};
use crate::factors::UnlockPasswordOverride;
use crate::output::emit;

#[derive(Serialize)]
struct DeleteVaultOut {
    vault_id: Id,
    deleted: bool,
}

#[derive(Serialize)]
struct UseVaultOut {
    active_vault: String,
}

/// Handle `vaelsguard vault <subcommand>`.
pub async fn handle(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    if let Some(("use", args)) = sub.subcommand() {
        return handle_use_vault(args, json);
    }

    if let Some(("list", _)) = sub.subcommand()
        && resolve_target_mode(root)? == TargetMode::Local
        && let Ok((db_path, _, _)) = resolve_local_db_context(root)
        && let Some((mut d_client, canon)) = try_connect_unlocked_daemon(root, &db_path).await
    {
        let DaemonResponse::Vaults(vaults) = d_client
            .request(&DaemonRequest::ListVaults { db_path: canon })
            .await?
        else {
            return Err(CliError::Io(
                "unexpected daemon ListVaults response".to_owned(),
            ));
        };
        return emit_vault_list(json, &vaults);
    }

    let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
    match sub.subcommand() {
        Some(("list", _)) => handle_list(&target, json).await,
        Some(("create", args)) => handle_create(&target, args, json).await,
        Some(("delete", args)) => handle_delete(&target, args, json).await,
        _ => Err(CliError::InvalidArgs("unknown vault subcommand".to_owned())),
    }
}

fn handle_use_vault(args: &ArgMatches, json: bool) -> Result<(), CliError> {
    let slug = args
        .get_one::<String>("slug")
        .ok_or_else(|| CliError::InvalidArgs("vault slug is required".to_owned()))?;
    VaultSlug::parse(slug)?;
    let (cfg_path, mut cfg) = load_config_strict()?;
    cfg.active_vault = Some(slug.clone());
    if let Some(ref active_db) = cfg.active_db
        && let Some(profile) = cfg.databases.get_mut(active_db)
    {
        profile.default_vault = Some(slug.clone());
    }
    save_config(&cfg_path, &cfg)?;
    emit(
        json,
        &UseVaultOut {
            active_vault: slug.clone(),
        },
        |v| println!("Active vault: {}", v.active_vault),
    )
}

async fn handle_list(target: &TargetClient, json: bool) -> Result<(), CliError> {
    let vaults = match target {
        TargetClient::Local(local) => local
            .list_vaults()
            .await?
            .iter()
            .map(local_vault_to_dto)
            .collect::<Result<Vec<_>, _>>()?,
        TargetClient::Remote(remote) => remote.list_vaults().await?,
    };
    emit_vault_list(json, &vaults)
}

fn emit_vault_list(json: bool, vaults: &[VaultDto]) -> Result<(), CliError> {
    emit(json, &vaults, |list| {
        for v in *list {
            println!(
                "{}\t{}\t{}\t{:?}\tv{}",
                v.id, v.slug, v.name, v.vault_kind, v.row_version
            );
        }
    })
}

async fn handle_create(
    target: &TargetClient,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let slug = args
        .get_one::<String>("slug")
        .ok_or_else(|| CliError::InvalidArgs("slug is required".to_owned()))?;
    let name = args
        .get_one::<String>("name")
        .map_or(slug.as_str(), String::as_str);
    let description = args.get_one::<String>("description").map(String::as_str);
    let kind = args
        .get_one::<String>("kind")
        .map(|raw| parse_vault_kind(raw))
        .transpose()?;
    let dto = match target {
        TargetClient::Local(local) => {
            let v = local
                .create_vault(slug, name, description, kind.unwrap_or(VaultKind::Personal))
                .await?;
            local_vault_to_dto(&v)?
        }
        TargetClient::Remote(remote) => {
            remote
                .create_vault(&CreateVaultRequestDto {
                    id: None,
                    slug: slug.clone(),
                    name: name.to_owned(),
                    description: description.map(str::to_owned),
                    vault_kind: kind,
                    owner_kind: None,
                    encryption_mode: None,
                    dek_id: None,
                    initial_slots: Vec::new(),
                })
                .await?
        }
    };
    emit(json, &dto, |v| {
        println!(
            "Created vault {} (slug={}, name={}, row_version={})",
            v.id, v.slug, v.name, v.row_version
        );
    })
}

async fn handle_delete(
    target: &TargetClient,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let id_or_slug = args
        .get_one::<String>("vault-id-or-slug")
        .ok_or_else(|| CliError::InvalidArgs("vault-id-or-slug is required".to_owned()))?;
    let expected_opt = args.get_one::<u64>("expected-row-version").copied();
    let vault_id = match target {
        TargetClient::Local(local) => {
            let v = if let Ok(id) = Id::parse_str(id_or_slug) {
                local.get_vault(id).await?
            } else {
                local.get_vault_by_slug(id_or_slug).await?
            };
            let ver = expected_opt.unwrap_or(v.row_version);
            let now = floor_micros(Timestamp::now_utc())?;
            local
                .store()
                .trash_vault(local.tenant_id(), v.id, ver, now, None)
                .await?;
            v.id
        }
        TargetClient::Remote(remote) => {
            let v = resolve_remote_vault(remote, Some(id_or_slug)).await?;
            let ver = expected_opt.unwrap_or(v.row_version);
            remote.delete_vault(v.id, Some(ver)).await?;
            v.id
        }
    };
    emit(
        json,
        &DeleteVaultOut {
            vault_id,
            deleted: true,
        },
        |out| println!("Deleted vault {}", out.vault_id),
    )
}

fn parse_vault_kind(raw: &str) -> Result<VaultKind, CliError> {
    match raw.to_ascii_lowercase().as_str() {
        "personal" => Ok(VaultKind::Personal),
        "shared" => Ok(VaultKind::Shared),
        "service" => Ok(VaultKind::Service),
        _ => Err(CliError::InvalidArgs(format!(
            "invalid vault kind '{raw}'; expected personal, shared, or service"
        ))),
    }
}

fn local_vault_to_dto(v: &Vault) -> Result<VaultDto, CliError> {
    Ok(VaultDto {
        id: v.id,
        tenant_id: v.tenant_id,
        vault_kind: v.vault_kind,
        owner_kind: v.owner_kind,
        owner_id: v.owner_id,
        slug: v.slug.as_str().to_owned(),
        name: v.name.clone(),
        description: v.description.clone(),
        encryption_mode: v.encryption_mode,
        current_dek_id: v.current_dek_id,
        current_dek_epoch: v.current_dek_epoch,
        outer_dek_id: v.outer_dek_id,
        outer_dek_epoch: v.outer_dek_epoch,
        rekey_required: v.rekey_required,
        sync_seq: v.sync_seq,
        min_sync_seq: v.min_sync_seq,
        created_at: format_rfc3339_micros(v.created_at)?,
        updated_at: format_rfc3339_micros(v.updated_at)?,
        row_version: v.row_version,
    })
}
