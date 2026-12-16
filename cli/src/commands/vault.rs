//! `vaelguard vault ...` (`v ...`) command handlers (local singleton or `--server`).

use clap::ArgMatches;
use serde::Serialize;
use vaelguard::error::CliError;
use vaelguard_client::save_config;
use vaelguard_core::api::{CreateVaultDto, VaultDto};
use vaelguard_core::{Id, VaultKind, VaultSlug};

use crate::commands::{
    TargetClient, load_config_strict, local_vault_to_dto, open_target, resolve_remote_vault,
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

/// Handle `vaelguard vault <subcommand>`.
pub async fn handle(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    if let Some(("use", args)) = sub.subcommand() {
        return handle_use_vault(args, json);
    }

    let target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
    match sub.subcommand() {
        Some(("list", _)) => handle_list(&target, json).await,
        Some(("create", args)) => handle_create(&target, args, json).await,
        Some(("delete", args)) => handle_delete(&target, args, json).await,
        Some(("get", args)) => handle_get(&target, args, json).await,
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
        TargetClient::Local(local) => vec![local_vault_to_dto(&local.vault().await?)?],
        TargetClient::Remote(remote) => remote.list_vaults().await?,
    };
    emit_vault_list(json, &vaults)
}

async fn handle_get(target: &TargetClient, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    let raw = args
        .get_one::<String>("vault-id-or-slug")
        .ok_or_else(|| CliError::InvalidArgs("vault-id-or-slug is required".to_owned()))?;
    let dto = match target {
        TargetClient::Local(local) => {
            let slug = local.vault().await?.slug.as_str().to_owned();
            if *raw != slug && Id::parse_str(raw).ok() != Some(local.vault_id()) {
                return Err(CliError::InvalidArgs(
                    "local databases hold exactly one vault; omit --vault or match its slug/UUID"
                        .to_owned(),
                ));
            }
            local_vault_to_dto(&local.vault().await?)?
        }
        TargetClient::Remote(remote) => resolve_remote_vault(remote, Some(raw)).await?,
    };
    emit(json, &dto, |v| {
        println!(
            "{}\t{}\t{}\t{:?}\tv{}",
            v.id, v.slug, v.name, v.vault_kind, v.row_version
        );
    })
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
        TargetClient::Local(_) => {
            return Err(CliError::InvalidArgs(
                "local .vgdb databases hold exactly one vault (created by 'vaelguard init'); use --server to create additional vaults"
                    .to_owned(),
            ));
        }
        TargetClient::Remote(remote) => {
            remote
                .create_vault(&CreateVaultDto {
                    id: None,
                    slug: slug.clone(),
                    name: name.to_owned(),
                    description: description.map(str::to_owned),
                    vault_kind: kind,
                    encryption_mode: None,
                    current_inner_key_id: None,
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
        TargetClient::Local(_) => {
            return Err(CliError::InvalidArgs(
                "the singleton local vault cannot be deleted; remove the .vgdb file to destroy it"
                    .to_owned(),
            ));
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
