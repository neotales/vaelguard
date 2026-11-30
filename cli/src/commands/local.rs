//! `vaelsguard local ...` command handlers for 1-file single-user SQLite vaults.

use std::path::PathBuf;

use clap::ArgMatches;
use serde::Serialize;
use vaelsguard::error::CliError;
use vaelsguard::fs_safe::ensure_existing_local_db_file;
use vaelsguard_client::{
    ClientError, DetectedContainer, InitVgdbOptions, LocalVaultClient, VgdbContainerMode,
    generate_litestream_config, list_unlock_slot_hints_with_options, read_vgdb1_header_unverified,
    sniff_container_format,
};
use vaelsguard_core::{Id, format_rfc3339_micros};
use vaelsguard_seal::{FactorManifest, LocalPasswordParams, OpenLimits};

use crate::commands::{SlotOverride, open_local, resolve_local_db_path};
use crate::factors::{
    UnlockPasswordOverride, collect_new_slot_factors, collect_unlock_factors,
    has_any_unlock_factor_flags,
};
use crate::output::emit;

#[derive(Serialize)]
struct LocalInitOut {
    db_path: String,
    tenant_id: Id,
    slot_id: Id,
    slot_label: String,
    litestream: bool,
}

#[derive(Serialize)]
struct UnlockSlotOut {
    id: Id,
    slot_label: String,
    status: String,
    factors: Vec<String>,
    created_at: String,
    revoked_at: Option<String>,
    row_version: u64,
}

#[derive(Serialize)]
struct BackupOut {
    db_path: String,
    backup_path: String,
}

#[derive(Serialize)]
struct LitestreamOut {
    yaml: String,
}

#[derive(Serialize)]
struct RevokeSlotOut {
    slot_id: Id,
    revoked: bool,
}

/// Handle `vaelsguard local <subcommand>`.
pub async fn handle(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    match sub.subcommand() {
        Some(("init", args)) => handle_init(root, args, json).await,
        Some(("add-slot", args)) => handle_add_slot(root, args, json).await,
        Some(("list-slots", args)) => handle_list_slots(root, args, json).await,
        Some(("revoke-slot", args)) => handle_revoke_slot(root, args, json).await,
        Some(("backup", args)) => handle_backup(root, args, json).await,
        Some(("litestream-config", args)) => handle_litestream(root, args, json),
        _ => Err(CliError::InvalidArgs("unknown local subcommand".to_owned())),
    }
}

async fn handle_init(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    let db_path = resolve_local_db_path(root, args)?;
    let label = args
        .get_one::<String>("label")
        .map_or("primary", String::as_str);
    let fips = root.get_flag("fips");
    let litestream = root.get_flag("litestream");
    if fips && litestream {
        return Err(CliError::Client(ClientError::FipsDisallowed(
            "litestream is disallowed in FIPS mode",
        )));
    }
    let owned = collect_unlock_factors(root, true, true, &UnlockPasswordOverride::UseGlobalFlags)?;
    let inputs: Vec<_> = owned.iter().map(|f| f.as_input()).collect();
    let container = if fips {
        VgdbContainerMode::Vgdb1Fips
    } else if litestream {
        VgdbContainerMode::PlainSqlite
    } else {
        VgdbContainerMode::Vgdb1Default
    };
    let client = LocalVaultClient::init_with_options(
        &db_path,
        label,
        &inputs,
        LocalPasswordParams::default(),
        InitVgdbOptions {
            container,
            litestream_managed: litestream,
            ..InitVgdbOptions::default()
        },
    )
    .await?;
    let out = LocalInitOut {
        db_path: db_path.display().to_string(),
        tenant_id: client.tenant_id(),
        slot_id: client.active_slot_id(),
        slot_label: label.to_owned(),
        litestream,
    };
    emit(json, &out, |v| {
        println!(
            "Initialized local vault {} (slot_id={}, label={}, litestream={})",
            v.db_path, v.slot_id, v.slot_label, v.litestream
        );
    })
}

async fn handle_add_slot(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    let db_path = resolve_local_db_path(root, args)?;
    let label = args
        .get_one::<String>("label")
        .ok_or_else(|| CliError::InvalidArgs("--label is required".to_owned()))?;
    let client = open_local(
        root,
        Some(db_path),
        SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    let new_owned = collect_new_slot_factors(args)?;
    let new_inputs: Vec<_> = new_owned.iter().map(|f| f.as_input()).collect();
    let slot = client
        .add_unlock_slot(label, &new_inputs, LocalPasswordParams::default())
        .await?;
    let out = slot_to_out(&slot, client.is_fips_mode())?;
    emit(json, &out, |v| {
        println!(
            "Added unlock slot {} (label={}, factors={})",
            v.id,
            v.slot_label,
            v.factors.join("+")
        );
    })
}

async fn handle_list_slots(
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let db_path = resolve_local_db_path(root, args)?;
    ensure_existing_local_db_file(&db_path)?;
    let litestream = root.get_flag("litestream");
    let require_fips = root.get_flag("fips");
    let out: Vec<UnlockSlotOut> = if has_any_unlock_factor_flags(root) {
        let client = open_local(
            root,
            Some(db_path),
            SlotOverride::FromGlobal,
            &UnlockPasswordOverride::UseGlobalFlags,
        )
        .await?;
        let slots = client.list_unlock_slots().await?;
        let is_fips = client.is_fips_mode();
        slots
            .iter()
            .map(|s| slot_to_out(s, is_fips))
            .collect::<Result<Vec<_>, _>>()?
    } else {
        let hints = list_unlock_slot_hints_with_options(&db_path, litestream, require_fips).await?;
        hints
            .into_iter()
            .map(|h| UnlockSlotOut {
                id: h.slot_id,
                slot_label: h.slot_label,
                status: "active".to_owned(),
                factors: h
                    .factors
                    .into_iter()
                    .map(|f| f.kind.as_str().to_owned())
                    .collect(),
                created_at: String::new(),
                revoked_at: None,
                row_version: 1,
            })
            .collect()
    };
    emit(json, &out, |list| {
        for s in list {
            println!(
                "{}\t{}\t{}\t[{}]\tv{}",
                s.id,
                s.slot_label,
                s.status,
                s.factors.join("+"),
                s.row_version
            );
        }
    })
}

async fn handle_revoke_slot(
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let db_path = resolve_local_db_path(root, args)?;
    let slot_ids: Vec<&String> = root
        .get_many::<String>("slot-id")
        .map_or_default(Iterator::collect);
    if slot_ids.len() > 2 || (args.contains_id("unlock-slot-id") && slot_ids.len() > 1) {
        return Err(CliError::InvalidArgs(
            "too many --slot-id flags for local revoke-slot".to_owned(),
        ));
    }
    let unlock_override = if let Some(u) = args.get_one::<String>("unlock-slot-id") {
        Some(
            Id::parse_str(u)
                .map_err(|_| CliError::InvalidArgs("invalid --unlock-slot-id UUID".to_owned()))?,
        )
    } else if slot_ids.len() >= 2 {
        Some(
            Id::parse_str(slot_ids[0])
                .map_err(|_| CliError::InvalidArgs("invalid unlock --slot-id UUID".to_owned()))?,
        )
    } else {
        None
    };
    let target_raw = slot_ids.last().copied().ok_or_else(|| {
        CliError::InvalidArgs("--slot-id <uuid> is required for local revoke-slot".to_owned())
    })?;
    let target_id = Id::parse_str(target_raw)
        .map_err(|_| CliError::InvalidArgs("invalid target --slot-id UUID".to_owned()))?;

    let client = open_local(
        root,
        Some(db_path),
        SlotOverride::Explicit(unlock_override),
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    let expected_row_version = if let Some(&v) = args.get_one::<u64>("expected-row-version") {
        v
    } else {
        let slots = client.list_unlock_slots().await?;
        slots
            .into_iter()
            .find(|s| s.id == target_id)
            .ok_or(CliError::Client(ClientError::NotFound))?
            .row_version
    };
    client
        .revoke_unlock_slot(target_id, expected_row_version)
        .await?;
    let out = RevokeSlotOut {
        slot_id: target_id,
        revoked: true,
    };
    emit(json, &out, |v| {
        println!("Revoked unlock slot {}", v.slot_id);
    })
}

async fn handle_backup(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    let db_path = resolve_local_db_path(root, args)?;
    let out_path = args
        .get_one::<PathBuf>("out")
        .ok_or_else(|| CliError::InvalidArgs("--out is required".to_owned()))?;
    let client = open_local(
        root,
        Some(db_path.clone()),
        SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    client.backup_to(out_path).await?;
    let out = BackupOut {
        db_path: db_path.display().to_string(),
        backup_path: out_path.display().to_string(),
    };
    emit(json, &out, |v| {
        println!("Backed up {} -> {}", v.db_path, v.backup_path);
    })
}

fn handle_litestream(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    if root.get_flag("fips") {
        return Err(CliError::Client(ClientError::FipsDisallowed(
            "litestream replication is disallowed in FIPS mode",
        )));
    }
    let db_path = resolve_local_db_path(root, args)?;
    if db_path.exists() && sniff_container_format(&db_path)? == DetectedContainer::Vgdb1 {
        let hdr = read_vgdb1_header_unverified(&db_path)?;
        if hdr.fips_mode() {
            return Err(CliError::Client(ClientError::FipsDisallowed(
                "litestream replication is disallowed on FIPS VGDB1 containers",
            )));
        }
        return Err(CliError::InvalidArgs(
            "litestream is incompatible with VGDB1 encrypted containers; use --plain-sqlite"
                .to_owned(),
        ));
    }
    let replica = args
        .get_one::<String>("replica")
        .ok_or_else(|| CliError::InvalidArgs("--replica is required".to_owned()))?;
    let yaml = generate_litestream_config(&db_path, replica)?;
    if json {
        emit(true, &LitestreamOut { yaml }, |_| {})
    } else {
        print!("{yaml}");
        Ok(())
    }
}

fn slot_to_out(
    slot: &vaelsguard_core::VaultLocalUnlockSlot,
    fips_mode: bool,
) -> Result<UnlockSlotOut, CliError> {
    let limits = if fips_mode {
        OpenLimits::fips()
    } else {
        OpenLimits::default()
    };
    let factors = FactorManifest::decode(&slot.factor_manifest, &limits).map_or_else(
        |_| vec!["unknown".to_owned()],
        |m| {
            m.descriptors
                .iter()
                .map(|d| d.kind().as_str().to_owned())
                .collect()
        },
    );
    Ok(UnlockSlotOut {
        id: slot.id,
        slot_label: slot.slot_label.clone(),
        status: slot.status.as_str().to_owned(),
        factors,
        created_at: format_rfc3339_micros(slot.created_at)?,
        revoked_at: slot.revoked_at.map(format_rfc3339_micros).transpose()?,
        row_version: slot.row_version,
    })
}
