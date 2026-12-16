//! Local split-socket daemon (`daemon`), `unlock`/`lock` shortcuts, and agent `policy`/`token` commands.

use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::ArgMatches;
use serde::Serialize;
use vaelguard::error::CliError;
use vaelguard::fs_safe::ensure_existing_local_db_file;
use vaelguard_client::{
    ClientError, Fido2PrfProvider as _, Fido2TokenCliProvider, KeyringPurpose,
    OsKeyringProvider as _, SystemKeyringProvider, YkmanCliProvider, YubiKeyProvider as _,
    validate_config_path,
};
use vaelguard_core::api::WireSecretText;
use vaelguard_core::{
    GrantEffect, Id, KeyBytes, LocalFactorKind, SecretBytes, Timestamp, VaultAgentPolicy,
    floor_micros, format_rfc3339_micros,
};
use vaelguard_daemon::{
    AgentPolicyDto, DaemonClient, DaemonConfig, DaemonRequest, DaemonResponse, DaemonServer,
    PingStatus, PolicyUpsertInput, WireFactorInput,
};

use crate::commands::{
    SlotOverride, ensure_local_only, ensure_vgdb_satisfies_fips, load_config_best_effort,
    open_local, resolve_alias_or_db_path, resolve_local_db_context, resolve_local_group_id,
    resolve_runtime_dir,
};
use crate::factors::{
    OwnedFactor, UnlockPasswordOverride, collect_unlock_factors, has_any_unlock_factor_flags,
};
use crate::output::emit;

#[derive(Serialize)]
struct DaemonStartedOut {
    runtime_dir: String,
    idle_lock_secs: u64,
    clipboard_ttl_secs: u64,
    fips_only: bool,
}

#[derive(Serialize)]
struct DaemonDbStatusOut {
    path: String,
    fips_mode: bool,
    is_vgdb1: bool,
}

#[derive(Serialize)]
struct DaemonStatusOut {
    unlocked_dbs: Vec<String>,
    clipboard_armed: bool,
    fips_only: bool,
    dbs: Vec<DaemonDbStatusOut>,
}

#[derive(Serialize)]
struct UnlockOut {
    db_path: String,
    db_id_hex: String,
}

#[derive(Serialize)]
struct LockOut {
    all: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    db_path: Option<String>,
    locked: bool,
}

#[derive(Serialize)]
struct PolicyAddedOut {
    id: Id,
    name: String,
    effect: GrantEffect,
}

#[derive(Serialize)]
struct IssuedTokenOut {
    token_id: Id,
    token_prefix: String,
    token: WireSecretText,
}

#[derive(Serialize)]
struct TokenMetaOut {
    id: Id,
    label: String,
    token_prefix: String,
    policy_ids: Vec<Id>,
    used_count: u64,
    max_uses: Option<u64>,
    expires_at: Option<String>,
    revoked_at: Option<String>,
    row_version: u64,
}

#[derive(Serialize)]
struct StopOut {
    stopped: bool,
}

#[derive(Serialize)]
struct ClearOut {
    cleared: bool,
}

#[derive(Serialize)]
struct RevokePolOut {
    policy_id: Id,
    revoked: bool,
}

#[derive(Serialize)]
struct RevokeTokOut {
    token_id: Id,
    revoked: bool,
}

/// Handle `vaelguard daemon <subcommand>`.
#[allow(clippy::too_many_lines)]
pub async fn handle_daemon(
    root: &ArgMatches,
    sub: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let runtime_dir = resolve_runtime_dir(root)?;
    match sub.subcommand() {
        Some(("start", args)) => {
            let cfg = load_config_best_effort();
            let idle_secs = args
                .get_one::<u64>("idle-secs")
                .copied()
                .unwrap_or(cfg.idle_lock_secs);
            let clip_ttl = args
                .get_one::<u64>("clip-ttl")
                .copied()
                .unwrap_or(cfg.clipboard_ttl_secs);
            let require_fips = root.get_flag("fips");
            let d_cfg = DaemonConfig {
                runtime_dir: runtime_dir.clone(),
                default_idle_lock_secs: idle_secs,
                default_clipboard_ttl_secs: clip_ttl,
                require_fips,
                ssh_agent_enabled: true,
                ssh_agent_lease_ttl: std::time::Duration::from_mins(15),
            };
            let server = DaemonServer::start(d_cfg)?;
            let mut shutdown_rx = server.subscribe_shutdown();
            let out = DaemonStartedOut {
                runtime_dir: server.runtime_dir().display().to_string(),
                idle_lock_secs: idle_secs,
                clipboard_ttl_secs: clip_ttl,
                fips_only: require_fips,
            };
            emit(json, &out, |v| {
                println!(
                    "vaelguard daemon listening in {} (idle={}s, clip_ttl={}s, fips_only={})",
                    v.runtime_dir, v.idle_lock_secs, v.clipboard_ttl_secs, v.fips_only
                );
            })?;

            tokio::select! {
                () = wait_for_shutdown(&mut shutdown_rx) => {}
                () = wait_for_termination_signal() => {}
            }
            server.shutdown().await;
            Ok(())
        }
        Some(("stop", _)) => {
            let mut client = DaemonClient::connect_human(&runtime_dir).await?;
            let _ = client.request(&DaemonRequest::Shutdown).await?;
            emit(json, &StopOut { stopped: true }, |_| {
                println!("Daemon stopped");
            })
        }
        Some(("status", _)) => {
            let mut client = DaemonClient::connect_human(&runtime_dir).await?;
            let DaemonResponse::Ping(PingStatus {
                unlocked_dbs,
                clipboard_armed,
                dbs,
                fips_only,
            }) = client.request(&DaemonRequest::Ping).await?
            else {
                return Err(CliError::Io("unexpected daemon Ping response".to_owned()));
            };
            let out = DaemonStatusOut {
                unlocked_dbs: unlocked_dbs
                    .into_iter()
                    .map(|p| p.display().to_string())
                    .collect(),
                clipboard_armed,
                fips_only,
                dbs: dbs
                    .into_iter()
                    .map(|d| DaemonDbStatusOut {
                        path: d.path.display().to_string(),
                        fips_mode: d.fips_mode,
                        is_vgdb1: d.is_vgdb1,
                    })
                    .collect(),
            };
            emit(json, &out, |s| {
                println!(
                    "unlocked_dbs={} clipboard_armed={} fips_only={}",
                    s.unlocked_dbs.len(),
                    s.clipboard_armed,
                    s.fips_only
                );
                if s.dbs.is_empty() {
                    for db in &s.unlocked_dbs {
                        println!("  {db}");
                    }
                } else {
                    for db in &s.dbs {
                        println!(
                            "  {}\tis_vgdb1={}\tfips_mode={}",
                            db.path, db.is_vgdb1, db.fips_mode
                        );
                    }
                }
            })
        }
        Some(("clip-clear", _)) => {
            let mut client = DaemonClient::connect_human(&runtime_dir).await?;
            let _ = client.request(&DaemonRequest::ClipboardClear).await?;
            emit(json, &ClearOut { cleared: true }, |_| {
                println!("Clipboard cleared");
            })
        }
        _ => Err(CliError::InvalidArgs(
            "unknown daemon subcommand".to_owned(),
        )),
    }
}

async fn wait_for_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

#[cfg(unix)]
async fn wait_for_termination_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut sigterm) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
        }
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_termination_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

/// Handle `vaelguard unlock [alias-or-db]`.
pub async fn handle_unlock(
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let target = args.get_one::<String>("target").map(String::as_str);
    let (db_path, litestream, _) = resolve_alias_or_db_path(root, target)?;
    ensure_existing_local_db_file(&db_path)?;
    validate_config_path(&db_path)?;

    let runtime_dir = resolve_runtime_dir(root)?;
    let mut client = DaemonClient::connect_human(&runtime_dir).await?;
    let idle_ttl_secs = args.get_one::<u64>("idle-secs").copied();
    let use_keyring = args.get_flag("keyring");
    let yk_slot_opt = args.get_one::<u8>("yubikey-slot").copied();
    let use_fido2 = args.get_flag("fido2");
    let require_fips = root.get_flag("fips");

    if require_fips {
        ensure_vgdb_satisfies_fips(&db_path)?;
        if yk_slot_opt.is_some() {
            return Err(CliError::Client(ClientError::FipsDisallowed(
                "YubiKey HMAC-SHA1 factor is disallowed in FIPS mode",
            )));
        }
    }

    if let Some(s) = yk_slot_opt
        && !matches!(s, 1 | 2)
    {
        return Err(CliError::InvalidArgs(
            "--yubikey-slot must be 1 or 2".to_owned(),
        ));
    }

    let slot_id_opt = parse_slot_id(root)?;

    let factors: Vec<WireFactorInput> = if use_keyring || yk_slot_opt.is_some() || use_fido2 {
        collect_provider_wire_factors(
            root,
            &mut client,
            &db_path,
            slot_id_opt,
            litestream,
            ProviderUnlockOpts {
                use_keyring,
                yk_slot_opt,
                use_fido2,
                require_fips,
            },
        )
        .await?
    } else {
        let owned =
            collect_unlock_factors(root, true, false, &UnlockPasswordOverride::UseGlobalFlags)?;
        owned
            .into_iter()
            .map(owned_to_wire_factor)
            .collect::<Result<Vec<_>, _>>()?
    };

    let DaemonResponse::Unlocked { db_id_hex } = client
        .request(&DaemonRequest::UnlockDb {
            db_path: db_path.clone(),
            slot_id: slot_id_opt,
            idle_ttl_secs,
            litestream,
            require_fips,
            factors,
        })
        .await?
    else {
        return Err(CliError::Io(
            "unexpected daemon UnlockDb response".to_owned(),
        ));
    };

    let out = UnlockOut {
        db_path: db_path.display().to_string(),
        db_id_hex,
    };
    emit(json, &out, |v| {
        println!("Unlocked {} (db_id={})", v.db_path, v.db_id_hex);
    })
}

struct ProviderUnlockOpts {
    use_keyring: bool,
    yk_slot_opt: Option<u8>,
    use_fido2: bool,
    require_fips: bool,
}

#[allow(clippy::too_many_lines)]
async fn collect_provider_wire_factors(
    root: &ArgMatches,
    client: &mut DaemonClient,
    db_path: &Path,
    slot_id_opt: Option<Id>,
    litestream: bool,
    opts: ProviderUnlockOpts,
) -> Result<Vec<WireFactorInput>, CliError> {
    let ProviderUnlockOpts {
        use_keyring,
        yk_slot_opt,
        use_fido2,
        require_fips,
    } = opts;
    let DaemonResponse::Slots(slots) = client
        .request(&DaemonRequest::DiscoverUnlockSlots {
            db_path: db_path.to_path_buf(),
            litestream,
        })
        .await?
    else {
        return Err(CliError::Io(
            "unexpected daemon DiscoverUnlockSlots response".to_owned(),
        ));
    };

    let cli_factors = if has_any_unlock_factor_flags(root) {
        collect_unlock_factors(root, false, false, &UnlockPasswordOverride::UseGlobalFlags)?
    } else {
        Vec::new()
    };

    let require_fido2 = use_fido2
        || cli_factors
            .iter()
            .any(|cf| matches!(cf, OwnedFactor::Fido2Prf(_)));
    let require_keyfile = cli_factors
        .iter()
        .any(|cf| matches!(cf, OwnedFactor::KeyFilePath(_)));
    let require_recovery = cli_factors
        .iter()
        .any(|cf| matches!(cf, OwnedFactor::Recovery(_)));
    let require_keyring_factor = cli_factors
        .iter()
        .any(|cf| matches!(cf, OwnedFactor::OsKeyring(_)));

    let kr = SystemKeyringProvider::new();
    for slot in &slots {
        if require_fips
            && slot
                .factor_kinds
                .contains(&LocalFactorKind::YubiKeyChallenge)
        {
            continue;
        }
        if let Some(target_id) = slot_id_opt
            && slot.slot_id != target_id
        {
            continue;
        }
        if slot_id_opt.is_none() {
            if let Some(want_yk) = yk_slot_opt
                && !slot.factors.iter().any(|f| {
                    f.kind == LocalFactorKind::YubiKeyChallenge && f.yubikey_slot == Some(want_yk)
                })
            {
                continue;
            }
            if (require_fido2
                && !slot
                    .factor_kinds
                    .contains(&LocalFactorKind::Fido2HmacSecret))
                || (require_keyfile && !slot.factor_kinds.contains(&LocalFactorKind::KeyFile))
                || (require_recovery && !slot.factor_kinds.contains(&LocalFactorKind::Recovery))
                || (require_keyring_factor
                    && !slot.factor_kinds.contains(&LocalFactorKind::OsKeyring))
            {
                continue;
            }
        }
        let mut db_id = [0u8; 16];
        let Ok(decoded_db) = hex::decode(&slot.db_id_hex) else {
            continue;
        };
        if decoded_db.len() != 16 {
            continue;
        }
        db_id.copy_from_slice(&decoded_db);

        let slot_has_os_keyring = slot.factor_kinds.contains(&LocalFactorKind::OsKeyring);
        let mut out = Vec::with_capacity(slot.factors.len());
        let mut ok = true;

        for f in &slot.factors {
            match f.kind {
                LocalFactorKind::Password => {
                    if let Some(pw) = cli_factors.iter().find_map(|cf| match cf {
                        OwnedFactor::Password(p) => Some(SecretBytes::from_slice(p.expose())),
                        _ => None,
                    }) {
                        out.push(WireFactorInput::Password(pw));
                    } else if use_keyring
                        && !slot_has_os_keyring
                        && let Ok(Some(cached)) = kr
                            .load_secret(db_id, slot.slot_id, KeyringPurpose::UnlockPassword)
                            .await
                    {
                        out.push(WireFactorInput::Password(cached));
                    } else {
                        ok = false;
                        break;
                    }
                }
                LocalFactorKind::KeyFile => {
                    if let Some(p) = cli_factors.iter().find_map(|cf| match cf {
                        OwnedFactor::KeyFilePath(p) => Some(p.clone()),
                        _ => None,
                    }) {
                        out.push(WireFactorInput::KeyFilePath(anchor_keyfile_path(p)?));
                    } else {
                        ok = false;
                        break;
                    }
                }
                LocalFactorKind::Recovery => {
                    if let Some(k) = cli_factors.iter().find_map(|cf| match cf {
                        OwnedFactor::Recovery(k) => Some(KeyBytes::new(*k.expose())),
                        _ => None,
                    }) {
                        out.push(WireFactorInput::Recovery(k));
                    } else {
                        ok = false;
                        break;
                    }
                }
                LocalFactorKind::OsKeyring => {
                    if let Some(k) = cli_factors.iter().find_map(|cf| match cf {
                        OwnedFactor::OsKeyring(k) => Some(KeyBytes::new(*k.expose())),
                        _ => None,
                    }) {
                        out.push(WireFactorInput::OsKeyring(k));
                    } else if use_keyring
                        && let Ok(Some(sec)) = kr
                            .load_secret(db_id, slot.slot_id, KeyringPurpose::Factor)
                            .await
                        && let Some(kb) = KeyBytes::from_slice(sec.expose())
                    {
                        out.push(WireFactorInput::OsKeyring(kb));
                    } else {
                        ok = false;
                        break;
                    }
                }
                LocalFactorKind::YubiKeyChallenge => {
                    if let (Some(want_slot), Some(slot_num), Some(chal)) =
                        (yk_slot_opt, f.yubikey_slot, f.yubikey_domain_challenge)
                        && want_slot == slot_num
                    {
                        let yk = YkmanCliProvider::new();
                        let resp = yk.challenge_response(slot_num, &chal).await?;
                        out.push(WireFactorInput::YubiKeyResponse(resp));
                    } else {
                        ok = false;
                        break;
                    }
                }
                LocalFactorKind::Fido2HmacSecret => {
                    if let Some(k) = cli_factors.iter().find_map(|cf| match cf {
                        OwnedFactor::Fido2Prf(k) => Some(KeyBytes::new(*k.expose())),
                        _ => None,
                    }) {
                        out.push(WireFactorInput::Fido2HmacSecret(k));
                    } else if use_fido2
                        && let (Some(salt), Some(cid)) =
                            (f.fido2_salt, f.fido2_credential_id.as_deref())
                    {
                        let rp_id = f.fido2_rp_id.as_deref().unwrap_or("vaelguard.local");
                        let fido = Fido2TokenCliProvider::new(rp_id, "/dev/hidraw0")?;
                        let prf = fido.evaluate_prf(cid, &salt).await?;
                        out.push(WireFactorInput::Fido2HmacSecret(prf));
                    } else {
                        ok = false;
                        break;
                    }
                }
            }
        }
        if ok && !out.is_empty() {
            return Ok(out);
        }
    }

    Err(CliError::Client(ClientError::AuthFailed))
}

fn anchor_keyfile_path(p: std::path::PathBuf) -> Result<std::path::PathBuf, CliError> {
    if p.is_absolute() {
        Ok(p)
    } else {
        Ok(std::env::current_dir()
            .map_err(|e| CliError::Io(format!("failed reading current_dir: {}", e.kind())))?
            .join(p))
    }
}

fn owned_to_wire_factor(f: OwnedFactor) -> Result<WireFactorInput, CliError> {
    Ok(match f {
        OwnedFactor::Password(s) => WireFactorInput::Password(s),
        OwnedFactor::KeyFilePath(p) => WireFactorInput::KeyFilePath(anchor_keyfile_path(p)?),
        OwnedFactor::OsKeyring(k) => WireFactorInput::OsKeyring(k),
        OwnedFactor::Fido2Prf(k) => WireFactorInput::Fido2HmacSecret(k),
        OwnedFactor::Recovery(k) => WireFactorInput::Recovery(k),
    })
}

fn parse_slot_id(root: &ArgMatches) -> Result<Option<Id>, CliError> {
    let Some(vals) = root.get_many::<String>("slot-id") else {
        return Ok(None);
    };
    let list: Vec<&String> = vals.collect();
    if list.len() > 1 {
        return Err(CliError::InvalidArgs(
            "at most one --slot-id unlock override is allowed".to_owned(),
        ));
    }
    list.first()
        .map(|s| {
            Id::parse_str(s).map_err(|_| CliError::InvalidArgs("invalid --slot-id UUID".to_owned()))
        })
        .transpose()
}

/// Handle `vaelguard lock [alias-or-db | --all]`.
pub async fn handle_lock(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    let runtime_dir = resolve_runtime_dir(root)?;
    let mut client = DaemonClient::connect_human(&runtime_dir).await?;
    let all = args.get_flag("all");
    let target = args.get_one::<String>("target").map(String::as_str);

    if all && target.is_some() {
        return Err(CliError::InvalidArgs(
            "cannot combine [alias-or-db] with --all".to_owned(),
        ));
    }

    if all {
        let _ = client.request(&DaemonRequest::LockAll).await?;
        let out = LockOut {
            all: true,
            db_path: None,
            locked: true,
        };
        emit(json, &out, |_| println!("Locked all databases in daemon"))
    } else {
        let (db_path, _, _) = resolve_alias_or_db_path(root, target)?;
        let _ = client
            .request(&DaemonRequest::LockDb {
                db_path: db_path.clone(),
            })
            .await?;
        let out = LockOut {
            all: false,
            db_path: Some(db_path.display().to_string()),
            locked: true,
        };
        emit(json, &out, |v| {
            println!("Locked {}", v.db_path.as_deref().unwrap_or("database"));
        })
    }
}

/// Connect to a running daemon that already has the active `.vgdb` unlocked.
///
/// Policy/token management must go through the daemon whenever it holds the
/// unlocked session and the caller supplied no unlock factors: writing those
/// rows through a second direct local unlock would be invisible to the
/// daemon's in-memory session (`AgentExec` would then deny the token).
/// Returns `(client, canonical db_path, vault_slug)` on success.
async fn try_policy_daemon(root: &ArgMatches) -> Option<(DaemonClient, PathBuf, String)> {
    if has_any_unlock_factor_flags(root) {
        return None;
    }
    let (db_path, _, _) = resolve_local_db_context(root).ok()?;
    let canon = std::fs::canonicalize(&db_path).ok()?;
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
    let vault_slug = match root.get_one::<String>("vault") {
        Some(raw) if Id::parse_str(raw).is_ok() => {
            let id = Id::parse_str(raw).ok()?;
            let DaemonResponse::Vaults(vaults) = client
                .request(&DaemonRequest::ListVaults {
                    db_path: canon.clone(),
                })
                .await
                .ok()?
            else {
                return None;
            };
            vaults.iter().find(|v| v.id == id).map(|v| v.slug.clone())?
        }
        Some(raw) => raw.clone(),
        None => {
            let DaemonResponse::Vaults(vaults) = client
                .request(&DaemonRequest::ListVaults {
                    db_path: canon.clone(),
                })
                .await
                .ok()?
            else {
                return None;
            };
            if vaults.len() == 1 {
                vaults.into_iter().next().expect("single vault").slug
            } else {
                return None;
            }
        }
    };
    Some((client, canon, vault_slug))
}

/// Handle `vaelguard policy <subcommand>`.
#[allow(clippy::too_many_lines)]
pub async fn handle_policy(
    root: &ArgMatches,
    sub: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    ensure_local_only(root, "policy")?;
    match sub.subcommand() {
        Some(("ls", args)) => {
            let include_revoked = args.get_flag("include-revoked");
            let dtos: Vec<AgentPolicyDto> =
                if let Some((mut client, db_path, vault_slug)) = try_policy_daemon(root).await {
                    let DaemonResponse::Policies(dtos) = client
                        .request(&DaemonRequest::PolicyList {
                            db_path,
                            vault_slug,
                            include_revoked,
                        })
                        .await?
                    else {
                        return Err(CliError::Io(
                            "unexpected daemon PolicyList response".to_owned(),
                        ));
                    };
                    dtos
                } else {
                    let local = open_local(
                        root,
                        None,
                        SlotOverride::FromGlobal,
                        &UnlockPasswordOverride::UseGlobalFlags,
                    )
                    .await?;
                    local
                        .list_agent_policies(include_revoked)
                        .await?
                        .iter()
                        .map(AgentPolicyDto::from_policy)
                        .collect::<Result<Vec<_>, _>>()?
                };
            emit(json, &dtos, |list| {
                for p in list {
                    println!(
                        "{}\t{}\t{}\tuse={} meta={} reveal={} write={}\tcmds=[{}]",
                        p.id,
                        p.name,
                        p.effect.as_str(),
                        p.can_use,
                        p.can_read_meta,
                        p.can_reveal,
                        p.can_write,
                        p.allowed_commands.join(",")
                    );
                }
            })
        }
        Some(("add", args)) => handle_policy_add(root, args, json).await,
        Some(("rm", args)) => handle_policy_rm(root, args, json).await,
        Some(("token", tok_sub)) => handle_policy_token(root, tok_sub, json).await,
        _ => Err(CliError::InvalidArgs(
            "unknown policy subcommand".to_owned(),
        )),
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_policy_add(
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let name = args
        .get_one::<String>("name")
        .ok_or_else(|| CliError::InvalidArgs("policy name required".to_owned()))?
        .clone();
    let effect_str = args
        .get_one::<String>("effect")
        .map_or("allow", String::as_str);
    let effect = GrantEffect::parse(effect_str)
        .map_err(|_| CliError::InvalidArgs(format!("invalid --effect '{effect_str}'")))?;

    let group_arg = args.get_one::<String>("group").map(String::as_str);
    let include_subfolders = args.get_flag("include-subfolders");
    let tag_arg = args.get_one::<String>("tag").map(String::as_str);
    let entry_arg = args.get_one::<String>("entry").map(String::as_str);
    let mut allowed_fields: Vec<String> = args
        .get_many::<String>("field")
        .map_or_else(Vec::new, |vs| vs.cloned().collect());
    if allowed_fields.is_empty() && effect == GrantEffect::Allow {
        allowed_fields.push("*".to_owned());
    }
    let allowed_commands: Vec<String> = args
        .get_many::<String>("cmd")
        .map_or_else(Vec::new, |vs| vs.cloned().collect());
    let caps: Vec<&String> = args
        .get_many::<String>("cap")
        .map_or_default(Iterator::collect);
    let (mut can_use, mut can_read_meta, mut can_reveal, mut can_write) =
        (false, false, false, false);
    if caps.is_empty() {
        can_use = true;
    } else {
        for c in caps {
            match c.to_ascii_lowercase().as_str() {
                "use" => can_use = true,
                "read-meta" | "meta" => can_read_meta = true,
                "reveal" => can_reveal = true,
                "write" => can_write = true,
                _ => {
                    return Err(CliError::InvalidArgs(format!(
                        "invalid --cap '{c}'; expected use, read-meta, reveal, or write"
                    )));
                }
            }
        }
    }

    let (tag_key, tag_value) = match tag_arg {
        Some(raw) => {
            if let Some((k, v)) = raw.split_once('=') {
                (Some(k.to_owned()), Some(v.to_owned()))
            } else {
                (Some(raw.to_owned()), None)
            }
        }
        None => (None, None),
    };
    let (secret_id, path_pattern) = match entry_arg {
        Some(raw) => {
            if let Ok(id) = Id::parse_str(raw) {
                (Some(id), None)
            } else {
                (None, Some(raw.to_owned()))
            }
        }
        None => (None, None),
    };
    let priority = i64::from(*args.get_one::<i32>("priority").unwrap_or(&0));
    let description = args.get_one::<String>("description").cloned();
    let policy_id = Id::now_v7();

    // Group-scoped policies need local group resolution; all other forms go
    // through the daemon session when it already holds the DB unlocked.
    if group_arg.is_none()
        && let Some((mut client, db_path, vault_slug)) = try_policy_daemon(root).await
    {
        let input = PolicyUpsertInput {
            id: Some(policy_id),
            name: name.clone(),
            description,
            effect,
            group_id: None,
            include_subgroups: include_subfolders,
            secret_id,
            path_pattern,
            tag_key,
            tag_value,
            allowed_fields,
            can_use,
            can_read_meta,
            can_reveal,
            can_write,
            allowed_commands,
            priority,
            disabled: false,
        };
        match client
            .request(&DaemonRequest::PolicyUpsert {
                db_path,
                vault_slug,
                policy: input,
            })
            .await?
        {
            DaemonResponse::Ack => {}
            _ => {
                return Err(CliError::Io(
                    "unexpected daemon PolicyUpsert response".to_owned(),
                ));
            }
        }
        return emit(
            json,
            &PolicyAddedOut {
                id: policy_id,
                name,
                effect,
            },
            |p| {
                println!(
                    "Saved policy {} (name={}, effect={})",
                    p.id,
                    p.name,
                    p.effect.as_str()
                );
            },
        );
    }

    let local = open_local(
        root,
        None,
        SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    let group_id = resolve_local_group_id(&local, group_arg).await?;
    let now = floor_micros(Timestamp::now_utc())?;
    let policy = VaultAgentPolicy {
        scope_id: local.scope_id(),
        vault_id: local.vault_id(),
        id: policy_id,
        name: name.clone(),
        description,
        effect,
        group_id,
        include_subgroups: include_subfolders,
        secret_id,
        path_pattern,
        tag_key,
        tag_value,
        allowed_fields,
        can_use,
        can_read_meta,
        can_reveal,
        can_write,
        allowed_commands,
        priority,
        disabled: false,
        created_at: now,
        updated_at: now,
        revoked_at: None,
        row_version: 1,
    };
    let _ = local.upsert_agent_policy(&policy).await?;

    emit(
        json,
        &PolicyAddedOut {
            id: policy_id,
            name,
            effect,
        },
        |p| {
            println!(
                "Saved policy {} (name={}, effect={})",
                p.id,
                p.name,
                p.effect.as_str()
            );
        },
    )
}

async fn handle_policy_rm(
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let raw_id = args
        .get_one::<String>("id")
        .ok_or_else(|| CliError::InvalidArgs("policy UUID required".to_owned()))?;
    let policy_id = Id::parse_str(raw_id)
        .map_err(|_| CliError::InvalidArgs("invalid policy UUID".to_owned()))?;
    let expected_opt = args.get_one::<u64>("expected-row-version").copied();

    if let Some((mut client, db_path, vault_slug)) = try_policy_daemon(root).await {
        let ver = if let Some(v) = expected_opt {
            v
        } else {
            let DaemonResponse::Policies(list) = client
                .request(&DaemonRequest::PolicyList {
                    db_path: db_path.clone(),
                    vault_slug: vault_slug.clone(),
                    include_revoked: false,
                })
                .await?
            else {
                return Err(CliError::Io(
                    "unexpected daemon PolicyList response".to_owned(),
                ));
            };
            list.into_iter()
                .find(|p| p.id == policy_id)
                .ok_or(CliError::Client(ClientError::NotFound))?
                .row_version
        };
        client
            .request(&DaemonRequest::PolicyRevoke {
                db_path,
                vault_slug,
                policy_id,
                expected_row_version: ver,
            })
            .await?;
        return emit(
            json,
            &RevokePolOut {
                policy_id,
                revoked: true,
            },
            |v| println!("Revoked policy {}", v.policy_id),
        );
    }

    {
        let local = open_local(
            root,
            None,
            SlotOverride::FromGlobal,
            &UnlockPasswordOverride::UseGlobalFlags,
        )
        .await?;
        let ver = match expected_opt {
            Some(v) => v,
            None => {
                local
                    .list_agent_policies(false)
                    .await?
                    .into_iter()
                    .find(|p| p.id == policy_id)
                    .ok_or(CliError::Client(ClientError::NotFound))?
                    .row_version
            }
        };
        let _ = local.revoke_agent_policy(policy_id, ver).await?;
    }

    emit(
        json,
        &RevokePolOut {
            policy_id,
            revoked: true,
        },
        |v| println!("Revoked policy {}", v.policy_id),
    )
}

async fn handle_policy_token(
    root: &ArgMatches,
    sub: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    match sub.subcommand() {
        Some(("issue", args)) => handle_policy_token_issue(root, args, json).await,
        Some(("ls", args)) => handle_policy_token_ls(root, args, json).await,
        Some(("revoke", args)) => handle_policy_token_revoke(root, args, json).await,
        _ => Err(CliError::InvalidArgs(
            "unknown policy token subcommand".to_owned(),
        )),
    }
}

async fn handle_policy_token_issue(
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let policy_strs: Vec<&String> = args
        .get_many::<String>("policy")
        .map_or_default(Iterator::collect);
    let mut policy_ids = Vec::with_capacity(policy_strs.len());
    for s in policy_strs {
        policy_ids.push(
            Id::parse_str(s)
                .map_err(|_| CliError::InvalidArgs("invalid --policy UUID".to_owned()))?,
        );
    }
    let label = args
        .get_one::<String>("label")
        .map_or("cli-token", String::as_str);
    let expires_at = if let Some(&ttl_secs) = args.get_one::<u64>("ttl") {
        if ttl_secs == 0 {
            return Err(CliError::InvalidArgs("--ttl must be >= 1".to_owned()));
        }
        let now = floor_micros(Timestamp::now_utc())?;
        Some(floor_micros(now + Duration::from_secs(ttl_secs))?)
    } else {
        None
    };
    let max_uses = args.get_one::<u64>("max-uses").copied();

    let (token_id, token_prefix, raw_token) =
        if let Some((mut client, db_path, vault_slug)) = try_policy_daemon(root).await {
            let DaemonResponse::IssuedToken {
                token_id,
                token_prefix,
                raw_token,
            } = client
                .request(&DaemonRequest::IssueAgentToken {
                    db_path,
                    vault_slug,
                    label: label.to_owned(),
                    policy_ids,
                    expires_at,
                    max_uses,
                })
                .await?
            else {
                return Err(CliError::Io(
                    "unexpected daemon IssueAgentToken response".to_owned(),
                ));
            };
            (token_id, token_prefix, raw_token)
        } else {
            let local = open_local(
                root,
                None,
                SlotOverride::FromGlobal,
                &UnlockPasswordOverride::UseGlobalFlags,
            )
            .await?;
            let (tok, raw) = local
                .issue_agent_token(label, &policy_ids, expires_at, max_uses)
                .await?;
            (tok.id, tok.token_prefix, raw)
        };

    let out = IssuedTokenOut {
        token_id,
        token_prefix,
        token: WireSecretText::new(raw_token),
    };
    emit(json, &out, |t| {
        println!("Issued token {} (prefix={})", t.token_id, t.token_prefix);
        println!("Token (shown once): {}", t.token.as_secret().as_str());
    })
}

async fn handle_policy_token_ls(
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let include_revoked = args.get_flag("include-revoked");
    let local = open_local(
        root,
        None,
        SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    let toks = local.list_agent_tokens(include_revoked).await?;
    let mut out = Vec::with_capacity(toks.len());
    for t in toks {
        out.push(TokenMetaOut {
            id: t.id,
            label: t.label,
            token_prefix: t.token_prefix,
            policy_ids: t.policy_ids,
            used_count: t.used_count,
            max_uses: t.max_uses,
            expires_at: t.expires_at.map(format_rfc3339_micros).transpose()?,
            revoked_at: t.revoked_at.map(format_rfc3339_micros).transpose()?,
            row_version: t.row_version,
        });
    }
    emit(json, &out, |list| {
        for t in list {
            println!(
                "{}\t{}\t{}\tuses={}/{}\trevoked={}",
                t.id,
                t.label,
                t.token_prefix,
                t.used_count,
                t.max_uses
                    .map_or_else(|| "inf".to_owned(), |m| m.to_string()),
                t.revoked_at.as_deref().unwrap_or("no")
            );
        }
    })
}

async fn handle_policy_token_revoke(
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let raw_id = args
        .get_one::<String>("id")
        .ok_or_else(|| CliError::InvalidArgs("token UUID required".to_owned()))?;
    let token_id = Id::parse_str(raw_id)
        .map_err(|_| CliError::InvalidArgs("invalid token UUID".to_owned()))?;
    let expected_opt = args.get_one::<u64>("expected-row-version").copied();
    let local = open_local(
        root,
        None,
        SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    let ver = if let Some(v) = expected_opt {
        v
    } else {
        local
            .list_agent_tokens(false)
            .await?
            .into_iter()
            .find(|t| t.id == token_id)
            .ok_or(CliError::Client(ClientError::NotFound))?
            .row_version
    };
    local.revoke_agent_token(token_id, ver).await?;
    emit(
        json,
        &RevokeTokOut {
            token_id,
            revoked: true,
        },
        |v| println!("Revoked token {}", v.token_id),
    )
}
