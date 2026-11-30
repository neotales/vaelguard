//! Zero-typing `.vgdb` initialization, context switching (`use`), and multi-DB profile management (`db`).

use std::path::{Path, PathBuf};

use clap::ArgMatches;
use clap::parser::ValueSource;
use serde::Serialize;
use vaelsguard::error::CliError;
use vaelsguard::fs_safe::ensure_existing_local_db_file;
use vaelsguard_client::{
    ClientError, DbProfile, DetectedContainer, InitVgdbOptions, LocalVaultClient,
    OsKeyringProvider as _, SystemKeyringProvider, VgdbContainerMode, YkmanCliProvider,
    YubiKeyProvider as _, default_vgdb_path, read_vgdb1_header_unverified, save_config,
    sniff_container_format, store_unlock_password_in_keyring, upsert_slot_factor_hint,
    validate_config_path,
};
use vaelsguard_core::{
    ActorKind, AuditOutcome, Id, KeyBytes, KeyStatus, LocalFactorKind, SecretBytes, StoreKind,
    Timestamp, VaultAuditInput, VaultKind, VaultLocalUnlockSlot, VaultSlug, VaultStore as _,
    floor_micros,
};
use vaelsguard_seal::{
    CipherId, FactorManifest, LocalFactorDescriptor, LocalFactorInput, LocalPasswordParams,
    MAX_LOCAL_FACTORS, Vgdb1CipherSuite, seal_local_mk_with_manifest, yubikey_domain_challenge,
};
use vaelsguard_store_sqlite::{OpenOptions, open_with_options};
use zeroize::Zeroizing;

use crate::commands::{
    SlotOverride, archive_merge, ensure_local_only, load_config_strict, open_local,
    parse_first_slot_id, paths_match, resolve_alias_or_db_path,
};
use crate::factors::{OwnedFactor, UnlockPasswordOverride, collect_unlock_factors};
use crate::output::emit;

#[derive(Serialize)]
struct InitOut {
    alias: String,
    db_path: String,
    active_vault: String,
    tenant_id: Id,
    slot_id: Id,
    slot_label: String,
    keyring_cached: bool,
    is_vgdb1: bool,
    fips_mode: bool,
}

#[derive(Serialize)]
struct UseOut {
    active_db: String,
    db_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    active_vault: Option<String>,
}

#[derive(Serialize)]
#[allow(clippy::struct_excessive_bools)]
struct DbProfileOut {
    alias: String,
    path: String,
    active: bool,
    default_vault: Option<String>,
    litestream: bool,
    is_vgdb1: bool,
    fips_mode: bool,
}

#[derive(Serialize)]
struct DbBackupOut {
    db_path: String,
    backup_path: String,
}

#[derive(Serialize)]
struct DbSealOut {
    db_path: String,
    is_vgdb1: bool,
    fips_mode: bool,
}

/// Handle `vaelsguard init [FILE.vgdb]`.
#[allow(clippy::too_many_lines)]
pub async fn handle_init(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    ensure_local_only(root, "init")?;
    let db_path = if let Some(p) = args.get_one::<PathBuf>("file") {
        p.clone()
    } else if root.value_source("local-db") == Some(ValueSource::CommandLine)
        && let Some(p) = root.get_one::<PathBuf>("local-db")
    {
        p.clone()
    } else {
        default_vgdb_path()?
    };
    validate_config_path(&db_path)?;

    let label = args
        .get_one::<String>("label")
        .map_or("primary", String::as_str);
    let trimmed_label = label.trim();
    if trimmed_label.is_empty() || trimmed_label.len() > 128 {
        return Err(CliError::InvalidArgs(
            "unlock slot label must be 1..=128 characters".to_owned(),
        ));
    }

    let (cfg_path, mut cfg) = load_config_strict()?;
    let has_explicit_path = args.get_one::<PathBuf>("file").is_some()
        || root.value_source("local-db") == Some(ValueSource::CommandLine);
    let alias = if let Some(explicit_alias) = args.get_one::<String>("alias") {
        VaultSlug::parse(explicit_alias)?;
        explicit_alias.clone()
    } else if !has_explicit_path || !cfg.databases.contains_key("default") {
        "default".to_owned()
    } else {
        derive_unique_alias(&db_path, &cfg.databases)
    };

    let fips = root.get_flag("fips");
    let plain_sqlite = args.get_flag("plain-sqlite");
    let litestream = root.get_flag("litestream");
    let suite_opt = parse_vgdb1_suite(args.get_one::<u8>("suite").copied())?;

    if fips && plain_sqlite {
        return Err(CliError::Client(ClientError::FipsDisallowed(
            "plaintext SQLite is disallowed in FIPS mode",
        )));
    }
    if fips && litestream {
        return Err(CliError::Client(ClientError::FipsDisallowed(
            "litestream is disallowed in FIPS mode",
        )));
    }
    if litestream && !plain_sqlite {
        return Err(CliError::InvalidArgs(
            "--litestream requires --plain-sqlite (incompatible with VGDB1 encrypted containers)"
                .to_owned(),
        ));
    }
    if plain_sqlite && suite_opt.is_some() {
        return Err(CliError::InvalidArgs(
            "--suite applies to VGDB1 containers only, not --plain-sqlite".to_owned(),
        ));
    }

    let yk_slot_opt = args.get_one::<u8>("yubikey-slot").copied();
    if let Some(yk_slot) = yk_slot_opt {
        if fips {
            return Err(CliError::Client(ClientError::FipsDisallowed(
                "YubiKey HMAC-SHA1 factor is disallowed in FIPS mode",
            )));
        }
        if !matches!(yk_slot, 1 | 2) {
            return Err(CliError::InvalidArgs(
                "--yubikey-slot must be 1 or 2".to_owned(),
            ));
        }
    }
    if fips && suite_opt == Some(Vgdb1CipherSuite::XChaCha20Poly1305) {
        return Err(CliError::Client(ClientError::FipsDisallowed(
            "VGDB1 Suite 1 (XChaCha20-Poly1305) is disallowed in FIPS mode",
        )));
    }

    let has_fido2_prf_env = root
        .get_many::<String>("fido2-prf-env")
        .is_some_and(|mut vals| vals.next().is_some());
    if args.get_flag("fido2") && !has_fido2_prf_env {
        return Err(CliError::InvalidArgs(
            "hardware FIDO2 enrollment during 'init' requires --fido2-prf-env <VAR> (refusing to silently create a 1FA slot)"
                .to_owned(),
        ));
    }

    let owned = collect_unlock_factors(root, true, true, &UnlockPasswordOverride::UseGlobalFlags)?;
    let password_copy = owned.iter().find_map(|f| match f {
        OwnedFactor::Password(pw) => Some(SecretBytes::from_slice(pw.expose())),
        _ => None,
    });
    let has_os_keyring_factor = owned.iter().any(|f| matches!(f, OwnedFactor::OsKeyring(_)));

    let want_keyring_cache = args.get_flag("keyring");
    if want_keyring_cache {
        if password_copy.is_none() {
            return Err(CliError::InvalidArgs(
                "--keyring requires a password factor to cache in the OS keyring".to_owned(),
            ));
        }
        if has_os_keyring_factor {
            return Err(CliError::Client(ClientError::Forbidden));
        }
        if !SystemKeyringProvider::new().is_available() {
            return Err(CliError::Client(ClientError::Unavailable(
                "OS keyring is unavailable in this environment",
            )));
        }
    }

    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        create_dir_secure(parent)?;
    }

    let container = if fips {
        VgdbContainerMode::Vgdb1Fips
    } else if plain_sqlite {
        VgdbContainerMode::PlainSqlite
    } else {
        VgdbContainerMode::Vgdb1Default
    };

    let existed_before = db_path.exists();
    let client = if let Some(yk_slot) = yk_slot_opt {
        init_vgdb_with_yubikey(
            &db_path,
            trimmed_label,
            &owned,
            yk_slot,
            LocalPasswordParams::default(),
            litestream,
            plain_sqlite,
            suite_opt,
        )
        .await?
    } else {
        let inputs: Vec<_> = owned.iter().map(OwnedFactor::as_input).collect();
        LocalVaultClient::init_vgdb_with_options(
            &db_path,
            trimmed_label,
            &inputs,
            LocalPasswordParams::default(),
            InitVgdbOptions {
                container,
                cipher_suite: suite_opt,
                litestream_managed: litestream,
                ..InitVgdbOptions::default()
            },
        )
        .await?
    };

    let mut keyring_cached = false;
    if want_keyring_cache {
        let pw = password_copy
            .as_ref()
            .expect("pre-validated password_copy for --keyring");
        let kr = SystemKeyringProvider::new();
        if let Err(err) =
            store_unlock_password_in_keyring(&client, client.active_slot_id(), &kr, pw).await
        {
            drop(client);
            if !existed_before {
                let _ = std::fs::remove_file(&db_path);
            }
            return Err(err.into());
        }
        keyring_cached = true;
    }

    cfg.databases.insert(
        alias.clone(),
        DbProfile {
            path: db_path.clone(),
            default_vault: Some("default".to_owned()),
            litestream,
        },
    );
    cfg.active_db = Some(alias.clone());
    cfg.active_vault = Some("default".to_owned());
    save_config(&cfg_path, &cfg)?;

    let out = InitOut {
        alias,
        db_path: db_path.display().to_string(),
        active_vault: "default".to_owned(),
        tenant_id: client.tenant_id(),
        slot_id: client.active_slot_id(),
        slot_label: trimmed_label.to_owned(),
        keyring_cached,
        is_vgdb1: client.is_vgdb1_container(),
        fips_mode: client.is_fips_mode(),
    };
    emit(json, &out, |v| {
        println!(
            "Initialized {} as '{}' (active_vault={}, slot_id={}, format={}{})",
            v.db_path,
            v.alias,
            v.active_vault,
            v.slot_id,
            if v.is_vgdb1 { "vgdb1" } else { "sqlite" },
            if v.fips_mode { ", fips=true" } else { "" }
        );
    })
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn init_vgdb_with_yubikey(
    db_path: &Path,
    slot_label: &str,
    owned: &[OwnedFactor],
    yk_slot: u8,
    password_params: LocalPasswordParams,
    litestream_managed: bool,
    plain_sqlite: bool,
    suite_opt: Option<Vgdb1CipherSuite>,
) -> Result<LocalVaultClient, CliError> {
    if owned.len() + 1 > MAX_LOCAL_FACTORS {
        return Err(CliError::InvalidArgs(format!(
            "at most {MAX_LOCAL_FACTORS} unlock factors are supported"
        )));
    }
    let slot_id = Id::now_v7();
    let db_id = *slot_id.as_bytes();
    let yk_idx = owned.len();
    let yk_idx_u8 =
        u8::try_from(yk_idx).map_err(|_| CliError::InvalidArgs("too many factors".to_owned()))?;

    let mut manifest_challenge = [0u8; 32];
    getrandom::fill(&mut manifest_challenge).map_err(|_| CliError::Io("rng failure".to_owned()))?;
    let domain_chal = yubikey_domain_challenge(&db_id, slot_id, yk_idx, &manifest_challenge)?;

    // Invoke hardware YubiKey BEFORE creating any file on disk.
    let yk = YkmanCliProvider::new();
    let yk_resp = yk.challenge_response(yk_slot, &domain_chal).await?;

    let mut mk_raw = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *mk_raw).map_err(|_| CliError::Io("rng failure".to_owned()))?;
    let local_mk = KeyBytes::from_zeroizing(mk_raw);

    let mut descriptors = Vec::with_capacity(owned.len() + 1);
    for factor in owned {
        let mut salt = [0u8; 32];
        getrandom::fill(&mut salt).map_err(|_| CliError::Io("rng failure".to_owned()))?;
        let desc = match factor {
            OwnedFactor::Password(_) => LocalFactorDescriptor::Password {
                mem_kib: password_params.mem_kib,
                time: password_params.time,
                parallelism: password_params.parallelism,
                salt,
            },
            OwnedFactor::KeyFilePath(_) => LocalFactorDescriptor::KeyFile { salt },
            OwnedFactor::Fido2Prf(_) => LocalFactorDescriptor::Fido2HmacSecret { salt },
            OwnedFactor::OsKeyring(_) => LocalFactorDescriptor::OsKeyring { salt },
            OwnedFactor::Recovery(_) => LocalFactorDescriptor::Recovery { salt },
        };
        descriptors.push(desc);
    }
    descriptors.push(LocalFactorDescriptor::YubiKeyChallenge {
        slot: yk_slot,
        challenge: manifest_challenge,
    });
    let manifest = FactorManifest { descriptors };

    let mut inputs: Vec<LocalFactorInput<'_>> = owned.iter().map(OwnedFactor::as_input).collect();
    inputs.push(LocalFactorInput::YubiKeyResponse(&yk_resp));

    let (factor_manifest, wrapped_local_mk) = seal_local_mk_with_manifest(
        &db_id,
        slot_id,
        1,
        &local_mk,
        &manifest,
        &inputs,
        CipherId::XChaCha20Poly1305,
    )?;

    let existed_before = db_path.exists();
    let store = open_with_options(
        db_path,
        OpenOptions {
            store_kind: StoreKind::LocalSingleUser,
            litestream_managed,
            ..OpenOptions::default()
        },
    )
    .await?;
    let init_res = async {
        if !store.list_local_unlock_slots().await?.is_empty() {
            return Err(CliError::Client(ClientError::Conflict));
        }

        let now = floor_micros(Timestamp::now_utc())?;
        store
            .create_local_unlock_slot(&VaultLocalUnlockSlot {
                id: slot_id,
                slot_label: slot_label.to_owned(),
                factor_manifest,
                wrapped_local_mk,
                status: KeyStatus::Active,
                created_at: now,
                updated_at: now,
                revoked_at: None,
                row_version: 1,
            })
            .await?;
        store
            .append_audit(VaultAuditInput {
                id: Id::now_v7(),
                tenant_id: Some(slot_id),
                vault_id: None,
                actor_kind: ActorKind::User,
                actor_id: Some(slot_id),
                token_id: None,
                action: "local.init".to_owned(),
                subject_kind: Some("local_unlock_slot".to_owned()),
                subject_id: Some(slot_id),
                outcome: AuditOutcome::Ok,
                ip: None,
                user_agent: None,
                detail_code: None,
                created_at: now,
            })
            .await?;
        Ok(())
    }
    .await;
    drop(store);
    if let Err(err) = init_res {
        if !existed_before {
            let _ = std::fs::remove_file(db_path);
        }
        return Err(err);
    }

    let client =
        LocalVaultClient::unlock(db_path, Some(slot_id), &inputs, litestream_managed).await?;
    let finish_res = async {
        upsert_slot_factor_hint(
            &client,
            slot_id,
            yk_idx_u8,
            LocalFactorKind::YubiKeyChallenge,
            "{}",
        )
        .await?;
        let _ = client
            .create_vault("default", "Default", None, VaultKind::Personal)
            .await?;
        Ok::<(), CliError>(())
    }
    .await;
    if let Err(err) = finish_res {
        drop(client);
        if !existed_before {
            let _ = std::fs::remove_file(db_path);
        }
        return Err(err);
    }
    if !plain_sqlite && !litestream_managed {
        drop(client);
        let sealed = match LocalVaultClient::seal_plaintext_vgdb_with_options(
            db_path,
            Some(slot_id),
            &inputs,
            false,
            suite_opt,
            password_params,
        )
        .await
        {
            Ok(c) => c,
            Err(err) => {
                if !existed_before {
                    let _ = std::fs::remove_file(db_path);
                    if let Some(name) = db_path.file_name().and_then(|n| n.to_str()) {
                        let _ = std::fs::remove_file(db_path.with_file_name(format!("{name}-wal")));
                        let _ = std::fs::remove_file(db_path.with_file_name(format!("{name}-shm")));
                        let _ =
                            std::fs::remove_file(db_path.with_file_name(format!(".{name}.lock")));
                    }
                }
                return Err(err.into());
            }
        };
        return Ok(sealed);
    }
    Ok(client)
}

/// Handle `vaelsguard use <alias-or-vgdb-path> [vault]`.
pub fn handle_use(args: &ArgMatches, json: bool) -> Result<(), CliError> {
    let target = args
        .get_one::<String>("target")
        .ok_or_else(|| CliError::InvalidArgs("target alias or .vgdb path required".to_owned()))?;
    let vault_opt = args.get_one::<String>("target-vault");
    if let Some(v) = vault_opt {
        VaultSlug::parse(v)?;
    }

    let (cfg_path, mut cfg) = load_config_strict()?;
    let (alias, db_path, active_vault) = if let Some(profile) = cfg.databases.get(target).cloned() {
        let next_vault = vault_opt
            .cloned()
            .or(profile.default_vault)
            .or_else(|| Some("default".to_owned()));
        cfg.active_db = Some(target.clone());
        cfg.active_vault.clone_from(&next_vault);
        (target.clone(), profile.path, next_vault)
    } else {
        let p = PathBuf::from(target);
        ensure_existing_local_db_file(&p)?;
        validate_config_path(&p)?;
        let existing_alias = cfg
            .databases
            .iter()
            .find(|(_, prof)| paths_match(&prof.path, &p))
            .map(|(k, _)| k.clone());
        let alias = if let Some(a) = existing_alias {
            a
        } else {
            let a = derive_unique_alias(&p, &cfg.databases);
            cfg.databases.insert(
                a.clone(),
                DbProfile {
                    path: p.clone(),
                    default_vault: vault_opt.cloned(),
                    litestream: false,
                },
            );
            a
        };
        let next_vault = vault_opt
            .cloned()
            .or_else(|| {
                cfg.databases
                    .get(&alias)
                    .and_then(|d| d.default_vault.clone())
            })
            .or_else(|| Some("default".to_owned()));
        cfg.active_db = Some(alias.clone());
        cfg.active_vault.clone_from(&next_vault);
        (alias, p, next_vault)
    };

    save_config(&cfg_path, &cfg)?;
    let out = UseOut {
        active_db: alias,
        db_path: db_path.display().to_string(),
        active_vault,
    };
    emit(json, &out, |v| {
        println!(
            "Active DB: {} ({}){}",
            v.active_db,
            v.db_path,
            v.active_vault
                .as_deref()
                .map_or_else(String::new, |vt| format!(" [vault={vt}]"))
        );
    })
}

/// Handle `vaelsguard db <subcommand>`.
pub async fn handle_db(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    match sub.subcommand() {
        Some(("ls", _)) => handle_db_ls(json),
        Some(("add", args)) => handle_db_add(root, args, json),
        Some(("use", args)) => handle_db_use(args, json),
        Some(("rm", args)) => handle_db_rm(args, json),
        Some(("backup", args)) => handle_db_backup(root, args, json).await,
        Some(("merge", args)) => archive_merge::handle_merge(root, args, json).await,
        Some(("seal", args)) => handle_db_seal(root, args, json).await,
        _ => Err(CliError::InvalidArgs("unknown db subcommand".to_owned())),
    }
}

fn inspect_db_format(path: &Path) -> (bool, bool) {
    match sniff_container_format(path) {
        Ok(DetectedContainer::Vgdb1) => {
            let fips = read_vgdb1_header_unverified(path).is_ok_and(|h| h.fips_mode());
            (true, fips)
        }
        _ => (false, false),
    }
}

fn handle_db_ls(json: bool) -> Result<(), CliError> {
    let (_, cfg) = load_config_strict()?;
    let out: Vec<DbProfileOut> = cfg
        .databases
        .iter()
        .map(|(alias, prof)| {
            let (is_vgdb1, fips_mode) = inspect_db_format(&prof.path);
            DbProfileOut {
                alias: alias.clone(),
                path: prof.path.display().to_string(),
                active: cfg.active_db.as_deref() == Some(alias.as_str()),
                default_vault: prof.default_vault.clone(),
                litestream: prof.litestream,
                is_vgdb1,
                fips_mode,
            }
        })
        .collect();
    emit(json, &out, |list| {
        for d in list {
            let marker = if d.active { "*" } else { " " };
            let fmt = if d.is_vgdb1 { "vgdb1" } else { "sqlite" };
            let fips_tag = if d.fips_mode { " [FIPS]" } else { "" };
            println!(
                "{marker} {}\t{}\tvault={}\tformat={fmt}{fips_tag}",
                d.alias,
                d.path,
                d.default_vault.as_deref().unwrap_or("-")
            );
        }
    })
}

fn handle_db_add(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    let alias = args
        .get_one::<String>("alias")
        .ok_or_else(|| CliError::InvalidArgs("alias required".to_owned()))?;
    let path = args
        .get_one::<PathBuf>("path")
        .ok_or_else(|| CliError::InvalidArgs("path required".to_owned()))?;
    let default_vault = args.get_one::<String>("default-vault").cloned();

    VaultSlug::parse(alias)?;
    if let Some(ref dv) = default_vault {
        VaultSlug::parse(dv)?;
    }
    ensure_existing_local_db_file(path)?;
    validate_config_path(path)?;

    let (cfg_path, mut cfg) = load_config_strict()?;
    let litestream = root.get_flag("litestream");
    let (is_vgdb1, fips_mode) = inspect_db_format(path);
    cfg.databases.insert(
        alias.clone(),
        DbProfile {
            path: path.clone(),
            default_vault: default_vault.clone(),
            litestream,
        },
    );
    save_config(&cfg_path, &cfg)?;

    let out = DbProfileOut {
        alias: alias.clone(),
        path: path.display().to_string(),
        active: cfg.active_db.as_deref() == Some(alias.as_str()),
        default_vault,
        litestream,
        is_vgdb1,
        fips_mode,
    };
    emit(json, &out, |d| {
        println!("Added DB profile '{}' -> {}", d.alias, d.path);
    })
}

fn handle_db_use(args: &ArgMatches, json: bool) -> Result<(), CliError> {
    let alias = args
        .get_one::<String>("alias")
        .ok_or_else(|| CliError::InvalidArgs("alias required".to_owned()))?;
    let vault_opt = args.get_one::<String>("target-vault");
    if let Some(v) = vault_opt {
        VaultSlug::parse(v)?;
    }

    let (cfg_path, mut cfg) = load_config_strict()?;
    let profile = cfg
        .databases
        .get(alias)
        .cloned()
        .ok_or_else(|| CliError::InvalidArgs(format!("unknown DB alias '{alias}'")))?;
    let next_vault = vault_opt
        .cloned()
        .or(profile.default_vault)
        .or_else(|| Some("default".to_owned()));
    cfg.active_db = Some(alias.clone());
    cfg.active_vault.clone_from(&next_vault);
    save_config(&cfg_path, &cfg)?;

    let out = UseOut {
        active_db: alias.clone(),
        db_path: profile.path.display().to_string(),
        active_vault: next_vault,
    };
    emit(json, &out, |v| {
        println!("Active DB: {} ({})", v.active_db, v.db_path);
    })
}

#[derive(Serialize)]
struct RmDbOut<'a> {
    alias: &'a str,
    removed: bool,
}

fn handle_db_rm(args: &ArgMatches, json: bool) -> Result<(), CliError> {
    let alias = args
        .get_one::<String>("alias")
        .ok_or_else(|| CliError::InvalidArgs("alias required".to_owned()))?;
    let (cfg_path, mut cfg) = load_config_strict()?;
    if cfg.databases.remove(alias).is_none() {
        return Err(CliError::InvalidArgs(format!("unknown DB alias '{alias}'")));
    }
    if cfg.active_db.as_deref() == Some(alias.as_str()) {
        cfg.active_db = None;
    }
    save_config(&cfg_path, &cfg)?;

    emit(
        json,
        &RmDbOut {
            alias,
            removed: true,
        },
        |v| println!("Removed DB profile '{}'", v.alias),
    )
}

async fn handle_db_backup(
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let db_path = crate::commands::resolve_local_db_path(root, args)?;
    let out_path = args
        .get_one::<PathBuf>("out")
        .ok_or_else(|| CliError::InvalidArgs("backup destination path required".to_owned()))?;
    let client = open_local(
        root,
        Some(db_path.clone()),
        SlotOverride::FromGlobal,
        &UnlockPasswordOverride::UseGlobalFlags,
    )
    .await?;
    client.backup_to(out_path).await?;
    let out = DbBackupOut {
        db_path: db_path.display().to_string(),
        backup_path: out_path.display().to_string(),
    };
    emit(json, &out, |v| {
        println!("Backed up {} -> {}", v.db_path, v.backup_path);
    })
}

async fn handle_db_seal(root: &ArgMatches, args: &ArgMatches, json: bool) -> Result<(), CliError> {
    ensure_local_only(root, "db seal")?;
    let target = args.get_one::<String>("target").map(String::as_str);
    let (db_path, cfg_litestream, _) = resolve_alias_or_db_path(root, target)?;
    ensure_existing_local_db_file(&db_path)?;
    validate_config_path(&db_path)?;

    let fips = root.get_flag("fips");
    let suite_opt = parse_vgdb1_suite(args.get_one::<u8>("suite").copied())?;
    if fips && suite_opt == Some(Vgdb1CipherSuite::XChaCha20Poly1305) {
        return Err(CliError::Client(ClientError::FipsDisallowed(
            "VGDB1 Suite 1 (XChaCha20-Poly1305) is disallowed in FIPS mode",
        )));
    }
    if cfg_litestream {
        if fips {
            return Err(CliError::Client(ClientError::FipsDisallowed(
                "litestream-managed SQLite databases cannot be sealed in FIPS mode",
            )));
        }
        return Err(CliError::InvalidArgs(
            "cannot seal a Litestream-managed database; disable litestream first".to_owned(),
        ));
    }

    let slot_id = parse_first_slot_id(root)?;
    let owned = collect_unlock_factors(root, true, false, &UnlockPasswordOverride::UseGlobalFlags)?;
    let inputs: Vec<_> = owned.iter().map(OwnedFactor::as_input).collect();
    let mut client = LocalVaultClient::seal_plaintext_vgdb_with_options(
        &db_path,
        slot_id,
        &inputs,
        fips,
        suite_opt,
        LocalPasswordParams::default(),
    )
    .await?;
    let out = DbSealOut {
        db_path: db_path.display().to_string(),
        is_vgdb1: client.is_vgdb1_container(),
        fips_mode: client.is_fips_mode(),
    };
    client.lock();
    emit(json, &out, |v| {
        println!("Sealed {} as VGDB1 (fips_mode={})", v.db_path, v.fips_mode);
    })
}

fn parse_vgdb1_suite(raw: Option<u8>) -> Result<Option<Vgdb1CipherSuite>, CliError> {
    match raw {
        None => Ok(None),
        Some(1) => Ok(Some(Vgdb1CipherSuite::XChaCha20Poly1305)),
        Some(2) => Ok(Some(Vgdb1CipherSuite::Aes256CtrHmacSha256)),
        Some(3) => Ok(Some(Vgdb1CipherSuite::Aes256Gcm)),
        Some(other) => Err(CliError::InvalidArgs(format!(
            "invalid --suite '{other}'; expected 1, 2, or 3"
        ))),
    }
}

fn create_dir_secure(dir: &Path) -> Result<(), CliError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| CliError::Io(format!("failed creating directory: {}", e.kind())))
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
            .map_err(|e| CliError::Io(format!("failed creating directory: {}", e.kind())))
    }
}

fn derive_unique_alias(
    path: &Path,
    existing: &std::collections::BTreeMap<String, DbProfile>,
) -> String {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("vault");
    let mut base: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = base.trim_matches('-').to_owned();
    base = if trimmed.is_empty() {
        "vault".to_owned()
    } else {
        trimmed.chars().take(48).collect()
    };
    if !existing.contains_key(&base) && VaultSlug::parse(&base).is_ok() {
        return base;
    }
    for n in 2..1000 {
        let cand = format!("{base}-{n}");
        if !existing.contains_key(&cand) && VaultSlug::parse(&cand).is_ok() {
            return cand;
        }
    }
    "vault-db".to_owned()
}
