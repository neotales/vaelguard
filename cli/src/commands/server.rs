//! `vaelguard server`, `api-key`, and `role` remote command handlers.

use clap::ArgMatches;
use serde::Serialize;
use vaelguard::error::CliError;
use vaelguard_client::ClientError;
use vaelguard_core::Id;
use vaelguard_core::api::{CreateApiKeyRequestDto, CreateApiKeyResponseDto, MeDto};

use crate::commands::connect_remote;
use crate::factors::{
    MAX_PASSWORD_STDIN_BYTES, prompt_secret_text, read_env_hex_32_text, read_env_secret_text,
    read_stdin_text,
};
use crate::output::emit;

const DEFAULT_CLI_KEY_SCOPES: [&str; 4] =
    ["vault:read", "vault:reveal", "vault:write", "vault:delete"];

#[derive(Serialize)]
struct ServerLoginOut {
    me: MeDto,
    #[serde(skip_serializing_if = "Option::is_none")]
    issued_api_key: Option<CreateApiKeyResponseDto>,
}

#[derive(Serialize)]
struct RevokedOut {
    id: Id,
    revoked: bool,
}

#[derive(Serialize)]
struct RoleChangeOut {
    user_id: Id,
    role: String,
    assigned: bool,
}

/// Handle `vaelguard server <subcommand>`.
pub async fn handle_server(
    root: &ArgMatches,
    sub: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    match sub.subcommand() {
        Some(("auth-mode", _)) => {
            let client = connect_remote(root, false)?;
            let mode = client.auth_mode().await?;
            let value = serde_json::json!({
                "mode": mode.mode,
                "standalone_enabled": mode.standalone_enabled,
                "vaelspire_enabled": mode.vaelspire_enabled,
            });
            emit(json, &value, |_| {
                println!(
                    "mode={} standalone={} vaelspire={}",
                    mode.mode, mode.standalone_enabled, mode.vaelspire_enabled
                );
            })
        }
        Some(("health", _)) => {
            let client = connect_remote(root, false)?;
            let health = client.health().await?;
            emit(json, &health, |h| {
                println!(
                    "status={} vault={} locked={}",
                    h.status,
                    h.vault,
                    h.locked.map_or_else(|| "n/a".to_owned(), |s| s.to_string())
                );
            })
        }
        Some(("status", _)) => {
            let client = connect_remote(root, true)?;
            let status = client.system_status().await?;
            emit(json, &status, |s| {
                println!(
                    "locked={} kek_id={} db_mode={:?}",
                    s.locked,
                    s.kek_id.as_deref().unwrap_or("none"),
                    s.db_mode
                );
            })
        }
        Some(("unlock", args)) => {
            let client = connect_remote(root, true)?;
            let kek_id = args.get_one::<String>("kek-id").cloned();
            let kek_hex_env = args.get_one::<String>("kek-hex-env");
            let pass_env = args.get_one::<String>("passphrase-env");
            if kek_hex_env.is_some() && pass_env.is_some() {
                return Err(CliError::InvalidArgs(
                    "specify either --kek-hex-env or --passphrase-env, not both".to_owned(),
                ));
            }
            let status = if let Some(var) = kek_hex_env {
                let kek_hex = read_env_hex_32_text(var)?;
                client.unlock_with_kek_hex(kek_hex, kek_id).await?
            } else if let Some(var) = pass_env {
                if root.get_flag("fips") {
                    return Err(CliError::Client(ClientError::FipsDisallowed(
                        "Argon2id passphrase remote server unlock is disallowed in FIPS mode; use --kek-hex-env",
                    )));
                }
                let passphrase = read_env_secret_text(var)?;
                client.unlock_with_passphrase(passphrase, kek_id).await?
            } else {
                if root.get_flag("fips") {
                    return Err(CliError::Client(ClientError::FipsDisallowed(
                        "Argon2id passphrase remote server unlock is disallowed in FIPS mode; use --kek-hex-env",
                    )));
                }
                let passphrase = prompt_secret_text("Server unlock passphrase: ")?;
                client.unlock_with_passphrase(passphrase, kek_id).await?
            };
            emit(json, &status, |s| {
                println!(
                    "locked={} kek_id={}",
                    s.locked,
                    s.kek_id.as_deref().unwrap_or("none")
                );
            })
        }
        Some(("lock", _)) => {
            let client = connect_remote(root, true)?;
            let status = client.lock_server().await?;
            emit(json, &status, |s| {
                println!("locked={}", s.locked);
            })
        }
        Some(("login", args)) => handle_server_login(root, args, json).await,
        _ => Err(CliError::InvalidArgs(
            "unknown server subcommand".to_owned(),
        )),
    }
}

async fn handle_server_login(
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let client = connect_remote(root, false)?;
    let email = args
        .get_one::<String>("email")
        .ok_or_else(|| CliError::InvalidArgs("--email is required".to_owned()))?;
    let has_pw_env = root.contains_id("password-env");
    let has_pw_stdin = root.get_count("password-stdin") > 0;
    if has_pw_env && has_pw_stdin {
        return Err(CliError::InvalidArgs(
            "cannot combine --password-env and --password-stdin".to_owned(),
        ));
    }
    let password = if let Some(vars) = root.get_many::<String>("password-env") {
        let list: Vec<&String> = vars.collect();
        if list.len() != 1 {
            return Err(CliError::InvalidArgs(
                "expected a single --password-env for server login".to_owned(),
            ));
        }
        read_env_secret_text(list[0])?
    } else if has_pw_stdin {
        read_stdin_text(true, MAX_PASSWORD_STDIN_BYTES)?
    } else {
        prompt_secret_text("Account password: ")?
    };

    client.sign_in(email, &password).await?;
    let me = client.me().await?;

    let issued_api_key = if let Some(key_name) = args.get_one::<String>("issue-api-key") {
        let scopes = parse_scopes(args.get_one::<String>("scopes").map(String::as_str))?;
        let created = client
            .create_api_key(&CreateApiKeyRequestDto {
                name: key_name.clone(),
                user_id: None,
                scopes,
                expires_at: None,
            })
            .await?;
        Some(created)
    } else {
        None
    };

    let out = ServerLoginOut { me, issued_api_key };
    emit(json, &out, |v| {
        println!(
            "Signed in: principal_id={} scope_id={} admin={}",
            v.me.principal_id, v.me.scope_id, v.me.is_admin
        );
        if let Some(ref k) = v.issued_api_key {
            println!(
                "Issued API key {} (name={}, scopes=[{}])",
                k.api_key.id,
                k.api_key.name,
                k.api_key.scopes.join(",")
            );
            println!("API Key (shown once): {}", k.key.as_secret().as_str());
        }
    })
}

/// Handle `vaelguard api-key <subcommand>`.
pub async fn handle_api_key(
    root: &ArgMatches,
    sub: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let client = connect_remote(root, true)?;
    match sub.subcommand() {
        Some(("list", _)) => {
            let resp = client.list_api_keys().await?;
            emit(json, &resp, |r| {
                for k in &r.api_keys {
                    println!(
                        "{}\t{}\tprefix={}\tscopes=[{}]\trevoked={}",
                        k.id,
                        k.name,
                        k.prefix,
                        k.scopes.join(","),
                        k.revoked_at.as_deref().unwrap_or("no")
                    );
                }
            })
        }
        Some(("create", args)) => {
            let name = args
                .get_one::<String>("name")
                .ok_or_else(|| CliError::InvalidArgs("--name is required".to_owned()))?
                .clone();
            let scopes = parse_scopes(args.get_one::<String>("scopes").map(String::as_str))?;
            let user_id = args
                .get_one::<String>("user-id")
                .map(|raw| {
                    Id::parse_str(raw)
                        .map_err(|_| CliError::InvalidArgs("invalid --user-id UUID".to_owned()))
                })
                .transpose()?;
            let expires_at = args.get_one::<String>("expires-at").cloned();
            let resp = client
                .create_api_key(&CreateApiKeyRequestDto {
                    name,
                    user_id,
                    scopes,
                    expires_at,
                })
                .await?;
            emit(json, &resp, |r| {
                println!(
                    "Created API key {} (name={}, scopes=[{}])",
                    r.api_key.id,
                    r.api_key.name,
                    r.api_key.scopes.join(",")
                );
                println!("API Key (shown once): {}", r.key.as_secret().as_str());
            })
        }
        Some(("revoke", args)) => {
            let raw_id = args
                .get_one::<String>("id")
                .ok_or_else(|| CliError::InvalidArgs("API key id is required".to_owned()))?;
            let id = Id::parse_str(raw_id)
                .map_err(|_| CliError::InvalidArgs("invalid API key UUID".to_owned()))?;
            client.revoke_api_key(id).await?;
            emit(json, &RevokedOut { id, revoked: true }, |v| {
                println!("Revoked API key {}", v.id);
            })
        }
        _ => Err(CliError::InvalidArgs(
            "unknown api-key subcommand".to_owned(),
        )),
    }
}

/// Handle `vaelguard role <subcommand>`.
pub async fn handle_role(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    let client = connect_remote(root, true)?;
    match sub.subcommand() {
        Some(("list", _)) => {
            let resp = client.list_roles().await?;
            emit(json, &resp, |r| {
                for role in &r.roles {
                    println!("{}\t{}", role.id, role.name);
                }
            })
        }
        Some(("members", _)) => {
            let resp = client.list_members().await?;
            let values: Vec<serde_json::Value> = resp
                .iter()
                .map(|m| {
                    serde_json::json!({
                        "user_id": m.user_id,
                        "email": m.email,
                        "status": m.status,
                        "roles": m.roles,
                    })
                })
                .collect();
            emit(json, &values, |_| {
                for m in &resp {
                    println!(
                        "{}\t{}\t{}\t[{}]",
                        m.user_id,
                        m.email,
                        m.status,
                        m.roles.join(",")
                    );
                }
            })
        }
        Some(("assign", args)) => {
            let user_id = parse_user_id(args)?;
            let role = args
                .get_one::<String>("role")
                .ok_or_else(|| CliError::InvalidArgs("role name is required".to_owned()))?
                .clone();
            client.assign_member_role(user_id, &role).await?;
            emit(
                json,
                &RoleChangeOut {
                    user_id,
                    role,
                    assigned: true,
                },
                |v| println!("Assigned role '{}' to {}", v.role, v.user_id),
            )
        }
        Some(("revoke", args)) => {
            let user_id = parse_user_id(args)?;
            let role = args
                .get_one::<String>("role")
                .ok_or_else(|| CliError::InvalidArgs("role name is required".to_owned()))?
                .clone();
            client.remove_member_role(user_id, &role).await?;
            emit(
                json,
                &RoleChangeOut {
                    user_id,
                    role,
                    assigned: false,
                },
                |v| println!("Revoked role '{}' from {}", v.role, v.user_id),
            )
        }
        _ => Err(CliError::InvalidArgs("unknown role subcommand".to_owned())),
    }
}

fn parse_user_id(args: &ArgMatches) -> Result<Id, CliError> {
    let raw = args
        .get_one::<String>("user-id")
        .ok_or_else(|| CliError::InvalidArgs("user-id is required".to_owned()))?;
    Id::parse_str(raw).map_err(|_| CliError::InvalidArgs("invalid user-id UUID".to_owned()))
}

fn parse_scopes(raw: Option<&str>) -> Result<Vec<String>, CliError> {
    match raw {
        Some(csv) => {
            let parsed: Vec<String> = csv
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if parsed.is_empty() {
                return Err(CliError::InvalidArgs(
                    "--scopes must contain at least one non-empty scope".to_owned(),
                ));
            }
            Ok(parsed)
        }
        None => Ok(DEFAULT_CLI_KEY_SCOPES
            .iter()
            .map(|s| (*s).to_owned())
            .collect()),
    }
}
