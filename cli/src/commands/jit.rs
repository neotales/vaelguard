//! Remote ephemeral access management with typed, zeroizing credential responses.
#![forbid(unsafe_code)]

use super::api::{Api, num, read_json, read_text, required, show, text};
use clap::ArgMatches;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vaelguard::error::CliError;
use vaelguard_core::api::WireSecretText;

#[derive(Serialize, Deserialize)]
struct Issued {
    lease: Value,
    secret: Option<WireSecretText>,
    access_key_id: Option<WireSecretText>,
    secret_access_key: Option<WireSecretText>,
    session_token: Option<WireSecretText>,
    certificate: Option<WireSecretText>,
}

/// Handle JIT lifecycle commands.
pub async fn handle(
    root: &ArgMatches,
    sub: &ArgMatches,
    json_output: bool,
) -> Result<(), CliError> {
    let api = Api::new(root, true)?;
    let (command, args) = sub
        .subcommand()
        .ok_or_else(|| CliError::InvalidArgs("JIT command required".into()))?;
    let id = text(args, "id")
        .or_else(|| text(args, "target-id"))
        .unwrap_or("");
    let result: Value = match command {
        "targets" | "requests" | "leases" => api.get(&["jit", command], &[]).await?,
        "target-create" => {
            let mut config = read_json(args, "config-file")?;
            if config.get("provider").is_none() {
                config = json!({"provider":{"kind":required(args,"kind")?,"config":config}});
            } else if config["provider"]["kind"].as_str() != Some(required(args, "kind")?) {
                return Err(CliError::InvalidArgs(
                    "--kind must match config.provider.kind".into(),
                ));
            }
            config["max_ttl_secs"] = json!(num(args, "max-ttl"));
            api.json(Method::POST,&["jit","targets"],&[],Some(&json!({
                "name":required(args,"name")?, "config":config, "credential_env":text(args,"credential-env"),
                "approval_required":args.get_one::<bool>("approval-required")
            }))).await?
        }
        "request" => {
            api.json(
                Method::POST,
                &["jit", "targets", id, "requests"],
                &[],
                Some(&json!({
                    "reason":required(args,"reason")?, "requested_ttl_secs":num(args,"ttl")
                })),
            )
            .await?
        }
        "approve" | "deny" => {
            api.json(
                Method::POST,
                &["jit", "requests", id, command],
                &[],
                None::<&()>,
            )
            .await?
        }
        "issue" => {
            let public_key = if args.contains_id("pubkey") {
                Some(read_text(args, "pubkey")?)
            } else {
                None
            };
            let result: Issued = api.json(Method::POST,&["jit","targets",id,"issue"],&[],Some(&json!({
                "ttl_secs":num(args,"ttl"), "request_id":text(args,"request-id"), "public_key":public_key,
                "scopes":[], "principals":[]
            }))).await?;
            return crate::output::emit(json_output, &result, |r| {
                let _ = show(false, &r.lease);
                for (name, value) in [
                    ("secret", &r.secret),
                    ("access_key_id", &r.access_key_id),
                    ("secret_access_key", &r.secret_access_key),
                    ("session_token", &r.session_token),
                    ("certificate", &r.certificate),
                ] {
                    if let Some(value) = value {
                        println!("{name}: {}", value.as_secret().as_str());
                    }
                }
            });
        }
        "target-rm" | "revoke" => {
            let collection = if command == "target-rm" {
                "targets"
            } else {
                "leases"
            };
            api.json(Method::DELETE, &["jit", collection, id], &[], None::<&()>)
                .await?
        }
        _ => return Err(CliError::InvalidArgs("unknown JIT command".into())),
    };
    show(json_output, &result)
}
