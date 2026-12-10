//! Mounted remote item operations; secret values use wire secret wrappers.
#![forbid(unsafe_code)]

use super::api::{Api, show, text};
use clap::ArgMatches;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vaelguard::error::CliError;
use vaelguard_core::api::WireSecretText;

#[derive(Serialize, Deserialize)]
struct ValueBody {
    value: WireSecretText,
}

/// Handle mounted backend commands.
pub async fn handle(
    root: &ArgMatches,
    sub: &ArgMatches,
    json_output: bool,
) -> Result<(), CliError> {
    let api = Api::new(root, true)?;
    let (command, args) = sub
        .subcommand()
        .ok_or_else(|| CliError::InvalidArgs("backend command required".into()))?;
    let name = text(args, "name").unwrap_or("");
    if command == "kdbx-upload" {
        let upload = super::kdbx::upload(root, args)?;
        api.empty(
            Method::POST,
            &["backends", name, "kdbx"],
            &[],
            Some(&upload),
        )
        .await?;
        return show(json_output, &json!({"uploaded":true}));
    }
    let mut query = Vec::new();
    for key in ["kind", "prefix"] {
        if let Some(value) = text(args, key) {
            query.push((key, value.into()));
        }
    }
    if let Ok(Some(limit)) = args.try_get_one::<u64>("limit") {
        query.push(("limit", limit.to_string()));
    }
    let mut route = vec!["backends"];
    if command != "ls" {
        route.extend([name, "items"]);
    }
    if let Some(path) = text(args, "path") {
        if path
            .split('/')
            .any(|p| p.is_empty() || matches!(p, "." | ".."))
        {
            return Err(CliError::InvalidArgs(
                "path must contain non-empty, non-dot segments".into(),
            ));
        }
        route.extend(path.split('/'));
    }
    let result: Value = match command {
        "ls" | "items" | "get" => api.get(&route, &query).await?,
        "reveal" => {
            route.push("reveal");
            let result: ValueBody = api.json(Method::POST, &route, &query, None::<&()>).await?;
            return crate::output::emit(json_output, &result, |r| {
                print!("{}", r.value.as_secret().as_str());
            });
        }
        "set" => {
            let value = if let Some(var) = text(args, "value-env") {
                crate::factors::read_env_secret_text(var)?
            } else {
                crate::factors::read_stdin_text(false, crate::factors::MAX_SECRET_STDIN_BYTES)?
            };
            api.empty(
                Method::PUT,
                &route,
                &query,
                Some(&ValueBody {
                    value: WireSecretText::new(value),
                }),
            )
            .await?;
            json!({"saved":true})
        }
        "rm" => {
            api.empty(Method::DELETE, &route, &query, None::<&()>)
                .await?;
            json!({"deleted":true})
        }
        _ => return Err(CliError::InvalidArgs("unknown backend command".into())),
    };
    show(json_output, &result)
}
