//! Named access policy administration using the shared wire DTOs.
#![forbid(unsafe_code)]

use super::api::{Api, read_json, required, show, text};
use clap::ArgMatches;
use reqwest::Method;
use serde_json::{Value, json};
use vaelguard::error::CliError;
use vaelguard_access::{
    CreatePolicyBindingRequestDto, CreatePolicyRequestDto, EvaluatePolicyRequestDto, PolicyDto,
    UpdatePolicyRequestDto,
};

/// Handle remote access-policy commands.
#[allow(clippy::too_many_lines)]
pub async fn handle(
    root: &ArgMatches,
    sub: &ArgMatches,
    json_output: bool,
) -> Result<(), CliError> {
    let api = Api::new(root, true)?;
    let (command, args) = sub
        .subcommand()
        .ok_or_else(|| CliError::InvalidArgs("policy command required".into()))?;
    let id = text(args, "id").unwrap_or("");
    let result: Value = match command {
        "ls" => api.get(&["policies"], &[]).await?,
        "get" => api.get(&["policies", id], &[]).await?,
        "bindings" => api.get(&["policies", id, "bindings"], &[]).await?,
        "create" => {
            let document = read_json(args, "file")?;
            let request: CreatePolicyRequestDto = serde_json::from_value(json!({
                "name": required(args,"name")?, "description":null,
                "priority": args.get_one::<i64>("priority"), "bind_caller":args.get_flag("bind-caller"),
                "document":document
            })).map_err(|_| CliError::Json("invalid policy document".into()))?;
            api.json(Method::POST, &["policies"], &[], Some(&request))
                .await?
        }
        "update" => {
            let file = read_json(args, "file")?;
            let current: PolicyDto = api.get(&["policies", id], &[]).await?;
            let mut body = if file.get("document").is_some() {
                file
            } else {
                json!({"name":current.name,"description":current.description,"priority":current.priority,"document":file})
            };
            body["row_version"] = json!(args.get_one::<u64>("row-version"));
            let request: UpdatePolicyRequestDto = serde_json::from_value(body)
                .map_err(|_| CliError::Json("invalid policy update file".into()))?;
            api.json(Method::PUT, &["policies", id], &[], Some(&request))
                .await?
        }
        "bind" => {
            let request: CreatePolicyBindingRequestDto = serde_json::from_value(json!({
                "principal_kind":required(args,"kind")?, "principal_id":text(args,"principal-id"), "external_name":text(args,"external-name")
            })).map_err(|_| CliError::InvalidArgs("invalid principal kind or UUID".into()))?;
            api.json(
                Method::POST,
                &["policies", id, "bindings"],
                &[],
                Some(&request),
            )
            .await?
        }
        "eval" => {
            let request: EvaluatePolicyRequestDto = serde_json::from_value(json!({
                "target":required(args,"target")?, "kind":required(args,"kind")?, "capability":required(args,"cap")?,
                "entry_id":text(args,"entry-id"), "path":text(args,"path"), "principal":null
            })).map_err(|_| CliError::InvalidArgs("invalid access kind or capability".into()))?;
            api.json(Method::POST, &["policies", "evaluate"], &[], Some(&request))
                .await?
        }
        "rm" => {
            api.empty(Method::DELETE, &["policies", id], &[], None::<&()>)
                .await?;
            json!({"id":id,"revoked":true})
        }
        "unbind" => {
            api.empty(
                Method::DELETE,
                &["policies", id, "bindings", required(args, "binding-id")?],
                &[],
                None::<&()>,
            )
            .await?;
            json!({"id":required(args,"binding-id")?,"revoked":true})
        }
        _ => {
            return Err(CliError::InvalidArgs(
                "unknown access-policy command".into(),
            ));
        }
    };
    show(json_output, &result)
}
