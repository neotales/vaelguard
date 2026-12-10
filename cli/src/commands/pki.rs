//! Remote certificate authority and issuance commands.
#![forbid(unsafe_code)]

use super::api::{Api, many, num, read_text, required, show, text};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use clap::ArgMatches;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::PathBuf;
use vaelguard::{error::CliError, fs_safe::write_new_file_0600};
use vaelguard_core::api::WireSecretText;

#[derive(Serialize, Deserialize)]
struct Issued {
    serial: String,
    certificate_pem: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    private_key_pem: Option<WireSecretText>,
}

/// Handle PKI and SSH CA commands.
#[allow(clippy::too_many_lines)]
pub async fn handle(
    root: &ArgMatches,
    sub: &ArgMatches,
    json_output: bool,
) -> Result<(), CliError> {
    let api = Api::new(root, true)?;
    let (command, args) = sub
        .subcommand()
        .ok_or_else(|| CliError::InvalidArgs("PKI command required".into()))?;
    let ssh = command.starts_with("ssh-");
    let base = if ssh { "ssh-ca" } else { "pki" };
    let ca = text(args, "ca-id")
        .or_else(|| text(args, "id"))
        .unwrap_or("");
    if matches!(command, "crl" | "ssh-krl") {
        let query = if command == "crl" && args.get_flag("pem") {
            vec![("format", "pem".into())]
        } else {
            vec![]
        };
        let bytes = api
            .bytes(
                Method::GET,
                &[base, "cas", ca, if ssh { "krl" } else { "crl" }],
                &query,
                None::<&()>,
            )
            .await?;
        if json_output {
            return show(true, &json!({"base64":STANDARD.encode(&bytes)}));
        }
        return crate::output::write_raw_stdout(&bytes);
    }
    let result: Value = match command {
        "ca-ls" | "ssh-ca-ls" => api.get(&[base,"cas"],&[]).await?,
        "ca-get" => api.get(&[base,"cas",ca],&[]).await?,
        "ca-create" => {
            let parent = text(args,"parent-ca-id");
            if (required(args,"level")? == "intermediate") != parent.is_some() {
                return Err(CliError::InvalidArgs("--level intermediate requires --parent-ca-id; root forbids it".into()));
            }
            api.json(Method::POST,&[base,"cas"],&[],Some(&json!({
                "name":required(args,"name")?, "common_name":required(args,"cn")?, "algorithm":required(args,"alg")?,
                "parent_ca_id":parent, "path_len":num(args,"path-len")
            }))).await?
        }
        "ssh-ca-create" => api.json(Method::POST,&[base,"cas"],&[],Some(&json!({
            "name":required(args,"name")?, "algorithm":required(args,"alg")?
        }))).await?,
        "role-ls" | "ssh-role-ls" => api.get(&[base,"cas",ca,"roles"],&[]).await?,
        "role-create" => {
            let algorithms = many(args,"alg");
            api.json(Method::POST,&[base,"cas",ca,"roles"],&[],Some(&json!({
                "name":required(args,"name")?, "ttl_secs":num(args,"max-ttl"), "max_ttl_secs":num(args,"max-ttl"),
                "algorithms":if algorithms.is_empty() { vec!["ed25519".into(),"ec-p256".into()] } else { algorithms },
                "allowed_domains":many(args,"allowed-domain"), "allow_any_name":args.get_flag("allow-any-name"),
                "server_flag":args.get_flag("server-flag"), "client_flag":args.get_flag("client-flag")
            }))).await?
        }
        "ssh-role-create" => api.json(Method::POST,&[base,"cas",ca,"roles"],&[],Some(&json!({
            "name":required(args,"name")?, "cert_type":required(args,"cert-type")?,
            "ttl_secs":num(args,"max-ttl"), "max_ttl_secs":num(args,"max-ttl"), "allowed_principals":many(args,"principal"),
            "allowed_extensions":["permit-pty"], "force_command":null, "source_address":null
        }))).await?,
        "issue" | "sign-csr" => {
            let csr = if command == "sign-csr" { Some(read_text(args,"csr")?) } else { None };
            let mut common_name = required(args,"cn")?.to_owned();
            let mut sans = many(args,"san");
            if let Some(csr) = &csr {
                let identity = vaelguard::pki_input::csr_identity(csr.as_bytes())?;
                if common_name.is_empty() { common_name = identity.common_name; }
                if sans.is_empty() { sans = identity.sans; }
            }
            let mut result: Issued = api.json(Method::POST,&[base,"cas",ca,command],&[],Some(&json!({
                "role_id":required(args,"role")?, "common_name":common_name, "sans":sans,
                "ttl_secs":num(args,"ttl"), "csr_pem":csr
            }))).await?;
            if command == "issue" {
                if let Some(path) = args.get_one::<PathBuf>("out-cert") { write_new_file_0600(path,result.certificate_pem.as_bytes())?; }
                if let Some(path) = args.get_one::<PathBuf>("out-key")
                    && let Some(key) = result.private_key_pem.take() {
                    write_new_file_0600(path,key.as_secret().as_bytes())?;
                }
            }
            return crate::output::emit(json_output,&result, |r| {
                println!("serial: {}",r.serial);
                print!("{}",r.certificate_pem);
                if let Some(key) = &r.private_key_pem { print!("{}",key.as_secret().as_str()); }
            });
        }
        "ssh-sign" => {
            let result: Value = api.json(Method::POST,&[base,"cas",ca,"sign"],&[],Some(&json!({
                "role_id":required(args,"role")?, "public_key":read_text(args,"pubkey")?, "principals":many(args,"principal"),
                "ttl_secs":num(args,"ttl")
            }))).await?;
            if let Some(path) = args.get_one::<PathBuf>("out") {
                let line = result["certificate_line"].as_str().ok_or_else(|| CliError::Json("missing certificate line".into()))?;
                write_new_file_0600(path,format!("{line}\n").as_bytes())?;
            }
            result
        }
        "certs" | "ssh-certs" => api.get(&[base,"cas",ca,"certs"],&[]).await?,
        "status" | "ssh-status" | "revoke" | "ssh-revoke" => {
            let serial = required(args,"serial")?;
            let query = [("ca_id",ca.into())];
            if command.ends_with("status") { api.get(&[base,"certs",serial,"status"],&query).await? }
            else {
                let body = if ssh { None } else { Some(json!({"reason":num(args,"reason")})) };
                api.json(Method::POST,&[base,"certs",serial,"revoke"],&query,body.as_ref()).await?
            }
        }
        _ => return Err(CliError::InvalidArgs("unknown PKI command".into())),
    };
    show(json_output, &result)
}
