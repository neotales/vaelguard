//! Single-use wrapped-response commands (`wrap`, `wrap lookup`, `unwrap`).
//!
//! Tokens are read only from a named environment variable and the payload only from a regular
//! file or stdin, so neither a wrap token nor a response body ever appears in `argv`.
#![forbid(unsafe_code)]

use std::io::{IsTerminal as _, Write as _};
use std::path::PathBuf;

use super::api::{Api, num, required};
use clap::ArgMatches;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use vaelguard::error::CliError;
use vaelguard::fs_safe::{read_bounded_reader, read_bounded_regular_file};
use vaelguard_core::api::WireSecretText;
use vaelguard_store::ext::wrap::{MAX_WRAP_PAYLOAD_BYTES, validate_wrap_token};
use zeroize::Zeroizing;

#[derive(Deserialize, Serialize)]
struct Created {
    token: WireSecretText,
    wrap_id: String,
    expires_at: String,
    ttl_secs: u64,
}

#[derive(Deserialize)]
struct Unwrapped<'a> {
    #[serde(borrow)]
    payload: &'a RawValue,
}

#[derive(Serialize)]
struct TokenBody<'a> {
    token: &'a str,
}

#[derive(Serialize)]
struct WrapBody<'a> {
    payload: &'a RawValue,
    ttl_secs: Option<u64>,
}
#[derive(Deserialize, Serialize)]
struct Lookup {
    wrap_id: String,
    created_at: String,
    expires_at: String,
    consumed: bool,
}

/// Handle wrapping, unwrapping, and metadata lookup.
pub async fn handle(
    root: &ArgMatches,
    sub: &ArgMatches,
    json_output: bool,
) -> Result<(), CliError> {
    let api = Api::new(root, true)?;
    if root.subcommand_name() == Some("unwrap") {
        let token = token_from_env(sub)?;
        let body = TokenBody { token: &token };
        let bytes = api
            .bytes(Method::POST, &["unwrap"], &[], Some(&body))
            .await?;
        let result: Unwrapped<'_> = serde_json::from_slice(&bytes)
            .map_err(|_| CliError::Json("invalid unwrap response".into()))?;
        let output = if json_output {
            bytes.as_slice()
        } else {
            result.payload.get().as_bytes()
        };
        let mut stdout = std::io::stdout().lock();
        stdout
            .write_all(output)
            .and_then(|()| stdout.write_all(b"\n"))
            .map_err(|e| CliError::Io(e.to_string()))?;
        return Ok(());
    }

    if let Some(("lookup", args)) = sub.subcommand() {
        let token = token_from_env(args)?;
        let body = TokenBody { token: &token };
        let result: Lookup = api
            .json(Method::POST, &["wrap", "lookup"], &[], Some(&body))
            .await?;
        return crate::output::emit(json_output, &result, |result| {
            crate::output::table(
                &["FIELD", "VALUE"],
                &[
                    vec!["wrap_id".into(), result.wrap_id.clone()],
                    vec!["created_at".into(), result.created_at.clone()],
                    vec!["expires_at".into(), result.expires_at.clone()],
                    vec!["consumed".into(), result.consumed.to_string()],
                ],
            );
        });
    }

    let payload = read_payload(sub)?;
    let body = WrapBody {
        payload: parse_payload(&payload)?,
        ttl_secs: num(sub, "ttl"),
    };
    let result: Created = api.json(Method::POST, &["wrap"], &[], Some(&body)).await?;
    if json_output {
        crate::output::emit(true, &result, |_| {})?;
    } else {
        crate::output::table(
            &["FIELD", "VALUE"],
            &[
                vec!["wrap_id".into(), result.wrap_id.clone()],
                vec!["expires_at".into(), result.expires_at.clone()],
                vec!["ttl_secs".into(), result.ttl_secs.to_string()],
            ],
        );
        writeln!(
            std::io::stdout().lock(),
            "token: {}",
            result.token.as_secret().as_str()
        )
        .map_err(|error| CliError::Io(error.to_string()))?;
    }
    Ok(())
}

fn token_from_env(args: &ArgMatches) -> Result<Zeroizing<String>, CliError> {
    let name = required(args, "token-env")?;
    let value = std::env::var(name)
        .map_err(|_| CliError::InvalidArgs(format!("environment variable {name} is not set")))?;
    let token = Zeroizing::new(value);
    if !validate_wrap_token(token.as_str()) {
        return Err(CliError::InvalidArgs(
            "wrap token must be 'vgw_' followed by 43 base64url characters".into(),
        ));
    }
    Ok(token)
}

fn read_payload(args: &ArgMatches) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let bytes = if let Some(path) = args.get_one::<PathBuf>("file") {
        read_bounded_regular_file(path, MAX_WRAP_PAYLOAD_BYTES, "wrap payload")?
    } else {
        if std::io::stdin().is_terminal() {
            return Err(CliError::InvalidArgs(
                "provide --file or pipe a JSON payload on stdin".into(),
            ));
        }
        read_bounded_reader(
            &mut std::io::stdin().lock(),
            MAX_WRAP_PAYLOAD_BYTES,
            "wrap payload",
        )?
    };
    parse_payload(&bytes)?;
    Ok(bytes)
}

fn parse_payload(bytes: &[u8]) -> Result<&RawValue, CliError> {
    serde_json::from_slice(bytes)
        .map_err(|_| CliError::Json("wrap payload must be one JSON value".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_never_accept_a_raw_token_argument() {
        let cli = vaelguard::cli::build_cli();
        cli.clone().debug_assert();
        assert!(
            cli.clone()
                .try_get_matches_from(["vg", "unwrap", "--token-env", "WRAP_TOKEN"])
                .is_ok()
        );
        assert!(
            cli.clone()
                .try_get_matches_from(["vg", "wrap", "lookup", "--token-env", "WRAP_TOKEN"])
                .is_ok()
        );
        assert!(cli.clone().try_get_matches_from(["vg", "unwrap"]).is_err());
        assert!(
            cli.clone()
                .try_get_matches_from(["vg", "unwrap", "--token", "vgw_raw"])
                .is_err()
        );
        assert!(
            cli.clone()
                .try_get_matches_from(["vg", "wrap", "--ttl", "9"])
                .is_err()
        );
        assert!(
            cli.clone()
                .try_get_matches_from(["vg", "wrap", "--ttl", "86401"])
                .is_err()
        );
    }

    #[test]
    fn payload_parser_requires_one_json_value() {
        assert_eq!(
            parse_payload(br#"{"ok":true}"#).unwrap().get(),
            r#"{"ok":true}"#
        );
        assert!(parse_payload(b"").is_err());
        assert!(parse_payload(b"not json").is_err());
    }
}
