//! `vaelguard` CLI binary entry point.

#![forbid(unsafe_code)]

mod commands;
mod factors;
mod output;

use std::process::ExitCode;

use vaelguard::cli::parse_cli_from;
use vaelguard::error::CliError;

#[tokio::main]
#[allow(clippy::large_futures)]
async fn main() -> ExitCode {
    let matches = parse_cli_from(std::env::args_os());
    match commands::dispatch(&matches).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::ChildExit(code)) => {
            let clamped = u8::try_from(code.clamp(1, 255)).unwrap_or(1);
            ExitCode::from(clamped)
        }
        Err(err) => {
            if matches.get_flag("json") {
                eprintln!("{}", serde_json::json!({"error":err.to_string()}));
            } else {
                eprintln!("error: {err}");
            }
            ExitCode::FAILURE
        }
    }
}
