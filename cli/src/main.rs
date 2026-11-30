//! `vaelsguard` CLI binary entry point.

#![forbid(unsafe_code)]

mod commands;
mod factors;
mod output;

use std::process::ExitCode;

use vaelsguard::cli::parse_cli_from;
use vaelsguard::error::CliError;

#[tokio::main]
async fn main() -> ExitCode {
    let matches = parse_cli_from(std::env::args_os());
    match commands::dispatch(&matches).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::ChildExit(code)) => {
            let clamped = u8::try_from(code.clamp(1, 255)).unwrap_or(1);
            ExitCode::from(clamped)
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
