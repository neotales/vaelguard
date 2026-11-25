//! `vaelsguard` CLI binary entry point.

#![forbid(unsafe_code)]

mod cli;
mod commands;
mod error;
mod factors;
mod key_import;
mod output;

use std::process::ExitCode;

use crate::error::CliError;

#[tokio::main]
async fn main() -> ExitCode {
    let matches = cli::build_cli().get_matches();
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
