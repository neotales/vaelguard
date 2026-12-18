//! Process entry for `vaelkeep-server`.
//!
//! Loads optional `VAELKEEP_CONFIG` (`neotales-config`), initializes structured logging
//! (`pretty` or `json`), binds loopback HTTP or native `rustls` TLS, and handles graceful
//! `SIGTERM`/`SIGINT` shutdown with immediate KEK zeroization.

use std::process::ExitCode;

use vaelkeep_server::serve;

#[tokio::main]
async fn main() -> ExitCode {
    match serve().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("vaelkeep-server failed: {error}");
            ExitCode::FAILURE
        }
    }
}
