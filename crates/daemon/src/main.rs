//! Local Vaelguard daemon binary (`vaelguard-daemon`).

#![forbid(unsafe_code)]

use std::process::ExitCode;

use vaelguard_daemon::{DaemonConfig, DaemonServer};

#[tokio::main]
async fn main() -> ExitCode {
    let config = match DaemonConfig::from_defaults() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("vaelguard-daemon configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let server = match DaemonServer::start(config) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("vaelguard-daemon startup error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let mut shutdown_rx = server.subscribe_shutdown();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = wait_for_shutdown(&mut shutdown_rx) => {}
    }

    server.shutdown().await;
    ExitCode::SUCCESS
}

async fn wait_for_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}
