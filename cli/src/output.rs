//! JSON and human-readable output formatters (secrets never printed unless explicitly revealed).

use std::io::Write as _;

use serde::Serialize;

use crate::error::CliError;

/// Print `value` as pretty JSON when `json` is `true`, otherwise run `text_fn`.
pub fn emit<T: Serialize>(json: bool, value: &T, text_fn: impl FnOnce(&T)) -> Result<(), CliError> {
    if json {
        let out = serde_json::to_string_pretty(value)
            .map_err(|e| CliError::Json(format!("failed serializing output: {e}")))?;
        println!("{out}");
    } else {
        text_fn(value);
    }
    Ok(())
}

/// Write raw revealed secret bytes directly to `stdout` without trailing garbage.
pub fn write_raw_stdout(bytes: &[u8]) -> Result<(), CliError> {
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(bytes)
        .and_then(|()| stdout.flush())
        .map_err(|e| CliError::Io(format!("failed writing stdout: {}", e.kind())))
}
