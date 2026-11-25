//! JSON and human-readable output formatters (secrets never printed unless explicitly revealed).

use std::io::Write as _;

use serde::Serialize;
use vaelsguard::error::CliError;
use zeroize::Zeroizing;

/// Print `value` as pretty JSON into a zeroizing buffer written directly to locked `stdout`
/// when `json` is `true`, otherwise run `text_fn`.
pub fn emit<T: Serialize>(json: bool, value: &T, text_fn: impl FnOnce(&T)) -> Result<(), CliError> {
    if json {
        let out = Zeroizing::new(
            serde_json::to_string_pretty(value)
                .map_err(|e| CliError::Json(format!("failed serializing output: {e}")))?,
        );
        let mut stdout = std::io::stdout().lock();
        stdout
            .write_all(out.as_bytes())
            .and_then(|()| stdout.write_all(b"\n"))
            .and_then(|()| stdout.flush())
            .map_err(|e| CliError::Io(format!("failed writing stdout: {}", e.kind())))?;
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
