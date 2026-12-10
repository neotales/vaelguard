//! JSON and human-readable output formatters (secrets never printed unless explicitly revealed).

use std::io::{IsTerminal as _, Write as _};

use serde::Serialize;
use vaelguard::error::CliError;

/// Stream `value` as pretty JSON directly to locked `stdout` when `json` is `true`,
/// otherwise run `text_fn`.
pub fn emit<T: Serialize>(json: bool, value: &T, text_fn: impl FnOnce(&T)) -> Result<(), CliError> {
    if json {
        let mut stdout = std::io::stdout().lock();
        serde_json::to_writer_pretty(&mut stdout, value)
            .map_err(|e| CliError::Json(format!("failed serializing output: {e}")))?;
        stdout
            .write_all(b"\n")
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

/// Aligned metadata table; JSON never passes through this formatter.
pub fn table(headers: &[&str], rows: &[Vec<String>]) {
    let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    print!("{}", format_table(headers, rows, color));
}

fn clean(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                '?'
            } else {
                c
            }
        })
        .collect()
}

fn truncate(text: &str, width: usize) -> String {
    use unicode_width::{UnicodeWidthChar as _, UnicodeWidthStr as _};
    if text.width() <= width {
        return text.to_owned();
    }
    let mut out = String::new();
    let mut used = 0;
    for c in text.chars() {
        let next = c.width().unwrap_or(0);
        if used + next > width.saturating_sub(1) {
            break;
        }
        used += next;
        out.push(c);
    }
    out.push('…');
    out
}

/// Render a terminal-safe table with Unicode display-width alignment and bounded columns.
pub fn format_table(headers: &[&str], rows: &[Vec<String>], color: bool) -> String {
    use std::fmt::Write as _;
    use unicode_width::UnicodeWidthStr as _;
    let clean_rows: Vec<Vec<String>> = rows
        .iter()
        .map(|r| r.iter().map(|s| clean(s)).collect())
        .collect();
    let widths: Vec<usize> = headers
        .iter()
        .enumerate()
        .map(|(i, h)| {
            clean_rows
                .iter()
                .filter_map(|r| r.get(i))
                .map(|s| s.width())
                .max()
                .unwrap_or(0)
                .max(h.width())
                .min(64)
        })
        .collect();
    let mut out = String::new();
    for (index, row) in std::iter::once(headers.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
        .chain(clean_rows)
        .enumerate()
    {
        for (i, width) in widths.iter().enumerate() {
            let value = truncate(row.get(i).map_or("", String::as_str), *width);
            let style = if index == 0 {
                "1"
            } else if matches!(headers[i], "STATUS" | "KIND") {
                match value.as_str() {
                    "live" | "active" | "good" | "approved" | "allow" => "32",
                    "pending" | "disabled" => "33",
                    "revoked" | "expired" | "trashed" | "denied" | "deny" => "31",
                    _ => "1",
                }
            } else {
                ""
            };
            if color && !style.is_empty() {
                let _ = write!(out, "\x1b[{style}m{value}\x1b[0m");
            } else {
                out.push_str(&value);
            }
            if i + 1 < widths.len() {
                out.extend(std::iter::repeat_n(
                    ' ',
                    width.saturating_sub(value.width()) + 2,
                ));
            }
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::format_table;
    #[test]
    fn table_aligns_unicode_and_sanitizes_controls() {
        let rows = vec![
            vec!["界".into(), "live".into()],
            vec!["a\u{1b}[31m".into(), "expired".into()],
            vec!["é".repeat(80), "pending".into()],
        ];
        let plain = format_table(&["PATH", "STATUS"], &rows, false);
        assert!(!plain.contains('\x1b'));
        assert!(plain.contains('…'));
        assert!(plain.contains("界"));
        assert!(format_table(&["PATH", "STATUS"], &rows, true).contains("\x1b[32m"));
    }
}
