//! Fail-closed `{{ vg://... }}` template/script secret injection parser and renderer.
//!
//! Security invariants:
//! - Only canonical `vg://(<vault>|~<mount>)/<key>[#<selector>]` references parsed by
//!   [`vaelguard_core::VgUri::parse`] are accepted inside `{{ ... }}`; arbitrary template
//!   expressions or shell expansions are never evaluated.
//! - Supports escaping literal braces via `\{{` -> `{{`.
//! - Bounded input length (`MAX_TEMPLATE_BYTES = 1 MiB`) and bounded placeholder count
//!   (`MAX_PLACEHOLDERS = 256`).
//! - Rendered secret output is held exclusively in [`Zeroizing<Vec<u8>>`] and never echoed
//!   into error messages.

use vaelguard_core::{SecretBytes, VgUri};
use zeroize::Zeroizing;

/// Maximum input template size accepted by `vaelguard inject` (`1 MiB`).
pub const MAX_TEMPLATE_BYTES: usize = 1024 * 1024;

/// Maximum `{{ vg://... }}` placeholders permitted in a single template.
pub const MAX_PLACEHOLDERS: usize = 256;

/// One parsed segment of an injection template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateSegment {
    /// Literal verbatim text outside `{{ ... }}`.
    Literal(String),
    /// Validated `vg://` secret reference to resolve and inject.
    SecretRef {
        /// Original trimmed URI string inside `{{ ... }}`.
        raw: String,
        /// Canonical parsed [`VgUri`].
        uri: VgUri,
    },
}

/// Errors produced while parsing an injection template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateError {
    /// Template exceeds [`MAX_TEMPLATE_BYTES`].
    TooLarge,
    /// Template exceeds [`MAX_PLACEHOLDERS`].
    TooManyPlaceholders,
    /// Unclosed `{{` delimiter.
    UnclosedPlaceholder,
    /// Placeholder expression is not a valid canonical `vg://` URI.
    InvalidVgUri,
}

impl std::fmt::Display for TemplateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge => write!(
                f,
                "template exceeds maximum size ({MAX_TEMPLATE_BYTES} bytes)"
            ),
            Self::TooManyPlaceholders => {
                write!(
                    f,
                    "template exceeds maximum placeholder count ({MAX_PLACEHOLDERS})"
                )
            }
            Self::UnclosedPlaceholder => write!(f, "unclosed '{{{{' placeholder in template"),
            Self::InvalidVgUri => {
                write!(f, "placeholder must contain a valid canonical vg:// URI")
            }
        }
    }
}

impl std::error::Error for TemplateError {}

/// Parse `input` into literal and `{{ vg://... }}` secret-reference segments.
///
/// Safe for untrusted byte/UTF-8 inputs (fuzz-targeted).
///
/// # Errors
/// Returns [`TemplateError`] when input exceeds bounds, has an unclosed `{{`, or contains
/// any non-`vg://` / invalid URI inside `{{ ... }}`.
pub fn parse_template_segments(input: &str) -> Result<Vec<TemplateSegment>, TemplateError> {
    if input.len() > MAX_TEMPLATE_BYTES {
        return Err(TemplateError::TooLarge);
    }

    let bytes = input.as_bytes();
    let mut segments = Vec::new();
    let mut literal = String::new();
    let mut placeholders = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        // Escaped literal `\{{` -> `{{`
        if i + 2 < bytes.len() && bytes[i] == b'\\' && bytes[i + 1] == b'{' && bytes[i + 2] == b'{'
        {
            literal.push_str("{{");
            i += 3;
            continue;
        }

        // Start of placeholder `{{ ... }}`
        if i + 1 < bytes.len() && bytes[i] == b'{' && bytes[i + 1] == b'{' {
            let start = i + 2;
            let Some(rel_end) = input[start..].find("}}") else {
                return Err(TemplateError::UnclosedPlaceholder);
            };
            let end = start + rel_end;
            let expr = input[start..end].trim();
            let uri = VgUri::parse(expr).map_err(|_| TemplateError::InvalidVgUri)?;

            placeholders += 1;
            if placeholders > MAX_PLACEHOLDERS {
                return Err(TemplateError::TooManyPlaceholders);
            }

            if !literal.is_empty() {
                segments.push(TemplateSegment::Literal(std::mem::take(&mut literal)));
            }
            segments.push(TemplateSegment::SecretRef {
                raw: expr.to_owned(),
                uri,
            });
            i = end + 2;
            continue;
        }

        // Advance one UTF-8 character safely.
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        literal.push(ch);
        i += ch.len_utf8();
    }

    if !literal.is_empty() {
        segments.push(TemplateSegment::Literal(literal));
    }

    Ok(segments)
}

/// Render parsed [`TemplateSegment`]s by invoking `resolve` for each [`VgUri`], returning the
/// rendered bytes inside [`Zeroizing<Vec<u8>>`].
///
/// # Errors
/// Propagates any error returned by `resolve`.
pub fn render_template_with<E, F>(
    segments: &[TemplateSegment],
    mut resolve: F,
) -> Result<Zeroizing<Vec<u8>>, E>
where
    F: FnMut(&VgUri) -> Result<SecretBytes, E>,
{
    let mut out = Zeroizing::new(Vec::new());
    for seg in segments {
        match seg {
            TemplateSegment::Literal(lit) => out.extend_from_slice(lit.as_bytes()),
            TemplateSegment::SecretRef { uri, .. } => {
                let sec = resolve(uri)?;
                out.extend_from_slice(sec.expose());
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_placeholders_and_escaped_braces() {
        let tpl = "#!/usr/bin/env bash\nexport DB_PASS='{{ vg://prod/db/pass#password }}'\necho '\\{{literal}}'\n";
        let segs = parse_template_segments(tpl).expect("parse");
        assert_eq!(segs.len(), 3);
        assert!(matches!(&segs[0], TemplateSegment::Literal(s) if s.ends_with("DB_PASS='")));
        assert!(matches!(
            &segs[1],
            TemplateSegment::SecretRef { raw, .. } if raw == "vg://prod/db/pass#password"
        ));
        assert!(matches!(&segs[2], TemplateSegment::Literal(s) if s.contains("{{literal}}")));

        let rendered = render_template_with(&segs, |_| {
            Ok::<_, ()>(SecretBytes::new(b"s3cr3t!".to_vec()))
        })
        .expect("render");
        let text = String::from_utf8(rendered.to_vec()).expect("utf8");
        assert!(text.contains("export DB_PASS='s3cr3t!'"));
        assert!(text.contains("echo '{{literal}}'"));
    }

    #[test]
    fn rejects_unclosed_and_non_vg_placeholders() {
        assert_eq!(
            parse_template_segments("hello {{ vg://prod/db/a").unwrap_err(),
            TemplateError::UnclosedPlaceholder
        );
        assert_eq!(
            parse_template_segments("hello {{ env.HOME }}").unwrap_err(),
            TemplateError::InvalidVgUri
        );
        assert_eq!(
            parse_template_segments("hello {{ }}").unwrap_err(),
            TemplateError::InvalidVgUri
        );
    }
}
