//! W3C Trace Context (`traceparent` / `tracestate`) header parser for OpenTelemetry
//! correlation into `vaelx-audit` [`OtelContext`].
//!
//! Treats incoming headers strictly as untrusted observability metadata (never identity or
//! authorization). Rejects malformed, oversized, all-zero IDs, and control characters.

use axum::http::HeaderMap;
use vaelx_audit_core::OtelContext;

/// Maximum accepted byte length for `tracestate` header values (`512` bytes).
pub const MAX_TRACESTATE_BYTES: usize = 512;

/// Parsed W3C `traceparent` version-00 fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceParent {
    /// 32 lowercase hex characters (non-zero 16-byte trace ID).
    pub trace_id: String,
    /// 16 lowercase hex characters (non-zero 8-byte parent span ID).
    pub parent_span_id: String,
    /// 8-bit W3C trace flags.
    pub trace_flags: u8,
}

/// Parse a W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`).
///
/// Validates raw bytes without trimming: rejects any whitespace/control chars, unsupported
/// versions (`ff` or != `00`), uppercase/non-hex characters, all-zero `trace-id`, all-zero
/// `parent-id`, or wrong byte length (`!= 55`).
#[must_use]
pub fn parse_traceparent(raw: &str) -> Option<TraceParent> {
    let bytes = raw.as_bytes();
    if bytes.len() != 55 {
        return None;
    }
    if bytes[0] != b'0'
        || bytes[1] != b'0'
        || bytes[2] != b'-'
        || bytes[35] != b'-'
        || bytes[52] != b'-'
    {
        return None;
    }
    let trace_id = &raw[3..35];
    let parent_id = &raw[36..52];
    let flags_hex = &raw[53..55];

    if !is_lower_hex(trace_id) || !is_lower_hex(parent_id) || !is_lower_hex(flags_hex) {
        return None;
    }
    if trace_id.bytes().all(|b| b == b'0') || parent_id.bytes().all(|b| b == b'0') {
        return None;
    }
    let trace_flags = u8::from_str_radix(flags_hex, 16).ok()?;
    Some(TraceParent {
        trace_id: trace_id.to_owned(),
        parent_span_id: parent_id.to_owned(),
        trace_flags,
    })
}

/// Validate and sanitize a W3C `tracestate` header value (<= 512 printable ASCII bytes on raw input).
#[must_use]
pub fn parse_tracestate(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.len() > MAX_TRACESTATE_BYTES
        || !raw.bytes().all(|b| (0x20..=0x7E).contains(&b))
    {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Must contain at least one `key=value` pair with no empty key.
    let mut pair_count = 0usize;
    for entry in trimmed.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let (k, v) = entry.split_once('=')?;
        if k.is_empty() || k.len() > 256 || v.is_empty() {
            return None;
        }
        pair_count += 1;
        if pair_count > 32 {
            return None;
        }
    }
    if pair_count == 0 {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Extract a validated [`OtelContext`] from HTTP request headers, if a valid `traceparent` is present.
#[must_use]
pub fn extract_otel_context(headers: &HeaderMap) -> Option<OtelContext> {
    let tp_raw = headers.get("traceparent")?.to_str().ok()?;
    let tp = parse_traceparent(tp_raw)?;
    let trace_state = headers
        .get("tracestate")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_tracestate);
    Some(OtelContext {
        trace_id: Some(tp.trace_id),
        span_id: None,
        parent_span_id: Some(tp.parent_span_id),
        trace_flags: Some(tp.trace_flags),
        trace_state,
        service_name: Some("vaelguard".to_owned()),
    })
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_traceparent_and_tracestate() {
        let tp = parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .expect("valid traceparent");
        assert_eq!(tp.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(tp.parent_span_id, "00f067aa0ba902b7");
        assert_eq!(tp.trace_flags, 1);

        assert_eq!(
            parse_tracestate("rojo=00f067aa0ba902b7,congo=t61rcWkgMzE"),
            Some("rojo=00f067aa0ba902b7,congo=t61rcWkgMzE".to_owned())
        );
    }

    #[test]
    fn rejects_invalid_or_zero_traceparent() {
        assert!(
            parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01").is_none()
        );
        assert!(
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01").is_none()
        );
        assert!(
            parse_traceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").is_none()
        );
        assert!(
            parse_traceparent("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01").is_none()
        );
        assert!(parse_tracestate("bad-no-equals").is_none());
        assert!(parse_tracestate("k=v\r\ninjected").is_none());
    }
}
