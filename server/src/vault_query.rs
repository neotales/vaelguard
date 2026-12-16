//! Pure query-string parsers with strict bounds for `/api/v1/**` endpoints.

use vaelguard_core::{Id, parse_tag_pair, validate_plaintext_url, validate_tag_key};

/// Maximum UTF-8 byte length for item substring search (`?q=...`).
pub const MAX_SEARCH_QUERY_BYTES: usize = 256;
/// Maximum allowed page size for `/changes` and `/audit`.
pub const MAX_PAGE_LIMIT: usize = 4096;
/// Default page size for `/changes`.
pub const DEFAULT_CHANGES_LIMIT: usize = 200;
/// Default page size for `/audit`.
pub const DEFAULT_AUDIT_LIMIT: usize = 100;

/// Error returned when a query string violates syntax, type, or bound rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryParseError {
    /// Query string exceeded byte ceiling or contained NUL/control bytes.
    InvalidEncoding,
    /// Unknown or malformed parameter value.
    InvalidValue,
}

/// Parsed filter for `GET /api/v1/vaults/{vault_id}/items`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ItemsQueryFilter {
    /// Optional secret type filter (`?secret_type=login|ssh|...`).
    pub secret_type: Option<String>,
    /// Optional group filter (`?group_id=<uuid>`; `folder_id`/`folder` accepted as aliases).
    pub group_id: Option<Id>,
    /// Optional strict tag filter (`?tag=key` or `?tag=key=value`; empty value rejected).
    pub tag: Option<(String, Option<String>)>,
    /// Optional canonical URL origin filter (`?url_origin=https://host[:port]`).
    pub url_origin: Option<String>,
    /// Whether to include trashed items (`?include_deleted=true|false`).
    pub include_deleted: bool,
    /// Optional bounded search substring (`?q=...`, `<= 256` bytes, no control bytes).
    pub q: Option<String>,
}

/// Parsed filter for `GET /api/v1/vaults/{vault_id}/changes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangesQueryFilter {
    /// Sequence cursor (`?since_seq=0`).
    pub since_seq: u64,
    /// Clamped page limit (`1..=4096`, default `200`).
    pub limit: usize,
}

impl Default for ChangesQueryFilter {
    fn default() -> Self {
        Self {
            since_seq: 0,
            limit: DEFAULT_CHANGES_LIMIT,
        }
    }
}

/// Parsed filter for `GET /api/v1/audit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditQueryFilter {
    /// Optional vault UUID filter (`?vault_id=...`).
    pub vault_id: Option<Id>,
    /// Sequence cursor (`?after_seq=0`).
    pub after_seq: u64,
    /// Clamped page limit (`1..=4096`, default `100`).
    pub limit: usize,
}

impl Default for AuditQueryFilter {
    fn default() -> Self {
        Self {
            vault_id: None,
            after_seq: 0,
            limit: DEFAULT_AUDIT_LIMIT,
        }
    }
}

fn check_raw_query_bounds(raw: &str) -> Result<(), QueryParseError> {
    if raw.len() > 2048 || raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(QueryParseError::InvalidEncoding);
    }
    Ok(())
}

fn percent_decode(input: &str) -> Result<String, QueryParseError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(QueryParseError::InvalidEncoding);
                }
                let hi = hex_nibble(bytes[i + 1]).ok_or(QueryParseError::InvalidEncoding)?;
                let lo = hex_nibble(bytes[i + 2]).ok_or(QueryParseError::InvalidEncoding)?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    let decoded = String::from_utf8(out).map_err(|_| QueryParseError::InvalidEncoding)?;
    if decoded.bytes().any(|b| b < 0x20 || b == 0x7F) || decoded.chars().any(char::is_control) {
        return Err(QueryParseError::InvalidEncoding);
    }
    Ok(decoded)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn iter_pairs(raw: &str) -> Result<Vec<(String, String)>, QueryParseError> {
    check_raw_query_bounds(raw)?;
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut pairs = Vec::new();
    for segment in raw.split('&') {
        if segment.is_empty() {
            continue;
        }
        let (k, v) = segment.split_once('=').unwrap_or((segment, ""));
        let key = percent_decode(k)?;
        let val = percent_decode(v)?;
        pairs.push((key, val));
    }
    Ok(pairs)
}

fn parse_strict_bool(val: &str) -> Result<bool, QueryParseError> {
    match val {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(QueryParseError::InvalidValue),
    }
}

/// Parse `?kind=...&include_deleted=...&q=...` for item listings.
///
/// # Errors
/// Returns [`QueryParseError`] on malformed percent-encoding, control bytes, unknown `kind`,
/// invalid `include_deleted` boolean, or `q` exceeding 256 bytes.
pub fn parse_items_query(raw: &str) -> Result<ItemsQueryFilter, QueryParseError> {
    let mut filter = ItemsQueryFilter::default();
    for (k, v) in iter_pairs(raw)? {
        match k.as_str() {
            "secret_type" | "kind" => {
                if !v.is_empty() {
                    if v.len() > 64
                        || !v
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                    {
                        return Err(QueryParseError::InvalidValue);
                    }
                    filter.secret_type = Some(v);
                }
            }
            "group_id" | "folder_id" | "folder" => {
                if !v.is_empty() {
                    filter.group_id =
                        Some(Id::parse_str(&v).map_err(|_| QueryParseError::InvalidValue)?);
                }
            }
            "tag" => {
                if !v.is_empty() {
                    filter.tag = Some(parse_tag_filter(&v)?);
                }
            }
            "url_origin" => {
                if !v.is_empty() {
                    if v.len() > 320 {
                        return Err(QueryParseError::InvalidValue);
                    }
                    let origin = validate_plaintext_url(&v)
                        .map_err(|_| QueryParseError::InvalidValue)?
                        .ok_or(QueryParseError::InvalidValue)?;
                    if origin.as_str() != v {
                        return Err(QueryParseError::InvalidValue);
                    }
                    filter.url_origin = Some(v);
                }
            }
            "include_deleted" => {
                if !v.is_empty() {
                    filter.include_deleted = parse_strict_bool(&v)?;
                }
            }
            "q" => {
                if v.len() > MAX_SEARCH_QUERY_BYTES {
                    return Err(QueryParseError::InvalidValue);
                }
                if !v.is_empty() {
                    filter.q = Some(v);
                }
            }
            _ => return Err(QueryParseError::InvalidValue),
        }
    }
    Ok(filter)
}

/// Strict tag filter: `key` or `key=value` with a non-empty value.
pub(crate) fn parse_tag_filter(v: &str) -> Result<(String, Option<String>), QueryParseError> {
    if let Some((_key, value)) = v.split_once('=') {
        if value.is_empty() {
            return Err(QueryParseError::InvalidValue);
        }
        let (k, val) = parse_tag_pair(v).map_err(|_| QueryParseError::InvalidValue)?;
        Ok((k, Some(val)))
    } else {
        validate_tag_key(v).map_err(|_| QueryParseError::InvalidValue)?;
        Ok((v.to_owned(), None))
    }
}

/// Parse a composite link id (`<kind>:<source_uuid>:<target_uuid>`).
///
/// # Errors
/// Returns [`QueryParseError`] on malformed segments or UUIDs.
pub fn parse_composite_link_id(raw: &str) -> Result<(String, Id, Id), QueryParseError> {
    let mut parts = raw.split(':');
    let (Some(kind), Some(src), Some(dst), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(QueryParseError::InvalidValue);
    };
    if kind.is_empty()
        || kind.len() > 64
        || !kind
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(QueryParseError::InvalidValue);
    }
    let src = Id::parse_str(src).map_err(|_| QueryParseError::InvalidValue)?;
    let dst = Id::parse_str(dst).map_err(|_| QueryParseError::InvalidValue)?;
    Ok((kind.to_owned(), src, dst))
}

/// Parse `?since_seq=...&limit=...` for `/changes`, clamping `limit` to `1..=4096`.
///
/// # Errors
/// Returns [`QueryParseError`] on unknown keys, malformed integers, or encoding violations.
pub fn parse_changes_query(raw: &str) -> Result<ChangesQueryFilter, QueryParseError> {
    let mut filter = ChangesQueryFilter::default();
    for (k, v) in iter_pairs(raw)? {
        match k.as_str() {
            "since_seq" => {
                if !v.is_empty() {
                    filter.since_seq = v
                        .parse::<u64>()
                        .map_err(|_| QueryParseError::InvalidValue)?;
                }
            }
            "limit" => {
                if !v.is_empty() {
                    let parsed = v
                        .parse::<usize>()
                        .map_err(|_| QueryParseError::InvalidValue)?;
                    if parsed == 0 {
                        return Err(QueryParseError::InvalidValue);
                    }
                    filter.limit = parsed.clamp(1, MAX_PAGE_LIMIT);
                }
            }
            _ => return Err(QueryParseError::InvalidValue),
        }
    }
    Ok(filter)
}

/// Parse `?vault_id=...&after_seq=...&limit=...` for `/audit`, clamping `limit` to `1..=4096`.
///
/// # Errors
/// Returns [`QueryParseError`] on unknown keys, malformed UUID, integers, or encoding violations.
pub fn parse_audit_query(raw: &str) -> Result<AuditQueryFilter, QueryParseError> {
    let mut filter = AuditQueryFilter::default();
    for (k, v) in iter_pairs(raw)? {
        match k.as_str() {
            "vault_id" => {
                if !v.is_empty() {
                    let id = Id::parse_str(&v).map_err(|_| QueryParseError::InvalidValue)?;
                    filter.vault_id = Some(id);
                }
            }
            "after_seq" => {
                if !v.is_empty() {
                    filter.after_seq = v
                        .parse::<u64>()
                        .map_err(|_| QueryParseError::InvalidValue)?;
                }
            }
            "limit" => {
                if !v.is_empty() {
                    let parsed = v
                        .parse::<usize>()
                        .map_err(|_| QueryParseError::InvalidValue)?;
                    if parsed == 0 {
                        return Err(QueryParseError::InvalidValue);
                    }
                    filter.limit = parsed.clamp(1, MAX_PAGE_LIMIT);
                }
            }
            _ => return Err(QueryParseError::InvalidValue),
        }
    }
    Ok(filter)
}

/// Parse `?purge=true|false` for typed `DELETE /{kind}/{name_or_id}` routes.
///
/// # Errors
/// Returns [`QueryParseError`] on unknown keys, invalid encoding, or non-boolean value.
pub fn parse_purge_query(raw: &str) -> Result<bool, QueryParseError> {
    let mut purge = false;
    for (k, v) in iter_pairs(raw)? {
        match k.as_str() {
            "purge" => {
                if !v.is_empty() {
                    purge = parse_strict_bool(&v)?;
                }
            }
            _ => return Err(QueryParseError::InvalidValue),
        }
    }
    Ok(purge)
}

/// Parse `?expected_row_version=<u64>` for `DELETE /vaults/{id}` and `DELETE /folders/{id}`.
///
/// # Errors
/// Returns [`QueryParseError`] on unknown keys, invalid encoding, or malformed `u64`.
pub fn parse_row_version_query(raw: &str) -> Result<Option<u64>, QueryParseError> {
    let mut ver = None;
    for (k, v) in iter_pairs(raw)? {
        match k.as_str() {
            "expected_row_version" => {
                if !v.is_empty() {
                    ver = Some(
                        v.parse::<u64>()
                            .map_err(|_| QueryParseError::InvalidValue)?,
                    );
                }
            }
            _ => return Err(QueryParseError::InvalidValue),
        }
    }
    Ok(ver)
}

/// Parse `?include_revoked=true|false` for member listings.
///
/// # Errors
/// Returns [`QueryParseError`] on unknown keys, invalid encoding, or non-boolean value.
pub fn parse_include_revoked_query(raw: &str) -> Result<bool, QueryParseError> {
    let mut include_revoked = false;
    for (k, v) in iter_pairs(raw)? {
        match k.as_str() {
            "include_revoked" => {
                if !v.is_empty() {
                    include_revoked = parse_strict_bool(&v)?;
                }
            }
            _ => return Err(QueryParseError::InvalidValue),
        }
    }
    Ok(include_revoked)
}

/// Parse `?purge=true|false&expected_row_version=<u64>` for `DELETE` secret endpoints.
///
/// # Errors
/// Returns [`QueryParseError`] on unknown keys, invalid encoding, or malformed values.
pub fn parse_delete_secret_query(raw: &str) -> Result<(bool, Option<u64>), QueryParseError> {
    let mut purge = false;
    let mut ver = None;
    for (k, v) in iter_pairs(raw)? {
        match k.as_str() {
            "purge" => {
                if !v.is_empty() {
                    purge = parse_strict_bool(&v)?;
                }
            }
            "expected_row_version" => {
                if !v.is_empty() {
                    ver = Some(
                        v.parse::<u64>()
                            .map_err(|_| QueryParseError::InvalidValue)?,
                    );
                }
            }
            _ => return Err(QueryParseError::InvalidValue),
        }
    }
    Ok((purge, ver))
}

/// Parsed `{version}` selector for typed version endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionSelector {
    /// Current secret version (`"latest"`).
    Latest,
    /// Specific positive version number (`>= 1`).
    Num(u64),
    /// Specific version UUID (`version_id`).
    Id(Id),
}

/// Parse a typed route `{version}` path segment (`"latest"`, positive `u64` version number,
/// or UUID `version_id`).
///
/// # Errors
/// Returns [`QueryParseError`] on empty input, excessive length (`> 64`), control bytes,
/// leading-zero or zero version numbers, or malformed UUIDs.
pub fn parse_version_selector(raw: &str) -> Result<VersionSelector, QueryParseError> {
    if raw.is_empty() || raw.len() > 64 || raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(QueryParseError::InvalidEncoding);
    }
    if raw == "latest" {
        return Ok(VersionSelector::Latest);
    }
    if raw.bytes().all(|b| b.is_ascii_digit()) {
        if raw.starts_with('0') {
            return Err(QueryParseError::InvalidValue);
        }
        let num = raw
            .parse::<u64>()
            .map_err(|_| QueryParseError::InvalidValue)?;
        return Ok(VersionSelector::Num(num));
    }
    let id = Id::parse_str(raw).map_err(|_| QueryParseError::InvalidValue)?;
    Ok(VersionSelector::Id(id))
}

/// Parse optional `?secret_id=<uuid>` for `GET /links`.
///
/// # Errors
/// Returns [`QueryParseError`] on unknown keys, malformed UUID, or encoding violations.
pub fn parse_optional_secret_id_query(raw: &str) -> Result<Option<Id>, QueryParseError> {
    let mut secret_id = None;
    for (k, v) in iter_pairs(raw)? {
        match k.as_str() {
            "secret_id" => {
                if !v.is_empty() {
                    secret_id = Some(Id::parse_str(&v).map_err(|_| QueryParseError::InvalidValue)?);
                }
            }
            _ => return Err(QueryParseError::InvalidValue),
        }
    }
    Ok(secret_id)
}
