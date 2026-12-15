//! Bounded, metadata-only cross-source search query parsing.
#![allow(missing_docs)]

use crate::vault_query::{MAX_SEARCH_QUERY_BYTES, QueryParseError, iter_pairs};
use vaelguard_access::AccessKind;
use vaelguard_core::{
    Id, SecretKey, VaultSlug, validate_plaintext_url, validate_tag_key, validate_tag_value,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchQuery {
    pub q: String,
    pub kind: Option<AccessKind>,
    pub vault: Option<String>,
    pub backend: Option<String>,
    pub group: Option<String>,
    /// Compatibility alias mirroring `group` (`?folder=`).
    pub folder: Option<String>,
    pub secret_type: Option<String>,
    pub url_origin: Option<String>,
    pub tag: Option<(String, Option<String>)>,
    pub status: Option<String>,
    pub expiring_within_days: Option<u16>,
    pub sort: String,
    pub limit: usize,
}

impl Default for SearchQuery {
    fn default() -> Self {
        Self {
            q: String::new(),
            kind: None,
            vault: None,
            backend: None,
            group: None,
            folder: None,
            secret_type: None,
            url_origin: None,
            tag: None,
            status: None,
            expiring_within_days: None,
            sort: "path".into(),
            limit: 50,
        }
    }
}

/// Parse strict search filters, rejecting unknown and duplicate parameters.
///
/// # Errors
/// Rejects invalid encoding, controls, syntax, or bounds.
#[allow(clippy::too_many_lines)]
pub fn parse_search_query(raw: &str) -> Result<SearchQuery, QueryParseError> {
    let invalid = QueryParseError::InvalidValue;
    let mut query = SearchQuery::default();
    let mut seen = std::collections::HashSet::new();
    for (key, value) in iter_pairs(raw)? {
        if !seen.insert(key.clone()) {
            return Err(invalid);
        }
        match key.as_str() {
            "q" if value.len() <= MAX_SEARCH_QUERY_BYTES => query.q = value,
            "kind" => {
                query.kind = Some(match value.as_str() {
                    "secret" => AccessKind::Secret,
                    "cert" | "certificate" => AccessKind::Cert,
                    "key" => AccessKind::Key,
                    "login" => AccessKind::Login,
                    "note" => AccessKind::Note,
                    "passkey" => AccessKind::Passkey,
                    "pki" => AccessKind::Pki,
                    "jit" => AccessKind::Jit,
                    "*" => AccessKind::Any,
                    _ => return Err(invalid),
                });
            }
            "vault" => {
                if Id::parse_str(&value).is_err() && VaultSlug::parse(&value).is_err() {
                    return Err(invalid);
                }
                query.vault = Some(value);
            }
            "backend" => {
                VaultSlug::parse(&value).map_err(|_| invalid)?;
                query.backend = Some(value);
            }
            "group" | "folder" => {
                if Id::parse_str(&value).is_err()
                    && SecretKey::parse(&value).is_err()
                    && value != "root"
                {
                    return Err(invalid);
                }
                query.group = Some(value.clone());
                query.folder = Some(value);
            }
            "secret_type" => {
                if value.is_empty()
                    || value.len() > 64
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                {
                    return Err(invalid);
                }
                query.secret_type = Some(value);
            }
            "url_origin" => {
                if value.len() > 320 {
                    return Err(invalid);
                }
                let origin = validate_plaintext_url(&value)
                    .map_err(|_| invalid)?
                    .ok_or(invalid)?;
                if origin.as_str() != value {
                    return Err(invalid);
                }
                query.url_origin = Some(value);
            }
            "tag" => {
                if value.split_once('=').is_some_and(|(_, v)| v.is_empty()) {
                    return Err(invalid);
                }
                let (key, val) = value
                    .split_once('=')
                    .map_or((value.as_str(), None), |(k, v)| (k, Some(v)));
                validate_tag_key(key).map_err(|_| invalid)?;
                if let Some(val) = val {
                    validate_tag_value(val).map_err(|_| invalid)?;
                }
                query.tag = Some((key.into(), val.map(str::to_owned)));
            }
            "status"
                if matches!(
                    value.as_str(),
                    "live" | "disabled" | "trashed" | "expired" | "revoked"
                ) =>
            {
                query.status = Some(value);
            }
            "expiring_within_days" => {
                let days = value.parse::<u16>().map_err(|_| invalid)?;
                if !(1..=365).contains(&days) {
                    return Err(invalid);
                }
                query.expiring_within_days = Some(days);
            }
            "sort" if matches!(value.as_str(), "path" | "updated" | "expiry" | "kind") => {
                query.sort = value;
            }
            "limit" => {
                let limit = value.parse::<usize>().map_err(|_| invalid)?;
                if !(1..=200).contains(&limit) {
                    return Err(invalid);
                }
                query.limit = limit;
            }
            _ => return Err(invalid),
        }
    }
    Ok(query)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounds_and_filters() {
        assert_eq!(parse_search_query("").unwrap(), SearchQuery::default());
        for invalid in [
            "q=%00",
            "q=%7f",
            "q=%ff",
            "q=%",
            "limit=0",
            "limit=201",
            "expiring_within_days=0",
            "expiring_within_days=366",
            "sort=bad",
            "unknown=x",
            "q=a&q=b",
            "tag==value",
            "folder=../bad",
            "group=../bad",
            "tag=env%3D",
            "secret_type=Bad%20Type",
            "url_origin=https%3A%2F%2Fuser%3Apass%40example.com",
            "backend=https://example.test",
        ] {
            assert!(parse_search_query(invalid).is_err(), "{invalid}");
        }
        assert!(parse_search_query(&format!("q={}", "a".repeat(257))).is_err());
        assert_eq!(
            parse_search_query(&format!("q={}", "a".repeat(256)))
                .unwrap()
                .q
                .len(),
            256
        );
        assert!(parse_search_query("q=%1F").is_err());
        assert!(parse_search_query("kind=secret&kind=key").is_err());
        assert_eq!(
            parse_search_query("tag=team").unwrap().tag,
            Some(("team".into(), None))
        );
        assert_eq!(
            parse_search_query("group=prod%2Fapi").unwrap().group,
            Some("prod/api".into())
        );
        assert_eq!(
            parse_search_query("secret_type=ssh&url_origin=https%3A%2F%2Fexample.com%3A8443")
                .unwrap()
                .secret_type,
            Some("ssh".into())
        );
        assert!(parse_search_query(&"a".repeat(2049)).is_err());
        let query = parse_search_query("q=hello+world&kind=certificate&tag=env%3Dprod&limit=200&expiring_within_days=365&sort=expiry&status=expired").unwrap();
        assert_eq!(query.q, "hello world");
        assert_eq!(query.kind, Some(AccessKind::Cert));
        assert_eq!(query.tag, Some(("env".into(), Some("prod".into()))));
    }
}
