//! Bounded, metadata-only cross-source search query parsing.
#![allow(missing_docs)]

use crate::vault_query::{MAX_SEARCH_QUERY_BYTES, QueryParseError, iter_pairs};
use vaelguard_access::AccessKind;
use vaelguard_core::{Id, VaultPath, VaultSlug, validate_tag_key, validate_tag_value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchQuery {
    pub q: String,
    pub kind: Option<AccessKind>,
    pub vault: Option<String>,
    pub backend: Option<String>,
    pub folder: Option<String>,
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
            folder: None,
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
            "folder" => {
                if Id::parse_str(&value).is_err() && VaultPath::parse(&value).is_err() {
                    return Err(invalid);
                }
                query.folder = Some(value);
            }
            "tag" => {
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
            parse_search_query("tag=env%3D").unwrap().tag,
            Some(("env".into(), Some(String::new())))
        );
        assert!(parse_search_query(&"a".repeat(2049)).is_err());
        let query = parse_search_query("q=hello+world&kind=certificate&tag=env%3Dprod&limit=200&expiring_within_days=365&sort=expiry&status=expired").unwrap();
        assert_eq!(query.q, "hello world");
        assert_eq!(query.kind, Some(AccessKind::Cert));
        assert_eq!(query.tag, Some(("env".into(), Some("prod".into()))));
    }
}
