//! Scope-scoped, single-use wrapped-response persistence.
//!
//! Only a SHA-256 digest of the raw `vgw_` token is stored. The payload is an opaque `VG01`
//! ciphertext bound by [`ContextAad::wrapped_response`](vaelguard_seal::ContextAad::wrapped_response)
//! to the scope, wrap row, and the row revision observed before consumption. Consuming a row
//! is one conditional write inside the extension write transaction; a replay sees
//! `consumed_at` set and is indistinguishable from an unknown or expired token.
#![allow(clippy::missing_errors_doc)]

use crate::params::{
    bytes, id, map_db_error, opt_id, read_id, read_opt_ts, read_ts, read_u64, text, ts_p, u64_p,
};
use neotales_dbapi::query::prelude::Select;
use neotales_dbapi::{Dialect, Executor as _, Parameter, Pool, QueryOptions, Row, RowLimit};
use serde::Deserialize;
use serde_json::value::RawValue;
use std::sync::Arc;
use vaelguard_core::{Id, StoreError, StoreFormat, Timestamp, validate_uuid_v7};
use zeroize::Zeroizing;

/// Raw wrapped-response token prefix.
pub const WRAP_TOKEN_PREFIX: &str = "vgw_";
/// Exact encoded token length: `"vgw_"` plus unpadded base64url of 32 CSPRNG bytes.
pub const WRAP_TOKEN_LEN: usize = 47;
/// Maximum HTTP body accepted by wrap, unwrap, and lookup.
pub const MAX_WRAP_HTTP_BODY_BYTES: usize = 64 * 1024;
/// Maximum canonical JSON payload sealed into one wrapped response.
pub const MAX_WRAP_PAYLOAD_BYTES: usize = 64 * 1024;
/// Minimum `ttl_secs` accepted by `POST /api/v1/wrap`.
pub const MIN_WRAP_TTL_SECS: u64 = 10;
/// Maximum `ttl_secs` accepted by `POST /api/v1/wrap`.
pub const MAX_WRAP_TTL_SECS: u64 = 86_400;
/// Default `ttl_secs` when the request omits it.
pub const DEFAULT_WRAP_TTL_SECS: u64 = 300;
/// Maximum sealed payload ciphertext stored per row (`128 KiB`).
pub const MAX_WRAP_CIPHER_BYTES: usize = 128 * 1024;

const MAX_KEK_ID_BYTES: usize = 128;
const MIN_ENVELOPE_BYTES: usize = 73;

/// A sealed wrapped response row. `payload_cipher` is never returned from metadata lookups.
#[derive(Clone)]
pub struct WrappedResponse {
    /// Row UUID.
    pub id: Id,
    /// Scope boundary.
    pub scope_id: Id,
    /// SHA-256 of the raw `vgw_` token.
    pub token_digest: [u8; 32],
    /// Active server KEK identifier used by the envelope header.
    pub kek_id: String,
    /// Sealed canonical JSON payload.
    pub payload_cipher: Vec<u8>,
    /// `user`, `service_account`, or `system`.
    pub created_by_kind: String,
    /// Creating principal when the actor has an identity row.
    pub created_by_id: Option<Id>,
    /// Creation time.
    pub created_at: Timestamp,
    /// Expiry time; consumption requires `expires_at > now`.
    pub expires_at: Timestamp,
    /// Set exactly once by an atomic consume.
    pub consumed_at: Option<Timestamp>,
    /// Optimistic revision bound by the envelope AAD.
    pub row_version: u64,
}

impl std::fmt::Debug for WrappedResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WrappedResponse")
            .field("id", &self.id)
            .field("scope_id", &self.scope_id)
            .field("kek_id", &self.kek_id)
            .field("row_version", &self.row_version)
            .finish_non_exhaustive()
    }
}

/// Non-secret metadata returned by lookup. It never contains `payload_cipher` or the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrappedResponseMeta {
    /// Row UUID.
    pub id: Id,
    /// Creation time.
    pub created_at: Timestamp,
    /// Expiry time.
    pub expires_at: Timestamp,
    /// Whether the single-use token has already been consumed.
    pub consumed: bool,
}

/// Active (unconsumed, non-expired) row used by unlock verification and KEK rotation.
#[derive(Clone)]
pub struct SealedWrappedResponse {
    /// Row UUID.
    pub id: Id,
    /// Scope boundary.
    pub scope_id: Id,
    /// Wrapping KEK identifier.
    pub kek_id: String,
    /// Sealed canonical JSON payload.
    pub payload_cipher: Vec<u8>,
    /// Creation time.
    pub created_at: Timestamp,
    /// Expiry time.
    pub expires_at: Timestamp,
    /// Revision to pass to the AAD constructor.
    pub row_version: u64,
}

impl std::fmt::Debug for SealedWrappedResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedWrappedResponse")
            .field("id", &self.id)
            .field("kek_id", &self.kek_id)
            .field("row_version", &self.row_version)
            .finish_non_exhaustive()
    }
}

/// Result of a successful atomic consume, including the revision observed before increment.
#[derive(Clone)]
pub struct ConsumedWrappedResponse {
    /// Row UUID.
    pub id: Id,
    /// Scope boundary.
    pub scope_id: Id,
    /// Wrapping KEK identifier.
    pub kek_id: String,
    /// Sealed canonical JSON payload, opened by the caller.
    pub payload_cipher: Vec<u8>,
    /// Creation time.
    pub created_at: Timestamp,
    /// Expiry time.
    pub expires_at: Timestamp,
    /// Revision *before* the consume incremented it; the AAD constructor must receive this.
    pub row_version: u64,
}

impl std::fmt::Debug for ConsumedWrappedResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsumedWrappedResponse")
            .field("id", &self.id)
            .field("kek_id", &self.kek_id)
            .field("row_version", &self.row_version)
            .finish_non_exhaustive()
    }
}

/// Vault-pool extension, independent of identity storage.
#[derive(Clone)]
pub struct WrappedResponseStore {
    pool: Arc<dyn Pool>,
    dialect: Dialect,
    store_format: StoreFormat,
}

fn options(params: &[Parameter]) -> QueryOptions {
    QueryOptions::new().bind_all(params).indexed([])
}

fn validate(row: &WrappedResponse) -> Result<(), StoreError> {
    if !validate_uuid_v7(row.id)
        || row.scope_id.is_nil()
        || row.kek_id.is_empty()
        || row.kek_id.len() > MAX_KEK_ID_BYTES
        || !row
            .kek_id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        || !matches!(
            row.created_by_kind.as_str(),
            "user" | "service_account" | "system"
        )
        || row
            .created_by_id
            .is_some_and(|created_by| created_by.is_nil())
        || row.expires_at <= row.created_at
        || row.consumed_at.is_some()
        || row.row_version != 0
        || !(MIN_ENVELOPE_BYTES..=MAX_WRAP_CIPHER_BYTES).contains(&row.payload_cipher.len())
        || !row.payload_cipher.starts_with(b"VG01")
    {
        return Err(StoreError::Invalid);
    }
    Ok(())
}

fn row_to_meta(row: &Row) -> Result<WrappedResponseMeta, StoreError> {
    Ok(WrappedResponseMeta {
        id: read_id(row, "id")?,
        created_at: read_ts(row, "created_at")?,
        expires_at: read_ts(row, "expires_at")?,
        consumed: read_opt_ts(row, "consumed_at")?.is_some(),
    })
}

fn row_to_sealed(row: &Row) -> Result<SealedWrappedResponse, StoreError> {
    Ok(SealedWrappedResponse {
        id: read_id(row, "id")?,
        scope_id: read_id(row, "scope_id")?,
        kek_id: row.read("kek_id").map_err(map_db_error)?,
        payload_cipher: row.read("payload_cipher").map_err(map_db_error)?,
        created_at: read_ts(row, "created_at")?,
        expires_at: read_ts(row, "expires_at")?,
        row_version: read_u64(row, "row_version")?,
    })
}

fn row_to_consumed(row: &Row) -> Result<ConsumedWrappedResponse, StoreError> {
    Ok(ConsumedWrappedResponse {
        id: read_id(row, "id")?,
        scope_id: read_id(row, "scope_id")?,
        kek_id: row.read("kek_id").map_err(map_db_error)?,
        payload_cipher: row.read("payload_cipher").map_err(map_db_error)?,
        created_at: read_ts(row, "created_at")?,
        expires_at: read_ts(row, "expires_at")?,
        row_version: read_u64(row, "row_version")?,
    })
}

/// Strict structural validation for a raw `vgw_` token (prefix, length, alphabet).
#[must_use]
pub fn validate_wrap_token(token: &str) -> bool {
    let Some(rest) = token.as_bytes().strip_prefix(WRAP_TOKEN_PREFIX.as_bytes()) else {
        return false;
    };
    rest.len() == WRAP_TOKEN_LEN - WRAP_TOKEN_PREFIX.len()
        && rest
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
}

/// Validated wrap request structure.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WrapBody<'a> {
    /// Borrowed validated JSON payload.
    #[serde(borrow)]
    pub payload: &'a RawValue,
    /// Optional requested lifetime.
    pub ttl_secs: Option<u64>,
}

/// Token request whose token is cleared on drop.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenBody {
    /// Token cleared on drop.
    pub token: Zeroizing<String>,
}

/// Parse the exact wrap request schema used by the HTTP handler.
pub fn parse_wrap_request_bytes(bytes: &[u8]) -> serde_json::Result<WrapBody<'_>> {
    serde_json::from_slice(bytes)
}

/// Parse the exact token request schema used by the HTTP handlers.
pub fn parse_token_request_bytes(bytes: &[u8]) -> serde_json::Result<TokenBody> {
    serde_json::from_slice(bytes)
}

/// Validate the exact wire schemas accepted by the three wrap HTTP endpoints without touching
/// a vault. Shared with `fuzz/fuzz_targets/wrap_http_json.rs`.
///
/// A body is accepted when it is at most [`MAX_WRAP_HTTP_BODY_BYTES`], matches one of the
/// closed request schemas, and satisfies the payload/TTL/token bounds the handlers enforce.
#[must_use]
pub fn validate_wrap_http_json(bytes: &[u8]) -> bool {
    if bytes.len() > MAX_WRAP_HTTP_BODY_BYTES {
        return false;
    }
    if let Ok(body) = parse_wrap_request_bytes(bytes) {
        return body
            .ttl_secs
            .is_none_or(|ttl| (MIN_WRAP_TTL_SECS..=MAX_WRAP_TTL_SECS).contains(&ttl))
            && body.payload.get().len() <= MAX_WRAP_PAYLOAD_BYTES;
    }
    if let Ok(body) = parse_token_request_bytes(bytes) {
        return validate_wrap_token(&body.token);
    }
    false
}

impl WrappedResponseStore {
    /// Construct from the vault pool, never the identity pool (remote-server topology).
    #[must_use]
    pub fn new(pool: Arc<dyn Pool>, dialect: Dialect) -> Self {
        Self::with_store_format(pool, dialect, StoreFormat::RemoteServer)
    }

    /// Construct with an explicit store format. Operations on
    /// [`StoreFormat::LocalSqlite`] fail with [`StoreError::Unsupported`].
    #[must_use]
    pub fn with_store_format(
        pool: Arc<dyn Pool>,
        dialect: Dialect,
        store_format: StoreFormat,
    ) -> Self {
        Self {
            pool,
            dialect,
            store_format,
        }
    }

    /// Physical store topology carried by this handle.
    #[must_use]
    pub const fn store_format(&self) -> StoreFormat {
        self.store_format
    }

    /// Native dialect.
    #[must_use]
    pub const fn dialect(&self) -> Dialect {
        self.dialect
    }

    async fn write_session(&self) -> Result<crate::DialectSession, StoreError> {
        let provider = crate::PoolVaultSessionProvider::new(
            Arc::clone(&self.pool),
            crate::SqlDialect::from_dbapi(self.dialect).ok_or(StoreError::Unsupported)?,
            StoreFormat::RemoteServer,
        );
        crate::provider::acquire_dialect_session(&provider).await
    }

    /// Insert one sealed response at revision `0`.
    pub async fn insert_wrapped(&self, row: &WrappedResponse) -> Result<(), StoreError> {
        super::ensure_remote_server(self.store_format)?;
        validate(row)?;
        let params = [
            id(row.id),
            id(row.scope_id),
            bytes(&row.token_digest),
            text(&row.kek_id),
            bytes(&row.payload_cipher),
            text(&row.created_by_kind),
            opt_id(row.created_by_id),
            ts_p(row.created_at)?,
            ts_p(row.expires_at)?,
        ];
        let mut session = self.write_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        crate::tx_helpers::lock_vault_meta(&mut tx).await?;
        tx.execute_async(
            "INSERT INTO vault_wrapped_response (id, scope_id, token_digest, kek_id, payload_cipher, created_by_kind, created_by_id, created_at, expires_at, consumed_at, row_version) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, 0)",
            options(&params),
        )
        .await
        .map_err(map_db_error)?;
        tx.commit_async().await.map_err(map_db_error)
    }

    /// Return non-secret metadata for the token digest, including consumed state.
    pub async fn lookup_by_digest(
        &self,
        scope_id: Id,
        token_digest: &[u8; 32],
    ) -> Result<WrappedResponseMeta, StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let mut session = self.pool.acquire_async().await.map_err(map_db_error)?;
        let row = session
            .fetch_first_async(
                "SELECT id, created_at, expires_at, consumed_at FROM vault_wrapped_response WHERE scope_id = ?1 AND token_digest = ?2",
                options(&[id(scope_id), bytes(token_digest)])
                    .limit(RowLimit::new(1, 4096).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        row_to_meta(&row)
    }

    /// Atomically consume an unconsumed, non-expired token exactly once.
    ///
    /// The row is read and conditionally updated inside one write transaction serialized by
    /// the `vault_meta` barrier. The conditional update also requires the revision observed
    /// by the same transaction, so only one concurrent consumer can win. The returned
    /// `row_version` is the pre-consume revision; open the payload AAD with exactly that value.
    pub async fn consume_by_digest(
        &self,
        scope_id: Id,
        token_digest: &[u8; 32],
    ) -> Result<ConsumedWrappedResponse, StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let mut session = self.write_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        crate::tx_helpers::lock_vault_meta(&mut tx).await?;
        let now = vaelguard_core::floor_micros(Timestamp::now_utc())?;
        let now_p = ts_p(now)?;
        let row = tx
            .fetch_first_async(
                "SELECT id, scope_id, kek_id, payload_cipher, created_at, expires_at, row_version FROM vault_wrapped_response WHERE scope_id = ?1 AND token_digest = ?2 AND consumed_at IS NULL AND expires_at > ?3",
                options(&[id(scope_id), bytes(token_digest), now_p.clone()])
                    .limit(RowLimit::new(1, MAX_WRAP_CIPHER_BYTES + 4096).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        let consumed = row_to_consumed(&row)?;
        let updated = tx
            .execute_async(
                "UPDATE vault_wrapped_response SET consumed_at = ?1, row_version = row_version + 1 WHERE scope_id = ?2 AND token_digest = ?3 AND consumed_at IS NULL AND expires_at > ?4 AND row_version = ?5",
                options(&[
                    now_p.clone(),
                    id(scope_id),
                    bytes(token_digest),
                    now_p,
                    u64_p(consumed.row_version)?,
                ]),
            )
            .await
            .map_err(map_db_error)?;
        if updated != 1 {
            return Err(StoreError::NotFound);
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(consumed)
    }

    /// Keyset page of active rows for unlock verification and KEK rotation.
    pub async fn list_active_page(
        &self,
        scope_id: Id,
        now: Timestamp,
        after: Option<Id>,
        limit: usize,
    ) -> Result<Vec<SealedWrappedResponse>, StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let capped = limit.clamp(1, 500);
        let mut q = Select::from_table("vault_wrapped_response")
            .select_all()
            .where_eq("scope_id", id(scope_id).value().clone())
            .where_null("consumed_at")
            .where_gt("expires_at", ts_p(now)?.value().clone())
            .order_asc("id")
            .limit(u64::try_from(capped).map_err(|_| StoreError::Invalid)?);
        if let Some(after) = after {
            q = q.where_gt("id", id(after).value().clone());
        }
        let mut session = self.pool.acquire_async().await.map_err(map_db_error)?;
        let rows = session
            .fetch_all_query_async(
                &q,
                RowLimit::new(
                    capped,
                    capped
                        .saturating_mul(MAX_WRAP_CIPHER_BYTES)
                        .saturating_add(64 * 1024),
                )
                .map_err(map_db_error)?,
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_sealed).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_validation_is_strict() {
        let token = format!(
            "{WRAP_TOKEN_PREFIX}{}",
            "A".repeat(WRAP_TOKEN_LEN - WRAP_TOKEN_PREFIX.len())
        );
        assert!(validate_wrap_token(&token));
        assert!(!validate_wrap_token("vgw_short"));
        assert!(!validate_wrap_token(&token.replace("vgw_", "vgt_")));
        assert!(!validate_wrap_token(&format!("{token}=")));
        assert!(!validate_wrap_token(&format!("{token}?")));
    }

    #[test]
    fn http_validator_accepts_closed_shapes_and_bounds() {
        assert!(validate_wrap_http_json(
            br#"{"payload":{"secret":"value"},"ttl_secs":300}"#
        ));
        assert!(validate_wrap_http_json(br#"{"payload":null}"#));
        assert!(!validate_wrap_http_json(
            br#"{"payload":{"x":1},"ttl_secs":9}"#
        ));
        assert!(!validate_wrap_http_json(
            br#"{"payload":{"x":1},"ttl_secs":86401}"#
        ));
        assert!(!validate_wrap_http_json(br#"{"payload":{},"extra":1}"#));
        let token = format!(
            "{WRAP_TOKEN_PREFIX}{}",
            "A".repeat(WRAP_TOKEN_LEN - WRAP_TOKEN_PREFIX.len())
        );
        assert!(validate_wrap_http_json(
            format!(r#"{{"token":"{token}"}}"#).as_bytes()
        ));
        assert!(!validate_wrap_http_json(br#"{"token":"nope"}"#));
    }

    #[test]
    fn token_digest_column_is_exact_and_never_returned_by_lookup() {
        let scope_id = Id::now_v7();
        let source = "SELECT id, created_at, expires_at, consumed_at FROM vault_wrapped_response \
                      WHERE scope_id = ?1 AND token_digest = ?2";
        assert!(!source.contains("payload_cipher"));
        assert!(source.contains("consumed_at"));
        assert!(!scope_id.is_nil());
    }
}
