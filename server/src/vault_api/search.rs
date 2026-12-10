//! Permission-filtered metadata search. No envelopes or provider values are read.
#![allow(clippy::result_large_err)]

use crate::{
    search_query::{SearchQuery, parse_search_query},
    vault_api::{
        authz,
        common::{
            fail, fmt_ts, is_vault_owner, make_audit_input, map_store_error, now_micros,
            require_scope,
        },
        remote_items,
    },
    vault_auth::CallerContext,
    vault_state::VaultServerState,
};
use axum::{
    Json, Router,
    extract::{Extension, RawQuery, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use neotales_dbapi::{Dialect, IsolationLevel, Parameter, QueryOptions, Row, TxOptions};
use time::Duration;
use vaelguard_access::{
    AccessCapability, AccessKind, Effect, EmptyPolicy, SearchHitDto, SearchResponseDto,
    SearchTagDto,
};
use vaelguard_core::{
    AuditOutcome, EncryptionMode, EvalGrantRequest, Id, StoreError, Timestamp, Vault,
    VaultCapability, VaultSecretKind,
};
use vaelguard_remote::{RemoteKind, validate_path};
use vaelguard_store::params::{
    i64_p, id, map_db_error, read_bool, read_id, read_opt_id, read_opt_ts, read_ts,
};

pub(in crate::vault_api) fn router() -> Router<VaultServerState> {
    Router::new().route("/search", get(search))
}

fn options(params: &[Parameter]) -> QueryOptions {
    QueryOptions::new().bind_all(params).indexed([])
}

fn db(err: neotales_dbapi::DbError) -> Response {
    map_store_error(map_db_error(err))
}

fn segment(kind: AccessKind) -> &'static str {
    match kind {
        AccessKind::Cert => "certificates",
        AccessKind::Key => "keys",
        AccessKind::Login => "logins",
        AccessKind::Note => "notes",
        AccessKind::Passkey => "passkeys",
        _ => "secrets",
    }
}

fn access_kind(kind: VaultSecretKind) -> AccessKind {
    match kind {
        VaultSecretKind::Secret => AccessKind::Secret,
        VaultSecretKind::Certificate => AccessKind::Cert,
        VaultSecretKind::Key => AccessKind::Key,
        VaultSecretKind::Login => AccessKind::Login,
        VaultSecretKind::Note => AccessKind::Note,
        VaultSecretKind::Passkey => AccessKind::Passkey,
    }
}

fn matches_kind(query: &SearchQuery, kind: AccessKind) -> bool {
    query.kind.is_none_or(|k| k == AccessKind::Any || k == kind)
}

struct Hit {
    dto: SearchHitDto,
    updated: Option<Timestamp>,
    expiry: Option<Timestamp>,
}

// Keep memory bounded while scanning every native candidate. Truncation is only
// of already-authorized, fully matched hits, using the final total ordering.
fn retain_top_hits(hits: &mut Vec<Hit>, query: &SearchQuery) {
    hits.sort_by(|a, b| {
        let order = match query.sort.as_str() {
            "updated" => b.updated.cmp(&a.updated),
            "expiry" => a
                .expiry
                .is_none()
                .cmp(&b.expiry.is_none())
                .then(a.expiry.cmp(&b.expiry)),
            "kind" => segment(a.dto.kind).cmp(segment(b.dto.kind)),
            _ => a.dto.path.cmp(&b.dto.path),
        };
        order
            .then(a.dto.path.cmp(&b.dto.path))
            .then(a.dto.source.cmp(&b.dto.source))
            .then(a.dto.source_name.cmp(&b.dto.source_name))
            .then(a.dto.id.cmp(&b.dto.id))
    });
    hits.truncate(query.limit);
}

// Explicit projection only; never SELECT * or join the version/cipher tables.
const NATIVE_SQL: &str = "SELECT s.id, s.folder_id, s.path, s.title, s.item_kind, s.expires_at, s.deleted_at, s.disabled, s.updated_at, c.subject, c.issuer, c.serial, c.fingerprint AS cert_fingerprint, c.not_after, k.algorithm, k.fingerprint AS key_fingerprint, k.comment, k.revoked_at FROM vault_secrets s INNER JOIN vault v ON v.tenant_id = s.tenant_id AND v.id = s.vault_id LEFT JOIN vault_cert_meta c ON c.tenant_id = s.tenant_id AND c.vault_id = s.vault_id AND c.item_id = s.id LEFT JOIN vault_key_meta k ON k.tenant_id = s.tenant_id AND k.vault_id = s.vault_id AND k.item_id = s.id WHERE s.tenant_id = ?1 AND s.vault_id = ?2 AND v.deleted_at IS NULL ORDER BY s.id LIMIT 200 OFFSET ?3";

fn opt_text(row: &Row, col: &str) -> Result<Option<String>, Response> {
    row.read(col).map_err(db)
}

fn match_field(matched: &mut Vec<String>, field: &str, value: Option<&str>, needle: &str) {
    if !needle.is_empty()
        && value.is_some_and(|s| s.to_lowercase().contains(needle))
        && !matched.iter().any(|s| s == field)
    {
        matched.push(field.into());
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn native_hits(
    state: &VaultServerState,
    caller: &CallerContext,
    snapshot: &authz::PolicySnapshot,
    query: &SearchQuery,
    vault: &Vault,
    now: Timestamp,
    hits: &mut Vec<Hit>,
) -> Result<(), Response> {
    if query.backend.is_some()
        || query
            .vault
            .as_ref()
            .is_some_and(|v| v != vault.slug.as_str() && v != &vault.id.to_string())
    {
        return Ok(());
    }
    let needle = query.q.to_lowercase();
    // Metadata, tags and inherited legacy ACLs share one database snapshot.
    // No nested pool acquisitions while this read transaction is held.
    let mut session = state.ext.pool.acquire_async().await.map_err(db)?;
    let transaction = session
        .begin_async(TxOptions {
            isolation: (state.ext.dialect == Dialect::Postgres)
                .then_some(IsolationLevel::RepeatableRead),
            read_only: None,
        })
        .await
        .map_err(db)?;
    let dialect = vaelguard_store::SqlDialect::from_dbapi(state.ext.dialect)
        .ok_or_else(|| map_store_error(StoreError::Unsupported))?;
    let mut tx = vaelguard_store::DialectTx::from_transaction(dialect, transaction);
    // Batch through candidates rather than letting denied rows occupy page slots.
    let mut offset = 0i64;
    loop {
        let rows = tx
            .fetch_all_async(
                NATIVE_SQL,
                options(&[id(caller.tenant_id), id(vault.id), i64_p(offset)]),
            )
            .await
            .map_err(db)?;
        if rows.is_empty() {
            break;
        }
        offset += i64::try_from(rows.len()).map_err(|_| map_store_error(StoreError::Store))?;
        for row in rows {
            let entry_id = read_id(&row, "id").map_err(map_store_error)?;
            let folder_id = read_opt_id(&row, "folder_id").map_err(map_store_error)?;
            let path: String = row.read("path").map_err(db)?;
            let raw_kind: String = row.read("item_kind").map_err(db)?;
            let kind = VaultSecretKind::parse(&raw_kind).map_err(map_store_error)?;
            let kind_dto = access_kind(kind);
            if !matches_kind(query, kind_dto) {
                continue;
            }
            if let Some(folder) = &query.folder {
                if let Ok(fid) = Id::parse_str(folder) {
                    if folder_id != Some(fid) {
                        continue;
                    }
                } else if path != *folder && !path.starts_with(&format!("{folder}/")) {
                    continue;
                }
            }
            let secret_expiry = read_opt_ts(&row, "expires_at").map_err(map_store_error)?;
            let cert_expiry = read_opt_ts(&row, "not_after").map_err(map_store_error)?;
            let expiry = match kind {
                VaultSecretKind::Certificate => cert_expiry.or(secret_expiry),
                VaultSecretKind::Secret => secret_expiry,
                _ => None,
            };
            let status = if read_opt_ts(&row, "deleted_at")
                .map_err(map_store_error)?
                .is_some()
            {
                "trashed"
            } else if read_opt_ts(&row, "revoked_at")
                .map_err(map_store_error)?
                .is_some()
            {
                "revoked"
            } else if read_bool(&row, "disabled").map_err(map_store_error)? {
                "disabled"
            } else if expiry.is_some_and(|t| t <= now) {
                "expired"
            } else {
                "live"
            };
            if query.status.as_ref().is_some_and(|s| s != status) {
                continue;
            }
            if let Some(days) = query.expiring_within_days
                && !expiry.is_some_and(|t| t > now && t <= now + Duration::days(i64::from(days)))
            {
                continue;
            }
            let decision = snapshot.evaluate(
                &authz::native_request(
                    vault,
                    Some((entry_id, &path, kind)),
                    AccessCapability::Read,
                ),
                EmptyPolicy::DeferToLegacyGrant,
            );
            if !decision.defer_legacy && decision.effect != Effect::Allow {
                continue;
            }
            let (allowed, denied) = vaelguard_store::tx_helpers::eval_grants_with_denies_in_tx(
                &mut tx,
                &EvalGrantRequest {
                    tenant_id: caller.tenant_id,
                    vault_id: vault.id,
                    folder_id,
                    secret_id: Some(entry_id),
                    principal_kind: caller.principal_kind,
                    principal_id: caller.user_id,
                    group_ids: caller.group_ids.clone(),
                    now,
                },
            )
            .await
            .map_err(map_store_error)?;
            if denied.contains(&VaultCapability::ReadMeta)
                || (decision.defer_legacy
                    && !caller.is_admin
                    && !is_vault_owner(vault, caller)
                    && !allowed.contains(&VaultCapability::ReadMeta))
            {
                continue;
            }
            let title = if vault.encryption_mode == EncryptionMode::ClientE2eeDouble {
                None
            } else {
                opt_text(&row, "title")?
            };
            let tags = {
                tx.fetch_all_async(
                    "SELECT tag_key, tag_value, has_value FROM vault_secret_tags WHERE tenant_id = ?1 AND vault_id = ?2 AND item_id = ?3 ORDER BY tag_key, tag_value",
                    options(&[id(caller.tenant_id), id(vault.id), id(entry_id)]),
                ).await.map_err(db)?
            }.iter().map(|r| Ok(SearchTagDto {
                key: r.read("tag_key").map_err(db)?,
                value: if read_bool(r, "has_value").map_err(map_store_error)? { Some(r.read("tag_value").map_err(db)?) } else { None },
            })).collect::<Result<Vec<_>, Response>>()?;
            if let Some((key, value)) = &query.tag
                && !tags.iter().any(|t| {
                    &t.key == key && value.as_ref().is_none_or(|v| t.value.as_ref() == Some(v))
                })
            {
                continue;
            }
            let mut matched = Vec::new();
            match_field(&mut matched, "path", Some(&path), &needle);
            match_field(&mut matched, "title", title.as_deref(), &needle);
            for tag in &tags {
                match_field(&mut matched, "tag", Some(&tag.key), &needle);
                match_field(&mut matched, "tag", tag.value.as_deref(), &needle);
            }
            for (column, field) in [
                ("subject", "subject"),
                ("issuer", "issuer"),
                ("serial", "subject"),
                ("cert_fingerprint", "fingerprint"),
                ("key_fingerprint", "fingerprint"),
                ("algorithm", "algorithm"),
                ("comment", "title"),
            ] {
                match_field(
                    &mut matched,
                    field,
                    opt_text(&row, column)?.as_deref(),
                    &needle,
                );
            }
            if !needle.is_empty() && matched.is_empty() {
                continue;
            }
            hits.push(Hit {
                updated: Some(read_ts(&row, "updated_at").map_err(map_store_error)?),
                expiry,
                dto: SearchHitDto {
                    source: "vault".into(),
                    source_id: Some(vault.id.to_string()),
                    source_name: vault.slug.as_str().into(),
                    kind: kind_dto,
                    id: entry_id.to_string(),
                    uri: format!(
                        "vg://{}/{}/{}",
                        vault.slug.as_str(),
                        segment(kind_dto),
                        path
                    ),
                    path,
                    title,
                    tags,
                    expires_at: expiry.map(fmt_ts).transpose()?,
                    status: status.into(),
                    matched,
                },
            });
        }
        retain_top_hits(hits, query);
    }
    tx.commit_async().await.map_err(db)?;
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn remote_hits(
    state: &VaultServerState,
    caller: &CallerContext,
    snapshot: &authz::PolicySnapshot,
    query: &SearchQuery,
    hits: &mut Vec<Hit>,
) -> Result<bool, Response> {
    if query.vault.is_some()
        || query.tag.is_some()
        || query.expiring_within_days.is_some()
        || query.status.as_deref().is_some_and(|s| s != "live")
        || query
            .folder
            .as_deref()
            .is_some_and(|s| Id::parse_str(s).is_ok())
    {
        return Ok(false);
    }
    let mut incomplete = false;
    let prefix = query.folder.as_deref().unwrap_or("");
    let needle = query.q.to_lowercase();
    for backend in state.ext.remotes.summaries() {
        if query.backend.as_ref().is_some_and(|b| b != &backend.name) {
            continue;
        }
        // KDBX listing imports/decrypts the complete document, so it is not a
        // metadata-only operation. Only verified names-only drivers are eligible.
        if !matches!(
            backend.kind.as_str(),
            "memory" | "vault" | "aws" | "azure" | "gcp" | "infisical"
        ) {
            continue;
        }
        for (remote_kind, kind) in [
            (RemoteKind::Secret, AccessKind::Secret),
            (RemoteKind::Cert, AccessKind::Cert),
            (RemoteKind::Key, AccessKind::Key),
        ] {
            // Pinned network adapters only implement names-only secret listing.
            // Their default certificate/key methods return Unsupported.
            if backend.kind != "memory" && remote_kind != RemoteKind::Secret {
                continue;
            }
            if !matches_kind(query, kind) {
                continue;
            }
            // This gate calls require_access(Read, Deny) for an allowed policy
            // witness, including entry-only policies, BEFORE invoking a driver.
            if let Err(response) = remote_items::list_gate_with_snapshot(
                state,
                caller,
                snapshot,
                &backend.name,
                remote_kind,
                prefix,
            )
            .await
            {
                if response.status() == StatusCode::FORBIDDEN {
                    continue;
                }
                return Err(response);
            }
            let driver = remote_items::store(state, caller, &backend.name).await?;
            incomplete = true;
            let rows = driver
                .list_items(remote_kind, prefix, 500)
                .await
                .map_err(remote_items::remote_error)?;
            for item in rows {
                if item.kind != remote_kind
                    || validate_path(&item.path).is_err()
                    || !item.path.starts_with(prefix)
                    || !item.path.to_lowercase().contains(&needle)
                {
                    continue;
                }
                let mut req = remote_items::request(
                    &backend.name,
                    remote_kind,
                    Some(&item.path),
                    AccessCapability::Read,
                );
                req.entry_id = Some(item.id.clone());
                if snapshot.evaluate(&req, EmptyPolicy::Deny).effect != Effect::Allow {
                    continue;
                }
                hits.push(Hit {
                    updated: None,
                    expiry: None,
                    dto: SearchHitDto {
                        source: "backend".into(),
                        source_id: None,
                        source_name: backend.name.clone(),
                        kind,
                        id: item.id,
                        uri: format!("vg://{}/{}/{}", backend.name, segment(kind), item.path),
                        path: item.path,
                        title: None,
                        tags: vec![],
                        expires_at: None,
                        status: "live".into(),
                        matched: if needle.is_empty() {
                            vec![]
                        } else {
                            vec!["path".into()]
                        },
                    },
                });
            }
            retain_top_hits(hits, query);
        }
    }
    Ok(incomplete)
}

async fn search(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    RawQuery(raw): RawQuery,
) -> Result<Response, Response> {
    require_scope(&caller, "vault:read")?;
    let query = parse_search_query(raw.as_deref().unwrap_or(""))
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_query"))?;
    let now = now_micros()?;
    // Audit schema: detail_code holds the complete SHA-256 hex; subject_kind
    // contains q_len and category bits in this order (no filter values):
    // q, kind, vault, backend, folder, tag, status, expiry, sort, limit.
    let flags = [
        !query.q.is_empty(),
        query.kind.is_some(),
        query.vault.is_some(),
        query.backend.is_some(),
        query.folder.is_some(),
        query.tag.is_some(),
        query.status.is_some(),
        query.expiring_within_days.is_some(),
        query.sort != "path",
        query.limit != 50,
    ];
    let mask = flags
        .iter()
        .enumerate()
        .fold(0u16, |mask, (bit, set)| mask | (u16::from(*set) << bit));
    let subject = format!("search;q_len={};filters={mask:03x}", query.q.len());
    let digest = crate::vault_api::items::sha256_hex_lower(query.q.as_bytes());
    state
        .vault_store
        .append_audit(make_audit_input(
            &caller,
            None,
            "search.query",
            Some(&subject),
            None,
            AuditOutcome::Ok,
            Some(&digest),
            now,
        ))
        .await
        .map_err(map_store_error)?;
    let snapshot = authz::load_snapshot(&state, &caller).await?;
    let mut hits = Vec::new();
    for vault in state
        .vault_store
        .list_vaults(caller.tenant_id)
        .await
        .map_err(map_store_error)?
    {
        native_hits(&state, &caller, &snapshot, &query, &vault, now, &mut hits).await?;
    }
    let incomplete = remote_hits(&state, &caller, &snapshot, &query, &mut hits).await?;
    retain_top_hits(&mut hits, &query);
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(SearchResponseDto {
            hits: hits.into_iter().map(|h| h.dto).collect(),
            incomplete,
        }),
    )
        .into_response())
}
