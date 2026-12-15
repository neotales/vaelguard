//! Scope-isolated named policy persistence over indexed dbapi parameters.
//!
//! Server-only: every operation rejects [`vaelguard_core::StoreFormat::LocalSqlite`]
//! with [`StoreError::Unsupported`].
#![allow(clippy::missing_errors_doc, clippy::missing_panics_doc)]

use crate::params::{
    i64_p, id, map_db_error, opt_id, opt_text, read_id, read_opt_id, read_opt_ts, read_ts,
    read_u64, text, ts_p, u64_p,
};
use neotales_dbapi::{
    Dialect, IsolationLevel, Parameter, Pool, QueryOptions, Row, RowLimit, TxOptions,
};
use std::sync::Arc;
use vaelguard_access::{
    AccessPolicyBindingRecord, AccessPolicyRecord, PolicyDocument, PrincipalKind,
};
use vaelguard_core::{ActorKind, Id, StoreError, StoreFormat, Timestamp, validate_uuid_v7};

/// Extension pool. Never uses the identity pool for split database deployments.
#[derive(Clone)]
pub struct AccessStore {
    pool: Arc<dyn Pool>,
    dialect: Dialect,
    store_format: StoreFormat,
}

fn options(params: &[Parameter]) -> QueryOptions {
    QueryOptions::new().bind_all(params).indexed([])
}

/// Options with an explicit domain-sized row limit for policy-set scans
/// (documents are capped at 16 KiB each; bindings are small rows).
fn policy_options(params: &[Parameter]) -> Result<QueryOptions, StoreError> {
    Ok(options(params).limit(RowLimit::new(1024, 16 * 1024 * 1024).map_err(map_db_error)?))
}

fn binding_options(params: &[Parameter]) -> Result<QueryOptions, StoreError> {
    Ok(options(params).limit(RowLimit::new(4096, 4 * 1024 * 1024).map_err(map_db_error)?))
}

fn snapshot_options(dialect: Dialect) -> TxOptions {
    TxOptions::new()
        .with_isolation((dialect == Dialect::Postgres).then_some(IsolationLevel::RepeatableRead))
}

async fn lock_policy_set(tx: &mut dyn neotales_dbapi::Transaction<'_>) -> Result<(), StoreError> {
    let n = tx
        .execute_async(
            "UPDATE vault_meta SET updated_at = updated_at WHERE singleton = 1",
            QueryOptions::new(),
        )
        .await
        .map_err(map_db_error)?;
    if n != 1 {
        return Err(StoreError::Corrupt);
    }
    Ok(())
}

// Read both independent collections: an inner join would hide dangling bindings
// and unbound live policies, weakening corruption and legacy-fallback checks.
async fn check_admin(
    tx: &mut dyn neotales_dbapi::Transaction<'_>,
    scope_id: Id,
    principal: &vaelguard_access::PrincipalContext,
    after_change: bool,
) -> Result<(), StoreError> {
    if principal.scope_id != scope_id {
        return Err(StoreError::Denied);
    }
    let ps = tx
        .fetch_all_async(
            "SELECT * FROM vault_access_policy WHERE scope_id = ?1",
            policy_options(&[id(scope_id)])?,
        )
        .await
        .map_err(map_db_error)?;
    let bs = tx
        .fetch_all_async(
            "SELECT * FROM vault_access_policy_binding WHERE scope_id = ?1",
            binding_options(&[id(scope_id)])?,
        )
        .await
        .map_err(map_db_error)?;
    let policies = ps.iter().map(policy_row).collect::<Result<Vec<_>, _>>()?;
    let bindings = bs.iter().map(binding_row).collect::<Result<Vec<_>, _>>()?;
    let request = vaelguard_access::AccessRequest {
        targets: vec!["*".into()],
        entry_id: None,
        path: None,
        kind: vaelguard_access::AccessKind::Secret,
        capability: vaelguard_access::AccessCapability::Admin,
        scope_id: Some(scope_id),
        ..Default::default()
    };
    let decision = vaelguard_access::evaluate(
        &policies
            .iter()
            .map(AccessPolicyRecord::evaluation_policy)
            .collect::<Vec<_>>(),
        &bindings
            .iter()
            .map(AccessPolicyBindingRecord::evaluation_binding)
            .collect::<Vec<_>>(),
        principal,
        &request,
        vaelguard_access::EmptyPolicy::DeferToLegacyGrant,
    );
    if decision.defer_legacy || decision.effect == vaelguard_access::Effect::Allow {
        Ok(())
    } else if after_change {
        // Explicit conflict: the proposed policy set would lock out this admin.
        Err(StoreError::PolicyViolation)
    } else {
        Err(StoreError::Denied)
    }
}

fn kind_name(kind: PrincipalKind) -> &'static str {
    match kind {
        PrincipalKind::User => "user",
        PrincipalKind::Group => "group",
        PrincipalKind::ServiceAccount => "service_account",
        PrincipalKind::AgentToken => "agent_token",
    }
}

fn read_kind(raw: &str) -> Result<PrincipalKind, StoreError> {
    match raw {
        "user" => Ok(PrincipalKind::User),
        "group" => Ok(PrincipalKind::Group),
        "service_account" => Ok(PrincipalKind::ServiceAccount),
        "agent_token" => Ok(PrincipalKind::AgentToken),
        _ => Err(StoreError::Corrupt),
    }
}

fn valid_text(text: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&text.len()) && !text.chars().any(char::is_control)
}

fn validate_policy(p: &AccessPolicyRecord) -> Result<(), StoreError> {
    if !validate_uuid_v7(p.id)
        || p.scope_id.is_nil()
        || !valid_text(&p.name, 1, 128)
        || p.description
            .as_ref()
            .is_some_and(|s| !valid_text(s, 0, 512))
        || p.status != "active"
        || p.revoked_at.is_some()
    {
        return Err(StoreError::Invalid);
    }
    PolicyDocument::parse_canonical(p.document.as_bytes()).map_err(|_| StoreError::Invalid)?;
    Ok(())
}

fn validate_binding(b: &AccessPolicyBindingRecord) -> Result<(), StoreError> {
    if !validate_uuid_v7(b.id)
        || b.scope_id.is_nil()
        || b.revoked_at.is_some()
        || !matches!((b.principal_id, b.external_name.as_deref()),
            (Some(id), None) if !id.is_nil())
            && !matches!((b.principal_kind, b.principal_id, b.external_name.as_deref()),
                (PrincipalKind::Group, None, Some(name)) if valid_text(name, 1, 256))
    {
        return Err(StoreError::Invalid);
    }
    Ok(())
}

fn policy_row(r: &Row) -> Result<AccessPolicyRecord, StoreError> {
    let actor: String = r.read("created_by_kind").map_err(map_db_error)?;
    Ok(AccessPolicyRecord {
        id: read_id(r, "id")?,
        scope_id: read_id(r, "scope_id")?,
        name: r.read("name").map_err(map_db_error)?,
        description: r.read("description").map_err(map_db_error)?,
        document: r.read("document").map_err(map_db_error)?,
        priority: r.read("priority").map_err(map_db_error)?,
        status: r.read("status").map_err(map_db_error)?,
        created_by_kind: ActorKind::parse(&actor)?,
        created_by_id: read_opt_id(r, "created_by_id")?,
        created_at: read_ts(r, "created_at")?,
        updated_at: read_ts(r, "updated_at")?,
        revoked_at: read_opt_ts(r, "revoked_at")?,
        row_version: read_u64(r, "row_version")?,
    })
}

fn binding_row(r: &Row) -> Result<AccessPolicyBindingRecord, StoreError> {
    let kind: String = r.read("principal_kind").map_err(map_db_error)?;
    Ok(AccessPolicyBindingRecord {
        id: read_id(r, "id")?,
        scope_id: read_id(r, "scope_id")?,
        policy_id: read_id(r, "policy_id")?,
        principal_kind: read_kind(&kind)?,
        principal_id: read_opt_id(r, "principal_id")?,
        external_name: r.read("external_name").map_err(map_db_error)?,
        created_at: read_ts(r, "created_at")?,
        revoked_at: read_opt_ts(r, "revoked_at")?,
        row_version: read_u64(r, "row_version")?,
    })
}

const INSERT_POLICY: &str = "INSERT INTO vault_access_policy (id, scope_id, vault_id, name, description, document, priority, status, created_by_kind, created_by_id, created_at, updated_at, row_version) VALUES (?1, ?2, NULL, ?3, ?4, ?5, ?6, 'active', ?7, ?8, ?9, ?10, 0)";
const INSERT_BINDING: &str = "INSERT INTO vault_access_policy_binding (id, scope_id, policy_id, principal_kind, principal_id, external_name, created_at, row_version) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0)";

fn binding_params(b: &AccessPolicyBindingRecord) -> Result<Vec<Parameter>, StoreError> {
    Ok(vec![
        id(b.id),
        id(b.scope_id),
        id(b.policy_id),
        text(kind_name(b.principal_kind)),
        opt_id(b.principal_id),
        opt_text(b.external_name.as_deref()),
        ts_p(b.created_at)?,
    ])
}

impl AccessStore {
    /// Construct a handle for the vault database (remote-server topology).
    #[must_use]
    pub fn new(pool: Arc<dyn Pool>, dialect: Dialect) -> Self {
        Self::with_store_format(pool, dialect, StoreFormat::RemoteServer)
    }

    /// Construct a handle for the vault database with an explicit store format.
    /// Operations on [`StoreFormat::LocalSqlite`] fail with [`StoreError::Unsupported`].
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

    /// Active dialect.
    #[must_use]
    pub const fn dialect(&self) -> Dialect {
        self.dialect
    }

    /// Atomically insert a policy and optional caller binding, rechecking administration
    /// authority under the same lock used by every policy/binding mutation.
    #[allow(clippy::too_many_lines)]
    pub async fn create_policy(
        &self,
        p: &AccessPolicyRecord,
        binding: Option<&AccessPolicyBindingRecord>,
        principal: &vaelguard_access::PrincipalContext,
    ) -> Result<(), StoreError> {
        super::ensure_remote_server(self.store_format)?;
        validate_policy(p)?;
        if principal.scope_id != p.scope_id || Some(principal.id) != p.created_by_id {
            return Err(StoreError::Denied);
        }
        if let Some(b) = binding {
            validate_binding(b)?;
            if b.scope_id != p.scope_id || b.policy_id != p.id {
                return Err(StoreError::Invalid);
            }
        }
        let mut session = self.pool.acquire_async().await.map_err(map_db_error)?;
        let mut tx = session
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        // The singleton exists on every provider. Acquire a write lock before counting.
        lock_policy_set(tx.as_mut()).await?;
        check_admin(tx.as_mut(), p.scope_id, principal, false).await?;
        let rows = tx
            .fetch_all_async(
                "SELECT * FROM vault_access_policy WHERE scope_id = ?1 AND revoked_at IS NULL",
                policy_options(&[id(p.scope_id)])?,
            )
            .await
            .map_err(map_db_error)?;
        let request = vaelguard_access::AccessRequest {
            targets: vec!["*".into()],
            entry_id: None,
            path: None,
            kind: vaelguard_access::AccessKind::Secret,
            capability: vaelguard_access::AccessCapability::Admin,
            scope_id: Some(p.scope_id),
            ..Default::default()
        };
        let (policies, bindings) = if rows.is_empty() {
            let b = binding.ok_or(StoreError::Denied)?;
            (vec![p.evaluation_policy()], vec![b.evaluation_binding()])
        } else {
            let binding_rows = tx
                .fetch_all_async(
                    "SELECT * FROM vault_access_policy_binding WHERE scope_id = ?1",
                    binding_options(&[id(p.scope_id)])?,
                )
                .await
                .map_err(map_db_error)?;
            (
                rows.iter()
                    .map(policy_row)
                    .collect::<Result<Vec<_>, _>>()?
                    .iter()
                    .map(AccessPolicyRecord::evaluation_policy)
                    .collect(),
                binding_rows
                    .iter()
                    .map(binding_row)
                    .collect::<Result<Vec<_>, _>>()?
                    .iter()
                    .map(AccessPolicyBindingRecord::evaluation_binding)
                    .collect(),
            )
        };
        if vaelguard_access::evaluate(
            &policies,
            &bindings,
            principal,
            &request,
            vaelguard_access::EmptyPolicy::Deny,
        )
        .effect
            != vaelguard_access::Effect::Allow
        {
            return Err(StoreError::Denied);
        }
        if let Some(b) = binding
            && b.principal_kind == PrincipalKind::AgentToken
        {
            let token = tx.fetch_first_async(
                "SELECT id FROM vault_agent_token WHERE scope_id = ?1 AND id = ?2 AND revoked_at IS NULL",
                options(&[id(b.scope_id), opt_id(b.principal_id)]),
            ).await.map_err(map_db_error)?;
            if token.is_none() {
                return Err(StoreError::Invalid);
            }
        }
        let params = vec![
            id(p.id),
            id(p.scope_id),
            text(&p.name),
            opt_text(p.description.as_deref()),
            text(&p.document),
            i64_p(p.priority),
            text(p.created_by_kind.as_str()),
            opt_id(p.created_by_id),
            ts_p(p.created_at)?,
            ts_p(p.updated_at)?,
        ];
        tx.execute_async(INSERT_POLICY, options(&params))
            .await
            .map_err(map_db_error)?;
        if let Some(b) = binding {
            let params = binding_params(b)?;
            tx.execute_async(INSERT_BINDING, options(&params))
                .await
                .map_err(map_db_error)?;
        }
        check_admin(tx.as_mut(), p.scope_id, principal, true).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    /// Read policies and bindings in one transaction. Revoked rows remain available for CRUD.
    pub async fn list_scope_policies_and_bindings(
        &self,
        scope_id: Id,
    ) -> Result<(Vec<AccessPolicyRecord>, Vec<AccessPolicyBindingRecord>), StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let mut session = self.pool.acquire_async().await.map_err(map_db_error)?;
        let mut tx = session
            .begin_async(snapshot_options(self.dialect))
            .await
            .map_err(map_db_error)?;
        let ps = tx
            .fetch_all_async(
                "SELECT * FROM vault_access_policy WHERE scope_id = ?1 ORDER BY id",
                policy_options(&[id(scope_id)])?,
            )
            .await
            .map_err(map_db_error)?;
        let bs = tx
            .fetch_all_async(
                "SELECT * FROM vault_access_policy_binding WHERE scope_id = ?1 ORDER BY id",
                binding_options(&[id(scope_id)])?,
            )
            .await
            .map_err(map_db_error)?;
        let result = (
            ps.iter().map(policy_row).collect::<Result<_, _>>()?,
            bs.iter().map(binding_row).collect::<Result<_, _>>()?,
        );
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(result)
    }

    /// Read a scope_id-scoped policy.
    pub async fn get_policy(
        &self,
        scope_id: Id,
        policy: Id,
    ) -> Result<AccessPolicyRecord, StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let mut session = self.pool.acquire_async().await.map_err(map_db_error)?;
        let r = session
            .fetch_first_async(
                "SELECT * FROM vault_access_policy WHERE scope_id = ?1 AND id = ?2",
                options(&[id(scope_id), id(policy)]),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        policy_row(&r)
    }

    /// Update only the expected live revision.
    pub async fn update_policy(
        &self,
        p: &AccessPolicyRecord,
        expected: u64,
        principal: &vaelguard_access::PrincipalContext,
    ) -> Result<(), StoreError> {
        super::ensure_remote_server(self.store_format)?;
        validate_policy(p)?;
        let mut session = self.pool.acquire_async().await.map_err(map_db_error)?;
        let mut tx = session
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        lock_policy_set(tx.as_mut()).await?;
        check_admin(tx.as_mut(), p.scope_id, principal, false).await?;
        let params = vec![
            text(&p.name),
            opt_text(p.description.as_deref()),
            text(&p.document),
            i64_p(p.priority),
            ts_p(p.updated_at)?,
            id(p.scope_id),
            id(p.id),
            u64_p(expected)?,
        ];
        let n = tx.execute_async("UPDATE vault_access_policy SET name = ?1, description = ?2, document = ?3, priority = ?4, updated_at = ?5, row_version = row_version + 1 WHERE scope_id = ?6 AND id = ?7 AND row_version = ?8 AND revoked_at IS NULL", options(&params)).await.map_err(map_db_error)?;
        if n != 1 {
            return Err(StoreError::Conflict);
        }
        check_admin(tx.as_mut(), p.scope_id, principal, true).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    /// Soft revoke a policy and all its bindings atomically.
    pub async fn revoke_policy(
        &self,
        scope_id: Id,
        policy: Id,
        expected: u64,
        now: Timestamp,
        principal: &vaelguard_access::PrincipalContext,
    ) -> Result<(), StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let mut session = self.pool.acquire_async().await.map_err(map_db_error)?;
        let mut tx = session
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        lock_policy_set(tx.as_mut()).await?;
        check_admin(tx.as_mut(), scope_id, principal, false).await?;
        let n = tx.execute_async("UPDATE vault_access_policy SET status = 'revoked', revoked_at = ?1, updated_at = ?2, row_version = row_version + 1 WHERE scope_id = ?3 AND id = ?4 AND row_version = ?5 AND revoked_at IS NULL", options(&[ts_p(now)?, ts_p(now)?, id(scope_id), id(policy), u64_p(expected)?])).await.map_err(map_db_error)?;
        if n != 1 {
            return Err(StoreError::Conflict);
        }
        tx.execute_async("UPDATE vault_access_policy_binding SET revoked_at = ?1, row_version = row_version + 1 WHERE scope_id = ?2 AND policy_id = ?3 AND revoked_at IS NULL", options(&[ts_p(now)?, id(scope_id), id(policy)])).await.map_err(map_db_error)?;
        check_admin(tx.as_mut(), scope_id, principal, true).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    /// Bind an existing live policy. Agent token identities must exist in this scope.
    pub async fn create_binding(
        &self,
        b: &AccessPolicyBindingRecord,
        principal: &vaelguard_access::PrincipalContext,
    ) -> Result<(), StoreError> {
        super::ensure_remote_server(self.store_format)?;
        validate_binding(b)?;
        let mut session = self.pool.acquire_async().await.map_err(map_db_error)?;
        let mut tx = session
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        lock_policy_set(tx.as_mut()).await?;
        check_admin(tx.as_mut(), b.scope_id, principal, false).await?;
        let n = tx.execute_async("UPDATE vault_access_policy SET updated_at = updated_at WHERE scope_id = ?1 AND id = ?2 AND revoked_at IS NULL", options(&[id(b.scope_id), id(b.policy_id)])).await.map_err(map_db_error)?;
        if n != 1 {
            return Err(StoreError::NotFound);
        }
        if b.principal_kind == PrincipalKind::AgentToken {
            let token = tx.fetch_first_async("SELECT id FROM vault_agent_token WHERE scope_id = ?1 AND id = ?2 AND revoked_at IS NULL", options(&[id(b.scope_id), opt_id(b.principal_id)])).await.map_err(map_db_error)?;
            if token.is_none() {
                return Err(StoreError::Invalid);
            }
        }
        tx.execute_async(INSERT_BINDING, options(&binding_params(b)?))
            .await
            .map_err(map_db_error)?;
        check_admin(tx.as_mut(), b.scope_id, principal, true).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    /// Soft revoke one binding with optimistic concurrency.
    pub async fn revoke_binding(
        &self,
        scope_id: Id,
        policy: Id,
        binding: Id,
        expected: u64,
        now: Timestamp,
        principal: &vaelguard_access::PrincipalContext,
    ) -> Result<(), StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let mut session = self.pool.acquire_async().await.map_err(map_db_error)?;
        let mut tx = session
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        lock_policy_set(tx.as_mut()).await?;
        check_admin(tx.as_mut(), scope_id, principal, false).await?;
        let n = tx.execute_async("UPDATE vault_access_policy_binding SET revoked_at = ?1, row_version = row_version + 1 WHERE scope_id = ?2 AND policy_id = ?3 AND id = ?4 AND row_version = ?5 AND revoked_at IS NULL", options(&[ts_p(now)?, id(scope_id), id(policy), id(binding), u64_p(expected)?])).await.map_err(map_db_error)?;
        if n != 1 {
            return Err(StoreError::Conflict);
        }
        check_admin(tx.as_mut(), scope_id, principal, true).await?;
        tx.commit_async().await.map_err(map_db_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_pair_read_requires_a_single_repeatable_postgres_snapshot() {
        assert_eq!(
            snapshot_options(Dialect::Postgres).isolation,
            Some(IsolationLevel::RepeatableRead)
        );
        assert_eq!(snapshot_options(Dialect::Sqlite), TxOptions::default());
        // Unsupported isolation/access options must not accidentally be sent to
        // SQLite-family providers; their ordinary read transaction pins a snapshot.
        assert_eq!(snapshot_options(Dialect::LibSql), TxOptions::default());
        assert_eq!(snapshot_options(Dialect::D1), TxOptions::default());
    }
}
