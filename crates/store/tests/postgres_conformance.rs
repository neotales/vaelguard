//! Integration and conformance suite for `vaelguard-store` with PostgreSQL.
//!
//! Run against a live PostgreSQL 17 instance by setting
//! `VAELGUARD_TEST_POSTGRES_URL`, e.g.:
//! `VAELGUARD_TEST_POSTGRES_URL=postgres://postgres:pw@127.0.0.1:15432/vaelguard_test?sslmode=disable cargo test -p vaelguard-store --features postgres --test postgres_conformance -- --ignored`
//! A loopback URL without `sslmode` gets `?sslmode=disable` appended so the
//! ephemeral test container (plaintext loopback) is reachable.

#[path = "../../conformance.rs"]
mod shared;

use std::sync::Arc;

use neotales_dbapi::{Dialect, Pool as _, QueryOptions};
use vaelguard_core::{ActorKind, AuditOutcome, Id, StoreFormat, VaultAuditInput, VaultStore};
use vaelguard_store::postgres::{
    OpenOptions, PostgresVaultStore, connect_postgres_url, open_url, open_with_pool,
};

#[async_trait::async_trait]
impl shared::ResealKekStore for PostgresVaultStore {
    async fn reseal_batch(
        &self,
        scope_id: Id,
        vault_id: Id,
        old_key_id: Id,
        replacements: &[vaelguard_store::DekEpochReseal],
        now: vaelguard_core::Timestamp,
        audit: Option<vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, vaelguard_core::StoreError> {
        self.apply_dek_epoch_reseal_batch(scope_id, vault_id, old_key_id, replacements, now, audit)
            .await
    }

    async fn kek_rewrap_all(
        &self,
        scope_id: Id,
        kek_id: &str,
        plan: &vaelguard_store::ext::kek::KekRewrap,
        wrapped: &[vaelguard_store::ext::kek::WrappedResponseRewrap],
        now: vaelguard_core::Timestamp,
        audit: vaelguard_core::VaultAuditInput,
    ) -> Result<u64, vaelguard_store::ext::kek::KekRewrapError> {
        self.rewrap_all_server_kek_with_wrapped(scope_id, kek_id, plan, wrapped, now, audit)
            .await
    }

    async fn kek_barrier(&self) -> Result<(), vaelguard_core::StoreError> {
        self.kek_recovery_barrier().await
    }
}
use vaelx_auth_core::{AuthStore, User};
use vaelx_auth_store_postgres::{PostgresStore as AuthPostgresStore, migrate as migrate_auth};

fn test_postgres_url() -> Option<String> {
    let raw = std::env::var("VAELGUARD_TEST_POSTGRES_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())?;
    let trimmed = raw.trim();
    let loopback = trimmed.contains("@127.0.0.1") || trimmed.contains("@localhost");
    if loopback && !trimmed.contains("sslmode=") {
        let sep = if trimmed.contains('?') { '&' } else { '?' };
        Some(format!("{trimmed}{sep}sslmode=disable"))
    } else {
        Some(trimmed.to_owned())
    }
}

async fn reset_public_schema(url: &str) {
    let pool = connect_postgres_url(url, &OpenOptions::default()).expect("connect postgres");
    let mut session = pool.acquire_async().await.expect("acquire session");
    session
        .execute_trusted_script_async(
            "DROP SCHEMA public CASCADE; CREATE SCHEMA public;",
            QueryOptions::new(),
        )
        .await
        .expect("reset public schema");
}

#[tokio::test]
#[ignore = "requires live PostgreSQL 17 via VAELGUARD_TEST_POSTGRES_URL"]
async fn postgres_conformance_and_concurrent_audit() {
    let Some(url) = test_postgres_url() else {
        return;
    };

    // 1. Separate-DB conformance suite on a clean public schema.
    reset_public_schema(&url).await;
    let store = open_url(&url, OpenOptions::default())
        .await
        .expect("open postgres vault store");
    assert_eq!(store.store_format(), StoreFormat::RemoteServer);
    let pool: Arc<dyn neotales_dbapi::Pool> = Arc::new(store.pool().clone());
    shared::run_remote_conformance(Arc::new(store), pool, Dialect::Postgres).await;

    // 2. Concurrent audit append serialization (advisory-lock chain).
    let store2 = open_url(&url, OpenOptions::default())
        .await
        .expect("reopen postgres vault store");
    let shared_store = Arc::new(store2);
    let concurrent_scope = shared_store
        .list_scopes()
        .await
        .expect("list scopes for concurrent audit")[0]
        .id;
    let mut handles = Vec::new();
    for i in 0..16u32 {
        let s = Arc::clone(&shared_store);
        handles.push(tokio::spawn(async move {
            let now = shared::wall_now();
            s.append_audit(VaultAuditInput {
                id: Id::now_v7(),
                scope_id: Some(concurrent_scope),
                vault_id: None,
                actor_kind: ActorKind::System,
                actor_id: None,
                token_id: None,
                action: format!("pg.concurrent.{i}"),
                subject_kind: None,
                subject_id: None,
                outcome: AuditOutcome::Ok,
                ip: None,
                user_agent: None,
                detail_code: None,
                created_at: now,
            })
            .await
            .expect("concurrent audit append must succeed without chain_seq race")
        }));
    }
    let mut seqs = Vec::new();
    for h in handles {
        seqs.push(h.await.expect("join").chain_seq);
    }
    seqs.sort_unstable();
    // Chain already has entries from conformance; assert strictly increasing uniques.
    assert!(
        seqs.windows(2).all(|w| w[0] < w[1]),
        "concurrent chain_seq values must be unique and increasing: {seqs:?}"
    );

    // 3. Co-located auth phase, sequentially (shared public schema).
    postgres_colocated_auth_zero_fk(&url).await;
}

/// Phase 2 (same test fn, sequential): co-located `auth_*` + `vault_*` in one
/// PostgreSQL database with zero cross-schema foreign keys.
async fn postgres_colocated_auth_zero_fk(url: &str) {
    reset_public_schema(url).await;
    let pool = connect_postgres_url(url, &OpenOptions::default()).expect("connect postgres");
    migrate_auth(&pool).await.expect("migrate auth tables");
    let auth_store = AuthPostgresStore::new(pool.clone());
    let vault_store = open_with_pool(pool.clone(), OpenOptions::default())
        .await
        .expect("open colocated postgres vault store");

    // Zero hard FKs from vault_* into auth_* via information_schema.
    let mut session = pool.acquire_async().await.expect("acquire");
    let rows = session
        .fetch_all_async(
            "SELECT tc.table_name AS tbl, ccu.table_name AS refd \
             FROM information_schema.table_constraints tc \
             JOIN information_schema.constraint_column_usage ccu \
               ON ccu.constraint_name = tc.constraint_name \
             WHERE tc.constraint_type = 'FOREIGN KEY' AND tc.table_name LIKE 'vault\\_%'",
            QueryOptions::new().limit(neotales_dbapi::RowLimit::new(4096, 1 << 20).expect("limit")),
        )
        .await
        .expect("query pg foreign keys");
    for row in &rows {
        let tbl: String = row.read("tbl").expect("tbl");
        let refd: String = row.read("refd").expect("refd");
        assert!(
            !refd.starts_with("auth_"),
            "{tbl} must not FK into {refd} (zero-FK coexistence)"
        );
    }
    drop(session);

    let t_id = Id::now_v7();
    let u_id = Id::now_v7();
    let now = vaelx_auth_core::Timestamp::now_utc();
    auth_store
        .create_tenant(t_id, "pg-colocated", now)
        .await
        .expect("create tenant");
    auth_store
        .create_user(
            &User {
                id: u_id,
                tenant_id: t_id,
                email: "alice@example.com".to_owned(),
            },
            "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
            None,
            now,
        )
        .await
        .expect("create user");

    let ctx = shared::TestCtx::new(1_780_600_000);
    shared::setup_remote_vault(&vault_store, &ctx).await;
    let secret = shared::create_secret_by_group(
        &vault_store,
        &ctx,
        None,
        "pg-colocated-leaf",
        "api_key",
        b"pg-colocated-value",
        vec![],
        vec![],
    )
    .await;
    assert_eq!(
        shared::open_value(&ctx, secret.id, secret.value_seal_id, &secret.value_cipher),
        b"pg-colocated-value"
    );
}
