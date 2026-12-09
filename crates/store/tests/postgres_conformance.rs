//! Integration and conformance suite for `vaelguard-store` with PostgreSQL.
//!
//! Run against a live PostgreSQL 13+ instance by setting `VAELGUARD_TEST_POSTGRES_URL`, e.g.:
//! `VAELGUARD_TEST_POSTGRES_URL=postgres://postgres:postgres@127.0.0.1:5432/vaelguard_test?sslmode=disable cargo test -p vaelguard-store --features postgres --test postgres_conformance`

#[path = "../../conformance.rs"]
mod shared;

use std::sync::Arc;

use neotales_dbapi::{Pool as _, QueryOptions};
use vaelguard_core::{ActorKind, AuditOutcome, Id, StoreKind, VaultAuditInput, VaultStore};
use vaelguard_store::postgres::{OpenOptions, connect_postgres_url, open_url, open_with_pool};
use vaelx_auth_core::{AuthStore, User};
use vaelx_auth_store_postgres::{PostgresStore as AuthPostgresStore, migrate as migrate_auth};

fn test_postgres_url() -> Option<String> {
    std::env::var("VAELGUARD_TEST_POSTGRES_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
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
async fn postgres_conformance_colocated_and_concurrent_audit() {
    let Some(url) = test_postgres_url() else {
        return;
    };

    // 1. Separate-DB conformance suite on clean public schema.
    reset_public_schema(&url).await;
    let store = open_url(&url, OpenOptions::default())
        .await
        .expect("open postgres vault store");
    assert_eq!(store.store_kind(), StoreKind::Server);

    let tenant_id = Id::now_v7();
    let owner_id = Id::now_v7();
    shared::run_vault_store_conformance(&store, tenant_id, owner_id).await;

    // 2. Concurrent audit append serialization test (verifies pg_advisory_xact_lock prevents races).
    let shared_store = Arc::new(store);
    let concurrent_tenant = Id::now_v7();
    let mut handles = Vec::new();
    for i in 0..16u32 {
        let s = Arc::clone(&shared_store);
        handles.push(tokio::spawn(async move {
            let now = vaelguard_core::floor_micros(vaelguard_core::Timestamp::now_utc())
                .expect("floor micros");
            s.append_audit(VaultAuditInput {
                id: Id::now_v7(),
                tenant_id: Some(concurrent_tenant),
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
    assert_eq!(seqs, (1..=16).collect::<Vec<u64>>());

    // 3. Co-located auth_* + vault_* in the SAME PostgreSQL database (zero cross-schema FKs).
    reset_public_schema(&url).await;
    let pool = connect_postgres_url(&url, &OpenOptions::default()).expect("connect postgres");
    migrate_auth(&pool).await.expect("migrate auth tables");
    let auth_store = AuthPostgresStore::new(pool.clone());
    let vault_store = open_with_pool(pool, OpenOptions::default())
        .await
        .expect("open colocated postgres vault store");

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

    shared::run_vault_store_conformance(&vault_store, t_id, u_id).await;
}
