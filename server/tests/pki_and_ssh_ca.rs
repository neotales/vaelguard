//! Real cryptographic PKI/SSH lifecycles through the authenticated HTTP surface.
#![allow(clippy::too_many_lines)]
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::BodyExt as _;
use neotales_dbapi::query::prelude::Query as _;
use neotales_x509::{
    pem,
    ssh_cert::{self, CertificateType},
};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use vaelguard_core::{Id, KeyBytes, StoreError};
use vaelguard_pki::{CaAlgorithm, create_ssh_ca, parse_and_verify_crl};
use vaelguard_server::{ExternalBackendSettings, ServerConfig, Settings, app_with_handles};
use vaelguard_store::ext::pki::{PkiCa, PkiCrl, PkiRole, Record, SshRole};
use vaelx_audit::{AuditQuery, AuditQueryStore};
use vaelx_audit_core::AuditRecord;

const PASSWORD: &str = "pki-fixture-passphrase-123";

#[tokio::test]
async fn secondary_audit_chain_resumes_after_restart_and_rejects_corrupt_head() {
    let dir = canonical_tempdir().unwrap();
    let db_path = dir.path().join("audit-restart.sqlite");
    let settings = || {
        Settings::new(&db_path)
            .with_key([31; 32])
            .with_admin("owner@store.test", PASSWORD)
            .with_initial_vault_kek(KeyBytes::new([23; 32]))
    };

    let first = app_with_handles(settings()).await.unwrap();
    for (name, timestamp) in [("restart.before.one", 2), ("restart.before.two", 1)] {
        first
            .audit_pipeline
            .emit(
                AuditRecord::new(name)
                    .with_timestamp(time::OffsetDateTime::from_unix_timestamp(timestamp).unwrap()),
            )
            .await
            .unwrap();
    }
    first.audit_pipeline.flush().await.unwrap();
    let first_sink = vaelx_audit_sink_dbapi::DbapiAuditSink::new(std::sync::Arc::clone(
        &first.vault_state.auth_pool,
    ))
    .with_table("vaelx_audit_events")
    .unwrap();
    let before_restart = first_sink
        .query(&AuditQuery {
            limit: 1000,
            ..AuditQuery::new()
        })
        .await
        .unwrap()
        .items;
    let terminal_hash = before_restart
        .iter()
        .find(|record| record.name == "restart.before.two")
        .and_then(|record| record.metadata["chain_hash"].as_str())
        .unwrap()
        .to_owned();
    let first_record = before_restart
        .iter()
        .find(|record| record.name == "restart.before.one")
        .unwrap();
    let first_prev = first_record.metadata["chain_prev_hash"]
        .as_str()
        .unwrap()
        .to_owned();
    let first_hash = first_record.metadata["chain_hash"]
        .as_str()
        .unwrap()
        .to_owned();
    drop(first_sink);
    // Deliberately append an event whose timestamp sorts before its predecessor;
    // startup must resolve the tip from hash links, not row order.
    assert!(
        before_restart
            .iter()
            .position(|record| record.name == "restart.before.one")
            < before_restart
                .iter()
                .position(|record| record.name == "restart.before.two")
    );
    drop(first);

    let second = app_with_handles(settings()).await.unwrap();
    second
        .audit_pipeline
        .emit(AuditRecord::new("restart.after"))
        .await
        .unwrap();
    second.audit_pipeline.flush().await.unwrap();
    let sink = vaelx_audit_sink_dbapi::DbapiAuditSink::new(std::sync::Arc::clone(
        &second.vault_state.auth_pool,
    ))
    .with_table("vaelx_audit_events")
    .unwrap();
    let records = sink
        .query(&AuditQuery {
            limit: 1000,
            ..AuditQuery::new()
        })
        .await
        .unwrap()
        .items;
    let resumed = records
        .iter()
        .find(|record| record.name == "restart.after")
        .unwrap();
    assert_eq!(
        resumed.metadata["chain_prev_hash"].as_str(),
        Some(terminal_hash.as_str())
    );
    let after_prev = resumed.metadata["chain_prev_hash"]
        .as_str()
        .unwrap()
        .to_owned();
    let after_hash = resumed.metadata["chain_hash"].as_str().unwrap().to_owned();
    let pool = std::sync::Arc::clone(&second.vault_state.auth_pool);
    drop(second);

    // A second unreferenced valid hash is a fork and is ambiguous even if all
    // individual metadata fields are syntactically valid.
    pool.execute_async(
        "UPDATE vaelx_audit_events SET metadata_json = json_set(metadata_json, '$.chain_hash', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa') WHERE name = 'restart.before.one'",
        neotales_dbapi::QueryOptions::new(),
    )
    .await
    .unwrap();
    assert!(matches!(
        app_with_handles(settings()).await,
        Err(vaelguard_server::StartupError::Query)
    ));

    // A populated table with a missing chain_hash must also fail closed.
    pool.execute_async(
        "UPDATE vaelx_audit_events SET metadata_json = '{}' WHERE name = 'restart.after'",
        neotales_dbapi::QueryOptions::new(),
    )
    .await
    .unwrap();
    assert!(matches!(
        app_with_handles(settings()).await,
        Err(vaelguard_server::StartupError::Query)
    ));
    pool.execute_async(
        &format!(
            "UPDATE vaelx_audit_events SET metadata_json = json_set(metadata_json, '$.chain_prev_hash', '{after_prev}', '$.chain_hash', '{after_hash}') WHERE name = 'restart.after'"
        ),
        neotales_dbapi::QueryOptions::new(),
    )
    .await
    .unwrap();

    // Restore the first link, then add a disconnected two-row cycle beside the
    // original, valid chain. The entire table must still fail closed.
    pool.execute_async(
        &format!(
            "UPDATE vaelx_audit_events SET metadata_json = json_set(metadata_json, '$.chain_prev_hash', '{first_prev}', '$.chain_hash', '{first_hash}') WHERE name = 'restart.before.one'"
        ),
        neotales_dbapi::QueryOptions::new(),
    )
    .await
    .unwrap();
    pool.execute_async(
        "INSERT INTO vaelx_audit_events SELECT '00000000-0000-7000-8000-000000000001', name, outcome, timestamp, tenant_id, user_id, user_name, ip, user_agent, node, trace_id, span_id, parent_span_id, trace_flags, trace_state, service_name, '{\"chain_prev_hash\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"chain_hash\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}', dimensions_json FROM vaelx_audit_events WHERE name = 'restart.before.one' LIMIT 1",
        neotales_dbapi::QueryOptions::new(),
    )
    .await
    .unwrap();
    pool.execute_async(
        "INSERT INTO vaelx_audit_events SELECT '00000000-0000-7000-8000-000000000002', name, outcome, timestamp, tenant_id, user_id, user_name, ip, user_agent, node, trace_id, span_id, parent_span_id, trace_flags, trace_state, service_name, '{\"chain_prev_hash\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"chain_hash\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}', dimensions_json FROM vaelx_audit_events WHERE name = 'restart.before.one' LIMIT 1",
        neotales_dbapi::QueryOptions::new(),
    )
    .await
    .unwrap();
    assert!(matches!(
        app_with_handles(settings()).await,
        Err(vaelguard_server::StartupError::Query)
    ));
    pool.execute_async(
        "DELETE FROM vaelx_audit_events WHERE id IN ('00000000-0000-7000-8000-000000000001', '00000000-0000-7000-8000-000000000002')",
        neotales_dbapi::QueryOptions::new(),
    )
    .await
    .unwrap();

    // A syntactically valid but non-genesis predecessor leaves a single-row
    // chain unanchored and must not be accepted as a resumable tip.
    pool.execute_async(
        "UPDATE vaelx_audit_events SET metadata_json = json_set(metadata_json, '$.chain_prev_hash', 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc') WHERE name = 'restart.before.one'",
        neotales_dbapi::QueryOptions::new(),
    )
    .await
    .unwrap();
    assert!(matches!(
        app_with_handles(settings()).await,
        Err(vaelguard_server::StartupError::Query)
    ));
    pool.execute_async(
        &format!(
            "UPDATE vaelx_audit_events SET metadata_json = json_set(metadata_json, '$.chain_prev_hash', '{first_prev}', '$.chain_hash', '{first_hash}') WHERE name = 'restart.before.one'"
        ),
        neotales_dbapi::QueryOptions::new(),
    )
    .await
    .unwrap();

    // A validly formatted hash is not sufficient: startup recomputes each
    // record's SHA-256 link rather than trusting metadata syntax.
    pool.execute_async(
        "UPDATE vaelx_audit_events SET metadata_json = json_set(metadata_json, '$.chain_hash', 'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd') WHERE name = 'restart.before.one'",
        neotales_dbapi::QueryOptions::new(),
    )
    .await
    .unwrap();
    assert!(matches!(
        app_with_handles(settings()).await,
        Err(vaelguard_server::StartupError::Query)
    ));
}

use sha2::{Digest as _, Sha256};
use vaelx_audit_core::{AuditOutcome, OtelContext};

#[derive(serde::Serialize)]
struct LegacyCanonical<'a> {
    prev_hash: &'a str,
    id: String,
    name: &'a str,
    outcome: &'a str,
    timestamp: String,
    tenant_id: &'a Option<String>,
    user_id: &'a Option<String>,
    user_name: &'a Option<String>,
    ip: &'a Option<String>,
    user_agent: &'a Option<String>,
    node: &'a Option<String>,
    otel: &'a OtelContext,
    metadata: &'a Value,
    dimensions: &'a Value,
}
fn legacy_hash(prev: &str, record: &AuditRecord) -> String {
    let canonical = LegacyCanonical {
        prev_hash: prev,
        id: record.id.to_string(),
        name: &record.name,
        outcome: record.outcome.as_str(),
        timestamp: record.timestamp.unix_timestamp_nanos().to_string(),
        tenant_id: &record.tenant_id,
        user_id: &record.user_id,
        user_name: &record.user_name,
        ip: &record.ip,
        user_agent: &record.user_agent,
        node: &record.node,
        otel: &record.otel,
        metadata: &record.metadata,
        dimensions: &record.dimensions,
    };
    hex::encode(Sha256::digest(serde_json::to_vec(&canonical).unwrap()))
}
fn record(name: &str, id: u128, timestamp: i64) -> AuditRecord {
    AuditRecord::new(name)
        .with_id(Id::from_u128(id))
        .with_outcome(AuditOutcome::Ok)
        .with_timestamp(time::OffsetDateTime::from_unix_timestamp(timestamp).unwrap())
}
async fn insert_legacy(
    pool: &std::sync::Arc<dyn neotales_dbapi::Pool>,
    record: &AuditRecord,
    prev: &str,
    hash: &str,
) {
    let id = record.id.to_string();
    let timestamp = record.timestamp.unix_timestamp_nanos();
    pool.execute_async(
            &format!(
                "INSERT INTO vaelx_audit_events (id,name,outcome,timestamp,metadata_json,dimensions_json) VALUES ('{id}','{}','{}',{timestamp},'{{\"chain_prev_hash\":\"{prev}\",\"chain_hash\":\"{hash}\"}}','{{}}')",
                record.name,
                record.outcome.as_str(),
            ),
            neotales_dbapi::QueryOptions::new(),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn legacy_alpha2_epochs_upgrade_and_resume_across_restarts() {
    use vaelx_audit::{GENESIS_CHAIN_HASH, verify_hash_chain_head};

    let dir = canonical_tempdir().unwrap();
    let db_path = dir.path().join("legacy-epochs.sqlite");
    let settings = || {
        Settings::new(&db_path)
            .with_key([31; 32])
            .with_admin("legacy@store.test", PASSWORD)
            .with_initial_vault_kek(KeyBytes::new([23; 32]))
    };
    let fresh = app_with_handles(settings()).await.unwrap();
    let pool = std::sync::Arc::clone(&fresh.vault_state.auth_pool);
    let legacy_a = record("legacy.epoch1.one", 1, 1);
    let legacy_b = record("legacy.epoch1.two", 2, 2);
    let legacy_c = record("legacy.epoch2.one", 3, 10);
    let a_hash = legacy_hash(GENESIS_CHAIN_HASH, &legacy_a);
    let b_hash = legacy_hash(&a_hash, &legacy_b);
    let c_hash = legacy_hash(GENESIS_CHAIN_HASH, &legacy_c);
    for (r, prev, hash) in [
        (&legacy_a, GENESIS_CHAIN_HASH, a_hash.as_str()),
        (&legacy_b, a_hash.as_str(), b_hash.as_str()),
        (&legacy_c, GENESIS_CHAIN_HASH, c_hash.as_str()),
    ] {
        insert_legacy(&pool, r, prev, hash).await;
    }
    drop(fresh);

    let upgraded = app_with_handles(settings()).await.unwrap();
    upgraded
        .audit_pipeline
        .emit(AuditRecord::new("legacy.upgrade.one"))
        .await
        .unwrap();
    upgraded.audit_pipeline.flush().await.unwrap();
    let sink = vaelx_audit_sink_dbapi::DbapiAuditSink::new(std::sync::Arc::clone(
        &upgraded.vault_state.auth_pool,
    ))
    .with_table("vaelx_audit_events")
    .unwrap();
    let rows = sink
        .query(&AuditQuery {
            limit: 1000,
            ..AuditQuery::new()
        })
        .await
        .unwrap()
        .items;
    let first = rows
        .iter()
        .find(|r| r.name == "legacy.upgrade.one")
        .unwrap();
    assert_eq!(
        first.metadata["chain_prev_hash"].as_str(),
        Some(c_hash.as_str())
    );
    assert!(
        verify_hash_chain_head(
            &[AuditRecord {
                id: first.id,
                name: first.name.clone(),
                outcome: first.outcome,
                timestamp: first.timestamp,
                tenant_id: first.tenant_id.clone(),
                user_id: first.user_id.clone(),
                user_name: first.user_name.clone(),
                ip: first.ip.clone(),
                user_agent: first.user_agent.clone(),
                node: first.node.clone(),
                otel: OtelContext {
                    service_name: Some("vaelguard".to_owned()),
                    ..OtelContext::default()
                },
                metadata: first.metadata.clone(),
                dimensions: first.dimensions.clone(),
            }],
            &c_hash,
        )
        .is_ok()
    );
    drop(sink);
    drop(upgraded);
    let resumed = app_with_handles(settings()).await.unwrap();
    resumed
        .audit_pipeline
        .emit(AuditRecord::new("legacy.upgrade.two"))
        .await
        .unwrap();
    resumed.audit_pipeline.flush().await.unwrap();
    drop(resumed);
    assert!(app_with_handles(settings()).await.is_ok());
}

#[tokio::test]
async fn legacy_alpha2_audit_tamper_and_fork_cases_fail_closed() {
    use vaelguard_server::build_audit_pipeline;
    use vaelx_audit::GENESIS_CHAIN_HASH;
    use vaelx_audit_core::AuditError;

    let dir = canonical_tempdir().unwrap();
    let fresh = app_with_handles(
        Settings::new(dir.path().join("legacy-fail-closed.sqlite"))
            .with_key([31; 32])
            .with_admin("legacy-cases@store.test", PASSWORD)
            .with_initial_vault_kek(KeyBytes::new([23; 32])),
    )
    .await
    .unwrap();
    let pool = std::sync::Arc::clone(&fresh.vault_state.auth_pool);
    drop(fresh);

    let a = record("legacy.first", 101, 1);
    let b = record("legacy.first.child", 102, 2);
    let c = record("legacy.second", 103, 10);
    let a_hash = legacy_hash(GENESIS_CHAIN_HASH, &a);
    let b_hash = legacy_hash(&a_hash, &b);
    let c_hash = legacy_hash(GENESIS_CHAIN_HASH, &c);

    // A damaged older epoch must not be ignored in favor of the newer tip.
    for (row, prev, hash) in [
        (&a, GENESIS_CHAIN_HASH, a_hash.as_str()),
        (&b, a_hash.as_str(), b_hash.as_str()),
        (&c, GENESIS_CHAIN_HASH, c_hash.as_str()),
    ] {
        insert_legacy(&pool, row, prev, hash).await;
    }
    assert!(
        build_audit_pipeline(std::sync::Arc::clone(&pool))
            .await
            .is_ok()
    );
    let tampered_name = "sensitive-tampered-name";
    pool.execute_async(
        &format!(
            "UPDATE vaelx_audit_events SET name = '{tampered_name}' WHERE name = 'legacy.first'"
        ),
        neotales_dbapi::QueryOptions::new(),
    )
    .await
    .unwrap();
    match build_audit_pipeline(std::sync::Arc::clone(&pool)).await {
        Err(AuditError::Query(msg)) => {
            assert_eq!(msg, "ambiguous persisted audit chain");
            assert!(!msg.contains(tampered_name));
        }
        _ => panic!("tampered legacy row did not produce the redacted query error"),
    }

    pool.execute_async(
        "DELETE FROM vaelx_audit_events",
        neotales_dbapi::QueryOptions::new(),
    )
    .await
    .unwrap();
    // Both children are individually valid and share a non-genesis predecessor.
    let fork = record("legacy.fork", 104, 3);
    let fork_hash = legacy_hash(&a_hash, &fork);
    for (row, prev, hash) in [
        (&a, GENESIS_CHAIN_HASH, a_hash.as_str()),
        (&b, a_hash.as_str(), b_hash.as_str()),
        (&fork, a_hash.as_str(), fork_hash.as_str()),
    ] {
        insert_legacy(&pool, row, prev, hash).await;
    }
    assert!(
        build_audit_pipeline(std::sync::Arc::clone(&pool))
            .await
            .is_err()
    );

    pool.execute_async(
        "DELETE FROM vaelx_audit_events",
        neotales_dbapi::QueryOptions::new(),
    )
    .await
    .unwrap();
    // A fresh v1 genesis cannot coexist with an injected legacy genesis.
    let v1 = build_audit_pipeline(std::sync::Arc::clone(&pool))
        .await
        .unwrap();
    v1.emit(AuditRecord::new("v1.genesis")).await.unwrap();
    v1.flush().await.unwrap();
    drop(v1);
    assert!(
        build_audit_pipeline(std::sync::Arc::clone(&pool))
            .await
            .is_ok()
    );
    insert_legacy(&pool, &a, GENESIS_CHAIN_HASH, &a_hash).await;
    assert!(
        build_audit_pipeline(std::sync::Arc::clone(&pool))
            .await
            .is_err()
    );

    pool.execute_async(
        "DELETE FROM vaelx_audit_events",
        neotales_dbapi::QueryOptions::new(),
    )
    .await
    .unwrap();
    // Seed two independent v1 writers from different valid legacy epoch tips.
    insert_legacy(&pool, &a, GENESIS_CHAIN_HASH, &a_hash).await;
    let first = build_audit_pipeline(std::sync::Arc::clone(&pool))
        .await
        .unwrap();
    insert_legacy(&pool, &c, GENESIS_CHAIN_HASH, &c_hash).await;
    let second = build_audit_pipeline(std::sync::Arc::clone(&pool))
        .await
        .unwrap();
    first.emit(AuditRecord::new("v1.first.tip")).await.unwrap();
    first.flush().await.unwrap();
    second
        .emit(AuditRecord::new("v1.second.tip"))
        .await
        .unwrap();
    second.flush().await.unwrap();
    drop(first);
    drop(second);
    let sink = vaelx_audit_sink_dbapi::DbapiAuditSink::new(std::sync::Arc::clone(&pool))
        .with_table("vaelx_audit_events")
        .unwrap();
    let rows = sink.query(&AuditQuery::new()).await.unwrap().items;
    for (name, expected) in [("v1.first.tip", &a_hash), ("v1.second.tip", &c_hash)] {
        let row = rows.iter().find(|row| row.name == name).unwrap();
        assert_eq!(
            row.metadata["chain_prev_hash"].as_str(),
            Some(expected.as_str())
        );
    }
    assert!(
        build_audit_pipeline(std::sync::Arc::clone(&pool))
            .await
            .is_err()
    );

    pool.execute_async(
        "DELETE FROM vaelx_audit_events",
        neotales_dbapi::QueryOptions::new(),
    )
    .await
    .unwrap();
    // A valid v1 chain anchored at the older tip cannot coexist with a newer epoch.
    insert_legacy(&pool, &a, GENESIS_CHAIN_HASH, &a_hash).await;
    insert_legacy(&pool, &b, &a_hash, &b_hash).await;
    let old_tip = build_audit_pipeline(std::sync::Arc::clone(&pool))
        .await
        .unwrap();
    old_tip.emit(AuditRecord::new("v1.old.tip")).await.unwrap();
    old_tip.flush().await.unwrap();
    drop(old_tip);
    assert!(
        build_audit_pipeline(std::sync::Arc::clone(&pool))
            .await
            .is_ok()
    );
    insert_legacy(&pool, &c, GENESIS_CHAIN_HASH, &c_hash).await;
    assert!(build_audit_pipeline(pool).await.is_err());
}

struct Client {
    app: Router,
    session: String,
    csrf: String,
}

#[tokio::test]
async fn store_crud_crl_refresh_concurrency_and_jit_service() {
    use sha2::{Digest as _, Sha256};
    let dir = canonical_tempdir().unwrap();
    let built = app_with_handles(
        Settings::new(dir.path().join("store.sqlite"))
            .with_key([31; 32])
            .with_admin("owner@store.test", PASSWORD)
            .with_initial_vault_kek(KeyBytes::new([23; 32])),
    )
    .await
    .unwrap();
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@store.test").await;
    admin.req(Method::POST,"/api/v1/policies",json!({"name":"root","bind_caller":true,
        "document":{"version":1,"rules":[{"effect":"allow","targets":["*"],"entry_ids":[],"path_patterns":[],"kinds":["*"],"capabilities":["admin","read","issue_cert","revoke_cert","sign"],"secret_ids":[],"secret_types":[],"all_tags":[],"field_keys":[],"field_ids":[]}]}}),StatusCode::CREATED).await;
    let ca = admin
        .req(
            Method::POST,
            "/api/v1/pki/cas",
            json!({"name":"root","common_name":"Concurrency CA","algorithm":"ec-p256"}),
            StatusCode::CREATED,
        )
        .await;
    let tenant = id(&ca["scope_id"]);
    let ca_id = id(&ca["id"]);
    let store = built.vault_state.ext.pki();
    let row: PkiCa = store.get(tenant, ca_id).await.unwrap();
    let role = admin.req(Method::POST,&format!("/api/v1/pki/cas/{ca_id}/roles"),
        json!({"name":"tls","ttl_secs":600,"max_ttl_secs":3600,"algorithms":["ec-p256"],"allowed_domains":["example.test"],"server_flag":true}),StatusCode::CREATED).await;
    let role_id = id(&role["id"]);
    let body = json!({"role_id":role_id,"common_name":"api.example.test","sans":[]});
    let issue_url = format!("/api/v1/pki/cas/{ca_id}/issue");
    let one = admin
        .req(Method::POST, &issue_url, body.clone(), StatusCode::CREATED)
        .await;
    let two = admin
        .req(Method::POST, &issue_url, body.clone(), StatusCode::CREATED)
        .await;
    let mut other = Client {
        app: admin.app.clone(),
        session: admin.session.clone(),
        csrf: admin.csrf.clone(),
    };
    let url1 = format!(
        "/api/v1/pki/certs/{}/revoke?ca_id={ca_id}",
        one["serial"].as_str().unwrap()
    );
    let url2 = format!(
        "/api/v1/pki/certs/{}/revoke?ca_id={ca_id}",
        two["serial"].as_str().unwrap()
    );
    let _ = tokio::join!(
        admin.req(Method::POST, &url1, json!({}), StatusCode::OK),
        other.req(Method::POST, &url2, json!({}), StatusCode::OK)
    );
    let latest = store.latest_crl(tenant, ca_id).await.unwrap();
    assert_eq!(latest.crl_seq, 3);
    let verified = parse_and_verify_crl(&latest.crl_der, &row.cert_der).unwrap();
    assert_eq!(verified.revoked.len(), 2);
    let initial = store.list::<PkiCrl>(tenant, Some(ca_id)).await.unwrap();
    let mut ordered = initial
        .iter()
        .map(|c| (c.crl_seq, c.this_update))
        .collect::<Vec<_>>();
    ordered.sort_unstable();
    assert!(ordered.windows(2).all(|pair| pair[0].1 <= pair[1].1));

    // A genuinely signed short-lived initial CRL exercises refresh without
    // sleeping or editing append-only history.
    let key = vaelguard_pki::open_ca_key(
        &row.ca_key_cipher,
        &KeyBytes::new([23; 32]),
        tenant,
        ca_id,
        "pki",
    )
    .unwrap();
    let now = time::OffsetDateTime::now_utc();
    let next = now + time::Duration::seconds(10);
    let mut quiet = row.clone();
    quiet.id = Id::now_v7();
    quiet.name = "quiet".into();
    quiet.ca_key_cipher = vaelguard_pki::seal_ca_key(
        &key,
        &KeyBytes::new([23; 32]),
        tenant,
        quiet.id,
        "pki",
        false,
    )
    .unwrap();
    let der = vaelguard_pki::build_crl(&quiet.cert_der, key.as_bytes(), 1, now, next, &[]).unwrap();
    let first = PkiCrl {
        id: Id::now_v7(),
        scope_id: tenant,
        ca_id: quiet.id,
        crl_seq: 1,
        crl_sha256: Sha256::digest(&der).into(),
        crl_der: der,
        this_update: now,
        next_update: next,
        created_at: now,
    };
    store.create_ca(&quiet, &first).await.unwrap();
    let (code, refreshed) = admin
        .raw(
            Method::GET,
            &format!("/api/v1/pki/cas/{}/crl", quiet.id),
            Value::Null,
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    let refreshed = parse_and_verify_crl(&refreshed, &quiet.cert_der).unwrap();
    assert_eq!(refreshed.crl_number, 2);
    assert!(refreshed.next_update > next);

    let mut draft: PkiRole = store.get(tenant, role_id).await.unwrap();
    draft.name = "short-tls".into();
    draft.ttl_secs = 300;
    store.update_role(&draft, 0).await.unwrap();
    assert_eq!(
        store.update_role(&draft, 0).await.unwrap_err(),
        StoreError::Conflict
    );
    let current: PkiRole = store.get(tenant, role_id).await.unwrap();
    assert_eq!(current.row_version, 1);
    assert_eq!(current.ttl_secs, 300);
    admin
        .req(Method::POST, &issue_url, body.clone(), StatusCode::CREATED)
        .await;
    store
        .revoke::<PkiRole>(tenant, role_id, 1, now)
        .await
        .unwrap();
    admin
        .req(Method::POST, &issue_url, body, StatusCode::FORBIDDEN)
        .await;
    store
        .rename_ca::<PkiCa>(tenant, ca_id, "renamed-root", 0, now)
        .await
        .unwrap();
    assert_eq!(
        store
            .rename_ca::<PkiCa>(tenant, ca_id, "stale", 0, now)
            .await
            .unwrap_err(),
        StoreError::Conflict
    );
    store.revoke::<PkiCa>(tenant, ca_id, 1, now).await.unwrap();
    assert_eq!(
        store.get::<PkiCa>(tenant, ca_id).await.unwrap().status,
        "revoked"
    );
    assert_eq!(
        store
            .list_page::<PkiCa>(tenant, None, None, 1)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        store
            .list_page::<PkiCa>(tenant, None, None, 501)
            .await
            .is_err()
    );

    let ssh = admin
        .req(
            Method::POST,
            "/api/v1/ssh-ca/cas",
            json!({"name":"jit"}),
            StatusCode::CREATED,
        )
        .await;
    let ssh_id = id(&ssh["id"]);
    let role = admin.req(Method::POST,&format!("/api/v1/ssh-ca/cas/{ssh_id}/roles"),
        json!({"name":"jit","cert_type":"user","ttl_secs":120,"max_ttl_secs":300,"allowed_principals":["fixture"]}),StatusCode::CREATED).await;
    let role_id = id(&role["id"]);
    let subject = create_ssh_ca(CaAlgorithm::Ed25519, false).unwrap();
    let req = vaelguard_pki::SshSignRequest {
        public_key: subject.public_key_line.into_bytes(),
        principals: vec!["fixture".into()],
        ttl_secs: 60,
    };
    let service = &built.vault_state.ext.ssh_ca;
    let (one, two) = tokio::join!(
        service.issue(&built.vault_state, tenant, ssh_id, role_id, &req, now),
        service.issue(&built.vault_state, tenant, ssh_id, role_id, &req, now)
    );
    let one = one.unwrap();
    let two = two.unwrap();
    let mut serials = [one.serial, two.serial];
    serials.sort_unstable();
    assert_eq!(serials, [1, 2]);
    service
        .revoke(tenant, ssh_id, one.serial, now)
        .await
        .unwrap();
    assert_eq!(
        store.ssh_status(tenant, ssh_id, one.serial).await.unwrap(),
        "revoked"
    );
    assert_eq!(
        store.revoked_ssh_serials(tenant, ssh_id).await.unwrap(),
        [one.serial]
    );
    assert_eq!(
        store
            .revoked_ssh_serials(Id::now_v7(), ssh_id)
            .await
            .unwrap(),
        Vec::<u64>::new()
    );
    let mut draft: SshRole = store.get(tenant, role_id).await.unwrap();
    draft.ttl_secs = 30;
    store.update_role(&draft, 0).await.unwrap();
    store
        .revoke::<SshRole>(tenant, role_id, 1, now)
        .await
        .unwrap();
    assert!(
        service
            .issue(&built.vault_state, tenant, ssh_id, role_id, &req, now)
            .await
            .is_err()
    );
}
impl Client {
    fn new(app: Router) -> Self {
        Self {
            app,
            session: String::new(),
            csrf: String::new(),
        }
    }
    async fn raw(&mut self, method: Method, path: &str, body: Value) -> (StatusCode, Vec<u8>) {
        let mut req = Request::builder()
            .method(method.clone())
            .uri(path)
            .header("host", "127.0.0.1:8787")
            .header("content-type", "application/json")
            .header(
                "cookie",
                if self.session.is_empty() {
                    format!("neotales.csrf={}", self.csrf)
                } else {
                    format!(
                        "neotales.session={}; neotales.csrf={}",
                        self.session, self.csrf
                    )
                },
            );
        if method != Method::GET {
            req = req
                .header("origin", "http://127.0.0.1:8787")
                .header("x-csrf-token", &self.csrf);
        }
        let response = self
            .app
            .clone()
            .oneshot(
                req.body(Body::from(if body.is_null() {
                    String::new()
                } else {
                    body.to_string()
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        for cookie in response.headers().get_all(header::SET_COOKIE) {
            let pair = cookie.to_str().unwrap().split(';').next().unwrap();
            if let Some(v) = pair.strip_prefix("neotales.session=") {
                self.session = v.into();
            }
            if let Some(v) = pair.strip_prefix("neotales.csrf=") {
                self.csrf = v.into();
            }
        }
        if path.starts_with("/api/v1") {
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        }
        (
            response.status(),
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
    }
    async fn req(
        &mut self,
        method: Method,
        path: &str,
        body: Value,
        expected: StatusCode,
    ) -> Value {
        let (status, bytes) = self.raw(method, path, body).await;
        let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        assert_eq!(status, expected, "{path}: {v}");
        v
    }
    async fn login(&mut self, email: &str) {
        self.raw(Method::GET, "/session", Value::Null).await;
        self.req(
            Method::POST,
            "/sign-in",
            json!({"email":email,"password":PASSWORD}),
            StatusCode::OK,
        )
        .await;
    }
}
fn id(v: &Value) -> Id {
    v.as_str().unwrap().parse().unwrap()
}
fn cert_der(v: &Value) -> Vec<u8> {
    pem::decode(v["certificate_pem"].as_str().unwrap(), "CERTIFICATE").unwrap()
}
fn rule(targets: Value, ids: Value, caps: Value) -> Value {
    // Mark 2 PolicyRule has deny_unknown_fields and every field is required.
    let mut rule = json!({"effect":"allow","path_patterns":[],"kinds":["pki"],"secret_ids":[],"secret_types":[],"all_tags":[],"field_keys":[],"field_ids":[]});
    rule["targets"] = targets;
    rule["entry_ids"] = ids;
    rule["capabilities"] = caps;
    rule
}
async fn member(admin: &mut Client, email: &str) -> (Value, Value) {
    let u = admin
        .req(
            Method::POST,
            "/sign-up",
            json!({"email":email,"password":PASSWORD}),
            StatusCode::CREATED,
        )
        .await;
    let uid = u["user"]["id"].clone();
    let m = admin
        .req(
            Method::POST,
            "/memberships",
            json!({"user_id":uid,"status":"active"}),
            StatusCode::CREATED,
        )
        .await;
    admin
        .req(
            Method::POST,
            &format!("/api/v1/members/{}/roles", uid.as_str().unwrap()),
            json!({"role":"member"}),
            StatusCode::NO_CONTENT,
        )
        .await;
    (uid, m["id"].clone())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_shared_auth_writes_and_audit_flush_do_not_race_or_deadlock() {
    concurrent_sqlite_auth_and_audit(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_split_auth_writes_and_audit_flush_do_not_race_or_deadlock() {
    concurrent_sqlite_auth_and_audit(true).await;
}

async fn concurrent_sqlite_auth_and_audit(split: bool) {
    use std::{sync::Arc, time::Duration};
    use tokio::{sync::Barrier, task::JoinSet};
    use vaelx_audit_core::AuditRecord;

    // Bound startup, requests, background flushing and final queries as well as
    // task completion: a nested checkout on the one-connection pool must fail.
    tokio::time::timeout(Duration::from_secs(120), async {
        const WORKERS: usize = 4;
        const ROUNDS: usize = 24;
        let dir = canonical_tempdir().unwrap();
        let mut settings = Settings::new(dir.path().join("auth.sqlite"))
            .with_key([41; 32])
            .with_admin("owner@race.test", PASSWORD)
            .with_initial_vault_kek(KeyBytes::new([23; 32]));
        if split {
            settings = settings.with_vault_database(dir.path().join("vault.sqlite"));
        }
        let built = app_with_handles(settings).await.unwrap();
        let mut admin = Client::new(built.router.clone());
        admin.login("owner@race.test").await;
        let barrier = Arc::new(Barrier::new(WORKERS + 1));
        let mut tasks = JoinSet::new();
        for worker in 0..WORKERS {
            let (uid, _) = member(&mut admin, &format!("member-{worker}@race.test")).await;
            let mut client = Client {
                app: admin.app.clone(),
                session: admin.session.clone(),
                csrf: admin.csrf.clone(),
            };
            let barrier = Arc::clone(&barrier);
            tasks.spawn(async move {
                let path = format!("/api/v1/members/{}/roles", uid.as_str().unwrap());
                barrier.wait().await;
                for _ in 0..ROUNDS {
                    // Distinct members ensure each assignment inserts a row.
                    // Removal also appends to the vault's transactional audit
                    // chain, sharing the auth connection in shared-DB mode.
                    client
                        .req(
                            Method::DELETE,
                            &format!("{path}/member"),
                            Value::Null,
                            StatusCode::NO_CONTENT,
                        )
                        .await;
                    client
                        .req(
                            Method::POST,
                            &path,
                            json!({"role":"member"}),
                            StatusCode::NO_CONTENT,
                        )
                        .await;
                }
            });
        }
        let pipeline = Arc::clone(&built.audit_pipeline);
        tasks.spawn(async move {
            barrier.wait().await;
            for _ in 0..WORKERS * ROUNDS {
                pipeline
                    .emit(AuditRecord::new("sqlite.concurrency.regression"))
                    .await
                    .unwrap();
                // Force synchronous chained-sink writes during requests.
                pipeline.flush().await.unwrap();
            }
        });
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
        built.audit_pipeline.flush().await.unwrap();
        let row = built
            .vault_state
            .auth_fetch_first(
                "SELECT COUNT(*) AS n FROM vaelx_audit_events WHERE name = 'sqlite.concurrency.regression'",
                neotales_dbapi::QueryOptions::new(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.read::<i64>("n").unwrap(), 96);
    })
    .await
    .expect("SQLite auth writes and audit flushing must not deadlock");
}

#[tokio::test]
async fn pki_and_ssh_lifecycle_policies_and_locked_gate() {
    Box::pin(rotation_lifecycle(None)).await;
}

/// Set only to a disposable test database: this test resets its public schema.
#[tokio::test]
async fn postgres_atomic_rotation_lifecycle_and_each_table_cas_rollback() {
    let Ok(url) = std::env::var("VAELGUARD_ROTATION_POSTGRES_URL") else {
        return;
    };
    {
        use neotales_dbapi::Pool as _;
        let pool = vaelguard_store::postgres::connect_postgres_url(
            &url,
            &vaelguard_store::postgres::OpenOptions::default(),
        )
        .unwrap();
        let mut session = pool.acquire_async().await.unwrap();
        session
            .execute_trusted_script_async(
                "DROP SCHEMA public CASCADE; CREATE SCHEMA public;",
                neotales_dbapi::QueryOptions::new(),
            )
            .await
            .unwrap();
    }
    Box::pin(rotation_lifecycle(Some(url))).await;
}

async fn rotation_lifecycle(postgres_url: Option<String>) {
    let dir = canonical_tempdir().unwrap();
    let mut config = ServerConfig::default();
    config.backends.push(ExternalBackendSettings {
        name: "database".into(),
        kind: "kdbx_db".into(),
        allow_writes: true,
        ..Default::default()
    });
    let settings = Settings::new(dir.path().join("server.sqlite"))
        .with_key([19; 32])
        .with_admin("owner@pki.test", PASSWORD)
        .with_initial_vault_kek(KeyBytes::new([23; 32]))
        .with_server_config(config);
    let settings = match postgres_url {
        Some(url) => settings.with_vault_database_url(url),
        None => settings.with_vault_database(dir.path().join("vault.sqlite")),
    };
    let built = app_with_handles(settings).await.unwrap();
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@pki.test").await;
    // PKI does not inherit administrator authority when the policy set is empty.
    let root_body = json!({"name":"root","common_name":"Fixture root","path_len":2});
    admin
        .req(
            Method::POST,
            "/api/v1/pki/cas",
            root_body.clone(),
            StatusCode::FORBIDDEN,
        )
        .await;
    admin.req(Method::POST, "/api/v1/policies", json!({"name":"root","bind_caller":true,
        "document":{"version":1,"rules":[{"effect":"allow","targets":["*"],"entry_ids":[],"path_patterns":[],"kinds":["*"],"capabilities":["admin","read","reveal","write","issue_cert","revoke_cert","sign"],"secret_ids":[],"secret_types":[],"all_tags":[],"field_keys":[],"field_ids":[]}]}}), StatusCode::CREATED).await;
    let root = admin
        .req(
            Method::POST,
            "/api/v1/pki/cas",
            root_body.clone(),
            StatusCode::CREATED,
        )
        .await;
    assert!(root.get("ca_key_cipher").is_none() && root.get("private_key_pem").is_none());
    let intermediate = admin.req(Method::POST, "/api/v1/pki/cas", json!({"name":"intermediate","common_name":"Fixture intermediate","parent_ca_id":root["id"],"algorithm":"ec-p256","path_len":1}), StatusCode::CREATED).await;
    let ca = intermediate["id"].as_str().unwrap();
    let roles_url = format!("/api/v1/pki/cas/{ca}/roles");
    let role = admin.req(Method::POST, &roles_url, json!({"name":"tls","ttl_secs":3600,"max_ttl_secs":7200,"algorithms":["ed25519","ec-p256"],"allowed_domains":["example.test"],"server_flag":true,"client_flag":true}), StatusCode::CREATED).await;
    let issue_url = format!("/api/v1/pki/cas/{ca}/issue");
    let issue_body = json!({"role_id":role["id"],"common_name":"api.example.test","sans":["api.example.test"],"ttl_secs":600});
    admin
        .req(
            Method::POST,
            &format!("/api/v1/pki/cas/{}/issue", root["id"].as_str().unwrap()),
            issue_body.clone(),
            StatusCode::BAD_REQUEST,
        )
        .await;
    let mut outside = issue_body.clone();
    outside["common_name"] = json!("outside.test");
    admin
        .req(Method::POST, &issue_url, outside, StatusCode::FORBIDDEN)
        .await;
    let issued = admin
        .req(
            Method::POST,
            &issue_url,
            issue_body.clone(),
            StatusCode::CREATED,
        )
        .await;
    assert!(
        issued["private_key_pem"]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN PRIVATE KEY-----")
    );
    let mut params = rcgen::CertificateParams::new(vec!["api.example.test".into()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "api.example.test");
    let subject_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    params.is_ca = rcgen::IsCa::ExplicitNoCa;
    let csr = params.serialize_request(&subject_key).unwrap();
    vaelguard_pki::validate_csr(csr.der()).unwrap();
    let mut csr_body = issue_body.clone();
    csr_body["csr_pem"] = csr.pem().unwrap().into();
    let signed = admin
        .req(
            Method::POST,
            &format!("/api/v1/pki/cas/{ca}/sign-csr"),
            csr_body,
            StatusCode::CREATED,
        )
        .await;
    assert!(signed.get("private_key_pem").is_none());
    let crl_url = format!("/api/v1/pki/cas/{ca}/crl");
    let (code, initial) = admin.raw(Method::GET, &crl_url, Value::Null).await;
    assert_eq!(code, StatusCode::OK);
    let initial = parse_and_verify_crl(&initial, &cert_der(&intermediate)).unwrap();
    assert_eq!(initial.crl_number, 1);
    assert!(initial.revoked.is_empty());
    let status_url = format!(
        "/api/v1/pki/certs/{}/status?ca_id={ca}",
        issued["serial"].as_str().unwrap()
    );
    assert_eq!(
        admin
            .req(Method::GET, &status_url, Value::Null, StatusCode::OK)
            .await["status"],
        "good"
    );
    assert_eq!(
        admin
            .req(
                Method::GET,
                &format!("/api/v1/pki/certs/123456/status?ca_id={ca}"),
                Value::Null,
                StatusCode::OK
            )
            .await["status"],
        "unknown"
    );
    let ext = &built.vault_state.ext;
    // Use the tenant carried by the public CA row, not identity database access.
    let tenant_id = id(&intermediate["scope_id"]);
    let row: PkiCa = ext
        .pki()
        .get(tenant_id, id(&intermediate["id"]))
        .await
        .unwrap();
    assert!(row.ca_key_cipher.starts_with(b"VG01"));
    assert!(format!("{row:?}").contains("[redacted]"));
    assert!(ext.pki().get::<PkiCa>(Id::now_v7(), row.id).await.is_err());
    // The store rolls a revocation back if signing/publication fails.
    let result = ext
        .pki()
        .revoke_pki(
            tenant_id,
            row.id,
            issued["serial"].as_str().unwrap(),
            None,
            |_, _, _| Err(StoreError::Invalid),
        )
        .await;
    assert!(result.is_err());
    assert_eq!(
        admin
            .req(Method::GET, &status_url, Value::Null, StatusCode::OK)
            .await["status"],
        "good"
    );
    let revoke_url = format!(
        "/api/v1/pki/certs/{}/revoke?ca_id={ca}",
        issued["serial"].as_str().unwrap()
    );
    admin
        .req(
            Method::POST,
            &revoke_url,
            json!({"reason":8}),
            StatusCode::BAD_REQUEST,
        )
        .await;
    admin
        .req(
            Method::POST,
            &revoke_url,
            json!({"reason":1}),
            StatusCode::OK,
        )
        .await;
    assert_eq!(
        admin
            .req(Method::GET, &status_url, Value::Null, StatusCode::OK)
            .await["status"],
        "revoked"
    );
    let (_, updated) = admin.raw(Method::GET, &crl_url, Value::Null).await;
    let updated = parse_and_verify_crl(&updated, &cert_der(&intermediate)).unwrap();
    assert_eq!(updated.crl_number, 2);
    assert_eq!(
        hex::encode(&updated.revoked[0].serial),
        issued["serial"].as_str().unwrap()
    );
    assert_eq!(updated.revoked[0].reason, Some(1));
    let (_, pem_crl) = admin
        .raw(Method::GET, &format!("{crl_url}?format=pem"), Value::Null)
        .await;
    assert!(pem_crl.starts_with(b"-----BEGIN X509 CRL-----"));
    let metadata = admin
        .req(
            Method::GET,
            &format!("/api/v1/pki/cas/{ca}/certs"),
            Value::Null,
            StatusCode::OK,
        )
        .await;
    assert_eq!(metadata["certs"].as_array().unwrap().len(), 2);
    assert!(!metadata.to_string().contains("PRIVATE KEY"));
    let chain = admin
        .req(
            Method::GET,
            &format!("/api/v1/pki/cas/{ca}"),
            Value::Null,
            StatusCode::OK,
        )
        .await;
    assert_eq!(chain["chain_pem"][0], root["certificate_pem"]);
    admin
        .req(Method::GET, "/api/v1/pki/cas", Value::Null, StatusCode::OK)
        .await;
    admin
        .req(Method::GET, &roles_url, Value::Null, StatusCode::OK)
        .await;

    let ssh_ca = admin
        .req(
            Method::POST,
            "/api/v1/ssh-ca/cas",
            json!({"name":"ssh","algorithm":"ec-p256"}),
            StatusCode::CREATED,
        )
        .await;
    assert!(ssh_ca.get("ca_key_cipher").is_none());
    let ssh_id = ssh_ca["id"].as_str().unwrap();
    let ca_wire = ssh_ca["public_key_wire"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| u8::try_from(v.as_u64().unwrap()).unwrap())
        .collect::<Vec<_>>();
    let mut ssh_serials = Vec::new();
    for (cert_type, verify_type, alg) in [
        ("user", CertificateType::User, CaAlgorithm::Ed25519),
        ("host", CertificateType::Host, CaAlgorithm::EcP256),
    ] {
        let role = admin
            .req(
                Method::POST,
                &format!("/api/v1/ssh-ca/cas/{ssh_id}/roles"),
                json!({"name":cert_type,"cert_type":cert_type,"ttl_secs":300,"max_ttl_secs":600,
                "allowed_principals":["fixture"],
                "force_command":(cert_type == "user").then_some("true"),
                "source_address":(cert_type == "user").then_some("127.0.0.1/32")}),
                StatusCode::CREATED,
            )
            .await;
        let public = create_ssh_ca(alg, false).unwrap();
        let signed = admin.req(Method::POST, &format!("/api/v1/ssh-ca/cas/{ssh_id}/sign"),
            json!({"role_id":role["id"],"public_key":public.public_key_line,"principals":["fixture"],"ttl_secs":120}), StatusCode::CREATED).await;
        let blob = STANDARD
            .decode(signed["cert_blob"].as_str().unwrap())
            .unwrap();
        ssh_cert::verify_certificate_with_policy(
            &blob,
            &ssh_cert::VerificationPolicy::new(
                &ca_wire,
                verify_type,
                "fixture",
                signed["valid_after"].as_u64().unwrap(),
            )
            .allow_force_command_for_caller_enforcement(true)
            .client_ip("127.0.0.1".parse().unwrap()),
        )
        .unwrap();
        ssh_serials.push(signed["serial"].as_u64().unwrap());
    }
    assert_eq!(ssh_serials, [1, 2]);
    for serial in &ssh_serials {
        admin
            .req(
                Method::POST,
                &format!("/api/v1/ssh-ca/certs/{serial}/revoke?ca_id={ssh_id}"),
                Value::Null,
                StatusCode::OK,
            )
            .await;
        assert_eq!(
            admin
                .req(
                    Method::GET,
                    &format!("/api/v1/ssh-ca/certs/{serial}/status?ca_id={ssh_id}"),
                    Value::Null,
                    StatusCode::OK
                )
                .await["status"],
            "revoked"
        );
    }
    assert_eq!(
        admin
            .req(
                Method::GET,
                &format!("/api/v1/ssh-ca/certs/999/status?ca_id={ssh_id}"),
                Value::Null,
                StatusCode::OK
            )
            .await["status"],
        "unknown"
    );
    assert_eq!(
        admin
            .req(
                Method::GET,
                &format!("/api/v1/ssh-ca/certs/{}/status?ca_id={ssh_id}", u64::MAX),
                Value::Null,
                StatusCode::OK
            )
            .await["status"],
        "unknown"
    );
    let (_, krl) = admin
        .raw(
            Method::GET,
            &format!("/api/v1/ssh-ca/cas/{ssh_id}/krl"),
            Value::Null,
        )
        .await;
    assert!(krl.starts_with(b"SSHKRL\n\0"));
    // The serial-list subsection is an SSH string of two big-endian u64s.
    assert!(krl.ends_with(&[1_u64.to_be_bytes(), 2_u64.to_be_bytes()].concat()));
    admin
        .req(
            Method::GET,
            "/api/v1/ssh-ca/cas",
            Value::Null,
            StatusCode::OK,
        )
        .await;
    admin
        .req(
            Method::GET,
            &format!("/api/v1/ssh-ca/cas/{ssh_id}/roles"),
            Value::Null,
            StatusCode::OK,
        )
        .await;
    admin
        .req(
            Method::GET,
            &format!("/api/v1/ssh-ca/cas/{ssh_id}/certs"),
            Value::Null,
            StatusCode::OK,
        )
        .await;
    // Every generated statement renders natively across all seven dialects.
    let pki_role: PkiRole = ext.pki().get(tenant_id, id(&role["id"])).await.unwrap();
    for dialect in vaelguard_server::migrations::PORTABLE_DIALECTS {
        row.insert().unwrap().render(dialect).unwrap();
        pki_role.insert().unwrap().render(dialect).unwrap();
    }

    let (user, _) = member(&mut admin, "user@pki.test").await;
    let (_, membership) = member(&mut admin, "group@pki.test").await;
    let (denied, _) = member(&mut admin, "denied@pki.test").await;
    drop(denied);
    let group = admin
        .req(
            Method::POST,
            "/groups",
            json!({"name":"issuers"}),
            StatusCode::CREATED,
        )
        .await;
    admin
        .req(
            Method::POST,
            &format!("/groups/{}/members", group["id"].as_str().unwrap()),
            json!({"membership_id":membership}),
            StatusCode::NO_CONTENT,
        )
        .await;
    let policy = admin.req(Method::POST, "/api/v1/policies", json!({"name":"issuers",
        "document":{"version":1,"rules":[rule(json!(["backend:pki"]),json!([ca]),json!(["issue_cert"]))]}}), StatusCode::CREATED).await;
    for binding in [
        json!({"principal_kind":"user","principal_id":user}),
        json!({"principal_kind":"group","principal_id":group["id"]}),
    ] {
        admin
            .req(
                Method::POST,
                &format!(
                    "/api/v1/policies/{}/bindings",
                    policy["id"].as_str().unwrap()
                ),
                binding,
                StatusCode::CREATED,
            )
            .await;
    }
    for email in ["user@pki.test", "group@pki.test"] {
        let mut client = Client::new(built.router.clone());
        client.login(email).await;
        client
            .req(
                Method::POST,
                &issue_url,
                issue_body.clone(),
                StatusCode::CREATED,
            )
            .await;
        client
            .req(
                Method::POST,
                "/api/v1/pki/cas",
                root_body.clone(),
                StatusCode::FORBIDDEN,
            )
            .await;
        client
            .req(Method::POST, &revoke_url, json!({}), StatusCode::FORBIDDEN)
            .await;
        client
            .req(Method::GET, &status_url, Value::Null, StatusCode::FORBIDDEN)
            .await;
        client
            .req(
                Method::GET,
                "/api/v1/ssh-ca/cas",
                Value::Null,
                StatusCode::FORBIDDEN,
            )
            .await;
    }
    let mut client = Client::new(built.router.clone());
    client.login("denied@pki.test").await;
    client
        .req(
            Method::POST,
            &issue_url,
            issue_body.clone(),
            StatusCode::FORBIDDEN,
        )
        .await;
    let audit = admin
        .req(
            Method::GET,
            "/api/v1/audit/verify",
            Value::Null,
            StatusCode::OK,
        )
        .await;
    assert_eq!(audit["valid"], true);
    assert!(!audit.to_string().contains("PRIVATE KEY"));
    let read_key = admin
        .req(
            Method::POST,
            "/api/v1/api-keys",
            json!({"name":"pki-reader","scopes":["vault:read"]}),
            StatusCode::CREATED,
        )
        .await;
    for path in ["/api/v1/pki/cas", issue_url.as_str(), revoke_url.as_str()] {
        let response = built
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(path)
                    .header("host", "127.0.0.1:8787")
                    .header("content-type", "application/json")
                    .header(
                        "authorization",
                        format!("Bearer {}", read_key["key"].as_str().unwrap()),
                    )
                    .body(Body::from(if path == "/api/v1/pki/cas" {
                        root_body.to_string()
                    } else if path == issue_url {
                        issue_body.to_string()
                    } else {
                        "{}".into()
                    }))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    // All four KEK-backed tables coexist, on a vault DB separate from auth.
    let native = admin
        .req(
            Method::POST,
            "/api/v1/vaults",
            json!({"slug":"native","name":"Native","encryption_mode":"server_sealed"}),
            StatusCode::CREATED,
        )
        .await;
    let native_id = native["id"].as_str().unwrap();
    let secret = admin
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{native_id}/secrets"),
            json!({"key":"rotation","value":STANDARD.encode(b"native-fixture")}),
            StatusCode::CREATED,
        )
        .await;
    let reveal_url = format!(
        "/api/v1/vaults/{native_id}/secrets/{}/reveal",
        secret["secret"]["id"].as_str().unwrap()
    );
    let mut bundle = vaelguard_remote::KdbxBundle::new("Rotation fixture");
    let mut entry = vaelguard_remote::KdbxEntry::new("entry");
    entry.id = *Id::now_v7().as_bytes();
    entry.password = Some(vaelguard_remote::SecretBytes::from_slice(b"kdbx-fixture"));
    // Exercise normal PostgreSQL get/save above the driver's default 1 MiB
    // fetch bound, not just the separately bounded rotation scan.
    for index in 0..8 {
        // Keep each binary's base64 XML node below the parser's text-node cap.
        let mut attachment = vec![0u8; 256 * 1024];
        getrandom::fill(&mut attachment).unwrap();
        entry.attachments.push(vaelguard_remote::KdbxAttachment {
            name: format!("rotation-attachment-{index}"),
            bytes: vaelguard_remote::SecretBytes::from_slice(&attachment),
        });
    }
    bundle.upsert("entry", entry).unwrap();
    let credentials = vaelguard_remote::KdbxCredentialsInput::new(
        Some(zeroize::Zeroizing::new(b"fixture-password".to_vec())),
        Some(zeroize::Zeroizing::new(vec![9; 32])),
    );
    let bytes = vaelguard_remote::export_bytes(&bundle, &credentials).unwrap();
    assert!(bytes.len() > 1024 * 1024);
    vaelguard_remote::import_bytes(&bytes, &credentials, &vaelguard_remote::server_limits())
        .unwrap();
    admin.req(Method::POST, "/api/v1/backends/database/kdbx",
        json!({"bytes":STANDARD.encode(bytes),"password":"fixture-password","keyfile":STANDARD.encode([9;32])}),
        StatusCode::CREATED).await;
    // Revoked keys remain authenticated on unlock, so rotation must retain them.
    let retired = admin
        .req(
            Method::POST,
            "/api/v1/pki/cas",
            json!({"name":"retired","common_name":"Retired"}),
            StatusCode::CREATED,
        )
        .await;
    let now = time::OffsetDateTime::now_utc();
    ext.pki()
        .revoke::<PkiCa>(tenant_id, id(&retired["id"]), 0, now)
        .await
        .unwrap();
    let retired_ssh = admin
        .req(
            Method::POST,
            "/api/v1/ssh-ca/cas",
            json!({"name":"retired-ssh"}),
            StatusCode::CREATED,
        )
        .await;
    ext.pki()
        .revoke::<vaelguard_store::ext::pki::SshCa>(tenant_id, id(&retired_ssh["id"]), 0, now)
        .await
        .unwrap();

    // Force a late CAS conflict *after* slot/PKI/SSH updates have executed.
    // The trigger's own KDBX mutation must roll back as well.
    let before = rotation_snapshot(&ext.pool, ext.dialect, tenant_id).await;
    // Exercise a stale prepared revision in each table, independently of the
    // server lease. Even the final-table failure must undo prior CAS updates.
    let coordinator =
        vaelguard_store::PoolVaultStore::new(vaelguard_store::PoolVaultSessionProvider::new(
            std::sync::Arc::clone(&ext.pool),
            vaelguard_store::SqlDialect::from_dbapi(ext.dialect).unwrap(),
            vaelguard_store::StoreFormat::RemoteServer,
        ));
    for conflict_table in 0..4 {
        use vaelguard_store::ext::kek::{CaKeyRewrap, KekRewrap};
        let slots = built
            .vault_state
            .vault_store
            .list_server_kek_slots(tenant_id)
            .await
            .unwrap();
        let mut kdbx = ext.remote_blobs().get(tenant_id, "database").await.unwrap();
        kdbx.row_version += 1;
        let mut plan = KekRewrap {
            slots: slots
                .into_iter()
                .map(|r| (r.id, r.row_version, r.wrapped_key))
                .collect(),
            pki: ext
                .pki()
                .list::<PkiCa>(tenant_id, None)
                .await
                .unwrap()
                .into_iter()
                .map(|r| CaKeyRewrap {
                    id: r.id,
                    row_version: r.row_version,
                    cipher: r.ca_key_cipher,
                })
                .collect(),
            ssh: ext
                .pki()
                .list::<vaelguard_store::ext::pki::SshCa>(tenant_id, None)
                .await
                .unwrap()
                .into_iter()
                .map(|r| CaKeyRewrap {
                    id: r.id,
                    row_version: r.row_version,
                    cipher: r.ca_key_cipher,
                })
                .collect(),
            kdbx: vec![kdbx],
        };
        match conflict_table {
            0 => plan.slots[0].1 += 1,
            1 => plan.pki[0].row_version += 1,
            2 => plan.ssh[0].row_version += 1,
            _ => plan.kdbx[0].row_version += 1,
        }
        let audit = vaelguard_core::VaultAuditInput {
            id: Id::now_v7(),
            scope_id: Some(tenant_id),
            vault_id: None,
            actor_kind: vaelguard_core::ActorKind::System,
            actor_id: None,
            token_id: None,
            action: "system.rotate_kek".into(),
            subject_kind: None,
            subject_id: None,
            outcome: vaelguard_core::AuditOutcome::Ok,
            ip: None,
            user_agent: None,
            detail_code: None,
            created_at: vaelguard_core::floor_micros(now).unwrap(),
        };
        assert_eq!(
            coordinator
                .rewrap_all_server_kek(
                    tenant_id,
                    "kek-v1",
                    &plan,
                    vaelguard_core::floor_micros(now).unwrap(),
                    audit
                )
                .await
                .unwrap_err(),
            vaelguard_store::ext::kek::KekRewrapError::Store(StoreError::PreconditionFailed)
        );
        assert_eq!(
            rotation_snapshot(&ext.pool, ext.dialect, tenant_id).await,
            before
        );
    }
    if ext.dialect == neotales_dbapi::Dialect::Sqlite {
        {
            let mut db = ext.pool.acquire_async().await.unwrap();
            db.execute_trusted_script_async(
            "CREATE TRIGGER rotation_conflict AFTER UPDATE OF wrapped_key ON vault_key_slot BEGIN UPDATE vault_kdbx_blob SET row_version = row_version + 1; END",
            neotales_dbapi::QueryOptions::new(),
        ).await.unwrap();
        }
        admin.req(Method::POST, "/api/v1/system/rotate-kek",
        json!({"current_kek_hex":hex::encode([23;32]),"new_kek_hex":hex::encode([24;32]),"new_kek_id":"kek-v2"}),
        StatusCode::CONFLICT).await;
        assert_eq!(
            rotation_snapshot(&ext.pool, ext.dialect, tenant_id).await,
            before
        );
        assert_eq!(
            built.vault_state.require_unlocked_kek().await.unwrap().0,
            "kek-v1"
        );
        assert_eq!(
            built
                .vault_state
                .require_unlocked_kek()
                .await
                .unwrap()
                .1
                .expose(),
            &[23; 32]
        );
        {
            let mut db = ext.pool.acquire_async().await.unwrap();
            db.execute_async(
                "DROP TRIGGER rotation_conflict",
                neotales_dbapi::QueryOptions::new(),
            )
            .await
            .unwrap();
        }
        // A final audit failure must also undo all four tables, not just CAS failures.
        {
            let mut db = ext.pool.acquire_async().await.unwrap();
            db.execute_trusted_script_async(
            "CREATE TRIGGER rotation_audit_failure BEFORE INSERT ON vault_audit WHEN NEW.action = 'system.rotate_kek' BEGIN SELECT RAISE(ABORT, 'rotation audit unavailable'); END",
            neotales_dbapi::QueryOptions::new(),
        ).await.unwrap();
        }
        admin.req(Method::POST, "/api/v1/system/rotate-kek",
        json!({"current_kek_hex":hex::encode([23;32]),"new_kek_hex":hex::encode([24;32]),"new_kek_id":"kek-v2"}),
        StatusCode::CONFLICT).await;
        assert_eq!(
            rotation_snapshot(&ext.pool, ext.dialect, tenant_id).await,
            before
        );
        assert_eq!(
            built.vault_state.require_unlocked_kek().await.unwrap().0,
            "kek-v1"
        );
        {
            let mut db = ext.pool.acquire_async().await.unwrap();
            db.execute_async(
                "DROP TRIGGER rotation_audit_failure",
                neotales_dbapi::QueryOptions::new(),
            )
            .await
            .unwrap();
        }
        {
            let mut db = ext.pool.acquire_async().await.unwrap();
            db.execute_trusted_script_async(
                "CREATE TRIGGER rotation_audit_suppressed BEFORE INSERT ON vault_audit WHEN NEW.action = 'system.rotate_kek' BEGIN SELECT RAISE(IGNORE); END",
                neotales_dbapi::QueryOptions::new(),
            ).await.unwrap();
        }
        admin.req(Method::POST, "/api/v1/system/rotate-kek",
            json!({"current_kek_hex":hex::encode([23;32]),"new_kek_hex":hex::encode([24;32]),"new_kek_id":"kek-v2"}),
            StatusCode::INTERNAL_SERVER_ERROR).await;
        assert_eq!(
            rotation_snapshot(&ext.pool, ext.dialect, tenant_id).await,
            before
        );
        assert_eq!(
            built.vault_state.require_unlocked_kek().await.unwrap().0,
            "kek-v1"
        );
        {
            let mut db = ext.pool.acquire_async().await.unwrap();
            db.execute_async(
                "DROP TRIGGER rotation_audit_suppressed",
                neotales_dbapi::QueryOptions::new(),
            )
            .await
            .unwrap();
        }
    }
    let rotation = admin
        .req(
            Method::POST,
            "/api/v1/system/rotate-kek",
            json!({"current_kek_hex":hex::encode([23;32]),"new_kek_hex":hex::encode([24;32]),"new_kek_id":"kek-v2"}),
            StatusCode::OK,
        )
        .await;
    // Admin + three sign-up Personal vaults, plus the `native` vault slot.
    assert_eq!(rotation["rotated_slots"], 5);
    assert_eq!(rotation["kek_id"], "kek-v2");
    for ca in ext.pki().list::<PkiCa>(tenant_id, None).await.unwrap() {
        assert_eq!(ca.kek_id, "kek-v2");
        assert_eq!(
            ca.row_version,
            if ca.id == id(&retired["id"]) { 2 } else { 1 }
        );
        if ca.id == id(&retired["id"]) {
            assert_eq!(ca.status, "revoked");
        }
        vaelguard_pki::open_ca_key(
            &ca.ca_key_cipher,
            &KeyBytes::new([24; 32]),
            tenant_id,
            ca.id,
            "pki",
        )
        .unwrap();
        assert!(
            vaelguard_pki::open_ca_key(
                &ca.ca_key_cipher,
                &KeyBytes::new([23; 32]),
                tenant_id,
                ca.id,
                "pki"
            )
            .is_err()
        );
    }
    for ca in ext
        .pki()
        .list::<vaelguard_store::ext::pki::SshCa>(tenant_id, None)
        .await
        .unwrap()
    {
        assert_eq!(ca.kek_id, "kek-v2");
        assert_eq!(
            ca.row_version,
            if ca.id == id(&retired_ssh["id"]) {
                2
            } else {
                1
            }
        );
        if ca.id == id(&retired_ssh["id"]) {
            assert_eq!(ca.status, "revoked");
        }
        vaelguard_pki::open_ca_key(
            &ca.ca_key_cipher,
            &KeyBytes::new([24; 32]),
            tenant_id,
            ca.id,
            "ssh-ca",
        )
        .unwrap();
    }
    let rotated_blob = ext.remote_blobs().get(tenant_id, "database").await.unwrap();
    assert_eq!(rotated_blob.row_version, 1);
    assert_eq!(rotated_blob.kek_id, "kek-v2");
    assert!(rotated_blob.keyfile_cipher.is_some());
    admin
        .req(
            Method::POST,
            "/api/v1/system/lock",
            json!({}),
            StatusCode::OK,
        )
        .await;
    for url in ["/api/v1/pki/cas", "/api/v1/ssh-ca/cas", &crl_url] {
        admin
            .req(
                Method::GET,
                url,
                Value::Null,
                StatusCode::SERVICE_UNAVAILABLE,
            )
            .await;
    }
    admin
        .req(
            Method::POST,
            &issue_url,
            issue_body.clone(),
            StatusCode::SERVICE_UNAVAILABLE,
        )
        .await;
    admin
        .req(
            Method::POST,
            "/api/v1/system/unlock",
            json!({"kek_hex":hex::encode([7;32])}),
            StatusCode::FORBIDDEN,
        )
        .await;
    admin
        .req(
            Method::POST,
            "/api/v1/system/unlock",
            json!({"kek_hex":hex::encode([23;32]),"kek_id":"wrong-label"}),
            StatusCode::FORBIDDEN,
        )
        .await;
    admin
        .req(
            Method::POST,
            "/api/v1/system/unlock",
            json!({"kek_hex":hex::encode([23;32]),"kek_id":"kek-v1"}),
            StatusCode::FORBIDDEN,
        )
        .await;
    admin
        .req(
            Method::POST,
            "/api/v1/system/unlock",
            json!({"kek_hex":hex::encode([24;32]),"kek_id":"kek-v2"}),
            StatusCode::OK,
        )
        .await;
    admin
        .req(Method::GET, &crl_url, Value::Null, StatusCode::OK)
        .await;
    assert_eq!(
        admin
            .req(Method::POST, &reveal_url, json!({}), StatusCode::OK)
            .await["value"],
        STANDARD.encode(b"native-fixture")
    );
    let issued = admin
        .req(Method::POST, &issue_url, issue_body, StatusCode::CREATED)
        .await;
    // Revocation rebuilds and verifies the CRL with the rotated CA private key.
    admin
        .req(
            Method::POST,
            &format!(
                "/api/v1/pki/certs/{}/revoke?ca_id={ca}",
                issued["serial"].as_str().unwrap()
            ),
            json!({}),
            StatusCode::OK,
        )
        .await;
    let (code, crl) = admin.raw(Method::GET, &crl_url, Value::Null).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(
        parse_and_verify_crl(&crl, &cert_der(&intermediate))
            .unwrap()
            .crl_number,
        3
    );
    let ssh_role = admin.req(Method::POST, &format!("/api/v1/ssh-ca/cas/{ssh_id}/roles"),
        json!({"name":"rotated","cert_type":"user","ttl_secs":300,"max_ttl_secs":600,"allowed_principals":["fixture"]}),
        StatusCode::CREATED).await;
    let public = create_ssh_ca(CaAlgorithm::Ed25519, false).unwrap();
    let signed = admin.req(Method::POST, &format!("/api/v1/ssh-ca/cas/{ssh_id}/sign"),
        json!({"role_id":ssh_role["id"],"public_key":public.public_key_line,"principals":["fixture"],"ttl_secs":120}),
        StatusCode::CREATED).await;
    ssh_cert::verify_certificate(
        &STANDARD
            .decode(signed["cert_blob"].as_str().unwrap())
            .unwrap(),
        CertificateType::User,
        "fixture",
        signed["valid_after"].as_u64().unwrap(),
        &[],
        &ca_wire,
    )
    .unwrap();
    let kdbx_reveal = "/api/v1/backends/database/items/entry/reveal";
    assert_eq!(
        admin
            .req(Method::POST, kdbx_reveal, json!({}), StatusCode::OK)
            .await["value"],
        "kdbx-fixture"
    );
    admin
        .req(
            Method::PUT,
            "/api/v1/backends/database/items/entry",
            json!({"value":"after-rotation"}),
            StatusCode::NO_CONTENT,
        )
        .await;
    assert_eq!(
        admin
            .req(Method::POST, kdbx_reveal, json!({}), StatusCode::OK)
            .await["value"],
        "after-rotation"
    );
    assert_eq!(
        admin
            .req(
                Method::GET,
                "/api/v1/audit/verify",
                Value::Null,
                StatusCode::OK
            )
            .await["valid"],
        true
    );
}

async fn rotation_snapshot(
    pool: &std::sync::Arc<dyn neotales_dbapi::Pool>,
    dialect: neotales_dbapi::Dialect,
    tenant: Id,
) -> Vec<Value> {
    use neotales_dbapi::query::prelude::Select;
    let mut db = pool.acquire_async().await.unwrap();
    let mut result = Vec::new();
    // Mark 2: ext tables are scoped by `scope_id`; `vault_key_slot` carries
    // no scope column (its scope derives through the owning vault), so it is
    // snapshotted unfiltered on this single-scope deployment.
    for (table, cipher, scoped) in [
        ("vault_key_slot", "wrapped_key", false),
        ("vault_pki_ca", "ca_key_cipher", true),
        ("vault_ssh_ca", "ca_key_cipher", true),
        ("vault_kdbx_blob", "blob_cipher", true),
    ] {
        let select = Select::from_table(table).select_all();
        let select = if scoped {
            select.where_eq("scope_id", tenant.as_bytes().to_vec())
        } else {
            select
        };
        let q = select.order_asc("id").render(dialect).unwrap();
        for row in db
            .fetch_all_async(
                q.sql(),
                neotales_dbapi::QueryOptions::new()
                    .bind_all(q.parameters())
                    .limit(neotales_dbapi::RowLimit::new(100, 64 * 1024 * 1024).unwrap()),
            )
            .await
            .unwrap()
        {
            let mut value = json!({
                "table":table, "id":row.read::<Vec<u8>>("id").unwrap(),
                "version":row.read::<i64>("row_version").unwrap(),
                "cipher":row.read::<Vec<u8>>(cipher).unwrap(),
                "updated_at":row.read::<i64>("updated_at").unwrap(),
            });
            if table != "vault_key_slot" {
                value["kek_id"] = json!(row.read::<String>("kek_id").unwrap());
            }
            if table == "vault_kdbx_blob" {
                value["passphrase"] = json!(row.read::<Vec<u8>>("passphrase_cipher").unwrap());
                value["keyfile"] = json!(row.read::<Option<Vec<u8>>>("keyfile_cipher").unwrap());
                value["sha256"] = json!(row.read::<Vec<u8>>("sha256").unwrap());
            }
            result.push(value);
        }
    }
    let row = db
        .fetch_first_async(
            "SELECT COUNT(*) AS n FROM vault_audit WHERE action = 'system.rotate_kek'",
            neotales_dbapi::QueryOptions::new(),
        )
        .await
        .unwrap()
        .unwrap();
    result.push(json!({"rotation_audit_rows":row.read::<i64>("n").unwrap()}));
    result
}
// On macOS, /var is a system symlink; keep the TempDir alive while using its real root.
fn canonical_tempdir() -> std::io::Result<tempfile::TempDir> {
    #[cfg(target_os = "macos")]
    {
        tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)
    }
    #[cfg(not(target_os = "macos"))]
    {
        tempfile::tempdir()
    }
}
