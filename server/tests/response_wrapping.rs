//! Single-use response wrapping across HTTP, audit, expiry, tenancy, and KEK rotation.
#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines)]

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt as _;
use vaelguard_core::{Id, KeyBytes, Timestamp, floor_micros};
use vaelguard_seal::{ContextAad, HeaderExt, KeyMaterial, SealConfig, VgEnvelope};
use vaelguard_server::{ServerConfig, Settings, app_with_handles};
use vaelguard_store::ext::wrap::{
    MAX_WRAP_HTTP_BODY_BYTES, WRAP_TOKEN_PREFIX, WrappedResponse, WrappedResponseStore,
};
use vaelguard_store::params::{id as id_param, text as text_param, ts_p, u64_p as u64_param};

const PASSWORD: &str = "wrap-fixture-passphrase-123";
const OLD_KEK: [u8; 32] = [23; 32];
const NEW_KEK: [u8; 32] = [24; 32];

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

struct Client {
    app: Router,
    session: String,
    csrf: String,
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
        let status = response.status();
        (
            status,
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
    }
    async fn status_body(&self, path: &str, body: Body) -> StatusCode {
        self.app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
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
                    )
                    .header("origin", "http://127.0.0.1:8787")
                    .header("x-csrf-token", &self.csrf)
                    .body(body)
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    }
    async fn req(&mut self, method: Method, path: &str, body: Value, status: StatusCode) -> Value {
        let (actual, bytes) = self.raw(method, path, body).await;
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        assert_eq!(actual, status, "{path}: {value}");
        value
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

fn token_digest(token: &str) -> [u8; 32] {
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&Sha256::digest(token.as_bytes()));
    digest
}

fn sample_token(fill: char) -> String {
    format!("{WRAP_TOKEN_PREFIX}{}", fill.to_string().repeat(43))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrap_lookup_unwrap_replay_expiry_bounds_and_kek_rotation() {
    let dir = canonical_tempdir().unwrap();
    let built = app_with_handles(
        Settings::new(dir.path().join("server.sqlite"))
            .with_key([19; 32])
            .with_admin("owner@wrap.test", PASSWORD)
            .with_initial_vault_kek(KeyBytes::new(OLD_KEK))
            .with_server_config(ServerConfig::default()),
    )
    .await
    .unwrap();
    let state = &built.vault_state;
    // Mark 2: wrapped-response rows and audit chains are keyed by scope_id.
    let tenant = state.scope_id;
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@wrap.test").await;

    // All three handlers accept exactly 65,536 bytes and reject a streaming 65,537th
    // byte without polling for a subsequent frame.
    let wrap_prefix = b"{\"payload\":\"";
    let wrap_suffix = b"\"}";
    let mut exact_wrap = wrap_prefix.to_vec();
    exact_wrap.extend(std::iter::repeat_n(
        b'x',
        MAX_WRAP_HTTP_BODY_BYTES - wrap_prefix.len() - wrap_suffix.len(),
    ));
    exact_wrap.extend_from_slice(wrap_suffix);
    assert_eq!(exact_wrap.len(), MAX_WRAP_HTTP_BODY_BYTES);
    assert_eq!(
        admin
            .status_body("/api/v1/wrap", Body::from(exact_wrap.clone()))
            .await,
        StatusCode::CREATED
    );
    let mut exact_token = json!({"token":sample_token('Z')}).to_string().into_bytes();
    exact_token.resize(MAX_WRAP_HTTP_BODY_BYTES, b' ');
    for route in ["/api/v1/unwrap", "/api/v1/wrap/lookup"] {
        assert_eq!(
            admin
                .status_body(route, Body::from(exact_token.clone()))
                .await,
            StatusCode::NOT_FOUND
        );
    }
    for route in ["/api/v1/wrap", "/api/v1/unwrap", "/api/v1/wrap/lookup"] {
        let polled = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let stream_polled = Arc::clone(&polled);
        let stream = futures_util::stream::unfold(0, move |index| {
            let stream_polled = Arc::clone(&stream_polled);
            async move {
                stream_polled.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                match index {
                    0 => Some((
                        Ok::<_, std::convert::Infallible>(bytes::Bytes::from(vec![
                            b'x';
                            MAX_WRAP_HTTP_BODY_BYTES
                        ])),
                        1,
                    )),
                    1 => Some((Ok(bytes::Bytes::from_static(b"x")), 2)),
                    _ => panic!("body was polled after the over-limit frame"),
                }
            }
        });
        let response_status = admin.status_body(route, Body::from_stream(stream)).await;
        assert_eq!(response_status, StatusCode::PAYLOAD_TOO_LARGE, "{route}");
        assert_eq!(polled.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    // 1. Wrap -> lookup unconsumed -> unwrap once -> replay denied -> lookup consumed.
    let created = admin
        .req(
            Method::POST,
            "/api/v1/wrap",
            json!({"payload":{"database_password":"wrap-secret","nested":{"ok":true}},"ttl_secs":300}),
            StatusCode::CREATED,
        )
        .await;
    let token = created["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with(WRAP_TOKEN_PREFIX));
    assert_eq!(token.len(), 47);
    assert_eq!(created["ttl_secs"], 300);
    let wrap_id = created["wrap_id"].as_str().unwrap().to_owned();
    assert_eq!(created["expires_at"].as_str().unwrap().len(), 30);

    let before = admin
        .req(
            Method::POST,
            "/api/v1/wrap/lookup",
            json!({"token":token}),
            StatusCode::OK,
        )
        .await;
    assert_eq!(before["wrap_id"], wrap_id);
    assert_eq!(before["consumed"], false);
    assert!(before.get("payload").is_none());
    assert!(before.get("token").is_none());

    let unwrapped = admin
        .req(
            Method::POST,
            "/api/v1/unwrap",
            json!({"token":token}),
            StatusCode::OK,
        )
        .await;
    assert_eq!(unwrapped["payload"]["database_password"], "wrap-secret");
    assert_eq!(unwrapped["payload"]["nested"]["ok"], true);
    assert!(unwrapped.get("token").is_none());

    let replay = admin
        .req(
            Method::POST,
            "/api/v1/unwrap",
            json!({"token":token}),
            StatusCode::NOT_FOUND,
        )
        .await;
    assert_eq!(replay["error"], "wrap_not_found_or_expired");

    // Two simultaneous consumers race on the same live token; the store barrier permits one.
    let concurrent = admin
        .req(
            Method::POST,
            "/api/v1/wrap",
            json!({"payload":{"concurrent":true}}),
            StatusCode::CREATED,
        )
        .await;
    let concurrent_token = concurrent["token"].as_str().unwrap().to_owned();
    let cookie = format!(
        "neotales.session={}; neotales.csrf={}",
        admin.session, admin.csrf
    );
    let make_request = || {
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/unwrap")
            .header("host", "127.0.0.1:8787")
            .header("content-type", "application/json")
            .header("origin", "http://127.0.0.1:8787")
            .header("x-csrf-token", &admin.csrf)
            .header("cookie", &cookie)
            .body(Body::from(json!({"token":concurrent_token}).to_string()))
            .unwrap()
    };
    let app_a = admin.app.clone();
    let app_b = admin.app.clone();
    let request_a = make_request();
    let request_b = make_request();
    let (response_a, response_b) = tokio::join!(app_a.oneshot(request_a), app_b.oneshot(request_b));
    let statuses = [response_a.unwrap().status(), response_b.unwrap().status()];
    assert_eq!(statuses.iter().filter(|&&s| s == StatusCode::OK).count(), 1);
    assert_eq!(
        statuses
            .iter()
            .filter(|&&s| s == StatusCode::NOT_FOUND)
            .count(),
        1
    );

    let after = admin
        .req(
            Method::POST,
            "/api/v1/wrap/lookup",
            json!({"token":token}),
            StatusCode::OK,
        )
        .await;
    assert_eq!(after["consumed"], true);

    // 2. Malformed tokens and unknown well-formed tokens both fail closed.
    admin
        .req(
            Method::POST,
            "/api/v1/unwrap",
            json!({"token":"vgw_short"}),
            StatusCode::BAD_REQUEST,
        )
        .await;
    let unknown = admin
        .req(
            Method::POST,
            "/api/v1/unwrap",
            json!({"token":sample_token('Z')}),
            StatusCode::NOT_FOUND,
        )
        .await;
    assert_eq!(unknown["error"], "wrap_not_found_or_expired");

    // 3. Expired rows cannot be consumed even when their ciphertext is intact.
    let expiring = admin
        .req(
            Method::POST,
            "/api/v1/wrap",
            json!({"payload":{"short_lived":true},"ttl_secs":10}),
            StatusCode::CREATED,
        )
        .await;
    let expiring_token = expiring["token"].as_str().unwrap().to_owned();
    let expiring_id = Id::parse_str(expiring["wrap_id"].as_str().unwrap()).unwrap();
    let past = floor_micros(Timestamp::now_utc() - time::Duration::hours(1)).unwrap();
    {
        let mut db = state.ext.pool.acquire_async().await.unwrap();
        db.execute_async(
            "UPDATE vault_wrapped_response SET expires_at = ?1 WHERE id = ?2",
            neotales_dbapi::QueryOptions::new()
                .bind_all(&[ts_p(past).unwrap(), id_param(expiring_id)])
                .indexed([]),
        )
        .await
        .unwrap();
    }
    let store = WrappedResponseStore::new(Arc::clone(&state.ext.pool), state.ext.dialect);
    assert!(matches!(
        store
            .consume_by_digest(tenant, &token_digest(&expiring_token))
            .await,
        Err(vaelguard_core::StoreError::NotFound)
    ));
    assert!(
        !store
            .lookup_by_digest(tenant, &token_digest(&expiring_token))
            .await
            .unwrap()
            .consumed
    );
    let expired = admin
        .req(
            Method::POST,
            "/api/v1/unwrap",
            json!({"token":expiring_token}),
            StatusCode::NOT_FOUND,
        )
        .await;
    assert_eq!(expired["error"], "wrap_not_found_or_expired");
    let expired_row = store
        .lookup_by_digest(tenant, &token_digest(&expiring_token))
        .await
        .unwrap();
    assert!(!expired_row.consumed);
    let expired_meta = admin
        .req(
            Method::POST,
            "/api/v1/wrap/lookup",
            json!({"token":expiring_token}),
            StatusCode::OK,
        )
        .await;
    assert_eq!(expired_meta["consumed"], false);

    // 4. A token issued to another scope is invisible to this caller.
    let other_tenant = Id::now_v7();
    // Mark 2 enforces vault_wrapped_response.scope_id -> vault_scope(id), so
    // the foreign scope must exist as a row (the store API enforces a single
    // bootstrapped scope, hence the direct fixture insert).
    {
        let scope_now = floor_micros(Timestamp::now_utc()).unwrap();
        let mut db = state.ext.pool.acquire_async().await.unwrap();
        db.execute_async(
            "INSERT INTO vault_scope (id, flavor, status, created_at, updated_at, row_version) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            neotales_dbapi::QueryOptions::new()
                .bind_all(&[
                    id_param(other_tenant),
                    text_param("user"),
                    text_param("active"),
                    ts_p(scope_now).unwrap(),
                    ts_p(scope_now).unwrap(),
                    u64_param(0).unwrap(),
                ])
                .indexed([]),
        )
        .await
        .unwrap();
    }
    let cross_token = sample_token('Y');
    let cross_id = Id::now_v7();
    let now = floor_micros(Timestamp::now_utc()).unwrap();
    let aad = ContextAad::wrapped_response(other_tenant, cross_id, 0).unwrap();
    let cipher = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&KeyBytes::new(OLD_KEK)),
        &HeaderExt {
            kek_id: Some("kek-v1".into()),
            ..HeaderExt::default()
        },
        &aad,
        br#"{"cross_tenant":true}"#,
    )
    .unwrap();
    store
        .insert_wrapped(&WrappedResponse {
            id: cross_id,
            scope_id: other_tenant,
            token_digest: token_digest(&cross_token),
            kek_id: "kek-v1".into(),
            payload_cipher: cipher,
            created_by_kind: "system".into(),
            created_by_id: None,
            created_at: now,
            expires_at: now + time::Duration::seconds(300),
            consumed_at: None,
            row_version: 0,
        })
        .await
        .unwrap();
    let cross = admin
        .req(
            Method::POST,
            "/api/v1/unwrap",
            json!({"token":cross_token}),
            StatusCode::NOT_FOUND,
        )
        .await;
    assert_eq!(cross["error"], "wrap_not_found_or_expired");

    // 5. Oversized bodies and out-of-range TTLs never reach sealing.
    let oversized = json!({"payload":{"blob":"x".repeat(70 * 1024)}});
    admin
        .req(
            Method::POST,
            "/api/v1/wrap",
            oversized,
            StatusCode::PAYLOAD_TOO_LARGE,
        )
        .await;
    for ttl in [9_u64, 86_401] {
        let refused = admin
            .req(
                Method::POST,
                "/api/v1/wrap",
                json!({"payload":{"x":1},"ttl_secs":ttl}),
                StatusCode::BAD_REQUEST,
            )
            .await;
        assert_eq!(refused["error"], "invalid_ttl");
    }

    // 6. An unconsumed live token survives KEK rotation, and the wrapped row participates
    //    in both rotation and unlock verification.
    let surviving = admin
        .req(
            Method::POST,
            "/api/v1/wrap",
            json!({"payload":{"survives_rotation":true},"ttl_secs":600}),
            StatusCode::CREATED,
        )
        .await;
    let surviving_token = surviving["token"].as_str().unwrap().to_owned();
    let surviving_id = Id::parse_str(surviving["wrap_id"].as_str().unwrap()).unwrap();
    let before_rotation = store
        .lookup_by_digest(tenant, &token_digest(&surviving_token))
        .await
        .unwrap();
    assert!(!before_rotation.consumed);

    let rotated = admin
        .req(
            Method::POST,
            "/api/v1/system/rotate-kek",
            json!({
                "current_kek_hex":hex::encode(OLD_KEK),
                "new_kek_hex":hex::encode(NEW_KEK),
                "new_kek_id":"kek.v2",
            }),
            StatusCode::OK,
        )
        .await;
    // Startup bootstrap adds one Personal vault server-KEK slot; wrap rows are separate.
    assert_eq!(rotated["rotated_slots"], 1);
    {
        let mut db = state.ext.pool.acquire_async().await.unwrap();
        let row = db
            .fetch_first_async(
                "SELECT kek_id, row_version FROM vault_wrapped_response WHERE id = ?1",
                neotales_dbapi::QueryOptions::new()
                    .bind_all(&[id_param(surviving_id)])
                    .indexed([]),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.read::<String>("kek_id").unwrap(), "kek.v2");
        assert_eq!(row.read::<i64>("row_version").unwrap(), 1);
    }

    admin
        .req(
            Method::POST,
            "/api/v1/system/lock",
            json!({}),
            StatusCode::OK,
        )
        .await;
    // The live wrapped row is sealed under kek.v2, so the old KEK must not unlock.
    admin
        .req(
            Method::POST,
            "/api/v1/system/unlock",
            json!({"kek_hex":hex::encode(OLD_KEK)}),
            StatusCode::FORBIDDEN,
        )
        .await;
    admin
        .req(
            Method::POST,
            "/api/v1/system/unlock",
            json!({"kek_hex":hex::encode(NEW_KEK),"kek_id":"kek.v2"}),
            StatusCode::OK,
        )
        .await;
    let survived = admin
        .req(
            Method::POST,
            "/api/v1/unwrap",
            json!({"token":surviving_token}),
            StatusCode::OK,
        )
        .await;
    assert_eq!(survived["payload"]["survives_rotation"], true);
    admin
        .req(
            Method::POST,
            "/api/v1/unwrap",
            json!({"token":surviving_token}),
            StatusCode::NOT_FOUND,
        )
        .await;

    // 7. The audit chain records creation, one successful unwrap, and denials.
    let audits = state
        .vault_store
        .list_audit(tenant, None, 0, 4096)
        .await
        .unwrap();
    let actions: Vec<&str> = audits.iter().map(|entry| entry.action.as_str()).collect();
    assert!(actions.contains(&"wrap.create"));
    assert!(actions.contains(&"wrap.unwrap"));
    assert!(actions.contains(&"wrap.unwrap.denied"));
    let denied = audits
        .iter()
        .find(|entry| entry.action == "wrap.unwrap.denied")
        .unwrap();
    assert_eq!(denied.outcome.as_str(), "denied");
    assert_eq!(
        denied.detail_code.as_deref(),
        Some("wrap_not_found_or_expired")
    );

    // Ciphertext and token material never appear in audit rows.
    for entry in &audits {
        let debug = format!("{entry:?}");
        assert!(!debug.contains("wrap-secret"));
        assert!(!debug.contains(&surviving_token));
    }
}
