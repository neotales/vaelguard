//! Cross-source metadata filtering and exact permission isolation.
#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines)]

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt as _;
use vaelguard_core::Id;
use vaelguard_server::{ExternalBackendSettings, ServerConfig, Settings, app_with_handles};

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
    async fn req(
        &mut self,
        method: Method,
        path: &str,
        body: Value,
        expected: StatusCode,
    ) -> Value {
        let mut request = Request::builder()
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
            request = request
                .header("origin", "http://127.0.0.1:8787")
                .header("x-csrf-token", &self.csrf);
        }
        let response = self
            .app
            .clone()
            .oneshot(
                request
                    .body(Body::from(if body.is_null() {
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
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        assert_eq!(status, expected, "{path}: {value}");
        value
    }
    async fn login(&mut self, email: &str) {
        self.req(
            Method::GET,
            "/session",
            Value::Null,
            StatusCode::UNAUTHORIZED,
        )
        .await;
        self.req(
            Method::POST,
            "/sign-in",
            json!({"email":email,"password":"search-fixture-passphrase-123"}),
            StatusCode::OK,
        )
        .await;
    }
    async fn search(&mut self, query: &str) -> Vec<Value> {
        self.req(
            Method::GET,
            &format!("/api/v1/search{query}"),
            Value::Null,
            StatusCode::OK,
        )
        .await["hits"]
            .as_array()
            .unwrap()
            .clone()
    }
}
fn rule(targets: Value, entries: Value, caps: Value) -> Value {
    let mut value = json!({"effect":"allow","path_patterns":[],"kinds":["*"]});
    value["targets"] = targets;
    value["entry_ids"] = entries;
    value["capabilities"] = caps;
    value
}
fn payload(path: &str) -> Value {
    json!({"path":path,"title":format!("Title {path}"),"tags":["env=prod"],
        "payload":{"kind":"secret","mode":"opaque","value":"Zml4dHVyZQ=="}})
}

#[tokio::test]
async fn denied_native_batches_do_not_consume_page_slots() {
    let dir = canonical_tempdir().unwrap();
    let mut config = ServerConfig::default();
    config.rate_limits.enabled = false;
    let built = app_with_handles(
        Settings::new(dir.path().join("batches.sqlite"))
            .with_key([53; 32])
            .with_admin("owner@example.test", "search-fixture-passphrase-123")
            .with_server_config(config),
    )
    .await
    .unwrap();
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;
    admin
        .req(
            Method::POST,
            "/api/v1/system/unlock",
            json!({"kek_hex":"54".repeat(32)}),
            StatusCode::OK,
        )
        .await;
    let vault = admin
        .req(
            Method::POST,
            "/api/v1/vaults",
            json!({"slug":"batches","name":"Batches"}),
            StatusCode::CREATED,
        )
        .await;
    let url = format!("/api/v1/vaults/{}/secrets", vault["id"].as_str().unwrap());
    for i in 0..205 {
        admin
            .req(
                Method::POST,
                &url,
                payload(&format!("denied-{i:03}")),
                StatusCode::CREATED,
            )
            .await;
    }
    let allowed = admin
        .req(Method::POST, &url, payload("visible"), StatusCode::CREATED)
        .await;
    // Admin has policy administration but no unqualified metadata Read.
    admin
        .req(
            Method::POST,
            "/api/v1/policies",
            json!({"name":"root","bind_caller":true,
            "document":{"version":1,"rules":[
                rule(json!(["*"]),json!([]),json!(["admin"])),
                rule(json!(["slug:batches"]),json!([allowed["id"]]),json!(["read"]))
            ]}}),
            StatusCode::CREATED,
        )
        .await;
    let hits = admin.search("?limit=1").await;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["id"], allowed["id"]);
}

#[tokio::test]
async fn cross_vault_filters_permissions_remote_and_audit() {
    let dir = canonical_tempdir().unwrap();
    let db = dir.path().join("search.sqlite");
    let mut config = ServerConfig {
        backends: ["remote", "denied"]
            .into_iter()
            .map(|name| ExternalBackendSettings {
                name: name.into(),
                kind: "memory".into(),
                allow_writes: true,
                ..ExternalBackendSettings::default()
            })
            .collect(),
        ..ServerConfig::default()
    };
    config.rate_limits.enabled = false;
    let built = app_with_handles(
        Settings::new(&db)
            .with_key([51; 32])
            .with_admin("owner@example.test", "search-fixture-passphrase-123")
            .with_server_config(config),
    )
    .await
    .unwrap();
    let app = built.router.clone();
    let mut admin = Client::new(app.clone());
    admin.login("owner@example.test").await;
    admin
        .req(
            Method::POST,
            "/api/v1/system/unlock",
            json!({"kek_hex":"52".repeat(32)}),
            StatusCode::OK,
        )
        .await;
    let mut vaults = Vec::new();
    let mut ids = Vec::new();
    let me = admin
        .req(Method::GET, "/api/v1/me", Value::Null, StatusCode::OK)
        .await;
    let tenant: Id = serde_json::from_value(me["tenant_id"].clone()).unwrap();
    for slug in ["vault1", "vault2"] {
        let vault = admin
            .req(
                Method::POST,
                "/api/v1/vaults",
                json!({"slug":slug,"name":slug}),
                StatusCode::CREATED,
            )
            .await;
        let vid = vault["id"].as_str().unwrap().to_owned();
        for path in ["a-denied", "x", "y"] {
            let item = admin
                .req(
                    Method::POST,
                    &format!("/api/v1/vaults/{vid}/secrets"),
                    payload(path),
                    StatusCode::CREATED,
                )
                .await;
            let sid: Id = serde_json::from_value(item["id"].clone()).unwrap();
            let vault_id = Id::parse_str(&vid).unwrap();
            let now = vaelguard_core::floor_micros(vaelguard_core::Timestamp::now_utc()).unwrap();
            built
                .vault_state
                .vault_store
                .set_secret_tags(
                    tenant,
                    vault_id,
                    sid,
                    &[vaelguard_core::VaultSecretTag {
                        tenant_id: tenant,
                        vault_id,
                        secret_id: sid,
                        tag_key: "env".into(),
                        tag_value: Some("prod".into()),
                        created_at: now,
                    }],
                    now,
                )
                .await
                .unwrap();
            ids.push(item["id"].clone());
        }
        vaults.push(vid);
    }
    assert_eq!(admin.search("").await.len(), 6);
    assert_eq!(admin.search("?q=TITLE").await.len(), 6);
    assert_eq!(admin.search("?kind=key").await.len(), 0);
    assert_eq!(admin.search("?vault=vault1").await.len(), 3);
    assert_eq!(
        admin.search(&format!("?vault={}", vaults[1])).await.len(),
        3
    );
    assert_eq!(admin.search("?folder=x").await.len(), 2);
    assert_eq!(admin.search("?tag=env%3Dprod").await.len(), 6);
    assert_eq!(admin.search("?tag=env%3Ddev").await.len(), 0);
    assert_eq!(
        admin
            .search("?status=live&sort=updated&limit=2")
            .await
            .len(),
        2
    );
    assert_eq!(admin.search("?status=expired").await.len(), 0);
    assert_eq!(admin.search("?expiring_within_days=30").await.len(), 0);
    assert_eq!(admin.search("?sort=kind&limit=1").await.len(), 1);
    let folder = admin
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/folders", vaults[1]),
            json!({"name":"Folder"}),
            StatusCode::CREATED,
        )
        .await;
    let now = vaelguard_core::Timestamp::now_utc();
    for (name, disabled, delta) in [
        ("soon", false, 2),
        ("expired", false, -2),
        ("disabled", true, 3),
        ("trashed", false, 4),
    ] {
        let mut body = payload(name);
        body["disabled"] = json!(disabled);
        body["folder_id"] = folder["id"].clone();
        body["expires_at"] = json!(
            vaelguard_core::format_rfc3339_micros(
                vaelguard_core::floor_micros(now + time::Duration::days(delta)).unwrap()
            )
            .unwrap()
        );
        let created = admin
            .req(
                Method::POST,
                &format!("/api/v1/vaults/{}/secrets", vaults[1]),
                body,
                StatusCode::CREATED,
            )
            .await;
        if name == "trashed" {
            admin
                .req(
                    Method::DELETE,
                    &format!(
                        "/api/v1/vaults/{}/secrets/{}",
                        vaults[1],
                        created["id"].as_str().unwrap()
                    ),
                    Value::Null,
                    StatusCode::OK,
                )
                .await;
        }
    }
    for status in ["disabled", "trashed", "expired"] {
        let hits = admin.search(&format!("?status={status}")).await;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0]["status"], status);
    }
    assert_eq!(
        admin
            .search(&format!("?folder={}", folder["id"].as_str().unwrap()))
            .await
            .len(),
        4
    );
    assert_eq!(
        admin
            .search("?expiring_within_days=2&status=live")
            .await
            .len(),
        1
    );
    let sorted = admin.search("?expiring_within_days=5&sort=expiry").await;
    assert_eq!(sorted[0]["path"], "soon");
    let note = admin
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/notes", vaults[1]),
            json!({"path":"note","payload":{"kind":"note","body":"fixture"}}),
            StatusCode::CREATED,
        )
        .await;
    assert_eq!(admin.search("?kind=note").await[0]["id"], note["id"]);
    let cert = rcgen::generate_simple_self_signed(vec!["search.example".into()]).unwrap();
    admin.req(Method::POST, &format!("/api/v1/vaults/{}/certificates",vaults[1]),
        json!({"path":"certificate","payload":{"kind":"certificate","encoding":"der","leaf":STANDARD.encode(cert.cert.der()),"chain":[]},
            "cert_meta":{"subject":"CN=search.example","issuer":"CN=search-issuer","serial":"0123",
                "not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"}}), StatusCode::CREATED).await;
    assert_eq!(admin.search("?kind=cert").await.len(), 1);
    assert_eq!(
        admin.search("?q=search-issuer").await[0]["matched"],
        json!(["issuer"])
    );
    assert_eq!(admin.search("?q=0123&kind=cert").await.len(), 1);
    let key = admin.req(Method::POST, &format!("/api/v1/vaults/{}/keys",vaults[1]),
        json!({"path":"key","payload":{"kind":"key","key_usage":"symmetric","visibility":"private",
            "algorithm":"search-algorithm","body":{"format":"generic_raw","bytes":"Zml4dHVyZQ=="}}}), StatusCode::CREATED).await;
    assert_eq!(
        admin.search("?q=search-algorithm").await[0]["matched"],
        json!(["algorithm"])
    );
    let key_id = Id::parse_str(key["id"].as_str().unwrap()).unwrap();
    let vault_id = Id::parse_str(&vaults[1]).unwrap();
    let user_id = Id::parse_str(me["user_id"].as_str().unwrap()).unwrap();
    let now = vaelguard_core::floor_micros(vaelguard_core::Timestamp::now_utc()).unwrap();
    assert_eq!(
        built
            .vault_state
            .vault_store
            .revoke_key(
                tenant,
                vault_id,
                key_id,
                1,
                99,
                vaelguard_core::ActorKind::User,
                Some(user_id),
                now,
                None,
            )
            .await
            .unwrap_err(),
        vaelguard_core::StoreError::Conflict
    );
    assert!(
        built
            .vault_state
            .vault_store
            .read_key_meta(tenant, vault_id, key_id)
            .await
            .unwrap()
            .revoked_at
            .is_none()
    );
    admin
        .req(
            Method::POST,
            &format!(
                "/api/v1/vaults/{}/keys/{}/revoke",
                vaults[1],
                key["id"].as_str().unwrap()
            ),
            Value::Null,
            StatusCode::OK,
        )
        .await;
    assert_eq!(admin.search("?status=revoked").await[0]["id"], key["id"]);
    admin
        .req(
            Method::GET,
            "/api/v1/search?unknown=true",
            Value::Null,
            StatusCode::BAD_REQUEST,
        )
        .await;
    admin
        .req(
            Method::GET,
            "/api/v1/search?q=%00",
            Value::Null,
            StatusCode::BAD_REQUEST,
        )
        .await;
    // Activate named policies and seed remote fixtures exclusively through the API.
    admin.req(Method::POST, "/api/v1/policies", json!({"name":"root","bind_caller":true,
        "document":{"version":1,"rules":[rule(json!(["*"]),json!([]),json!(["admin","read","write","delete"]))]}}), StatusCode::CREATED).await;
    for backend in ["remote", "denied"] {
        for path in ["a-denied", "r1", "r2"] {
            admin
                .req(
                    Method::PUT,
                    &format!("/api/v1/backends/{backend}/items/{path}"),
                    json!({"value":"remote-fixture-value"}),
                    StatusCode::NO_CONTENT,
                )
                .await;
        }
    }
    let mut identities = Vec::new();
    let group = admin
        .req(
            Method::POST,
            "/groups",
            json!({"name":"search-readers"}),
            StatusCode::CREATED,
        )
        .await;
    for email in ["user@example.test", "group@example.test"] {
        let user = admin
            .req(
                Method::POST,
                "/sign-up",
                json!({"email":email,"password":"search-fixture-passphrase-123"}),
                StatusCode::CREATED,
            )
            .await;
        let uid = user["user"]["id"].clone();
        let membership = admin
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
        if email.starts_with("group") {
            admin
                .req(
                    Method::POST,
                    &format!("/groups/{}/members", group["id"].as_str().unwrap()),
                    json!({"membership_id":membership["id"]}),
                    StatusCode::NO_CONTENT,
                )
                .await;
        }
        identities.push(uid);
    }
    let policy = admin
        .req(
            Method::POST,
            "/api/v1/policies",
            json!({"name":"exact",
            "document":{"version":1,"rules":[
                rule(json!(["slug:vault1"]),json!([ids[1],ids[2]]),json!(["read"])),
                rule(json!(["backend:remote"]),json!(["r1"]),json!(["read"]))
            ]}}),
            StatusCode::CREATED,
        )
        .await;
    for binding in [
        json!({"principal_kind":"user","principal_id":identities[0]}),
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
    for email in ["user@example.test", "group@example.test"] {
        let mut user = Client::new(app.clone());
        user.login(email).await;
        let hits = user.search("").await;
        assert_eq!(hits.len(), 3, "{hits:?}");
        assert_eq!(
            hits.iter()
                .map(|v| v["path"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["r1", "x", "y"]
        );
        assert_eq!(user.search("?limit=1").await[0]["path"], "r1");
        assert_eq!(user.search("?backend=denied").await.len(), 0);
        assert_eq!(user.search("?vault=vault2").await.len(), 0);
        assert_eq!(user.search("?tag=env").await.len(), 2);
        let serialized = serde_json::to_string(&hits).unwrap();
        for banned in [
            "ciphertext",
            "metadata_cipher",
            "label_cipher",
            "public_blob",
            "fixture-value",
            "Zml4dHVyZQ==",
        ] {
            assert!(!serialized.contains(banned), "{banned}");
        }
        for hit in hits {
            assert!(hit["uri"].as_str().unwrap().starts_with("vg://"));
            if hit["source"] == "vault" {
                assert!(Id::parse_str(hit["source_id"].as_str().unwrap()).is_ok());
            }
        }
    }
    let pasted = "accidentally-pasted-search-fixture";
    admin.search(&format!("?q={pasted}")).await;
    let audit = admin
        .req(
            Method::GET,
            "/api/v1/audit?limit=4096",
            Value::Null,
            StatusCode::OK,
        )
        .await;
    let serialized = audit.to_string();
    assert!(!serialized.contains(pasted));
    let mut digest = String::with_capacity(64);
    for byte in Sha256::digest(pasted.as_bytes()) {
        use std::fmt::Write as _;
        let _ = write!(&mut digest, "{byte:02x}");
    }
    assert!(serialized.contains(&digest));
    assert!(serialized.contains(&format!("q_len={}", pasted.len())));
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
