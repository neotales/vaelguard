//! The same named policy model gates memory and KDBX mounted stores.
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
use tower::ServiceExt as _;
use vaelguard_core::{Id, KeyBytes, PrincipalKind};
use vaelguard_remote::{
    KdbxBundle, KdbxCredentialsInput, KdbxEntry, SecretBytes, export_bytes, import_bytes,
    server_limits,
};
use vaelguard_server::{ExternalBackendSettings, ServerConfig, Settings, app_with_handles};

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
            json!({"email":email,"password":"remote-fixture-passphrase-123"}),
            StatusCode::OK,
        )
        .await;
    }
}
fn rule(targets: Value, ids: Value, caps: Value) -> Value {
    // Mark 2 PolicyRule has deny_unknown_fields and every field is required.
    let mut rule = json!({"effect":"allow","path_patterns":[],"kinds":["*"],"secret_ids":[],"secret_types":[],"all_tags":[],"field_keys":[],"field_ids":[]});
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
            json!({"email":email,"password":"remote-fixture-passphrase-123"}),
            StatusCode::CREATED,
        )
        .await;
    let id = u["user"]["id"].clone();
    let m = admin
        .req(
            Method::POST,
            "/memberships",
            json!({"user_id":id,"status":"active"}),
            StatusCode::CREATED,
        )
        .await;
    admin
        .req(
            Method::POST,
            &format!("/api/v1/members/{}/roles", id.as_str().unwrap()),
            json!({"role":"member"}),
            StatusCode::NO_CONTENT,
        )
        .await;
    (id, m["id"].clone())
}
fn fixture(password: &str) -> Vec<u8> {
    let mut bundle = KdbxBundle::new("Remote fixture");
    for path in ["x", "y", "a", "b", "z", "hidden/entry"] {
        let mut entry = KdbxEntry::new(path);
        entry.id = *Id::now_v7().as_bytes();
        entry.username = "fixture-user".into();
        entry.password = Some(SecretBytes::from_slice(b"fixture-value"));
        // Mark 2 strict tags: `x` carries clean key=value pairs; `y` carries a
        // legacy bare tag that must map explicitly to `kdbx=legacy` on import.
        if path == "x" {
            entry.tags = vec!["env=test".into(), "team=remote".into()];
        } else if path == "y" {
            entry.tags = vec!["legacy".into()];
        }
        bundle.upsert(path, entry).unwrap();
    }
    export_bytes(&bundle, &KdbxCredentialsInput::password_only(password)).unwrap()
}

#[tokio::test]
async fn kdbx_only_unlock_checks_every_live_envelope_and_rotation_rebinds_revisions() {
    let dir = canonical_tempdir().unwrap();
    let mut config = ServerConfig::default();
    for name in ["database", "deleted"] {
        config.backends.push(ExternalBackendSettings {
            name: name.into(),
            kind: "kdbx_db".into(),
            allow_writes: true,
            ..Default::default()
        });
    }
    let built = app_with_handles(
        Settings::new(dir.path().join("server.sqlite"))
            .with_key([19; 32])
            .with_admin("owner@remote.test", "remote-fixture-passphrase-123")
            .with_initial_vault_kek(KeyBytes::new([23; 32]))
            .with_server_config(config),
    )
    .await
    .unwrap();
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@remote.test").await;
    admin.req(Method::POST, "/api/v1/policies", json!({"name":"root","bind_caller":true,
        "document":{"version":1,"rules":[rule(json!(["*"]),json!([]),json!(["admin","read","reveal","write"]))]}}), StatusCode::CREATED).await;
    let bytes = fixture("fixture-password");
    for name in ["database", "deleted"] {
        admin
            .req(
                Method::POST,
                &format!("/api/v1/backends/{name}/kdbx"),
                json!({"bytes":STANDARD.encode(&bytes),"password":"fixture-password"}),
                StatusCode::CREATED,
            )
            .await;
    }
    let state = &built.vault_state;
    // Mark 2: KEK slots and KDBX blobs are keyed by scope_id.
    let tenant = state.scope_id;
    let slots = state
        .vault_store
        .list_server_kek_slots(tenant)
        .await
        .unwrap();
    // Startup bootstrap adds one Personal vault server-KEK slot; KDBX rows stay separate.
    assert_eq!(slots.len(), 1);
    assert_eq!(slots[0].principal_kind, PrincipalKind::ServerKek);
    assert!(slots[0].revoked_at.is_none());
    assert!(!state.ext.pki().has_ca_keys().await.unwrap());
    let blobs = state.ext.remote_blobs();
    let deleted = blobs.get(tenant, "deleted").await.unwrap();
    blobs
        .delete(
            tenant,
            "deleted",
            deleted.row_version,
            time::OffsetDateTime::now_utc(),
        )
        .await
        .unwrap();
    // Intentionally unreadable deleted data must not participate in either path.
    {
        let mut db = state.ext.pool.acquire_async().await.unwrap();
        db.execute_async("UPDATE vault_kdbx_blob SET kek_id = 'retired', blob_cipher = passphrase_cipher WHERE deleted_at IS NOT NULL",
            neotales_dbapi::QueryOptions::new()).await.unwrap();
    }
    let row = blobs.get(tenant, "database").await.unwrap();
    admin
        .req(
            Method::POST,
            "/api/v1/system/lock",
            json!({}),
            StatusCode::OK,
        )
        .await;
    admin
        .req(
            Method::POST,
            "/api/v1/system/unlock",
            json!({"kek_hex":hex::encode([99;32])}),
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
    // Each purpose is independently authenticated. Even an optional keyfile
    // added to a password-only row must authenticate before installing the KEK.
    for column in ["blob_cipher", "passphrase_cipher", "keyfile_cipher"] {
        {
            let mut db = state.ext.pool.acquire_async().await.unwrap();
            let cipher = if column == "blob_cipher" {
                &row.passphrase_cipher
            } else {
                &row.blob_cipher
            };
            let sql =
                format!("UPDATE vault_kdbx_blob SET {column} = ?1 WHERE backend_name = 'database'");
            db.execute_async(
                &sql,
                neotales_dbapi::QueryOptions::new()
                    .bind_all(&[vaelguard_store::params::bytes(cipher)])
                    .indexed([]),
            )
            .await
            .unwrap();
        }
        admin
            .req(
                Method::POST,
                "/api/v1/system/unlock",
                json!({"kek_hex":hex::encode([23;32])}),
                StatusCode::FORBIDDEN,
            )
            .await;
        assert!(state.is_locked().await);
        {
            let mut db = state.ext.pool.acquire_async().await.unwrap();
            db.execute_async(
                "UPDATE vault_kdbx_blob SET blob_cipher = ?1, passphrase_cipher = ?2, keyfile_cipher = NULL WHERE backend_name = 'database'",
                neotales_dbapi::QueryOptions::new().bind_all(&[
                    vaelguard_store::params::bytes(&row.blob_cipher),
                    vaelguard_store::params::bytes(&row.passphrase_cipher),
                ]).indexed([]),
            ).await.unwrap();
        }
    }
    admin
        .req(
            Method::POST,
            "/api/v1/system/unlock",
            json!({"kek_hex":hex::encode([23;32])}),
            StatusCode::OK,
        )
        .await;
    let rotated = admin.req(Method::POST, "/api/v1/system/rotate-kek",
        json!({"current_kek_hex":hex::encode([23;32]),"new_kek_hex":hex::encode([24;32]),"new_kek_id":"kek.v2"}),
        StatusCode::OK).await;
    // Startup bootstrap adds one Personal vault server-KEK slot beside the KDBX rows.
    assert_eq!(rotated["rotated_slots"], 1);
    let rotated_row = blobs.get(tenant, "database").await.unwrap();
    assert_eq!(rotated_row.row_version, row.row_version + 1);
    assert_ne!(rotated_row.blob_cipher, row.blob_cipher);
    assert_ne!(rotated_row.passphrase_cipher, row.passphrase_cipher);
    assert!(rotated_row.keyfile_cipher.is_none());
    assert_eq!(rotated_row.kek_id, "kek.v2");
    admin
        .req(
            Method::POST,
            "/api/v1/system/lock",
            json!({}),
            StatusCode::OK,
        )
        .await;
    admin
        .req(
            Method::POST,
            "/api/v1/system/unlock",
            json!({"kek_hex":hex::encode([23;32])}),
            StatusCode::FORBIDDEN,
        )
        .await;
    admin
        .req(
            Method::POST,
            "/api/v1/system/unlock",
            json!({"kek_hex":hex::encode([24;32]),"kek_id":"kek.v2"}),
            StatusCode::OK,
        )
        .await;
    let reveal = "/api/v1/backends/database/items/x/reveal";
    assert_eq!(
        admin
            .req(Method::POST, reveal, json!({}), StatusCode::OK)
            .await["value"],
        "fixture-value"
    );
    admin
        .req(
            Method::PUT,
            "/api/v1/backends/database/items/x",
            json!({"value":"rotated-value"}),
            StatusCode::NO_CONTENT,
        )
        .await;
    assert_eq!(
        admin
            .req(Method::POST, reveal, json!({}), StatusCode::OK)
            .await["value"],
        "rotated-value"
    );
    assert_eq!(
        blobs.get(tenant, "database").await.unwrap().row_version,
        row.row_version + 2
    );
    // The HTTP future can disappear while rotation is queued. The server-owned
    // worker must retain its write lease through COMMIT and key installation.
    let lease = state.lock_key.read().await;
    let mut cancelled_client = Client {
        app: admin.app.clone(),
        session: admin.session.clone(),
        csrf: admin.csrf.clone(),
    };
    let request = tokio::spawn(async move {
        cancelled_client.raw(Method::POST, "/api/v1/system/rotate-kek",
            json!({"current_kek_hex":hex::encode([24;32]),"new_kek_hex":hex::encode([25;32]),"new_kek_id":"kek.v3"})).await
    });
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            if state.lock_key.try_read().is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("rotation worker must queue its write lease");
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    drop(lease);
    let active = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        state.require_unlocked_kek(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(active.0, "kek.v3");
    assert_eq!(active.1.expose(), &[25; 32]);
    assert_eq!(
        admin
            .req(Method::POST, reveal, json!({}), StatusCode::OK)
            .await["value"],
        "rotated-value"
    );
    admin
        .req(
            Method::PUT,
            "/api/v1/backends/database/items/x",
            json!({"value":"after-cancellation"}),
            StatusCode::NO_CONTENT,
        )
        .await;
    assert_eq!(
        admin
            .req(Method::POST, reveal, json!({}), StatusCode::OK)
            .await["value"],
        "after-cancellation"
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

#[tokio::test]
async fn exact_entry_policy_across_memory_disk_db_object_and_native_transfer() {
    // A public OS username or home path is used solely as a non-secret
    // environment fixture; tests never mutate process environment.
    let (env_name, password) = ["USER", "USERNAME", "HOME", "USERPROFILE"]
        .into_iter()
        .find_map(|name| {
            std::env::var(name)
                .ok()
                .filter(|value| !value.is_empty())
                .map(|value| (name, value))
        })
        .expect("test runner supplies a non-empty OS username or home environment variable");
    let data = fixture(&password);
    let dir = canonical_tempdir().unwrap();
    let disk = dir.path().join("fixture.kdbx");
    std::fs::write(&disk, &data).unwrap();
    let objects = std::sync::Arc::new(tokio::sync::RwLock::new(data.clone()));
    let object_reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let object_app = Router::new().route(
        "/vault.kdbx",
        axum::routing::get({
            let objects = objects.clone();
            let object_reads = object_reads.clone();
            move || {
                let objects = objects.clone();
                let object_reads = object_reads.clone();
                async move {
                    object_reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    objects.read().await.clone()
                }
            }
        })
        .put({
            let objects = objects.clone();
            move |body: axum::body::Bytes| {
                let objects = objects.clone();
                async move {
                    *objects.write().await = body.to_vec();
                    StatusCode::NO_CONTENT
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let object_url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(listener, object_app).await.unwrap();
    });
    let mut config = ServerConfig::default();
    config.rate_limits.enabled = false;
    for (name, kind) in [
        ("memory", "memory"),
        ("disk", "kdbx_disk"),
        ("database", "kdbx_db"),
        ("large", "kdbx_db"),
        ("object", "kdbx_object"),
        ("readonly", "memory"),
    ] {
        config.backends.push(ExternalBackendSettings {
            name: name.into(),
            kind: kind.into(),
            allow_writes: name != "readonly",
            credential_env: Some(env_name.into()),
            kdbx_path: (kind == "kdbx_disk").then(|| disk.clone()),
            object_url: (kind == "kdbx_object").then(|| object_url.clone()),
            allow_http_loopback: true,
            ..Default::default()
        });
    }
    let built = app_with_handles(
        Settings::new(dir.path().join("server.sqlite"))
            .with_key([19; 32])
            .with_admin("owner@remote.test", "remote-fixture-passphrase-123")
            .with_initial_vault_kek(KeyBytes::new([23; 32]))
            .with_server_config(config),
    )
    .await
    .unwrap();
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@remote.test").await;
    let (user, _) = member(&mut admin, "user@remote.test").await;
    let (_, membership) = member(&mut admin, "group@remote.test").await;
    let group = admin
        .req(
            Method::POST,
            "/groups",
            json!({"name":"remote-readers"}),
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
    let root = json!({"version":1,"rules":[rule(json!(["*"]),json!([]),json!(["admin","read","reveal","write","delete","manage_access_tags"]))]});
    admin
        .req(
            Method::POST,
            "/api/v1/policies",
            json!({"name":"root","document":root,"bind_caller":true}),
            StatusCode::CREATED,
        )
        .await;
    admin
        .req(
            Method::POST,
            "/api/v1/backends/database/kdbx",
            json!({"bytes":STANDARD.encode(&data),"password":password}),
            StatusCode::CREATED,
        )
        .await;
    let mut large_bundle = KdbxBundle::new("Body limit fixture");
    let mut attachment = vec![0u8; 300 * 1024];
    getrandom::fill(&mut attachment).unwrap();
    let mut large_entry = KdbxEntry::new("entry");
    large_entry.id = *Id::now_v7().as_bytes();
    large_entry
        .attachments
        .push(vaelguard_remote::KdbxAttachment {
            name: "public-random-fixture".into(),
            bytes: SecretBytes::from_slice(&attachment),
        });
    large_bundle.upsert("entry", large_entry).unwrap();
    let large_bytes = export_bytes(
        &large_bundle,
        &KdbxCredentialsInput::password_only(password.as_bytes()),
    )
    .unwrap();
    assert!(large_bytes.len() > 256 * 1024);
    admin
        .req(
            Method::POST,
            "/api/v1/backends/large/kdbx",
            json!({"bytes":STANDARD.encode(&large_bytes),"password":password}),
            StatusCode::CREATED,
        )
        .await;
    for backend in ["memory", "readonly"] {
        if backend == "readonly" {
            continue;
        }
        for path in ["x", "y", "a", "b", "z"] {
            admin
                .req(
                    Method::PUT,
                    &format!("/api/v1/backends/{backend}/items/{path}"),
                    json!({"value":"fixture-value"}),
                    StatusCode::NO_CONTENT,
                )
                .await;
        }
    }
    let targets = json!([
        "backend:memory",
        "backend:disk",
        "backend:database",
        "backend:object",
        "backend:readonly"
    ]);
    let document = json!({"version":1,"rules":[
        rule(targets.clone(),json!(["x","y"]),json!(["read"])),
        rule(targets,json!(["a","b"]),json!(["read","write"]))
    ]});
    let policy = admin
        .req(
            Method::POST,
            "/api/v1/policies",
            json!({"name":"entry-access","document":document}),
            StatusCode::CREATED,
        )
        .await;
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
    for email in ["user@remote.test", "group@remote.test"] {
        let mut client = Client::new(built.router.clone());
        client.login(email).await;
        for backend in ["memory", "disk", "database", "object"] {
            let list = client
                .req(
                    Method::GET,
                    &format!("/api/v1/backends/{backend}/items"),
                    Value::Null,
                    StatusCode::OK,
                )
                .await;
            let mut paths = list["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i["path"].as_str().unwrap())
                .collect::<Vec<_>>();
            paths.sort_unstable();
            assert_eq!(paths, ["a", "b", "x", "y"]);
            for path in ["x", "y", "a", "b"] {
                let meta = client
                    .req(
                        Method::GET,
                        &format!("/api/v1/backends/{backend}/items/{path}"),
                        Value::Null,
                        StatusCode::OK,
                    )
                    .await;
                assert!(meta.get("value").is_none());
                client
                    .req(
                        Method::POST,
                        &format!("/api/v1/backends/{backend}/items/{path}/reveal"),
                        Value::Null,
                        StatusCode::FORBIDDEN,
                    )
                    .await;
            }
            for path in ["z", "hidden/entry", "missing"] {
                for (method, suffix) in [
                    (Method::GET, ""),
                    (Method::POST, "/reveal"),
                    (Method::PUT, ""),
                    (Method::DELETE, ""),
                ] {
                    client
                        .req(
                            method,
                            &format!("/api/v1/backends/{backend}/items/{path}{suffix}"),
                            json!({"value":"fixture-update"}),
                            StatusCode::FORBIDDEN,
                        )
                        .await;
                }
            }
            client
                .req(
                    Method::PUT,
                    &format!("/api/v1/backends/{backend}/items/x"),
                    json!({"value":"fixture-update"}),
                    StatusCode::FORBIDDEN,
                )
                .await;
            client
                .req(
                    Method::PUT,
                    &format!("/api/v1/backends/{backend}/items/a"),
                    json!({"value":"fixture-update"}),
                    StatusCode::NO_CONTENT,
                )
                .await;
        }
        client
            .req(
                Method::PUT,
                "/api/v1/backends/readonly/items/a",
                json!({"value":"fixture-update"}),
                StatusCode::FORBIDDEN,
            )
            .await;
        client
            .req(
                Method::DELETE,
                "/api/v1/backends/readonly/items/a",
                Value::Null,
                StatusCode::FORBIDDEN,
            )
            .await;
    }
    for backend in ["memory", "disk", "database", "object"] {
        admin
            .req(
                Method::POST,
                &format!("/api/v1/backends/{backend}/items/x/reveal"),
                Value::Null,
                StatusCode::OK,
            )
            .await;
        admin
            .req(
                Method::PUT,
                &format!("/api/v1/backends/{backend}/items/temporary"),
                json!({"value":"fixture-update"}),
                StatusCode::NO_CONTENT,
            )
            .await;
        admin
            .req(
                Method::DELETE,
                &format!("/api/v1/backends/{backend}/items/temporary"),
                Value::Null,
                StatusCode::NO_CONTENT,
            )
            .await;
        admin
            .req(
                Method::GET,
                &format!("/api/v1/backends/{backend}/items/temporary"),
                Value::Null,
                StatusCode::NOT_FOUND,
            )
            .await;
    }
    admin
        .req(
            Method::PUT,
            "/api/v1/backends/readonly/items/a",
            json!({"value":"fixture-update"}),
            StatusCode::FORBIDDEN,
        )
        .await;
    admin
        .req(
            Method::DELETE,
            "/api/v1/backends/readonly/items/a",
            Value::Null,
            StatusCode::FORBIDDEN,
        )
        .await;
    let row = built
        .vault_state
        .ext
        .remote_blobs()
        .get(built.vault_state.scope_id, "database")
        .await
        .unwrap();
    assert!(row.blob_cipher.starts_with(b"VG01"));
    assert_ne!(row.blob_cipher, data);
    assert!(
        !row.blob_cipher
            .windows(b"fixture-value".len())
            .any(|w| w == b"fixture-value")
    );
    assert!(
        !row.passphrase_cipher
            .windows(password.len())
            .any(|w| w == password.as_bytes())
    );

    let native = admin
        .req(
            Method::POST,
            "/api/v1/vaults",
            json!({"slug":"native","name":"Native","encryption_mode":"server_sealed"}),
            StatusCode::CREATED,
        )
        .await;
    let vault_id = native["id"].as_str().unwrap();
    admin
        .req(
            Method::POST,
            "/api/v1/kdbx/import",
            json!({"vault_id":vault_id,"bytes":STANDARD.encode(&data),"password":password}),
            StatusCode::CREATED,
        )
        .await;
    // Mark 2 strict tags survive native import: clean key=value pairs stay
    // verbatim; the legacy bare tag maps explicitly to `kdbx=legacy` and is
    // never stored as a bare tag.
    let native_list = admin
        .req(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/secrets"),
            Value::Null,
            StatusCode::OK,
        )
        .await;
    let tags_of = |key: &str| -> Vec<Value> {
        native_list["secrets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["key"] == key)
            .expect("imported secret")["tags"]
            .as_array()
            .unwrap()
            .clone()
    };
    assert!(
        tags_of("x")
            .iter()
            .any(|t| t["key"] == "env" && t["value"] == "test")
    );
    assert!(
        tags_of("x")
            .iter()
            .any(|t| t["key"] == "team" && t["value"] == "remote")
    );
    assert!(
        tags_of("y")
            .iter()
            .any(|t| t["key"] == "kdbx" && t["value"] == "legacy")
    );
    // A tag outside the strict key=value grammar fails the whole import
    // closed (422) before anything is written.
    let mut bad_bundle = KdbxBundle::new("Bad tags");
    let mut bad_entry = KdbxEntry::new("bad");
    bad_entry.id = *Id::now_v7().as_bytes();
    bad_entry.password = Some(SecretBytes::from_slice(b"fixture-value"));
    bad_entry.tags = vec!["BAD KEY=x".into()];
    bad_bundle.upsert("bad", bad_entry).unwrap();
    let bad_bytes = export_bytes(
        &bad_bundle,
        &KdbxCredentialsInput::password_only(password.as_bytes()),
    )
    .unwrap();
    let rejected = admin
        .req(
            Method::POST,
            "/api/v1/kdbx/import",
            json!({"vault_id":vault_id,"bytes":STANDARD.encode(&bad_bytes),"password":password}),
            StatusCode::UNPROCESSABLE_ENTITY,
        )
        .await;
    assert_eq!(rejected["error"], "unsupported_kdbx_entry");
    let (status, output) = admin
        .raw(
            Method::POST,
            "/api/v1/kdbx/export",
            json!({"vault_id":vault_id,"password":"export-fixture"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let bundle = import_bytes(
        &output,
        &KdbxCredentialsInput::password_only(b"export-fixture"),
        &server_limits(),
    )
    .unwrap();
    assert_eq!(bundle.list().len(), 6);
    assert_eq!(
        bundle.get("x").unwrap().password_text(),
        Some("fixture-value")
    );
    let deny = json!({"version":1,"rules":[{"effect":"deny","targets":[format!("vault:{vault_id}")],"entry_ids":[],"path_patterns":["hidden/**"],"kinds":["*"],"capabilities":["reveal"],"secret_ids":[],"secret_types":[],"all_tags":[],"field_keys":[],"field_ids":[]}]});
    admin
        .req(
            Method::POST,
            "/api/v1/policies",
            json!({"name":"export-deny","document":deny,"bind_caller":true}),
            StatusCode::CREATED,
        )
        .await;
    let (status, output) = admin
        .raw(
            Method::POST,
            "/api/v1/kdbx/export",
            json!({"vault_id":vault_id,"password":"export-fixture"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        import_bytes(
            &output,
            &KdbxCredentialsInput::password_only(b"export-fixture"),
            &server_limits()
        )
        .unwrap()
        .list()
        .len(),
        5
    );
    let reads_before = object_reads.load(std::sync::atomic::Ordering::SeqCst);
    admin
        .req(
            Method::POST,
            "/api/v1/policies",
            json!({"name":"no-object-path-readable","bind_caller":true,
        "document":{"version":1,"rules":[{"effect":"deny","targets":["backend:object"],
            "entry_ids":[],"path_patterns":["**"],"kinds":["*"],"capabilities":["read"],"secret_ids":[],"secret_types":[],"all_tags":[],"field_keys":[],"field_ids":[]}]}}),
            StatusCode::CREATED,
        )
        .await;
    admin
        .req(
            Method::GET,
            "/api/v1/backends/object/items",
            Value::Null,
            StatusCode::FORBIDDEN,
        )
        .await;
    assert_eq!(
        object_reads.load(std::sync::atomic::Ordering::SeqCst),
        reads_before
    );

    admin
        .req(
            Method::POST,
            "/api/v1/system/lock",
            Value::Null,
            StatusCode::OK,
        )
        .await;
    admin
        .req(
            Method::GET,
            "/api/v1/backends/database/items/x",
            Value::Null,
            StatusCode::SERVICE_UNAVAILABLE,
        )
        .await;
    admin
        .req(
            Method::GET,
            "/api/v1/audit/verify",
            Value::Null,
            StatusCode::OK,
        )
        .await;
    task.abort();
}

struct CountedBackend(std::sync::Arc<std::sync::atomic::AtomicUsize>);
#[async_trait::async_trait]
impl vaelguard_server::ExternalSecretBackend for CountedBackend {
    fn name(&self) -> &'static str {
        "counted"
    }
    fn kind(&self) -> &'static str {
        "memory"
    }
    async fn resolve(
        &self,
        _path: &str,
        _field: Option<&str>,
    ) -> Result<zeroize::Zeroizing<String>, vaelguard_server::BackendError> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(zeroize::Zeroizing::new("public-test-fixture".into()))
    }
}

#[tokio::test]
async fn resolver_refuses_before_dispatch_without_policy_and_with_explicit_deny() {
    let dir = canonical_tempdir().unwrap();
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let built = app_with_handles(
        Settings::new(dir.path().join("counted.sqlite"))
            .with_key([51; 32])
            .with_initial_vault_kek(KeyBytes::new([52; 32]))
            .with_admin("owner@remote.test", "remote-fixture-passphrase-123")
            .with_external_backend(std::sync::Arc::new(CountedBackend(calls.clone()))),
    )
    .await
    .unwrap();
    let mut admin = Client::new(built.router);
    admin.login("owner@remote.test").await;
    admin
        .req(
            Method::POST,
            "/api/v1/vg/resolve",
            json!({"uri":"vg://~counted/x"}),
            StatusCode::FORBIDDEN,
        )
        .await;
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    admin.req(Method::POST,"/api/v1/policies",json!({"name":"root","bind_caller":true,
        "document":{"version":1,"rules":[rule(json!(["*"]),json!([]),json!(["admin","read","reveal"]))]}}),StatusCode::CREATED).await;
    let resolved = admin
        .req(
            Method::POST,
            "/api/v1/vg/resolve",
            json!({"uri":"vg://~counted/x"}),
            StatusCode::OK,
        )
        .await;
    assert_eq!(resolved["key"], "x");
    assert_eq!(resolved["value_text"], "public-test-fixture");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    // Capability fail-closed: `#attachment:` requires the distinct
    // `download_attachment` capability, which the root policy does not
    // grant — refused (403) before any backend dispatch.
    admin
        .req(
            Method::POST,
            "/api/v1/vg/resolve",
            json!({"uri":"vg://~counted/x#attachment:manifest"}),
            StatusCode::FORBIDDEN,
        )
        .await;
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    // With the capability granted, the external-backend adapter still
    // refuses the selector fail-closed: `RemoteError::Unsupported` maps to
    // 400 `unsupported_selector` BEFORE the backend is ever called.
    admin
        .req(
            Method::POST,
            "/api/v1/policies",
            json!({"name":"attach","bind_caller":true,
        "document":{"version":1,"rules":[rule(json!(["backend:counted"]),json!([]),json!(["download_attachment"]))]}}),
            StatusCode::CREATED,
        )
        .await;
    let unsupported = admin
        .req(
            Method::POST,
            "/api/v1/vg/resolve",
            json!({"uri":"vg://~counted/x#attachment:manifest"}),
            StatusCode::BAD_REQUEST,
        )
        .await;
    assert_eq!(unsupported["error"], "unsupported_selector");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    admin
        .req(
            Method::POST,
            "/api/v1/policies",
            json!({"name":"deny","bind_caller":true,
        "document":{"version":1,"rules":[{"effect":"deny","targets":["backend:counted"],
            "entry_ids":["x"],"path_patterns":[],"kinds":["secret"],"capabilities":["reveal"],"secret_ids":[],"secret_types":[],"all_tags":[],"field_keys":[],"field_ids":[]}]}}),
            StatusCode::CREATED,
        )
        .await;
    admin
        .req(
            Method::POST,
            "/api/v1/vg/resolve",
            json!({"uri":"vg://~counted/x"}),
            StatusCode::FORBIDDEN,
        )
        .await;
    // The explicit deny still wins for the primary value, and the
    // unsupported attachment selector still fails closed with 400 —
    // neither reaches the backend.
    admin
        .req(
            Method::POST,
            "/api/v1/vg/resolve",
            json!({"uri":"vg://~counted/x#attachment:manifest"}),
            StatusCode::BAD_REQUEST,
        )
        .await;
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn remote_omitted_selector_blocked_by_value_field_deny() {
    let dir = canonical_tempdir().unwrap();
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let built = app_with_handles(
        Settings::new(dir.path().join("counted-deny.sqlite"))
            .with_key([51; 32])
            .with_initial_vault_kek(KeyBytes::new([52; 32]))
            .with_admin("owner@remote.test", "remote-fixture-passphrase-123")
            .with_external_backend(std::sync::Arc::new(CountedBackend(calls.clone()))),
    )
    .await
    .unwrap();
    let mut admin = Client::new(built.router);
    admin.login("owner@remote.test").await;
    admin.req(Method::POST, "/api/v1/policies", json!({"name":"root","bind_caller":true,
        "document":{"version":1,"rules":[rule(json!(["*"]),json!([]),json!(["admin","read","reveal"]))]}}), StatusCode::CREATED).await;
    // Sanity: omitted selector resolves under the root allow.
    let resolved = admin
        .req(
            Method::POST,
            "/api/v1/vg/resolve",
            json!({"uri": "vg://~counted/x"}),
            StatusCode::OK,
        )
        .await;
    assert_eq!(resolved["value_text"], "public-test-fixture");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    // A `field_keys: ["value"]` deny must match the omitted selector too:
    // it canonicalizes to Value before authorization, so the request
    // selector is `Some(Value)`, never `None`.
    admin.req(Method::POST, "/api/v1/policies", json!({"name":"deny-value","bind_caller":true,
        "document":{"version":1,"rules":[{"effect":"deny","targets":["backend:counted"],
            "entry_ids":["x"],"path_patterns":[],"kinds":["secret"],"capabilities":["reveal"],
            "secret_ids":[],"secret_types":[],"all_tags":[],"field_keys":["value"],"field_ids":[]}]}}),
        StatusCode::CREATED).await;
    for uri in ["vg://~counted/x", "vg://~counted/x#value"] {
        let denied = admin
            .req(
                Method::POST,
                "/api/v1/vg/resolve",
                json!({"uri": uri}),
                StatusCode::FORBIDDEN,
            )
            .await;
        assert_eq!(denied["error"], "forbidden", "{uri}");
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "denied resolve must not dispatch: {uri}"
        );
    }
}

#[tokio::test]
async fn kdbx_ambiguous_aliases_rejected_pre_dispatch() {
    let dir = canonical_tempdir().unwrap();
    let mut config = ServerConfig::default();
    config.backends.push(ExternalBackendSettings {
        name: "database".into(),
        kind: "kdbx_db".into(),
        allow_writes: true,
        ..Default::default()
    });
    let built = app_with_handles(
        Settings::new(dir.path().join("kdbx-alias.sqlite"))
            .with_key([19; 32])
            .with_admin("owner@remote.test", "remote-fixture-passphrase-123")
            .with_initial_vault_kek(KeyBytes::new([23; 32]))
            .with_server_config(config),
    )
    .await
    .unwrap();
    let mut admin = Client::new(built.router);
    admin.login("owner@remote.test").await;
    admin.req(Method::POST, "/api/v1/policies", json!({"name":"root","bind_caller":true,
        "document":{"version":1,"rules":[rule(json!(["*"]),json!([]),json!(["admin","read","reveal","write"]))]}}), StatusCode::CREATED).await;
    let bytes = fixture("fixture-password");
    admin
        .req(
            Method::POST,
            "/api/v1/backends/database/kdbx",
            json!({"bytes": STANDARD.encode(&bytes), "password": "fixture-password"}),
            StatusCode::CREATED,
        )
        .await;

    // Ambiguous entry-type-dependent aliases are rejected with 400
    // `unsupported_selector` from pure canonicalization, pre-dispatch.
    for uri in [
        "vg://~database/x#password",
        "vg://~database/x#csv",
        "vg://~database/x#private_key",
        "vg://~database/x#user",
    ] {
        let rejected = admin
            .req(
                Method::POST,
                "/api/v1/vg/resolve",
                json!({"uri": uri}),
                StatusCode::BAD_REQUEST,
            )
            .await;
        assert_eq!(
            rejected["error"], "unsupported_selector",
            "{uri}: {rejected}"
        );
    }
    // Canonical selectors resolve through the exact authorized target.
    let resolved = admin
        .req(
            Method::POST,
            "/api/v1/vg/resolve",
            json!({"uri": "vg://~database/x#value"}),
            StatusCode::OK,
        )
        .await;
    assert_eq!(resolved["canonical_target"], "value");
    assert_eq!(resolved["value_text"], "fixture-value");
    let omitted = admin
        .req(
            Method::POST,
            "/api/v1/vg/resolve",
            json!({"uri": "vg://~database/x"}),
            StatusCode::OK,
        )
        .await;
    assert_eq!(omitted["canonical_target"], "value");
    assert_eq!(omitted["value_text"], "fixture-value");
}
