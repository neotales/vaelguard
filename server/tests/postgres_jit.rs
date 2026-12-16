//! Live PostgreSQL role provisioning/authentication/revocation; SQLite holds
//! vault data. Ported to Mark 2 (`CreateSecretDto` flat addressing,
//! `POST /api/v1/vg/resolve`, `scope_id`/`remote_server` capabilities, and
//! canonical policy capabilities) and skipped unless
//! `VAELGUARD_TEST_POSTGRES_URL` names a disposable loopback PostgreSQL 17.
#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines)]

use base64::{Engine as _, engine::general_purpose::STANDARD};
use neotales_dbapi::{ErrorKind, Pool as _, QueryOptions};
use reqwest::{Client, Method};
use serde_json::{Value, json};
use vaelguard_core::KeyBytes;
use vaelguard_server::{Settings, app_with_handles};
use vaelguard_store::postgres::{OpenOptions, connect_postgres_url};

const PASSWORD: &str = "DisposableJitPassword123!";

struct Server(tokio::task::JoinHandle<()>);
impl Drop for Server {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Session {
    client: Client,
    url: String,
    cookies: String,
    csrf: String,
}
impl Session {
    async fn login(url: &str, email: &str) -> Self {
        let client = Client::builder().no_proxy().build().unwrap();
        let csrf = "jit-live-csrf";
        let response = client
            .post(format!("{url}/sign-in"))
            .header("origin", url)
            .header("cookie", format!("neotales.csrf={csrf}"))
            .header("x-csrf-token", csrf)
            .json(&json!({"email":email,"password":PASSWORD}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let cookies: Vec<_> = response
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
            .collect();
        let csrf = cookies
            .iter()
            .find_map(|v| v.strip_prefix("neotales.csrf="))
            .unwrap_or(csrf)
            .to_owned();
        let session = cookies
            .iter()
            .find(|v| v.starts_with("neotales.session="))
            .expect("live session cookie");
        let cookies = format!("{session}; neotales.csrf={csrf}");
        Self {
            client,
            url: url.into(),
            cookies,
            csrf,
        }
    }
    async fn request(&self, method: Method, path: &str, body: Value, expected: u16) -> Value {
        let response = self
            .client
            .request(method, format!("{}{path}", self.url))
            .header("origin", &self.url)
            .header("cookie", &self.cookies)
            .header("x-csrf-token", &self.csrf)
            .json(&body)
            .send()
            .await
            .unwrap();
        // Never print successful credential bodies.
        let actual = response.status();
        if actual.as_u16() != expected {
            let error = if actual.is_success() {
                String::from("<successful response body omitted>")
            } else {
                response.text().await.unwrap_or_default()
            };
            panic!(
                "{path}: expected status {expected}, got {}: {error}",
                actual.as_u16()
            );
        }
        if expected == 204 {
            Value::Null
        } else {
            response.json().await.unwrap()
        }
    }
}

fn rule(caps: &[&str]) -> Value {
    // Mark 2 PolicyRule is deny_unknown_fields with every field required.
    json!({"effect":"allow","targets":["*"],"entry_ids":[],"path_patterns":[],
        "kinds":["*"],"capabilities":caps,"secret_ids":[],"secret_types":[],
        "all_tags":[],"field_keys":[],"field_ids":[]})
}

#[tokio::test]
async fn postgres_jit_live_lifecycle() {
    let Some(raw) = std::env::var("VAELGUARD_TEST_POSTGRES_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
    else {
        return;
    };
    let endpoint = url::Url::parse(&raw).expect("PostgreSQL URL");
    assert!(
        endpoint
            .host_str()
            .and_then(|host| host.parse::<std::net::IpAddr>().ok())
            .is_some_and(|ip| ip.is_loopback()),
        "live JIT requires a disposable numeric-loopback PostgreSQL cluster"
    );
    // Preserve the production endpoint, including TLS mode, in an isolated child.
    assert!(
        endpoint.fragment().is_none(),
        "JIT URLs must not contain fragments"
    );
    assert!(
        endpoint.query_pairs().count() <= 1
            && endpoint.query_pairs().all(|(key, value)| key == "sslmode"
                && matches!(
                    value.as_ref(),
                    "disable" | "require" | "verify-ca" | "verify-full"
                )),
        "only one canonical TLS option is allowed"
    );
    if std::env::var("VAELGUARD_JIT_LIVE_CHILD").as_deref() != Ok("1") {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("VAELGUARD_") {
                child.env_remove(key);
            }
        }
        assert!(
            child
                .args(["--exact", "postgres_jit_live_lifecycle", "--nocapture"])
                .env("VAELGUARD_TEST_POSTGRES_URL", endpoint.as_str())
                .env("VAELGUARD_JIT_LIVE_CHILD", "1")
                .status()
                .unwrap()
                .success(),
            "live JIT child failed"
        );
        return;
    }
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = canonical_tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let built = app_with_handles(
        Settings::new(dir.path().join("vault.sqlite"))
            .with_key([43; 32])
            .with_admin("admin@jit.test", PASSWORD)
            .with_allowed_hosts([listener.local_addr().unwrap().to_string()])
            .with_allowed_origins([url.clone()])
            .with_initial_vault_kek(KeyBytes::new([44; 32])),
    )
    .await
    .unwrap();
    let scope_id = built.vault_state.scope_id;
    let app = built.router.clone();
    let _server = Server(tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    }));
    let admin = Session::login(&url, "admin@jit.test").await;
    // Mark 2 vault smoke (SQLite-held vault data; live PostgreSQL below is
    // the JIT-provisioned target database): capabilities pin the
    // remote-server scope, CreateSecretDto writes by flat key, and
    // POST /api/v1/vg/resolve canonicalizes #password to the value.
    let caps = admin
        .request(Method::GET, "/api/v1/capabilities", Value::Null, 200)
        .await;
    assert_eq!(caps["store_format"], "remote_server", "{caps}");
    assert_eq!(caps["scope_id"], scope_id.to_string(), "{caps}");
    assert_eq!(caps["multi_tenant"], false, "{caps}");
    let smoke_vault = admin
        .request(
            Method::POST,
            "/api/v1/vaults",
            json!({"slug":"jitvault","name":"Jit Vault"}),
            201,
        )
        .await;
    let smoke_vault_id = smoke_vault["id"].as_str().unwrap();
    assert_eq!(
        smoke_vault["scope_id"],
        scope_id.to_string(),
        "{smoke_vault}"
    );
    admin
        .request(
            Method::POST,
            &format!("/api/v1/vaults/{smoke_vault_id}/secrets"),
            json!({
                "key":"db/main","create_missing_groups":true,
                "secret_type":"login","username":"jituser",
                "value":STANDARD.encode(b"jit-pg-pass"),
                "tags":[{"key":"env","value":"prod"}]
            }),
            201,
        )
        .await;
    let smoke_resolved = admin
        .request(
            Method::POST,
            "/api/v1/vg/resolve",
            json!({"uri":"vg://jitvault/db/main#password"}),
            200,
        )
        .await;
    assert_eq!(
        smoke_resolved["canonical_target"], "value",
        "{smoke_resolved}"
    );
    assert_eq!(
        STANDARD
            .decode(smoke_resolved["value_bytes"].as_str().unwrap())
            .unwrap(),
        b"jit-pg-pass",
        "{smoke_resolved}"
    );
    admin
        .request(
            Method::POST,
            "/api/v1/policies",
            json!({"name":"administrators","bind_caller":true,
            "document":{"version":1,"rules":[rule(&["admin","read_metadata","reveal_field","write","manage_access_tags","jit_request","jit_approve","jit_revoke","issue_cert","sign","revoke_cert"])]}}),
            201,
        )
        .await;
    let mut users = Vec::new();
    for (name, caps) in [
        // Approval capability makes the self-approval check meaningful: a
        // generic missing-capability denial must not be enough to pass.
        (
            "requester",
            vec!["jit_request", "jit_approve", "read_metadata"],
        ),
        ("approver", vec!["jit_approve", "read_metadata"]),
    ] {
        let email = format!("{name}@jit.test");
        let user = admin
            .request(
                Method::POST,
                "/sign-up",
                json!({"email":email,"password":PASSWORD}),
                201,
            )
            .await;
        let uid = &user["user"]["id"];
        admin
            .request(
                Method::POST,
                "/memberships",
                json!({"user_id":uid,"status":"active"}),
                201,
            )
            .await;
        admin
            .request(
                Method::POST,
                &format!("/api/v1/members/{}/roles", uid.as_str().unwrap()),
                json!({"role":"member"}),
                204,
            )
            .await;
        let policy = admin
            .request(
                Method::POST,
                "/api/v1/policies",
                json!({"name":name,"document":{"version":1,"rules":[rule(&caps)]}}),
                201,
            )
            .await;
        admin
            .request(
                Method::POST,
                &format!(
                    "/api/v1/policies/{}/bindings",
                    policy["id"].as_str().unwrap()
                ),
                json!({"principal_kind":"user","principal_id":uid}),
                201,
            )
            .await;
        users.push(Session::login(&url, &email).await);
    }
    let requester = &users[0];
    let approver = &users[1];
    let database = endpoint.path().trim_start_matches('/');
    let target = admin.request(Method::POST, "/api/v1/jit/targets", json!({
        "name":"live-postgres","credential_env":"VAELGUARD_TEST_POSTGRES_URL",
        "approval_required":true,"config":{"max_ttl_secs":300,"provider":{
            "kind":"postgres","config":{"endpoint_id":"livepg","database":database,"grant_roles":["pg_read_all_data"]}
        }}}), 201).await;
    let tid = target["id"].as_str().unwrap();
    let request = requester
        .request(
            Method::POST,
            &format!("/api/v1/jit/targets/{tid}/requests"),
            json!({"reason":"live integration verification","requested_ttl_secs":120}),
            201,
        )
        .await;
    let rid = request["id"].as_str().unwrap();
    requester
        .request(
            Method::POST,
            &format!("/api/v1/jit/requests/{rid}/approve"),
            json!({}),
            403,
        )
        .await;
    approver
        .request(
            Method::POST,
            &format!("/api/v1/jit/requests/{rid}/approve"),
            json!({}),
            200,
        )
        .await;
    let issued = requester
        .request(
            Method::POST,
            &format!("/api/v1/jit/targets/{tid}/issue"),
            json!({"ttl_secs":120,"request_id":rid}),
            201,
        )
        .await;
    let lease = issued["lease"]["id"].as_str().unwrap();
    // Capture verification panics so cleanup is awaited before propagating them.
    let material = issued.clone();
    let dynamic_endpoint = endpoint.clone();
    let verified = tokio::spawn(async move {
        assert_eq!(material["lease"]["status"], "active");
        let username = material["lease"]["external_username"].as_str().unwrap();
        let password = material["secret"].as_str().unwrap();
        let mut dynamic = dynamic_endpoint;
        dynamic.set_username(username).unwrap();
        dynamic.set_password(Some(password)).unwrap();
        // Verification explicitly permits disposable numeric-loopback plaintext.
        dynamic.set_query(Some("sslmode=disable"));
        let pool = connect_postgres_url(dynamic.as_str(), &OpenOptions::default()).unwrap();
        let mut connection = pool.acquire_async().await.expect("ephemeral role authenticates");
        let rows = connection.fetch_all_async(
            "SELECT current_user AS username, 1 AS proof, current_setting('server_version_num') AS version",
            QueryOptions::new()).await.unwrap();
        assert_eq!(rows[0].read::<String>("username").unwrap(), username);
        assert_eq!(rows[0].read::<i32>("proof").unwrap(), 1);
        let version: u32 = rows[0].read::<String>("version").unwrap().parse().unwrap();
        assert!((170_000..180_000).contains(&version), "PostgreSQL 17 required");
        drop(connection);
        drop(pool); // Post-revocation authentication must use a fresh connection.
        dynamic
    }).await;
    admin
        .request(
            Method::DELETE,
            &format!("/api/v1/jit/leases/{lease}"),
            Value::Null,
            200,
        )
        .await;
    let dynamic = verified.expect("ephemeral authentication proof failed; lease cleanup completed");
    let leases = admin
        .request(Method::GET, "/api/v1/jit/leases", Value::Null, 200)
        .await;
    assert_eq!(
        leases
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["id"] == lease)
            .unwrap()["status"],
        "revoked"
    );
    let pool = connect_postgres_url(dynamic.as_str(), &OpenOptions::default()).unwrap();
    match pool.acquire_async().await {
        Ok(_) => panic!("revoked role must not authenticate"),
        // The DBAPI connection handshake currently erases PostgreSQL's auth
        // SQLSTATE to Connection. The control below rules out a network outage.
        Err(error) => assert!(matches!(
            error.kind(),
            ErrorKind::Authentication | ErrorKind::Connection
        )),
    }
    // Positive control: a network outage must not masquerade as revocation.
    let mut control = endpoint;
    control.set_query(Some("sslmode=disable"));
    let pool = connect_postgres_url(control.as_str(), &OpenOptions::default()).unwrap();
    let mut connection = pool
        .acquire_async()
        .await
        .expect("PostgreSQL remains reachable");
    let rows = connection
        .fetch_all_async(
            "SELECT count(*)::int AS remaining FROM pg_roles WHERE rolname = ?1",
            QueryOptions::new().indexed([neotales_dbapi::Parameter::new(
                neotales_dbapi::DbType::Text,
                neotales_dbapi::Value::Text(
                    issued["lease"]["external_username"]
                        .as_str()
                        .unwrap()
                        .into(),
                ),
            )
            .unwrap()]),
        )
        .await
        .unwrap();
    assert_eq!(
        rows[0].read::<i32>("remaining").unwrap(),
        0,
        "ephemeral role was dropped"
    );
}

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
