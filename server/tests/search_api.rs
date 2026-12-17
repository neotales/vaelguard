//! Mark 2 cross-vault search: filters, authorized facets/totals, status surfaces,
//! and remote-backend hits that never leak unauthorized items or secret values.
#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines)]

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tower::ServiceExt as _;
use vaelguard_core::{Id, KeyBytes, KeyUsage as CoreKeyUsage};
use vaelguard_server::{
    BuiltApp, ExternalBackendSettings, ServerConfig, Settings, app_with_handles,
};

const PASSWORD: &str = "search-fixture-passphrase-123";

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

    async fn raw(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut request = Request::builder()
            .method(method.clone())
            .uri(path)
            .header("host", "127.0.0.1:8787")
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
        let payload = body.map_or_else(String::new, |v| v.to_string());
        let response = self
            .app
            .clone()
            .oneshot(
                request
                    .header("content-type", "application/json")
                    .body(Body::from(payload))
                    .unwrap(),
            )
            .await
            .unwrap();
        for cookie in response.headers().get_all(header::SET_COOKIE) {
            let pair = cookie.to_str().unwrap().split(';').next().unwrap();
            if let Some(v) = pair.strip_prefix("neotales.session=")
                && !v.is_empty()
            {
                self.session = v.into();
            }
            if let Some(v) = pair.strip_prefix("neotales.csrf=")
                && !v.is_empty()
            {
                self.csrf = v.into();
            }
        }
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        (status, headers, bytes)
    }

    async fn call(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, Value) {
        let (status, headers, bytes) = self.raw(method, path, body).await;
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, value)
    }

    async fn ok(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Value>,
        expected: StatusCode,
    ) -> Value {
        let (status, _headers, value) = self.call(method.clone(), path, body).await;
        assert_eq!(status, expected, "{method} {path}: {value}");
        value
    }

    async fn login(&mut self, email: &str) {
        self.raw(Method::GET, "/session", None).await;
        self.ok(
            Method::POST,
            "/sign-in",
            Some(json!({"email":email,"password":PASSWORD})),
            StatusCode::OK,
        )
        .await;
    }

    async fn search(&mut self, query: &str) -> Value {
        self.ok(
            Method::GET,
            &format!("/api/v1/search{query}"),
            None,
            StatusCode::OK,
        )
        .await
    }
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

fn b64_text(text: &str) -> String {
    STANDARD.encode(text.as_bytes())
}

fn b64_bytes(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn facet(response: &Value, facet_name: &str, key: &str) -> u64 {
    response["facets"][facet_name][key].as_u64().unwrap_or(0)
}

fn total(response: &Value) -> u64 {
    response["total"].as_u64().unwrap()
}

fn hit_keys(response: &Value) -> Vec<String> {
    response["hits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|hit| hit["key"].as_str().unwrap().to_owned())
        .collect()
}

#[allow(clippy::needless_pass_by_value)]
fn policy_rule(effect: &str, targets: Value, capabilities: &[&str]) -> Value {
    json!({
        "effect": effect,
        "targets": targets,
        "entry_ids": [],
        "path_patterns": [],
        "kinds": ["*"],
        "capabilities": capabilities,
        "secret_ids": [],
        "secret_types": [],
        "all_tags": [],
        "field_keys": [],
        "field_ids": []
    })
}

async fn create_user(admin: &mut Client, email: &str) -> Id {
    let user = admin
        .ok(
            Method::POST,
            "/sign-up",
            Some(json!({"email":email,"password":PASSWORD})),
            StatusCode::CREATED,
        )
        .await;
    let uid: Id = serde_json::from_value(user["user"]["id"].clone()).unwrap();
    admin
        .ok(
            Method::POST,
            "/memberships",
            Some(json!({"user_id":uid,"status":"active"})),
            StatusCode::CREATED,
        )
        .await;
    admin
        .ok(
            Method::POST,
            &format!("/api/v1/members/{uid}/roles"),
            Some(json!({"role":"member"})),
            StatusCode::NO_CONTENT,
        )
        .await;
    uid
}

async fn boot(
    db_name: &str,
    backends: Vec<ExternalBackendSettings>,
) -> (tempfile::TempDir, BuiltApp) {
    let dir = canonical_tempdir().unwrap();
    let mut config = ServerConfig::default();
    config.rate_limits.enabled = false;
    config.backends = backends;
    let built = app_with_handles(
        Settings::new(dir.path().join(db_name))
            .with_key([51; 32])
            .with_admin("owner@example.test", PASSWORD)
            .with_initial_vault_kek(KeyBytes::new([52; 32]))
            .with_server_config(config),
    )
    .await
    .unwrap();
    (dir, built)
}

async fn make_secret(client: &mut Client, vault_id: &str, body: Value) -> Value {
    client
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets"),
            Some(body),
            StatusCode::CREATED,
        )
        .await
}

fn ssh_private_pem() -> String {
    let body = vaelguard_seal::generate_key(
        vaelguard_core::KeyKind::Ed25519,
        CoreKeyUsage::Ssh,
        "search@host",
        false,
    )
    .unwrap();
    let vaelguard_core::KeyBodyFormat::Unified(material) = body.format else {
        panic!("expected unified ssh key")
    };
    vaelguard_seal::encrypt_openssh_private_key_with_rounds(&material, None, 4, false)
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn native_filters_facets_and_status_surfaces() {
    let (_dir, built) = boot("search.sqlite", Vec::new()).await;
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;

    // Capabilities pin the Mark 2 single-instance scope for this deployment.
    let caps = admin
        .ok(Method::GET, "/api/v1/capabilities", None, StatusCode::OK)
        .await;
    assert_eq!(caps["store_format"], "remote_server");
    assert_eq!(caps["scope_id"], built.vault_state.scope_id.to_string());
    assert_eq!(caps["multi_tenant"], false);
    let status = admin
        .ok(Method::GET, "/api/v1/system/status", None, StatusCode::OK)
        .await;
    assert_eq!(status["db_mode"], "shared");

    let alpha = admin
        .ok(
            Method::POST,
            "/api/v1/vaults",
            Some(json!({"slug":"alpha","name":"Alpha"})),
            StatusCode::CREATED,
        )
        .await;
    let alpha_id = alpha["id"].as_str().unwrap().to_owned();
    let beta = admin
        .ok(
            Method::POST,
            "/api/v1/vaults",
            Some(json!({"slug":"beta","name":"Beta"})),
            StatusCode::CREATED,
        )
        .await;
    let beta_id = beta["id"].as_str().unwrap().to_owned();

    let prod = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{alpha_id}/groups"),
            Some(json!({"name":"Prod","slug":"prod"})),
            StatusCode::CREATED,
        )
        .await;
    let staging = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{alpha_id}/groups"),
            Some(json!({"name":"Staging","slug":"staging"})),
            StatusCode::CREATED,
        )
        .await;
    let staging_id = staging["id"].as_str().unwrap().to_owned();
    let _prod_id = prod["id"].as_str().unwrap().to_owned();

    // A1..B2: five live secrets across two vaults, two groups, three types.
    make_secret(
        &mut admin,
        &alpha_id,
        json!({
            "key":"prod/db-main","create_missing_groups":false,
            "secret_type":"login",
            "url":"https://db.example.com/login","username":"alice@db.example.com",
            "value":b64_text("a1-secret-value"),
            "tags":[{"key":"env","value":"prod"},{"key":"team","value":"core"}],
            "fields":[{"name":"host_hint","type_hint":"text","encrypted":false,"value":"hidden-host-hint"}]
        }),
    )
    .await;
    make_secret(
        &mut admin,
        &alpha_id,
        json!({
            "leaf_key":"db-replica","secret_type":"login",
            "url":"https://db.example.com/replica","username":"bob@db.example.com",
            "value":b64_text("a2-secret-value"),"tags":["env=prod"]
        }),
    )
    .await;
    let pem = ssh_private_pem();
    make_secret(
        &mut admin,
        &alpha_id,
        json!({
            "group_id":staging_id,"leaf_key":"ssh-key","secret_type":"ssh",
            "username":"deploy","value":b64_text(&pem),
            "tags":[{"key":"env","value":"dev"},{"key":"team","value":"core"}]
        }),
    )
    .await;
    make_secret(
        &mut admin,
        &beta_id,
        json!({
            "leaf_key":"api-token","secret_type":"api_key",
            "url":"https://api.example.com/v1","username":"svc",
            "value":b64_text("b1-secret-value"),
            "tags":[{"key":"env","value":"prod"},{"key":"team","value":"core"}]
        }),
    )
    .await;
    make_secret(
        &mut admin,
        &beta_id,
        json!({
            "leaf_key":"web-login","secret_type":"login",
            "url":"https://example.com/login","username":"carol@example.com",
            "value":b64_text("b2-secret-value"),"tags":[{"key":"env","value":"dev"}]
        }),
    )
    .await;

    // Standalone cert + public key also surface in unfiltered search.
    let cert = rcgen::generate_simple_self_signed(vec!["web-cert".into()]).unwrap();
    admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{alpha_id}/certs"),
            Some(json!({
                "name":"web-cert","encoding":"der",
                "subject":"CN=web-cert","issuer":"CN=test-issuer","serial":"0123",
                "not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z",
                "leaf":b64_bytes(cert.cert.der())
            })),
            StatusCode::CREATED,
        )
        .await;
    admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{alpha_id}/keys"),
            Some(json!({
                "name":"signing-key","key_usage":"signing","key_kind":"ed25519",
                "visibility":"public","algorithm":"ed25519",
                "public_blob":b64_bytes(b"public-key-blob-bytes"),
                "comment":"searchable-comment"
            })),
            StatusCode::CREATED,
        )
        .await;

    let all = admin.search("").await;
    // Includes the bootstrapped Personal vault sample login.
    assert_eq!(total(&all), 8, "{all}");
    assert_eq!(facet(&all, "secret_types", "login"), 4);
    assert_eq!(facet(&all, "secret_types", "ssh"), 1);
    assert_eq!(facet(&all, "secret_types", "api_key"), 1);
    assert_eq!(facet(&all, "secret_types", "cert"), 1);
    assert_eq!(facet(&all, "secret_types", "key"), 1);
    assert_eq!(facet(&all, "vaults", "alpha"), 5);
    assert_eq!(facet(&all, "vaults", "beta"), 2);
    assert_eq!(facet(&all, "vaults", "personal"), 1);
    assert_eq!(facet(&all, "kinds", "secret"), 6);
    assert_eq!(facet(&all, "kinds", "cert"), 1);
    assert_eq!(facet(&all, "kinds", "key"), 1);
    assert_eq!(facet(&all, "tags", "env=prod"), 3);
    assert_eq!(facet(&all, "tags", "team=core"), 3);
    assert_eq!(facet(&all, "tags", "env=dev"), 2);
    // Search hits are metadata only: no sealed values, no plain custom fields.
    let serialized = all.to_string();
    for banned in [
        "a1-secret-value",
        "a2-secret-value",
        "b1-secret-value",
        "b2-secret-value",
        "hidden-host-hint",
        "BEGIN OPENSSH",
        &b64_text("a1-secret-value"),
    ] {
        assert!(!serialized.contains(banned), "search leaked {banned}");
    }

    let by_type = admin.search("?secret_type=login").await;
    assert_eq!(total(&by_type), 4);
    assert_eq!(facet(&by_type, "secret_types", "login"), 4);
    let by_tag = admin.search("?tag=env%3Dprod").await;
    assert_eq!(total(&by_tag), 3);
    let mut keys = hit_keys(&by_tag);
    keys.sort_unstable();
    assert_eq!(keys, ["api-token", "db-replica", "prod/db-main"]);
    assert_eq!(total(&admin.search("?tag=env%3Ddev").await), 2);
    assert_eq!(total(&admin.search("?tag=team").await), 3);
    assert_eq!(total(&admin.search("?tag=env%3Dstaging").await), 0);

    let by_origin = admin
        .search("?url_origin=https%3A%2F%2Fdb.example.com")
        .await;
    assert_eq!(total(&by_origin), 2);

    let by_group = admin.search("?group=prod").await;
    assert_eq!(total(&by_group), 1);
    assert_eq!(hit_keys(&by_group), ["prod/db-main"]);
    assert_eq!(total(&admin.search("?group=root").await), 4);
    let by_group_id = admin.search(&format!("?group={staging_id}")).await;
    assert_eq!(total(&by_group_id), 1);
    assert_eq!(hit_keys(&by_group_id), ["staging/ssh-key"]);

    assert_eq!(total(&admin.search("?q=db").await), 2);
    let by_q_user = admin.search("?q=ALICE").await;
    assert_eq!(total(&by_q_user), 1);
    assert_eq!(by_q_user["hits"][0]["matched_fields"], json!(["username"]));
    assert_eq!(total(&admin.search("?kind=login").await), 4);
    assert_eq!(total(&admin.search("?kind=cert").await), 1);
    assert_eq!(total(&admin.search("?kind=key").await), 1);
    assert_eq!(total(&admin.search("?kind=secret").await), 6);
    assert_eq!(total(&admin.search("?vault=alpha").await), 5);
    assert_eq!(total(&admin.search(&format!("?vault={beta_id}")).await), 2);
    // A backend filter excludes native vaults; this boot mounts no remotes.
    assert_eq!(total(&admin.search("?backend=remote1").await), 0);
    assert_eq!(total(&admin.search("?status=live").await), 8);
    assert_eq!(total(&admin.search("?status=disabled").await), 0);

    // Pagination truncates hits after facets/total are computed.
    let page = admin.search("?status=live&limit=2").await;
    assert_eq!(page["hits"].as_array().unwrap().len(), 2);
    assert_eq!(total(&page), 8);
    assert_eq!(facet(&page, "vaults", "alpha"), 5);

    // Invalid queries fail closed.
    for bad in [
        "?unknown=true",
        "?q=%00",
        "?limit=0",
        "?limit=201",
        "?kind=bogus",
    ] {
        let (status, _headers, _value) = admin
            .call(Method::GET, &format!("/api/v1/search{bad}"), None)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }

    // Status surfaces: disabled / expired / expiring-soon / trashed.
    make_secret(
        &mut admin,
        &alpha_id,
        json!({"leaf_key":"disabled-item","secret_type":"login","value":b64_text("d-value"),"disabled":true}),
    )
    .await;
    make_secret(
        &mut admin,
        &alpha_id,
        json!({"leaf_key":"expired-item","secret_type":"login","value":b64_text("e-value"),"expires_at":"2020-01-01T00:00:00Z"}),
    )
    .await;
    let soon_ts = vaelguard_core::format_rfc3339_micros(
        vaelguard_core::floor_micros(
            vaelguard_core::Timestamp::now_utc() + time::Duration::days(2),
        )
        .unwrap(),
    )
    .unwrap();
    make_secret(
        &mut admin,
        &alpha_id,
        json!({"leaf_key":"expiring-soon","secret_type":"login","value":b64_text("s-value"),"expires_at":soon_ts}),
    )
    .await;
    let trashed = make_secret(
        &mut admin,
        &alpha_id,
        json!({"leaf_key":"trashed-item","secret_type":"login","value":b64_text("t-value")}),
    )
    .await;
    admin
        .ok(
            Method::DELETE,
            &format!(
                "/api/v1/vaults/{alpha_id}/secrets/{}",
                trashed["secret"]["id"].as_str().unwrap()
            ),
            None,
            StatusCode::OK,
        )
        .await;

    assert_eq!(
        hit_keys(&admin.search("?status=disabled").await),
        ["disabled-item"]
    );
    assert_eq!(
        hit_keys(&admin.search("?status=expired").await),
        ["expired-item"]
    );
    assert_eq!(
        hit_keys(&admin.search("?status=trashed").await),
        ["trashed-item"]
    );
    assert_eq!(total(&admin.search("?status=live").await), 9);
    assert_eq!(total(&admin.search("?vault=alpha&status=live").await), 6);
    let expiring = admin.search("?expiring_within_days=5").await;
    assert_eq!(hit_keys(&expiring), ["expiring-soon"]);
    assert_eq!(
        total(&admin.search("?expiring_within_days=5&status=live").await),
        1
    );
    let sorted = admin.search("?expiring_within_days=5&sort=expiry").await;
    assert_eq!(sorted["hits"][0]["key"], "expiring-soon");
}

#[tokio::test]
async fn authorized_facets_and_backend_hits_never_count_unauthorized_items() {
    let backends = vec![ExternalBackendSettings {
        name: "remote1".into(),
        kind: "memory".into(),
        allow_writes: true,
        ..ExternalBackendSettings::default()
    }];
    let (_dir, built) = boot("search-authz.sqlite", backends).await;
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;

    // Root policy first: first live policy must bind the caller with Admin.
    admin
        .ok(
            Method::POST,
            "/api/v1/policies",
            Some(json!({
                "name":"root","bind_caller":true,
                "document":{"version":1,"rules":[
                    policy_rule("allow", json!(["*"]), &["admin","read_metadata","reveal_field","write","delete","download_attachment","read_history","ssh_sign","manage_access_tags","share"])
                ]}
            })),
            StatusCode::CREATED,
        )
        .await;

    let vault = admin
        .ok(
            Method::POST,
            "/api/v1/vaults",
            Some(json!({"slug":"alpha","name":"Alpha"})),
            StatusCode::CREATED,
        )
        .await;
    let vault_id = vault["id"].as_str().unwrap().to_owned();

    let visible = make_secret(
        &mut admin,
        &vault_id,
        json!({
            "leaf_key":"visible-item","secret_type":"login","username":"visible-user",
            "value":b64_text("visible-secret-value"),"tags":[{"key":"env","value":"dev"}]
        }),
    )
    .await;
    let visible_id = visible["secret"]["id"].as_str().unwrap().to_owned();
    make_secret(
        &mut admin,
        &vault_id,
        json!({
            "leaf_key":"hidden-item","secret_type":"login","username":"hidden-user",
            "value":b64_text("hidden-secret-value"),
            "tags":[{"key":"env","value":"prod"},{"key":"team","value":"core"}],
            "fields":[{"name":"host_hint","type_hint":"text","encrypted":false,"value":"hidden-host-hint"}]
        }),
    )
    .await;
    make_secret(
        &mut admin,
        &vault_id,
        json!({
            "leaf_key":"hidden-ssh","secret_type":"api_key",
            "value":b64_text("hidden-api-value"),
            "tags":[{"key":"env","value":"prod"}]
        }),
    )
    .await;

    // Seed the mounted remote backend through its write route (root policy above).
    for path in ["r-visible", "r-other"] {
        admin
            .ok(
                Method::PUT,
                &format!("/api/v1/backends/remote1/items/{path}"),
                Some(json!({"value":"remote-fixture-value"})),
                StatusCode::NO_CONTENT,
            )
            .await;
    }

    let admin_all = admin.search("?vault=alpha").await;
    assert_eq!(total(&admin_all), 3);
    assert_eq!(facet(&admin_all, "tags", "env=prod"), 2);

    // Alice may read only the visible secret natively, plus remote1 reads.
    let alice_id = create_user(&mut admin, "alice@example.test").await;
    let alice_policy = admin
        .ok(
            Method::POST,
            "/api/v1/policies",
            Some(json!({
                "name":"alice-search",
                "document":{"version":1,"rules":[
                    {
                        "effect":"allow","targets":["*"],"entry_ids":[visible_id],
                        "path_patterns":[],"kinds":["secret"],
                        "capabilities":["read_metadata"],"secret_ids":[],"secret_types":[],
                        "all_tags":[],"field_keys":[],"field_ids":[]
                    },
                    policy_rule("allow", json!(["backend:remote1"]), &["read_metadata"])
                ]}
            })),
            StatusCode::CREATED,
        )
        .await;
    admin
        .ok(
            Method::POST,
            &format!(
                "/api/v1/policies/{}/bindings",
                alice_policy["id"].as_str().unwrap()
            ),
            Some(json!({"principal_kind":"user","principal_id":alice_id})),
            StatusCode::CREATED,
        )
        .await;

    // Bob is authenticated but bound to no policy at all (unprivileged).
    create_user(&mut admin, "bob@example.test").await;

    let mut alice = Client::new(built.router.clone());
    alice.login("alice@example.test").await;
    let alice_vault = alice.search("?vault=alpha").await;
    assert_eq!(total(&alice_vault), 1, "{alice_vault}");
    assert_eq!(hit_keys(&alice_vault), ["visible-item"]);
    assert_eq!(facet(&alice_vault, "secret_types", "login"), 1);
    assert_eq!(facet(&alice_vault, "secret_types", "api_key"), 0);
    assert_eq!(facet(&alice_vault, "tags", "env=dev"), 1);
    assert_eq!(facet(&alice_vault, "tags", "env=prod"), 0);
    assert_eq!(facet(&alice_vault, "tags", "team=core"), 0);
    assert_eq!(facet(&alice_vault, "vaults", "alpha"), 1);
    assert_eq!(facet(&alice_vault, "kinds", "secret"), 1);

    // A tag filter matching only unauthorized items must not leak them
    // through total or facets.
    let alice_prod = alice.search("?tag=env%3Dprod").await;
    assert_eq!(total(&alice_prod), 0);
    assert_eq!(
        alice_prod["hits"].as_array().unwrap().as_slice(),
        &[] as &[Value]
    );
    for facet_name in ["secret_types", "tags", "vaults", "kinds"] {
        assert_eq!(
            alice_prod["facets"][facet_name].as_object().unwrap().len(),
            0,
            "{facet_name}: {alice_prod}"
        );
    }
    // Text matches against unauthorized items likewise count nothing.
    assert_eq!(total(&alice.search("?q=hidden").await), 0);
    let serialized = alice_vault.to_string();
    for banned in ["hidden-secret-value", "hidden-host-hint", "hidden-item"] {
        assert!(!serialized.contains(banned), "alice search leaked {banned}");
    }

    // Remote hits: Alice's backend policy admits both items; Bob gets none.
    let alice_remote = alice.search("?backend=remote1").await;
    assert_eq!(total(&alice_remote), 2, "{alice_remote}");
    assert_eq!(facet(&alice_remote, "vaults", "remote1"), 2);
    assert_eq!(facet(&alice_remote, "kinds", "secret"), 2);
    assert!(!alice_remote.to_string().contains("remote-fixture-value"));

    let alice_everywhere = alice.search("").await;
    assert_eq!(total(&alice_everywhere), 3, "{alice_everywhere}");
    assert_eq!(facet(&alice_everywhere, "vaults", "alpha"), 1);
    assert_eq!(facet(&alice_everywhere, "vaults", "remote1"), 2);

    let mut bob = Client::new(built.router.clone());
    bob.login("bob@example.test").await;
    let bob_vault = bob.search("?vault=alpha").await;
    assert_eq!(total(&bob_vault), 0);
    assert_eq!(
        bob_vault["hits"].as_array().unwrap().as_slice(),
        &[] as &[Value]
    );
    for facet_name in ["secret_types", "tags", "vaults", "kinds"] {
        assert_eq!(
            bob_vault["facets"][facet_name].as_object().unwrap().len(),
            0,
            "{facet_name}: {bob_vault}"
        );
    }
    assert_eq!(total(&bob.search("?backend=remote1").await), 0);
    assert_eq!(total(&bob.search("").await), 0);
}

#[tokio::test]
async fn passkey_search_excludes_secret_whose_passkey_field_is_denied() {
    let (_dir, built) = boot("search-passkey.sqlite", Vec::new()).await;
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;

    // Root policy bound to the admin caller first.
    admin
        .ok(
            Method::POST,
            "/api/v1/policies",
            Some(json!({
                "name":"root","bind_caller":true,
                "document":{"version":1,"rules":[
                    policy_rule("allow", json!(["*"]), &["admin","read_metadata","reveal_field","write","delete","download_attachment","read_history","ssh_sign","manage_access_tags","share"])
                ]}
            })),
            StatusCode::CREATED,
        )
        .await;

    let vault = admin
        .ok(
            Method::POST,
            "/api/v1/vaults",
            Some(json!({"slug":"alpha","name":"Alpha"})),
            StatusCode::CREATED,
        )
        .await;
    let vault_id = vault["id"].as_str().unwrap().to_owned();
    let secret = make_secret(
        &mut admin,
        &vault_id,
        json!({
            "leaf_key":"passkey-item","secret_type":"login","username":"pk-user",
            "value":b64_text("pk-secret-value"),
            "fields":[{"name":"passkey","type_hint":"passkey","encrypted":true,"value":"passkey-credential-fixture"}]
        }),
    )
    .await;
    let secret_id = secret["secret"]["id"].as_str().unwrap().to_owned();

    // Admin (root allow) sees the passkey hit.
    let admin_pk = admin.search("?kind=passkey").await;
    assert_eq!(total(&admin_pk), 1, "{admin_pk}");
    assert_eq!(hit_keys(&admin_pk), ["passkey-item"]);

    // Alice: general read_metadata on the secret, but an explicit
    // field-level deny on the canonical `passkey` custom field.
    let alice_id = create_user(&mut admin, "alice@example.test").await;
    let allow_policy = admin
        .ok(
            Method::POST,
            "/api/v1/policies",
            Some(json!({
                "name":"alice-read",
                "document":{"version":1,"rules":[
                    {
                        "effect":"allow","targets":["*"],"entry_ids":[secret_id],
                        "path_patterns":[],"kinds":["secret"],
                        "capabilities":["read_metadata"],"secret_ids":[],"secret_types":[],
                        "all_tags":[],"field_keys":[],"field_ids":[]
                    }
                ]}
            })),
            StatusCode::CREATED,
        )
        .await;
    admin
        .ok(
            Method::POST,
            &format!(
                "/api/v1/policies/{}/bindings",
                allow_policy["id"].as_str().unwrap()
            ),
            Some(json!({"principal_kind":"user","principal_id":alice_id})),
            StatusCode::CREATED,
        )
        .await;
    let mut deny_rule = policy_rule("deny", json!(["*"]), &["read_metadata"]);
    deny_rule["entry_ids"] = json!([secret_id]);
    deny_rule["field_keys"] = json!(["passkey"]);
    let deny_policy = admin
        .ok(
            Method::POST,
            "/api/v1/policies",
            Some(json!({
                "name":"alice-passkey-deny",
                "document":{"version":1,"rules":[deny_rule]}
            })),
            StatusCode::CREATED,
        )
        .await;
    admin
        .ok(
            Method::POST,
            &format!(
                "/api/v1/policies/{}/bindings",
                deny_policy["id"].as_str().unwrap()
            ),
            Some(json!({"principal_kind":"user","principal_id":alice_id})),
            StatusCode::CREATED,
        )
        .await;

    let mut alice = Client::new(built.router.clone());
    alice.login("alice@example.test").await;
    // General metadata search still sees the secret...
    let general = alice.search("?vault=alpha").await;
    assert_eq!(total(&general), 1, "{general}");
    // ...but kind=passkey must authorize the passkey field target first:
    // zero hits, zero total, and empty facets.
    let pk = alice.search("?kind=passkey").await;
    assert_eq!(total(&pk), 0, "{pk}");
    assert_eq!(pk["hits"].as_array().unwrap().as_slice(), &[] as &[Value]);
    for facet_name in ["secret_types", "tags", "vaults", "kinds"] {
        assert_eq!(
            pk["facets"][facet_name].as_object().unwrap().len(),
            0,
            "{facet_name}: {pk}"
        );
    }
    assert!(!pk.to_string().contains("passkey-item"));
}
