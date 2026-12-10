//! Named policy persistence, administration, and native item enforcement.
#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines)]

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tower::ServiceExt as _;
use vaelguard_core::Id;
use vaelguard_server::{AuthMode, AuthSettings, Settings, app_with};

struct Client {
    app: Router,
    session: String,
    csrf: String,
    bearer: Option<&'static str>,
}

impl Client {
    fn new(app: Router) -> Self {
        Self {
            app,
            session: String::new(),
            csrf: String::new(),
            bearer: None,
        }
    }
    async fn req(&mut self, method: Method, path: &str, body: Value) -> (StatusCode, Value) {
        let unsafe_method = method != Method::GET;
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "127.0.0.1:8787");
        if let Some(token) = self.bearer {
            request = request.header("authorization", format!("Bearer {token}"));
        } else if !self.session.is_empty() || !self.csrf.is_empty() {
            request = request.header(
                "cookie",
                format!(
                    "neotales.session={}; neotales.csrf={}",
                    self.session, self.csrf
                ),
            );
        }
        if unsafe_method {
            request = request
                .header("origin", "http://127.0.0.1:8787")
                .header("x-csrf-token", &self.csrf);
        }
        let data = if body.is_null() {
            String::new()
        } else {
            body.to_string()
        };
        let response = self
            .app
            .clone()
            .oneshot(
                request
                    .header("content-type", "application/json")
                    .body(Body::from(data))
                    .unwrap(),
            )
            .await
            .unwrap();
        for cookie in response.headers().get_all(header::SET_COOKIE) {
            let pair = cookie.to_str().unwrap().split(';').next().unwrap();
            if let Some(value) = pair.strip_prefix("neotales.session=")
                && !value.is_empty()
            {
                self.session = value.into();
            }
            if let Some(value) = pair.strip_prefix("neotales.csrf=")
                && !value.is_empty()
            {
                self.csrf = value.into();
            }
        }
        if path.starts_with("/api/v1") {
            assert_eq!(
                response.headers().get(header::CACHE_CONTROL).unwrap(),
                "no-store"
            );
        }
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
    async fn ok(&mut self, method: Method, path: &str, body: Value, expected: StatusCode) -> Value {
        let (status, response) = self.req(method, path, body).await;
        assert_eq!(status, expected, "{path}: {response}");
        response
    }
    async fn login(&mut self, email: &str) {
        self.req(Method::GET, "/session", Value::Null).await;
        self.ok(
            Method::POST,
            "/sign-in",
            json!({"email": email, "password":"policy-test-passphrase-123"}),
            StatusCode::OK,
        )
        .await;
    }
}

fn rule(effect: &str, targets: Value, entries: Value, capabilities: Value) -> Value {
    let mut value = json!({"effect":effect, "path_patterns":[], "kinds":["*"]});
    value["targets"] = targets;
    value["entry_ids"] = entries;
    value["capabilities"] = capabilities;
    value
}

fn payload(path: &str, version: Option<u64>) -> Value {
    // Public, non-secret fixture bytes ("fixture") encoded for the existing wire API.
    let mut body =
        json!({"path":path, "payload":{"kind":"secret","mode":"opaque","value":"Zml4dHVyZQ=="}});
    if let Some(version) = version {
        body["expected_row_version"] = json!(version);
    }
    body
}

async fn member(admin: &mut Client, email: &str) -> (Id, Value) {
    let user = admin
        .ok(
            Method::POST,
            "/sign-up",
            json!({"email":email,"password":"policy-test-passphrase-123"}),
            StatusCode::CREATED,
        )
        .await;
    let id: Id = serde_json::from_value(user["user"]["id"].clone()).unwrap();
    let membership = admin
        .ok(
            Method::POST,
            "/memberships",
            json!({"user_id":id,"status":"active"}),
            StatusCode::CREATED,
        )
        .await;
    admin
        .ok(
            Method::POST,
            &format!("/api/v1/members/{id}/roles"),
            json!({"role":"member"}),
            StatusCode::NO_CONTENT,
        )
        .await;
    (id, membership)
}

async fn external_provider() -> (AuthSettings, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let mock = Router::new().route(
        "/forward-auth",
        axum::routing::get(|| async {
            [
                ("x-vaelspire-auth-method", "session"),
                ("x-vaelspire-user-id", "external"),
                ("x-vaelspire-tenant-id", "org"),
                ("x-vaelspire-groups", "PolicyReaders"),
                ("x-vaelspire-is-bot", "false"),
            ]
        }),
    );
    let task = tokio::spawn(async move {
        axum::serve(listener, mock).await.unwrap();
    });
    (
        AuthSettings {
            mode: AuthMode::Hybrid,
            vaelspire_url: Some(url.clone()),
            vaelspire_issuer: Some(url.clone()),
            vaelspire_audience: Some("vaelguard".into()),
            vaelspire_allow_loopback_http: true,
            vaelspire_forward_auth_url: Some(format!("{url}/forward-auth")),
            ..AuthSettings::default()
        },
        task,
    )
}

#[tokio::test]
async fn exact_three_vault_scenario_user_and_standalone_group() {
    let (auth, provider) = external_provider().await;
    let dir = canonical_tempdir().unwrap();
    let db = dir.path().join("policies.sqlite");
    let app = app_with(
        Settings::new(&db)
            .with_key([41; 32])
            .with_admin("owner@example.test", "policy-test-passphrase-123")
            .with_auth(auth),
    )
    .await
    .unwrap();
    let mut admin = Client::new(app.clone());
    admin.login("owner@example.test").await;
    admin
        .ok(
            Method::POST,
            "/api/v1/system/unlock",
            json!({"kek_hex":"42".repeat(32)}),
            StatusCode::OK,
        )
        .await;
    let (user_id, _) = member(&mut admin, "user@example.test").await;
    let (_, membership) = member(&mut admin, "group@example.test").await;
    let group = admin
        .ok(
            Method::POST,
            "/groups",
            json!({"name":"policy-readers"}),
            StatusCode::CREATED,
        )
        .await;
    let group_id = group["id"].clone();
    admin
        .ok(
            Method::POST,
            &format!("/groups/{}/members", group_id.as_str().unwrap()),
            json!({"membership_id": membership["id"]}),
            StatusCode::NO_CONTENT,
        )
        .await;

    let mut users = vec![Client::new(app.clone()), Client::new(app.clone())];
    users[0].login("user@example.test").await;
    users[1].login("group@example.test").await;
    let mut external = Client::new(app.clone());
    external.bearer = Some("external-session");
    users.push(external);
    let mut vaults = Vec::new();
    let mut entries = Vec::new();
    for name in ["vault1", "vault2", "vault3"] {
        let vault = admin
            .ok(
                Method::POST,
                "/api/v1/vaults",
                json!({"slug":name,"name":name,"encryption_mode":"server_sealed"}),
                StatusCode::CREATED,
            )
            .await;
        let id = vault["id"].as_str().unwrap().to_owned();
        for path in ["x", "y", "z", "a", "b", "u"] {
            let entry = admin
                .ok(
                    Method::POST,
                    &format!("/api/v1/vaults/{id}/secrets"),
                    payload(path, None),
                    StatusCode::CREATED,
                )
                .await;
            entries.push((id.clone(), path, entry["id"].as_str().unwrap().to_owned()));
        }
        vaults.push(id);
    }
    // Zero-policy compatibility: owner reads, ungranted member cannot.
    admin
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{}/secrets/{}", entries[0].0, entries[0].2),
            Value::Null,
            StatusCode::OK,
        )
        .await;
    users[0]
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{}/secrets/{}", entries[0].0, entries[0].2),
            Value::Null,
            StatusCode::FORBIDDEN,
        )
        .await;
    // First policy must atomically bind the creator with unrestricted policy administration.
    let root_doc = json!({"version":1,"rules":[rule("allow",json!(["*"]),json!([]),json!(["admin","read","reveal","write","delete"]))]});
    admin
        .ok(
            Method::POST,
            "/api/v1/policies",
            json!({"name":"unsafe-root","document":root_doc}),
            StatusCode::FORBIDDEN,
        )
        .await;
    let root = admin
        .ok(
            Method::POST,
            "/api/v1/policies",
            json!({"name":"root","document":root_doc,"bind_caller":true}),
            StatusCode::CREATED,
        )
        .await;
    let read_ids = entries
        .iter()
        .filter(|(_, p, _)| ["x", "y", "z"].contains(p))
        .map(|(_, _, id)| id)
        .collect::<Vec<_>>();
    let write_ids = entries
        .iter()
        .filter(|(_, p, _)| ["a", "b"].contains(p))
        .map(|(_, _, id)| id)
        .collect::<Vec<_>>();
    // Mix UUID and slug targets; vault2 is accessible solely by its slug rule.
    let targets = json!([
        format!("vault:{}", vaults[0]),
        "slug:vault2",
        format!("vault:{}", vaults[2])
    ]);
    let document = json!({"version":1,"rules":[
        rule("allow",targets.clone(),json!(read_ids),json!(["read","reveal"])),
        rule("allow",targets,json!(write_ids),json!(["read","reveal","write"])),
        rule("allow",json!(["backend:remote"]),json!(["external"]),json!(["read"]))
    ]});
    let policy = admin
        .ok(
            Method::POST,
            "/api/v1/policies",
            json!({"name":"entry-access","document":document}),
            StatusCode::CREATED,
        )
        .await;
    let policy_id = policy["id"].as_str().unwrap();
    for binding in [
        json!({"principal_kind":"user","principal_id":user_id}),
        json!({"principal_kind":"group","principal_id":group_id}),
        json!({"principal_kind":"group","external_name":"PolicyReaders"}),
    ] {
        admin
            .ok(
                Method::POST,
                &format!("/api/v1/policies/{policy_id}/bindings"),
                binding,
                StatusCode::CREATED,
            )
            .await;
    }
    for client in &mut users {
        let list = client
            .ok(Method::GET, "/api/v1/vaults", Value::Null, StatusCode::OK)
            .await;
        assert_eq!(list["vaults"].as_array().unwrap().len(), 3);
        for vault in &vaults {
            let list = client
                .ok(
                    Method::GET,
                    &format!("/api/v1/vaults/{vault}/items"),
                    Value::Null,
                    StatusCode::OK,
                )
                .await;
            assert_eq!(list["items"].as_array().unwrap().len(), 5);
        }
        for (vault, path, id) in &entries {
            let url = format!("/api/v1/vaults/{vault}/secrets/{id}");
            let permitted = *path != "u";
            let expected = if permitted {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            };
            let entry = client.ok(Method::GET, &url, Value::Null, expected).await;
            client
                .ok(
                    Method::POST,
                    &format!("{url}/reveal"),
                    Value::Null,
                    expected,
                )
                .await;
            let writable = ["a", "b"].contains(path);
            client
                .ok(
                    Method::PUT,
                    &url,
                    payload(
                        path,
                        Some(entry["secret"]["row_version"].as_u64().unwrap_or(1)),
                    ),
                    if writable {
                        StatusCode::OK
                    } else {
                        StatusCode::FORBIDDEN
                    },
                )
                .await;
        }
    }
    let me = admin
        .ok(Method::GET, "/api/v1/me", Value::Null, StatusCode::OK)
        .await;
    let remote = admin.ok(Method::POST,"/api/v1/policies/evaluate",
        json!({"target":"backend:remote","entry_id":"external","kind":"secret","capability":"read",
            "principal":{"tenant_id":me["tenant_id"],"kind":"user","id":user_id,"group_ids":[],"external_group_names":[],"token_id":null}}),StatusCode::OK).await;
    assert_eq!(remote["effect"], "allow");
    let alias_decision = admin.ok(Method::POST, "/api/v1/policies/evaluate",
        json!({"target":format!("vault:{}",vaults[1]),"entry_id":entries[6].2,"path":"x","kind":"secret","capability":"read",
            "principal":{"tenant_id":me["tenant_id"],"kind":"user","id":user_id,"group_ids":[],"external_group_names":[],"token_id":null}}),StatusCode::OK).await;
    assert_eq!(alias_decision["effect"], "allow");
    let denied_remote = admin.ok(Method::POST, "/api/v1/policies/evaluate",
        json!({"target":"backend:remote","entry_id":"unpermitted","kind":"secret","capability":"reveal",
            "principal":{"tenant_id":me["tenant_id"],"kind":"user","id":user_id,"group_ids":[],"external_group_names":[],"token_id":null}}),StatusCode::OK).await;
    assert_eq!(denied_remote["effect"], "deny");
    admin.ok(Method::POST, "/api/v1/policies/evaluate",
        json!({"target":"backend:remote","kind":"secret","capability":"read",
            "principal":{"tenant_id":Id::now_v7(),"kind":"user","id":user_id,"group_ids":[],"external_group_names":[],"token_id":null}}),StatusCode::FORBIDDEN).await;
    users[0]
        .ok(
            Method::POST,
            "/api/v1/policies/evaluate",
            json!({"target":"backend:remote","kind":"secret","capability":"read"}),
            StatusCode::FORBIDDEN,
        )
        .await;
    // A named allow never overrides an explicit legacy item deny.
    let legacy = admin.ok(Method::POST, &format!("/api/v1/vaults/{}/grants", entries[3].0),
        json!({"scope_kind":"item","secret_id":entries[3].2,"principal_kind":"user","principal_id":user_id,"effect":"deny","permissions":["vault:read_meta"]}),StatusCode::CREATED).await;
    users[0]
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{}/secrets/{}", entries[3].0, entries[3].2),
            Value::Null,
            StatusCode::FORBIDDEN,
        )
        .await;
    admin
        .ok(
            Method::DELETE,
            &format!(
                "/api/v1/vaults/{}/grants/{}",
                entries[3].0,
                legacy["id"].as_str().unwrap()
            ),
            Value::Null,
            StatusCode::OK,
        )
        .await;
    let update = json!({"name":"entry-access","document":document,"row_version":0});
    admin
        .ok(
            Method::PUT,
            &format!("/api/v1/policies/{policy_id}"),
            update.clone(),
            StatusCode::OK,
        )
        .await;
    admin
        .ok(
            Method::PUT,
            &format!("/api/v1/policies/{policy_id}"),
            update,
            StatusCode::CONFLICT,
        )
        .await;
    let deny = admin.ok(Method::POST,"/api/v1/policies",
        json!({"name":"deny","priority":-100,"document":{"version":1,"rules":[rule("deny",json!(["*"]),json!([entries[0].2]),json!(["read","reveal","write","delete"]))]}}),StatusCode::CREATED).await;
    admin
        .ok(
            Method::POST,
            &format!("/api/v1/policies/{}/bindings", deny["id"].as_str().unwrap()),
            json!({"principal_kind":"user","principal_id":user_id}),
            StatusCode::CREATED,
        )
        .await;
    users[0]
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{}/secrets/{}", entries[0].0, entries[0].2),
            Value::Null,
            StatusCode::FORBIDDEN,
        )
        .await;
    // Explicit named deny wins even over a bound administrator's data allow.
    let denied_uri = format!("/api/v1/vaults/{}/secrets/{}", entries[0].0, entries[0].2);
    admin
        .ok(Method::GET, &denied_uri, Value::Null, StatusCode::OK)
        .await;
    admin
        .ok(
            Method::POST,
            &format!("/api/v1/policies/{}/bindings", deny["id"].as_str().unwrap()),
            json!({"principal_kind":"user","principal_id":me["user_id"]}),
            StatusCode::CREATED,
        )
        .await;
    admin
        .ok(
            Method::POST,
            &format!("{denied_uri}/reveal"),
            Value::Null,
            StatusCode::FORBIDDEN,
        )
        .await;
    admin
        .ok(
            Method::PUT,
            &denied_uri,
            payload("x", Some(1)),
            StatusCode::FORBIDDEN,
        )
        .await;
    admin
        .ok(
            Method::DELETE,
            &denied_uri,
            Value::Null,
            StatusCode::FORBIDDEN,
        )
        .await;
    let all_bindings = admin
        .ok(
            Method::GET,
            &format!("/api/v1/policies/{policy_id}/bindings"),
            Value::Null,
            StatusCode::OK,
        )
        .await;
    let group_binding = all_bindings["bindings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["principal_id"] == group_id)
        .unwrap();
    let binding_uri = format!(
        "/api/v1/policies/{policy_id}/bindings/{}",
        group_binding["id"].as_str().unwrap()
    );
    admin
        .ok(
            Method::DELETE,
            &binding_uri,
            json!({"row_version":1}),
            StatusCode::CONFLICT,
        )
        .await;
    admin
        .ok(
            Method::DELETE,
            &binding_uri,
            json!({"row_version":0}),
            StatusCode::NO_CONTENT,
        )
        .await;
    users[1]
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{}/secrets/{}", entries[1].0, entries[1].2),
            Value::Null,
            StatusCode::FORBIDDEN,
        )
        .await;
    // Concurrency on revoke; revoked bindings no longer cause evaluator corruption.
    admin
        .ok(
            Method::DELETE,
            &format!("/api/v1/policies/{policy_id}"),
            json!({"row_version":0}),
            StatusCode::CONFLICT,
        )
        .await;
    admin
        .ok(
            Method::DELETE,
            &format!("/api/v1/policies/{policy_id}"),
            json!({"row_version":1}),
            StatusCode::NO_CONTENT,
        )
        .await;
    users[1]
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{}/secrets/{}", entries[0].0, entries[0].2),
            Value::Null,
            StatusCode::FORBIDDEN,
        )
        .await;
    // Keep a root live while checking denial, then revoke every policy to restore legacy ACLs.
    admin
        .ok(
            Method::DELETE,
            &format!("/api/v1/policies/{}", deny["id"].as_str().unwrap()),
            Value::Null,
            StatusCode::NO_CONTENT,
        )
        .await;
    admin
        .ok(
            Method::DELETE,
            &format!("/api/v1/policies/{}", root["id"].as_str().unwrap()),
            Value::Null,
            StatusCode::NO_CONTENT,
        )
        .await;
    admin
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{}/secrets/{}", entries[0].0, entries[0].2),
            Value::Null,
            StatusCode::OK,
        )
        .await;
    admin
        .ok(
            Method::GET,
            "/api/v1/audit/verify",
            Value::Null,
            StatusCode::OK,
        )
        .await;
    provider.abort();
}

#[tokio::test]
async fn hybrid_external_group_name_is_enforced_on_native_items() {
    // A trusted mock forward-auth endpoint supplies a live external group name.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let mock = Router::new().route(
        "/forward-auth",
        axum::routing::get(|| async {
            [
                ("x-vaelspire-auth-method", "session"),
                ("x-vaelspire-user-id", "external"),
                ("x-vaelspire-tenant-id", "org"),
                ("x-vaelspire-groups", "PolicyReaders"),
                ("x-vaelspire-is-bot", "false"),
            ]
        }),
    );
    let task = tokio::spawn(async move {
        axum::serve(listener, mock).await.unwrap();
    });
    let dir = canonical_tempdir().unwrap();
    let app = app_with(
        Settings::new(dir.path().join("external.sqlite"))
            .with_key([43; 32])
            .with_admin("owner@example.test", "policy-test-passphrase-123")
            .with_auth(AuthSettings {
                mode: AuthMode::Hybrid,
                vaelspire_url: Some(url.clone()),
                vaelspire_issuer: Some(url.clone()),
                vaelspire_audience: Some("vaelguard".into()),
                vaelspire_allow_loopback_http: true,
                vaelspire_forward_auth_url: Some(format!("{url}/forward-auth")),
                ..AuthSettings::default()
            }),
    )
    .await
    .unwrap();
    let mut admin = Client::new(app.clone());
    admin.login("owner@example.test").await;
    admin
        .ok(
            Method::POST,
            "/api/v1/system/unlock",
            json!({"kek_hex":"44".repeat(32)}),
            StatusCode::OK,
        )
        .await;
    let vault = admin
        .ok(
            Method::POST,
            "/api/v1/vaults",
            json!({"slug":"external","name":"External","encryption_mode":"server_sealed"}),
            StatusCode::CREATED,
        )
        .await;
    let vault_id = vault["id"].as_str().unwrap();
    let allowed = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets"),
            payload("a", None),
            StatusCode::CREATED,
        )
        .await;
    let blocked = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets"),
            payload("u", None),
            StatusCode::CREATED,
        )
        .await;
    admin.ok(Method::POST,"/api/v1/policies",json!({"name":"root","bind_caller":true,"document":{"version":1,"rules":[rule("allow",json!(["*"]),json!([]),json!(["admin"]))]}}),StatusCode::CREATED).await;
    let policy = admin.ok(Method::POST,"/api/v1/policies",json!({"name":"external-group","document":{"version":1,"rules":[
        rule("allow",json!(["slug:external"]),json!([allowed["id"]]),json!(["read","reveal","write"]))
    ]}}),StatusCode::CREATED).await;
    admin
        .ok(
            Method::POST,
            &format!(
                "/api/v1/policies/{}/bindings",
                policy["id"].as_str().unwrap()
            ),
            json!({"principal_kind":"group","external_name":"PolicyReaders"}),
            StatusCode::CREATED,
        )
        .await;
    let mut external = Client::new(app);
    // Opaque external bearer is resolved exclusively by the configured verifier.
    external.bearer = Some("external-session");
    let uri = format!(
        "/api/v1/vaults/{vault_id}/secrets/{}",
        allowed["id"].as_str().unwrap()
    );
    external
        .ok(Method::GET, &uri, Value::Null, StatusCode::OK)
        .await;
    external
        .ok(
            Method::POST,
            &format!("{uri}/reveal"),
            Value::Null,
            StatusCode::OK,
        )
        .await;
    external
        .ok(Method::PUT, &uri, payload("a", Some(1)), StatusCode::OK)
        .await;
    external
        .ok(
            Method::GET,
            &format!(
                "/api/v1/vaults/{vault_id}/secrets/{}",
                blocked["id"].as_str().unwrap()
            ),
            Value::Null,
            StatusCode::FORBIDDEN,
        )
        .await;
    task.abort();
}

async fn hardening_admin() -> (tempfile::TempDir, Client) {
    let dir = canonical_tempdir().unwrap();
    let app = app_with(
        Settings::new(dir.path().join("hardening.sqlite"))
            .with_key([61; 32])
            .with_admin("owner@example.test", "policy-test-passphrase-123"),
    )
    .await
    .unwrap();
    let mut admin = Client::new(app);
    admin.login("owner@example.test").await;
    admin
        .ok(
            Method::POST,
            "/api/v1/system/unlock",
            json!({"kek_hex":"62".repeat(32)}),
            StatusCode::OK,
        )
        .await;
    (dir, admin)
}

#[tokio::test]
async fn policy_mutations_preserve_admin_and_roll_back() {
    let (_dir, mut admin) = hardening_admin().await;
    let document = json!({"version":1,"rules":[rule("allow",json!(["*"]),json!([]),json!(["admin","read","write","delete"]))]});
    let root = admin
        .ok(
            Method::POST,
            "/api/v1/policies",
            json!({"name":"root","document":document,"bind_caller":true}),
            StatusCode::CREATED,
        )
        .await;
    let root_uri = format!("/api/v1/policies/{}", root["id"].as_str().unwrap());
    // Keep another live policy: removing root must not silently switch to legacy.
    let other = admin
        .ok(
            Method::POST,
            "/api/v1/policies",
            json!({"name":"other","document":{
        "version":1,"rules":[rule("allow",json!(["backend:remote"]),json!([]),json!(["read"]))]}}),
            StatusCode::CREATED,
        )
        .await;
    let bindings = admin
        .ok(
            Method::GET,
            &format!("{root_uri}/bindings"),
            Value::Null,
            StatusCode::OK,
        )
        .await;
    let binding = &bindings["bindings"][0];
    let rejected = admin
        .ok(
            Method::PUT,
            &root_uri,
            json!({"name":"root","row_version":0,"document":{
        "version":1,"rules":[rule("allow",json!(["*"]),json!([]),json!(["read"]))]}}),
            StatusCode::CONFLICT,
        )
        .await;
    assert_eq!(rejected["error"], "admin_lockout");
    admin
        .ok(
            Method::DELETE,
            &root_uri,
            json!({"row_version":0}),
            StatusCode::CONFLICT,
        )
        .await;
    admin
        .ok(
            Method::DELETE,
            &format!("{root_uri}/bindings/{}", binding["id"].as_str().unwrap()),
            json!({"row_version":0}),
            StatusCode::CONFLICT,
        )
        .await;
    // Creating a newly bound deny is also a post-bootstrap anti-lockout mutation.
    admin
        .ok(
            Method::POST,
            "/api/v1/policies",
            json!({"name":"lockout","bind_caller":true,"document":{
        "version":1,"rules":[rule("deny",json!(["*"]),json!([]),json!(["admin"]))]}}),
            StatusCode::CONFLICT,
        )
        .await;
    let deny = admin
        .ok(
            Method::POST,
            "/api/v1/policies",
            json!({"name":"unbound-deny","document":{
        "version":1,"rules":[rule("deny",json!(["*"]),json!([]),json!(["admin"]))]}}),
            StatusCode::CREATED,
        )
        .await;
    let me = admin
        .ok(Method::GET, "/api/v1/me", Value::Null, StatusCode::OK)
        .await;
    admin
        .ok(
            Method::POST,
            &format!("/api/v1/policies/{}/bindings", deny["id"].as_str().unwrap()),
            json!({"principal_kind":"user","principal_id":me["user_id"]}),
            StatusCode::CONFLICT,
        )
        .await;
    let unchanged = admin
        .ok(Method::GET, &root_uri, Value::Null, StatusCode::OK)
        .await;
    assert_eq!(unchanged["row_version"], 0);
    assert_eq!(unchanged["document"], document);
    let unchanged = admin
        .ok(
            Method::GET,
            &format!("{root_uri}/bindings"),
            Value::Null,
            StatusCode::OK,
        )
        .await;
    assert_eq!(unchanged["bindings"][0]["revoked_at"], Value::Null);
    let all = admin
        .ok(Method::GET, "/api/v1/policies", Value::Null, StatusCode::OK)
        .await;
    assert!(
        !all["policies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "lockout")
    );
    // An explicitly empty remaining set is still permitted by the bootstrap contract.
    for p in [other, deny] {
        admin
            .ok(
                Method::DELETE,
                &format!("/api/v1/policies/{}", p["id"].as_str().unwrap()),
                Value::Null,
                StatusCode::NO_CONTENT,
            )
            .await;
    }
    admin
        .ok(
            Method::DELETE,
            &root_uri,
            Value::Null,
            StatusCode::NO_CONTENT,
        )
        .await;
}

#[tokio::test]
async fn explicit_vault_read_deny_does_not_fall_through_to_readable_child() {
    let (_dir, mut admin) = hardening_admin().await;
    let vault = admin
        .ok(
            Method::POST,
            "/api/v1/vaults",
            json!({"slug":"denied-vault","name":"Denied"}),
            StatusCode::CREATED,
        )
        .await;
    let id = vault["id"].as_str().unwrap();
    // A note child is readable, while vault-level Read is evaluated as Secret.
    admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{id}/notes"),
            json!({"path":"note",
        "payload":{"kind":"note","body":"public test fixture","tags":[]}}),
            StatusCode::CREATED,
        )
        .await;
    let mut deny = rule(
        "deny",
        json!(["slug:denied-vault"]),
        json!([]),
        json!(["read"]),
    );
    deny["kinds"] = json!(["secret"]);
    admin
        .ok(
            Method::POST,
            "/api/v1/policies",
            json!({"name":"root","bind_caller":true,
            "document":{"version":1,"rules":[
                rule("allow",json!(["*"]),json!([]),json!(["admin","read"])), deny
            ]}}),
            StatusCode::CREATED,
        )
        .await;
    let list = admin
        .ok(Method::GET, "/api/v1/vaults", Value::Null, StatusCode::OK)
        .await;
    assert!(
        list["vaults"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| v["id"] != vault["id"])
    );
}

#[tokio::test]
async fn mutation_revision_mismatches_are_conflicts() {
    let (_dir, mut admin) = hardening_admin().await;
    let vault = admin
        .ok(
            Method::POST,
            "/api/v1/vaults",
            json!({"slug":"cas","name":"CAS"}),
            StatusCode::CREATED,
        )
        .await;
    let id = vault["id"].as_str().unwrap();
    let secret = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{id}/secrets"),
            payload("secret", None),
            StatusCode::CREATED,
        )
        .await;
    let uri = format!(
        "/api/v1/vaults/{id}/secrets/{}",
        secret["id"].as_str().unwrap()
    );
    admin
        .ok(
            Method::DELETE,
            &uri,
            json!({"expected_row_version":99}),
            StatusCode::CONFLICT,
        )
        .await;
    admin
        .ok(
            Method::DELETE,
            &uri,
            json!({"expected_row_version":1}),
            StatusCode::OK,
        )
        .await;
    admin
        .ok(
            Method::POST,
            &format!("{uri}/restore"),
            json!({"expected_row_version":99}),
            StatusCode::CONFLICT,
        )
        .await;
    admin
        .ok(
            Method::POST,
            &format!("{uri}/restore"),
            Value::Null,
            StatusCode::OK,
        )
        .await;
    let key = admin.ok(Method::POST, &format!("/api/v1/vaults/{id}/keys"),
        json!({"path":"key","payload":{"kind":"key","key_usage":"symmetric","visibility":"private",
            "algorithm":"fixture","body":{"format":"generic_raw","bytes":"Zml4dHVyZQ=="}}}), StatusCode::CREATED).await;
    admin
        .ok(
            Method::POST,
            &format!(
                "/api/v1/vaults/{id}/keys/{}/revoke",
                key["id"].as_str().unwrap()
            ),
            json!({"expected_row_version":99}),
            StatusCode::CONFLICT,
        )
        .await;
}

#[tokio::test]
async fn folder_cascade_denied_destination_is_atomic() {
    let (_dir, mut admin) = hardening_admin().await;
    let vault = admin
        .ok(
            Method::POST,
            "/api/v1/vaults",
            json!({"slug":"folders","name":"Folders"}),
            StatusCode::CREATED,
        )
        .await;
    let id = vault["id"].as_str().unwrap();
    let folder = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{id}/folders"),
            json!({"name":"Allowed"}),
            StatusCode::CREATED,
        )
        .await;
    let mut body = payload("allowed/item", None);
    body["folder_id"] = folder["id"].clone();
    body["title"] = json!("Item");
    let entry = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{id}/secrets"),
            body,
            StatusCode::CREATED,
        )
        .await;
    let mut deny = rule("deny", json!(["slug:folders"]), json!([]), json!(["write"]));
    deny["path_patterns"] = json!(["blocked/**"]);
    admin
        .ok(
            Method::POST,
            "/api/v1/policies",
            json!({"name":"root","bind_caller":true,
            "document":{"version":1,"rules":[
                rule("allow",json!(["*"]),json!([]),json!(["admin","read","write"])),deny
            ]}}),
            StatusCode::CREATED,
        )
        .await;
    let folder_uri = format!(
        "/api/v1/vaults/{id}/folders/{}",
        folder["id"].as_str().unwrap()
    );
    admin
        .ok(
            Method::PUT,
            &folder_uri,
            json!({"name":"Blocked","expected_row_version":1}),
            StatusCode::FORBIDDEN,
        )
        .await;
    let detail = admin
        .ok(
            Method::GET,
            &format!(
                "/api/v1/vaults/{id}/secrets/{}",
                entry["id"].as_str().unwrap()
            ),
            Value::Null,
            StatusCode::OK,
        )
        .await;
    assert_eq!(detail["secret"]["path"], "allowed/item");
    assert_eq!(detail["secret"]["row_version"], 1);
    let folders = admin
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{id}/folders"),
            Value::Null,
            StatusCode::OK,
        )
        .await;
    assert_eq!(folders["folders"][0]["name"], "Allowed");
    assert_eq!(folders["folders"][0]["row_version"], 1);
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
