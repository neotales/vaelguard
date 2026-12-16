//! Opt-in real Vaelspire -> live hybrid server -> real CLI integration.
#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines)]

use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::{Client, Method};
use serde_json::{Value, json};
use std::{
    process::{Child, Command, Output},
    time::Duration,
};
use vaelguard_core::KeyBytes;
use vaelguard_server::{AuthMode, AuthSettings, Settings, app_with};

const PASSWORD: &str = "DisposableLivePassword123!";
struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
struct ServerGuard(tokio::task::JoinHandle<()>);
impl Drop for ServerGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}
struct Session {
    client: Client,
    url: String,
    cookie: String,
    csrf: String,
}
impl Session {
    async fn login(client: &Client, url: &str) -> Self {
        let response = client
            .post(format!("{url}/sign-in"))
            .header("origin", url)
            .header("cookie", "neotales.csrf=live-csrf")
            .header("x-csrf-token", "live-csrf")
            .json(&json!({"email":"admin@live.test","password":PASSWORD}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let pairs: Vec<_> = response
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
            .collect();
        let csrf = pairs
            .iter()
            .find_map(|v| v.strip_prefix("neotales.csrf="))
            .unwrap_or("live-csrf")
            .into();
        let session = pairs
            .iter()
            .find(|v| v.starts_with("neotales.session="))
            .expect("live session cookie");
        let cookie = format!("{session}; neotales.csrf={csrf}");
        Self {
            client: client.clone(),
            url: url.into(),
            cookie,
            csrf,
        }
    }
    async fn post(&self, path: &str, body: Value, status: u16) -> Value {
        live_json(
            self.client
                .post(format!("{}{path}", self.url))
                .header("origin", &self.url)
                .header("cookie", &self.cookie)
                .header("x-csrf-token", &self.csrf)
                .json(&body),
            status,
        )
        .await
    }
}
async fn live_json(request: reqwest::RequestBuilder, status: u16) -> Value {
    let response = request.send().await.unwrap();
    assert_eq!(response.status().as_u16(), status, "live HTTP status");
    if status == 204 {
        Value::Null
    } else {
        response.json().await.unwrap()
    }
}
fn success(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "CLI exit status: {}",
        output.status
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
fn forbidden(output: &Output) {
    assert!(
        !output.status.success(),
        "denied item must fail authorization"
    );
    let error: Value = serde_json::from_slice(&output.stderr).expect("CLI JSON error");
    assert!(
        error["error"].as_str() == Some("operation forbidden"),
        "expected canonical authorization failure"
    );
    assert!(output.stdout.is_empty(), "denial must not write stdout");
}
fn rule(entries: Value, capabilities: Value) -> Value {
    let mut rule = json!({"effect":"allow","targets":["*"],
        "entry_ids":[],"path_patterns":[],"kinds":["*"],
        "secret_ids":[],"secret_types":[],"all_tags":[],"field_keys":[],"field_ids":[]});
    rule["entry_ids"] = entries;
    rule["capabilities"] = capabilities;
    rule
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "set VAELSPIRE_TEST_BINARY to the locally built vaelspire binary"]
async fn live_vaelspire_group_policy_cli() {
    if std::env::var("VAELGUARD_CLI_LIVE_CHILD").as_deref() != Ok("1") {
        let mut child = Command::new(std::env::current_exe().unwrap());
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("VAELGUARD_") {
                child.env_remove(key);
            }
        }
        assert!(
            child
                .args([
                    "--exact",
                    "live_vaelspire_group_policy_cli",
                    "--ignored",
                    "--nocapture"
                ])
                .env("VAELGUARD_CLI_LIVE_CHILD", "1")
                .status()
                .unwrap()
                .success(),
            "isolated live CLI test failed"
        );
        return;
    }
    let binary = std::env::var("VAELSPIRE_TEST_BINARY").expect("VAELSPIRE_TEST_BINARY required");
    let dir = canonical_tempdir().unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let issuer = format!("http://{address}");
    let log = std::fs::File::create(dir.path().join("vaelspire.log")).unwrap();
    let _child = ChildGuard(
        Command::new(binary)
            .current_dir(dir.path())
            .env("APP_ENV", "testing")
            .env("APP_KEY", format!("base64:{}", STANDARD.encode([51; 32])))
            .env("VAELSPIRE_DIGEST_KEY", "42".repeat(32))
            .env("VAELSPIRE_ALLOWED_ORIGINS", &issuer)
            .args([
                "--bind",
                &address.to_string(),
                "--issuer-url",
                &issuer,
                "--database-url",
                dir.path().join("vaelspire.sqlite").to_str().unwrap(),
                "--ui-mode",
                "api-only",
                "serve",
                "--insecure-http",
                "--admin-email",
                "admin@live.test",
                "--admin-password",
                PASSWORD,
                "--cleanup-interval-secs",
                "0",
            ])
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap(),
    );
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let mut ready = false;
    for _ in 0..200 {
        if client
            .get(format!("{issuer}/health"))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "Vaelspire failed to start");
    let external = Session::login(&client, &issuer).await;
    // Mint once to discover the real subject, then mint again after group assignment.
    let oidc = external
        .post(
            "/admin/oidc/clients",
            json!({
                "client_id":"vaelguard-live","name":"CLI E2E","confidential":true,
                "redirect_uris":["https://vaelguard.example/callback"],
                "allowed_scopes":["openid","email","vault:read","vault:reveal"]
            }),
            201,
        )
        .await;
    let mint = || async {
        // S256 of the fixed public test verifier below; no signing/token mock.
        let approved = external.post("/oauth2/authorize", json!({
            "client_id":"vaelguard-live","redirect_uri":"https://vaelguard.example/callback",
            "scope":"openid email vault:read vault:reveal",
            "code_challenge":"RdRNttOmCA0w7u_4ZDgvHDBKTLlg6Rw6FdCxWN4z06M","code_challenge_method":"S256"
        }), 200).await;
        live_json(
            client.post(format!("{issuer}/oauth2/token")).json(&json!({
                "grant_type":"authorization_code","client_id":"vaelguard-live",
                "client_secret":oidc["client_secret"],"code":approved["code"],
                "redirect_uri":"https://vaelguard.example/callback",
                "code_verifier":"vaelguard-live-pkce-verifier-012345678901234567890123"
            })),
            200,
        )
        .await
    };
    let first = mint().await;
    let info = live_json(
        client
            .get(format!("{issuer}/oauth2/userinfo"))
            .bearer_auth(first["access_token"].as_str().unwrap()),
        200,
    )
    .await;
    let sub = info["sub"].as_str().unwrap();
    let group = external
        .post("/admin/rbac/groups", json!({"name":"vault-readers"}), 201)
        .await;
    external
        .post(
            &format!(
                "/admin/rbac/groups/{}/members/{sub}",
                group["id"].as_str().unwrap()
            ),
            Value::Null,
            204,
        )
        .await;
    let tokens = mint().await;
    let token = tokens["access_token"].as_str().unwrap();
    let info = live_json(
        client
            .get(format!("{issuer}/oauth2/userinfo"))
            .bearer_auth(token),
        200,
    )
    .await;
    assert_eq!(info["groups"], json!(["vault-readers"]));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let url = format!("http://{address}");
    let router = app_with(
        Settings::new(dir.path().join("vault.sqlite"))
            .with_instance_flavor(vaelguard_core::InstanceFlavor::Business)
            .with_key([61; 32])
            .with_admin("admin@live.test", PASSWORD)
            .with_initial_vault_kek(KeyBytes::new([62; 32]))
            .with_allowed_hosts([address.to_string()])
            .with_allowed_origins([url.clone()])
            .with_auth(AuthSettings {
                mode: AuthMode::Hybrid,
                vaelspire_url: Some(issuer.clone()),
                vaelspire_issuer: Some(issuer.clone()),
                vaelspire_audience: Some("vaelguard-live".into()),
                vaelspire_jwks_url: Some(format!("{issuer}/.well-known/jwks.json")),
                vaelspire_userinfo_url: Some(format!("{issuer}/oauth2/userinfo")),
                vaelspire_allow_loopback_http: true,
                ..AuthSettings::default()
            }),
    )
    .await
    .unwrap();
    let _server = ServerGuard(tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    }));
    let admin = Session::login(&client, &url).await;
    let vault = admin
        .post(
            "/api/v1/vaults",
            json!({"slug":"cli-live","name":"CLI live","vault_kind":"shared"}),
            201,
        )
        .await;
    let vid = vault["id"].as_str().unwrap();
    let mut items = Vec::new();
    for path in ["allowed", "denied"] {
        items.push(
            admin
                .post(
                    &format!("/api/v1/vaults/{vid}/secrets"),
                    json!({
                        "key":path,"create_missing_groups":true,"secret_type":"login",
                            "value":STANDARD.encode(format!("live-cli-{path}-value"))
                    }),
                    201,
                )
                .await,
        );
    }
    admin.post("/api/v1/policies", json!({"name":"administrators","bind_caller":true,
        "document":{"version":1,"rules":[rule(json!([]),json!(["admin","read_metadata","reveal_field","write","delete"]))]}}), 201).await;
    let policy = admin
        .post(
            "/api/v1/policies",
            json!({"name":"external-readers",
"document":{"version":1,"rules":[rule(json!([items[0]["secret"]["id"].clone()]),json!(["read_metadata","reveal_field"]))]}}),
            201,
        )
        .await;
    let cli = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_vaelguard"))
            .args([
                "--server",
                &url,
                "--access-token-env",
                "VAELGUARD_ACCESS_TOKEN",
            ])
            .args(args)
            .env("VAELGUARD_ACCESS_TOKEN", token)
            .env_remove("VAELGUARD_API_KEY")
            .env_remove("VAELGUARD_LOCAL_DB")
            .env("VAELGUARD_CONFIG_DIR", dir.path().join("config"))
            .env("VAELGUARD_DATA_DIR", dir.path().join("data"))
            .env("VAELGUARD_RUNTIME_DIR", dir.path().join("runtime"))
            .env("NO_COLOR", "1")
            .output()
            .unwrap()
    };
    let discovery = success(&cli(&["server", "auth-mode", "--json"]));
    assert_eq!(discovery["mode"], "hybrid");
    assert_eq!(discovery["vaelspire_enabled"], true);
    // The same identity cannot read before its external-group policy is bound.
    let before = cli(&[
        "--vault", vid, "show", "allowed", "--kind", "secret", "--json",
    ]);
    forbidden(&before);
    admin
        .post(
            &format!(
                "/api/v1/policies/{}/bindings",
                policy["id"].as_str().unwrap()
            ),
            json!({"principal_kind":"group","external_name":"vault-readers"}),
            201,
        )
        .await;
    let search = success(&cli(&["search", "--json"]));
    let hits = search["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["key"], "allowed");
    for command in ["show", "get"] {
        let output = cli(&[
            "--vault", vid, command, "allowed", "--kind", "secret", "--json",
        ]);
        let allowed = success(&output);
        if command == "show" {
            assert_eq!(allowed["id"], items[0]["secret"]["id"]);
        } else {
            assert!(
                allowed["utf8"].as_str() == Some("live-cli-allowed-value"),
                "wrong revealed fixture value"
            );
        }
        let denied = cli(&[
            "--vault", vid, command, "denied", "--kind", "secret", "--json",
        ]);
        forbidden(&denied);
    }
    // Verify a fresh live userinfo lookup, not a locally fabricated identity.
    let me = live_json(
        client
            .request(Method::GET, format!("{url}/api/v1/me"))
            .bearer_auth(token),
        200,
    )
    .await;
    assert_eq!(
        me["is_admin"], false,
        "external user must rely on the group policy"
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
