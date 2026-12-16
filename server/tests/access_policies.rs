//! Mark 2 named-policy parity: canonical alias enforcement, per-capability
//! surfaces (reveal, vg:// resolve, field reveal, versions, downloads,
//! ssh-sign, shares, search), tag-conjunction and field narrowing, explicit
//! denies on canonical targets, and uniform 404s for unprivileged callers.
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
use vaelguard_server::{BuiltApp, ServerConfig, Settings, app_with_handles};

const PASSWORD: &str = "policy-test-passphrase-123";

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

fn b64_decode(text: &str) -> Vec<u8> {
    STANDARD.decode(text).unwrap()
}

#[allow(clippy::needless_pass_by_value)]
fn rule(effect: &str, targets: Value, kinds: Value, capabilities: &[&str]) -> Value {
    json!({
        "effect": effect,
        "targets": targets,
        "entry_ids": [],
        "path_patterns": [],
        "kinds": kinds,
        "capabilities": capabilities,
        "secret_ids": [],
        "secret_types": [],
        "all_tags": [],
        "field_keys": [],
        "field_ids": []
    })
}

async fn boot(db_name: &str) -> (tempfile::TempDir, BuiltApp) {
    let dir = canonical_tempdir().unwrap();
    let mut config = ServerConfig::default();
    config.rate_limits.enabled = false;
    let built = app_with_handles(
        Settings::new(dir.path().join(db_name))
            .with_key([41; 32])
            .with_admin("owner@example.test", PASSWORD)
            .with_initial_vault_kek(KeyBytes::new([42; 32]))
            .with_server_config(config),
    )
    .await
    .unwrap();
    (dir, built)
}

/// Returns `(user_id, membership_value)`.
async fn create_user(admin: &mut Client, email: &str) -> (Id, Value) {
    let user = admin
        .ok(
            Method::POST,
            "/sign-up",
            Some(json!({"email":email,"password":PASSWORD})),
            StatusCode::CREATED,
        )
        .await;
    let uid: Id = serde_json::from_value(user["user"]["id"].clone()).unwrap();
    let membership = admin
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
    (uid, membership)
}

async fn create_policy(
    admin: &mut Client,
    name: &str,
    rules: Value,
    bind_user: Option<Id>,
) -> Value {
    let policy = admin
        .ok(
            Method::POST,
            "/api/v1/policies",
            Some(json!({"name":name,"document":{"version":1,"rules":rules}})),
            StatusCode::CREATED,
        )
        .await;
    if let Some(uid) = bind_user {
        admin
            .ok(
                Method::POST,
                &format!(
                    "/api/v1/policies/{}/bindings",
                    policy["id"].as_str().unwrap()
                ),
                Some(json!({"principal_kind":"user","principal_id":uid})),
                StatusCode::CREATED,
            )
            .await;
    }
    policy
}

async fn make_secret(client: &mut Client, vault_id: &str, body: Value) -> Value {
    let (status, _headers, value) = client
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets"),
            Some(body.clone()),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "secret_type={} leaf={} key={}: {value}",
        body["secret_type"],
        body["leaf_key"],
        body["key"]
    );
    value
}

async fn get_secret(client: &mut Client, vault_id: &str, secret_id: &str) -> Value {
    client
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/secrets/{secret_id}"),
            None,
            StatusCode::OK,
        )
        .await
}

fn ssh_private_pem() -> String {
    let body = vaelguard_seal::generate_key(
        vaelguard_core::KeyKind::Ed25519,
        CoreKeyUsage::Ssh,
        "policy@host",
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

async fn resolve(client: &mut Client, uri: &str) -> Value {
    client
        .ok(
            Method::POST,
            "/api/v1/vg/resolve",
            Some(json!({"uri":uri})),
            StatusCode::OK,
        )
        .await
}

#[tokio::test]
async fn alias_and_capability_parity_with_explicit_denies() {
    let (_dir, built) = boot("policies.sqlite").await;
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;

    // Root policy must bind the caller and grant Admin (first-policy rule).
    admin
        .ok(
            Method::POST,
            "/api/v1/policies",
            Some(json!({
                "name":"root","bind_caller":true,
                "document":{"version":1,"rules":[
                    rule("allow", json!(["*"]), json!(["*"]), &[
                        "admin","read_metadata","reveal_field","write","delete",
                        "download_attachment","read_history","ssh_sign",
                        "manage_access_tags","share"
                    ])
                ]}
            })),
            StatusCode::CREATED,
        )
        .await;

    let (alice_id, _) = create_user(&mut admin, "alice@example.test").await;
    let (bob_id, _) = create_user(&mut admin, "bob@example.test").await;
    let (carol_id, _) = create_user(&mut admin, "carol@example.test").await;
    let (dave_id, _) = create_user(&mut admin, "dave@example.test").await;
    let (eve_id, _) = create_user(&mut admin, "eve@example.test").await;
    let (frank_id, _) = create_user(&mut admin, "frank@example.test").await;
    let _ = frank_id;
    let (gina_id, gina_membership) = create_user(&mut admin, "gina@example.test").await;

    // Auth-group membership for Gina (group binding below).
    let group = admin
        .ok(
            Method::POST,
            "/groups",
            Some(json!({"name":"policy-readers"})),
            StatusCode::CREATED,
        )
        .await;
    // The legacy standalone groups route is /groups; if that shape ever
    // changes the assert above fails loudly rather than silently skipping.
    let auth_group_id = group["id"].as_str().unwrap().to_owned();
    admin
        .ok(
            Method::POST,
            &format!("/groups/{auth_group_id}/members"),
            Some(json!({"membership_id":gina_membership["id"]})),
            StatusCode::NO_CONTENT,
        )
        .await;

    // Alice and Bob are active vault_scope members (needed for shares).
    for uid in [alice_id, bob_id] {
        admin
            .ok(
                Method::POST,
                "/api/v1/vault-members",
                Some(json!({"principal_id":uid,"role":"member","state":"active"})),
                StatusCode::CREATED,
            )
            .await;
    }

    let vault = admin
        .ok(
            Method::POST,
            "/api/v1/vaults",
            Some(json!({"slug":"mainvault","name":"Main"})),
            StatusCode::CREATED,
        )
        .await;
    let vault_id = vault["id"].as_str().unwrap().to_owned();
    let slug = "mainvault";

    let login = make_secret(
        &mut admin,
        &vault_id,
        json!({
            "leaf_key":"login-item","secret_type":"login",
            "username":"alice@example.com","url":"https://example.com/login",
            "value":b64_text("login-pass"),"notes":"login-notes-text"
        }),
    )
    .await;
    let login_id = login["secret"]["id"].as_str().unwrap().to_owned();
    let wifi = make_secret(
        &mut admin,
        &vault_id,
        json!({"leaf_key":"wifi-item","secret_type":"wifi","value":b64_text("wifi-pass")}),
    )
    .await;
    let wifi_id = wifi["secret"]["id"].as_str().unwrap().to_owned();
    let _ = wifi_id;
    make_secret(
        &mut admin,
        &vault_id,
        json!({
            "leaf_key":"db-item","secret_type":"database","username":"dbuser",
            "value":b64_text("db-pass")
        }),
    )
    .await;
    let pem = ssh_private_pem();
    let ssh = make_secret(
        &mut admin,
        &vault_id,
        json!({
            "leaf_key":"ssh-item","secret_type":"ssh","username":"deploy",
            "value":b64_text(&pem),
            "fields":[
                {"name":"passphrase","type_hint":"password","encrypted":true,"value":"ssh-passphrase"},
                {"name":"host","type_hint":"text","encrypted":false,"value":"ssh.example.com"}
            ]
        }),
    )
    .await;
    let ssh_id = ssh["secret"]["id"].as_str().unwrap().to_owned();
    let card = make_secret(
        &mut admin,
        &vault_id,
        json!({
            "leaf_key":"card-item","secret_type":"credit_card",
            "value":b64_text("4111111111111111"),
            "fields":[
                {"name":"cvv","type_hint":"secret","encrypted":true,"value":"123"},
                {"name":"pin_hint","type_hint":"secret","encrypted":true,"value":"9999"}
            ]
        }),
    )
    .await;
    let card_id = card["secret"]["id"].as_str().unwrap().to_owned();
    let card_detail = get_secret(&mut admin, &vault_id, &card_id).await;
    let cvv_field_id = card_detail["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == "cvv")
        .unwrap()["field_id"]
        .as_str()
        .unwrap()
        .to_owned();
    make_secret(
        &mut admin,
        &vault_id,
        json!({
            "leaf_key":"device-item","secret_type":"device","username":"root",
            "value":b64_text("device-pass"),
            "fields":[{"name":"host","type_hint":"text","encrypted":false,"value":"device.local"}]
        }),
    )
    .await;

    let tagged_both = make_secret(
        &mut admin,
        &vault_id,
        json!({
            "leaf_key":"tagged-both","secret_type":"login","value":b64_text("both-pass"),
            "tags":[{"key":"env","value":"prod"},{"key":"team","value":"core"}]
        }),
    )
    .await;
    let tagged_both_id = tagged_both["secret"]["id"].as_str().unwrap().to_owned();
    let tagged_env = make_secret(
        &mut admin,
        &vault_id,
        json!({
            "leaf_key":"tagged-envonly","secret_type":"login","value":b64_text("env-pass"),
            "tags":[{"key":"env","value":"prod"}]
        }),
    )
    .await;
    let tagged_env_id = tagged_env["secret"]["id"].as_str().unwrap().to_owned();
    let tagged_team = make_secret(
        &mut admin,
        &vault_id,
        json!({
            "leaf_key":"tagged-teamonly","secret_type":"login","value":b64_text("team-pass"),
            "tags":[{"key":"team","value":"core"}]
        }),
    )
    .await;
    let tagged_team_id = tagged_team["secret"]["id"].as_str().unwrap().to_owned();
    make_secret(
        &mut admin,
        &vault_id,
        json!({"leaf_key":"tagged-none","secret_type":"login","value":b64_text("none-pass")}),
    )
    .await;
    let tag_old = make_secret(
        &mut admin,
        &vault_id,
        json!({
            "leaf_key":"tag-old","secret_type":"login","value":b64_text("old-pass"),
            "tags":[{"key":"env","value":"prod"}]
        }),
    )
    .await;
    let tag_old_id = tag_old["secret"]["id"].as_str().unwrap().to_owned();
    let tag_new = make_secret(
        &mut admin,
        &vault_id,
        json!({
            "leaf_key":"tag-new","secret_type":"login","value":b64_text("new-pass"),
            "tags":[{"key":"team","value":"core"}]
        }),
    )
    .await;
    let tag_new_id = tag_new["secret"]["id"].as_str().unwrap().to_owned();
    let tag_ok = make_secret(
        &mut admin,
        &vault_id,
        json!({
            "leaf_key":"tag-ok","secret_type":"login","value":b64_text("ok-pass"),
            "tags":[{"key":"team","value":"core"}]
        }),
    )
    .await;
    let tag_ok_id = tag_ok["secret"]["id"].as_str().unwrap().to_owned();

    // Attachment on the login secret for DownloadAttachment parity.
    let attachment = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{login_id}/attachments"),
            Some(json!({
                "name":"receipt.txt","filename":"receipt.txt",
                "media_type":"text/plain","data":b64_text("attachment-bytes")
            })),
            StatusCode::CREATED,
        )
        .await;
    let attachment_id = attachment["attachment_id"].as_str().unwrap().to_owned();

    // --- Policies bound per user -------------------------------------------
    create_policy(
        &mut admin,
        "alice",
        json!([rule(
            "allow",
            json!(["*"]),
            json!(["secret"]),
            &[
                "read_metadata",
                "reveal_field",
                "write",
                "read_history",
                "download_attachment",
                "ssh_sign",
                "share",
                "manage_access_tags"
            ]
        )]),
        Some(alice_id),
    )
    .await;

    let mut bob_reveal = rule("allow", json!(["*"]), json!(["secret"]), &["reveal_field"]);
    bob_reveal["field_keys"] = json!(["notes"]);
    create_policy(
        &mut admin,
        "bob",
        json!([
            rule("allow", json!(["*"]), json!(["secret"]), &["read_metadata"]),
            bob_reveal
        ]),
        Some(bob_id),
    )
    .await;

    let mut carol_reveal = rule("allow", json!(["*"]), json!(["secret"]), &["reveal_field"]);
    carol_reveal["field_ids"] = json!([cvv_field_id]);
    create_policy(
        &mut admin,
        "carol",
        json!([
            rule("allow", json!(["*"]), json!(["secret"]), &["read_metadata"]),
            carol_reveal
        ]),
        Some(carol_id),
    )
    .await;

    let mut dave_rule = rule(
        "allow",
        json!(["*"]),
        json!(["secret"]),
        &["read_metadata", "reveal_field"],
    );
    dave_rule["all_tags"] = json!(["env=prod", "team=core"]);
    create_policy(&mut admin, "dave", json!([dave_rule]), Some(dave_id)).await;

    let mut eve_deny = rule(
        "deny",
        json!(["*"]),
        json!(["secret"]),
        &["manage_access_tags"],
    );
    eve_deny["all_tags"] = json!(["env=prod"]);
    create_policy(
        &mut admin,
        "eve",
        json!([
            rule(
                "allow",
                json!(["*"]),
                json!(["secret"]),
                &["read_metadata", "write", "manage_access_tags"]
            ),
            eve_deny
        ]),
        Some(eve_id),
    )
    .await;

    // Gina is bound only through her auth group, narrowed to the login entry.
    let mut gina_rule = rule(
        "allow",
        json!(["*"]),
        json!(["secret"]),
        &["read_metadata", "reveal_field"],
    );
    gina_rule["entry_ids"] = json!([login_id]);
    let gina_policy = admin
        .ok(
            Method::POST,
            "/api/v1/policies",
            Some(json!({
                "name":"gina-group",
                "document":{"version":1,"rules":[gina_rule]}
            })),
            StatusCode::CREATED,
        )
        .await;
    admin
        .ok(
            Method::POST,
            &format!(
                "/api/v1/policies/{}/bindings",
                gina_policy["id"].as_str().unwrap()
            ),
            Some(json!({"principal_kind":"group","principal_id":auth_group_id})),
            StatusCode::CREATED,
        )
        .await;
    let _ = gina_id;

    // --- Alice: every alias and capability surface succeeds -----------------
    let mut alice = Client::new(built.router.clone());
    alice.login("alice@example.test").await;

    let r = resolve(&mut alice, &format!("vg://{slug}/login-item#password")).await;
    assert_eq!(r["canonical_target"], "value");
    assert_eq!(
        b64_decode(r["value_bytes"].as_str().unwrap()),
        b"login-pass"
    );
    let r = resolve(&mut alice, &format!("vg://{slug}/wifi-item#password")).await;
    assert_eq!(r["canonical_target"], "value");
    assert_eq!(b64_decode(r["value_bytes"].as_str().unwrap()), b"wifi-pass");
    let r = resolve(&mut alice, &format!("vg://{slug}/db-item#password")).await;
    assert_eq!(r["canonical_target"], "value");
    assert_eq!(b64_decode(r["value_bytes"].as_str().unwrap()), b"db-pass");
    let r = resolve(&mut alice, &format!("vg://{slug}/ssh-item#password")).await;
    assert_eq!(r["canonical_target"], "passphrase", "{r}");
    assert_eq!(r["value_text"], "ssh-passphrase");
    let r = resolve(&mut alice, &format!("vg://{slug}/ssh-item#private_key")).await;
    assert_eq!(r["canonical_target"], "value");
    let priv_bytes = b64_decode(r["value_bytes"].as_str().unwrap());
    assert!(String::from_utf8_lossy(&priv_bytes).contains("BEGIN OPENSSH"));
    let r = resolve(&mut alice, &format!("vg://{slug}/card-item#csv")).await;
    assert_eq!(r["canonical_target"], "cvv", "{r}");
    assert_eq!(r["value_text"], "123");
    let r = resolve(&mut alice, &format!("vg://{slug}/card-item#number")).await;
    assert_eq!(r["canonical_target"], "value");
    assert_eq!(
        b64_decode(r["value_bytes"].as_str().unwrap()),
        b"4111111111111111"
    );
    let r = resolve(&mut alice, &format!("vg://{slug}/device-item#user")).await;
    assert_eq!(r["canonical_target"], "username", "{r}");
    assert_eq!(r["value_text"], "root");
    let r = resolve(&mut alice, &format!("vg://{slug}/device-item#password")).await;
    assert_eq!(r["canonical_target"], "value");
    assert_eq!(
        b64_decode(r["value_bytes"].as_str().unwrap()),
        b"device-pass"
    );

    // Direct ID reveal + field reveal agree.
    let revealed = alice
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{login_id}/reveal"),
            Some(json!({})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(
        b64_decode(revealed["value"].as_str().unwrap()),
        b"login-pass"
    );
    let field_revealed = alice
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{login_id}/fields/password/reveal"),
            Some(json!({})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(
        b64_decode(field_revealed["value"].as_str().unwrap()),
        b"login-pass"
    );

    // ssh-sign, versions, attachment download, and share issuance succeed.
    let signed = alice
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{ssh_id}/ssh-sign"),
            Some(json!({"data":b64_text("policy-sign-data")})),
            StatusCode::OK,
        )
        .await;
    assert!(signed["signature"].as_str().is_some());
    assert!(signed["public_key"].as_str().is_some());
    assert!(!signed.to_string().contains("BEGIN OPENSSH"));
    let versions = alice
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/secrets/{login_id}/versions"),
            None,
            StatusCode::OK,
        )
        .await;
    assert_ne!(
        versions["versions"].as_array().unwrap().as_slice(),
        &[] as &[Value]
    );
    let (dl_status, dl_headers, dl_bytes) = alice
        .raw(
            Method::GET,
            &format!(
                "/api/v1/vaults/{vault_id}/secrets/{login_id}/attachments/{attachment_id}/download"
            ),
            None,
        )
        .await;
    assert_eq!(dl_status, StatusCode::OK);
    assert_eq!(dl_bytes, b"attachment-bytes");
    assert_eq!(dl_headers["cache-control"], "no-store");
    assert!(
        dl_headers["content-disposition"]
            .to_str()
            .unwrap()
            .contains("receipt.txt")
    );

    let login_now = get_secret(&mut alice, &vault_id, &login_id).await;
    let share = alice
        .ok(
            Method::POST,
            "/api/v1/member-shares",
            Some(json!({
                "recipient_principal_id":bob_id,
                "vault_id":vault_id,"domain":"secret","item_id":login_id,
                "pinned_row_version":login_now["secret"]["row_version"],
                "projection":["value"],"ttl_secs":600
            })),
            StatusCode::CREATED,
        )
        .await;
    assert!(share["token"].as_str().unwrap().starts_with("vgs_"));

    // --- Bob: field_keys narrowing (notes only), no history/download/sign/share
    let mut bob = Client::new(built.router.clone());
    bob.login("bob@example.test").await;
    get_secret(&mut bob, &vault_id, &login_id).await;
    let notes = bob
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{login_id}/fields/notes/reveal"),
            Some(json!({})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(notes["value"], "login-notes-text");
    for (method, path, body) in [
        (
            Method::POST,
            format!("/api/v1/vaults/{vault_id}/secrets/{login_id}/reveal"),
            Some(json!({})),
        ),
        (
            Method::POST,
            "/api/v1/vg/resolve".to_owned(),
            Some(json!({"uri":format!("vg://{slug}/login-item#password")})),
        ),
        (
            Method::GET,
            format!("/api/v1/vaults/{vault_id}/secrets/{login_id}/versions"),
            None,
        ),
        (
            Method::GET,
            format!(
                "/api/v1/vaults/{vault_id}/secrets/{login_id}/attachments/{attachment_id}/download"
            ),
            None,
        ),
        (
            Method::POST,
            format!("/api/v1/vaults/{vault_id}/secrets/{ssh_id}/ssh-sign"),
            Some(json!({"data":b64_text("policy-sign-data")})),
        ),
    ] {
        let (status, _headers, value) = bob.call(method, &path, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {value}");
        assert!(!value.to_string().contains("login-pass"));
    }
    let (status, _headers, _value) = bob
        .call(
            Method::POST,
            "/api/v1/member-shares",
            Some(json!({
                "recipient_principal_id":alice_id,
                "vault_id":vault_id,"domain":"secret","item_id":login_id,
                "pinned_row_version":login_now["secret"]["row_version"],
                "projection":["value"],"ttl_secs":600
            })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // --- Carol: field_ids narrowing (cvv field only) ------------------------
    let mut carol = Client::new(built.router.clone());
    carol.login("carol@example.test").await;
    let cvv = carol
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{card_id}/fields/cvv/reveal"),
            Some(json!({})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(cvv["value"], "123");
    for path in [
        format!("/api/v1/vaults/{vault_id}/secrets/{card_id}/reveal"),
        format!("/api/v1/vaults/{vault_id}/secrets/{card_id}/fields/pin_hint/reveal"),
    ] {
        let (status, _headers, _value) = carol.call(Method::POST, &path, Some(json!({}))).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }

    // --- Gina: auth-group binding narrowed to one entry ---------------------
    let mut gina = Client::new(built.router.clone());
    gina.login("gina@example.test").await;
    get_secret(&mut gina, &vault_id, &login_id).await;
    let gina_reveal = gina
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{login_id}/reveal"),
            Some(json!({})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(
        b64_decode(gina_reveal["value"].as_str().unwrap()),
        b"login-pass"
    );
    let (status, _headers, _value) = gina
        .call(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/secrets/{wifi_id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // --- Dave: all_tags conjunction -----------------------------------------
    let mut dave = Client::new(built.router.clone());
    dave.login("dave@example.test").await;
    let both = dave
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{tagged_both_id}/reveal"),
            Some(json!({})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(b64_decode(both["value"].as_str().unwrap()), b"both-pass");
    for denied in [&tagged_env_id, &tagged_team_id] {
        let (status, _headers, _value) = dave
            .call(
                Method::GET,
                &format!("/api/v1/vaults/{vault_id}/secrets/{denied}"),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{denied}");
    }
    let dave_list = dave
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/secrets"),
            None,
            StatusCode::OK,
        )
        .await;
    let dave_keys: Vec<&str> = dave_list["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["key"].as_str().unwrap())
        .collect();
    assert_eq!(dave_keys, ["tagged-both"]);
    let dave_search = dave
        .ok(
            Method::GET,
            &format!("/api/v1/search?vault={slug}"),
            None,
            StatusCode::OK,
        )
        .await;
    assert_eq!(dave_search["total"], 1);
    assert_eq!(dave_search["facets"]["tags"]["env=prod"], 1);
    assert_eq!(dave_search["facets"]["tags"]["team=core"], 1);

    // --- Eve: tag mutations evaluated on BOTH old and proposed sets ----------
    let mut eve = Client::new(built.router.clone());
    eve.login("eve@example.test").await;
    let old_detail = get_secret(&mut admin, &vault_id, &tag_old_id).await;
    let (status, _headers, value) = eve
        .call(
            Method::PUT,
            &format!("/api/v1/vaults/{vault_id}/secrets/{tag_old_id}"),
            Some(json!({
                "expected_row_version":old_detail["secret"]["row_version"],
                "tags":[{"key":"env","value":"dev"}]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "old-side deny: {value}");
    let after_old = get_secret(&mut admin, &vault_id, &tag_old_id).await;
    assert_eq!(
        after_old["secret"]["tags"],
        json!([{"key":"env","value":"prod"}])
    );

    let new_detail = get_secret(&mut admin, &vault_id, &tag_new_id).await;
    let (status, _headers, value) = eve
        .call(
            Method::PUT,
            &format!("/api/v1/vaults/{vault_id}/secrets/{tag_new_id}"),
            Some(json!({
                "expected_row_version":new_detail["secret"]["row_version"],
                "tags":[{"key":"env","value":"prod"}]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "proposed-side deny: {value}");
    let after_new = get_secret(&mut admin, &vault_id, &tag_new_id).await;
    assert_eq!(
        after_new["secret"]["tags"],
        json!([{"key":"team","value":"core"}])
    );

    let ok_detail = get_secret(&mut admin, &vault_id, &tag_ok_id).await;
    eve.ok(
        Method::PUT,
        &format!("/api/v1/vaults/{vault_id}/secrets/{tag_ok_id}"),
        Some(json!({
            "expected_row_version":ok_detail["secret"]["row_version"],
            "tags":[{"key":"team","value":"infra"}]
        })),
        StatusCode::OK,
    )
    .await;
    let after_ok = get_secret(&mut admin, &vault_id, &tag_ok_id).await;
    assert_eq!(
        after_ok["secret"]["tags"],
        json!([{"key":"team","value":"infra"}])
    );

    // --- Frank: unprivileged callers get uniform 404 -------------------------
    let mut frank = Client::new(built.router.clone());
    frank.login("frank@example.test").await;
    let (denied_status, _h, denied_body) = frank
        .call(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/secrets/{login_id}"),
            None,
        )
        .await;
    let missing_id = Id::now_v7();
    let (missing_status, _h, missing_body) = frank
        .call(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/secrets/{missing_id}"),
            None,
        )
        .await;
    assert_eq!(denied_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(denied_body, missing_body);
    let (status, _h, _v) = frank
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{login_id}/reveal"),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let frank_search = frank
        .ok(
            Method::GET,
            &format!("/api/v1/search?vault={slug}"),
            None,
            StatusCode::OK,
        )
        .await;
    assert_eq!(frank_search["total"], 0);
    assert_eq!(
        frank_search["hits"].as_array().unwrap().as_slice(),
        &[] as &[Value]
    );

    // --- Explicit Deny on canonical `value` blocks the `#password` alias -----
    let mut deny_value = rule("deny", json!(["*"]), json!(["secret"]), &["reveal_field"]);
    deny_value["field_keys"] = json!(["value"]);
    deny_value["secret_types"] = json!(["login"]);
    create_policy(
        &mut admin,
        "alice-deny-value",
        json!([deny_value]),
        Some(alice_id),
    )
    .await;
    for (path, body) in [
        (
            format!("/api/v1/vaults/{vault_id}/secrets/{login_id}/reveal"),
            Some(json!({})),
        ),
        (
            "/api/v1/vg/resolve".to_owned(),
            Some(json!({"uri":format!("vg://{slug}/login-item#password")})),
        ),
        (
            format!("/api/v1/vaults/{vault_id}/secrets/{login_id}/fields/password/reveal"),
            Some(json!({})),
        ),
    ] {
        let (status, _h, value) = alice.call(Method::POST, &path, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {value}");
        assert!(!value.to_string().contains("login-pass"));
    }
    // The deny is narrowed to login secrets: wifi #password still resolves.
    let r = resolve(&mut alice, &format!("vg://{slug}/wifi-item#password")).await;
    assert_eq!(r["canonical_target"], "value");

    // --- Explicit Deny on canonical `cvv` blocks the `#csv` alias ------------
    let mut deny_cvv = rule("deny", json!(["*"]), json!(["secret"]), &["reveal_field"]);
    deny_cvv["field_keys"] = json!(["cvv"]);
    deny_cvv["secret_types"] = json!(["credit_card"]);
    create_policy(
        &mut admin,
        "alice-deny-cvv",
        json!([deny_cvv]),
        Some(alice_id),
    )
    .await;
    for (path, body) in [
        (
            "/api/v1/vg/resolve".to_owned(),
            Some(json!({"uri":format!("vg://{slug}/card-item#csv")})),
        ),
        (
            format!("/api/v1/vaults/{vault_id}/secrets/{card_id}/fields/cvv/reveal"),
            Some(json!({})),
        ),
    ] {
        let (status, _h, value) = alice.call(Method::POST, &path, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {value}");
    }
    let r = resolve(&mut alice, &format!("vg://{slug}/card-item#number")).await;
    assert_eq!(r["canonical_target"], "value");
}

#[tokio::test]
async fn policy_admin_mutations_preserve_admin_and_roll_back() {
    let (_dir, built) = boot("policy-admin.sqlite").await;
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;

    let root_doc = json!({"version":1,"rules":[
        rule("allow", json!(["*"]), json!(["*"]), &["admin","read_metadata"])
    ]});
    // First policy must bind the caller with an Admin allow.
    let (status, _h, value) = admin
        .call(
            Method::POST,
            "/api/v1/policies",
            Some(json!({"name":"root","document":root_doc})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    assert_eq!(value["error"], "first_policy_requires_admin_binding");

    let created = admin
        .ok(
            Method::POST,
            "/api/v1/policies",
            Some(json!({"name":"root","bind_caller":true,"document":root_doc})),
            StatusCode::CREATED,
        )
        .await;
    let policy_id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["row_version"], 0);

    // Stale row_version on update is a conflict.
    let (status, _h, value) = admin
        .call(
            Method::PUT,
            &format!("/api/v1/policies/{policy_id}"),
            Some(json!({
                "name":"root","priority":0,"document":root_doc,"row_version":999
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{value}");

    // Removing the caller's Admin allow would lock the admin out: the whole
    // update rolls back with admin_lockout and the document is unchanged.
    let no_admin_doc = json!({"version":1,"rules":[
        rule("allow", json!(["*"]), json!(["*"]), &["read_metadata"])
    ]});
    let (status, _h, value) = admin
        .call(
            Method::PUT,
            &format!("/api/v1/policies/{policy_id}"),
            Some(json!({
                "name":"root","priority":0,"document":no_admin_doc,"row_version":0
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{value}");
    assert_eq!(value["error"], "admin_lockout");
    let after = admin
        .ok(
            Method::GET,
            &format!("/api/v1/policies/{policy_id}"),
            None,
            StatusCode::OK,
        )
        .await;
    assert_eq!(after["row_version"], 0);
    assert!(
        after["document"]["rules"][0]["capabilities"]
            .as_array()
            .unwrap()
            .contains(&json!("admin"))
    );

    // A correct update (Admin retained) succeeds and bumps row_version.
    let updated = admin
        .ok(
            Method::PUT,
            &format!("/api/v1/policies/{policy_id}"),
            Some(json!({
                "name":"root-renamed","priority":0,"document":root_doc,"row_version":0
            })),
            StatusCode::OK,
        )
        .await;
    assert_eq!(updated["name"], "root-renamed");
    assert_eq!(updated["row_version"], 1);

    // Dry-run evaluation agrees the caller holds Admin.
    let decision = admin
        .ok(
            Method::POST,
            "/api/v1/policies/evaluate",
            Some(json!({"target":"*","kind":"secret","capability":"admin"})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(decision["effect"], "allow");
}
