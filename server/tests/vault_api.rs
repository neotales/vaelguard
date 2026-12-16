//! Comprehensive Mark 2 E2E coverage for the `vaelguard-server` `/api/v1/**`
//! vault API: single-instance flavors, tree/flat addressing and group moves,
//! custom/stateful fields, attachments and versions, standalone certs/keys,
//! icons and templates, SSH signing, expiring member shares, client-E2EE
//! vault creation, and shared vs split SQLite topologies.
#![forbid(unsafe_code)]
#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::many_single_char_names
)]

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::{Signature as EdSignature, Verifier as _, VerifyingKey as EdVerifyingKey};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tower::ServiceExt as _;
use vaelguard_core::{Id, InstanceFlavor, KeyBytes, KeyUsage as CoreKeyUsage};
use vaelguard_server::{BuiltApp, RateLimitSettings, Settings, StartupError, app_with_handles};

const PASSWORD: &str = "vault-api-fixture-passphrase-123";

struct Client {
    app: Router,
    session: String,
    csrf: String,
    api_key: Option<String>,
}

impl Client {
    fn new(app: Router) -> Self {
        Self {
            app,
            session: String::new(),
            csrf: String::new(),
            api_key: None,
        }
    }

    fn with_api_key(app: Router, key: String) -> Self {
        Self {
            app,
            session: String::new(),
            csrf: String::new(),
            api_key: Some(key),
        }
    }

    async fn send_request(&mut self, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
        let response = self.app.clone().oneshot(request).await.unwrap();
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

    async fn raw(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        self.raw_full(method, path, body, &[]).await
    }

    async fn raw_full(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Value>,
        extra_headers: &[(&str, String)],
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let is_unsafe = method != Method::GET && method != Method::HEAD;
        let mut request = Request::builder()
            .method(method.clone())
            .uri(path)
            .header("host", "127.0.0.1:8787");
        if let Some(key) = &self.api_key {
            request = request.header("authorization", format!("Bearer {key}"));
        } else {
            request = request.header(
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
            if is_unsafe {
                request = request
                    .header("origin", "http://127.0.0.1:8787")
                    .header("x-csrf-token", &self.csrf);
            }
        }
        for (name, value) in extra_headers {
            request = request.header(*name, value.as_str());
        }
        let payload = body.map_or_else(String::new, |v| v.to_string());
        let request = request
            .header("content-type", "application/json")
            .body(Body::from(payload))
            .unwrap();
        self.send_request(request).await
    }

    async fn raw_bytes(
        &mut self,
        method: Method,
        path: &str,
        bytes: Vec<u8>,
        content_type: &str,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut request = Request::builder()
            .method(method.clone())
            .uri(path)
            .header("host", "127.0.0.1:8787")
            .header(
                "cookie",
                format!(
                    "neotales.session={}; neotales.csrf={}",
                    self.session, self.csrf
                ),
            )
            .header("origin", "http://127.0.0.1:8787")
            .header("x-csrf-token", &self.csrf)
            .header("content-type", content_type);
        if let Some(key) = &self.api_key {
            request = request.header("authorization", format!("Bearer {key}"));
        }
        let request = request.body(Body::from(bytes)).unwrap();
        self.send_request(request).await
    }

    async fn call(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, Value) {
        self.call_full(method, path, body, &[]).await
    }

    async fn call_full(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Value>,
        extra_headers: &[(&str, String)],
    ) -> (StatusCode, HeaderMap, Value) {
        let (status, headers, bytes) = self.raw_full(method, path, body, extra_headers).await;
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
    B64.encode(text.as_bytes())
}

fn b64_bytes(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

fn decode_b64(text: &str) -> Vec<u8> {
    B64.decode(text).unwrap()
}

fn wire_value(value: &Value) -> Vec<u8> {
    decode_b64(value.as_str().unwrap())
}

fn no_rate_limits() -> RateLimitSettings {
    RateLimitSettings {
        enabled: false,
        auth_per_minute: 600,
        api_per_minute: 6000,
    }
}

fn make_settings(
    dir: &std::path::Path,
    db_name: &str,
    flavor: InstanceFlavor,
    kek: Option<[u8; 32]>,
) -> Settings {
    let mut settings = Settings::new(dir.join(db_name))
        .with_key([71; 32])
        .with_admin("owner@example.test", PASSWORD)
        .with_instance_flavor(flavor)
        .with_rate_limits(no_rate_limits());
    if let Some(kek) = kek {
        settings = settings.with_initial_vault_kek(KeyBytes::new(kek));
    }
    settings
}

async fn boot(dir: &std::path::Path, db_name: &str, flavor: InstanceFlavor) -> BuiltApp {
    app_with_handles(make_settings(dir, db_name, flavor, Some([61; 32])))
        .await
        .unwrap()
}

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

async fn add_vault_member(admin: &mut Client, uid: Id) -> Value {
    admin
        .ok(
            Method::POST,
            "/api/v1/vault-members",
            Some(json!({"principal_id":uid,"role":"member","state":"active"})),
            StatusCode::CREATED,
        )
        .await
}

async fn set_vault_member_state(admin: &mut Client, uid: Id, state: &str) {
    let members = admin
        .ok(
            Method::GET,
            "/api/v1/vault-members?include_revoked=true",
            None,
            StatusCode::OK,
        )
        .await;
    let row = members["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["principal_id"] == uid.to_string())
        .unwrap_or_else(|| panic!("member {uid} not listed: {members}"));
    let rv = row["row_version"].as_u64().unwrap();
    admin
        .ok(
            Method::PATCH,
            &format!("/api/v1/vault-members/{uid}"),
            Some(json!({"state":state,"expected_row_version":rv})),
            StatusCode::OK,
        )
        .await;
}

async fn make_vault(client: &mut Client, slug: &str) -> Value {
    client
        .ok(
            Method::POST,
            "/api/v1/vaults",
            Some(json!({"slug":slug,"name":slug})),
            StatusCode::CREATED,
        )
        .await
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

fn secret_id(detail: &Value) -> String {
    detail["secret"]["id"].as_str().unwrap().to_owned()
}

fn secret_rv(detail: &Value) -> u64 {
    detail["secret"]["row_version"].as_u64().unwrap()
}

async fn get_secret(client: &mut Client, vault_id: &str, sid: &str) -> Value {
    client
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/secrets/{sid}"),
            None,
            StatusCode::OK,
        )
        .await
}

async fn reveal_secret(client: &mut Client, vault_id: &str, sid: &str) -> Value {
    client
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{sid}/reveal"),
            Some(json!({})),
            StatusCode::OK,
        )
        .await
}

async fn reveal_field(
    client: &mut Client,
    vault_id: &str,
    sid: &str,
    field_key: &str,
    body: Value,
) -> Value {
    client
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{sid}/fields/{field_key}/reveal"),
            Some(body),
            StatusCode::OK,
        )
        .await
}

#[tokio::test]
async fn flavors_capabilities_and_restart_conflict() {
    // --- user flavor: single human, no certs/keys/sharing/shared vaults ---
    let dir = canonical_tempdir().unwrap();
    let built = boot(dir.path(), "user.sqlite", InstanceFlavor::User).await;
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;
    let caps = admin
        .ok(Method::GET, "/api/v1/capabilities", None, StatusCode::OK)
        .await;
    assert_eq!(caps["flavor"], "user");
    assert_eq!(caps["certs_enabled"], false);
    assert_eq!(caps["keys_enabled"], false);
    assert_eq!(caps["sharing_enabled"], false);
    assert_eq!(caps["multi_tenant"], false);
    assert_eq!(caps["store_format"], "remote_server");
    assert_eq!(caps["scope_id"], built.vault_state.scope_id.to_string());

    let (second_id, _) = create_user(&mut admin, "second@example.test").await;
    let (status, _h, value) = admin
        .call(
            Method::POST,
            "/api/v1/vault-members",
            Some(json!({"principal_id":second_id,"role":"member","state":"active"})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{value}");

    let (status, _h, value) = admin
        .call(
            Method::POST,
            "/api/v1/vaults",
            Some(json!({"slug":"shared-vault","name":"Shared","vault_kind":"shared"})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");

    let (status, _h, value) = admin
        .call(Method::POST, "/api/v1/member-shares", Some(json!({})))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");

    // A personal vault still works on a user instance.
    make_vault(&mut admin, "user-vault").await;
    drop(admin);
    drop(built);

    // --- family flavor: sharing on, certs/keys off, members and groups work ---
    let dir = canonical_tempdir().unwrap();
    let built = boot(dir.path(), "family.sqlite", InstanceFlavor::Family).await;
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;
    let caps = admin
        .ok(Method::GET, "/api/v1/capabilities", None, StatusCode::OK)
        .await;
    assert_eq!(caps["flavor"], "family");
    assert_eq!(caps["certs_enabled"], false);
    assert_eq!(caps["keys_enabled"], false);
    assert_eq!(caps["sharing_enabled"], true);
    assert_eq!(caps["multi_tenant"], false);

    let (kid_id, _) = create_user(&mut admin, "kid@example.test").await;
    add_vault_member(&mut admin, kid_id).await;
    let group = admin
        .ok(
            Method::POST,
            "/api/v1/vault-member-groups",
            Some(json!({"name":"kids"})),
            StatusCode::CREATED,
        )
        .await;
    let gid = group["id"].as_str().unwrap().to_owned();
    admin
        .ok(
            Method::POST,
            &format!("/api/v1/vault-member-groups/{gid}/members/{kid_id}"),
            None,
            StatusCode::NO_CONTENT,
        )
        .await;
    let groups = admin
        .ok(
            Method::GET,
            "/api/v1/vault-member-groups",
            None,
            StatusCode::OK,
        )
        .await;
    assert!(groups.to_string().contains(&gid));
    let members = admin
        .ok(Method::GET, "/api/v1/vault-members", None, StatusCode::OK)
        .await;
    assert_eq!(members["members"].as_array().unwrap().len(), 2);
    drop(admin);
    drop(built);

    // --- business flavor (default): certs/keys/sharing on, locked-boot caps ---
    let dir = canonical_tempdir().unwrap();
    let biz_db = dir.path().join("business.sqlite");
    let built = app_with_handles(make_settings(
        dir.path(),
        "business.sqlite",
        InstanceFlavor::Business,
        None,
    ))
    .await
    .unwrap();
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;
    let caps = admin
        .ok(Method::GET, "/api/v1/capabilities", None, StatusCode::OK)
        .await;
    assert_eq!(caps["flavor"], "business");
    assert_eq!(caps["certs_enabled"], true);
    assert_eq!(caps["keys_enabled"], true);
    assert_eq!(caps["sharing_enabled"], true);
    assert_eq!(caps["multi_tenant"], false);
    // Capabilities work while locked; vault data routes do not.
    let (status, _h, value) = admin.call(Method::GET, "/api/v1/vaults", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{value}");
    assert_eq!(value["error"], "vault_locked");
    let kek_hex = "3e".repeat(32);
    admin
        .ok(
            Method::POST,
            "/api/v1/system/unlock",
            Some(json!({"kek_hex":kek_hex})),
            StatusCode::OK,
        )
        .await;
    admin
        .ok(Method::GET, "/api/v1/vaults", None, StatusCode::OK)
        .await;
    drop(admin);
    drop(built);

    // Conflicting explicit flavor on restart fails closed with StartupError::Key.
    let conflict = app_with_handles(make_settings(
        dir.path(),
        "business.sqlite",
        InstanceFlavor::Family,
        Some([62; 32]),
    ))
    .await;
    match conflict {
        Err(StartupError::Key(message)) => {
            assert!(message.contains("conflicts with persisted"), "{message}");
        }
        Err(other) => panic!("expected StartupError::Key conflict, got {other:?}"),
        Ok(_built) => panic!("conflicting explicit flavor must fail closed"),
    }
    let _ = &biz_db;

    // --- explicit cert_key_ui_enabled override on a business instance ---
    let dir = canonical_tempdir().unwrap();
    let settings = make_settings(
        dir.path(),
        "override.sqlite",
        InstanceFlavor::Business,
        Some([61; 32]),
    )
    .with_cert_key_ui_enabled(false);
    let built = app_with_handles(settings).await.unwrap();
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;
    let caps = admin
        .ok(Method::GET, "/api/v1/capabilities", None, StatusCode::OK)
        .await;
    assert_eq!(caps["flavor"], "business");
    assert_eq!(caps["certs_enabled"], false);
    assert_eq!(caps["keys_enabled"], false);
    assert_eq!(caps["sharing_enabled"], true);
}

async fn make_group(client: &mut Client, vault_id: &str, body: Value) -> Value {
    client
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/groups"),
            Some(body),
            StatusCode::CREATED,
        )
        .await
}

async fn list_groups(client: &mut Client, vault_id: &str) -> Value {
    client
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/groups"),
            None,
            StatusCode::OK,
        )
        .await
}

fn group_by_id<'a>(groups: &'a Value, gid: &str) -> &'a Value {
    groups["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["id"] == gid)
        .unwrap_or_else(|| panic!("group {gid} missing: {groups}"))
}

async fn secret_snapshot(built: &BuiltApp, vault_id: Id, sid: Id) -> (u64, String, Vec<u8>) {
    let secret = built
        .vault_state
        .vault_store
        .get_secret(built.vault_state.scope_id, vault_id, sid)
        .await
        .unwrap();
    (
        secret.row_version,
        secret.value_seal_id.to_string(),
        secret.value_cipher.clone(),
    )
}

#[tokio::test]
async fn tree_flat_addressing_groups_reorder_and_cas() {
    let dir = canonical_tempdir().unwrap();
    let built = boot(dir.path(), "tree.sqlite", InstanceFlavor::Business).await;
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;
    let status = admin
        .ok(Method::GET, "/api/v1/system/status", None, StatusCode::OK)
        .await;
    assert_eq!(status["db_mode"], "shared");

    let vault = make_vault(&mut admin, "treevault").await;
    let vault_id = vault["id"].as_str().unwrap().to_owned();
    let vault_uuid = Id::parse_str(&vault_id).unwrap();

    let prod = make_group(&mut admin, &vault_id, json!({"name":"Prod","slug":"prod"})).await;
    let prod_id = prod["id"].as_str().unwrap().to_owned();
    let api = make_group(
        &mut admin,
        &vault_id,
        json!({"name":"API","slug":"api","parent_id":prod_id}),
    )
    .await;
    let api_id = api["id"].as_str().unwrap().to_owned();
    assert_eq!(api["full_prefix"], "prod/api");

    // Tree addressing.
    let tree = make_secret(
        &mut admin,
        &vault_id,
        json!({
            "group_id":api_id,"leaf_key":"stripe","secret_type":"login",
            "username":"u","value":b64_text("tree-pass")
        }),
    )
    .await;
    assert_eq!(tree["secret"]["key"], "prod/api/stripe");
    assert_eq!(
        tree["secret"]["key"],
        format!("{}/stripe", api["full_prefix"].as_str().unwrap())
    );
    let tree_sid = secret_id(&tree);
    let tree_uuid = Id::parse_str(&tree_sid).unwrap();

    // Flat addressing of the identical canonical key collides (same key).
    let (status, _h, value) = admin
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets"),
            Some(json!({
                "key":"prod/api/stripe","create_missing_groups":false,
                "secret_type":"login","value":b64_text("flat-pass")
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{value}");

    // Flat creation succeeds with create_missing_groups and lands canonically.
    let flat = make_secret(
        &mut admin,
        &vault_id,
        json!({
            "key":"prod/api/flat-item","create_missing_groups":true,
            "secret_type":"login","value":b64_text("flat-pass")
        }),
    )
    .await;
    assert_eq!(flat["secret"]["key"], "prod/api/flat-item");
    assert_eq!(flat["secret"]["group_id"], api_id);

    // Tree addressing of the flat-created key also collides.
    let (status, _h, value) = admin
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets"),
            Some(json!({
                "group_id":api_id,"leaf_key":"flat-item",
                "secret_type":"login","value":b64_text("tree-pass-2")
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{value}");

    // Mutually exclusive addressing: both-set and neither-set are 400.
    for body in [
        json!({"key":"prod/api/x","leaf_key":"x","secret_type":"login","value":b64_text("v")}),
        json!({"key":"prod/api/x","leaf_key":"x","group_id":api_id,"secret_type":"login","value":b64_text("v")}),
        json!({"secret_type":"login","value":b64_text("v")}),
        json!({"group_id":api_id,"secret_type":"login","value":b64_text("v")}),
    ] {
        let (status, _h, value) = admin
            .call(
                Method::POST,
                &format!("/api/v1/vaults/{vault_id}/secrets"),
                Some(body.clone()),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {value}");
        assert_eq!(value["error"], "invalid_address");
    }

    // Flat key whose groups are missing, without the flag, is not found.
    let (status, _h, _value) = admin
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets"),
            Some(json!({
                "key":"newdeep/nested/item","create_missing_groups":false,
                "secret_type":"login","value":b64_text("v")
            })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // create_missing_groups failure rolls back: reuse an existing secret id
    // with a new deep key; the in-transaction failure must leave no groups.
    let anchor_id = Id::now_v7().to_string();
    let anchor = make_secret(
        &mut admin,
        &vault_id,
        json!({"id":anchor_id,"leaf_key":"anchor","secret_type":"login","value":b64_text("anchor")}),
    )
    .await;
    assert_eq!(secret_id(&anchor), anchor_id);
    let (status, _h, value) = admin
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets"),
            Some(json!({
                "id":anchor_id,"key":"deep/nested/orphan","create_missing_groups":true,
                "secret_type":"login","value":b64_text("orphan")
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{value}");
    let groups_now = list_groups(&mut admin, &vault_id).await;
    for prefix in ["deep", "deep/nested"] {
        assert!(
            groups_now["groups"]
                .as_array()
                .unwrap()
                .iter()
                .all(|g| g["full_prefix"] != prefix),
            "orphan group {prefix} survived rollback: {groups_now}"
        );
    }

    // Display-name-only PATCH preserves slug and full_prefix.
    let api_now = group_by_id(&list_groups(&mut admin, &vault_id).await, &api_id).clone();
    let patched = admin
        .ok(
            Method::PATCH,
            &format!("/api/v1/vaults/{vault_id}/groups/{api_id}"),
            Some(json!({
                "expected_row_version":api_now["row_version"],
                "name":"API Services"
            })),
            StatusCode::OK,
        )
        .await;
    assert_eq!(patched["name"], "API Services");
    assert_eq!(patched["slug"], "api");
    assert_eq!(patched["full_prefix"], "prod/api");

    // Slug rename rewrites descendant prefixes; the secret row is untouched.
    let before = secret_snapshot(&built, vault_uuid, tree_uuid).await;
    let prod_now = group_by_id(&list_groups(&mut admin, &vault_id).await, &prod_id).clone();
    admin
        .ok(
            Method::PATCH,
            &format!("/api/v1/vaults/{vault_id}/groups/{prod_id}"),
            Some(json!({
                "expected_row_version":prod_now["row_version"],"slug":"production"
            })),
            StatusCode::OK,
        )
        .await;
    let after_rename = list_groups(&mut admin, &vault_id).await;
    assert_eq!(
        group_by_id(&after_rename, &api_id)["full_prefix"],
        "production/api"
    );
    let detail = get_secret(&mut admin, &vault_id, &tree_sid).await;
    assert_eq!(detail["secret"]["key"], "production/api/stripe");
    assert_eq!(
        secret_snapshot(&built, vault_uuid, tree_uuid).await,
        before,
        "slug rename must not rewrite/reseal secret rows"
    );

    // Parent move (under archive, then to root) likewise touches no secrets.
    let archive = make_group(
        &mut admin,
        &vault_id,
        json!({"name":"Archive","slug":"archive"}),
    )
    .await;
    let archive_id = archive["id"].as_str().unwrap().to_owned();
    let api_now = group_by_id(&list_groups(&mut admin, &vault_id).await, &api_id).clone();
    let moved = admin
        .ok(
            Method::PATCH,
            &format!("/api/v1/vaults/{vault_id}/groups/{api_id}"),
            Some(json!({
                "expected_row_version":api_now["row_version"],"parent_id":archive_id
            })),
            StatusCode::OK,
        )
        .await;
    assert_eq!(moved["full_prefix"], "archive/api");
    assert_eq!(
        secret_snapshot(&built, vault_uuid, tree_uuid).await,
        before,
        "group move must not rewrite/reseal secret rows"
    );
    let api_now = group_by_id(&list_groups(&mut admin, &vault_id).await, &api_id).clone();
    let rooted = admin
        .ok(
            Method::PATCH,
            &format!("/api/v1/vaults/{vault_id}/groups/{api_id}"),
            Some(json!({
                "expected_row_version":api_now["row_version"],"parent_id":Value::Null
            })),
            StatusCode::OK,
        )
        .await;
    assert_eq!(rooted["full_prefix"], "api");
    assert_eq!(rooted["parent_id"], Value::Null);
    let detail = get_secret(&mut admin, &vault_id, &tree_sid).await;
    assert_eq!(detail["secret"]["key"], "api/stripe");
    assert_eq!(secret_snapshot(&built, vault_uuid, tree_uuid).await, before);

    // --- Reorder + CAS in an isolated vault ---------------------------------
    let order_vault = make_vault(&mut admin, "ordervault").await;
    let ov_id = order_vault["id"].as_str().unwrap().to_owned();
    let mut group_ids = Vec::new();
    for slug in ["r-one", "r-two", "r-three"] {
        let g = admin
            .ok(
                Method::POST,
                &format!("/api/v1/vaults/{ov_id}/groups"),
                Some(json!({"name":slug,"slug":slug})),
                StatusCode::CREATED,
            )
            .await;
        group_ids.push(g["id"].as_str().unwrap().to_owned());
    }
    let reordered = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{ov_id}/groups/reorder"),
            Some(json!({"ordered_ids":[group_ids[2], group_ids[0], group_ids[1]]})),
            StatusCode::OK,
        )
        .await;
    // The groups list itself is prefix-ordered; the reorder is carried by
    // sort_order (1024-spaced in the requested sequence).
    let sort_of = |want: &str| -> i64 {
        reordered["groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["id"] == want)
            .unwrap_or_else(|| panic!("group {want} missing: {reordered}"))["sort_order"]
            .as_i64()
            .unwrap()
    };
    assert_eq!(sort_of(&group_ids[2]), 1024);
    assert_eq!(sort_of(&group_ids[0]), 2048);
    assert_eq!(sort_of(&group_ids[1]), 3072);

    let mut secret_ids = Vec::new();
    for leaf in ["s-one", "s-two", "s-three"] {
        let s = make_secret(
            &mut admin,
            &ov_id,
            json!({"leaf_key":leaf,"secret_type":"login","value":b64_text("v")}),
        )
        .await;
        secret_ids.push(secret_id(&s));
    }
    admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{ov_id}/secrets/reorder"),
            Some(json!({"ordered_ids":[secret_ids[2], secret_ids[0], secret_ids[1]]})),
            StatusCode::OK,
        )
        .await;
    let list = admin
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{ov_id}/secrets"),
            None,
            StatusCode::OK,
        )
        .await;
    let listed: Vec<&str> = list["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        listed,
        vec![
            secret_ids[2].as_str(),
            secret_ids[0].as_str(),
            secret_ids[1].as_str()
        ]
    );

    // Stale edit -> 412 (If-Match header and body both stale-agreeing).
    let (status, _h, value) = admin
        .call_full(
            Method::PUT,
            &format!("/api/v1/vaults/{ov_id}/secrets/{}", secret_ids[0]),
            Some(json!({"expected_row_version":99,"value":b64_text("stale")})),
            &[("if-match", "\"99\"".to_owned())],
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{value}");
    assert_eq!(value["error"], "precondition_failed");
    let (status, _h, _value) = admin
        .call(
            Method::PUT,
            &format!("/api/v1/vaults/{ov_id}/secrets/{}", secret_ids[0]),
            Some(json!({"expected_row_version":99,"value":b64_text("stale")})),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);

    // Key collision on update -> 409 (distinct from stale 412). The reorder
    // bumped row_versions, so read the current version first.
    let cas_current = get_secret(&mut admin, &ov_id, &secret_ids[0]).await;
    let cas_rv = secret_rv(&cas_current);
    let (status, _h, value) = admin
        .call(
            Method::PUT,
            &format!("/api/v1/vaults/{ov_id}/secrets/{}", secret_ids[0]),
            Some(json!({"expected_row_version":cas_rv,"key":"s-two"})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{value}");

    // A correct CAS update succeeds and reveals the new value.
    let updated = admin
        .ok(
            Method::PUT,
            &format!("/api/v1/vaults/{ov_id}/secrets/{}", secret_ids[0]),
            Some(json!({"expected_row_version":cas_rv,"value":b64_text("cas-new-pass")})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(secret_rv(&updated), cas_rv + 1);
    let revealed = reveal_secret(&mut admin, &ov_id, &secret_ids[0]).await;
    assert_eq!(wire_value(&revealed["value"]), b"cas-new-pass");
}

#[tokio::test]
async fn fields_stateful_attachments_and_versions() {
    use vaelguard_core::api::{
        SecretFieldDto, SecretFieldUpdateDto, UpdateSecretDto, WireSecretBytes, WireSecretText,
    };
    use vaelguard_core::{FieldTypeHint, SecretBytes};

    let dir = canonical_tempdir().unwrap();
    let built = boot(dir.path(), "fields.sqlite", InstanceFlavor::Business).await;
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;
    let vault = make_vault(&mut admin, "fieldvault").await;
    let vault_id = vault["id"].as_str().unwrap().to_owned();

    let totp_uri =
        "otpauth://totp/Issuer:alice?secret=JBSWY3DPEHPK3PXP&issuer=Issuer&digits=6&period=30";
    let hotp_uri =
        "otpauth://hotp/Issuer:alice?secret=JBSWY3DPEHPK3PXP&issuer=Issuer&digits=6&counter=7";
    let created = make_secret(
        &mut admin,
        &vault_id,
        json!({
            "leaf_key":"stateful-item","secret_type":"login","username":"alice",
            "value":b64_text("stateful-pass-v1"),
            "fields":[
                {"name":"totp","type_hint":"totp","encrypted":true,"value":totp_uri},
                {"name":"hotp","type_hint":"hotp","encrypted":true,"value":hotp_uri},
                {"name":"recovery_codes","type_hint":"recovery_codes","encrypted":true,"value":"rc-one\nrc-two\nrc-three"},
                {"name":"passkey","type_hint":"passkey","encrypted":true,"value":"passkey-credential-fixture"},
                {"name":"extra_note","type_hint":"text","encrypted":true,"value":"extra-sealed-note"}
            ]
        }),
    )
    .await;
    let sid = secret_id(&created);
    assert_eq!(secret_rv(&created), 1);

    // Mandatory-sealed hints fail closed when encrypted:false.
    for (leaf, field) in [
        (
            "bad-secret",
            json!({"name":"api_token","type_hint":"secret","encrypted":false,"value":"plain-token"}),
        ),
        (
            "bad-password",
            json!({"name":"custom_pw","type_hint":"password","encrypted":false,"value":"plain-pw"}),
        ),
        (
            "bad-totp",
            json!({"name":"my_totp","type_hint":"totp","encrypted":false,"value":totp_uri}),
        ),
        (
            "bad-hotp",
            json!({"name":"my_hotp","type_hint":"hotp","encrypted":false,"value":hotp_uri}),
        ),
        (
            "bad-passkey",
            json!({"name":"my_passkey","type_hint":"passkey","encrypted":false,"value":"plain-passkey"}),
        ),
        (
            "bad-recovery",
            json!({"name":"my_recovery","type_hint":"recovery_codes","encrypted":false,"value":"rc-x"}),
        ),
    ] {
        let (status, _h, value) = admin
            .call(
                Method::POST,
                &format!("/api/v1/vaults/{vault_id}/secrets"),
                Some(json!({
                    "leaf_key":leaf,"secret_type":"login",
                    "value":b64_text("x"),"fields":[field]
                })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{leaf}: {value}");
    }
    // The single-field PUT route enforces the same rule for template fields.
    let (status, _h, _value) = admin
        .call(
            Method::PUT,
            &format!("/api/v1/vaults/{vault_id}/secrets/{sid}/fields/totp"),
            Some(json!({"name":"totp","type_hint":"totp","encrypted":false,"value":totp_uri})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Weak user: ReadMetadata only (no DownloadAttachment / ReadHistory).
    let (weak_id, _) = create_user(&mut admin, "weak@example.test").await;
    add_vault_member(&mut admin, weak_id).await;
    admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/grants"),
            Some(json!({
                "grant_scope":"vault","principal_kind":"user","principal_id":weak_id,
                "effect":"allow","permissions":["read_metadata"]
            })),
            StatusCode::CREATED,
        )
        .await;
    let mut weak = Client::new(built.router.clone());
    weak.login("weak@example.test").await;
    get_secret(&mut weak, &vault_id, &sid).await;

    // Partial PUT with PatchField::Keep preserves unrevealed sealed fields.
    let keep_update = UpdateSecretDto {
        expected_row_version: 1,
        value: Some(WireSecretBytes::new(SecretBytes::from_slice(
            b"stateful-pass-v2",
        ))),
        fields: Some(vec![
            SecretFieldUpdateDto::keep("totp"),
            SecretFieldUpdateDto::keep("hotp"),
            SecretFieldUpdateDto::keep("recovery_codes"),
            SecretFieldUpdateDto::keep("passkey"),
            SecretFieldUpdateDto::keep("extra_note"),
            SecretFieldUpdateDto::set(SecretFieldDto {
                name: "region".to_owned(),
                type_hint: FieldTypeHint::Text,
                encrypted: false,
                value: Some(WireSecretText::from_str_slice("eu-west")),
                ..SecretFieldDto::default()
            }),
        ]),
        ..UpdateSecretDto::default()
    };
    let keep_body = serde_json::to_value(&keep_update).unwrap();
    let updated = admin
        .ok(
            Method::PUT,
            &format!("/api/v1/vaults/{vault_id}/secrets/{sid}"),
            Some(keep_body),
            StatusCode::OK,
        )
        .await;
    assert_eq!(secret_rv(&updated), 2);
    let revealed = reveal_secret(&mut admin, &vault_id, &sid).await;
    assert_eq!(wire_value(&revealed["value"]), b"stateful-pass-v2");
    let field_value = |name: &str| -> String {
        revealed["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["name"] == name)
            .unwrap_or_else(|| panic!("field {name} missing: {revealed}"))["value"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(field_value("totp"), totp_uri);
    assert_eq!(field_value("extra_note"), "extra-sealed-note");
    assert_eq!(field_value("region"), "eu-west");

    // Passkey generic sealed reveal works.
    let passkey = reveal_field(&mut admin, &vault_id, &sid, "passkey", json!({})).await;
    assert_eq!(passkey["value"], "passkey-credential-fixture");

    // TOTP consume: 6-digit code, raw seed / URI never returned.
    let totp = reveal_field(&mut admin, &vault_id, &sid, "totp", json!({"consume":true})).await;
    let code = totp["code"].as_str().unwrap();
    assert_eq!(code.len(), 6, "{totp}");
    assert!(code.bytes().all(|b| b.is_ascii_digit()), "{totp}");
    assert_eq!(totp["type_hint"], "totp");
    let totp_serialized = totp.to_string();
    assert!(!totp_serialized.contains("JBSWY3DPEHPK3PXP"), "{totp}");
    assert!(!totp_serialized.contains("otpauth"), "{totp}");
    assert!(totp_serialized.contains(&code.to_owned()));

    // HOTP consume advances the counter atomically before returning a code.
    let hotp1 = reveal_field(&mut admin, &vault_id, &sid, "hotp", json!({"consume":true})).await;
    assert_eq!(hotp1["counter"], 7, "{hotp1}");
    assert_eq!(hotp1["code"].as_str().unwrap().len(), 6);
    let hotp2 = reveal_field(&mut admin, &vault_id, &sid, "hotp", json!({"consume":true})).await;
    assert_eq!(hotp2["counter"], 8, "{hotp2}");
    assert_ne!(hotp1["code"], hotp2["code"]);

    // Recovery codes consume exactly once under CAS.
    let rc1 = reveal_field(
        &mut admin,
        &vault_id,
        &sid,
        "recovery_codes",
        json!({"consume":true}),
    )
    .await;
    assert_eq!(rc1["code"], "rc-one", "{rc1}");
    assert_eq!(rc1["remaining"], 2);
    let (status, _h, value) = admin
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{sid}/fields/recovery_codes/reveal"),
            Some(json!({"consume":true,"code":"rc-one"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    let rc2 = reveal_field(
        &mut admin,
        &vault_id,
        &sid,
        "recovery_codes",
        json!({"consume":true,"code":"rc-two"}),
    )
    .await;
    assert_eq!(rc2["code"], "rc-two");
    assert_eq!(rc2["remaining"], 1);

    // Attachments: upload, gated download with attachment/no-store headers.
    let attachment = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{sid}/attachments"),
            Some(json!({
                "name":"evidence.txt","filename":"evidence.txt",
                "media_type":"text/plain","data":b64_text("attachment-fixture-bytes")
            })),
            StatusCode::CREATED,
        )
        .await;
    let attachment_id = attachment["attachment_id"].as_str().unwrap().to_owned();
    let (dl_status, dl_headers, dl_bytes) = admin
        .raw(
            Method::GET,
            &format!(
                "/api/v1/vaults/{vault_id}/secrets/{sid}/attachments/{attachment_id}/download"
            ),
            None,
        )
        .await;
    assert_eq!(dl_status, StatusCode::OK);
    assert_eq!(dl_bytes, b"attachment-fixture-bytes");
    assert_eq!(dl_headers["cache-control"], "no-store");
    assert!(
        dl_headers["content-disposition"]
            .to_str()
            .unwrap()
            .contains("attachment")
            && dl_headers["content-disposition"]
                .to_str()
                .unwrap()
                .contains("evidence.txt"),
        "{dl_headers:?}"
    );
    let (status, _h, _v) = weak
        .call(
            Method::GET,
            &format!(
                "/api/v1/vaults/{vault_id}/secrets/{sid}/attachments/{attachment_id}/download"
            ),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Version history is gated by ReadHistory; restore never rewinds stateful fields.
    let versions = admin
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/secrets/{sid}/versions"),
            None,
            StatusCode::OK,
        )
        .await;
    let version_numbers: Vec<u64> = versions["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["row_version"].as_u64().unwrap())
        .collect();
    assert!(version_numbers.contains(&1), "{versions}");
    assert!(version_numbers.len() >= 6, "{versions}");
    let (status, _h, _v) = weak
        .call(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/secrets/{sid}/versions"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let current = get_secret(&mut admin, &vault_id, &sid).await;
    let current_rv = secret_rv(&current);
    admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{sid}/versions/1/restore"),
            Some(json!({"expected_row_version":current_rv})),
            StatusCode::OK,
        )
        .await;
    let restored_reveal = reveal_secret(&mut admin, &vault_id, &sid).await;
    assert_eq!(
        wire_value(&restored_reveal["value"]),
        b"stateful-pass-v1",
        "restore must bring back the v1 primary value"
    );
    // HOTP counter preserved (next is 9, consumed 7 and 8 before restore).
    let hotp_after =
        reveal_field(&mut admin, &vault_id, &sid, "hotp", json!({"consume":true})).await;
    assert_eq!(hotp_after["counter"], 9, "{hotp_after}");
    // Consumed recovery codes stay consumed after restore.
    let (status, _h, _v) = admin
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{sid}/fields/recovery_codes/reveal"),
            Some(json!({"consume":true,"code":"rc-one"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let rc_last = reveal_field(
        &mut admin,
        &vault_id,
        &sid,
        "recovery_codes",
        json!({"consume":true,"code":"rc-three"}),
    )
    .await;
    assert_eq!(rc_last["code"], "rc-three");
    assert_eq!(rc_last["remaining"], 0);
}

#[tokio::test]
async fn certs_keys_icons_and_templates() {
    let dir = canonical_tempdir().unwrap();
    let built = boot(dir.path(), "certs.sqlite", InstanceFlavor::Business).await;
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;
    let vault = make_vault(&mut admin, "certvault").await;
    let vault_id = vault["id"].as_str().unwrap().to_owned();

    // Standalone private symmetric key: GET never leaks it, reveal does.
    let private_bytes = [7_u8; 32];
    let private_b64 = b64_bytes(&private_bytes);
    let key_created = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/keys"),
            Some(json!({
                "name":"sym-key","key_usage":"symmetric","key_kind":"symmetric256",
                "visibility":"private","algorithm":"aes-256-gcm",
                "private_key":private_b64,"public_blob":b64_bytes(b"sym-public")
            })),
            StatusCode::CREATED,
        )
        .await;
    assert!(key_created.get("private_key").is_none(), "{key_created}");
    assert!(
        !key_created.to_string().contains(&private_b64),
        "create response leaked private key"
    );
    let key_id = key_created["id"].as_str().unwrap().to_owned();
    assert_eq!(key_created["row_version"], 1);

    let key_get = admin
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/keys/{key_id}"),
            None,
            StatusCode::OK,
        )
        .await;
    assert!(key_get.get("private_key").is_none(), "{key_get}");
    assert!(!key_get.to_string().contains(&private_b64));

    let (status, headers, revealed_key) = admin
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/keys/{key_id}/reveal"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{revealed_key}");
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(wire_value(&revealed_key["private_key"]), private_bytes);

    // Public key for pairing / later shares.
    let public_key = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/keys"),
            Some(json!({
                "name":"pub-key","key_usage":"signing","key_kind":"ed25519",
                "visibility":"public","algorithm":"ed25519",
                "public_blob":b64_bytes(b"pub-blob-bytes")
            })),
            StatusCode::CREATED,
        )
        .await;
    let public_key_id = public_key["id"].as_str().unwrap().to_owned();

    // Certificate paired to the private key.
    let cert = rcgen::generate_simple_self_signed(vec!["web-cert".into()]).unwrap();
    let der = cert.cert.der().to_vec();
    let cert_created = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/certs"),
            Some(json!({
                "name":"web-cert","encoding":"der",
                "subject":"CN=web-cert","issuer":"CN=web-cert","serial":"01AB",
                "not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z",
                "key_id":key_id,"leaf":b64_bytes(&der)
            })),
            StatusCode::CREATED,
        )
        .await;
    let cert_id = cert_created["cert"]["id"].as_str().unwrap().to_owned();
    assert_eq!(cert_created["cert"]["key_id"], key_id);
    assert_eq!(decode_b64(cert_created["leaf"].as_str().unwrap()), der);
    let cert_get = admin
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/certs/{cert_id}"),
            None,
            StatusCode::OK,
        )
        .await;
    assert_eq!(decode_b64(cert_get["leaf"].as_str().unwrap()), der);
    let cert_patched = admin
        .ok(
            Method::PATCH,
            &format!("/api/v1/vaults/{vault_id}/certs/{cert_id}"),
            Some(json!({"expected_row_version":1,"name":"web-cert-renamed"})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(cert_patched["cert"]["name"], "web-cert-renamed");

    // Revoking the key blocks subsequent reveal with 410 key_revoked.
    admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/keys/{key_id}/revoke"),
            Some(json!({"expected_row_version":1})),
            StatusCode::OK,
        )
        .await;
    let (status, _h, value) = admin
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/keys/{key_id}/reveal"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::GONE, "{value}");
    assert_eq!(value["error"], "key_revoked");
    let _ = public_key_id;

    // Icons: built-in fetch, custom PNG upload/fetch/delete.
    let builtin_icon = admin
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/icons/dragon"),
            None,
            StatusCode::OK,
        )
        .await;
    assert_eq!(builtin_icon["id"], "dragon");
    assert_eq!(builtin_icon["kind"], "built_in");

    let png = B64
        .decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGNgYGBgAAAABQABpfZFQAAAAABJRU5ErkJggg==")
        .unwrap();
    let icon_id = Id::now_v7().to_string();
    let (status, _h, value) = admin
        .raw_bytes(
            Method::PUT,
            &format!("/api/v1/vaults/{vault_id}/icons/{icon_id}"),
            png.clone(),
            "image/png",
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&value)
    );
    let (status, headers, fetched) = admin
        .raw(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/icons/{icon_id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["content-type"], "image/png");
    assert!(
        fetched.starts_with(&[0x89, b'P', b'N', b'G']),
        "{fetched:?}"
    );
    admin
        .ok(
            Method::DELETE,
            &format!("/api/v1/vaults/{vault_id}/icons/{icon_id}"),
            None,
            StatusCode::OK,
        )
        .await;
    let (status, _h, _v) = admin
        .call(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/icons/{icon_id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Templates: 9 built-ins seeded, custom publish/retire, built-in retire refused.
    let templates = admin
        .ok(Method::GET, "/api/v1/templates", None, StatusCode::OK)
        .await;
    let builtin_types: Vec<&str> = templates["templates"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["owner_scope_id"].is_null())
        .map(|t| t["secret_type"].as_str().unwrap())
        .collect();
    let mut sorted = builtin_types.clone();
    sorted.sort_unstable();
    assert_eq!(
        sorted,
        [
            "api_key",
            "bank_account",
            "credit_card",
            "database",
            "device",
            "login",
            "ssh",
            "ssn",
            "wifi"
        ]
    );

    let custom_type = "custom_0123456789abcdef0123456789abcdef";
    let published = admin
        .ok(
            Method::POST,
            "/api/v1/templates",
            Some(json!({
                "secret_type":custom_type,"revision":1,"owner_scope_id":Value::Null,
                "display_name":"Deploy Key","leaf_label":"Title","value_label":"Token",
                "state":"published",
                "fields":[
                    {"field_key":"token","target":"value","label":"Token","type_hint":"secret","storage":"sealed","required":true,"featured":true,"sort_order":0},
                    {"field_key":"region","target":"custom","label":"Region","type_hint":"text","storage":"plain","required":false,"featured":false,"sort_order":10}
                ],
                "aliases":[]
            })),
            StatusCode::CREATED,
        )
        .await;
    assert_eq!(published["secret_type"], custom_type);
    assert_eq!(published["state"], "published");

    make_secret(
        &mut admin,
        &vault_id,
        json!({
            "leaf_key":"custom-item","secret_type":custom_type,"template_revision":1,
            "value":b64_text("custom-token-value"),
            "fields":[{"name":"region","type_hint":"text","encrypted":false,"value":"eu-west"}]
        }),
    )
    .await;

    let retired = admin
        .ok(
            Method::POST,
            &format!("/api/v1/templates/{custom_type}/retire"),
            Some(json!({"revision":1})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(retired["state"], "retired");

    // Retired templates block new creates.
    let (status, _h, value) = admin
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets"),
            Some(json!({
                "leaf_key":"custom-item-2","secret_type":custom_type,"template_revision":1,
                "value":b64_text("custom-token-value-2")
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{value}");

    // Built-in templates cannot be retired.
    let (status, _h, _value) = admin
        .call(
            Method::POST,
            "/api/v1/templates/login/retire",
            Some(json!({"revision":1})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

fn ssh_fixture(kind: vaelguard_core::KeyKind) -> (String, String) {
    let body = vaelguard_seal::generate_key(kind, CoreKeyUsage::Ssh, "sign@host", false).unwrap();
    let vaelguard_core::KeyBodyFormat::Unified(material) = body.format else {
        panic!("expected unified ssh key")
    };
    let pem = vaelguard_seal::encrypt_openssh_private_key_with_rounds(&material, None, 4, false)
        .unwrap()
        .to_string();
    let line = vaelguard_seal::format_openssh_public_key(&material).unwrap();
    (pem, line)
}

struct WireReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, len: usize) -> &'a [u8] {
        let out = &self.bytes[self.pos..self.pos + len];
        self.pos += len;
        out
    }

    fn read_string(&mut self) -> &'a [u8] {
        let len = u32::from_be_bytes(self.take(4).try_into().unwrap());
        self.take(usize::try_from(len).unwrap())
    }

    fn read_text(&mut self) -> String {
        String::from_utf8(self.read_string().to_vec()).unwrap()
    }

    fn assert_done(&self) {
        assert_eq!(self.pos, self.bytes.len(), "trailing wire bytes");
    }
}

fn verify_ssh_signature(data: &[u8], signature_wire: &[u8], public_wire: &[u8]) {
    let mut pub_reader = WireReader::new(public_wire);
    let pub_alg = pub_reader.read_text();
    let mut sig_reader = WireReader::new(signature_wire);
    let sig_alg = sig_reader.read_text();
    assert_eq!(pub_alg, sig_alg);
    match pub_alg.as_str() {
        "ssh-ed25519" => {
            let pk: [u8; 32] = pub_reader.read_string().try_into().unwrap();
            pub_reader.assert_done();
            let sig_bytes: [u8; 64] = sig_reader.read_string().try_into().unwrap();
            sig_reader.assert_done();
            let verifying = EdVerifyingKey::from_bytes(&pk).unwrap();
            let signature = EdSignature::try_from(sig_bytes.as_slice()).unwrap();
            verifying
                .verify(data, &signature)
                .expect("ed25519 ssh signature must verify");
        }
        "ecdsa-sha2-nistp256" => {
            assert_eq!(pub_reader.read_text(), "nistp256");
            let sec1 = pub_reader.read_string().to_vec();
            pub_reader.assert_done();
            let sig_blob = sig_reader.read_string().to_vec();
            sig_reader.assert_done();
            let mut blob_reader = WireReader::new(&sig_blob);
            let r = blob_reader.read_string().to_vec();
            let s = blob_reader.read_string().to_vec();
            blob_reader.assert_done();
            let der = ecdsa_der_signature(&r, &s);
            ring::signature::UnparsedPublicKey::new(
                &ring::signature::ECDSA_P256_SHA256_ASN1,
                &sec1,
            )
            .verify(data, &der)
            .expect("ecdsa p256 ssh signature must verify");
        }
        other => panic!("unexpected ssh algorithm {other}"),
    }
}

fn der_integer(mpint: &[u8]) -> Vec<u8> {
    let mut digits: &[u8] = mpint;
    while digits.len() > 1 && digits[0] == 0 {
        digits = &digits[1..];
    }
    let mut out = vec![0x02_u8];
    let body_len = if digits.first().is_some_and(|b| b & 0x80 != 0) {
        digits.len() + 1
    } else {
        digits.len()
    };
    out.push(u8::try_from(body_len).unwrap());
    if digits.first().is_some_and(|b| b & 0x80 != 0) {
        out.push(0);
    }
    out.extend_from_slice(digits);
    out
}

fn ecdsa_der_signature(r_mpint: &[u8], s_mpint: &[u8]) -> Vec<u8> {
    let r = der_integer(r_mpint);
    let s = der_integer(s_mpint);
    let mut out = vec![0x30_u8, u8::try_from(r.len() + s.len()).unwrap()];
    out.extend(r);
    out.extend(s);
    out
}

async fn sign_secret(
    client: &mut Client,
    vault_id: &str,
    sid: &str,
    data: &[u8],
) -> (StatusCode, HeaderMap, Value) {
    client
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{sid}/ssh-sign"),
            Some(json!({"data":b64_bytes(data)})),
        )
        .await
}

#[tokio::test]
async fn ssh_sign_capabilities_and_crypto() {
    let dir = canonical_tempdir().unwrap();
    let built = boot(dir.path(), "ssh.sqlite", InstanceFlavor::Business).await;
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;
    let vault = make_vault(&mut admin, "sshvault").await;
    let vault_id = vault["id"].as_str().unwrap().to_owned();

    let (pem_ed, line_ed) = ssh_fixture(vaelguard_core::KeyKind::Ed25519);
    let (pem_ec, line_ec) = ssh_fixture(vaelguard_core::KeyKind::EcP256);

    let ed = make_secret(
        &mut admin,
        &vault_id,
        json!({
            "leaf_key":"ed-key","secret_type":"ssh","username":"deploy",
            "value":b64_text(&pem_ed)
        }),
    )
    .await;
    let ed_id = secret_id(&ed);
    // Creating an ssh secret auto-derives the plaintext public_key field.
    let (_, _h, pub_reveal_raw) = admin
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{ed_id}/fields/public_key/reveal"),
            Some(json!({})),
        )
        .await;
    // (field reveal returns JSON; both shapes inspected below via vg resolve)
    let _ = pub_reveal_raw;
    let resolved_pub = admin
        .ok(
            Method::POST,
            "/api/v1/vg/resolve",
            Some(json!({"uri":"vg://sshvault/ed-key#public_key"})),
            StatusCode::OK,
        )
        .await;
    let derived_line = resolved_pub["value_text"].as_str().unwrap().to_owned();
    assert!(derived_line.starts_with("ssh-ed25519 "), "{derived_line}");
    assert_eq!(
        derived_line.split_whitespace().nth(1),
        line_ed.split_whitespace().nth(1),
        "auto-derived public_key must match the private key"
    );

    // A mismatched supplied public_key is rejected at create time.
    let (status, _h, value) = admin
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets"),
            Some(json!({
                "leaf_key":"bad-key","secret_type":"ssh","value":b64_text(&pem_ed),
                "fields":[{"name":"public_key","type_hint":"ssh_public_key","encrypted":false,"value":line_ec}]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let ec = make_secret(
        &mut admin,
        &vault_id,
        json!({
            "leaf_key":"ec-key","secret_type":"ssh","username":"deploy",
            "value":b64_text(&pem_ec)
        }),
    )
    .await;
    let ec_id = secret_id(&ec);
    let login = make_secret(
        &mut admin,
        &vault_id,
        json!({"leaf_key":"login-item","secret_type":"login","value":b64_text("login-pass")}),
    )
    .await;
    let login_id = secret_id(&login);

    let data = b"sign-this-message";

    // Session admin signs with both algorithms; signatures verify against
    // the returned public_key blobs and never contain private key material.
    for (sid, pem) in [(&ed_id, &pem_ed), (&ec_id, &pem_ec)] {
        let (status, headers, signed) = sign_secret(&mut admin, &vault_id, sid, data).await;
        assert_eq!(status, StatusCode::OK, "{signed}");
        assert_eq!(headers["cache-control"], "no-store");
        let serialized = signed.to_string();
        assert!(!serialized.contains("BEGIN OPENSSH"), "{signed}");
        assert!(!serialized.contains(&b64_text(pem)), "{signed}");
        verify_ssh_signature(
            data,
            &decode_b64(signed["signature"].as_str().unwrap()),
            &decode_b64(signed["public_key"].as_str().unwrap()),
        );
    }

    // Non-ssh secrets cannot sign.
    let (status, _h, value) = sign_secret(&mut admin, &vault_id, &login_id, data).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    // API keys scoped to vault:read or vault:ssh-sign (without vault:reveal)
    // may sign; a reveal-only key may not.
    for (name, scopes) in [
        ("sign-read", vec!["vault:read"]),
        ("sign-scope", vec!["vault:ssh-sign"]),
    ] {
        let issued = admin
            .ok(
                Method::POST,
                "/api/v1/api-keys",
                Some(json!({"name":name,"scopes":scopes})),
                StatusCode::CREATED,
            )
            .await;
        let raw_key = issued["key"].as_str().unwrap().to_owned();
        let mut api_client = Client::with_api_key(built.router.clone(), raw_key);
        let (status, _h, signed) = api_client
            .call(
                Method::POST,
                &format!("/api/v1/vaults/{vault_id}/secrets/{ed_id}/ssh-sign"),
                Some(json!({"data":b64_bytes(data)})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{name}: {signed}");
        verify_ssh_signature(
            data,
            &decode_b64(signed["signature"].as_str().unwrap()),
            &decode_b64(signed["public_key"].as_str().unwrap()),
        );
    }
    let issued = admin
        .ok(
            Method::POST,
            "/api/v1/api-keys",
            Some(json!({"name":"reveal-only","scopes":["vault:reveal"]})),
            StatusCode::CREATED,
        )
        .await;
    let mut reveal_only = Client::with_api_key(
        built.router.clone(),
        issued["key"].as_str().unwrap().to_owned(),
    );
    let (status, _h, _v) = reveal_only
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{ed_id}/ssh-sign"),
            Some(json!({"data":b64_bytes(data)})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Legacy-grant user: RevealField alone cannot sign; adding SshSign can.
    let (weak_id, _) = create_user(&mut admin, "signer@example.test").await;
    add_vault_member(&mut admin, weak_id).await;
    admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/grants"),
            Some(json!({
                "grant_scope":"vault","principal_kind":"user","principal_id":weak_id,
                "effect":"allow","permissions":["reveal_field"]
            })),
            StatusCode::CREATED,
        )
        .await;
    let mut weak = Client::new(built.router.clone());
    weak.login("signer@example.test").await;
    let weak_reveal = reveal_secret(&mut weak, &vault_id, &ed_id).await;
    assert!(wire_value(&weak_reveal["value"]).starts_with(b"-----BEGIN OPENSSH"));
    let (status, _h, _v) = weak
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{ed_id}/ssh-sign"),
            Some(json!({"data":b64_bytes(data)})),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/grants"),
            Some(json!({
                "grant_scope":"vault","principal_kind":"user","principal_id":weak_id,
                "effect":"allow","permissions":["ssh_sign"]
            })),
            StatusCode::CREATED,
        )
        .await;
    let (status, _h, signed) = weak
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{ed_id}/ssh-sign"),
            Some(json!({"data":b64_bytes(data)})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{signed}");
    verify_ssh_signature(
        data,
        &decode_b64(signed["signature"].as_str().unwrap()),
        &decode_b64(signed["public_key"].as_str().unwrap()),
    );
}

#[allow(clippy::too_many_arguments)]
async fn issue_share(
    issuer: &mut Client,
    recipient_id: Id,
    vault_id: &str,
    domain: &str,
    item_id: &str,
    pinned: u64,
    projection: Value,
    max_views: Option<u64>,
) -> (StatusCode, HeaderMap, Value) {
    issuer
        .call(
            Method::POST,
            "/api/v1/member-shares",
            Some(json!({
                "recipient_principal_id":recipient_id,
                "vault_id":vault_id,"domain":domain,"item_id":item_id,
                "pinned_row_version":pinned,"projection":projection,
                "ttl_secs":600,"max_views":max_views
            })),
        )
        .await
}

async fn redeem_share(redeemer: &mut Client, token: &str) -> (StatusCode, HeaderMap, Value) {
    redeemer
        .call(
            Method::POST,
            "/api/v1/member-shares/redeem",
            Some(json!({"token":token})),
        )
        .await
}

#[tokio::test]
async fn member_shares_lifecycle_and_offboarding() {
    let dir = canonical_tempdir().unwrap();
    let built = boot(dir.path(), "shares.sqlite", InstanceFlavor::Business).await;
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;
    let (recipient_id, _) = create_user(&mut admin, "recipient@example.test").await;
    let (recipient2_id, _) = create_user(&mut admin, "recipient2@example.test").await;
    let (issuer2_id, _) = create_user(&mut admin, "issuer2@example.test").await;
    for uid in [recipient_id, recipient2_id, issuer2_id] {
        add_vault_member(&mut admin, uid).await;
    }

    let vault = make_vault(&mut admin, "sharevault").await;
    let vault_id = vault["id"].as_str().unwrap().to_owned();
    let secret = make_secret(
        &mut admin,
        &vault_id,
        json!({
            "leaf_key":"shared-item","secret_type":"login","value":b64_text("share-secret-value"),
            "fields":[{"name":"pin","type_hint":"text","encrypted":true,"value":"pin-1234"}]
        }),
    )
    .await;
    let sid = secret_id(&secret);
    let pinned_secret = make_secret(
        &mut admin,
        &vault_id,
        json!({"leaf_key":"pinned-item","secret_type":"login","value":b64_text("pinned-v1")}),
    )
    .await;
    let pinned_id = secret_id(&pinned_secret);

    let cert = rcgen::generate_simple_self_signed(vec!["share-cert".into()]).unwrap();
    let der = cert.cert.der().to_vec();
    let cert_created = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/certs"),
            Some(json!({
                "name":"share-cert","encoding":"der",
                "subject":"CN=share-cert","issuer":"CN=share-cert","serial":"77",
                "not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z",
                "leaf":b64_bytes(&der)
            })),
            StatusCode::CREATED,
        )
        .await;
    let cert_id = cert_created["cert"]["id"].as_str().unwrap().to_owned();

    let private_key = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/keys"),
            Some(json!({
                "name":"priv-key","key_usage":"symmetric","key_kind":"symmetric256",
                "visibility":"private","algorithm":"aes-256-gcm",
                "private_key":b64_bytes(&[9_u8; 32])
            })),
            StatusCode::CREATED,
        )
        .await;
    let private_key_id = private_key["id"].as_str().unwrap().to_owned();
    let public_blob = b"pub-blob-share-bytes".to_vec();
    let public_key = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/keys"),
            Some(json!({
                "name":"pub-key","key_usage":"signing","key_kind":"ed25519",
                "visibility":"public","algorithm":"ed25519",
                "public_blob":b64_bytes(&public_blob)
            })),
            StatusCode::CREATED,
        )
        .await;
    let public_key_id = public_key["id"].as_str().unwrap().to_owned();

    // Issuer2 holds Share + Reveal + ReadMetadata via legacy grants.
    admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/grants"),
            Some(json!({
                "grant_scope":"vault","principal_kind":"user","principal_id":issuer2_id,
                "effect":"allow",
                "permissions":["read_metadata","reveal_field","share"]
            })),
            StatusCode::CREATED,
        )
        .await;

    let mut recipient = Client::new(built.router.clone());
    recipient.login("recipient@example.test").await;
    let mut recipient2 = Client::new(built.router.clone());
    recipient2.login("recipient2@example.test").await;
    let mut issuer2 = Client::new(built.router.clone());
    issuer2.login("issuer2@example.test").await;

    // Issue -> redeem returns only the projected fields.
    let current = get_secret(&mut admin, &vault_id, &sid).await;
    let (status, headers, issued) = issue_share(
        &mut admin,
        recipient_id,
        &vault_id,
        "secret",
        &sid,
        secret_rv(&current),
        json!(["value", "pin"]),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{issued}");
    assert_eq!(headers["cache-control"], "no-store");
    let token = issued["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("vgs_"), "{token}");
    let (status, headers, redeemed) = redeem_share(&mut recipient, &token).await;
    assert_eq!(status, StatusCode::OK, "{redeemed}");
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(wire_value(&redeemed["value"]), b"share-secret-value");
    let pin_field = redeemed["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == "pin")
        .expect("pin projection field");
    assert_eq!(pin_field["value"], "pin-1234");
    assert!(redeemed.get("leaf").is_none());
    assert!(redeemed.get("public_blob").is_none());

    // Redemption is POST-only.
    let (status, _h, _v) = recipient
        .call(Method::GET, "/api/v1/member-shares/redeem", None)
        .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

    // Revoking the link immediately blocks redemption.
    let (status, _h, issued2) = issue_share(
        &mut admin,
        recipient_id,
        &vault_id,
        "secret",
        &sid,
        secret_rv(&current),
        json!(["value"]),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{issued2}");
    let share2_id = issued2["share_id"].as_str().unwrap().to_owned();
    let token2 = issued2["token"].as_str().unwrap().to_owned();
    admin
        .ok(
            Method::POST,
            &format!("/api/v1/member-shares/{share2_id}/revoke"),
            None,
            StatusCode::OK,
        )
        .await;
    let (status, _h, _v) = redeem_share(&mut recipient, &token2).await;
    assert!(
        matches!(status, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND),
        "revoked link must not redeem, got {status}"
    );

    // Suspended recipient cannot redeem; restoring membership lets the
    // unconsumed token redeem.
    let (status, _h, issued3) = issue_share(
        &mut admin,
        recipient_id,
        &vault_id,
        "secret",
        &sid,
        secret_rv(&current),
        json!(["value"]),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{issued3}");
    let token3 = issued3["token"].as_str().unwrap().to_owned();
    set_vault_member_state(&mut admin, recipient_id, "suspended").await;
    let (status, _h, _v) = redeem_share(&mut recipient, &token3).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    set_vault_member_state(&mut admin, recipient_id, "active").await;
    let (status, _h, redeemed3) = redeem_share(&mut recipient, &token3).await;
    assert_eq!(status, StatusCode::OK, "{redeemed3}");

    // Revoked recipient cannot redeem even with a valid session + live link.
    let (status, _h, issued4) = issue_share(
        &mut admin,
        recipient2_id,
        &vault_id,
        "secret",
        &sid,
        secret_rv(&current),
        json!(["value"]),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{issued4}");
    let token4 = issued4["token"].as_str().unwrap().to_owned();
    set_vault_member_state(&mut admin, recipient2_id, "revoked").await;
    let (status, _h, _v) = redeem_share(&mut recipient2, &token4).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Mutating the secret invalidates the pinned-version link.
    let (status, _h, issued5) = issue_share(
        &mut admin,
        recipient_id,
        &vault_id,
        "secret",
        &pinned_id,
        1,
        json!(["value"]),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{issued5}");
    let token5 = issued5["token"].as_str().unwrap().to_owned();
    admin
        .ok(
            Method::PUT,
            &format!("/api/v1/vaults/{vault_id}/secrets/{pinned_id}"),
            Some(json!({"expected_row_version":1,"value":b64_text("pinned-v2")})),
            StatusCode::OK,
        )
        .await;
    let (status, _h, _v) = redeem_share(&mut recipient, &token5).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Revoked issuer blocks redemption of an otherwise valid link.
    let (status, _h, issued6) = issue_share(
        &mut issuer2,
        recipient_id,
        &vault_id,
        "secret",
        &sid,
        secret_rv(&current),
        json!(["value"]),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{issued6}");
    let token6 = issued6["token"].as_str().unwrap().to_owned();
    set_vault_member_state(&mut admin, issuer2_id, "revoked").await;
    let (status, _h, blocked) = redeem_share(&mut recipient, &token6).await;
    assert_ne!(status, StatusCode::OK, "{blocked}");
    assert!(!blocked.to_string().contains("share-secret-value"));

    // Concurrent max_views=1 redemption: exactly one winner.
    let (status, _h, issued7) = issue_share(
        &mut admin,
        recipient_id,
        &vault_id,
        "secret",
        &sid,
        secret_rv(&current),
        json!(["value"]),
        Some(1),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{issued7}");
    let race_token = issued7["token"].as_str().unwrap().to_owned();
    let race_body = json!({"token":race_token}).to_string();
    let make_race_request = |cookie: &str, csrf: &str| {
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/member-shares/redeem")
            .header("host", "127.0.0.1:8787")
            .header("cookie", cookie)
            .header("origin", "http://127.0.0.1:8787")
            .header("x-csrf-token", csrf)
            .header("content-type", "application/json")
            .body(Body::from(race_body.clone()))
            .unwrap()
    };
    let cookie = format!(
        "neotales.session={}; neotales.csrf={}",
        recipient.session, recipient.csrf
    );
    let app_a = recipient.app.clone();
    let app_b = recipient.app.clone();
    let req_a = make_race_request(&cookie, &recipient.csrf.clone());
    let req_b = make_race_request(&cookie, &recipient.csrf.clone());
    let (resp_a, resp_b) = tokio::join!(app_a.oneshot(req_a), app_b.oneshot(req_b));
    let statuses = [resp_a.unwrap().status(), resp_b.unwrap().status()];
    assert_eq!(
        statuses.iter().filter(|&&s| s == StatusCode::OK).count(),
        1,
        "{statuses:?}"
    );
    assert_eq!(
        statuses.iter().filter(|&&s| s != StatusCode::OK).count(),
        1,
        "{statuses:?}"
    );

    // Private vault_key shares are refused outright.
    let (status, _h, value) = issue_share(
        &mut admin,
        recipient_id,
        &vault_id,
        "key",
        &private_key_id,
        1,
        json!(["public_blob"]),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    assert_eq!(value["error"], "private_key_share_forbidden");

    // Public key shares return only public_blob.
    let (status, _h, issued_pub) = issue_share(
        &mut admin,
        recipient_id,
        &vault_id,
        "key",
        &public_key_id,
        public_key["row_version"].as_u64().unwrap(),
        json!([]),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{issued_pub}");
    let pub_token = issued_pub["token"].as_str().unwrap().to_owned();
    let (status, _h, redeemed_pub) = redeem_share(&mut recipient, &pub_token).await;
    assert_eq!(status, StatusCode::OK, "{redeemed_pub}");
    assert_eq!(
        decode_b64(redeemed_pub["public_blob"].as_str().unwrap()),
        public_blob
    );
    assert!(redeemed_pub.get("value").is_none());
    assert!(redeemed_pub.get("leaf").is_none());
    assert_eq!(
        redeemed_pub["fields"].as_array().unwrap().as_slice(),
        &[] as &[Value]
    );

    // Cert shares return the public leaf.
    let cert_now = admin
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/certs/{cert_id}"),
            None,
            StatusCode::OK,
        )
        .await;
    let (status, _h, issued_cert) = issue_share(
        &mut admin,
        recipient_id,
        &vault_id,
        "cert",
        &cert_id,
        cert_now["cert"]["row_version"].as_u64().unwrap(),
        json!(["leaf"]),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{issued_cert}");
    let cert_token = issued_cert["token"].as_str().unwrap().to_owned();
    let (status, _h, redeemed_cert) = redeem_share(&mut recipient, &cert_token).await;
    assert_eq!(status, StatusCode::OK, "{redeemed_cert}");
    assert_eq!(decode_b64(redeemed_cert["leaf"].as_str().unwrap()), der);
}

#[tokio::test]
async fn client_e2ee_vaults_and_split_database() {
    let dir = canonical_tempdir().unwrap();
    let separate_path = dir.path().join("vault-separated.sqlite");
    let settings = make_settings(
        dir.path(),
        "auth.sqlite",
        InstanceFlavor::Business,
        Some([61; 32]),
    )
    .with_vault_database(&separate_path);
    let built = app_with_handles(settings).await.unwrap();
    assert!(separate_path.exists());
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;

    let caps = admin
        .ok(Method::GET, "/api/v1/capabilities", None, StatusCode::OK)
        .await;
    assert_eq!(caps["store_format"], "remote_server");
    assert_eq!(caps["scope_id"], built.vault_state.scope_id.to_string());
    let status = admin
        .ok(Method::GET, "/api/v1/system/status", None, StatusCode::OK)
        .await;
    assert_eq!(status["db_mode"], "separate");

    // Split-DB smoke: a server-sealed vault works end to end.
    let split_vault = make_vault(&mut admin, "splitvault").await;
    let split_id = split_vault["id"].as_str().unwrap().to_owned();
    assert_eq!(
        split_vault["scope_id"],
        built.vault_state.scope_id.to_string()
    );
    let split_secret = make_secret(
        &mut admin,
        &split_id,
        json!({"leaf_key":"split-item","secret_type":"login","value":b64_text("split-pass")}),
    )
    .await;
    let revealed = reveal_secret(&mut admin, &split_id, &secret_id(&split_secret)).await;
    assert_eq!(wire_value(&revealed["value"]), b"split-pass");

    let me = admin
        .ok(Method::GET, "/api/v1/me", None, StatusCode::OK)
        .await;
    let admin_uid = me["principal_id"].as_str().unwrap().to_owned();
    let inner_id = Id::now_v7().to_string();
    // The server pre-validates the VG01 header of client slots, so the
    // fixture must carry a real sealed envelope (opaque body bytes).
    let slot_aad =
        vaelguard_seal::ContextAad::wrapped_response(built.vault_state.scope_id, Id::now_v7(), 0)
            .expect("slot aad");
    let slot_wrapped = vaelguard_seal::VgEnvelope::seal(
        &vaelguard_seal::SealConfig::symmetric_default(),
        vaelguard_seal::KeyMaterial::Symmetric(&KeyBytes::new([7_u8; 32])),
        &vaelguard_seal::HeaderExt::default(),
        &slot_aad,
        &[9_u8; 32],
    )
    .expect("seal client slot fixture");
    let user_slot = json!({
        "principal_kind":"user","principal_id":admin_uid,
        "recipient_key_id":Id::now_v7(),"wrapped_key":b64_bytes(&slot_wrapped)
    });

    // Client-E2EE double without client inner slots is rejected: the server
    // never generates the inner key.
    let (status, _h, value) = admin
        .call(
            Method::POST,
            "/api/v1/vaults",
            Some(json!({"slug":"e2ee-noslots","name":"No Slots","encryption_mode":"client_e2ee_double"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    // Server-sealed vaults likewise reject client-supplied inner slots.
    let (status, _h, value) = admin
        .call(
            Method::POST,
            "/api/v1/vaults",
            Some(json!({
                "slug":"ss-slots","name":"Bad Slots","encryption_mode":"server_sealed",
                "current_inner_key_id":inner_id,"initial_slots":[user_slot.clone()]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    // OrgEscrow slot intent is refused in Core.
    let (status, _h, value) = admin
        .call(
            Method::POST,
            "/api/v1/vaults",
            Some(json!({
                "slug":"e2ee-escrow","name":"Escrow","encryption_mode":"client_e2ee_double",
                "current_inner_key_id":Id::now_v7(),
                "initial_slots":[{
                    "principal_kind":"org_escrow","principal_id":Id::now_v7(),
                    "recipient_key_id":Id::now_v7(),
                    "wrapped_key":b64_bytes(&[9_u8; 100])
                }]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");

    // A well-formed client-E2EE vault records the client inner key and a
    // server-generated outer key.
    let e2ee = admin
        .ok(
            Method::POST,
            "/api/v1/vaults",
            Some(json!({
                "slug":"e2ee-good","name":"E2EE","encryption_mode":"client_e2ee_double",
                "current_inner_key_id":inner_id,"initial_slots":[user_slot]
            })),
            StatusCode::CREATED,
        )
        .await;
    assert_eq!(e2ee["encryption_mode"], "client_e2ee_double");
    assert_eq!(e2ee["current_inner_key_id"], inner_id);
    assert!(!e2ee["current_outer_key_id"].is_null());
    let e2ee_id = e2ee["id"].as_str().unwrap().to_owned();

    // Member shares refuse ClientE2eeDouble vaults.
    let admin_uuid = Id::parse_str(&admin_uid).unwrap();
    let (status, _h, value) = admin
        .call(
            Method::POST,
            "/api/v1/member-shares",
            Some(json!({
                "recipient_principal_id":admin_uuid,
                "vault_id":e2ee_id,"domain":"secret","item_id":secret_id(&split_secret),
                "pinned_row_version":1,"projection":["value"],"ttl_secs":600
            })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert_eq!(value["error"], "e2ee_share_unsupported");
}

async fn share_view_count(admin: &mut Client, share_id: &str) -> u64 {
    let shares = admin
        .ok(Method::GET, "/api/v1/member-shares", None, StatusCode::OK)
        .await;
    shares["shares"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["share_id"] == share_id)
        .unwrap_or_else(|| panic!("share {share_id} not listed: {shares}"))["view_count"]
        .as_u64()
        .unwrap()
}

#[tokio::test]
async fn member_share_policy_denied_redeem_burns_no_view_and_writes_no_ok_audit() {
    let dir = canonical_tempdir().unwrap();
    let built = boot(dir.path(), "shares-deny.sqlite", InstanceFlavor::Business).await;
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;
    let (recipient_id, _) = create_user(&mut admin, "denied-recipient@example.test").await;
    add_vault_member(&mut admin, recipient_id).await;
    let vault = make_vault(&mut admin, "denysharevault").await;
    let vault_id = vault["id"].as_str().unwrap().to_owned();
    let secret = make_secret(
        &mut admin,
        &vault_id,
        json!({"leaf_key":"denied-item","secret_type":"login","value":b64_text("denied-secret-value")}),
    )
    .await;
    let sid = secret_id(&secret);

    let (status, _h, issued) = issue_share(
        &mut admin,
        recipient_id,
        &vault_id,
        "secret",
        &sid,
        secret_rv(&secret),
        json!(["value"]),
        Some(1),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{issued}");
    let share_id = issued["share_id"].as_str().unwrap().to_owned();
    let token = issued["token"].as_str().unwrap().to_owned();

    // Explicit recipient deny on RevealField, applied after issuance.
    let grant = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/grants"),
            Some(json!({
                "grant_scope":"secret","secret_id":sid,
                "principal_kind":"user","principal_id":recipient_id,
                "effect":"deny","permissions":["reveal_field"]
            })),
            StatusCode::CREATED,
        )
        .await;
    let grant_id = grant["id"].as_str().unwrap().to_owned();

    let mut recipient = Client::new(built.router.clone());
    recipient.login("denied-recipient@example.test").await;
    let (status, _h, value) = redeem_share(&mut recipient, &token).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    assert_eq!(value["error"], "forbidden");
    // Pre-consume policy enforcement: zero views burned.
    assert_eq!(share_view_count(&mut admin, &share_id).await, 0);
    // And no false Ok `member_share.redeem` audit row.
    let audit = admin
        .ok(
            Method::GET,
            &format!("/api/v1/audit?vault_id={vault_id}&limit=4096"),
            None,
            StatusCode::OK,
        )
        .await;
    assert!(
        !audit["audit"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["action"] == "member_share.redeem" && e["outcome"] == "ok"),
        "policy-denied redeem must not write an Ok audit row: {audit}"
    );

    // Removing the deny lets the single view redeem successfully.
    admin
        .ok(
            Method::DELETE,
            &format!("/api/v1/vaults/{vault_id}/grants/{grant_id}"),
            None,
            StatusCode::OK,
        )
        .await;
    let (status, _h, redeemed) = redeem_share(&mut recipient, &token).await;
    assert_eq!(status, StatusCode::OK, "{redeemed}");
    assert_eq!(wire_value(&redeemed["value"]), b"denied-secret-value");
    assert_eq!(share_view_count(&mut admin, &share_id).await, 1);
    // The one view is now exhausted: a second redeem is a uniform 404.
    let (status, _h, _v) = redeem_share(&mut recipient, &token).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn member_share_issuer_grant_deny_overrides_policy_allow_without_burning_view() {
    let dir = canonical_tempdir().unwrap();
    let built = boot(
        dir.path(),
        "shares-issuer-deny.sqlite",
        InstanceFlavor::Business,
    )
    .await;
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;
    let (recipient_id, _) = create_user(&mut admin, "issuer-deny-recipient@example.test").await;
    add_vault_member(&mut admin, recipient_id).await;
    let vault = make_vault(&mut admin, "issuerdenyvault").await;
    let vault_id = vault["id"].as_str().unwrap().to_owned();
    let secret = make_secret(
        &mut admin,
        &vault_id,
        json!({"leaf_key":"issuer-deny-item","secret_type":"login","value":b64_text("issuer-deny-value")}),
    )
    .await;
    let sid = secret_id(&secret);

    let (status, _h, issued) = issue_share(
        &mut admin,
        recipient_id,
        &vault_id,
        "secret",
        &sid,
        secret_rv(&secret),
        json!(["value"]),
        Some(1),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{issued}");
    let share_id = issued["share_id"].as_str().unwrap().to_owned();
    let token = issued["token"].as_str().unwrap().to_owned();

    // A live policy bound to the issuer explicitly allows Share/RevealField;
    // an explicit vault_grant deny on the issuer must still override it.
    admin
        .ok(
            Method::POST,
            "/api/v1/policies",
            Some(json!({
                "name":"issuer-share-allow","bind_caller":true,
                "document":{"version":1,"rules":[{
                    "effect":"allow","targets":["*"],"entry_ids":[],"path_patterns":[],
                    "kinds":["*"],"capabilities":["admin","share","read_metadata","reveal_field"],
                    "secret_ids":[],"secret_types":[],"all_tags":[],"field_keys":[],"field_ids":[]
                }]}
            })),
            StatusCode::CREATED,
        )
        .await;
    let me = admin
        .ok(Method::GET, "/api/v1/me", None, StatusCode::OK)
        .await;
    let issuer_id: Id = serde_json::from_value(me["principal_id"].clone()).unwrap();
    let grant = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/grants"),
            Some(json!({
                "grant_scope":"secret","secret_id":sid,
                "principal_kind":"user","principal_id":issuer_id,
                "effect":"deny","permissions":["share"]
            })),
            StatusCode::CREATED,
        )
        .await;
    let grant_id = grant["id"].as_str().unwrap().to_owned();

    let mut recipient = Client::new(built.router.clone());
    recipient.login("issuer-deny-recipient@example.test").await;
    let (status, _h, value) = redeem_share(&mut recipient, &token).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    assert_eq!(value["error"], "forbidden");
    assert_eq!(share_view_count(&mut admin, &share_id).await, 0);

    // Removing the deny lets the policy allow redeem the single view.
    admin
        .ok(
            Method::DELETE,
            &format!("/api/v1/vaults/{vault_id}/grants/{grant_id}"),
            None,
            StatusCode::OK,
        )
        .await;
    let (status, _h, redeemed) = redeem_share(&mut recipient, &token).await;
    assert_eq!(status, StatusCode::OK, "{redeemed}");
    assert_eq!(wire_value(&redeemed["value"]), b"issuer-deny-value");
    assert_eq!(share_view_count(&mut admin, &share_id).await, 1);
}

#[tokio::test]
async fn member_share_cert_chain_projection_rejected_at_issuance_and_redemption() {
    use sha2::{Digest as _, Sha256};

    let dir = canonical_tempdir().unwrap();
    let built = boot(dir.path(), "shares-chain.sqlite", InstanceFlavor::Business).await;
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;
    let (recipient_id, _) = create_user(&mut admin, "chain-recipient@example.test").await;
    add_vault_member(&mut admin, recipient_id).await;
    let vault = make_vault(&mut admin, "chainvault").await;
    let vault_id = vault["id"].as_str().unwrap().to_owned();
    let cert = rcgen::generate_simple_self_signed(vec!["chain-cert".into()]).unwrap();
    let der = cert.cert.der().to_vec();
    let cert_created = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/certs"),
            Some(json!({
                "name":"chain-cert","encoding":"der",
                "subject":"CN=chain-cert","issuer":"CN=chain-cert","serial":"9001",
                "not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z",
                "leaf":b64_bytes(&der)
            })),
            StatusCode::CREATED,
        )
        .await;
    let cert_id = cert_created["cert"]["id"].as_str().unwrap().to_owned();
    let cert_rv = cert_created["cert"]["row_version"].as_u64().unwrap();

    // Issuance rejects `"chain"` (the redeem DTO carries only `leaf`).
    let (status, _h, value) = issue_share(
        &mut admin,
        recipient_id,
        &vault_id,
        "cert",
        &cert_id,
        cert_rv,
        json!(["chain"]),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert_eq!(value["error"], "invalid_projection");

    // A legacy stored `"chain"` projection also fails closed at redemption,
    // before consume (view_count stays 0).
    let me = admin
        .ok(Method::GET, "/api/v1/me", None, StatusCode::OK)
        .await;
    let admin_id: Id = serde_json::from_value(me["principal_id"].clone()).unwrap();
    let raw_token = "vgs_chainfixturetoken0123456789abcdef";
    let digest: [u8; 32] = Sha256::digest(raw_token.as_bytes()).into();
    let now = vaelguard_core::floor_micros(vaelguard_core::Timestamp::now_utc()).unwrap();
    let share_id = Id::now_v7();
    let share = vaelguard_core::VaultMemberShare {
        scope_id: built.vault_state.scope_id,
        id: share_id,
        token_digest: digest,
        issuer_principal_id: admin_id,
        recipient_principal_id: recipient_id,
        vault_id: Id::parse_str(&vault_id).unwrap(),
        domain: vaelguard_core::ShareDomain::Cert,
        item_id: Id::parse_str(&cert_id).unwrap(),
        pinned_row_version: cert_rv,
        projection_json: "[\"chain\"]".to_owned(),
        created_at: now,
        expires_at: now + time::Duration::seconds(600),
        max_views: None,
        view_count: 0,
        revoked_at: None,
    };
    built
        .vault_state
        .vault_store
        .create_member_share(&share, None)
        .await
        .unwrap();
    let mut recipient = Client::new(built.router.clone());
    recipient.login("chain-recipient@example.test").await;
    let (status, _h, value) = redeem_share(&mut recipient, raw_token).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert_eq!(value["error"], "invalid_projection");
    assert_eq!(share_view_count(&mut admin, &share_id.to_string()).await, 0);
}

#[tokio::test]
async fn member_share_external_binding_fails_closed_on_redeem() {
    let dir = canonical_tempdir().unwrap();
    let built = boot(dir.path(), "shares-ext.sqlite", InstanceFlavor::Business).await;
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;
    let (recipient_id, _) = create_user(&mut admin, "ext-recipient@example.test").await;
    add_vault_member(&mut admin, recipient_id).await;
    let vault = make_vault(&mut admin, "extvault").await;
    let vault_id = vault["id"].as_str().unwrap().to_owned();
    let secret = make_secret(
        &mut admin,
        &vault_id,
        json!({"leaf_key":"ext-item","secret_type":"login","value":b64_text("ext-secret-value")}),
    )
    .await;
    let sid = secret_id(&secret);
    let (status, _h, issued) = issue_share(
        &mut admin,
        recipient_id,
        &vault_id,
        "secret",
        &sid,
        secret_rv(&secret),
        json!(["value"]),
        Some(1),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{issued}");
    let share_id = issued["share_id"].as_str().unwrap().to_owned();
    let token = issued["token"].as_str().unwrap().to_owned();

    // An active external-group binding in scope cannot be re-verified
    // offline for the issuer principal: redemption must fail closed (403)
    // and burn no view.
    let policy = admin
        .ok(
            Method::POST,
            "/api/v1/policies",
            Some(json!({
                "name":"external-operators","bind_caller":true,
                "document":{"version":1,"rules":[{
                    "effect":"allow","targets":["*"],"entry_ids":[],"path_patterns":[],
                    "kinds":["*"],"capabilities":["admin","read","reveal"],
                    "secret_ids":[],"secret_types":[],"all_tags":[],"field_keys":[],"field_ids":[]
                }]}
            })),
            StatusCode::CREATED,
        )
        .await;
    admin
        .ok(
            Method::POST,
            &format!(
                "/api/v1/policies/{}/bindings",
                policy["id"].as_str().unwrap()
            ),
            Some(json!({
                "principal_kind":"group","principal_id":null,"external_name":"Operators"
            })),
            StatusCode::CREATED,
        )
        .await;

    let mut recipient = Client::new(built.router.clone());
    recipient.login("ext-recipient@example.test").await;
    let (status, _h, value) = redeem_share(&mut recipient, &token).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    assert_eq!(value["error"], "forbidden");
    assert_eq!(share_view_count(&mut admin, &share_id).await, 0);
}

#[tokio::test]
async fn disabled_secret_field_reveal_is_uniform_404_for_unprivileged_caller() {
    let dir = canonical_tempdir().unwrap();
    let built = boot(dir.path(), "disabled.sqlite", InstanceFlavor::Business).await;
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;
    create_user(&mut admin, "outsider@example.test").await;
    let vault = make_vault(&mut admin, "disabledvault").await;
    let vault_id = vault["id"].as_str().unwrap().to_owned();
    let secret = make_secret(
        &mut admin,
        &vault_id,
        json!({
            "leaf_key":"disabled-item","secret_type":"login","disabled":true,
            "value":b64_text("disabled-value"),
            "fields":[{"name":"pin","type_hint":"text","encrypted":true,"value":"pin-9999"}]
        }),
    )
    .await;
    let sid = secret_id(&secret);

    // Authorized owner still gets the explicit disabled 403.
    let (status, _h, value) = admin
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{sid}/fields/pin/reveal"),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    assert_eq!(value["error"], "forbidden");

    // Unprivileged caller gets a uniform 404 (no existence leak), because
    // authorization runs before the disabled check.
    let mut outsider = Client::new(built.router.clone());
    outsider.login("outsider@example.test").await;
    let (status, _h, value) = outsider
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{sid}/fields/pin/reveal"),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
    assert_eq!(value["error"], "not_found");
}

#[tokio::test]
async fn disabled_secret_reveal_is_uniform_404_for_unprivileged_caller() {
    let dir = canonical_tempdir().unwrap();
    let built = boot(
        dir.path(),
        "disabled-reveal.sqlite",
        InstanceFlavor::Business,
    )
    .await;
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;
    create_user(&mut admin, "outsider@example.test").await;
    let vault = make_vault(&mut admin, "disabledrevealvault").await;
    let vault_id = vault["id"].as_str().unwrap().to_owned();
    let secret = make_secret(
        &mut admin,
        &vault_id,
        json!({
            "leaf_key":"disabled-reveal-item","secret_type":"login","disabled":true,
            "value":b64_text("disabled-reveal-value")
        }),
    )
    .await;
    let sid = secret_id(&secret);

    // Authorized owner still gets the explicit disabled 403.
    let (status, _h, value) = admin
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{sid}/reveal"),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    assert_eq!(value["error"], "forbidden");

    // Unprivileged caller gets a uniform 404 (not the disabled 403), because
    // authorization runs before the disabled check on the main reveal path.
    let mut outsider = Client::new(built.router.clone());
    outsider.login("outsider@example.test").await;
    let (status, _h, value) = outsider
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{sid}/reveal"),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
    assert_eq!(value["error"], "not_found");
}

#[tokio::test]
async fn ssh_rotation_without_fields_updates_public_key_preserving_field_id() {
    use vaelguard_core::SecretBytes;
    use vaelguard_core::api::{UpdateSecretDto, WireSecretBytes};

    let dir = canonical_tempdir().unwrap();
    let built = boot(dir.path(), "ssh-rotate.sqlite", InstanceFlavor::Business).await;
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;
    let vault = make_vault(&mut admin, "sshrotatevault").await;
    let vault_id = vault["id"].as_str().unwrap().to_owned();

    let (pem1, line1) = ssh_fixture(vaelguard_core::KeyKind::Ed25519);
    let (pem2, _line2) = ssh_fixture(vaelguard_core::KeyKind::Ed25519);
    let (pem3, _line3) = ssh_fixture(vaelguard_core::KeyKind::EcP256);

    let created = make_secret(
        &mut admin,
        &vault_id,
        json!({"leaf_key":"rotate-key","secret_type":"ssh","value":b64_text(&pem1)}),
    )
    .await;
    let sid = secret_id(&created);
    let public_id = |detail: &Value| -> String {
        detail["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["name"] == "public_key")
            .expect("public_key field present")["field_id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let original_field_id = public_id(&get_secret(&mut admin, &vault_id, &sid).await);
    let line1_blob = line1.split_whitespace().nth(1).unwrap().to_owned();

    // Rotate the value with `fields: None` (omitted entirely).
    let current = get_secret(&mut admin, &vault_id, &sid).await;
    admin
        .ok(
            Method::PUT,
            &format!("/api/v1/vaults/{vault_id}/secrets/{sid}"),
            Some(json!({
                "expected_row_version":secret_rv(&current),
                "value":b64_text(&pem2)
            })),
            StatusCode::OK,
        )
        .await;
    let after = get_secret(&mut admin, &vault_id, &sid).await;
    assert_eq!(public_id(&after), original_field_id);
    let resolved = admin
        .ok(
            Method::POST,
            "/api/v1/vg/resolve",
            Some(json!({"uri":"vg://sshrotatevault/rotate-key#public_key"})),
            StatusCode::OK,
        )
        .await;
    let line_after = resolved["value_text"].as_str().unwrap().to_owned();
    assert_ne!(
        line_after.split_whitespace().nth(1),
        Some(line1_blob.as_str()),
        "public_key must be re-derived for the rotated value"
    );
    // Subsequent signing succeeds with the new key.
    let data = b"rotate-sign-data";
    let (status, _h, signed) = sign_secret(&mut admin, &vault_id, &sid, data).await;
    assert_eq!(status, StatusCode::OK, "{signed}");
    verify_ssh_signature(
        data,
        &decode_b64(signed["signature"].as_str().unwrap()),
        &decode_b64(signed["public_key"].as_str().unwrap()),
    );

    // Rotate again with an explicit empty field replacement list (which
    // omits public_key): the existing field_id is still preserved.
    let current = get_secret(&mut admin, &vault_id, &sid).await;
    let update = UpdateSecretDto {
        expected_row_version: secret_rv(&current),
        value: Some(WireSecretBytes::new(SecretBytes::from_slice(
            pem3.as_bytes(),
        ))),
        fields: Some(Vec::new()),
        ..UpdateSecretDto::default()
    };
    admin
        .ok(
            Method::PUT,
            &format!("/api/v1/vaults/{vault_id}/secrets/{sid}"),
            Some(serde_json::to_value(&update).unwrap()),
            StatusCode::OK,
        )
        .await;
    let after2 = get_secret(&mut admin, &vault_id, &sid).await;
    assert_eq!(public_id(&after2), original_field_id);
    let (status, _h, signed) = sign_secret(&mut admin, &vault_id, &sid, data).await;
    assert_eq!(status, StatusCode::OK, "{signed}");
    verify_ssh_signature(
        data,
        &decode_b64(signed["signature"].as_str().unwrap()),
        &decode_b64(signed["public_key"].as_str().unwrap()),
    );
}

#[tokio::test]
async fn cas_stale_returns_412_and_unique_collision_returns_409() {
    let dir = canonical_tempdir().unwrap();
    let built = boot(dir.path(), "cas.sqlite", InstanceFlavor::Business).await;
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;

    // Vaults: stale row_version -> 412; slug collision -> 409.
    let vault_a = make_vault(&mut admin, "casva").await;
    let vault_b = make_vault(&mut admin, "casvb").await;
    let vb_id = vault_b["id"].as_str().unwrap().to_owned();
    let (status, _h, value) = admin
        .call(
            Method::PATCH,
            &format!("/api/v1/vaults/{vb_id}"),
            Some(json!({"expected_row_version":999,"name":"Stale"})),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{value}");
    assert_eq!(value["error"], "precondition_failed");
    let (status, _h, value) = admin
        .call(
            Method::PATCH,
            &format!("/api/v1/vaults/{vb_id}"),
            Some(json!({"expected_row_version":1,"slug":"casva"})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{value}");
    assert_eq!(value["error"], "conflict");
    let va_id = vault_a["id"].as_str().unwrap().to_owned();

    // Groups: stale -> 412; slug collision -> 409.
    let g1 = make_group(&mut admin, &va_id, json!({"name":"One","slug":"g-one"})).await;
    let g2 = make_group(&mut admin, &va_id, json!({"name":"Two","slug":"g-two"})).await;
    let g2_id = g2["id"].as_str().unwrap().to_owned();
    let (status, _h, value) = admin
        .call(
            Method::PATCH,
            &format!("/api/v1/vaults/{va_id}/groups/{g2_id}"),
            Some(json!({"expected_row_version":999,"name":"Stale"})),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{value}");
    let (status, _h, value) = admin
        .call(
            Method::PATCH,
            &format!("/api/v1/vaults/{va_id}/groups/{g2_id}"),
            Some(json!({
                "expected_row_version":g2["row_version"],"slug":"g-one"
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{value}");
    assert_eq!(value["error"], "conflict");
    let _ = g1;

    // Secrets: stale -> 412; leaf-key collision -> 409.
    let s1 = make_secret(
        &mut admin,
        &va_id,
        json!({"leaf_key":"cas-one","secret_type":"login","value":b64_text("one")}),
    )
    .await;
    let s1_id = secret_id(&s1);
    make_secret(
        &mut admin,
        &va_id,
        json!({"leaf_key":"cas-two","secret_type":"login","value":b64_text("two")}),
    )
    .await;
    let (status, _h, value) = admin
        .call(
            Method::PUT,
            &format!("/api/v1/vaults/{va_id}/secrets/{s1_id}"),
            Some(json!({"expected_row_version":999,"value":b64_text("stale")})),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{value}");
    assert_eq!(value["error"], "precondition_failed");
    let (status, _h, value) = admin
        .call(
            Method::PUT,
            &format!("/api/v1/vaults/{va_id}/secrets/{s1_id}"),
            Some(json!({"expected_row_version":secret_rv(&s1),"key":"cas-two"})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{value}");
    assert_eq!(value["error"], "conflict");

    // Certs: stale -> 412; duplicate name -> 409.
    let cert1 = rcgen::generate_simple_self_signed(vec!["cas-cert".into()]).unwrap();
    let c1 = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{va_id}/certs"),
            Some(json!({
                "name":"cas-cert","encoding":"der",
                "subject":"CN=cas-cert","issuer":"CN=cas-cert","serial":"9101",
                "not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z",
                "leaf":b64_bytes(cert1.cert.der().as_ref())
            })),
            StatusCode::CREATED,
        )
        .await;
    let c1_id = c1["cert"]["id"].as_str().unwrap().to_owned();
    let (status, _h, value) = admin
        .call(
            Method::PATCH,
            &format!("/api/v1/vaults/{va_id}/certs/{c1_id}"),
            Some(json!({"expected_row_version":999,"name":"Stale"})),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{value}");
    let cert2 = rcgen::generate_simple_self_signed(vec!["cas-cert-two".into()]).unwrap();
    let c2 = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{va_id}/certs"),
            Some(json!({
                "name":"cas-cert-two","encoding":"der",
                "subject":"CN=cas-cert-two","issuer":"CN=cas-cert-two","serial":"9102",
                "not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z",
                "leaf":b64_bytes(cert2.cert.der().as_ref())
            })),
            StatusCode::CREATED,
        )
        .await;
    let c2_id = c2["cert"]["id"].as_str().unwrap().to_owned();
    let (status, _h, value) = admin
        .call(
            Method::PATCH,
            &format!("/api/v1/vaults/{va_id}/certs/{c2_id}"),
            Some(json!({
                "expected_row_version":c2["cert"]["row_version"],"name":"cas-cert"
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{value}");
    assert_eq!(value["error"], "conflict");

    // Keys: stale -> 412; duplicate name -> 409.
    let k1 = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{va_id}/keys"),
            Some(json!({
                "name":"cas-key","key_usage":"signing","key_kind":"ed25519",
                "visibility":"public","algorithm":"ed25519",
                "public_blob":b64_bytes(b"cas-key-blob")
            })),
            StatusCode::CREATED,
        )
        .await;
    let k1_id = k1["id"].as_str().unwrap().to_owned();
    let (status, _h, value) = admin
        .call(
            Method::PATCH,
            &format!("/api/v1/vaults/{va_id}/keys/{k1_id}"),
            Some(json!({"expected_row_version":999,"name":"Stale"})),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{value}");
    let k2 = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{va_id}/keys"),
            Some(json!({
                "name":"cas-key-two","key_usage":"signing","key_kind":"ed25519",
                "visibility":"public","algorithm":"ed25519",
                "public_blob":b64_bytes(b"cas-key-blob")
            })),
            StatusCode::CREATED,
        )
        .await;
    let k2_id = k2["id"].as_str().unwrap().to_owned();
    let (status, _h, value) = admin
        .call(
            Method::PATCH,
            &format!("/api/v1/vaults/{va_id}/keys/{k2_id}"),
            Some(json!({
                "expected_row_version":k2["row_version"],"name":"cas-key"
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{value}");
    assert_eq!(value["error"], "conflict");
}

#[tokio::test]
async fn invalid_instance_flavor_env_fails_closed_with_startup_key_error() {
    // `std::env::set_var` is unsafe in edition 2024 and this crate forbids
    // unsafe code, so the invalid-env startup is exercised in a child
    // process (this same test binary) with the env var set only there.
    const CHILD_MARKER: &str = "VAELGUARD_PHASE3E2_FLAVOR_CHILD";
    if std::env::var_os(CHILD_MARKER).is_some() {
        let dir = canonical_tempdir().unwrap();
        // Deliberately no `with_instance_flavor` override: the invalid env
        // value must be tracked and fail closed at startup.
        let settings = Settings::new(dir.path().join("envflavor.sqlite"))
            .with_key([71; 32])
            .with_admin("owner@example.test", PASSWORD)
            .with_initial_vault_kek(KeyBytes::new([61; 32]))
            .with_rate_limits(no_rate_limits());
        match app_with_handles(settings).await {
            Err(StartupError::Key(message)) => {
                assert!(message.contains("VAELGUARD_INSTANCE_FLAVOR"), "{message}");
            }
            Err(other) => panic!("expected StartupError::Key, got {other:?}"),
            Ok(_built) => panic!("invalid VAELGUARD_INSTANCE_FLAVOR must fail closed"),
        }
        return;
    }
    let exe = std::env::current_exe().expect("test binary path");
    let status = std::process::Command::new(exe)
        .args([
            "invalid_instance_flavor_env_fails_closed_with_startup_key_error",
            "--exact",
            "--nocapture",
        ])
        .env("VAELGUARD_INSTANCE_FLAVOR", "not-a-flavor")
        .env(CHILD_MARKER, "1")
        .env_remove("VAELGUARD_CERT_KEY_UI_ENABLED")
        .status()
        .expect("spawn child test");
    assert!(
        status.success(),
        "child invalid-flavor startup must fail closed"
    );
}
