//! Default Personal vault bootstrap and percent-encoded `vg://` keys with spaces.
#![forbid(unsafe_code)]

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tower::ServiceExt as _;
use vaelguard_core::{Id, InstanceFlavor, KeyBytes};
use vaelguard_server::{BuiltApp, RateLimitSettings, Settings, app_with_handles};

const PASSWORD: &str = "personal-vault-fixture-passphrase-123";
const SAMPLE_NOTES: &str =
    "Welcome to Vaelguard. This is a sample login entry \u{2014} edit or delete it anytime.";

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

    async fn call(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, Value) {
        let is_unsafe = method != Method::GET && method != Method::HEAD;
        let mut request = Request::builder()
            .method(method)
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
        if is_unsafe {
            request = request
                .header("origin", "http://127.0.0.1:8787")
                .header("x-csrf-token", &self.csrf);
        }
        let payload = body.map_or_else(String::new, |v| v.to_string());
        let request = request
            .header("content-type", "application/json")
            .body(Body::from(payload))
            .unwrap();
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
        self.call(Method::GET, "/session", None).await;
        self.ok(
            Method::POST,
            "/sign-in",
            Some(json!({"email": email, "password": PASSWORD})),
            StatusCode::OK,
        )
        .await;
    }
}

fn no_rate_limits() -> RateLimitSettings {
    RateLimitSettings {
        enabled: false,
        auth_per_minute: 600,
        api_per_minute: 6000,
    }
}

async fn boot() -> (tempfile::TempDir, BuiltApp) {
    let dir = tempfile::tempdir().unwrap();
    let settings = Settings::new(dir.path().join("personal.sqlite"))
        .with_key([73; 32])
        .with_admin("owner@example.test", PASSWORD)
        .with_instance_flavor(InstanceFlavor::Business)
        .with_rate_limits(no_rate_limits())
        .with_initial_vault_kek(KeyBytes::new([64; 32]));
    let built = app_with_handles(settings).await.unwrap();
    (dir, built)
}

fn personal_vaults(list: &Value) -> Vec<&Value> {
    list["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["name"] == "Personal" && v["vault_kind"] == "personal")
        .collect()
}

fn b64_text(text: &str) -> String {
    B64.encode(text.as_bytes())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn default_personal_vault_sample_and_spaced_keys() {
    let (_dir, built) = boot().await;
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@example.test").await;

    let listed = admin
        .ok(Method::GET, "/api/v1/vaults", None, StatusCode::OK)
        .await;
    let personals = personal_vaults(&listed);
    assert_eq!(personals.len(), 1, "{listed}");
    let admin_vault = personals[0];
    assert_eq!(admin_vault["slug"], "personal");
    assert_eq!(admin_vault["description"], "Default personal vault");
    let admin_vault_id = admin_vault["id"].as_str().unwrap().to_owned();

    let secrets = admin
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{admin_vault_id}/secrets"),
            None,
            StatusCode::OK,
        )
        .await;
    let items = secrets["secrets"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{secrets}");
    let sample = &items[0];
    assert_eq!(sample["leaf_key"], "Sample Login");
    assert_eq!(sample["group_id"], Value::Null);
    assert_eq!(sample["secret_type"], "login");
    assert_eq!(sample["template_revision"], 1);
    assert_eq!(sample["username"], "demo@example.com");
    assert_eq!(sample["url"], "https://example.com");
    assert_eq!(sample["url_origin"], "https://example.com");
    assert!(
        sample["tags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["key"] == "example" && t["value"] == "true"),
        "{sample}"
    );
    let sample_id = sample["id"].as_str().unwrap();
    let detail = admin
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{admin_vault_id}/secrets/{sample_id}"),
            None,
            StatusCode::OK,
        )
        .await;
    assert_eq!(detail["secret"]["leaf_key"], "Sample Login");
    let revealed = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{admin_vault_id}/secrets/{sample_id}/reveal"),
            Some(json!({})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(
        B64.decode(revealed["value"].as_str().unwrap()).unwrap(),
        b"sample-password-replace-me"
    );
    assert_eq!(revealed["notes"], SAMPLE_NOTES);

    let spaced = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{admin_vault_id}/secrets"),
            Some(json!({
                "leaf_key": "My GitHub Login",
                "secret_type": "login",
                "username": "octo",
                "value": b64_text("spaced-pass")
            })),
            StatusCode::CREATED,
        )
        .await;
    let spaced_id = spaced["secret"]["id"].as_str().unwrap().to_owned();
    assert_eq!(spaced["secret"]["leaf_key"], "My GitHub Login");
    let got = admin
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{admin_vault_id}/secrets/{spaced_id}"),
            None,
            StatusCode::OK,
        )
        .await;
    assert_eq!(got["secret"]["key"], "My GitHub Login");
    let spaced_reveal = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{admin_vault_id}/secrets/{spaced_id}/reveal"),
            Some(json!({})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(
        B64.decode(spaced_reveal["value"].as_str().unwrap())
            .unwrap(),
        b"spaced-pass"
    );
    admin
        .ok(
            Method::DELETE,
            &format!("/api/v1/vaults/{admin_vault_id}/secrets/{spaced_id}"),
            None,
            StatusCode::OK,
        )
        .await;

    let user = admin
        .ok(
            Method::POST,
            "/sign-up",
            Some(json!({"email": "member@example.test", "password": PASSWORD})),
            StatusCode::CREATED,
        )
        .await;
    let uid: Id = serde_json::from_value(user["user"]["id"].clone()).unwrap();
    admin
        .ok(
            Method::POST,
            "/memberships",
            Some(json!({"user_id": uid, "status": "active"})),
            StatusCode::CREATED,
        )
        .await;
    admin
        .ok(
            Method::POST,
            &format!("/api/v1/members/{uid}/roles"),
            Some(json!({"role": "member"})),
            StatusCode::NO_CONTENT,
        )
        .await;
    admin
        .ok(
            Method::POST,
            "/api/v1/vault-members",
            Some(json!({"principal_id": uid, "role": "member", "state": "active"})),
            StatusCode::CREATED,
        )
        .await;

    let mut member = Client::new(built.router.clone());
    member.login("member@example.test").await;
    let member_list = member
        .ok(Method::GET, "/api/v1/vaults", None, StatusCode::OK)
        .await;
    let member_personals = personal_vaults(&member_list);
    assert_eq!(member_personals.len(), 1, "{member_list}");
    assert_ne!(member_personals[0]["id"], admin_vault_id);
    assert_ne!(member_personals[0]["slug"], "personal");
    assert!(
        member_personals[0]["slug"]
            .as_str()
            .unwrap()
            .starts_with("personal-"),
        "{member_personals:?}"
    );
    let member_vault_id = member_personals[0]["id"].as_str().unwrap();
    let member_secrets = member
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{member_vault_id}/secrets"),
            None,
            StatusCode::OK,
        )
        .await;
    assert_eq!(member_secrets["secrets"].as_array().unwrap().len(), 1);
    assert_eq!(member_secrets["secrets"][0]["leaf_key"], "Sample Login");
    let (hidden, _h, hidden_body) = member
        .call(
            Method::GET,
            &format!("/api/v1/vaults/{admin_vault_id}"),
            None,
        )
        .await;
    assert_eq!(hidden, StatusCode::NOT_FOUND, "{hidden_body}");

    let before = admin
        .ok(Method::GET, "/api/v1/vaults", None, StatusCode::OK)
        .await;
    let before_ids: Vec<String> = before["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].as_str().unwrap().to_owned())
        .collect();
    admin
        .ok(
            Method::DELETE,
            &format!("/api/v1/vaults/{admin_vault_id}"),
            None,
            StatusCode::NO_CONTENT,
        )
        .await;
    let after = admin
        .ok(Method::GET, "/api/v1/vaults", None, StatusCode::OK)
        .await;
    let after_ids: Vec<String> = after["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].as_str().unwrap().to_owned())
        .collect();
    assert!(!after_ids.contains(&admin_vault_id), "{after}");
    assert!(
        after_ids.iter().all(|id| before_ids.contains(id)),
        "deleted Personal vault was recreated: before={before_ids:?} after={after_ids:?}"
    );
}
