//! End-to-end PostgreSQL integration test for `vaelguard-server` (Mark 2).
//!
//! Exercises Laravel Rust + `vaelx-auth-store-postgres` + `vaelguard-store`
//! boot, sign-in, system unlock, capabilities/`scope_id`, vault creation,
//! `CreateSecretDto` create/reveal, `POST /api/v1/vg/resolve`, SSH signing,
//! expiring member shares, API keys, search, audit, and lock in BOTH
//! single-DB (`shared`) and split-DB (`separate`) PostgreSQL modes when
//! `VAELGUARD_TEST_POSTGRES_URL` is set. Without the env var the tests
//! return immediately, so default `cargo test` passes without Docker.
#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines)]

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature as EdSignature, Verifier as _, VerifyingKey as EdVerifyingKey};
use http_body_util::BodyExt as _;
use neotales_dbapi::{Pool as _, QueryOptions};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use vaelguard_core::{Id, KeyBytes, KeyUsage as CoreKeyUsage};
use vaelguard_server::{BuiltApp, Settings, app_with_handles};
use vaelguard_store::postgres::{OpenOptions, connect_postgres_url};

const PASSWORD: &str = "CorrectHorseBatteryStaple!42";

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

    async fn login(&mut self, email: &str, password: &str) {
        self.raw(Method::GET, "/session", None).await;
        self.ok(
            Method::POST,
            "/sign-in",
            Some(json!({"email":email,"password":password})),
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

fn wire_value(value: &Value) -> Vec<u8> {
    STANDARD.decode(value.as_str().unwrap()).unwrap()
}

fn test_postgres_url() -> Option<String> {
    std::env::var("VAELGUARD_TEST_POSTGRES_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
}

async fn reset_public_schema(url: &str) {
    let pool = connect_postgres_url(url, &OpenOptions::default()).expect("connect postgres");
    let mut session = pool.acquire_async().await.expect("acquire session");
    session
        .execute_trusted_script_async(
            "DROP SCHEMA public CASCADE; CREATE SCHEMA public;",
            QueryOptions::new(),
        )
        .await
        .expect("reset public schema");
}

fn ssh_private_pem() -> String {
    let body = vaelguard_seal::generate_key(
        vaelguard_core::KeyKind::Ed25519,
        CoreKeyUsage::Ssh,
        "pg@host",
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

fn verify_ed25519_wire(data: &[u8], signature_wire: &[u8], public_wire: &[u8]) {
    fn read_string<'a>(bytes: &'a [u8], pos: &mut usize) -> &'a [u8] {
        let len = u32::from_be_bytes(bytes[*pos..*pos + 4].try_into().unwrap());
        *pos += 4;
        let out = &bytes[*pos..*pos + usize::try_from(len).unwrap()];
        *pos += out.len();
        out
    }
    let mut pub_pos = 0;
    assert_eq!(read_string(public_wire, &mut pub_pos), b"ssh-ed25519");
    let pk: [u8; 32] = read_string(public_wire, &mut pub_pos).try_into().unwrap();
    assert_eq!(pub_pos, public_wire.len());
    let mut sig_pos = 0;
    assert_eq!(read_string(signature_wire, &mut sig_pos), b"ssh-ed25519");
    let sig: [u8; 64] = read_string(signature_wire, &mut sig_pos)
        .try_into()
        .unwrap();
    assert_eq!(sig_pos, signature_wire.len());
    EdVerifyingKey::from_bytes(&pk)
        .unwrap()
        .verify(data, &EdSignature::try_from(sig.as_slice()).unwrap())
        .expect("ed25519 signature must verify");
}

async fn create_recipient(admin: &mut Client, email: &str) -> Id {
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
    admin
        .ok(
            Method::POST,
            "/api/v1/vault-members",
            Some(json!({"principal_id":uid,"role":"member","state":"active"})),
            StatusCode::CREATED,
        )
        .await;
    uid
}

/// Mark 2 vault smoke shared by the shared/separate PostgreSQL boots.
async fn mark2_vault_smoke(admin: &mut Client, built: &BuiltApp, slug: &str, expect_db_mode: &str) {
    let caps = admin
        .ok(Method::GET, "/api/v1/capabilities", None, StatusCode::OK)
        .await;
    assert_eq!(caps["store_format"], "remote_server", "{caps}");
    assert_eq!(
        caps["scope_id"],
        built.vault_state.scope_id.to_string(),
        "{caps}"
    );
    assert_eq!(caps["multi_tenant"], false, "{caps}");
    assert_eq!(caps["flavor"], "business", "{caps}");

    let status = admin
        .ok(Method::GET, "/api/v1/system/status", None, StatusCode::OK)
        .await;
    assert_eq!(status["db_mode"], expect_db_mode, "{status}");
    assert_eq!(status["locked"], false, "{status}");

    let vault = admin
        .ok(
            Method::POST,
            "/api/v1/vaults",
            Some(json!({"slug":slug,"name":"Postgres Vault","vault_kind":"shared"})),
            StatusCode::CREATED,
        )
        .await;
    let vault_id = vault["id"].as_str().unwrap().to_owned();
    assert_eq!(
        vault["scope_id"],
        built.vault_state.scope_id.to_string(),
        "{vault}"
    );
    assert_eq!(vault["vault_kind"], "shared", "{vault}");
    assert_eq!(vault["encryption_mode"], "server_sealed", "{vault}");
    assert_eq!(vault["current_outer_key_id"], Value::Null, "{vault}");

    // CreateSecretDto flat addressing with create_missing_groups.
    let created = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets"),
            Some(json!({
                "key":"db/primary","create_missing_groups":true,
                "secret_type":"login","username":"pguser",
                "url":"https://db.example.com/login",
                "value":b64_text("s3cr3t-pg-password"),
                "tags":[{"key":"env","value":"prod"}]
            })),
            StatusCode::CREATED,
        )
        .await;
    let secret_id = created["secret"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created["secret"]["key"], "db/primary", "{created}");
    let _ = created["secret"]["url_origin"].as_str().unwrap();

    let revealed = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{secret_id}/reveal"),
            Some(json!({})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(wire_value(&revealed["value"]), b"s3cr3t-pg-password");

    // vg:// resolve canonicalizes #password to the primary value.
    let resolved = admin
        .ok(
            Method::POST,
            "/api/v1/vg/resolve",
            Some(json!({"uri":format!("vg://{slug}/db/primary#password")})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(resolved["canonical_target"], "value", "{resolved}");
    assert_eq!(resolved["secret_id"], secret_id, "{resolved}");
    assert_eq!(wire_value(&resolved["value_bytes"]), b"s3cr3t-pg-password");

    // SSH secret + signing (crypto-verified, no private material returned).
    let pem = ssh_private_pem();
    let ssh_created = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets"),
            Some(json!({
                "leaf_key":"ssh-key","secret_type":"ssh","username":"deploy",
                "value":b64_text(&pem)
            })),
            StatusCode::CREATED,
        )
        .await;
    let ssh_id = ssh_created["secret"]["id"].as_str().unwrap().to_owned();
    let data = b"postgres-mark2-sign-data";
    let signed = admin
        .ok(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{ssh_id}/ssh-sign"),
            Some(json!({"data":STANDARD.encode(data)})),
            StatusCode::OK,
        )
        .await;
    assert!(!signed.to_string().contains("BEGIN OPENSSH"), "{signed}");
    verify_ed25519_wire(
        data,
        &STANDARD
            .decode(signed["signature"].as_str().unwrap())
            .unwrap(),
        &STANDARD
            .decode(signed["public_key"].as_str().unwrap())
            .unwrap(),
    );

    // Search surfaces both secrets with vault-scoped facets.
    let search = admin
        .ok(
            Method::GET,
            &format!("/api/v1/search?vault={slug}"),
            None,
            StatusCode::OK,
        )
        .await;
    assert_eq!(search["total"], 2, "{search}");
    assert_eq!(search["facets"]["vaults"][slug], 2, "{search}");
    assert!(
        !search.to_string().contains("s3cr3t-pg-password"),
        "{search}"
    );
}

#[tokio::test]
async fn server_end_to_end_on_postgres_shared_db() {
    let Some(url) = test_postgres_url() else {
        eprintln!(
            "skipping server_end_to_end_on_postgres_shared_db: VAELGUARD_TEST_POSTGRES_URL is unset"
        );
        return;
    };
    reset_public_schema(&url).await;

    let tmp = canonical_tempdir().expect("tempdir");
    let kek_hex = "11".repeat(32);
    let built: BuiltApp = app_with_handles(
        Settings::new(tmp.path().join("unused.sqlite"))
            .with_database_url(&url)
            .with_key([0x5A_u8; 32])
            .with_admin("pg-admin@example.com", PASSWORD),
    )
    .await
    .expect("boot server on postgres");
    let mut admin = Client::new(built.router.clone());

    // Health reports the vault mounted and locked before unlock.
    let (status, _h, health_bytes) = admin.raw(Method::GET, "/health", None).await;
    assert_eq!(status, StatusCode::OK);
    let health: Value = serde_json::from_slice(&health_bytes).unwrap();
    assert_eq!(health["vault"], true, "{health}");
    assert_eq!(health["locked"], true, "{health}");

    admin.login("pg-admin@example.com", PASSWORD).await;
    let caps = admin
        .ok(Method::GET, "/api/v1/capabilities", None, StatusCode::OK)
        .await;
    assert_eq!(
        caps["scope_id"],
        built.vault_state.scope_id.to_string(),
        "{caps}"
    );
    assert_eq!(caps["store_format"], "remote_server", "{caps}");

    // Unlock the server KEK over Postgres-backed state.
    let unlocked = admin
        .ok(
            Method::POST,
            "/api/v1/system/unlock",
            Some(json!({"kek_hex":kek_hex})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(unlocked["locked"], false, "{unlocked}");
    assert_eq!(unlocked["db_mode"], "shared", "{unlocked}");

    mark2_vault_smoke(&mut admin, &built, "pg-prod", "shared").await;

    // Expiring member share: issue as admin, redeem as the named recipient.
    let vaults = admin
        .ok(Method::GET, "/api/v1/vaults", None, StatusCode::OK)
        .await;
    let vault = vaults["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["slug"] == "pg-prod")
        .unwrap()
        .clone();
    let vault_id = vault["id"].as_str().unwrap().to_owned();
    let secrets = admin
        .ok(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/secrets"),
            None,
            StatusCode::OK,
        )
        .await;
    let primary = secrets["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["key"] == "db/primary")
        .unwrap()
        .clone();
    let recipient_id = create_recipient(&mut admin, "pg-recipient@example.com").await;
    let issued = admin
        .ok(
            Method::POST,
            "/api/v1/member-shares",
            Some(json!({
                "recipient_principal_id":recipient_id,
                "vault_id":vault_id,"domain":"secret",
                "item_id":primary["id"],
                "pinned_row_version":primary["row_version"],
                "projection":["value"],"ttl_secs":600
            })),
            StatusCode::CREATED,
        )
        .await;
    let token = issued["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("vgs_"), "{issued}");
    let mut recipient = Client::new(built.router.clone());
    recipient.login("pg-recipient@example.com", PASSWORD).await;
    let redeemed = recipient
        .ok(
            Method::POST,
            "/api/v1/member-shares/redeem",
            Some(json!({"token":token})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(
        wire_value(&redeemed["value"]),
        b"s3cr3t-pg-password",
        "{redeemed}"
    );

    // API key creation + listing (Mark 2 DTO shape, secret shown once).
    let issued_key = admin
        .ok(
            Method::POST,
            "/api/v1/api-keys",
            Some(json!({"name":"pg-ci-key","scopes":["vault:read","vault:reveal"]})),
            StatusCode::CREATED,
        )
        .await;
    let raw_key = issued_key["key"].as_str().unwrap().to_owned();
    assert!(raw_key.starts_with("vg_"), "{issued_key}");
    assert_eq!(
        issued_key["api_key"]["scope_id"],
        built.vault_state.scope_id.to_string()
    );
    let listed = admin
        .ok(Method::GET, "/api/v1/api-keys", None, StatusCode::OK)
        .await;
    assert_eq!(
        listed["api_keys"].as_array().map(Vec::len),
        Some(1),
        "{listed}"
    );
    assert!(!listed.to_string().contains(&raw_key), "{listed}");

    // Audit endpoint works on Postgres and never carries secret values.
    let audit = admin
        .ok(Method::GET, "/api/v1/audit", None, StatusCode::OK)
        .await;
    assert_ne!(
        audit["audit"].as_array().unwrap().as_slice(),
        &[] as &[Value],
        "{audit}"
    );
    assert!(!audit.to_string().contains("s3cr3t-pg-password"), "{audit}");

    // Locking drops vault data routes but capabilities keep working.
    admin
        .ok(
            Method::POST,
            "/api/v1/system/lock",
            Some(json!({})),
            StatusCode::OK,
        )
        .await;
    admin
        .ok(Method::GET, "/api/v1/capabilities", None, StatusCode::OK)
        .await;
    let (status, _h, _v) = admin.call(Method::GET, "/api/v1/vaults", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn server_end_to_end_on_postgres_separate_db() {
    let Some(auth_url) = test_postgres_url() else {
        eprintln!(
            "skipping server_end_to_end_on_postgres_separate_db: VAELGUARD_TEST_POSTGRES_URL is unset"
        );
        return;
    };
    let Some(vault_url) = std::env::var("VAELGUARD_TEST_POSTGRES_VAULT_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
    else {
        eprintln!(
            "skipping server_end_to_end_on_postgres_separate_db: VAELGUARD_TEST_POSTGRES_VAULT_URL is unset"
        );
        return;
    };
    reset_public_schema(&auth_url).await;
    reset_public_schema(&vault_url).await;

    let tmp = canonical_tempdir().expect("tempdir");
    let built: BuiltApp = app_with_handles(
        Settings::new(tmp.path().join("unused.sqlite"))
            .with_database_url(&auth_url)
            .with_vault_database_url(&vault_url)
            .with_key([0x6B_u8; 32])
            .with_admin("split-admin@example.com", PASSWORD)
            .with_initial_vault_kek(KeyBytes::new([0x11_u8; 32])),
    )
    .await
    .expect("boot split-db server on postgres");
    let mut admin = Client::new(built.router.clone());
    admin.login("split-admin@example.com", PASSWORD).await;

    let status = admin
        .ok(Method::GET, "/api/v1/system/status", None, StatusCode::OK)
        .await;
    assert_eq!(status["db_mode"], "separate", "{status}");

    mark2_vault_smoke(&mut admin, &built, "pg-split", "separate").await;
}
