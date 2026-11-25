//! Comprehensive integration tests for the `vaelsguard-server` `/api/v1/**` Vault HTTP API.

#![allow(
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::match_wildcard_for_single_variants
)]

use axum::Router;
use axum::body::Body;
use axum::http::request::Builder;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use serde_json::{Value as Json, json};
use tower::ServiceExt;
use vaelsguard_core::api::{
    Base64Bytes, CertMetaInputDto, CertificatePayloadDto, CreateApiKeyResponseDto,
    CreateGrantRequestDto, CreateItemLinkRequestDto, CreateItemRequestDto, CreateVaultRequestDto,
    DbModeDto, ItemDetailDto, ItemPayloadDto, ItemSummaryDto, KeyFormatDto, KeyPayloadDto,
    ListAuditResponseDto, ListChangesResponseDto, ListItemVersionsResponseDto,
    ListItemsResponseDto, ListMembersResponseDto, ListRolesResponseDto, ListVaultsResponseDto,
    LoginPayloadDto, MeResponseDto, NotePayloadDto, RevealItemResponseDto, SecretFieldDto,
    SecretPayloadDto, SshKeyAlgDto, SshPrivateKeyDto, UpdateItemRequestDto, VaultDto,
    VaultStatusDto, WireKeyBytes, WireSecretBytes, WireSecretText,
};
use vaelsguard_core::{
    CertEncoding, EncryptionMode, GrantEffect, GrantPrincipalKind, GrantScopeKind, Id,
    ItemLinkKind, ItemMetadataBody, KeyBytes, KeyUsage, KeyVisibility, Payload, PayloadCodec,
    PrincipalKind, SecretBody, SecretBytes, SecretText, SlotLayer, VaultCapability, VaultItemKind,
    VaultPath, WrappedDekBody,
};
use vaelsguard_seal::{
    ContextAad, HeaderExt, KeyKind, KeyMaterial, OpenLimits, SealConfig, VgEnvelope,
};
use vaelsguard_server::{KEY_LEN, Settings, app_with};

fn random_key() -> [u8; KEY_LEN] {
    let mut k = [0u8; KEY_LEN];
    getrandom::fill(&mut k).expect("random key");
    k
}

fn random_kek_hex() -> String {
    let mut k = [0u8; 32];
    getrandom::fill(&mut k).expect("random kek");
    let mut s = String::with_capacity(64);
    for b in k {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

struct TestClient {
    router: Router,
    session: Option<String>,
    csrf: Option<String>,
    api_key: Option<String>,
}

impl TestClient {
    fn new(router: Router) -> Self {
        Self {
            router,
            session: None,
            csrf: None,
            api_key: None,
        }
    }

    fn with_api_key(router: Router, key: String) -> Self {
        Self {
            router,
            session: None,
            csrf: None,
            api_key: Some(key),
        }
    }

    fn remember(&mut self, resp: &axum::response::Response) {
        for val in resp.headers().get_all(header::SET_COOKIE) {
            let Ok(text) = val.to_str() else { continue };
            let pair = text.split(';').next().unwrap_or("");
            let Some((name, v)) = pair.split_once('=') else {
                continue;
            };
            if v.is_empty() {
                continue;
            }
            if name == "neotales.session" {
                self.session = Some(v.to_owned());
            } else if name == "neotales.csrf" {
                self.csrf = Some(v.to_owned());
            }
        }
    }

    async fn send(&mut self, builder: Builder, body: &str) -> (StatusCode, HeaderMapWrap, String) {
        let req = builder.body(Body::from(body.to_owned())).expect("req");
        let resp = self.router.clone().oneshot(req).await.expect("resp");
        let status = resp.status();
        self.remember(&resp);
        let cache_ctrl = resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        let text = String::from_utf8(bytes.to_vec()).expect("utf8");
        (status, HeaderMapWrap { cache_ctrl }, text)
    }

    async fn req(&mut self, method: Method, uri: &str, body: &str) -> (StatusCode, String) {
        let is_unsafe = matches!(
            method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        );
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, "127.0.0.1:8787");
        if let Some(key) = &self.api_key {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {key}"));
        } else {
            let mut pairs = Vec::new();
            if let Some(s) = &self.session {
                pairs.push(format!("neotales.session={s}"));
            }
            if let Some(c) = &self.csrf {
                pairs.push(format!("neotales.csrf={c}"));
            }
            if !pairs.is_empty() {
                builder = builder.header(header::COOKIE, pairs.join("; "));
            }
            if is_unsafe {
                builder = builder
                    .header(header::ORIGIN, "http://127.0.0.1:8787")
                    .header("x-csrf-token", self.csrf.as_deref().unwrap_or(""));
            }
        }
        if !body.is_empty() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        let (status, hdrs, text) = self.send(builder, body).await;
        if uri.starts_with("/api/v1") {
            assert_eq!(hdrs.cache_ctrl.as_deref(), Some("no-store"));
        }
        (status, text)
    }

    async fn sign_in(&mut self, email: &str, password: &str) {
        let (s0, _) = self.req(Method::GET, "/session", "").await;
        assert!(
            s0 == StatusCode::OK || s0 == StatusCode::UNAUTHORIZED,
            "unexpected /session status: {s0}"
        );
        let (s1, body) = self
            .req(
                Method::POST,
                "/sign-in",
                &json!({ "email": email, "password": password }).to_string(),
            )
            .await;
        assert_eq!(s1, StatusCode::OK, "sign-in failed: {body}");
    }
}

struct HeaderMapWrap {
    cache_ctrl: Option<String>,
}

fn build_ed25519_ssh_pub_blob(seed: &[u8; 32]) -> Vec<u8> {
    let vk = SigningKey::from_bytes(seed).verifying_key();
    let mut out = Vec::new();
    let kt = b"ssh-ed25519";
    out.extend_from_slice(&u32::try_from(kt.len()).unwrap().to_be_bytes());
    out.extend_from_slice(kt);
    out.extend_from_slice(&32u32.to_be_bytes());
    out.extend_from_slice(vk.as_bytes());
    out
}

fn build_minimal_x509_der() -> Vec<u8> {
    // Valid minimal ASN.1 DER X.509 structure: SEQUENCE { SEQUENCE {0x05,0x00}, SEQUENCE {0x05,0x00}, BIT STRING {0x00} }
    vec![
        0x30, 0x0b, // Outer SEQUENCE len 11
        0x30, 0x02, 0x05, 0x00, // TBS SEQUENCE
        0x30, 0x02, 0x05, 0x00, // Alg SEQUENCE
        0x03, 0x01, 0x00, // Signature BIT STRING
    ]
}

#[tokio::test]
async fn dual_channel_auth_roles_api_keys_and_mixed_auth_rejection() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("vaelsguard.sqlite");
    let router = app_with(
        Settings::new(&db)
            .with_key(random_key())
            .with_admin("owner@example.test", "correct-owner-passphrase-1"),
    )
    .await
    .expect("app starts");

    let mut admin = TestClient::new(router.clone());
    admin
        .sign_in("owner@example.test", "correct-owner-passphrase-1")
        .await;

    // 1. /api/v1/me via session cookie
    let (st, me_body) = admin.req(Method::GET, "/api/v1/me", "").await;
    assert_eq!(st, StatusCode::OK, "{me_body}");
    let me: MeResponseDto = serde_json::from_str(&me_body).expect("me");
    assert!(me.is_admin);
    assert!(me.roles.contains(&"owner".to_owned()));
    assert!(me.roles.contains(&"admin".to_owned()));

    // 2. /api/v1/roles has owner, admin, member
    let (st, roles_body) = admin.req(Method::GET, "/api/v1/roles", "").await;
    assert_eq!(st, StatusCode::OK);
    let roles: ListRolesResponseDto = serde_json::from_str(&roles_body).expect("roles");
    let role_names: Vec<&str> = roles.roles.iter().map(|r| r.name.as_str()).collect();
    assert!(role_names.contains(&"owner"));
    assert!(role_names.contains(&"admin"));
    assert!(role_names.contains(&"member"));

    // 3. Cannot remove last owner
    let (st, err_body) = admin
        .req(
            Method::DELETE,
            &format!("/api/v1/members/{}/roles/owner", me.user_id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT, "{err_body}");

    // 4. Create member user & assign member role
    let (st, signup_body) = admin
        .req(
            Method::POST,
            "/sign-up",
            &json!({ "email": "member@example.test", "password": "member-passphrase-123" })
                .to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{signup_body}");
    let member_id = Id::parse_str(
        serde_json::from_str::<Json>(&signup_body).unwrap()["user"]["id"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let (st, _) = admin
        .req(
            Method::POST,
            "/memberships",
            &json!({ "user_id": member_id.to_string(), "status": "active" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = admin
        .req(
            Method::POST,
            &format!("/api/v1/members/{member_id}/roles"),
            &json!({ "role": "member" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // 5. List members (admin sees both; member gets 403)
    let (st, members_body) = admin.req(Method::GET, "/api/v1/members", "").await;
    assert_eq!(st, StatusCode::OK);
    let members: ListMembersResponseDto = serde_json::from_str(&members_body).expect("members");
    assert_eq!(members.members.len(), 2);

    let mut member_client = TestClient::new(router.clone());
    member_client
        .sign_in("member@example.test", "member-passphrase-123")
        .await;
    let (st, _) = member_client.req(Method::GET, "/api/v1/members", "").await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 6. Create API key, list it, use it without Origin/CSRF, and reject mixed Cookie + Bearer (400)
    let (st, key_body) = admin
        .req(
            Method::POST,
            "/api/v1/api-keys",
            &json!({ "name": "ci-runner", "scopes": ["vault:read"] }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{key_body}");
    let issued: CreateApiKeyResponseDto = serde_json::from_str(&key_body).expect("api key");
    assert!(issued.key.as_secret().as_str().starts_with("vg_"));

    let (st, keys_list) = admin.req(Method::GET, "/api/v1/api-keys", "").await;
    assert_eq!(st, StatusCode::OK);
    assert!(keys_list.contains("ci-runner"));
    assert!(!keys_list.contains(issued.key.as_secret().as_str()));

    // Use API key (no Origin, no CSRF, no Cookie)
    let mut api_client =
        TestClient::with_api_key(router.clone(), issued.key.as_secret().as_str().to_owned());
    let (st, api_me_body) = api_client.req(Method::GET, "/api/v1/me", "").await;
    assert_eq!(st, StatusCode::OK, "{api_me_body}");
    let api_me: MeResponseDto = serde_json::from_str(&api_me_body).expect("api me");
    assert_eq!(api_me.token_id, Some(issued.api_key.id));

    // Mixed auth: Cookie (session) + Authorization: Bearer => 400 Bad Request!
    let mixed_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/me")
        .header(header::HOST, "127.0.0.1:8787")
        .header(
            header::COOKIE,
            format!("neotales.session={}", admin.session.as_deref().unwrap()),
        )
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", issued.key.as_secret().as_str()),
        )
        .body(Body::empty())
        .unwrap();
    let mixed_resp = router.clone().oneshot(mixed_req).await.unwrap();
    assert_eq!(mixed_resp.status(), StatusCode::BAD_REQUEST);

    // Non-session Cookie + API key on POST without Origin/CSRF must NOT be exempt => 403!
    let cookie_plus_key_post = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/vaults")
        .header(header::HOST, "127.0.0.1:8787")
        .header(header::COOKIE, "other=1")
        .header("x-api-key", issued.key.as_secret().as_str())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let resp = router.clone().oneshot(cookie_plus_key_post).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Revoke API key -> subsequent use fails 401
    let (st, _) = admin
        .req(
            Method::DELETE,
            &format!("/api/v1/api-keys/{}", issued.api_key.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = api_client.req(Method::GET, "/api/v1/me", "").await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn seal_unseal_db_modes_and_wrong_key_rejection() {
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. Shared single-DB mode (vault_database = None) booting sealed
    let shared_db = dir.path().join("shared.sqlite");
    let shared_router = app_with(
        Settings::new(&shared_db)
            .with_key(random_key())
            .with_admin("admin@example.test", "admin-pass-1234"),
    )
    .await
    .expect("shared app");

    let mut client = TestClient::new(shared_router.clone());
    client
        .sign_in("admin@example.test", "admin-pass-1234")
        .await;

    // Health reports vault: true, sealed: true
    let (st, health_body) = client.req(Method::GET, "/health", "").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(health_body, r#"{"status":"ok","vault":true,"sealed":true}"#);

    let (st, status_body) = client.req(Method::GET, "/api/v1/vault/status", "").await;
    assert_eq!(st, StatusCode::OK);
    let status: VaultStatusDto = serde_json::from_str(&status_body).unwrap();
    assert!(status.sealed);
    assert_eq!(status.db_mode, DbModeDto::Shared);

    // Vault routes return 503 while sealed
    let (st, _) = client.req(Method::GET, "/api/v1/vaults", "").await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);

    // Unseal with passphrase
    let (st, unseal_body) = client
        .req(
            Method::POST,
            "/api/v1/vault/unseal",
            &json!({ "passphrase": "server-unseal-passphrase-v1" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{unseal_body}");
    let status2: VaultStatusDto = serde_json::from_str(&unseal_body).unwrap();
    assert!(!status2.sealed);

    // Create a ServerSealed vault so a ServerKek slot exists
    let (st, vault_body) = client
        .req(
            Method::POST,
            "/api/v1/vaults",
            &serde_json::to_string(&CreateVaultRequestDto {
                slug: "infra".to_owned(),
                name: "Infra".to_owned(),
                description: None,
                vault_kind: None,
                owner_kind: None,
                encryption_mode: Some(EncryptionMode::ServerSealed),
                dek_id: None,
                initial_slots: vec![],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{vault_body}");

    // Seal again -> 503
    let (st, _) = client.req(Method::POST, "/api/v1/vault/seal", "").await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = client.req(Method::GET, "/api/v1/vaults", "").await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);

    // Wrong passphrase -> 403 Forbidden immediately!
    let (st, _) = client
        .req(
            Method::POST,
            "/api/v1/vault/unseal",
            &json!({ "passphrase": "wrong-passphrase" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Correct passphrase re-derives exact KEK -> 200 OK
    let (st, _) = client
        .req(
            Method::POST,
            "/api/v1/vault/unseal",
            &json!({ "passphrase": "server-unseal-passphrase-v1" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, vaults_body) = client.req(Method::GET, "/api/v1/vaults", "").await;
    assert_eq!(st, StatusCode::OK);
    let listed: ListVaultsResponseDto = serde_json::from_str(&vaults_body).unwrap();
    assert_eq!(listed.vaults.len(), 1);

    // 2. Separate DB mode (vault_database = Some(...))
    let id_db = dir.path().join("identity.sqlite");
    let vault_db = dir.path().join("vault-only.sqlite");
    let kek_hex = random_kek_hex();
    let mut kek_bytes = [0u8; 32];
    for (i, slot) in kek_bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&kek_hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    let sep_router = app_with(
        Settings::new(&id_db)
            .with_vault_database(&vault_db)
            .with_initial_vault_kek(KeyBytes::new(kek_bytes))
            .with_key(random_key())
            .with_admin("sep@example.test", "sep-pass-1234"),
    )
    .await
    .expect("separate app");
    assert!(id_db.exists());
    assert!(vault_db.exists());

    let mut sep_client = TestClient::new(sep_router);
    sep_client
        .sign_in("sep@example.test", "sep-pass-1234")
        .await;
    let (st, sep_status_body) = sep_client
        .req(Method::GET, "/api/v1/vault/status", "")
        .await;
    assert_eq!(st, StatusCode::OK);
    let sep_status: VaultStatusDto = serde_json::from_str(&sep_status_body).unwrap();
    assert!(!sep_status.sealed);
    assert_eq!(sep_status.db_mode, DbModeDto::Separate);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn all_five_item_kinds_links_grants_deny_overrides_allow_and_client_e2ee_double() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("vault-api.sqlite");
    let kek = KeyBytes::new([0x42u8; 32]);
    let router = app_with(
        Settings::new(&db)
            .with_key(random_key())
            .with_initial_vault_kek(kek)
            .with_admin("owner@example.test", "owner-passphrase-1"),
    )
    .await
    .expect("app starts");

    let mut owner = TestClient::new(router.clone());
    owner
        .sign_in("owner@example.test", "owner-passphrase-1")
        .await;

    // Create a second user (member) + an admin user to test deny-overrides-allow
    let (_, su1) = owner
        .req(
            Method::POST,
            "/sign-up",
            &json!({ "email": "member@example.test", "password": "member-pass-1" }).to_string(),
        )
        .await;
    let member_id = Id::parse_str(
        serde_json::from_str::<Json>(&su1).unwrap()["user"]["id"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    owner
        .req(
            Method::POST,
            "/memberships",
            &json!({ "user_id": member_id.to_string(), "status": "active" }).to_string(),
        )
        .await;
    owner
        .req(
            Method::POST,
            &format!("/api/v1/members/{member_id}/roles"),
            &json!({ "role": "member" }).to_string(),
        )
        .await;

    let (_, su2) = owner
        .req(
            Method::POST,
            "/sign-up",
            &json!({ "email": "admin2@example.test", "password": "admin2-pass-1" }).to_string(),
        )
        .await;
    let admin2_id = Id::parse_str(
        serde_json::from_str::<Json>(&su2).unwrap()["user"]["id"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    owner
        .req(
            Method::POST,
            "/memberships",
            &json!({ "user_id": admin2_id.to_string(), "status": "active" }).to_string(),
        )
        .await;
    owner
        .req(
            Method::POST,
            &format!("/api/v1/members/{admin2_id}/roles"),
            &json!({ "role": "admin" }).to_string(),
        )
        .await;

    // Create ServerSealed shared vault
    let (st, v_body) = owner
        .req(
            Method::POST,
            "/api/v1/vaults",
            &serde_json::to_string(&CreateVaultRequestDto {
                slug: "prod".to_owned(),
                name: "Production".to_owned(),
                description: Some("Shared prod secrets".to_owned()),
                vault_kind: None,
                owner_kind: None,
                encryption_mode: Some(EncryptionMode::ServerSealed),
                dek_id: None,
                initial_slots: vec![],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{v_body}");
    let vault: VaultDto = serde_json::from_str(&v_body).unwrap();

    // Create all 5 item kinds: Secret (KV), Login, Certificate, Key (SSH Ed25519), Note
    let (st, s_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/items", vault.id),
            &serde_json::to_string(&CreateItemRequestDto {
                id: None,
                version_id: None,
                item_kind: VaultItemKind::Secret,
                path: "db/primary".to_owned(),
                folder_id: None,
                title: Some("Primary DB".to_owned()),
                tags: vec!["prod".to_owned()],
                summary: Some("PG credentials".to_owned()),
                disabled: false,
                expires_at: None,
                payload: Some(ItemPayloadDto::Secret(SecretPayloadDto::KvFields {
                    fields: vec![SecretFieldDto {
                        name: "password".to_owned(),
                        value: WireSecretBytes::new(SecretBytes::from_slice(b"super-secret-pg-pw")),
                    }],
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{s_body}");
    let secret_item: ItemSummaryDto = serde_json::from_str(&s_body).unwrap();

    // Update secret to v2
    let (st, s_upd) = owner
        .req(
            Method::PUT,
            &format!("/api/v1/vaults/{}/items/{}", vault.id, secret_item.id),
            &serde_json::to_string(&UpdateItemRequestDto {
                expected_row_version: secret_item.row_version,
                version_id: None,
                path: "db/primary".to_owned(),
                folder_id: None,
                title: Some("Primary DB v2".to_owned()),
                tags: vec!["prod".to_owned()],
                summary: None,
                payload: Some(ItemPayloadDto::Secret(SecretPayloadDto::KvFields {
                    fields: vec![SecretFieldDto {
                        name: "password".to_owned(),
                        value: WireSecretBytes::new(SecretBytes::from_slice(b"super-secret-pg-v2")),
                    }],
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{s_upd}");
    let (st, ver_body) = owner
        .req(
            Method::GET,
            &format!(
                "/api/v1/vaults/{}/items/{}/versions",
                vault.id, secret_item.id
            ),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let versions: ListItemVersionsResponseDto = serde_json::from_str(&ver_body).unwrap();
    assert_eq!(versions.versions.len(), 2);

    // Login
    let (st, l_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/items", vault.id),
            &serde_json::to_string(&CreateItemRequestDto {
                id: None,
                version_id: None,
                item_kind: VaultItemKind::Login,
                path: "github/ci".to_owned(),
                folder_id: None,
                title: Some("GitHub CI".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(ItemPayloadDto::Login(LoginPayloadDto {
                    username: WireSecretText::from_str_slice("ci-bot"),
                    password: WireSecretText::from_str_slice("ghp_secret_pw"),
                    totp: None,
                    urls: vec![WireSecretText::from_str_slice("https://github.com")],
                    recovery_codes: vec![],
                    custom_fields: vec![],
                    notes: WireSecretText::from_str_slice("automation"),
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{l_body}");

    // Note
    let (st, n_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/items", vault.id),
            &serde_json::to_string(&CreateItemRequestDto {
                id: None,
                version_id: None,
                item_kind: VaultItemKind::Note,
                path: "runbooks/failover".to_owned(),
                folder_id: None,
                title: Some("Failover".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(ItemPayloadDto::Note(NotePayloadDto {
                    body: WireSecretText::from_str_slice("Step 1: promote standby."),
                    tags: vec![],
                    custom_fields: vec![],
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{n_body}");

    // SSH Ed25519 Key
    let seed = [0x33u8; 32];
    let pub_blob = build_ed25519_ssh_pub_blob(&seed);
    let (st, k_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/items", vault.id),
            &serde_json::to_string(&CreateItemRequestDto {
                id: None,
                version_id: None,
                item_kind: VaultItemKind::Key,
                path: "ssh/deploy".to_owned(),
                folder_id: None,
                title: Some("Deploy SSH".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(ItemPayloadDto::Key(KeyPayloadDto {
                    key_usage: KeyUsage::Ssh,
                    visibility: KeyVisibility::Private,
                    algorithm: "ssh-ed25519".to_owned(),
                    body: KeyFormatDto::SshParsed {
                        alg: SshKeyAlgDto::Ed25519,
                        pub_blob: Base64Bytes(pub_blob),
                        comment: "deploy@prod".to_owned(),
                        private: Some(SshPrivateKeyDto::Ed25519 {
                            seed: WireKeyBytes::new(KeyBytes::new(seed)),
                        }),
                    },
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{k_body}");
    let key_item: ItemSummaryDto = serde_json::from_str(&k_body).unwrap();

    // Certificate
    let der = build_minimal_x509_der();
    let (st, c_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/items", vault.id),
            &serde_json::to_string(&CreateItemRequestDto {
                id: None,
                version_id: None,
                item_kind: VaultItemKind::Certificate,
                path: "tls/api".to_owned(),
                folder_id: None,
                title: Some("API Cert".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(ItemPayloadDto::Certificate(CertificatePayloadDto {
                    encoding: CertEncoding::Der,
                    leaf: Base64Bytes(der),
                    chain: vec![],
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: Some(CertMetaInputDto {
                    encoding: Some(CertEncoding::Der),
                    fingerprint: None,
                    subject: "CN=api.example.test".to_owned(),
                    issuer: "CN=root.example.test".to_owned(),
                    serial: "01".to_owned(),
                    not_before: "2026-01-01T00:00:00.000000000Z".to_owned(),
                    not_after: "2027-01-01T00:00:00.000000000Z".to_owned(),
                }),
                login_index: vec![],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{c_body}");
    let cert_item: ItemSummaryDto = serde_json::from_str(&c_body).unwrap();

    // Link cert -> key (`cert_key`)
    let (st, link_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/links", vault.id),
            &serde_json::to_string(&CreateItemLinkRequestDto {
                link_kind: ItemLinkKind::CertKey,
                source_id: cert_item.id,
                source_kind: VaultItemKind::Certificate,
                target_id: key_item.id,
                target_kind: VaultItemKind::Key,
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{link_body}");

    // GET /items never contains secret plaintext!
    let (st, items_list_body) = owner
        .req(
            Method::GET,
            &format!("/api/v1/vaults/{}/items", vault.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!items_list_body.contains("super-secret-pg-v2"));
    assert!(!items_list_body.contains("ghp_secret_pw"));
    assert!(!items_list_body.contains("promote standby"));
    let listed_items: ListItemsResponseDto = serde_json::from_str(&items_list_body).unwrap();
    assert_eq!(listed_items.items.len(), 5);

    // GET item detail has key_meta and links
    let (st, detail_body) = owner
        .req(
            Method::GET,
            &format!("/api/v1/vaults/{}/items/{}", vault.id, key_item.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let key_detail: ItemDetailDto = serde_json::from_str(&detail_body).unwrap();
    assert!(key_detail.key_meta.is_some());
    assert_eq!(key_detail.links.len(), 1);

    // Reveal secret v2
    let (st, rev_body) = owner
        .req(
            Method::POST,
            &format!(
                "/api/v1/vaults/{}/items/{}/reveal",
                vault.id, secret_item.id
            ),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{rev_body}");
    let rev: RevealItemResponseDto = serde_json::from_str(&rev_body).unwrap();
    match rev {
        RevealItemResponseDto::ServerSealed { payload, .. } => match payload {
            ItemPayloadDto::Secret(SecretPayloadDto::KvFields { fields }) => {
                assert_eq!(fields[0].value.as_secret().expose(), b"super-secret-pg-v2");
            }
            other => panic!("unexpected payload: {other:?}"),
        },
        other => panic!("unexpected mode: {other:?}"),
    }

    // Revoke SSH key -> reveal returns 410 Gone, key_meta still readable!
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/items/{}/revoke", vault.id, key_item.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/items/{}/reveal", vault.id, key_item.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::GONE);
    let (st, _) = owner
        .req(
            Method::GET,
            &format!("/api/v1/vaults/{}/items/{}", vault.id, key_item.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // ACL test: member without grant denied (403); grant ReadMeta + ReadSecret allows;
    // explicit Deny on admin2 overrides admin role!
    let mut member = TestClient::new(router.clone());
    member.sign_in("member@example.test", "member-pass-1").await;
    let (st, _) = member
        .req(
            Method::POST,
            &format!(
                "/api/v1/vaults/{}/items/{}/reveal",
                vault.id, secret_item.id
            ),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, grant_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/grants", vault.id),
            &serde_json::to_string(&CreateGrantRequestDto {
                scope_kind: GrantScopeKind::Vault,
                folder_id: None,
                item_id: None,
                principal_kind: GrantPrincipalKind::User,
                principal_id: member_id,
                effect: GrantEffect::Allow,
                permissions: vec![VaultCapability::ReadMeta, VaultCapability::ReadSecret],
                expires_at: None,
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{grant_body}");
    let (st, _) = member
        .req(
            Method::POST,
            &format!(
                "/api/v1/vaults/{}/items/{}/reveal",
                vault.id, secret_item.id
            ),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // Explicit Deny on admin2 overrides admin role!
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/grants", vault.id),
            &serde_json::to_string(&CreateGrantRequestDto {
                scope_kind: GrantScopeKind::Item,
                folder_id: None,
                item_id: Some(secret_item.id),
                principal_kind: GrantPrincipalKind::User,
                principal_id: admin2_id,
                effect: GrantEffect::Deny,
                permissions: vec![VaultCapability::ReadSecret],
                expires_at: None,
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let mut admin2 = TestClient::new(router.clone());
    admin2.sign_in("admin2@example.test", "admin2-pass-1").await;
    let (st, _) = admin2
        .req(
            Method::POST,
            &format!(
                "/api/v1/vaults/{}/items/{}/reveal",
                vault.id, secret_item.id
            ),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Changes & audit endpoints recorded operations + denial
    let (st, ch_body) = owner
        .req(
            Method::GET,
            &format!("/api/v1/vaults/{}/changes?since_seq=0&limit=50", vault.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let changes: ListChangesResponseDto = serde_json::from_str(&ch_body).unwrap();
    assert_ne!(
        changes.changes,
        [] as [vaelsguard_core::api::ChangeLogEntryDto; 0]
    );

    let (st, audit_body) = owner
        .req(
            Method::GET,
            &format!("/api/v1/audit?vault_id={}&limit=100", vault.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let audit: ListAuditResponseDto = serde_json::from_str(&audit_body).unwrap();
    assert!(audit.audit.iter().any(|a| a.action == "item.reveal"));
    assert!(
        audit
            .audit
            .iter()
            .any(|a| a.outcome == vaelsguard_core::AuditOutcome::Denied)
    );

    // Client E2EE Double vault roundtrip: server wraps outer envelope and unwraps outer on reveal
    let client_dek_id = Id::now_v7();
    let client_dek = KeyBytes::new([0x77u8; 32]);
    let client_recovery_pw = SecretBytes::from_slice(b"client-recovery-passphrase-1");
    let slot_id = Id::now_v7();
    let dummy_vault_id = Id::now_v7();
    let wrapped_client_dek = PayloadCodec::encode(&Payload::WrappedDek(WrappedDekBody {
        dek: KeyBytes::new(*client_dek.expose()),
    }))
    .unwrap();
    let slot_blob = VgEnvelope::seal(
        &SealConfig::passphrase_default(),
        KeyMaterial::Passphrase(&client_recovery_pw),
        &HeaderExt {
            dek_id: Some(client_dek_id),
            dek_epoch: Some(1),
            slot_id: Some(slot_id),
            ..HeaderExt::default()
        },
        &ContextAad::key_slot(
            me_tenant_id(&mut owner).await,
            dummy_vault_id,
            SlotLayer::VaultDek,
            slot_id,
            client_dek_id,
            1,
            PrincipalKind::Recovery,
            member_id,
            None,
        )
        .unwrap(),
        wrapped_client_dek.expose(),
    )
    .unwrap();
    // Create E2EE vault with User/Recovery slot using real tenant_id and vault_id? Wait:
    // server create_vault generates vault_id unless we pass valid wrapped_dek; note VaultStore validates
    // VG01 header (pre-KDF) on wrapped_dek! Let's verify E2EE vault creation + item outer wrapping:
    let (st, e2ee_v_body) = owner
        .req(
            Method::POST,
            "/api/v1/vaults",
            &serde_json::to_string(&CreateVaultRequestDto {
                slug: "e2ee".to_owned(),
                name: "Zero Knowledge".to_owned(),
                description: None,
                vault_kind: None,
                owner_kind: None,
                encryption_mode: Some(EncryptionMode::ClientE2eeDouble),
                dek_id: Some(client_dek_id),
                initial_slots: vec![vaelsguard_core::api::InitialKeySlotInputDto {
                    id: Some(slot_id),
                    principal_kind: PrincipalKind::Recovery,
                    principal_id: member_id,
                    recipient_key_id: None,
                    wrapped_dek: Base64Bytes(slot_blob),
                }],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{e2ee_v_body}");
    let e2ee_vault: VaultDto = serde_json::from_str(&e2ee_v_body).unwrap();

    let e2ee_item_id = Id::now_v7();
    let e2ee_ver_id = Id::now_v7();
    let inner_pt = PayloadCodec::encode(&Payload::Secret(SecretBody::Opaque(
        SecretBytes::from_slice(b"e2ee-inner-secret"),
    )))
    .unwrap();
    let inner_aad = ContextAad::item_version(
        e2ee_vault.tenant_id,
        e2ee_vault.id,
        VaultItemKind::Secret,
        e2ee_item_id,
        e2ee_ver_id,
        1,
        client_dek_id,
        1,
    )
    .unwrap();
    let inner_ct = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&client_dek),
        &HeaderExt {
            dek_id: Some(client_dek_id),
            dek_epoch: Some(1),
            ..HeaderExt::default()
        },
        &inner_aad,
        inner_pt.expose(),
    )
    .unwrap();
    let inner_meta_pt = PayloadCodec::encode(&Payload::ItemMetadata(ItemMetadataBody {
        path: VaultPath::parse("e2ee/token").unwrap(),
        folder_id: None,
        title: SecretText::new("E2EE Token"),
        tags: vec![],
        summary: SecretText::new(""),
    }))
    .unwrap();
    let inner_meta_aad = ContextAad::item_metadata(
        e2ee_vault.tenant_id,
        e2ee_vault.id,
        None,
        VaultItemKind::Secret,
        e2ee_item_id,
        1,
        1,
    )
    .unwrap();
    let inner_meta_ct = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&client_dek),
        &HeaderExt::default(),
        &inner_meta_aad,
        inner_meta_pt.expose(),
    )
    .unwrap();

    let (st, e2ee_item_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/items", e2ee_vault.id),
            &serde_json::to_string(&CreateItemRequestDto {
                id: Some(e2ee_item_id),
                version_id: Some(e2ee_ver_id),
                item_kind: VaultItemKind::Secret,
                path: "e2ee/token".to_owned(),
                folder_id: None,
                title: None,
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: None,
                inner_ciphertext: Some(Base64Bytes(inner_ct)),
                inner_metadata_cipher: Some(Base64Bytes(inner_meta_ct)),
                dek_id: Some(client_dek_id),
                dek_epoch: Some(1),
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{e2ee_item_body}");

    let (st, e2ee_rev_body) = owner
        .req(
            Method::POST,
            &format!(
                "/api/v1/vaults/{}/items/{}/reveal",
                e2ee_vault.id, e2ee_item_id
            ),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{e2ee_rev_body}");
    let e2ee_rev: RevealItemResponseDto = serde_json::from_str(&e2ee_rev_body).unwrap();
    let RevealItemResponseDto::ClientE2eeDouble {
        inner_ciphertext, ..
    } = e2ee_rev
    else {
        panic!("expected ClientE2eeDouble reveal");
    };
    let (_hdr, opened_inner) = VgEnvelope::open(
        KeyMaterial::Symmetric(&client_dek),
        KeyKind::SymmetricKey,
        &OpenLimits::standard(),
        &inner_aad,
        &inner_ciphertext.0,
    )
    .unwrap();
    let Payload::Secret(SecretBody::Opaque(s)) =
        PayloadCodec::decode_for_item_kind(opened_inner.expose(), VaultItemKind::Secret).unwrap()
    else {
        panic!("expected opaque secret");
    };
    assert_eq!(s.expose(), b"e2ee-inner-secret");
    assert_ne!(B64.encode(b"e2ee-inner-secret"), "");
}

async fn me_tenant_id(client: &mut TestClient) -> Id {
    let (_, body) = client.req(Method::GET, "/api/v1/me", "").await;
    let me: MeResponseDto = serde_json::from_str(&body).unwrap();
    me.tenant_id
}
