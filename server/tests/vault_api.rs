//! Comprehensive integration tests for the `vaelguard-server` `/api/v1/**` Vault HTTP API.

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
use vaelguard_core::api::{
    Base64Bytes, CertMetaInputDto, CertificatePayloadDto, CreateApiKeyResponseDto,
    CreateGrantRequestDto, CreateSecretLinkRequestDto, CreateSecretRequestDto,
    CreateVaultRequestDto, CustomFieldDto, CustomFieldKindDto, DbModeDto, FolderDto, KeyFormatDto,
    KeyMetaInputDto, KeyPayloadDto, ListAuditResponseDto, ListChangesResponseDto,
    ListItemsResponseDto, ListMembersResponseDto, ListRolesResponseDto,
    ListSecretVersionsResponseDto, ListVaultsResponseDto, LoginPayloadDto, MeResponseDto,
    NotePayloadDto, ParentIdPatch, RevealSecretResponseDto, SecretDetailDto, SecretFieldDto,
    SecretLinkDto, SecretPayloadDto, SecretSummaryDto, SecretVersionMetaDto, SshKeyAlgDto,
    SshPrivateKeyDto, SyncSeqResponseDto, SystemStatusDto, UpdateFolderCascadeItemDto,
    UpdateFolderRequestDto, UpdateSecretRequestDto, VaultDto, VaultPayloadDto, WireKeyBytes,
    WireSecretBytes, WireSecretText,
};
use vaelguard_core::{
    ActorKind, CertEncoding, CreateSecretRequest, EncryptionMode, FolderLabelBody, GrantEffect,
    GrantPrincipalKind, GrantScopeKind, Id, KeyBytes, KeyKind as CoreKeyKind, KeyStatus, KeyUsage,
    KeyVisibility, LoginMatchKind, Payload, PayloadCodec, PrincipalKind, SecretBody, SecretBytes,
    SecretLinkKind, SecretMetadataBody, SecretText, SlotLayer, Timestamp, VaultCapability,
    VaultKeySlot, VaultPath, VaultSecret, VaultSecretKind, VaultSecretVersion, VaultStore as _,
    WrappedDekBody, floor_micros,
};
use vaelguard_seal::{
    ContextAad, HeaderExt, KeyKind, KeyMaterial, OpenLimits, SealConfig, VgEnvelope, generate_key,
};
use vaelguard_server::{KEY_LEN, Settings, app_with};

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
    let dir = canonical_tempdir().expect("tempdir");
    let db = dir.path().join("vaelguard.sqlite");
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

    // Non-session Cookie + API key on POST is rejected as mixed auth => 400!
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
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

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
async fn lock_unlock_db_modes_and_wrong_key_rejection() {
    let dir = canonical_tempdir().expect("tempdir");

    // 1. Shared single-DB mode (vault_database = None) booting locked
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

    // Health reports vault: true, locked: true
    let (st, health_body) = client.req(Method::GET, "/health", "").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(health_body, r#"{"status":"ok","vault":true,"locked":true}"#);

    let (st, status_body) = client.req(Method::GET, "/api/v1/system/status", "").await;
    assert_eq!(st, StatusCode::OK);
    let status: SystemStatusDto = serde_json::from_str(&status_body).unwrap();
    assert!(status.locked);
    assert_eq!(status.db_mode, DbModeDto::Shared);

    // Vault routes return 503 while locked
    let (st, locked_body) = client.req(Method::GET, "/api/v1/vaults", "").await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert!(locked_body.contains("vault_locked"), "{locked_body}");

    // Unlock with passphrase
    let (st, unlock_body) = client
        .req(
            Method::POST,
            "/api/v1/system/unlock",
            &json!({ "passphrase": "server-unlock-passphrase-v1" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{unlock_body}");
    let status2: SystemStatusDto = serde_json::from_str(&unlock_body).unwrap();
    assert!(!status2.locked);

    // Create a ServerSealed vault so a ServerKek slot exists
    let (st, vault_body) = client
        .req(
            Method::POST,
            "/api/v1/vaults",
            &serde_json::to_string(&CreateVaultRequestDto {
                id: None,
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

    // Lock again -> 503
    let (st, _) = client.req(Method::POST, "/api/v1/system/lock", "").await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = client.req(Method::GET, "/api/v1/vaults", "").await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);

    // Wrong passphrase -> 403 Forbidden immediately!
    let (st, _) = client
        .req(
            Method::POST,
            "/api/v1/system/unlock",
            &json!({ "passphrase": "wrong-passphrase" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Correct passphrase re-derives exact KEK -> 200 OK
    let (st, _) = client
        .req(
            Method::POST,
            "/api/v1/system/unlock",
            &json!({ "passphrase": "server-unlock-passphrase-v1" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, vaults_body) = client.req(Method::GET, "/api/v1/vaults", "").await;
    assert_eq!(st, StatusCode::OK);
    let listed: ListVaultsResponseDto = serde_json::from_str(&vaults_body).unwrap();
    assert_eq!(listed.vaults.len(), 1);

    // Non-admin user and non-admin-scoped API key can read /system/status (even when locked)
    // but are rejected with 403 BEFORE body extraction on /system/unlock and /system/lock.
    let (st, su_body) = client
        .req(
            Method::POST,
            "/sign-up",
            &json!({ "email": "member@example.test", "password": "member-pass-1234" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let member_id = Id::parse_str(
        serde_json::from_str::<Json>(&su_body).unwrap()["user"]["id"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let (st, _) = client
        .req(
            Method::POST,
            "/memberships",
            &json!({ "user_id": member_id.to_string(), "status": "active" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = client
        .req(
            Method::POST,
            &format!("/api/v1/members/{member_id}/roles"),
            &json!({ "role": "member" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let mut member = TestClient::new(shared_router.clone());
    member
        .sign_in("member@example.test", "member-pass-1234")
        .await;

    let (st, key_body) = client
        .req(
            Method::POST,
            "/api/v1/api-keys",
            &json!({ "name": "read-only", "scopes": ["vault:read"] }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{key_body}");
    let read_key: CreateApiKeyResponseDto = serde_json::from_str(&key_body).unwrap();
    let mut api_reader = TestClient::with_api_key(
        shared_router.clone(),
        read_key.key.as_secret().as_str().to_owned(),
    );

    for caller_client in [&mut member, &mut api_reader] {
        let (st, _) = caller_client
            .req(Method::GET, "/api/v1/system/status", "")
            .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = caller_client
            .req(Method::POST, "/api/v1/system/unlock", "{not-json")
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _) = caller_client
            .req(Method::POST, "/api/v1/system/lock", "")
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    // Also verify non-admin still sees GET /api/v1/system/status = 200 OK when locked.
    let (st, _) = client.req(Method::POST, "/api/v1/system/lock", "").await;
    assert_eq!(st, StatusCode::OK);
    let (st, locked_status_body) = member.req(Method::GET, "/api/v1/system/status", "").await;
    assert_eq!(st, StatusCode::OK);
    let locked_status: SystemStatusDto = serde_json::from_str(&locked_status_body).unwrap();
    assert!(locked_status.locked);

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
        .req(Method::GET, "/api/v1/system/status", "")
        .await;
    assert_eq!(st, StatusCode::OK);
    let sep_status: SystemStatusDto = serde_json::from_str(&sep_status_body).unwrap();
    assert!(!sep_status.locked);
    assert_eq!(sep_status.db_mode, DbModeDto::Separate);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn all_five_item_kinds_links_grants_deny_overrides_allow_and_client_e2ee_double() {
    let dir = canonical_tempdir().expect("tempdir");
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
                id: None,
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
            &format!("/api/v1/vaults/{}/secrets", vault.id),
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Secret,
                path: "db/primary".to_owned(),
                folder_id: None,
                title: Some("Primary DB".to_owned()),
                tags: vec!["prod".to_owned()],
                summary: Some("PG credentials".to_owned()),
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::KvFields {
                    fields: vec![SecretFieldDto {
                        name: "password".to_owned(),
                        value: WireSecretBytes::new(SecretBytes::from_slice(b"super-secret-pg-pw")),
                    }],
                    urls: vec![],
                    notes: WireSecretText::default(),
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
    assert_eq!(st, StatusCode::CREATED, "{s_body}");
    let secret_item: SecretSummaryDto = serde_json::from_str(&s_body).unwrap();

    // Update secret to v2
    let (st, s_upd) = owner
        .req(
            Method::PUT,
            &format!("/api/v1/vaults/{}/secrets/{}", vault.id, secret_item.id),
            &serde_json::to_string(&UpdateSecretRequestDto {
                expected_row_version: secret_item.row_version,
                version_id: None,
                path: "db/primary".to_owned(),
                folder_id: None,
                title: Some("Primary DB v2".to_owned()),
                tags: vec!["prod".to_owned()],
                summary: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::KvFields {
                    fields: vec![SecretFieldDto {
                        name: "password".to_owned(),
                        value: WireSecretBytes::new(SecretBytes::from_slice(b"super-secret-pg-v2")),
                    }],
                    urls: vec![],
                    notes: WireSecretText::default(),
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
    assert_eq!(st, StatusCode::OK, "{s_upd}");
    let (st, ver_body) = owner
        .req(
            Method::GET,
            &format!(
                "/api/v1/vaults/{}/secrets/{}/versions",
                vault.id, secret_item.id
            ),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let versions: ListSecretVersionsResponseDto = serde_json::from_str(&ver_body).unwrap();
    assert_eq!(versions.versions.len(), 2);

    // Login
    let (st, l_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/logins", vault.id),
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Login,
                path: "github/ci".to_owned(),
                folder_id: None,
                title: Some("GitHub CI".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Login(LoginPayloadDto {
                    username: WireSecretText::from_str_slice("ci-bot"),
                    password: WireSecretText::from_str_slice("ghp_secret_pw"),
                    totp: None,
                    hotp: None,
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
            &format!("/api/v1/vaults/{}/notes", vault.id),
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Note,
                path: "runbooks/failover".to_owned(),
                folder_id: None,
                title: Some("Failover".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Note(NotePayloadDto {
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
            &format!("/api/v1/vaults/{}/keys", vault.id),
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Key,
                path: "ssh/deploy".to_owned(),
                folder_id: None,
                title: Some("Deploy SSH".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Key(KeyPayloadDto {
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
    let key_item: SecretSummaryDto = serde_json::from_str(&k_body).unwrap();

    // Certificate
    let der = build_minimal_x509_der();
    let (st, c_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/certs", vault.id),
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Certificate,
                path: "tls/api".to_owned(),
                folder_id: None,
                title: Some("API Cert".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Certificate(CertificatePayloadDto {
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
    let cert_item: SecretSummaryDto = serde_json::from_str(&c_body).unwrap();

    // Link cert -> key (`cert_key`)
    let (st, link_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/links", vault.id),
            &serde_json::to_string(&CreateSecretLinkRequestDto {
                link_kind: SecretLinkKind::CertKey,
                source_id: cert_item.id,
                source_kind: VaultSecretKind::Certificate,
                target_id: key_item.id,
                target_kind: VaultSecretKind::Key,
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

    // GET secret detail has key_meta and links
    let (st, detail_body) = owner
        .req(
            Method::GET,
            &format!("/api/v1/vaults/{}/keys/{}", vault.id, key_item.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let key_detail: SecretDetailDto = serde_json::from_str(&detail_body).unwrap();
    assert!(key_detail.key_meta.is_some());
    assert_eq!(key_detail.links.len(), 1);

    // Reveal secret v2
    let (st, rev_body) = owner
        .req(
            Method::POST,
            &format!(
                "/api/v1/vaults/{}/secrets/{}/reveal",
                vault.id, secret_item.id
            ),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{rev_body}");
    let rev: RevealSecretResponseDto = serde_json::from_str(&rev_body).unwrap();
    match rev {
        RevealSecretResponseDto::ServerSealed { payload, .. } => match payload {
            VaultPayloadDto::Secret(SecretPayloadDto::KvFields { fields, .. }) => {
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
            &format!("/api/v1/vaults/{}/keys/{}/revoke", vault.id, key_item.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/keys/{}/reveal", vault.id, key_item.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::GONE);
    let (st, _) = owner
        .req(
            Method::GET,
            &format!("/api/v1/vaults/{}/keys/{}", vault.id, key_item.id),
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
                "/api/v1/vaults/{}/secrets/{}/reveal",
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
                secret_id: None,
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
                "/api/v1/vaults/{}/secrets/{}/reveal",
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
                secret_id: Some(secret_item.id),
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
                "/api/v1/vaults/{}/secrets/{}/reveal",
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
        [] as [vaelguard_core::api::ChangeLogEntryDto; 0]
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
            .any(|a| a.outcome == vaelguard_core::AuditOutcome::Denied)
    );

    // Client E2EE Double vault roundtrip: server wraps outer envelope and unwraps outer on reveal
    let client_dek_id = Id::now_v7();
    let client_dek = KeyBytes::new([0x77u8; 32]);
    let client_recovery_pw = SecretBytes::from_slice(b"client-recovery-passphrase-1");
    let slot_id = Id::now_v7();
    let e2ee_vault_id = Id::now_v7();
    let tenant_id = me_tenant_id(&mut owner).await;
    let wrapped_client_dek = PayloadCodec::encode(&Payload::WrappedDek(WrappedDekBody {
        dek: KeyBytes::new(*client_dek.expose()),
    }))
    .unwrap();
    let slot_aad = ContextAad::key_slot(
        tenant_id,
        e2ee_vault_id,
        SlotLayer::VaultDek,
        slot_id,
        client_dek_id,
        1,
        PrincipalKind::Recovery,
        member_id,
        None,
    )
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
        &slot_aad,
        wrapped_client_dek.expose(),
    )
    .unwrap();
    let (st, e2ee_v_body) = owner
        .req(
            Method::POST,
            "/api/v1/vaults",
            &serde_json::to_string(&CreateVaultRequestDto {
                id: Some(e2ee_vault_id),
                slug: "e2ee".to_owned(),
                name: "Zero Knowledge".to_owned(),
                description: None,
                vault_kind: None,
                owner_kind: None,
                encryption_mode: Some(EncryptionMode::ClientE2eeDouble),
                dek_id: Some(client_dek_id),
                initial_slots: vec![vaelguard_core::api::InitialKeySlotInputDto {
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
    assert_eq!(e2ee_vault.id, e2ee_vault_id);

    // Verify the stored ClientE2eeDouble slot actually unwraps with VgEnvelope::open using the persisted vault ID
    {
        use vaelguard_core::{StoreKind, VaultStore as _};
        let store = vaelguard_store::sqlite::open_with_options(
            &db,
            vaelguard_store::sqlite::OpenOptions {
                store_kind: StoreKind::Server,
                ..vaelguard_store::sqlite::OpenOptions::default()
            },
        )
        .await
        .expect("open vault store");
        let slots = store
            .list_key_slots(tenant_id, e2ee_vault_id)
            .await
            .expect("list slots");
        let recovery_slot = slots
            .iter()
            .find(|s| s.id == slot_id)
            .expect("stored ClientE2eeDouble slot");
        let (_hdr, unwrapped) = VgEnvelope::open(
            KeyMaterial::Passphrase(&client_recovery_pw),
            KeyKind::Passphrase,
            &OpenLimits::standard(),
            &slot_aad,
            &recovery_slot.wrapped_dek,
        )
        .expect("stored ClientE2eeDouble slot must unwrap with VgEnvelope::open");
        let Payload::WrappedDek(dek_body) = PayloadCodec::decode(unwrapped.expose()).unwrap()
        else {
            panic!("expected WrappedDek payload");
        };
        assert_eq!(dek_body.dek.expose(), client_dek.expose());
    }

    let e2ee_item_id = Id::now_v7();
    let e2ee_ver_id = Id::now_v7();
    let inner_pt = PayloadCodec::encode(&Payload::Secret(SecretBody::Opaque(
        SecretBytes::from_slice(b"e2ee-inner-secret"),
    )))
    .unwrap();
    let inner_aad = ContextAad::secret_version(
        e2ee_vault.tenant_id,
        e2ee_vault.id,
        VaultSecretKind::Secret,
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
    let inner_meta_pt = PayloadCodec::encode(&Payload::SecretMetadata(SecretMetadataBody {
        path: VaultPath::parse("e2ee/token").unwrap(),
        folder_id: None,
        title: SecretText::new("E2EE Token"),
        tags: vec![],
        summary: SecretText::new(""),
    }))
    .unwrap();
    let inner_meta_aad = ContextAad::secret_metadata(
        e2ee_vault.tenant_id,
        e2ee_vault.id,
        None,
        VaultSecretKind::Secret,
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
            &format!("/api/v1/vaults/{}/secrets", e2ee_vault.id),
            &serde_json::to_string(&CreateSecretRequestDto {
                id: Some(e2ee_item_id),
                version_id: Some(e2ee_ver_id),
                secret_kind: VaultSecretKind::Secret,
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
                "/api/v1/vaults/{}/secrets/{}/reveal",
                e2ee_vault.id, e2ee_item_id
            ),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{e2ee_rev_body}");
    let e2ee_rev: RevealSecretResponseDto = serde_json::from_str(&e2ee_rev_body).unwrap();
    let RevealSecretResponseDto::ClientE2eeDouble {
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
        PayloadCodec::decode_for_secret_kind(opened_inner.expose(), VaultSecretKind::Secret)
            .unwrap()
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

#[tokio::test]
async fn api_key_scopes_dual_channel_origin_and_query_hardening() {
    let dir = canonical_tempdir().expect("tempdir");
    let db = dir.path().join("scopes-auth.sqlite");
    let router = app_with(
        Settings::new(&db)
            .with_key(random_key())
            .with_initial_vault_kek(KeyBytes::new([0x33u8; 32]))
            .with_admin("owner@example.test", "owner-passphrase-1")
            .with_allowed_origins(vec![
                "http://127.0.0.1".to_owned(),
                "http://127.0.0.1:8787".to_owned(),
            ]),
    )
    .await
    .expect("app starts");

    let mut owner = TestClient::new(router.clone());
    owner
        .sign_in("owner@example.test", "owner-passphrase-1")
        .await;

    // 1. Unknown scope rejected with 400
    let (st, bad_scope_body) = owner
        .req(
            Method::POST,
            "/api/v1/api-keys",
            &json!({ "name": "bad-scope", "scopes": ["vault:bogus"] }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{bad_scope_body}");

    // 2. Portless allowed origin ("http://127.0.0.1") must NOT match an explicit port (:9999)
    let bad_port_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/vaults")
        .header(header::HOST, "127.0.0.1:8787")
        .header(header::ORIGIN, "http://127.0.0.1:9999")
        .header(
            header::COOKIE,
            format!(
                "neotales.session={}; neotales.csrf={}",
                owner.session.as_deref().unwrap(),
                owner.csrf.as_deref().unwrap()
            ),
        )
        .header("x-csrf-token", owner.csrf.as_deref().unwrap())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let resp = router.clone().oneshot(bad_port_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Create baseline vault & item via API key with "*"
    let (st, wildcard_key_body) = owner
        .req(
            Method::POST,
            "/api/v1/api-keys",
            &json!({ "name": "wildcard", "scopes": ["*"] }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{wildcard_key_body}");
    let wildcard_key: CreateApiKeyResponseDto = serde_json::from_str(&wildcard_key_body).unwrap();
    let (st, manager_key_body) = owner
        .req(
            Method::POST,
            "/api/v1/api-keys",
            &json!({ "name": "manager", "scopes": ["keys:manage"] }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{manager_key_body}");
    let manager_key: CreateApiKeyResponseDto = serde_json::from_str(&manager_key_body).unwrap();
    let mut manager_client = TestClient::with_api_key(
        router.clone(),
        manager_key.key.as_secret().as_str().to_owned(),
    );
    for scope in ["*", "vault:admin"] {
        let (st, body) = manager_client
            .req(
                Method::POST,
                "/api/v1/api-keys",
                &json!({ "name": "escalation", "scopes": [scope] }).to_string(),
            )
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    }
    let mut wildcard_client = TestClient::with_api_key(
        router.clone(),
        wildcard_key.key.as_secret().as_str().to_owned(),
    );

    let (st, vault_body) = wildcard_client
        .req(
            Method::POST,
            "/api/v1/vaults",
            &serde_json::to_string(&CreateVaultRequestDto {
                id: None,
                slug: "scoped".to_owned(),
                name: "Scoped".to_owned(),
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
    let vault: VaultDto = serde_json::from_str(&vault_body).unwrap();

    let (st, item_body) = wildcard_client
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/secrets", vault.id),
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Secret,
                path: "db/pass".to_owned(),
                folder_id: None,
                title: Some("DB Pass".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
                    value: WireSecretBytes::new(SecretBytes::from_slice(b"s3cr3t")),
                    urls: vec![],
                    notes: WireSecretText::default(),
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
    assert_eq!(st, StatusCode::CREATED, "{item_body}");
    let item: SecretSummaryDto = serde_json::from_str(&item_body).unwrap();

    // 3. Read-only API key succeeds on GET reads and gets 403 on write/reveal/admin/seal/api-keys/audit
    let (st, read_key_body) = wildcard_client
        .req(
            Method::POST,
            "/api/v1/api-keys",
            &json!({ "name": "reader", "scopes": ["vault:read"] }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{read_key_body}");
    let read_key: CreateApiKeyResponseDto = serde_json::from_str(&read_key_body).unwrap();
    let mut read_client =
        TestClient::with_api_key(router.clone(), read_key.key.as_secret().as_str().to_owned());

    for get_uri in [
        "/api/v1/me".to_owned(),
        "/api/v1/system/status".to_owned(),
        "/api/v1/vaults".to_owned(),
        format!("/api/v1/vaults/{}/folders", vault.id),
        format!("/api/v1/vaults/{}/items", vault.id),
        format!("/api/v1/vaults/{}/links", vault.id),
        format!("/api/v1/vaults/{}/changes", vault.id),
    ] {
        let (st, body) = read_client.req(Method::GET, &get_uri, "").await;
        assert_eq!(st, StatusCode::OK, "{get_uri}: {body}");
    }
    for (method, uri, body) in [
        (Method::POST, "/api/v1/vaults".to_owned(), "{}".to_owned()),
        (
            Method::POST,
            format!("/api/v1/vaults/{}/secrets/{}/reveal", vault.id, item.id),
            String::new(),
        ),
        (
            Method::POST,
            "/api/v1/system/lock".to_owned(),
            String::new(),
        ),
        (Method::GET, "/api/v1/api-keys".to_owned(), String::new()),
        (Method::GET, "/api/v1/audit".to_owned(), String::new()),
        (Method::GET, "/api/v1/roles".to_owned(), String::new()),
        (Method::GET, "/api/v1/members".to_owned(), String::new()),
        (
            Method::GET,
            format!("/api/v1/vaults/{}/grants", vault.id),
            String::new(),
        ),
    ] {
        let (st, resp_body) = read_client.req(method, &uri, &body).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{uri}: {resp_body}");
    }

    // 4. Write-only API key writes/updates, fails reveal/delete; reveal key reveals, fails write
    let (st, write_key_body) = wildcard_client
        .req(
            Method::POST,
            "/api/v1/api-keys",
            &json!({ "name": "writer", "scopes": ["vault:write"] }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let write_key: CreateApiKeyResponseDto = serde_json::from_str(&write_key_body).unwrap();
    let mut write_client = TestClient::with_api_key(
        router.clone(),
        write_key.key.as_secret().as_str().to_owned(),
    );
    let (st, _) = write_client
        .req(
            Method::PUT,
            &format!("/api/v1/vaults/{}/secrets/{}", vault.id, item.id),
            &serde_json::to_string(&UpdateSecretRequestDto {
                expected_row_version: 1,
                version_id: None,
                path: "db/pass".to_owned(),
                folder_id: None,
                title: Some("DB Pass Updated".to_owned()),
                tags: vec![],
                summary: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
                    value: WireSecretBytes::new(SecretBytes::from_slice(b"s3cr3t-v2")),
                    urls: vec![],
                    notes: WireSecretText::default(),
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
    assert_eq!(st, StatusCode::OK);
    let (st, _) = write_client
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/secrets/{}/reveal", vault.id, item.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = write_client
        .req(
            Method::DELETE,
            &format!(
                "/api/v1/vaults/{}/secrets/{}?expected_row_version=2",
                vault.id, item.id
            ),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, reveal_key_body) = wildcard_client
        .req(
            Method::POST,
            "/api/v1/api-keys",
            &json!({ "name": "revealer", "scopes": ["vault:reveal"] }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let reveal_key: CreateApiKeyResponseDto = serde_json::from_str(&reveal_key_body).unwrap();
    let mut reveal_client = TestClient::with_api_key(
        router.clone(),
        reveal_key.key.as_secret().as_str().to_owned(),
    );
    let (st, _) = reveal_client
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/secrets/{}/reveal", vault.id, item.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = reveal_client
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/folders", vault.id),
            "{}",
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 5. Case-insensitive Bearer scheme on GET
    let ci_bearer_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/vaults")
        .header(header::HOST, "127.0.0.1:8787")
        .header(
            header::AUTHORIZATION,
            format!("bEaReR {}", read_key.key.as_secret().as_str()),
        )
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        router
            .clone()
            .oneshot(ci_bearer_req)
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 6. Any Cookie + Bearer rejected with 400 even on GET
    let mixed_get_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/vaults")
        .header(header::HOST, "127.0.0.1:8787")
        .header(header::COOKIE, "unrelated=1")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", read_key.key.as_secret().as_str()),
        )
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        router
            .clone()
            .oneshot(mixed_get_req)
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // 7. Duplicate session cookie rejected with 400
    let dup_cookie_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/vaults")
        .header(header::HOST, "127.0.0.1:8787")
        .header(header::COOKIE, "neotales.session=a; neotales.session=b")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        router
            .clone()
            .oneshot(dup_cookie_req)
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // 8. Unknown query key rejected with 400
    let (st, bad_q) = wildcard_client
        .req(
            Method::GET,
            &format!("/api/v1/vaults/{}/items?unknown_param=1", vault.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{bad_q}");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn rbac_owner_guard_filtering_links_root_move_delete_e2ee_and_seal_middleware() {
    let dir = canonical_tempdir().expect("tempdir");
    let db = dir.path().join("rbac-seal-hardening.sqlite");
    let kek = KeyBytes::new([0x55u8; 32]);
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

    // Create admin_user and member_user
    let (_, su_admin) = owner
        .req(
            Method::POST,
            "/sign-up",
            &json!({ "email": "admin2@example.test", "password": "admin2-pass-1" }).to_string(),
        )
        .await;
    let admin2_id = Id::parse_str(
        serde_json::from_str::<Json>(&su_admin).unwrap()["user"]["id"]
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
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/members/{admin2_id}/roles"),
            &json!({ "role": "admin" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let (_, su_mem) = owner
        .req(
            Method::POST,
            "/sign-up",
            &json!({ "email": "member2@example.test", "password": "member2-pass-1" }).to_string(),
        )
        .await;
    let member2_id = Id::parse_str(
        serde_json::from_str::<Json>(&su_mem).unwrap()["user"]["id"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    owner
        .req(
            Method::POST,
            "/memberships",
            &json!({ "user_id": member2_id.to_string(), "status": "active" }).to_string(),
        )
        .await;
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/members/{member2_id}/roles"),
            &json!({ "role": "member" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let mut admin2 = TestClient::new(router.clone());
    admin2.sign_in("admin2@example.test", "admin2-pass-1").await;
    let mut member2 = TestClient::new(router.clone());
    member2
        .sign_in("member2@example.test", "member2-pass-1")
        .await;
    let (_, owner_me) = owner.req(Method::GET, "/api/v1/me", "").await;
    let owner_id = serde_json::from_str::<MeResponseDto>(&owner_me)
        .unwrap()
        .user_id;

    // 1. Admin cannot promote self to owner or demote owner; owner CAN promote/demote and removal is audited
    let (st, _) = admin2
        .req(
            Method::POST,
            &format!("/api/v1/members/{admin2_id}/roles"),
            &json!({ "role": "owner" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = admin2
        .req(
            Method::DELETE,
            &format!("/api/v1/members/{owner_id}/roles/owner"),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/members/{admin2_id}/roles"),
            &json!({ "role": "owner" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = owner
        .req(
            Method::DELETE,
            &format!("/api/v1/members/{admin2_id}/roles/owner"),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, audit_body) = owner.req(Method::GET, "/api/v1/audit", "").await;
    assert_eq!(st, StatusCode::OK, "{audit_body}");
    let audit: ListAuditResponseDto = serde_json::from_str(&audit_body).unwrap();
    assert!(audit.audit.iter().any(|e| e.action == "member_role.remove"));

    // 2. Create vault, folders f1 & f2, items i1 (f1) & i2 (f2), and link i1 -> i2
    let (st, v_body) = owner
        .req(
            Method::POST,
            "/api/v1/vaults",
            &serde_json::to_string(&CreateVaultRequestDto {
                id: None,
                slug: "hardened".to_owned(),
                name: "Hardened".to_owned(),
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
    assert_eq!(st, StatusCode::CREATED);
    let vault: VaultDto = serde_json::from_str(&v_body).unwrap();

    let (st, f1_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/folders", vault.id),
            &json!({ "name": "Visible" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let f1: vaelguard_core::api::FolderDto = serde_json::from_str(&f1_body).unwrap();

    let (st, f2_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/folders", vault.id),
            &json!({ "name": "Hidden" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let f2: vaelguard_core::api::FolderDto = serde_json::from_str(&f2_body).unwrap();

    let make_item = |path: &str, folder_id: Id| CreateSecretRequestDto {
        id: None,
        version_id: None,
        secret_kind: VaultSecretKind::Secret,
        path: path.to_owned(),
        folder_id: Some(folder_id),
        title: Some(path.to_owned()),
        tags: vec![],
        summary: None,
        disabled: false,
        expires_at: None,
        payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
            value: WireSecretBytes::new(SecretBytes::from_slice(b"val")),
            urls: vec![],
            notes: WireSecretText::default(),
            custom_fields: vec![],
        })),
        inner_ciphertext: None,
        inner_metadata_cipher: None,
        dek_id: None,
        dek_epoch: None,
        key_meta: None,
        cert_meta: None,
        login_index: vec![],
    };
    let (st, i1_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/secrets", vault.id),
            &serde_json::to_string(&make_item("vis/a", f1.id)).unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let i1: SecretSummaryDto = serde_json::from_str(&i1_body).unwrap();

    let (st, i2_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/secrets", vault.id),
            &serde_json::to_string(&make_item("hid/b", f2.id)).unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let i2: SecretSummaryDto = serde_json::from_str(&i2_body).unwrap();

    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/links", vault.id),
            &serde_json::to_string(&CreateSecretLinkRequestDto {
                link_kind: SecretLinkKind::RotatesWith,
                source_id: i1.id,
                source_kind: VaultSecretKind::Secret,
                target_id: i2.id,
                target_kind: VaultSecretKind::Secret,
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    // Grant member2 ReadMeta+Write on f1 ONLY (no ReadMeta on vault root/f2), and also test Deny filtering:
    // Give member2 ReadMeta+Write at vault level, Deny(ReadMeta) on f2, and Deny(Write) on i2
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/grants", vault.id),
            &serde_json::to_string(&CreateGrantRequestDto {
                principal_kind: GrantPrincipalKind::User,
                principal_id: member2_id,
                scope_kind: GrantScopeKind::Vault,
                folder_id: None,
                secret_id: None,
                effect: GrantEffect::Allow,
                permissions: vec![VaultCapability::ReadMeta, VaultCapability::Write],
                expires_at: None,
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/grants", vault.id),
            &serde_json::to_string(&CreateGrantRequestDto {
                principal_kind: GrantPrincipalKind::User,
                principal_id: member2_id,
                scope_kind: GrantScopeKind::Folder,
                folder_id: Some(f2.id),
                secret_id: None,
                effect: GrantEffect::Deny,
                permissions: vec![VaultCapability::ReadMeta],
                expires_at: None,
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    // list_folders, list_items, list_links filter out f2, i2, and i1->i2 link for member2
    let (st, mf_body) = member2
        .req(
            Method::GET,
            &format!("/api/v1/vaults/{}/folders", vault.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let mf: vaelguard_core::api::ListFoldersResponseDto = serde_json::from_str(&mf_body).unwrap();
    assert_eq!(mf.folders.len(), 1);
    assert_eq!(mf.folders[0].id, f1.id);

    let (st, mi_body) = member2
        .req(
            Method::GET,
            &format!("/api/v1/vaults/{}/items", vault.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let mi: ListItemsResponseDto = serde_json::from_str(&mi_body).unwrap();
    assert_eq!(mi.items.len(), 1);
    assert_eq!(mi.items[0].id, i1.id);

    let (st, ml_body) = member2
        .req(
            Method::GET,
            &format!("/api/v1/vaults/{}/links", vault.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let ml: vaelguard_core::api::ListLinksResponseDto = serde_json::from_str(&ml_body).unwrap();
    assert_eq!(ml.links, Vec::new());

    // create_link & delete_link check Write on BOTH source and target (explicit Deny(Write) on i2)
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/grants", vault.id),
            &serde_json::to_string(&CreateGrantRequestDto {
                principal_kind: GrantPrincipalKind::User,
                principal_id: member2_id,
                scope_kind: GrantScopeKind::Item,
                folder_id: None,
                secret_id: Some(i2.id),
                effect: GrantEffect::Deny,
                permissions: vec![VaultCapability::Write],
                expires_at: None,
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = member2
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/links", vault.id),
            &serde_json::to_string(&CreateSecretLinkRequestDto {
                link_kind: SecretLinkKind::RotatesWith,
                source_id: i1.id,
                source_kind: VaultSecretKind::Secret,
                target_id: i2.id,
                target_kind: VaultSecretKind::Secret,
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = member2
        .req(
            Method::DELETE,
            &format!(
                "/api/v1/vaults/{}/links/rotates_with:{}:{}",
                vault.id, i1.id, i2.id
            ),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Move item to root (folder_id: None) requires Write on vault root too; give member2 Deny(Write) on Vault
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/grants", vault.id),
            &serde_json::to_string(&CreateGrantRequestDto {
                principal_kind: GrantPrincipalKind::User,
                principal_id: member2_id,
                scope_kind: GrantScopeKind::Vault,
                folder_id: None,
                secret_id: None,
                effect: GrantEffect::Deny,
                permissions: vec![VaultCapability::Write],
                expires_at: None,
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    // Allow Write specifically on f1 so only root write is denied
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/grants", vault.id),
            &serde_json::to_string(&CreateGrantRequestDto {
                principal_kind: GrantPrincipalKind::User,
                principal_id: member2_id,
                scope_kind: GrantScopeKind::Folder,
                folder_id: Some(f1.id),
                secret_id: None,
                effect: GrantEffect::Allow,
                permissions: vec![VaultCapability::Write],
                expires_at: None,
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = member2
        .req(
            Method::PUT,
            &format!("/api/v1/vaults/{}/secrets/{}", vault.id, i1.id),
            &serde_json::to_string(&UpdateSecretRequestDto {
                expected_row_version: 1,
                version_id: None,
                path: "vis/a".to_owned(),
                folder_id: None,
                title: None,
                tags: vec![],
                summary: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
                    value: WireSecretBytes::new(SecretBytes::from_slice(b"s3cr3t-v2")),
                    urls: vec![],
                    notes: WireSecretText::default(),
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
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. delete_grant forbids non-owner admin deleting own active Deny grant
    let (st, self_deny_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/grants", vault.id),
            &serde_json::to_string(&CreateGrantRequestDto {
                principal_kind: GrantPrincipalKind::User,
                principal_id: admin2_id,
                scope_kind: GrantScopeKind::Vault,
                folder_id: None,
                secret_id: None,
                effect: GrantEffect::Deny,
                permissions: vec![VaultCapability::ReadSecret],
                expires_at: None,
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let self_deny: vaelguard_core::api::GrantDto = serde_json::from_str(&self_deny_body).unwrap();
    let (st, _) = admin2
        .req(
            Method::DELETE,
            &format!("/api/v1/vaults/{}/grants/{}", vault.id, self_deny.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 4. u64::MAX row version returns 409 cleanly without overflow panic
    let (st, _) = owner
        .req(
            Method::PUT,
            &format!("/api/v1/vaults/{}/secrets/{}", vault.id, i1.id),
            &serde_json::to_string(&UpdateSecretRequestDto {
                expected_row_version: u64::MAX,
                version_id: None,
                path: "vis/a".to_owned(),
                folder_id: Some(f1.id),
                title: Some("Overflow".to_owned()),
                tags: vec![],
                summary: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
                    value: WireSecretBytes::new(SecretBytes::from_slice(b"s3cr3t-v2")),
                    urls: vec![],
                    notes: WireSecretText::default(),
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
    assert_eq!(st, StatusCode::CONFLICT);

    // 5. DELETE with ?expected_row_version and If-Match, and reveal on soft-deleted secret -> 404
    let (st, _) = owner
        .req(
            Method::DELETE,
            &format!(
                "/api/v1/vaults/{}/secrets/{}?expected_row_version=1",
                vault.id, i1.id
            ),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/secrets/{}/reveal", vault.id, i1.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let if_match_req = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/api/v1/vaults/{}/folders/{}", vault.id, f1.id))
        .header(header::HOST, "127.0.0.1:8787")
        .header(header::ORIGIN, "http://127.0.0.1:8787")
        .header(
            header::COOKIE,
            format!(
                "neotales.session={}; neotales.csrf={}",
                owner.session.as_deref().unwrap(),
                owner.csrf.as_deref().unwrap()
            ),
        )
        .header("x-csrf-token", owner.csrf.as_deref().unwrap())
        .header(header::IF_MATCH, "\"1\"")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        router.clone().oneshot(if_match_req).await.unwrap().status(),
        StatusCode::OK
    );

    // 6. ClientE2eeDouble rejects plaintext tags/summary/name/icon/notes
    let e2ee_vault_id = Id::now_v7();
    let e2ee_dek_id = Id::now_v7();
    let e2ee_slot_id = Id::now_v7();
    let e2ee_pw = SecretBytes::from_slice(b"e2ee-pass-99");
    let e2ee_dek = KeyBytes::new([0x88u8; 32]);
    let wrapped_e2ee_dek = PayloadCodec::encode(&Payload::WrappedDek(WrappedDekBody {
        dek: KeyBytes::new(*e2ee_dek.expose()),
    }))
    .unwrap();
    let e2ee_slot_blob = VgEnvelope::seal(
        &SealConfig::passphrase_default(),
        KeyMaterial::Passphrase(&e2ee_pw),
        &HeaderExt {
            dek_id: Some(e2ee_dek_id),
            dek_epoch: Some(1),
            slot_id: Some(e2ee_slot_id),
            ..HeaderExt::default()
        },
        &ContextAad::key_slot(
            me_tenant_id(&mut owner).await,
            e2ee_vault_id,
            SlotLayer::VaultDek,
            e2ee_slot_id,
            e2ee_dek_id,
            1,
            PrincipalKind::Recovery,
            owner_id,
            None,
        )
        .unwrap(),
        wrapped_e2ee_dek.expose(),
    )
    .unwrap();
    let (st, _) = owner
        .req(
            Method::POST,
            "/api/v1/vaults",
            &serde_json::to_string(&CreateVaultRequestDto {
                id: Some(e2ee_vault_id),
                slug: "e2ee-pt-check".to_owned(),
                name: "E2EE".to_owned(),
                description: None,
                vault_kind: None,
                owner_kind: None,
                encryption_mode: Some(EncryptionMode::ClientE2eeDouble),
                dek_id: Some(e2ee_dek_id),
                initial_slots: vec![vaelguard_core::api::InitialKeySlotInputDto {
                    id: Some(e2ee_slot_id),
                    principal_kind: PrincipalKind::Recovery,
                    principal_id: owner_id,
                    recipient_key_id: None,
                    wrapped_dek: Base64Bytes(e2ee_slot_blob),
                }],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, pt_err) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{e2ee_vault_id}/secrets"),
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Secret,
                path: "e2ee/pt".to_owned(),
                folder_id: None,
                title: None,
                tags: vec!["plaintext-leak".to_owned()],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: None,
                inner_ciphertext: Some(Base64Bytes(vec![1u8; 64])),
                inner_metadata_cipher: Some(Base64Bytes(vec![2u8; 64])),
                dek_id: Some(e2ee_dek_id),
                dek_epoch: Some(1),
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{pt_err}");
    assert!(pt_err.contains("plaintext_forbidden_in_client_e2ee_double"));

    // 7. Lock + pre-extraction 503 on malformed JSON + audit 503 + bad kek_id rejected
    let (st, _) = owner.req(Method::POST, "/api/v1/system/lock", "").await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = owner
        .req(Method::POST, "/api/v1/vaults", "{not-valid-json")
        .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    let (st, _) = owner.req(Method::GET, "/api/v1/audit", "").await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    let (st, _) = owner
        .req(
            Method::POST,
            "/api/v1/system/unlock",
            &json!({ "kek_hex": "0".repeat(64), "kek_id": "bad/kek!" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn typed_resource_routes_all_kinds_versions_and_authz_enforcement() {
    let dir = canonical_tempdir().expect("tempdir");
    let db = dir.path().join("typed-routes.sqlite");
    let kek_hex = random_kek_hex();
    let router = app_with(
        Settings::new(&db)
            .with_key(random_key())
            .with_admin("owner@example.test", "owner-typed-pass-1"),
    )
    .await
    .expect("app starts");

    let mut owner = TestClient::new(router.clone());
    owner
        .sign_in("owner@example.test", "owner-typed-pass-1")
        .await;
    let (st, _) = owner
        .req(
            Method::POST,
            "/api/v1/system/unlock",
            &json!({ "kek_hex": kek_hex }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // Create a member user for grant/deny tests.
    let (st, su_body) = owner
        .req(
            Method::POST,
            "/sign-up",
            &json!({ "email": "reader@example.test", "password": "reader-typed-pass-1" })
                .to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{su_body}");
    let reader_id = Id::parse_str(
        serde_json::from_str::<Json>(&su_body).unwrap()["user"]["id"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let (st, _) = owner
        .req(
            Method::POST,
            "/memberships",
            &json!({ "user_id": reader_id.to_string(), "status": "active" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/members/{reader_id}/roles"),
            &json!({ "role": "member" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let mut reader = TestClient::new(router.clone());
    reader
        .sign_in("reader@example.test", "reader-typed-pass-1")
        .await;

    // Create vault `app-prod`.
    let (st, v_body) = owner
        .req(
            Method::POST,
            "/api/v1/vaults",
            &serde_json::to_string(&CreateVaultRequestDto {
                id: None,
                slug: "app-prod".to_owned(),
                name: "App Prod".to_owned(),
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
    assert_eq!(st, StatusCode::CREATED, "{v_body}");
    let vault: VaultDto = serde_json::from_str(&v_body).unwrap();

    // POST /secrets with omitted secret_kind works and forces Secret; mismatched secret_kind fails 400.
    let (st, bad_kind) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/app-prod/secrets",
            &json!({
                "secret_kind": "key",
                "path": "wrong-kind",
                "payload": { "kind": "secret", "mode": "opaque", "value": B64.encode(b"x") }
            })
            .to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{bad_kind}");

    let (st, sec_body) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/app-prod/secrets",
            &json!({
                "path": "db-postgres",
                "title": "Postgres",
                "payload": {
                    "kind": "secret",
                    "mode": "kv_fields",
                    "fields": [{ "name": "password", "value": B64.encode(b"v1-pg-pass") }]
                }
            })
            .to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{sec_body}");
    let secret_v1: SecretSummaryDto = serde_json::from_str(&sec_body).unwrap();
    assert_eq!(secret_v1.secret_kind, VaultSecretKind::Secret);

    // Also create a nested-path secret to verify percent-encoded `%2F` segment resolution.
    let (st, nested_body) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/app-prod/secrets",
            &json!({
                "path": "db/postgres",
                "payload": {
                    "kind": "secret",
                    "mode": "opaque",
                    "value": B64.encode(b"nested-pg-secret")
                }
            })
            .to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{nested_body}");
    let (st, nested_rev_body) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/app-prod/secrets/db%2Fpostgres/reveal",
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{nested_rev_body}");
    let nested_rev: RevealSecretResponseDto = serde_json::from_str(&nested_rev_body).unwrap();
    match nested_rev {
        RevealSecretResponseDto::ServerSealed {
            payload: VaultPayloadDto::Secret(SecretPayloadDto::Opaque { value, .. }),
            ..
        } => assert_eq!(value.as_secret().expose(), b"nested-pg-secret"),
        other => panic!("unexpected reveal: {other:?}"),
    }

    // Update `db-postgres` to v2 via PUT /secrets/db-postgres.
    let (st, upd_body) = owner
        .req(
            Method::PUT,
            "/api/v1/vaults/app-prod/secrets/db-postgres",
            &serde_json::to_string(&UpdateSecretRequestDto {
                expected_row_version: secret_v1.row_version,
                version_id: None,
                path: "db-postgres".to_owned(),
                folder_id: None,
                title: Some("Postgres v2".to_owned()),
                tags: vec![],
                summary: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::KvFields {
                    fields: vec![SecretFieldDto {
                        name: "password".to_owned(),
                        value: WireSecretBytes::new(SecretBytes::from_slice(b"v2-pg-pass")),
                    }],
                    urls: vec![],
                    notes: WireSecretText::default(),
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
    assert_eq!(st, StatusCode::OK, "{upd_body}");
    let secret_v2: SecretSummaryDto = serde_json::from_str(&upd_body).unwrap();
    assert_eq!(secret_v2.current_version_num, 2);

    // GET by slug+name AND by vault_id+secret_id
    let (st, detail_slug) = owner
        .req(
            Method::GET,
            "/api/v1/vaults/app-prod/secrets/db-postgres",
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{detail_slug}");
    let d1: SecretDetailDto = serde_json::from_str(&detail_slug).unwrap();
    assert_eq!(d1.secret.id, secret_v1.id);

    let (st, detail_id) = owner
        .req(
            Method::GET,
            &format!("/api/v1/vaults/{}/secrets/{}", vault.id, secret_v1.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{detail_id}");
    let d2: SecretDetailDto = serde_json::from_str(&detail_id).unwrap();
    assert_eq!(d2.secret.id, secret_v1.id);

    // GET .../versions + GET .../{version} (`1`, `latest`, version_id UUID) + invalid_version 400
    let (st, vers_body) = owner
        .req(
            Method::GET,
            "/api/v1/vaults/app-prod/secrets/db-postgres/versions",
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{vers_body}");
    let vers: ListSecretVersionsResponseDto = serde_json::from_str(&vers_body).unwrap();
    assert_eq!(vers.versions.len(), 2);
    let v1_meta_expected = vers.versions.iter().find(|v| v.version_num == 1).unwrap();

    let (st, ver1_body) = owner
        .req(
            Method::GET,
            "/api/v1/vaults/app-prod/secrets/db-postgres/1",
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{ver1_body}");
    let ver1: SecretVersionMetaDto = serde_json::from_str(&ver1_body).unwrap();
    assert_eq!(ver1.id, v1_meta_expected.id);
    assert_eq!(ver1.version_num, 1);

    let (st, ver_latest_body) = owner
        .req(
            Method::GET,
            &format!(
                "/api/v1/vaults/{}/secrets/{}/latest",
                vault.id, secret_v1.id
            ),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{ver_latest_body}");
    let ver_latest: SecretVersionMetaDto = serde_json::from_str(&ver_latest_body).unwrap();
    assert_eq!(ver_latest.version_num, 2);

    let (st, ver_uuid_body) = owner
        .req(
            Method::GET,
            &format!(
                "/api/v1/vaults/app-prod/secrets/db-postgres/{}",
                v1_meta_expected.id
            ),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{ver_uuid_body}");
    let ver_uuid: SecretVersionMetaDto = serde_json::from_str(&ver_uuid_body).unwrap();
    assert_eq!(ver_uuid.version_num, 1);

    for bad_ver in ["0", "01", "not-a-version"] {
        let (st, err_body) = owner
            .req(
                Method::GET,
                &format!("/api/v1/vaults/app-prod/secrets/db-postgres/{bad_ver}"),
                "",
            )
            .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad_ver}: {err_body}");
        assert!(err_body.contains("invalid_version"), "{err_body}");
    }

    // POST .../{version}/reveal by slug+name (`2`, `1`, version_id UUID) AND by vault_id+secret_id
    let (st, rev2_body) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/app-prod/secrets/db-postgres/2/reveal",
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{rev2_body}");
    match serde_json::from_str::<RevealSecretResponseDto>(&rev2_body).unwrap() {
        RevealSecretResponseDto::ServerSealed {
            version_num,
            payload: VaultPayloadDto::Secret(SecretPayloadDto::KvFields { fields, .. }),
            ..
        } => {
            assert_eq!(version_num, 2);
            assert_eq!(fields[0].value.as_secret().expose(), b"v2-pg-pass");
        }
        other => panic!("unexpected v2 reveal: {other:?}"),
    }

    let (st, rev1_id_body) = owner
        .req(
            Method::POST,
            &format!(
                "/api/v1/vaults/{}/secrets/{}/{}/reveal",
                vault.id, secret_v1.id, v1_meta_expected.id
            ),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{rev1_id_body}");
    match serde_json::from_str::<RevealSecretResponseDto>(&rev1_id_body).unwrap() {
        RevealSecretResponseDto::ServerSealed {
            version_num,
            payload: VaultPayloadDto::Secret(SecretPayloadDto::KvFields { fields, .. }),
            ..
        } => {
            assert_eq!(version_num, 1);
            assert_eq!(fields[0].value.as_secret().expose(), b"v1-pg-pass");
        }
        other => panic!("unexpected v1 reveal: {other:?}"),
    }

    // Create Certificate via /certs and verify cert_meta on /certs/{name} and /certificates/{name}.
    let cert_der = build_minimal_x509_der();
    let (st, cert_created) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/app-prod/certs",
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Certificate,
                path: "tls-api".to_owned(),
                folder_id: None,
                title: Some("API Cert".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Certificate(CertificatePayloadDto {
                    encoding: CertEncoding::Der,
                    leaf: Base64Bytes(cert_der),
                    chain: vec![],
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: Some(CertMetaInputDto {
                    encoding: Some(CertEncoding::Der),
                    fingerprint: Some("a".repeat(64)),
                    subject: "CN=api.internal".to_owned(),
                    issuer: "CN=org-ca".to_owned(),
                    serial: "01ab".to_owned(),
                    not_before: "2026-01-01T00:00:00Z".to_owned(),
                    not_after: "2027-01-01T00:00:00Z".to_owned(),
                }),
                login_index: vec![],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{cert_created}");

    for cert_prefix in ["certs", "certificates"] {
        let (st, cert_detail_body) = owner
            .req(
                Method::GET,
                &format!("/api/v1/vaults/app-prod/{cert_prefix}/tls-api"),
                "",
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{cert_detail_body}");
        let cert_detail: SecretDetailDto = serde_json::from_str(&cert_detail_body).unwrap();
        let cm = cert_detail.cert_meta.expect("cert_meta");
        assert_eq!(cm.encoding, CertEncoding::Der);
        assert_eq!(cm.fingerprint, "a".repeat(64));
        assert_eq!(cm.subject, "CN=api.internal");
        assert_eq!(cm.issuer, "CN=org-ca");
        assert_eq!(cm.serial, "01ab");
        assert_eq!(cm.not_before, "2026-01-01T00:00:00.000000000Z");
        assert_eq!(cm.not_after, "2027-01-01T00:00:00.000000000Z");
    }

    // Create Key via /keys + GET /keys/{name} + POST /keys/{name}/revoke.
    let key_pub = build_ed25519_ssh_pub_blob(&[0x44u8; 32]);
    let (st, key_created) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/app-prod/keys",
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Key,
                path: "deploy-ssh".to_owned(),
                folder_id: None,
                title: Some("Deploy SSH".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Key(KeyPayloadDto {
                    key_usage: KeyUsage::Ssh,
                    visibility: KeyVisibility::Private,
                    algorithm: "ssh-ed25519".to_owned(),
                    body: KeyFormatDto::SshParsed {
                        alg: SshKeyAlgDto::Ed25519,
                        pub_blob: Base64Bytes(key_pub),
                        comment: "ci".to_owned(),
                        private: Some(SshPrivateKeyDto::Ed25519 {
                            seed: WireKeyBytes::new(KeyBytes::new([0x44u8; 32])),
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
    assert_eq!(st, StatusCode::CREATED, "{key_created}");
    let key_summary: SecretSummaryDto = serde_json::from_str(&key_created).unwrap();

    // Kind-mismatch: GET /vaults/{slug}/secrets/{key_id} -> 404!
    let (st, _) = owner
        .req(
            Method::GET,
            &format!("/api/v1/vaults/app-prod/secrets/{}", key_summary.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/app-prod/secrets/{}/reveal", key_summary.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, key_detail_body) = owner
        .req(Method::GET, "/api/v1/vaults/app-prod/keys/deploy-ssh", "")
        .await;
    assert_eq!(st, StatusCode::OK, "{key_detail_body}");
    let key_detail: SecretDetailDto = serde_json::from_str(&key_detail_body).unwrap();
    assert!(key_detail.key_meta.is_some());

    // Create Login via /logins and Note via /notes.
    let (st, _) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/app-prod/logins",
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Login,
                path: "github-ci".to_owned(),
                folder_id: None,
                title: Some("GitHub CI".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Login(LoginPayloadDto {
                    username: WireSecretText::from_str_slice("ci-bot"),
                    password: WireSecretText::new(SecretText::new("ci-pass")),
                    totp: None,
                    hotp: None,
                    urls: vec![WireSecretText::from_str_slice("https://github.com")],
                    recovery_codes: vec![],
                    notes: WireSecretText::from_str_slice(""),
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
    assert_eq!(st, StatusCode::CREATED);
    let (st, login_detail) = owner
        .req(Method::GET, "/api/v1/vaults/app-prod/logins/github-ci", "")
        .await;
    assert_eq!(st, StatusCode::OK, "{login_detail}");

    let (st, _) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/app-prod/notes",
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Note,
                path: "runbook".to_owned(),
                folder_id: None,
                title: Some("Runbook".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Note(NotePayloadDto {
                    body: WireSecretText::new(SecretText::new("Rotate keys quarterly.")),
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
    assert_eq!(st, StatusCode::CREATED);
    let (st, note_detail) = owner
        .req(Method::GET, "/api/v1/vaults/app-prod/notes/runbook", "")
        .await;
    assert_eq!(st, StatusCode::OK, "{note_detail}");

    // Typed list returns only that kind.
    let (st, secrets_list_body) = owner
        .req(Method::GET, "/api/v1/vaults/app-prod/secrets", "")
        .await;
    assert_eq!(st, StatusCode::OK);
    let secrets_list: ListItemsResponseDto = serde_json::from_str(&secrets_list_body).unwrap();
    assert_eq!(secrets_list.items.len(), 2);
    assert!(
        secrets_list
            .items
            .iter()
            .all(|i| i.secret_kind == VaultSecretKind::Secret)
    );

    // Revoke key via /keys/{name}/revoke -> subsequent reveal returns 410 Gone.
    let (st, revoke_body) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/app-prod/keys/deploy-ssh/revoke",
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{revoke_body}");
    let _: SyncSeqResponseDto = serde_json::from_str(&revoke_body).unwrap();
    let (st, _) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/app-prod/keys/deploy-ssh/reveal",
            "",
        )
        .await;
    assert_eq!(st, StatusCode::GONE);

    // Deny(ReadMeta) and Deny(ReadSecret) enforcement on typed routes.
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/grants", vault.id),
            &serde_json::to_string(&CreateGrantRequestDto {
                scope_kind: GrantScopeKind::Vault,
                folder_id: None,
                secret_id: None,
                principal_kind: GrantPrincipalKind::User,
                principal_id: reader_id,
                effect: GrantEffect::Allow,
                permissions: vec![VaultCapability::ReadMeta, VaultCapability::ReadSecret],
                expires_at: None,
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    // Deny ReadSecret on `db-postgres`: reader can GET metadata & version meta, but NOT reveal!
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/grants", vault.id),
            &serde_json::to_string(&CreateGrantRequestDto {
                scope_kind: GrantScopeKind::Item,
                folder_id: None,
                secret_id: Some(secret_v1.id),
                principal_kind: GrantPrincipalKind::User,
                principal_id: reader_id,
                effect: GrantEffect::Deny,
                permissions: vec![VaultCapability::ReadSecret],
                expires_at: None,
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = reader
        .req(
            Method::GET,
            "/api/v1/vaults/app-prod/secrets/db-postgres",
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = reader
        .req(
            Method::POST,
            "/api/v1/vaults/app-prod/secrets/db-postgres/reveal",
            "",
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = reader
        .req(
            Method::POST,
            "/api/v1/vaults/app-prod/secrets/db-postgres/2/reveal",
            "",
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Also Deny ReadMeta on `db-postgres`: reader can no longer GET metadata or version meta!
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/grants", vault.id),
            &serde_json::to_string(&CreateGrantRequestDto {
                scope_kind: GrantScopeKind::Item,
                folder_id: None,
                secret_id: Some(secret_v1.id),
                principal_kind: GrantPrincipalKind::User,
                principal_id: reader_id,
                effect: GrantEffect::Deny,
                permissions: vec![VaultCapability::ReadMeta],
                expires_at: None,
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = reader
        .req(
            Method::GET,
            "/api/v1/vaults/app-prod/secrets/db-postgres",
            "",
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = reader
        .req(
            Method::GET,
            "/api/v1/vaults/app-prod/secrets/db-postgres/1",
            "",
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // API key scope enforcement: `vault:read` can GET metadata & versions, but NOT reveal/write/delete!
    let (st, ro_key_body) = owner
        .req(
            Method::POST,
            "/api/v1/api-keys",
            &json!({ "name": "ro-typed", "scopes": ["vault:read"] }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let ro_key: CreateApiKeyResponseDto = serde_json::from_str(&ro_key_body).unwrap();
    let mut ro_client =
        TestClient::with_api_key(router.clone(), ro_key.key.as_secret().as_str().to_owned());

    let (st, _) = ro_client
        .req(
            Method::GET,
            "/api/v1/vaults/app-prod/secrets/db-postgres/1",
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = ro_client
        .req(
            Method::POST,
            "/api/v1/vaults/app-prod/secrets/db-postgres/reveal",
            "",
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = ro_client
        .req(
            Method::POST,
            "/api/v1/vaults/app-prod/secrets/db-postgres/2/reveal",
            "",
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = ro_client
        .req(
            Method::DELETE,
            "/api/v1/vaults/app-prod/secrets/db-postgres",
            "",
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Trash via typed DELETE and restore via typed POST /restore (by UUID since path is trashed).
    let (st, _) = owner
        .req(
            Method::DELETE,
            "/api/v1/vaults/app-prod/secrets/db-postgres",
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/app-prod/secrets/{}/restore", secret_v1.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // Removed legacy `/items` write & single-secret routes must be rejected (`405` / `404`),
    // while `GET /items` remains active as the generic cross-kind list endpoint.
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/items", vault.id),
            "{}",
        )
        .await;
    assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED);
    let legacy_item_url = format!("/api/v1/vaults/{}/items/{}", vault.id, secret_v1.id);
    for method in [Method::GET, Method::PUT, Method::DELETE] {
        let (st, _) = owner.req(method, &legacy_item_url, "").await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }
    let (st, _) = owner
        .req(Method::POST, &format!("{legacy_item_url}/reveal"), "")
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn m3_unified_keys_v3_secrets_cascade_links_and_version_restore() {
    let dir = canonical_tempdir().expect("tempdir");
    let db = dir.path().join("vaelguard.sqlite");
    let kek = KeyBytes::new([0x55u8; 32]);
    let router = app_with(
        Settings::new(&db)
            .with_key(random_key())
            .with_initial_vault_kek(KeyBytes::new([0x55u8; 32]))
            .with_admin("owner@m3.test", "owner-m3-password-123"),
    )
    .await
    .expect("app");
    let mut owner = TestClient::new(router.clone());
    owner
        .sign_in("owner@m3.test", "owner-m3-password-123")
        .await;

    let (st, v_body) = owner
        .req(
            Method::POST,
            "/api/v1/vaults",
            &serde_json::to_string(&CreateVaultRequestDto {
                id: None,
                slug: "m3-vault".to_owned(),
                name: "M3 Vault".to_owned(),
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
    assert_eq!(st, StatusCode::CREATED, "{v_body}");
    let vault: VaultDto = serde_json::from_str(&v_body).unwrap();

    // 1. Secret with URLs, Notes, Custom Fields (CODEC_VERSION_V3) round-trip.
    let (st, sec_body) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/m3-vault/secrets",
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Secret,
                path: "api/stripe".to_owned(),
                folder_id: None,
                title: Some("Stripe Key".to_owned()),
                tags: vec!["billing".to_owned()],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
                    value: WireSecretBytes::new(SecretBytes::from_slice(b"sk_live_m3_test")),
                    urls: vec![
                        WireSecretText::from_str_slice("https://dashboard.stripe.com"),
                        WireSecretText::from_str_slice("https://api.stripe.com"),
                    ],
                    notes: WireSecretText::from_str_slice("Rotated quarterly"),
                    custom_fields: vec![CustomFieldDto {
                        name: "account_id".to_owned(),
                        kind: CustomFieldKindDto::Text,
                        value: WireSecretBytes::new(SecretBytes::from_slice(b"acct_123")),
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
    assert_eq!(st, StatusCode::CREATED, "{sec_body}");
    let sec_summary: SecretSummaryDto = serde_json::from_str(&sec_body).unwrap();
    let (st, rev_sec) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/m3-vault/secrets/{}/reveal", sec_summary.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{rev_sec}");
    match serde_json::from_str::<RevealSecretResponseDto>(&rev_sec).unwrap() {
        RevealSecretResponseDto::ServerSealed {
            payload:
                VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
                    value,
                    urls,
                    notes,
                    custom_fields,
                }),
            ..
        } => {
            assert_eq!(value.as_secret().expose(), b"sk_live_m3_test");
            assert_eq!(urls.len(), 2);
            assert_eq!(urls[0].as_secret().as_str(), "https://dashboard.stripe.com");
            assert_eq!(notes.as_secret().as_str(), "Rotated quarterly");
            assert_eq!(custom_fields.len(), 1);
            assert_eq!(custom_fields[0].name, "account_id");
        }
        other => panic!("unexpected secret reveal: {other:?}"),
    }

    // 2. Non-empty Login username rejection (empty & whitespace-only).
    for bad_user in ["", "   "] {
        let (st, err_body) = owner
            .req(
                Method::POST,
                "/api/v1/vaults/m3-vault/logins",
                &serde_json::to_string(&CreateSecretRequestDto {
                    id: None,
                    version_id: None,
                    secret_kind: VaultSecretKind::Login,
                    path: "bad-login".to_owned(),
                    folder_id: None,
                    title: Some("Bad Login".to_owned()),
                    tags: vec![],
                    summary: None,
                    disabled: false,
                    expires_at: None,
                    payload: Some(VaultPayloadDto::Login(LoginPayloadDto {
                        username: WireSecretText::from_str_slice(bad_user),
                        password: WireSecretText::from_str_slice("pw"),
                        totp: None,
                        hotp: None,
                        urls: vec![],
                        recovery_codes: vec![],
                        custom_fields: vec![],
                        notes: WireSecretText::default(),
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
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "expected 400 for '{bad_user}': {err_body}"
        );
    }

    // 3. Unified Keys: Ed25519 SSH + Symmetric256 fingerprint zeroing + SecretSummaryDto key_usage/key_kind.
    let ed_key = generate_key(CoreKeyKind::Ed25519, KeyUsage::Ssh, "ops@m3", false).unwrap();
    let sym_key =
        generate_key(CoreKeyKind::Symmetric256, KeyUsage::Symmetric, "aes", false).unwrap();
    let VaultPayloadDto::Key(ed_dto) = VaultPayloadDto::from_payload(Payload::Key(ed_key)).unwrap()
    else {
        unreachable!()
    };
    let VaultPayloadDto::Key(sym_dto) =
        VaultPayloadDto::from_payload(Payload::Key(sym_key)).unwrap()
    else {
        unreachable!()
    };

    let (st, ed_res) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/m3-vault/keys",
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Key,
                path: "ssh-ed".to_owned(),
                folder_id: None,
                title: Some("SSH Ed25519".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Key(ed_dto)),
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
    assert_eq!(st, StatusCode::CREATED, "{ed_res}");
    let ed_summary: SecretSummaryDto = serde_json::from_str(&ed_res).unwrap();
    assert_eq!(ed_summary.key_usage, Some(KeyUsage::Ssh));
    assert_eq!(ed_summary.key_kind, Some(CoreKeyKind::Ed25519));

    let (st, sym_res) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/m3-vault/keys",
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Key,
                path: "sym-256".to_owned(),
                folder_id: None,
                title: Some("Sym 256".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Key(sym_dto)),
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
    assert_eq!(st, StatusCode::CREATED, "{sym_res}");
    let sym_summary: SecretSummaryDto = serde_json::from_str(&sym_res).unwrap();
    assert_eq!(sym_summary.key_usage, Some(KeyUsage::Symmetric));
    assert_eq!(sym_summary.key_kind, Some(CoreKeyKind::Symmetric256));

    // Verify symmetric fingerprint zeroing + public_blob = None on GET /keys/{id}
    let (st, sym_detail_body) = owner
        .req(Method::GET, "/api/v1/vaults/m3-vault/keys/sym-256", "")
        .await;
    assert_eq!(st, StatusCode::OK, "{sym_detail_body}");
    let sym_detail: SecretDetailDto = serde_json::from_str(&sym_detail_body).unwrap();
    let sym_km = sym_detail.key_meta.expect("sym key_meta");
    assert_eq!(sym_km.fingerprint, "0".repeat(64));
    assert!(sym_km.public_blob.is_none());

    // Verify GET /items populates key_usage and key_kind in batch without N+1.
    let (st, items_body) = owner
        .req(
            Method::GET,
            &format!("/api/v1/vaults/{}/items", vault.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{items_body}");
    let items: ListItemsResponseDto = serde_json::from_str(&items_body).unwrap();
    let listed_ed = items.items.iter().find(|i| i.id == ed_summary.id).unwrap();
    assert_eq!(listed_ed.key_usage, Some(KeyUsage::Ssh));
    assert_eq!(listed_ed.key_kind, Some(CoreKeyKind::Ed25519));
    let listed_sym = items.items.iter().find(|i| i.id == sym_summary.id).unwrap();
    assert_eq!(listed_sym.key_usage, Some(KeyUsage::Symmetric));
    assert_eq!(listed_sym.key_kind, Some(CoreKeyKind::Symmetric256));

    // 4. Passphrase & LoginPasskey links.
    let (st, pp_link_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/links", vault.id),
            &serde_json::to_string(&CreateSecretLinkRequestDto {
                link_kind: SecretLinkKind::Passphrase,
                source_id: ed_summary.id,
                source_kind: VaultSecretKind::Key,
                target_id: sec_summary.id,
                target_kind: VaultSecretKind::Secret,
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{pp_link_body}");
    let pp_link: SecretLinkDto = serde_json::from_str(&pp_link_body).unwrap();
    assert_eq!(pp_link.link_kind, SecretLinkKind::Passphrase);

    // Create a Login and a Passkey row (via VaultStore) and link them via LoginPasskey.
    let (st, login_res) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/m3-vault/logins",
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Login,
                path: "github".to_owned(),
                folder_id: None,
                title: Some("GitHub".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Login(LoginPayloadDto {
                    username: WireSecretText::from_str_slice("octocat"),
                    password: WireSecretText::from_str_slice("pass-v1"),
                    totp: None,
                    hotp: None,
                    urls: vec![WireSecretText::from_str_slice("https://github.com/login")],
                    recovery_codes: vec![],
                    custom_fields: vec![],
                    notes: WireSecretText::default(),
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
    assert_eq!(st, StatusCode::CREATED, "{login_res}");
    let login_summary: SecretSummaryDto = serde_json::from_str(&login_res).unwrap();

    // Insert a Passkey entry directly in SQLite store to test LoginPasskey HTTP link endpoint.
    let store = vaelguard_store::sqlite::open_with_options(
        &db,
        vaelguard_store::sqlite::OpenOptions::default(),
    )
    .await
    .expect("open store");
    let passkey_id = Id::now_v7();
    let passkey_ver_id = Id::now_v7();
    let now = floor_micros(Timestamp::now_utc()).unwrap();
    let dummy_ct = vec![0xAA; 80];
    store
        .create_secret(CreateSecretRequest {
            secret: VaultSecret {
                id: passkey_id,
                tenant_id: vault.tenant_id,
                vault_id: vault.id,
                folder_id: None,
                secret_kind: VaultSecretKind::Passkey,
                path: VaultPath::parse("github-passkey").unwrap(),
                title: Some("GitHub Passkey".to_owned()),
                icon_id: None,
                metadata_cipher: dummy_ct.clone(),
                current_version_id: Some(passkey_ver_id),
                current_version_num: 1,
                dek_epoch: vault.current_dek_epoch,
                outer_dek_epoch: None,
                disabled: false,
                expires_at: None,
                deleted_at: None,
                created_by_kind: ActorKind::User,
                created_by_id: None,
                updated_by_kind: ActorKind::User,
                updated_by_id: None,
                created_at: now,
                updated_at: now,
                row_version: 1,
            },
            version: VaultSecretVersion {
                id: passkey_ver_id,
                tenant_id: vault.tenant_id,
                vault_id: vault.id,
                secret_id: passkey_id,
                secret_kind: VaultSecretKind::Passkey,
                version_num: 1,
                dek_id: vault.current_dek_id,
                dek_epoch: vault.current_dek_epoch,
                outer_dek_id: None,
                outer_dek_epoch: None,
                ciphertext: dummy_ct,
                field_manifest: None,
                created_by_kind: ActorKind::User,
                created_by_id: None,
                created_at: now,
            },
            key_meta: None,
            cert_meta: None,
            login_index: vec![],
            audit: None,
        })
        .await
        .expect("create passkey");

    let (st, lp_link_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/links", vault.id),
            &serde_json::to_string(&CreateSecretLinkRequestDto {
                link_kind: SecretLinkKind::LoginPasskey,
                source_id: login_summary.id,
                source_kind: VaultSecretKind::Login,
                target_id: passkey_id,
                target_kind: VaultSecretKind::Passkey,
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{lp_link_body}");
    let lp_link: SecretLinkDto = serde_json::from_str(&lp_link_body).unwrap();
    assert_eq!(lp_link.link_kind, SecretLinkKind::LoginPasskey);

    // 5. Folder rename/move cascade (`PUT /folders/{id}`) & MAX_FOLDER_DEPTH = 8.
    let (st, f_parent_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/folders", vault.id),
            &json!({ "name": "Infra" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{f_parent_body}");
    let f_parent: FolderDto = serde_json::from_str(&f_parent_body).unwrap();

    let (st, f_child_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/folders", vault.id),
            &json!({ "name": "Prod US", "parent_id": f_parent.id }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{f_child_body}");
    let f_child: FolderDto = serde_json::from_str(&f_child_body).unwrap();

    let (st, nested_sec_body) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/m3-vault/secrets",
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Secret,
                path: "infra/prod-us/db-root".to_owned(),
                folder_id: Some(f_child.id),
                title: Some("DB Root".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
                    value: WireSecretBytes::new(SecretBytes::from_slice(b"root-pw")),
                    urls: vec![],
                    notes: WireSecretText::default(),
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
    assert_eq!(st, StatusCode::CREATED, "{nested_sec_body}");
    let nested_sec: SecretSummaryDto = serde_json::from_str(&nested_sec_body).unwrap();

    // Rename parent folder "Infra" -> "Platform" and verify descendant path cascaded without bumping version!
    let (st, f_upd_body) = owner
        .req(
            Method::PUT,
            &format!("/api/v1/vaults/{}/folders/{}", vault.id, f_parent.id),
            &json!({
                "expected_row_version": f_parent.row_version,
                "name": "Platform"
            })
            .to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{f_upd_body}");
    let (st, nested_after_body) = owner
        .req(
            Method::GET,
            &format!("/api/v1/vaults/m3-vault/secrets/{}", nested_sec.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{nested_after_body}");
    let nested_after: SecretDetailDto = serde_json::from_str(&nested_after_body).unwrap();
    assert_eq!(nested_after.secret.path, "platform/prod-us/db-root");
    assert_eq!(nested_after.secret.current_version_num, 1);

    // Enforce MAX_FOLDER_DEPTH = 8 on folder creation and move cascade.
    let mut deep_parent = f_child.id; // currently at depth 2
    for d in 3..=8 {
        let (st, fb) = owner
            .req(
                Method::POST,
                &format!("/api/v1/vaults/{}/folders", vault.id),
                &json!({ "name": format!("D{d}"), "parent_id": deep_parent }).to_string(),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "depth {d} failed: {fb}");
        let f: FolderDto = serde_json::from_str(&fb).unwrap();
        deep_parent = f.id;
    }
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/folders", vault.id),
            &json!({ "name": "D9", "parent_id": deep_parent }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // 6. Version history restore updates vault_key_meta / vault_cert_meta / vault_login_index!
    // Key update v1 (Ed25519) -> v2 (EcP256), then restore v1 -> metadata matches Ed25519 again.
    let ec_key = generate_key(CoreKeyKind::EcP256, KeyUsage::Ssh, "ec@m3", false).unwrap();
    let VaultPayloadDto::Key(ec_dto) = VaultPayloadDto::from_payload(Payload::Key(ec_key)).unwrap()
    else {
        unreachable!()
    };
    let (st, ed_v2_body) = owner
        .req(
            Method::PUT,
            &format!("/api/v1/vaults/m3-vault/keys/{}", ed_summary.id),
            &serde_json::to_string(&UpdateSecretRequestDto {
                expected_row_version: ed_summary.row_version,
                version_id: None,
                path: ed_summary.path.clone(),
                folder_id: None,
                title: ed_summary.title.clone(),
                tags: vec![],
                summary: None,
                payload: Some(VaultPayloadDto::Key(ec_dto)),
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
    assert_eq!(st, StatusCode::OK, "{ed_v2_body}");
    let ed_v2: SecretSummaryDto = serde_json::from_str(&ed_v2_body).unwrap();
    assert_eq!(ed_v2.key_kind, Some(CoreKeyKind::EcP256));

    let (st, ed_v3_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/m3-vault/keys/{}/1/restore", ed_summary.id),
            &json!({ "expected_row_version": ed_v2.row_version }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{ed_v3_body}");
    let ed_v3: SecretSummaryDto = serde_json::from_str(&ed_v3_body).unwrap();
    assert_eq!(ed_v3.current_version_num, 3);
    assert_eq!(ed_v3.key_kind, Some(CoreKeyKind::Ed25519));

    // Login update v1 (https://github.com/login) -> v2 (https://gitlab.com/login), restore v1 -> vault_login_index updated!
    let (st, login_v2_body) = owner
        .req(
            Method::PUT,
            &format!("/api/v1/vaults/m3-vault/logins/{}", login_summary.id),
            &serde_json::to_string(&UpdateSecretRequestDto {
                expected_row_version: login_summary.row_version,
                version_id: None,
                path: login_summary.path.clone(),
                folder_id: None,
                title: login_summary.title.clone(),
                tags: vec![],
                summary: None,
                payload: Some(VaultPayloadDto::Login(LoginPayloadDto {
                    username: WireSecretText::from_str_slice("octocat"),
                    password: WireSecretText::from_str_slice("pass-v2"),
                    totp: None,
                    hotp: None,
                    urls: vec![WireSecretText::from_str_slice("https://gitlab.com/login")],
                    recovery_codes: vec![],
                    custom_fields: vec![],
                    notes: WireSecretText::default(),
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
    assert_eq!(st, StatusCode::OK, "{login_v2_body}");
    let login_v2: SecretSummaryDto = serde_json::from_str(&login_v2_body).unwrap();

    // Derive login index HMACs using the vault's unwrapped DEK to assert vault_login_index updates.
    let slots = store
        .list_key_slots(vault.tenant_id, vault.id)
        .await
        .unwrap();
    let dek_slot = slots
        .iter()
        .find(|s| s.slot_layer == SlotLayer::VaultDek && s.dek_epoch == vault.current_dek_epoch)
        .expect("vault dek slot");
    let dek_aad = ContextAad::key_slot(
        dek_slot.tenant_id,
        dek_slot.vault_id,
        dek_slot.slot_layer,
        dek_slot.id,
        dek_slot.dek_id,
        dek_slot.dek_epoch,
        dek_slot.principal_kind,
        dek_slot.principal_id,
        dek_slot.recipient_key_id,
    )
    .unwrap();
    let (_hdr, dek_pt) = VgEnvelope::open(
        KeyMaterial::Symmetric(&kek),
        KeyKind::SymmetricKey,
        &OpenLimits::standard(),
        &dek_aad,
        &dek_slot.wrapped_dek,
    )
    .unwrap();
    let Payload::WrappedDek(wrapped) = PayloadCodec::decode(dek_pt.expose()).unwrap() else {
        panic!("expected wrapped dek");
    };
    let prk = test_hmac_sha256(&[0u8; 32], wrapped.dek.expose());
    let index_key = test_hmac_sha256(&prk, b"vaelguard-login-index-v1\x01");
    let github_hmac = test_hmac_sha256(&index_key, b"https://github.com");
    let gitlab_hmac = test_hmac_sha256(&index_key, b"https://gitlab.com");

    assert_eq!(
        store
            .lookup_login_index(
                vault.tenant_id,
                vault.id,
                LoginMatchKind::Origin,
                &gitlab_hmac,
                now
            )
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store
            .lookup_login_index(
                vault.tenant_id,
                vault.id,
                LoginMatchKind::Origin,
                &github_hmac,
                now
            )
            .await
            .unwrap()
            .len(),
        0
    );

    let (st, login_v3_body) = owner
        .req(
            Method::POST,
            &format!(
                "/api/v1/vaults/m3-vault/logins/{}/1/restore",
                login_summary.id
            ),
            &json!({ "expected_row_version": login_v2.row_version }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{login_v3_body}");
    let login_v3: SecretSummaryDto = serde_json::from_str(&login_v3_body).unwrap();
    assert_eq!(login_v3.current_version_num, 3);
    assert_eq!(
        store
            .lookup_login_index(
                vault.tenant_id,
                vault.id,
                LoginMatchKind::Origin,
                &github_hmac,
                now
            )
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store
            .lookup_login_index(
                vault.tenant_id,
                vault.id,
                LoginMatchKind::Origin,
                &gitlab_hmac,
                now
            )
            .await
            .unwrap()
            .len(),
        0
    );

    // Certificate update v1 -> v2, restore v1 -> vault_cert_meta.fingerprint reverts to v1 leaf!
    let cert_v1_der = build_minimal_x509_der();
    let cert_v2_der = vec![
        0x30, 0x0c, // Outer SEQUENCE len 12
        0x30, 0x03, 0x02, 0x01, 0x02, // TBS SEQUENCE with INTEGER 2
        0x30, 0x02, 0x05, 0x00, // Alg SEQUENCE
        0x03, 0x01, 0x00, // Signature BIT STRING
    ];
    let (st, cert_v1_body) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/m3-vault/certs",
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Certificate,
                path: "svc-cert".to_owned(),
                folder_id: None,
                title: Some("Service Cert".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Certificate(CertificatePayloadDto {
                    encoding: CertEncoding::Der,
                    leaf: Base64Bytes(cert_v1_der.clone()),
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
                    subject: "CN=svc.local".to_owned(),
                    issuer: "CN=root.local".to_owned(),
                    serial: "01".to_owned(),
                    not_before: "2026-01-01T00:00:00Z".to_owned(),
                    not_after: "2027-01-01T00:00:00Z".to_owned(),
                }),
                login_index: vec![],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{cert_v1_body}");
    let cert_v1: SecretSummaryDto = serde_json::from_str(&cert_v1_body).unwrap();
    let (st, cert_d1_body) = owner
        .req(
            Method::GET,
            &format!("/api/v1/vaults/m3-vault/certs/{}", cert_v1.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{cert_d1_body}");
    let cert_d1: SecretDetailDto = serde_json::from_str(&cert_d1_body).unwrap();
    let fp_v1 = cert_d1.cert_meta.unwrap().fingerprint;

    let (st, cert_v2_body) = owner
        .req(
            Method::PUT,
            &format!("/api/v1/vaults/m3-vault/certs/{}", cert_v1.id),
            &serde_json::to_string(&UpdateSecretRequestDto {
                expected_row_version: cert_v1.row_version,
                version_id: None,
                path: cert_v1.path.clone(),
                folder_id: None,
                title: cert_v1.title.clone(),
                tags: vec![],
                summary: None,
                payload: Some(VaultPayloadDto::Certificate(CertificatePayloadDto {
                    encoding: CertEncoding::Der,
                    leaf: Base64Bytes(cert_v2_der),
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
                    subject: "CN=svc.local".to_owned(),
                    issuer: "CN=root.local".to_owned(),
                    serial: "02".to_owned(),
                    not_before: "2026-01-01T00:00:00Z".to_owned(),
                    not_after: "2027-01-01T00:00:00Z".to_owned(),
                }),
                login_index: vec![],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{cert_v2_body}");
    let cert_v2: SecretSummaryDto = serde_json::from_str(&cert_v2_body).unwrap();

    let (st, cert_v3_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/m3-vault/certs/{}/1/restore", cert_v1.id),
            &json!({ "expected_row_version": cert_v2.row_version }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{cert_v3_body}");
    let (st, cert_d3_body) = owner
        .req(
            Method::GET,
            &format!("/api/v1/vaults/m3-vault/certs/{}", cert_v1.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{cert_d3_body}");
    let cert_d3: SecretDetailDto = serde_json::from_str(&cert_d3_body).unwrap();
    assert_eq!(cert_d3.cert_meta.unwrap().fingerprint, fp_v1);
}

fn test_hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut kb = [0u8; 64];
    if key.len() > 64 {
        kb[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        kb[..key.len()].copy_from_slice(key);
    }
    let mut ip = [0x36u8; 64];
    let mut op = [0x5cu8; 64];
    for i in 0..64 {
        ip[i] ^= kb[i];
        op[i] ^= kb[i];
    }
    let mut h1 = Sha256::new();
    h1.update(ip);
    h1.update(data);
    let d1 = h1.finalize();
    let mut h2 = Sha256::new();
    h2.update(op);
    h2.update(d1);
    h2.finalize().into()
}

#[tokio::test]
async fn m5_reviewer_security_and_api_regressions() {
    use sha2::{Digest as _, Sha256};

    let dir = canonical_tempdir().expect("tempdir");
    let db = dir.path().join("vaelguard.sqlite");
    let server_kek = KeyBytes::new([0x66u8; 32]);
    let router = app_with(
        Settings::new(&db)
            .with_key(random_key())
            .with_initial_vault_kek(KeyBytes::new(*server_kek.expose()))
            .with_admin("owner@m5.test", "owner-m5-password-123"),
    )
    .await
    .expect("app");
    let mut owner = TestClient::new(router.clone());
    owner
        .sign_in("owner@m5.test", "owner-m5-password-123")
        .await;

    // Sign up a non-owner member for ACL tests.
    let (_, su_mem) = owner
        .req(
            Method::POST,
            "/sign-up",
            &json!({ "email": "member@m5.test", "password": "member-m5-password-1" }).to_string(),
        )
        .await;
    let member_id = Id::parse_str(
        serde_json::from_str::<Json>(&su_mem).unwrap()["user"]["id"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let (st, _) = owner
        .req(
            Method::POST,
            "/memberships",
            &json!({ "user_id": member_id.to_string(), "status": "active" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/members/{member_id}/roles"),
            &json!({ "role": "member" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let mut member = TestClient::new(router.clone());
    member
        .sign_in("member@m5.test", "member-m5-password-1")
        .await;

    // Create ServerSealed vault.
    let (st, v_body) = owner
        .req(
            Method::POST,
            "/api/v1/vaults",
            &serde_json::to_string(&CreateVaultRequestDto {
                id: None,
                slug: "m5-srv".to_owned(),
                name: "M5 ServerSealed".to_owned(),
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
    assert_eq!(st, StatusCode::CREATED, "{v_body}");
    let vault: VaultDto = serde_json::from_str(&v_body).unwrap();

    // -----------------------------------------------------------------------
    // 1. High 1: build_key_meta GenericRaw fingerprint & key_meta_in validation
    // -----------------------------------------------------------------------
    let zero_fp = "0".repeat(64);
    // 1a. GenericRaw private key must NOT hash raw secret bytes into fingerprint.
    let raw_priv = b"super-secret-raw-private-key-material";
    let (st, priv_key_body) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/m5-srv/keys",
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Key,
                path: "raw/priv".to_owned(),
                folder_id: None,
                title: None,
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Key(KeyPayloadDto {
                    key_usage: KeyUsage::Signing,
                    visibility: KeyVisibility::Private,
                    algorithm: "ed25519".to_owned(),
                    body: KeyFormatDto::GenericRaw {
                        bytes: WireSecretBytes::new(SecretBytes::from_slice(raw_priv)),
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
    assert_eq!(st, StatusCode::CREATED, "{priv_key_body}");
    let priv_key_sum: SecretSummaryDto = serde_json::from_str(&priv_key_body).unwrap();
    let (st, priv_key_det_body) = owner
        .req(
            Method::GET,
            &format!("/api/v1/vaults/m5-srv/keys/{}", priv_key_sum.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{priv_key_det_body}");
    let priv_key_det: SecretDetailDto = serde_json::from_str(&priv_key_det_body).unwrap();
    assert_eq!(priv_key_det.key_meta.unwrap().fingerprint, zero_fp);

    // 1b. GenericRaw symmetric key (even with Public visibility) must NOT hash raw key bytes.
    let (st, sym_raw_body) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/m5-srv/keys",
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Key,
                path: "raw/sym".to_owned(),
                folder_id: None,
                title: None,
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Key(KeyPayloadDto {
                    key_usage: KeyUsage::Symmetric,
                    visibility: KeyVisibility::Public,
                    algorithm: "aes-256".to_owned(),
                    body: KeyFormatDto::GenericRaw {
                        bytes: WireSecretBytes::new(SecretBytes::from_slice(
                            b"raw-aes-key-bytes-32-bytes-long!",
                        )),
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
    assert_eq!(st, StatusCode::CREATED, "{sym_raw_body}");
    let sym_raw_sum: SecretSummaryDto = serde_json::from_str(&sym_raw_body).unwrap();
    let (st, sym_raw_det_body) = owner
        .req(
            Method::GET,
            &format!("/api/v1/vaults/m5-srv/keys/{}", sym_raw_sum.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let sym_raw_det: SecretDetailDto = serde_json::from_str(&sym_raw_det_body).unwrap();
    assert_eq!(sym_raw_det.key_meta.unwrap().fingerprint, zero_fp);

    // 1c. GenericRaw public non-symmetric key DOES hash raw public bytes.
    let raw_pub = b"public-signing-key-bytes";
    let expected_pub_fp =
        Sha256::digest(raw_pub)
            .iter()
            .fold(String::with_capacity(64), |mut acc, b| {
                use std::fmt::Write as _;
                let _ = write!(&mut acc, "{b:02x}");
                acc
            });
    let (st, pub_raw_body) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/m5-srv/keys",
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Key,
                path: "raw/pub".to_owned(),
                folder_id: None,
                title: None,
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Key(KeyPayloadDto {
                    key_usage: KeyUsage::Signing,
                    visibility: KeyVisibility::Public,
                    algorithm: "ed25519".to_owned(),
                    body: KeyFormatDto::GenericRaw {
                        bytes: WireSecretBytes::new(SecretBytes::from_slice(raw_pub)),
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
    assert_eq!(st, StatusCode::CREATED, "{pub_raw_body}");
    let pub_raw_sum: SecretSummaryDto = serde_json::from_str(&pub_raw_body).unwrap();
    let (st, pub_raw_det_body) = owner
        .req(
            Method::GET,
            &format!("/api/v1/vaults/m5-srv/keys/{}", pub_raw_sum.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let pub_raw_det: SecretDetailDto = serde_json::from_str(&pub_raw_det_body).unwrap();
    assert_eq!(pub_raw_det.key_meta.unwrap().fingerprint, expected_pub_fp);

    // 1d. key_meta_in rejects visibility mismatch and private markers in public_blob,
    // and masks symmetric key_meta_in.
    let (st, _) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/m5-srv/keys",
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Key,
                path: "raw/vis-mismatch".to_owned(),
                folder_id: None,
                title: None,
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Key(KeyPayloadDto {
                    key_usage: KeyUsage::Signing,
                    visibility: KeyVisibility::Private,
                    algorithm: "ed25519".to_owned(),
                    body: KeyFormatDto::GenericRaw {
                        bytes: WireSecretBytes::new(SecretBytes::from_slice(b"secret")),
                    },
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: Some(KeyMetaInputDto {
                    key_usage: KeyUsage::Signing,
                    key_kind: None,
                    visibility: KeyVisibility::Public,
                    algorithm: "ed25519".to_owned(),
                    fingerprint: "a".repeat(64),
                    public_blob: None,
                    comment: None,
                }),
                cert_meta: None,
                login_index: vec![],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/m5-srv/keys",
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Key,
                path: "raw/priv-marker".to_owned(),
                folder_id: None,
                title: None,
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Key(KeyPayloadDto {
                    key_usage: KeyUsage::Pgp,
                    visibility: KeyVisibility::Public,
                    algorithm: "pgp".to_owned(),
                    body: KeyFormatDto::GenericRaw {
                        bytes: WireSecretBytes::new(SecretBytes::from_slice(b"pub")),
                    },
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: Some(KeyMetaInputDto {
                    key_usage: KeyUsage::Pgp,
                    key_kind: None,
                    visibility: KeyVisibility::Public,
                    algorithm: "pgp".to_owned(),
                    fingerprint: "a".repeat(64),
                    public_blob: Some(Base64Bytes(
                        b"-----BEGIN PGP PRIVATE KEY BLOCK-----\nsecret".to_vec(),
                    )),
                    comment: None,
                }),
                cert_meta: None,
                login_index: vec![],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, sym_masked_body) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/m5-srv/keys",
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Key,
                path: "raw/sym-masked".to_owned(),
                folder_id: None,
                title: None,
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Key(KeyPayloadDto {
                    key_usage: KeyUsage::Symmetric,
                    visibility: KeyVisibility::Private,
                    algorithm: "aes-256".to_owned(),
                    body: KeyFormatDto::GenericRaw {
                        bytes: WireSecretBytes::new(SecretBytes::from_slice(b"sym-secret")),
                    },
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: Some(KeyMetaInputDto {
                    key_usage: KeyUsage::Symmetric,
                    key_kind: Some(CoreKeyKind::Symmetric256),
                    visibility: KeyVisibility::Private,
                    algorithm: "aes-256".to_owned(),
                    fingerprint: "b".repeat(64),
                    public_blob: Some(Base64Bytes(b"should-be-masked".to_vec())),
                    comment: None,
                }),
                cert_meta: None,
                login_index: vec![],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{sym_masked_body}");
    let sym_masked_sum: SecretSummaryDto = serde_json::from_str(&sym_masked_body).unwrap();
    let (st, sym_masked_det_body) = owner
        .req(
            Method::GET,
            &format!("/api/v1/vaults/m5-srv/keys/{}", sym_masked_sum.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let sym_masked_det: SecretDetailDto = serde_json::from_str(&sym_masked_det_body).unwrap();
    let sym_masked_km = sym_masked_det.key_meta.unwrap();
    assert_eq!(sym_masked_km.fingerprint, zero_fp);
    assert_eq!(sym_masked_km.public_blob, None);
    assert_eq!(sym_masked_km.key_kind, Some(CoreKeyKind::Symmetric256));

    // -----------------------------------------------------------------------
    // 2. Medium 3: KvFields + Extended (urls/notes/custom_fields) field_manifest
    // -----------------------------------------------------------------------
    let (st, kv_v1_body) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/m5-srv/secrets",
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Secret,
                path: "kv/extended".to_owned(),
                folder_id: None,
                title: Some("KV Extended".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::KvFields {
                    fields: vec![
                        SecretFieldDto {
                            name: "api_key".to_owned(),
                            value: WireSecretBytes::new(SecretBytes::from_slice(b"k1")),
                        },
                        SecretFieldDto {
                            name: "endpoint".to_owned(),
                            value: WireSecretBytes::new(SecretBytes::from_slice(b"https://v1")),
                        },
                    ],
                    urls: vec![WireSecretText::from_str_slice("https://example.com")],
                    notes: WireSecretText::from_str_slice("v1 notes"),
                    custom_fields: vec![CustomFieldDto {
                        name: "env".to_owned(),
                        kind: CustomFieldKindDto::Text,
                        value: WireSecretBytes::new(SecretBytes::from_slice(b"prod")),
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
    assert_eq!(st, StatusCode::CREATED, "{kv_v1_body}");
    let kv_v1: SecretSummaryDto = serde_json::from_str(&kv_v1_body).unwrap();
    let (st, kv_det1_body) = owner
        .req(
            Method::GET,
            &format!("/api/v1/vaults/m5-srv/secrets/{}", kv_v1.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let kv_det1: SecretDetailDto = serde_json::from_str(&kv_det1_body).unwrap();
    assert_eq!(
        kv_det1.field_manifest.as_deref(),
        Some(&["api_key".to_owned(), "endpoint".to_owned()][..])
    );

    let (st, kv_v2_body) = owner
        .req(
            Method::PUT,
            &format!("/api/v1/vaults/m5-srv/secrets/{}", kv_v1.id),
            &serde_json::to_string(&UpdateSecretRequestDto {
                expected_row_version: kv_v1.row_version,
                version_id: None,
                path: kv_v1.path.clone(),
                folder_id: None,
                title: kv_v1.title.clone(),
                tags: vec![],
                summary: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::KvFields {
                    fields: vec![SecretFieldDto {
                        name: "token".to_owned(),
                        value: WireSecretBytes::new(SecretBytes::from_slice(b"t2")),
                    }],
                    urls: vec![],
                    notes: WireSecretText::from_str_slice("v2 notes"),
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
    assert_eq!(st, StatusCode::OK, "{kv_v2_body}");
    let kv_v2: SecretSummaryDto = serde_json::from_str(&kv_v2_body).unwrap();

    // Stale expected_row_version on restore_typed_secret_version must return 409 Conflict!
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/m5-srv/secrets/{}/1/restore", kv_v1.id),
            &json!({ "expected_row_version": kv_v1.row_version }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Valid restore preserves v1's field_manifest!
    let (st, kv_v3_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/m5-srv/secrets/{}/1/restore", kv_v1.id),
            &json!({ "expected_row_version": kv_v2.row_version }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{kv_v3_body}");
    let (st, kv_det3_body) = owner
        .req(
            Method::GET,
            &format!("/api/v1/vaults/m5-srv/secrets/{}", kv_v1.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let kv_det3: SecretDetailDto = serde_json::from_str(&kv_det3_body).unwrap();
    assert_eq!(
        kv_det3.field_manifest.as_deref(),
        Some(&["api_key".to_owned(), "endpoint".to_owned()][..])
    );

    // -----------------------------------------------------------------------
    // 3. High 2: update_folder rejects Deny(Write) on descendant subfolder / item
    // -----------------------------------------------------------------------
    let (st, parent_f_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/folders", vault.id),
            &json!({ "name": "ParentFolder" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{parent_f_body}");
    let parent_f: FolderDto = serde_json::from_str(&parent_f_body).unwrap();

    let (st, child_f_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/folders", vault.id),
            &json!({ "name": "ChildFolder", "parent_id": parent_f.id }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{child_f_body}");
    let child_f: FolderDto = serde_json::from_str(&child_f_body).unwrap();

    let (st, child_item_body) = owner
        .req(
            Method::POST,
            "/api/v1/vaults/m5-srv/secrets",
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Secret,
                path: "parentfolder/childfolder/item".to_owned(),
                folder_id: Some(child_f.id),
                title: Some("Item".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
                    value: WireSecretBytes::new(SecretBytes::from_slice(b"val")),
                    urls: vec![],
                    notes: WireSecretText::default(),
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
    assert_eq!(st, StatusCode::CREATED, "{child_item_body}");
    let child_item: SecretSummaryDto = serde_json::from_str(&child_item_body).unwrap();

    // Grant member Allow(Write + ReadMeta) on parent_f, but Deny(Write) on child_f!
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/grants", vault.id),
            &serde_json::to_string(&CreateGrantRequestDto {
                principal_kind: GrantPrincipalKind::User,
                principal_id: member_id,
                scope_kind: GrantScopeKind::Folder,
                folder_id: Some(parent_f.id),
                secret_id: None,
                effect: GrantEffect::Allow,
                permissions: vec![VaultCapability::ReadMeta, VaultCapability::Write],
                expires_at: None,
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, deny_child_f_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/grants", vault.id),
            &serde_json::to_string(&CreateGrantRequestDto {
                principal_kind: GrantPrincipalKind::User,
                principal_id: member_id,
                scope_kind: GrantScopeKind::Folder,
                folder_id: Some(child_f.id),
                secret_id: None,
                effect: GrantEffect::Deny,
                permissions: vec![VaultCapability::Write],
                expires_at: None,
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{deny_child_f_body}");
    let deny_child_f_id = Id::parse_str(
        serde_json::from_str::<Json>(&deny_child_f_body).unwrap()["id"]
            .as_str()
            .unwrap(),
    )
    .unwrap();

    // Missing expected_row_version must fail 400 (Medium 7 mandatory CAS).
    let (st, _) = member
        .req(
            Method::PUT,
            &format!("/api/v1/vaults/{}/folders/{}", vault.id, parent_f.id),
            &json!({ "name": "Renamed" }).to_string(),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Member attempting to rename parent_f must fail 403 because child_f has Deny(Write)!
    let (st, deny_resp) = member
        .req(
            Method::PUT,
            &format!("/api/v1/vaults/{}/folders/{}", vault.id, parent_f.id),
            &serde_json::to_string(&UpdateFolderRequestDto {
                expected_row_version: parent_f.row_version,
                parent_id: ParentIdPatch::Keep,
                name: Some("Hijacked".to_owned()),
                icon: None,
                notes: None,
                inner_label_cipher: None,
                descendant_items: vec![],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{deny_resp}");

    // Verify denied audit was recorded and parent_f + child_item were untouched.
    let (st, audit_body) = owner
        .req(
            Method::GET,
            &format!("/api/v1/audit?vault_id={}", vault.id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let audit: ListAuditResponseDto = serde_json::from_str(&audit_body).unwrap();
    assert!(
        audit.audit.iter().any(|e| {
            e.action == "folder.update"
                && e.outcome == vaelguard_core::AuditOutcome::Denied
                && e.detail_code.as_deref() == Some("explicit_deny")
        }),
        "expected denied audit entry for child folder explicit_deny"
    );

    // Revoke child_f deny, add Deny(Write) on child_item -> must STILL fail 403!
    let (st, _) = owner
        .req(
            Method::DELETE,
            &format!("/api/v1/vaults/{}/grants/{}", vault.id, deny_child_f_id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/grants", vault.id),
            &serde_json::to_string(&CreateGrantRequestDto {
                principal_kind: GrantPrincipalKind::User,
                principal_id: member_id,
                scope_kind: GrantScopeKind::Item,
                folder_id: None,
                secret_id: Some(child_item.id),
                effect: GrantEffect::Deny,
                permissions: vec![VaultCapability::Write],
                expires_at: None,
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, deny_item_resp) = member
        .req(
            Method::PUT,
            &format!("/api/v1/vaults/{}/folders/{}", vault.id, parent_f.id),
            &serde_json::to_string(&UpdateFolderRequestDto {
                expected_row_version: parent_f.row_version,
                parent_id: ParentIdPatch::Keep,
                name: Some("Hijacked2".to_owned()),
                icon: None,
                notes: None,
                inner_label_cipher: None,
                descendant_items: vec![],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{deny_item_resp}");

    // -----------------------------------------------------------------------
    // 4. Medium 4 & 7: ClientE2eeDouble key_kind + update_folder icon & OuterServerDek slot ID
    // -----------------------------------------------------------------------
    let tenant_id = me_tenant_id(&mut owner).await;
    let e2ee_vault_id = Id::now_v7();
    let client_dek_id = Id::now_v7();
    let slot_id = Id::now_v7();
    let client_dek = KeyBytes::new([0x33u8; 32]);
    let rec_pw = SecretBytes::from_slice(b"m5-e2ee-recovery-pw");
    let wrapped_dek_pt = PayloadCodec::encode(&Payload::WrappedDek(WrappedDekBody {
        dek: KeyBytes::new(*client_dek.expose()),
    }))
    .unwrap();
    let owner_uid = me_user_id(&mut owner).await;
    let slot_blob = VgEnvelope::seal(
        &SealConfig::passphrase_default(),
        KeyMaterial::Passphrase(&rec_pw),
        &HeaderExt {
            dek_id: Some(client_dek_id),
            dek_epoch: Some(1),
            slot_id: Some(slot_id),
            ..HeaderExt::default()
        },
        &ContextAad::key_slot(
            tenant_id,
            e2ee_vault_id,
            SlotLayer::VaultDek,
            slot_id,
            client_dek_id,
            1,
            PrincipalKind::Recovery,
            owner_uid,
            None,
        )
        .unwrap(),
        wrapped_dek_pt.expose(),
    )
    .unwrap();
    let (st, e2ee_v_body) = owner
        .req(
            Method::POST,
            "/api/v1/vaults",
            &serde_json::to_string(&CreateVaultRequestDto {
                id: Some(e2ee_vault_id),
                slug: "m5-e2ee".to_owned(),
                name: "M5 E2EE".to_owned(),
                description: None,
                vault_kind: None,
                owner_kind: None,
                encryption_mode: Some(EncryptionMode::ClientE2eeDouble),
                dek_id: Some(client_dek_id),
                initial_slots: vec![vaelguard_core::api::InitialKeySlotInputDto {
                    id: Some(slot_id),
                    principal_kind: PrincipalKind::Recovery,
                    principal_id: owner_uid,
                    recipient_key_id: None,
                    wrapped_dek: Base64Bytes(slot_blob),
                }],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{e2ee_v_body}");
    let e2ee_vault: VaultDto = serde_json::from_str(&e2ee_v_body).unwrap();
    let epoch1_outer_dek_id = e2ee_vault.outer_dek_id.expect("outer_dek_id");

    // 4a. ClientE2eeDouble key with key_kind persisted & returned in KeyMetaDto.
    let e2ee_key_id = Id::now_v7();
    let e2ee_key_ver_id = Id::now_v7();
    let e2ee_key_inner_ct = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&client_dek),
        &HeaderExt {
            dek_id: Some(client_dek_id),
            dek_epoch: Some(1),
            ..HeaderExt::default()
        },
        &ContextAad::secret_version(
            tenant_id,
            e2ee_vault.id,
            VaultSecretKind::Key,
            e2ee_key_id,
            e2ee_key_ver_id,
            1,
            client_dek_id,
            1,
        )
        .unwrap(),
        PayloadCodec::encode(&Payload::Key(
            generate_key(CoreKeyKind::Ed25519, KeyUsage::Ssh, "e2ee", false).unwrap(),
        ))
        .unwrap()
        .expose(),
    )
    .unwrap();
    let e2ee_key_inner_meta = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&client_dek),
        &HeaderExt::default(),
        &ContextAad::secret_metadata(
            tenant_id,
            e2ee_vault.id,
            None,
            VaultSecretKind::Key,
            e2ee_key_id,
            1,
            1,
        )
        .unwrap(),
        PayloadCodec::encode(&Payload::SecretMetadata(SecretMetadataBody {
            path: VaultPath::parse("ssh/e2ee-ed").unwrap(),
            folder_id: None,
            title: SecretText::new("E2EE Key"),
            tags: vec![],
            summary: SecretText::new(""),
        }))
        .unwrap()
        .expose(),
    )
    .unwrap();
    let (st, e2ee_key_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/keys", e2ee_vault.id),
            &serde_json::to_string(&CreateSecretRequestDto {
                id: Some(e2ee_key_id),
                version_id: Some(e2ee_key_ver_id),
                secret_kind: VaultSecretKind::Key,
                path: "ssh/e2ee-ed".to_owned(),
                folder_id: None,
                title: None,
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: None,
                inner_ciphertext: Some(Base64Bytes(e2ee_key_inner_ct)),
                inner_metadata_cipher: Some(Base64Bytes(e2ee_key_inner_meta)),
                dek_id: Some(client_dek_id),
                dek_epoch: Some(1),
                key_meta: Some(KeyMetaInputDto {
                    key_usage: KeyUsage::Ssh,
                    key_kind: Some(CoreKeyKind::Ed25519),
                    visibility: KeyVisibility::Private,
                    algorithm: "ed25519".to_owned(),
                    fingerprint: "c".repeat(64),
                    public_blob: Some(Base64Bytes(b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5".to_vec())),
                    comment: Some("e2ee".to_owned()),
                }),
                cert_meta: None,
                login_index: vec![],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{e2ee_key_body}");
    let (st, e2ee_key_det_body) = owner
        .req(
            Method::GET,
            &format!("/api/v1/vaults/{}/keys/{}", e2ee_vault.id, e2ee_key_id),
            "",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{e2ee_key_det_body}");
    let e2ee_key_det: SecretDetailDto = serde_json::from_str(&e2ee_key_det_body).unwrap();
    assert_eq!(
        e2ee_key_det.key_meta.as_ref().and_then(|k| k.key_kind),
        Some(CoreKeyKind::Ed25519)
    );
    assert_eq!(e2ee_key_det.secret.key_kind, Some(CoreKeyKind::Ed25519));

    // Reject incompatible key_kind vs key_usage in ClientE2eeDouble.
    let (st, _) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/keys", e2ee_vault.id),
            &serde_json::to_string(&CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Key,
                path: "ssh/bad-kind".to_owned(),
                folder_id: None,
                title: None,
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: None,
                inner_ciphertext: Some(Base64Bytes(vec![0x11u8; 80])),
                inner_metadata_cipher: Some(Base64Bytes(vec![0x22u8; 80])),
                dek_id: Some(client_dek_id),
                dek_epoch: Some(1),
                key_meta: Some(KeyMetaInputDto {
                    key_usage: KeyUsage::Ssh,
                    key_kind: Some(CoreKeyKind::Symmetric256),
                    visibility: KeyVisibility::Private,
                    algorithm: "ed25519".to_owned(),
                    fingerprint: "c".repeat(64),
                    public_blob: None,
                    comment: None,
                }),
                cert_meta: None,
                login_index: vec![],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 4b. ClientE2eeDouble update_folder: icon_id update allowed, and OuterServerDek slot ID matches epoch 1
    // even after a newer OuterServerDek epoch 2 slot exists on the vault!
    let e2ee_folder_id = Id::now_v7();
    let inner_lbl1 = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&client_dek),
        &HeaderExt::default(),
        &ContextAad::folder_label(tenant_id, e2ee_vault.id, e2ee_folder_id, 1, 1).unwrap(),
        PayloadCodec::encode(&Payload::FolderLabel(FolderLabelBody {
            name: SecretText::new("Apps"),
            icon: SecretText::new(""),
            notes: SecretText::new(""),
        }))
        .unwrap()
        .expose(),
    )
    .unwrap();
    let (st, e2ee_f_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/folders", e2ee_vault.id),
            &serde_json::to_string(&vaelguard_core::api::CreateFolderRequestDto {
                id: Some(e2ee_folder_id),
                parent_id: None,
                name: None,
                icon: None,
                notes: None,
                inner_label_cipher: Some(Base64Bytes(inner_lbl1)),
                dek_epoch: Some(1),
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{e2ee_f_body}");
    let e2ee_f: FolderDto = serde_json::from_str(&e2ee_f_body).unwrap();

    // Add a descendant item inside e2ee_folder_id at epoch 1.
    let e2ee_f_item_id = Id::now_v7();
    let e2ee_f_ver_id = Id::now_v7();
    let inner_f_ct1 = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&client_dek),
        &HeaderExt {
            dek_id: Some(client_dek_id),
            dek_epoch: Some(1),
            ..HeaderExt::default()
        },
        &ContextAad::secret_version(
            tenant_id,
            e2ee_vault.id,
            VaultSecretKind::Secret,
            e2ee_f_item_id,
            e2ee_f_ver_id,
            1,
            client_dek_id,
            1,
        )
        .unwrap(),
        PayloadCodec::encode(&Payload::Secret(SecretBody::Opaque(
            SecretBytes::from_slice(b"e2ee-db-pw"),
        )))
        .unwrap()
        .expose(),
    )
    .unwrap();
    let inner_f_meta1 = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&client_dek),
        &HeaderExt::default(),
        &ContextAad::secret_metadata(
            tenant_id,
            e2ee_vault.id,
            Some(e2ee_folder_id),
            VaultSecretKind::Secret,
            e2ee_f_item_id,
            1,
            1,
        )
        .unwrap(),
        PayloadCodec::encode(&Payload::SecretMetadata(SecretMetadataBody {
            path: VaultPath::parse("apps/db").unwrap(),
            folder_id: Some(e2ee_folder_id),
            title: SecretText::new("DB"),
            tags: vec![],
            summary: SecretText::new(""),
        }))
        .unwrap()
        .expose(),
    )
    .unwrap();
    let (st, e2ee_fi_body) = owner
        .req(
            Method::POST,
            &format!("/api/v1/vaults/{}/secrets", e2ee_vault.id),
            &serde_json::to_string(&CreateSecretRequestDto {
                id: Some(e2ee_f_item_id),
                version_id: Some(e2ee_f_ver_id),
                secret_kind: VaultSecretKind::Secret,
                path: "apps/db".to_owned(),
                folder_id: Some(e2ee_folder_id),
                title: None,
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: None,
                inner_ciphertext: Some(Base64Bytes(inner_f_ct1)),
                inner_metadata_cipher: Some(Base64Bytes(inner_f_meta1)),
                dek_id: Some(client_dek_id),
                dek_epoch: Some(1),
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{e2ee_fi_body}");
    let e2ee_fi: SecretSummaryDto = serde_json::from_str(&e2ee_fi_body).unwrap();

    // Rotate OuterServerDek on the vault to epoch 2 (with a distinct outer_dek_id) while leaving
    // e2ee_f and e2ee_fi at outer_dek_epoch = 1.
    let epoch2_outer_dek_id = Id::now_v7();
    let epoch2_outer_dek = KeyBytes::new([0x77u8; 32]);
    let epoch2_outer_slot_id = Id::now_v7();
    {
        use neotales_dbapi::{QueryOptions, SqlitePool as _};
        let store = vaelguard_store::sqlite::open_with_options(
            &db,
            vaelguard_store::sqlite::OpenOptions {
                store_kind: vaelguard_core::StoreKind::Server,
                ..vaelguard_store::sqlite::OpenOptions::default()
            },
        )
        .await
        .unwrap();
        let now = floor_micros(Timestamp::now_utc()).unwrap();
        let wrapped2 = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(&server_kek),
            &HeaderExt {
                kek_id: Some("default".to_owned()),
                dek_id: Some(epoch2_outer_dek_id),
                dek_epoch: Some(2),
                slot_id: Some(epoch2_outer_slot_id),
                ..HeaderExt::default()
            },
            &ContextAad::key_slot(
                tenant_id,
                e2ee_vault.id,
                SlotLayer::OuterServerDek,
                epoch2_outer_slot_id,
                epoch2_outer_dek_id,
                2,
                PrincipalKind::ServerKek,
                Id::nil(),
                None,
            )
            .unwrap(),
            PayloadCodec::encode(&Payload::WrappedDek(WrappedDekBody {
                dek: epoch2_outer_dek,
            }))
            .unwrap()
            .expose(),
        )
        .unwrap();
        let mut sess = store.provider().acquire_sqlite_async().await.unwrap();
        let params = [
            neotales_dbapi::Parameter::new(
                neotales_dbapi::DbType::Bytes,
                neotales_dbapi::Value::Bytes(epoch2_outer_dek_id.as_bytes().to_vec()),
            )
            .unwrap(),
            neotales_dbapi::Parameter::new(
                neotales_dbapi::DbType::Bytes,
                neotales_dbapi::Value::Bytes(e2ee_vault.id.as_bytes().to_vec()),
            )
            .unwrap(),
        ];
        sess.execute_async(
            "UPDATE vault SET outer_dek_id = ?, outer_dek_epoch = 2 WHERE id = ?",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .unwrap();
        drop(sess);
        store
            .upsert_key_slot(
                &VaultKeySlot {
                    id: epoch2_outer_slot_id,
                    tenant_id,
                    vault_id: e2ee_vault.id,
                    slot_layer: SlotLayer::OuterServerDek,
                    dek_id: epoch2_outer_dek_id,
                    dek_epoch: 2,
                    principal_kind: PrincipalKind::ServerKek,
                    principal_id: Id::nil(),
                    recipient_key_id: None,
                    wrapped_dek: wrapped2,
                    status: KeyStatus::Active,
                    expires_at: None,
                    created_at: now,
                    updated_at: now,
                    revoked_at: None,
                    row_version: 1,
                },
                None,
            )
            .await
            .unwrap();
    }

    // Update ClientE2eeDouble folder icon ("shield") + inner label + descendant item.
    let inner_lbl2 = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&client_dek),
        &HeaderExt::default(),
        &ContextAad::folder_label(tenant_id, e2ee_vault.id, e2ee_folder_id, 1, 2).unwrap(),
        PayloadCodec::encode(&Payload::FolderLabel(FolderLabelBody {
            name: SecretText::new("Services"),
            icon: SecretText::new("shield"),
            notes: SecretText::new(""),
        }))
        .unwrap()
        .expose(),
    )
    .unwrap();
    let inner_f_meta2 = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&client_dek),
        &HeaderExt::default(),
        &ContextAad::secret_metadata(
            tenant_id,
            e2ee_vault.id,
            Some(e2ee_folder_id),
            VaultSecretKind::Secret,
            e2ee_f_item_id,
            1,
            2,
        )
        .unwrap(),
        PayloadCodec::encode(&Payload::SecretMetadata(SecretMetadataBody {
            path: VaultPath::parse("services/db").unwrap(),
            folder_id: Some(e2ee_folder_id),
            title: SecretText::new("DB"),
            tags: vec![],
            summary: SecretText::new(""),
        }))
        .unwrap()
        .expose(),
    )
    .unwrap();
    let (st, upd_e2ee_f_body) = owner
        .req(
            Method::PUT,
            &format!("/api/v1/vaults/{}/folders/{}", e2ee_vault.id, e2ee_f.id),
            &serde_json::to_string(&UpdateFolderRequestDto {
                expected_row_version: e2ee_f.row_version,
                parent_id: ParentIdPatch::Keep,
                name: None,
                icon: Some("shield".to_owned()),
                notes: None,
                inner_label_cipher: Some(Base64Bytes(inner_lbl2)),
                descendant_items: vec![UpdateFolderCascadeItemDto {
                    secret_id: e2ee_fi.id,
                    new_path: "services/db".to_owned(),
                    inner_metadata_cipher: Base64Bytes(inner_f_meta2),
                    expected_row_version: e2ee_fi.row_version,
                }],
            })
            .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{upd_e2ee_f_body}");
    let upd_e2ee_f: FolderDto = serde_json::from_str(&upd_e2ee_f_body).unwrap();
    assert_eq!(upd_e2ee_f.icon.as_deref(), Some("shield"));

    // Verify stored outer envelopes for folder and item carry epoch 1's outer_dek_id (NOT epoch 2's)!
    let store = vaelguard_store::sqlite::open_with_options(
        &db,
        vaelguard_store::sqlite::OpenOptions {
            store_kind: vaelguard_core::StoreKind::Server,
            ..vaelguard_store::sqlite::OpenOptions::default()
        },
    )
    .await
    .unwrap();
    let stored_f = store
        .get_folder(tenant_id, e2ee_vault.id, e2ee_folder_id)
        .await
        .unwrap();
    let f_hdr = VgEnvelope::parse_header(
        &stored_f.label_cipher,
        KeyKind::SymmetricKey,
        &OpenLimits::standard(),
    )
    .unwrap();
    assert_eq!(f_hdr.header_ext.dek_id, Some(epoch1_outer_dek_id));
    assert_eq!(f_hdr.header_ext.dek_epoch, Some(1));
    let stored_i = store
        .get_secret(tenant_id, e2ee_vault.id, e2ee_f_item_id)
        .await
        .unwrap();
    let i_hdr = VgEnvelope::parse_header(
        &stored_i.metadata_cipher,
        KeyKind::SymmetricKey,
        &OpenLimits::standard(),
    )
    .unwrap();
    assert_eq!(i_hdr.header_ext.dek_id, Some(epoch1_outer_dek_id));
    assert_eq!(i_hdr.header_ext.dek_epoch, Some(1));
}

async fn me_user_id(client: &mut TestClient) -> Id {
    let (_, body) = client.req(Method::GET, "/api/v1/me", "").await;
    serde_json::from_str::<MeResponseDto>(&body)
        .unwrap()
        .user_id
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
