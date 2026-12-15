//! Offline HTTP/provider integration tests. No live database/cloud credentials.
#![allow(clippy::too_many_lines)]
use async_trait::async_trait;
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use tower::ServiceExt as _;
use vaelguard_core::{Id, KeyBytes, Timestamp};
use vaelguard_jit::{
    JitError, SecretText, TargetConfig, TargetProvider,
    cloud::{AwsCredentials, CloudHttpRequest, CloudHttpResponse, CloudTokenExchanger},
    db::{DbExecutor, DbStatement},
};
use vaelguard_server::{
    BuiltApp, Settings, app_with_handles,
    jit_service::{CloudCredentialSource, CloudSourceCredentials},
};
use vaelguard_store::ext::jit::{JitLease, JitStore};
use zeroize::Zeroizing;

const PASSWORD: &str = "jit-offline-fixture-passphrase-123";
#[derive(Clone)]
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
    async fn raw(&mut self, method: Method, path: &str, body: Value) -> (StatusCode, Vec<u8>) {
        let mut req = Request::builder()
            .method(method.clone())
            .uri(path)
            .header("host", "127.0.0.1:8787")
            .header("content-type", "application/json")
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
            req = req
                .header("origin", "http://127.0.0.1:8787")
                .header("x-csrf-token", &self.csrf);
        }
        let response = self
            .app
            .clone()
            .oneshot(
                req.body(Body::from(if body.is_null() {
                    String::new()
                } else {
                    body.to_string()
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        for cookie in response.headers().get_all(header::SET_COOKIE) {
            let pair = cookie.to_str().unwrap().split(';').next().unwrap();
            if let Some(v) = pair.strip_prefix("neotales.session=") {
                self.session = v.into();
            }
            if let Some(v) = pair.strip_prefix("neotales.csrf=") {
                self.csrf = v.into();
            }
        }
        if path.starts_with("/api/v1") {
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        }
        (
            response.status(),
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
    }
    async fn req(
        &mut self,
        method: Method,
        path: &str,
        body: Value,
        expected: StatusCode,
    ) -> Value {
        let (status, bytes) = self.raw(method, path, body).await;
        // Do not include successful credential response bodies in diagnostics.
        assert_eq!(status, expected, "{path}");
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    }
    async fn login(&mut self, email: &str) {
        self.raw(Method::GET, "/session", Value::Null).await;
        self.req(
            Method::POST,
            "/sign-in",
            json!({"email":email,"password":PASSWORD}),
            StatusCode::OK,
        )
        .await;
    }
}
async fn fixture() -> (tempfile::TempDir, BuiltApp, Client) {
    let dir = canonical_tempdir().unwrap();
    let built = app_with_handles(
        Settings::new(dir.path().join("jit.sqlite"))
            .with_key([31; 32])
            .with_admin("owner@jit.test", PASSWORD)
            .with_initial_vault_kek(KeyBytes::new([23; 32])),
    )
    .await
    .unwrap();
    let mut admin = Client::new(built.router.clone());
    admin.login("owner@jit.test").await;
    // JIT does not inherit administrator rights when there are no named policies.
    admin
        .req(
            Method::GET,
            "/api/v1/jit/targets",
            Value::Null,
            StatusCode::FORBIDDEN,
        )
        .await;
    admin.req(Method::POST,"/api/v1/policies",json!({"name":"root","bind_caller":true,
        "document":{"version":1,"rules":[rule(json!(["*"]),json!(["admin","read","jit_request","jit_approve","jit_revoke","issue_cert","sign","revoke_cert"]))]}}),StatusCode::CREATED).await;
    (dir, built, admin)
}
fn rule(targets: Value, caps: Value) -> Value {
    // Mark 2 PolicyRule has deny_unknown_fields and every field is required.
    let mut rule = json!({"effect":"allow","targets":[],"entry_ids":[],"path_patterns":[],"kinds":["*"],"capabilities":[],"secret_ids":[],"secret_types":[],"all_tags":[],"field_keys":[],"field_ids":[]});
    rule["targets"] = targets;
    rule["capabilities"] = caps;
    rule
}
fn id(v: &Value) -> Id {
    v.as_str().unwrap().parse().unwrap()
}
fn db_config(kind: &str) -> Value {
    json!({"max_ttl_secs":3600,"provider":{"kind":kind,"config":{"endpoint_id":"testdb","database":"appdb","grant_roles":["readonly"]}}})
}
async fn target(admin: &mut Client, name: &str, config: Value, approval: bool) -> Value {
    admin.req(Method::POST,"/api/v1/jit/targets",json!({"name":name,"config":config,"credential_env":"JIT_TEST_DATABASE_URL","approval_required":approval}),StatusCode::CREATED).await
}
struct MockDb {
    store: JitStore,
    tenant: Id,
    fail: AtomicBool,
    fail_revoke: AtomicBool,
    disable_target: AtomicBool,
    provision: AtomicUsize,
    revocations: AtomicUsize,
    names: Mutex<Vec<String>>,
}
impl MockDb {
    fn new(built: &BuiltApp, tenant: Id) -> Arc<Self> {
        Arc::new(Self {
            store: built.vault_state.ext.jit_store(),
            tenant,
            fail: AtomicBool::new(false),
            fail_revoke: AtomicBool::new(false),
            disable_target: AtomicBool::new(false),
            provision: AtomicUsize::new(0),
            revocations: AtomicUsize::new(0),
            names: Mutex::new(Vec::new()),
        })
    }
}
#[async_trait]
impl DbExecutor for MockDb {
    async fn execute(&self, statements: &[DbStatement]) -> Result<(), JitError> {
        let revoking = statements.iter().any(|s| {
            s.sql.contains("DROP ROLE IF EXISTS")
                || s.sql.starts_with("DROP USER")
                || s.sql.starts_with("IF EXISTS")
        });
        if revoking {
            self.revocations.fetch_add(1, Ordering::SeqCst);
            if self.fail_revoke.load(Ordering::SeqCst) {
                return Err(JitError::Database);
            }
            return Ok(());
        }
        let rows = self
            .store
            .list::<JitLease>(self.tenant, None, 500)
            .await
            .unwrap();
        let row = rows
            .iter()
            .find(|row| {
                row.status == "pending"
                    && statements.iter().any(|s| {
                        s.sql.contains(&row.external_username)
                            || s.parameters
                                .iter()
                                .any(|p| p.expose() == row.external_username)
                    })
            })
            .expect("committed pending row before provisioning");
        self.names
            .lock()
            .unwrap()
            .push(row.external_username.clone());
        self.provision.fetch_add(1, Ordering::SeqCst);
        if self.disable_target.swap(false, Ordering::SeqCst) {
            // Successful provider call whose response arrives after its TTL:
            // activation must fail and still compensate.
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
        if self.fail.swap(false, Ordering::SeqCst) {
            Err(JitError::Database)
        } else {
            Ok(())
        }
    }
}
#[tokio::test]
async fn db_pending_compensation_activation_failure_manual_revoke_and_reaper() {
    let (_dir, built, mut admin) = fixture().await;
    let t = target(&mut admin, "database", db_config("postgres"), false).await;
    let tenant = id(&t["scope_id"]);
    let db = MockDb::new(&built, tenant);
    built
        .vault_state
        .ext
        .jit
        .set_db_executor(db.clone())
        .unwrap();
    let url = format!("/api/v1/jit/targets/{}/issue", t["id"].as_str().unwrap());
    let issued = admin
        .req(
            Method::POST,
            &url,
            json!({"ttl_secs":60}),
            StatusCode::CREATED,
        )
        .await;
    assert!(issued["secret"].as_str().unwrap().len() >= 40);
    assert_eq!(db.provision.load(Ordering::SeqCst), 1);
    let leases = admin
        .req(
            Method::GET,
            "/api/v1/jit/leases",
            Value::Null,
            StatusCode::OK,
        )
        .await;
    assert!(
        !leases
            .to_string()
            .contains(issued["secret"].as_str().unwrap())
    );
    for field in [
        "secret",
        "credential_hash",
        "certificate",
        "access_key_id",
        "secret_access_key",
        "session_token",
    ] {
        assert!(leases[0].get(field).is_none());
    }
    let revoke = format!(
        "/api/v1/jit/leases/{}",
        issued["lease"]["id"].as_str().unwrap()
    );
    admin
        .req(Method::DELETE, &revoke, Value::Null, StatusCode::OK)
        .await;
    admin
        .req(Method::DELETE, &revoke, Value::Null, StatusCode::OK)
        .await;
    assert_eq!(db.revocations.load(Ordering::SeqCst), 1);
    db.fail.store(true, Ordering::SeqCst);
    admin
        .req(
            Method::POST,
            &url,
            json!({"ttl_secs":60}),
            StatusCode::FORBIDDEN,
        )
        .await;
    assert!(db.revocations.load(Ordering::SeqCst) >= 2);
    let store = built.vault_state.ext.jit_store();
    let rows = store.list::<JitLease>(tenant, None, 500).await.unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.status == "revoked"));
    db.fail.store(true, Ordering::SeqCst);
    db.fail_revoke.store(true, Ordering::SeqCst);
    admin
        .req(
            Method::POST,
            &url,
            json!({"ttl_secs":60}),
            StatusCode::FORBIDDEN,
        )
        .await;
    assert_eq!(
        store
            .list::<JitLease>(tenant, None, 500)
            .await
            .unwrap()
            .iter()
            .filter(|r| r.status == "pending")
            .count(),
        1
    );
    db.fail_revoke.store(false, Ordering::SeqCst);
    let future = Timestamp::now_utc() + time::Duration::hours(2);
    assert_eq!(
        built
            .vault_state
            .ext
            .jit
            .reap_once(&built.vault_state, future)
            .await
            .unwrap(),
        1
    );
    admin
        .req(
            Method::POST,
            &url,
            json!({"ttl_secs":60}),
            StatusCode::CREATED,
        )
        .await;
    assert_eq!(
        built
            .vault_state
            .ext
            .jit
            .reap_once(&built.vault_state, future)
            .await
            .unwrap(),
        1
    );
    assert!(
        store
            .list::<JitLease>(tenant, None, 500)
            .await
            .unwrap()
            .iter()
            .any(|r| r.status == "expired")
    );
    let activefail = target(&mut admin, "activation", db_config("postgres"), false).await;
    db.disable_target.store(true, Ordering::SeqCst);
    admin
        .req(
            Method::POST,
            &format!(
                "/api/v1/jit/targets/{}/issue",
                activefail["id"].as_str().unwrap()
            ),
            json!({"ttl_secs":1}),
            StatusCode::BAD_REQUEST,
        )
        .await;
    assert!(
        store
            .list::<JitLease>(tenant, None, 500)
            .await
            .unwrap()
            .iter()
            .filter(|r| r.target_id == id(&activefail["id"]))
            .all(|r| r.status == "revoked")
    );
    // Every DB template family goes through the same durable service.
    for provider in ["mysql", "mariadb", "mssql"] {
        let t = target(&mut admin, provider, db_config(provider), false).await;
        admin
            .req(
                Method::POST,
                &format!("/api/v1/jit/targets/{}/issue", t["id"].as_str().unwrap()),
                json!({"ttl_secs":60}),
                StatusCode::CREATED,
            )
            .await;
    }
    admin
        .req(
            Method::GET,
            "/api/v1/audit/verify",
            Value::Null,
            StatusCode::OK,
        )
        .await;
}

async fn member(admin: &mut Client, email: &str) -> (Value, Value) {
    let u = admin
        .req(
            Method::POST,
            "/sign-up",
            json!({"email":email,"password":PASSWORD}),
            StatusCode::CREATED,
        )
        .await;
    let uid = u["user"]["id"].clone();
    let m = admin
        .req(
            Method::POST,
            "/memberships",
            json!({"user_id":uid,"status":"active"}),
            StatusCode::CREATED,
        )
        .await;
    admin
        .req(
            Method::POST,
            &format!("/api/v1/members/{}/roles", uid.as_str().unwrap()),
            json!({"role":"member"}),
            StatusCode::NO_CONTENT,
        )
        .await;
    (uid, m["id"].clone())
}
#[tokio::test]
async fn approval_single_use_self_approval_and_user_group_policy_gates() {
    let (_dir, built, mut admin) = fixture().await;
    let t = target(&mut admin, "approveddb", db_config("postgres"), true).await;
    let db = MockDb::new(&built, id(&t["scope_id"]));
    built
        .vault_state
        .ext
        .jit
        .set_db_executor(db.clone())
        .unwrap();
    let tid = t["id"].as_str().unwrap();
    // The requester has approval capability too: self-approval must still fail.
    let r = admin
        .req(
            Method::POST,
            &format!("/api/v1/jit/targets/{tid}/requests"),
            json!({"reason":"maintenance","requested_ttl_secs":60}),
            StatusCode::CREATED,
        )
        .await;
    let rid = r["id"].as_str().unwrap();
    admin
        .req(
            Method::POST,
            &format!("/api/v1/jit/requests/{rid}/approve"),
            json!({}),
            StatusCode::FORBIDDEN,
        )
        .await;
    let (approver, _) = member(&mut admin, "approver@jit.test").await;
    let (user, _) = member(&mut admin, "requester@jit.test").await;
    let (_, membership) = member(&mut admin, "group@jit.test").await;
    member(&mut admin, "denied@jit.test").await;
    let approve_policy = admin
        .req(
            Method::POST,
            "/api/v1/policies",
            json!({"name":"approvers",
        "document":{"version":1,"rules":[rule(json!(["backend:jit"]),json!(["jit_approve"]))]}}),
            StatusCode::CREATED,
        )
        .await;
    admin
        .req(
            Method::POST,
            &format!(
                "/api/v1/policies/{}/bindings",
                approve_policy["id"].as_str().unwrap()
            ),
            json!({"principal_kind":"user","principal_id":approver}),
            StatusCode::CREATED,
        )
        .await;
    let mut approver = Client::new(built.router.clone());
    approver.login("approver@jit.test").await;
    approver
        .req(
            Method::POST,
            &format!("/api/v1/jit/requests/{rid}/approve"),
            json!({}),
            StatusCode::OK,
        )
        .await;
    let url = format!("/api/v1/jit/targets/{tid}/issue");
    // An approval cannot be used by another principal.
    approver
        .req(
            Method::POST,
            &url,
            json!({"ttl_secs":60,"request_id":rid}),
            StatusCode::FORBIDDEN,
        )
        .await;
    admin
        .req(
            Method::POST,
            &url,
            json!({"ttl_secs":61,"request_id":rid}),
            StatusCode::FORBIDDEN,
        )
        .await;
    admin
        .req(
            Method::POST,
            &url,
            json!({"ttl_secs":60,"request_id":rid}),
            StatusCode::CREATED,
        )
        .await;
    admin
        .req(
            Method::POST,
            &url,
            json!({"ttl_secs":60,"request_id":rid}),
            StatusCode::CONFLICT,
        )
        .await;
    let concurrent = admin
        .req(
            Method::POST,
            &format!("/api/v1/jit/targets/{tid}/requests"),
            json!({"reason":"concurrent issuance","requested_ttl_secs":60}),
            StatusCode::CREATED,
        )
        .await;
    approver
        .req(
            Method::POST,
            &format!(
                "/api/v1/jit/requests/{}/approve",
                concurrent["id"].as_str().unwrap()
            ),
            json!({}),
            StatusCode::OK,
        )
        .await;
    let mut duplicate = admin.clone();
    let body = json!({"ttl_secs":60,"request_id":concurrent["id"]});
    let (one, two) = tokio::join!(
        admin.raw(Method::POST, &url, body.clone()),
        duplicate.raw(Method::POST, &url, body)
    );
    assert!(
        (one.0 == StatusCode::CREATED && two.0 == StatusCode::CONFLICT)
            || (two.0 == StatusCode::CREATED && one.0 == StatusCode::CONFLICT)
    );
    assert_eq!(db.provision.load(Ordering::SeqCst), 2);
    let group = admin
        .req(
            Method::POST,
            "/groups",
            json!({"name":"jit-requesters"}),
            StatusCode::CREATED,
        )
        .await;
    admin
        .req(
            Method::POST,
            &format!("/groups/{}/members", group["id"].as_str().unwrap()),
            json!({"membership_id":membership}),
            StatusCode::NO_CONTENT,
        )
        .await;
    let policy = admin.req(Method::POST,"/api/v1/policies",json!({"name":"requesters",
        "document":{"version":1,"rules":[rule(json!(["backend:jit"]),json!(["read","jit_request"]))]}}),StatusCode::CREATED).await;
    for binding in [
        json!({"principal_kind":"user","principal_id":user}),
        json!({"principal_kind":"group","principal_id":group["id"]}),
    ] {
        admin
            .req(
                Method::POST,
                &format!(
                    "/api/v1/policies/{}/bindings",
                    policy["id"].as_str().unwrap()
                ),
                binding,
                StatusCode::CREATED,
            )
            .await;
    }
    for email in ["requester@jit.test", "group@jit.test"] {
        let mut requester = Client::new(built.router.clone());
        requester.login(email).await;
        let r = requester
            .req(
                Method::POST,
                &format!("/api/v1/jit/targets/{tid}/requests"),
                json!({"reason":"support","requested_ttl_secs":60}),
                StatusCode::CREATED,
            )
            .await;
        requester
            .req(
                Method::POST,
                &format!("/api/v1/jit/requests/{}/approve", r["id"].as_str().unwrap()),
                json!({}),
                StatusCode::FORBIDDEN,
            )
            .await;
        requester
            .req(
                Method::POST,
                &format!("/api/v1/jit/requests/{}/deny", r["id"].as_str().unwrap()),
                json!({}),
                StatusCode::FORBIDDEN,
            )
            .await;
        requester
            .req(
                Method::DELETE,
                &format!("/api/v1/jit/targets/{tid}"),
                Value::Null,
                StatusCode::FORBIDDEN,
            )
            .await;
        approver
            .req(
                Method::POST,
                &format!("/api/v1/jit/requests/{}/approve", r["id"].as_str().unwrap()),
                json!({}),
                StatusCode::OK,
            )
            .await;
        requester
            .req(
                Method::POST,
                &url,
                json!({"ttl_secs":60,"request_id":r["id"]}),
                StatusCode::CREATED,
            )
            .await;
        requester
            .req(
                Method::POST,
                &url,
                json!({"ttl_secs":60,"request_id":r["id"]}),
                StatusCode::CONFLICT,
            )
            .await;
    }
    let mut denied = Client::new(built.router.clone());
    denied.login("denied@jit.test").await;
    denied
        .req(
            Method::POST,
            &format!("/api/v1/jit/targets/{tid}/requests"),
            json!({"reason":"support","requested_ttl_secs":60}),
            StatusCode::FORBIDDEN,
        )
        .await;
    denied
        .req(
            Method::GET,
            "/api/v1/jit/leases",
            Value::Null,
            StatusCode::FORBIDDEN,
        )
        .await;
    let denied_request = admin
        .req(
            Method::POST,
            &format!("/api/v1/jit/targets/{tid}/requests"),
            json!({"reason":"denied","requested_ttl_secs":60}),
            StatusCode::CREATED,
        )
        .await;
    approver
        .req(
            Method::POST,
            &format!(
                "/api/v1/jit/requests/{}/deny",
                denied_request["id"].as_str().unwrap()
            ),
            json!({}),
            StatusCode::OK,
        )
        .await;
    admin
        .req(
            Method::POST,
            &url,
            json!({"ttl_secs":60,"request_id":denied_request["id"]}),
            StatusCode::CONFLICT,
        )
        .await;
}

struct Sources;

#[tokio::test]
async fn automatic_cleanup_rechecks_eligibility_and_manual_cleanup_reloads_stale_rows() {
    let (_dir, built, mut admin) = fixture().await;
    let target = target(&mut admin, "recoveryrace", db_config("postgres"), false).await;
    let tenant = id(&target["scope_id"]);
    let db = MockDb::new(&built, tenant);
    built
        .vault_state
        .ext
        .jit
        .set_db_executor(db.clone())
        .unwrap();
    let store = built.vault_state.ext.jit_store();
    let now = vaelguard_core::floor_micros(Timestamp::now_utc()).unwrap();
    let created = now - time::Duration::seconds(40);
    let pending = JitLease {
        id: Id::now_v7(),
        scope_id: tenant,
        target_id: id(&target["id"]),
        request_id: None,
        endpoint_fingerprint: None,
        principal_kind: "user".into(),
        principal_id: Id::now_v7(),
        external_username: vaelguard_jit::generate_username().unwrap(),
        lease_kind: "postgres".into(),
        ssh_ca_id: None,
        ssh_cert_serial: None,
        expires_at: created + time::Duration::seconds(60),
        revoked_at: None,
        status: "pending".into(),
        credential_hash: [0; 32],
        created_at: created,
        updated_at: created,
        row_version: 0,
    };
    store.reserve(&pending, 60).await.unwrap();
    assert_eq!(store.overdue(now, None).await.unwrap().len(), 1);
    // Activation wins after selection, before the reaper's claim.
    store
        .activate(&pending, [7; 32], pending.expires_at, now)
        .await
        .unwrap();
    assert!(
        !store
            .request_cleanup(tenant, pending.id, now, Some(now))
            .await
            .unwrap()
    );
    let active: JitLease = store.get(tenant, pending.id).await.unwrap();
    assert_eq!(active.status, "active");
    assert!(active.revoked_at.is_none());
    // Explicit revocation receives the OLD pending snapshot and must reload it.
    built
        .vault_state
        .ext
        .jit
        .revoke(built.vault_state.clone(), pending.clone())
        .await
        .unwrap();
    let revoked: JitLease = store.get(tenant, pending.id).await.unwrap();
    assert_eq!(revoked.status, "revoked");
    assert_eq!(revoked.credential_hash, [7; 32]);
    assert_eq!(db.revocations.load(Ordering::SeqCst), 1);
}

impl CloudCredentialSource for Sources {
    fn credentials(&self, c: &TargetConfig) -> Result<CloudSourceCredentials, JitError> {
        if matches!(c.provider(), TargetProvider::AwsSts(_)) {
            Ok(CloudSourceCredentials::Aws(AwsCredentials {
                access_key_id: SecretText::new(Zeroizing::new("OFFLINEFIXTURE".into())),
                secret_access_key: vaelguard_jit::generate_password()?,
                session_token: None,
            }))
        } else {
            Ok(CloudSourceCredentials::Token(
                vaelguard_jit::generate_password()?,
            ))
        }
    }
}
struct CloudMock {
    store: JitStore,
    tenant: Id,
    calls: AtomicUsize,
}
#[async_trait]
impl CloudTokenExchanger for CloudMock {
    async fn send(&self, req: CloudHttpRequest) -> Result<CloudHttpResponse, JitError> {
        assert!(
            self.store
                .list::<JitLease>(self.tenant, None, 500)
                .await
                .unwrap()
                .iter()
                .any(|r| r.status == "pending")
        );
        self.calls.fetch_add(1, Ordering::SeqCst);
        let expiry = (Timestamp::now_utc() + time::Duration::seconds(30))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        let response = if req.url.contains("amazonaws.com") {
            json!({"Credentials":{"AccessKeyId":"offline-access-key","SecretAccessKey":"offline-secret-key","SessionToken":"offline-session-token","Expiration":expiry}})
        } else if req.url.contains("googleapis.com") {
            json!({"accessToken":"offline-gcp-token","expireTime":expiry})
        } else {
            json!({"access_token":"offline-azure-token","expires_in":30,"token_type":"Bearer"})
        };
        Ok(CloudHttpResponse {
            status: 200,
            body: Zeroizing::new(serde_json::to_vec(&response).unwrap()),
        })
    }
}
#[tokio::test]
async fn three_cloud_exchanges_are_mocked_and_never_list_tokens() {
    let (_dir, built, mut admin) = fixture().await;
    let configs = [
        (
            "aws",
            json!({"max_ttl_secs":3600,"provider":{"kind":"aws_sts","config":{"region":"us-east-1","role_arn":"arn:aws:iam::123456789012:role/readonly"}}}),
        ),
        (
            "gcp",
            json!({"max_ttl_secs":3600,"provider":{"kind":"gcp_iam","config":{"service_account":"readonly@project.iam.gserviceaccount.com","scopes":["https://www.googleapis.com/auth/cloud-platform.read-only"],"bearer_env":"JIT_GCP_BEARER"}}}),
        ),
        (
            "azure",
            json!({"max_ttl_secs":3600,"provider":{"kind":"azure_oidc","config":{"authority_host":"login.microsoftonline.com","tenant":Id::now_v7(),"client_id":Id::now_v7(),"scopes":["https://management.azure.com/.default"],"credential_env":"JIT_AZURE_SECRET","federated":false}}}),
        ),
    ];
    let first = target(&mut admin, configs[0].0, configs[0].1.clone(), false).await;
    let cloud = Arc::new(CloudMock {
        store: built.vault_state.ext.jit_store(),
        tenant: id(&first["scope_id"]),
        calls: AtomicUsize::new(0),
    });
    built
        .vault_state
        .ext
        .jit
        .set_cloud_exchanger(cloud.clone())
        .unwrap();
    built
        .vault_state
        .ext
        .jit
        .set_cloud_source(Arc::new(Sources))
        .unwrap();
    for (index, (name, config)) in configs.into_iter().enumerate() {
        let t = if index == 0 {
            first.clone()
        } else {
            target(&mut admin, name, config, false).await
        };
        let issued = admin
            .req(
                Method::POST,
                &format!("/api/v1/jit/targets/{}/issue", t["id"].as_str().unwrap()),
                json!({"ttl_secs":900}),
                StatusCode::CREATED,
            )
            .await;
        if index == 0 {
            assert!(issued["session_token"].is_string());
            assert!(issued["secret_access_key"].is_string());
        } else {
            assert!(issued["secret"].is_string());
        }
        let list = admin
            .req(
                Method::GET,
                "/api/v1/jit/leases",
                Value::Null,
                StatusCode::OK,
            )
            .await;
        assert!(!list.to_string().contains("offline-"));
        admin
            .req(
                Method::DELETE,
                &format!(
                    "/api/v1/jit/leases/{}",
                    issued["lease"]["id"].as_str().unwrap()
                ),
                Value::Null,
                StatusCode::OK,
            )
            .await;
    }
    assert_eq!(cloud.calls.load(Ordering::SeqCst), 3);
}
#[tokio::test]
async fn vm_real_user_certificate_linked_to_lease_revoked_in_krl_and_locked_reaper_retries() {
    let (_dir, built, mut admin) = fixture().await;
    let ca = admin
        .req(
            Method::POST,
            "/api/v1/ssh-ca/cas",
            json!({"name":"jitca"}),
            StatusCode::CREATED,
        )
        .await;
    let ca_id = id(&ca["id"]);
    admin.req(Method::POST,&format!("/api/v1/ssh-ca/cas/{ca_id}/roles"),
        json!({"name":"jitrole","cert_type":"user","ttl_secs":120,"max_ttl_secs":300,"allowed_principals":["fixture"],"force_command":"uptime"}),StatusCode::CREATED).await;
    let config = json!({"max_ttl_secs":300,"provider":{"kind":"ssh_vm","config":{"ca_id":"jitca","role_id":"jitrole","principals":["fixture"],"force_command":"uptime"}}});
    let t = target(&mut admin, "virtualmachine", config, false).await;
    let subject = vaelguard_pki::create_ssh_ca(vaelguard_pki::CaAlgorithm::Ed25519, false).unwrap();
    let body = json!({"ttl_secs":60,"public_key":subject.public_key_line,"principals":["fixture"]});
    let url = format!("/api/v1/jit/targets/{}/issue", t["id"].as_str().unwrap());
    let issued = admin
        .req(Method::POST, &url, body.clone(), StatusCode::CREATED)
        .await;
    let blob = STANDARD
        .decode(issued["certificate"].as_str().unwrap())
        .unwrap();
    neotales_x509::ssh_cert::parse_certificate(&blob).unwrap();
    let tenant = id(&t["scope_id"]);
    let lease_id = id(&issued["lease"]["id"]);
    let stored: JitLease = built
        .vault_state
        .ext
        .jit_store()
        .get(tenant, lease_id)
        .await
        .unwrap();
    let ca_row: vaelguard_store::ext::pki::SshCa = built
        .vault_state
        .ext
        .pki()
        .get(tenant, ca_id)
        .await
        .unwrap();
    neotales_x509::ssh_cert::verify_certificate(
        &blob,
        neotales_x509::ssh_cert::CertificateType::User,
        "fixture",
        u64::try_from(stored.created_at.unix_timestamp()).unwrap(),
        &["force-command", "source-address"],
        &ca_row.public_key_wire,
    )
    .unwrap();
    assert_eq!(stored.ssh_ca_id, Some(ca_id));
    assert!(stored.ssh_cert_serial.is_some());
    admin
        .req(
            Method::DELETE,
            &format!("/api/v1/jit/leases/{lease_id}"),
            Value::Null,
            StatusCode::OK,
        )
        .await;
    let (_, krl) = admin
        .raw(
            Method::GET,
            &format!("/api/v1/ssh-ca/cas/{ca_id}/krl"),
            Value::Null,
        )
        .await;
    assert!(krl.starts_with(b"SSHKRL\n\0"));
    assert!(krl.ends_with(&stored.ssh_cert_serial.unwrap().to_be_bytes()));
    let second = admin
        .req(Method::POST, &url, body, StatusCode::CREATED)
        .await;
    let second_id = id(&second["lease"]["id"]);
    admin
        .req(
            Method::POST,
            "/api/v1/system/lock",
            json!({}),
            StatusCode::OK,
        )
        .await;
    let future = Timestamp::now_utc() + time::Duration::hours(1);
    assert_eq!(
        built
            .vault_state
            .ext
            .jit
            .reap_once(&built.vault_state, future)
            .await
            .unwrap(),
        0
    );
    admin
        .req(
            Method::GET,
            "/api/v1/jit/leases",
            Value::Null,
            StatusCode::SERVICE_UNAVAILABLE,
        )
        .await;
    admin
        .req(
            Method::POST,
            "/api/v1/system/unlock",
            json!({"kek_hex":hex::encode([23;32])}),
            StatusCode::OK,
        )
        .await;
    assert_eq!(
        built
            .vault_state
            .ext
            .jit
            .reap_once(&built.vault_state, future)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        built
            .vault_state
            .ext
            .jit_store()
            .get::<JitLease>(tenant, second_id)
            .await
            .unwrap()
            .status,
        "expired"
    );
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
