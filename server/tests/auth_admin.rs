//! The auth routes over a temporary store: bootstrap, session, and lists.

use axum::Router;
use axum::body::Body;
use axum::http::request::Builder;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use neotales_dbapi::{DbType, Parameter, Pool as _, QueryOptions, Value};
use serde_json::Value as Json;
use tower::ServiceExt;
use vaelx_auth::{Auth, Policy, hash_password};
use vaelx_auth_core::{AuthError, AuthStore as _, Id, MembershipStatus, Timestamp};

use vaelguard_server::{KEY_LEN, Settings, app_with};

/// A fresh 32-byte digest key for one temporary database.
fn random_key() -> [u8; KEY_LEN] {
    let mut key = [0u8; KEY_LEN];
    getrandom::fill(&mut key).expect("random key");
    key
}

/// A fresh password for one temporary account.
fn random_password() -> String {
    use std::fmt::Write as _;

    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("random password");
    let mut password = String::with_capacity(32);
    for byte in bytes {
        write!(&mut password, "{byte:02x}").expect("write to a string");
    }
    password
}

/// A store in `directory` with a bootstrapped administrator.
async fn boot(directory: &tempfile::TempDir, email: &str, password: &str) -> Router {
    app_with(
        Settings::new(directory.path().join("vaelguard.sqlite"))
            .with_key(random_key())
            .with_admin(email, password),
    )
    .await
    .expect("the application starts")
}

/// One caller with a cookie jar and the response body as text.
struct Client {
    router: Router,
    session: Option<String>,
    csrf: Option<String>,
}

impl Client {
    fn new(router: Router) -> Self {
        Self {
            router,
            session: None,
            csrf: None,
        }
    }

    /// Keep a session or CSRF value the response set.
    fn remember(&mut self, response: &axum::response::Response) {
        for value in response.headers().get_all(header::SET_COOKIE) {
            let Ok(text) = value.to_str() else {
                continue;
            };
            let pair = text.split(';').next().unwrap_or("");
            let Some((name, value)) = pair.split_once('=') else {
                continue;
            };
            if value.is_empty() {
                continue;
            }
            if name == "neotales.session" {
                self.session = Some(value.to_owned());
            } else if name == "neotales.csrf" {
                self.csrf = Some(value.to_owned());
            }
        }
    }

    fn cookie_header(&self) -> Option<String> {
        let mut pairs = Vec::new();
        if let Some(session) = &self.session {
            pairs.push(format!("neotales.session={session}"));
        }
        if let Some(csrf) = &self.csrf {
            pairs.push(format!("neotales.csrf={csrf}"));
        }
        if pairs.is_empty() {
            return None;
        }
        Some(pairs.join("; "))
    }

    async fn send(&mut self, builder: Builder, body: &str) -> (StatusCode, String) {
        let request = builder.body(Body::from(body.to_owned())).expect("request");
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("response");
        let status = response.status();
        self.remember(&response);
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        (status, String::from_utf8(bytes.to_vec()).expect("utf-8"))
    }

    async fn get(&mut self, uri: &str) -> (StatusCode, String) {
        let mut builder = Request::builder()
            .method("GET")
            .uri(uri)
            .header(header::HOST, "127.0.0.1:8787");
        if let Some(cookie) = self.cookie_header() {
            builder = builder.header(header::COOKIE, cookie);
        }
        self.send(builder, "").await
    }

    /// A state-changing request with an allowed origin and the double-submit pair.
    async fn post(&mut self, uri: &str, body: &str) -> (StatusCode, String) {
        let csrf = self.csrf.clone().unwrap_or_default();
        let mut builder = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::HOST, "127.0.0.1:8787")
            .header(header::ORIGIN, "http://127.0.0.1:8787")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-csrf-token", csrf);
        if let Some(cookie) = self.cookie_header() {
            builder = builder.header(header::COOKIE, cookie);
        }
        self.send(builder, body).await
    }

    /// Sign in, returning the status and body.
    async fn sign_in(&mut self, email: &str, password: &str) -> (StatusCode, String) {
        self.post(
            "/sign-in",
            &format!(r#"{{"email":"{email}","password":"{password}"}}"#),
        )
        .await
    }

    /// Visit the anonymous session route for a CSRF cookie.
    async fn issue_csrf(&mut self) {
        let _ = self.get("/session").await;
    }
}

/// No secret column or derived value may appear in a list body.
fn assert_no_secret_columns(body: &str) {
    let lower = body.to_ascii_lowercase();
    for forbidden in ["password", "digest", "totp", "secret", "hash"] {
        assert!(!lower.contains(forbidden), "{forbidden} in {body}");
    }
}

fn users(body: &str) -> Vec<Json> {
    let value: Json = serde_json::from_str(body).expect("json");
    value
        .get("users")
        .and_then(Json::as_array)
        .expect("users array")
        .clone()
}

/// The tenant and the first account, read directly from `database`.
async fn tenant_and_first_user(database: &std::path::Path) -> (Id, Id) {
    let store = vaelx_auth_store_sqlite::open(database)
        .await
        .expect("store");
    let tenant = store
        .provider()
        .fetch_first_async(
            "SELECT id FROM auth_tenant ORDER BY created_at LIMIT 1",
            QueryOptions::new(),
        )
        .await
        .expect("tenant query")
        .expect("tenant");
    let tenant =
        Id::from_slice(&tenant.read::<Vec<u8>>("id").expect("tenant id")).expect("valid tenant id");
    let user = store
        .provider()
        .fetch_first_async(
            "SELECT id FROM auth_user ORDER BY created_at LIMIT 1",
            QueryOptions::new(),
        )
        .await
        .expect("user query")
        .expect("user");
    let user =
        Id::from_slice(&user.read::<Vec<u8>>("id").expect("user id")).expect("valid user id");
    (tenant, user)
}

/// The stored membership status for `user`, or `None` when there is no row.
async fn stored_membership(
    database: &std::path::Path,
    key: [u8; KEY_LEN],
    tenant: Id,
    user: Id,
) -> Option<MembershipStatus> {
    let store = vaelx_auth_store_sqlite::open(database)
        .await
        .expect("store");
    let auth = Auth::new(&store, key, Policy::default());
    match auth.membership(tenant, user).await {
        Ok(membership) => Some(membership.status),
        Err(AuthError::NotFound) => None,
        Err(error) => panic!("membership query failed: {error:?}"),
    }
}

/// Mark `user` deleted, the way deleting the account leaves the row.
async fn soft_delete_user(database: &std::path::Path, user: Id) {
    let store = vaelx_auth_store_sqlite::open(database)
        .await
        .expect("store");
    let deleted_at = Parameter::new(
        DbType::Text,
        Value::Text("2020-01-01T00:00:00.000000000Z".to_owned()),
    )
    .expect("text parameter");
    let id = Parameter::new(DbType::Bytes, Value::Bytes(user.as_bytes().to_vec()))
        .expect("id parameter");
    let affected = store
        .provider()
        .execute_async(
            "UPDATE auth_user SET deleted_at=? WHERE id=?",
            QueryOptions::new().bind(deleted_at).bind(id),
        )
        .await
        .expect("soft delete");
    assert_eq!(affected, 1, "one account is marked deleted");
}

/// Remove the completion row, as a store that predates the table has none.
async fn clear_bootstrap_row(database: &std::path::Path) {
    let store = vaelx_auth_store_sqlite::open(database)
        .await
        .expect("store");
    store
        .provider()
        .execute_async("DELETE FROM vg_system_bootstrap", QueryOptions::new())
        .await
        .expect("clear the completion row");
}

/// The rows the bootstrap table records. A completed start leaves exactly one.
async fn bootstrap_rows(database: &std::path::Path) -> Vec<Id> {
    let store = vaelx_auth_store_sqlite::open(database)
        .await
        .expect("store");
    let table = store
        .provider()
        .fetch_first_async(
            "SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='vg_system_bootstrap'",
            QueryOptions::new(),
        )
        .await
        .expect("table query");
    if table.is_none() {
        return Vec::new();
    }
    store
        .provider()
        .fetch_all_async(
            "SELECT user_id FROM vg_system_bootstrap",
            QueryOptions::new(),
        )
        .await
        .expect("bootstrap query")
        .iter()
        .map(|row| {
            Id::from_slice(&row.read::<Vec<u8>>("user_id").expect("user id"))
                .expect("valid user id")
        })
        .collect()
}

/// How many `admin` role assignments `user` holds in `tenant`.
async fn admin_roles(database: &std::path::Path, tenant: Id, user: Id) -> i64 {
    let store = vaelx_auth_store_sqlite::open(database)
        .await
        .expect("store");
    let tenant = Parameter::new(DbType::Bytes, Value::Bytes(tenant.as_bytes().to_vec()))
        .expect("tenant parameter");
    let user = Parameter::new(DbType::Bytes, Value::Bytes(user.as_bytes().to_vec()))
        .expect("user parameter");
    store
        .provider()
        .fetch_first_async(
            "SELECT COUNT(*) AS n FROM auth_membership m \
             JOIN auth_membership_role mr ON mr.membership_id=m.id \
             JOIN auth_role r ON r.id=mr.role_id \
             WHERE m.tenant_id=? AND m.user_id=? AND r.name='admin'",
            QueryOptions::new().bind(tenant).bind(user),
        )
        .await
        .expect("role query")
        .expect("count row")
        .read::<i64>("n")
        .expect("role count")
}

#[tokio::test]
async fn health_stays_the_only_vault_claim() {
    let directory = canonical_tempdir().expect("temp dir");
    let router = boot(&directory, "admin@example.test", &random_password()).await;
    let mut client = Client::new(router);

    let (status, body) = client.get("/health").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, r#"{"status":"ok","vault":true,"locked":true}"#);
}

#[tokio::test]
async fn anonymous_writes_need_a_session_even_with_a_valid_csrf_pair() {
    let directory = canonical_tempdir().expect("temp dir");
    let router = boot(&directory, "admin@example.test", &random_password()).await;
    let mut client = Client::new(router);
    client.issue_csrf().await;
    assert!(client.csrf.is_some(), "session route sets the CSRF cookie");

    for (route, body) in [
        (
            "/sign-up",
            r#"{"email":"anon@example.test","password":"placeholder"}"#,
        ),
        ("/roles", r#"{"name":"anon-role"}"#),
        ("/permissions", r#"{"name":"anon.permission"}"#),
        ("/groups", r#"{"name":"anon-group"}"#),
        (
            "/memberships",
            r#"{"user_id":"00000000-0000-0000-0000-000000000000"}"#,
        ),
    ] {
        let (status, text) = client.post(route, body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{route}: {text}");
    }
}

#[tokio::test]
async fn a_signed_in_caller_creates_and_lists_users_groups_and_permissions() {
    let directory = canonical_tempdir().expect("temp dir");
    let admin_password = random_password();
    let router = boot(&directory, "admin@example.test", &admin_password).await;
    let mut client = Client::new(router);
    client.issue_csrf().await;

    let (status, body) = client.sign_in("admin@example.test", &admin_password).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(client.session.is_some(), "sign-in sets the session cookie");

    let member_password = random_password();
    let (status, body) = client
        .post(
            "/sign-up",
            &format!(r#"{{"email":"member@example.test","password":"{member_password}"}}"#),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(body.contains("member@example.test"));

    let (status, body) = client.post("/groups", r#"{"name":"ops"}"#).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    let (status, body) = client
        .post("/permissions", r#"{"name":"vault.read"}"#)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    let (status, body) = client.get("/users").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(users(&body).len(), 2);
    assert!(body.contains("member@example.test"));
    assert_no_secret_columns(&body);

    let (status, body) = client.get("/groups").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("ops"));
    assert_no_secret_columns(&body);

    let (status, body) = client.get("/permissions").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("vault.read"));
    assert_no_secret_columns(&body);

    let mut anonymous = Client::new(client.router.clone());
    for route in ["/users", "/groups", "/permissions"] {
        let (status, text) = anonymous.get(route).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{route}: {text}");
    }
}

#[tokio::test]
async fn a_store_with_a_user_ignores_the_administrator_settings() {
    let directory = canonical_tempdir().expect("temp dir");
    let admin_password = random_password();
    let router = boot(&directory, "admin@example.test", &admin_password).await;
    let mut client = Client::new(router);
    client.issue_csrf().await;
    let (status, body) = client.sign_in("admin@example.test", &admin_password).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = client.get("/users").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(users(&body).len(), 1);
    drop(client);

    // Reopening with another administrator must not create or replace one.
    let other_password = random_password();
    let router = boot(&directory, "other@example.test", &other_password).await;
    let mut client = Client::new(router);
    client.issue_csrf().await;
    let (status, body) = client.sign_in("admin@example.test", &admin_password).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = client.get("/users").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(users(&body).len(), 1);

    let mut other = Client::new(client.router.clone());
    other.issue_csrf().await;
    let (status, _) = other.sign_in("other@example.test", &other_password).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_start_that_stopped_after_sign_up_finishes_the_administrator_once() {
    let directory = canonical_tempdir().expect("temp dir");
    let database = directory.path().join("vaelguard.sqlite");
    let key = random_key();
    let admin_password = random_password();

    // A first start that stopped after `sign_up`: the account exists, but the
    // membership, the admin role, and the completion row were never written.
    let stopped = {
        let store = vaelx_auth_store_sqlite::open(&database)
            .await
            .expect("store");
        let tenant = Id::now_v7();
        store
            .create_tenant(tenant, "vaelguard", Timestamp::now_utc())
            .await
            .expect("tenant");
        let hash = hash_password(admin_password.as_bytes()).expect("hash");
        Auth::new(&store, key, Policy::default())
            .sign_up(tenant, "admin@example.test", &hash, Timestamp::now_utc())
            .await
            .expect("user")
    };
    assert_eq!(
        bootstrap_rows(&database).await,
        Vec::<Id>::new(),
        "the stopped start wrote no completion row"
    );

    // The next start finishes the membership and the role for that same user,
    // then records it. It does not create a second account and does not need the
    // administrator password again.
    let router = app_with(
        Settings::new(&database)
            .with_key(key)
            .with_admin("admin@example.test", random_password()),
    )
    .await
    .expect("the application starts");
    assert_eq!(
        bootstrap_rows(&database).await,
        vec![stopped.id],
        "the row names the user the stopped start created"
    );

    let (tenant, user) = tenant_and_first_user(&database).await;
    assert_eq!(user, stopped.id, "only the stopped start's user exists");
    assert_eq!(
        stored_membership(&database, key, tenant, user).await,
        Some(MembershipStatus::Active),
        "the missing membership is granted"
    );
    assert_eq!(
        admin_roles(&database, tenant, user).await,
        1,
        "the missing admin role is granted"
    );

    // It finishes once: another start leaves the one row and the one role.
    let again = app_with(
        Settings::new(&database)
            .with_key(key)
            .with_admin("third@example.test", random_password()),
    )
    .await
    .expect("the later start");
    drop(again);
    assert_eq!(bootstrap_rows(&database).await, vec![stopped.id]);
    assert_eq!(admin_roles(&database, tenant, user).await, 1);

    let mut client = Client::new(router);
    client.issue_csrf().await;
    let (status, body) = client.sign_in("admin@example.test", &admin_password).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = client.get("/users").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let listed = users(&body);
    assert_eq!(listed.len(), 1, "no second user is created");

    // A second membership for the same user is a conflict, which proves the
    // start completed the missing membership and the caller may act.
    let user_id = listed[0].get("id").and_then(Json::as_str).expect("user id");
    let (status, body) = client
        .post("/memberships", &format!(r#"{{"user_id":"{user_id}"}}"#))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
}

#[tokio::test]
async fn a_revoked_membership_stays_revoked_on_the_next_open() {
    let directory = canonical_tempdir().expect("temp dir");
    let database = directory.path().join("vaelguard.sqlite");
    let key = random_key();
    let admin_password = random_password();

    let router = app_with(
        Settings::new(&database)
            .with_key(key)
            .with_admin("admin@example.test", &admin_password),
    )
    .await
    .expect("the first start");
    drop(router);
    let (tenant, user) = tenant_and_first_user(&database).await;
    assert_eq!(
        bootstrap_rows(&database).await,
        vec![user],
        "the first start records the administrator"
    );

    {
        let store = vaelx_auth_store_sqlite::open(&database)
            .await
            .expect("store");
        let auth = Auth::new(&store, key, Policy::default());
        let membership = auth.membership(tenant, user).await.expect("membership");
        auth.set_membership_status(
            membership.id,
            MembershipStatus::Suspended,
            Timestamp::now_utc(),
        )
        .await
        .expect("suspend");
    }

    // The completion row makes the next start leave the suspension alone.
    let router = app_with(
        Settings::new(&database)
            .with_key(key)
            .with_admin("other@example.test", random_password()),
    )
    .await
    .expect("the next start");
    drop(router);

    assert_eq!(
        stored_membership(&database, key, tenant, user).await,
        Some(MembershipStatus::Suspended),
        "a revoked membership is not reactivated"
    );
    assert_eq!(
        bootstrap_rows(&database).await,
        vec![user],
        "the row still names the original administrator"
    );
}

#[tokio::test]
async fn a_store_with_memberships_adopts_the_existing_administrator() {
    let directory = canonical_tempdir().expect("temp dir");
    let database = directory.path().join("vaelguard.sqlite");
    let key = random_key();
    let admin_password = random_password();

    let router = app_with(
        Settings::new(&database)
            .with_key(key)
            .with_admin("admin@example.test", &admin_password),
    )
    .await
    .expect("the first start");
    drop(router);
    let (tenant, administrator) = tenant_and_first_user(&database).await;

    // A store that finished access before the completion table existed has
    // memberships and no row. The next start records the user who already holds
    // admin and changes no status.
    clear_bootstrap_row(&database).await;
    let router = app_with(
        Settings::new(&database)
            .with_key(key)
            .with_admin("other@example.test", random_password()),
    )
    .await
    .expect("the next start");
    drop(router);

    assert_eq!(
        bootstrap_rows(&database).await,
        vec![administrator],
        "the row records the user who already holds admin"
    );
    assert_eq!(
        stored_membership(&database, key, tenant, administrator).await,
        Some(MembershipStatus::Active),
        "adoption changes no status"
    );
}

#[tokio::test]
async fn a_deleted_bootstrap_user_is_not_replaced() {
    let directory = canonical_tempdir().expect("temp dir");
    let database = directory.path().join("vaelguard.sqlite");
    let key = random_key();
    let admin_password = random_password();

    let router = app_with(
        Settings::new(&database)
            .with_key(key)
            .with_admin("admin@example.test", &admin_password),
    )
    .await
    .expect("the first start");
    drop(router);
    let (tenant, administrator) = tenant_and_first_user(&database).await;
    assert_eq!(bootstrap_rows(&database).await, vec![administrator]);

    // A second live account with no membership at all.
    let second = {
        let store = vaelx_auth_store_sqlite::open(&database)
            .await
            .expect("store");
        let hash = hash_password(random_password().as_bytes()).expect("hash");
        Auth::new(&store, key, Policy::default())
            .sign_up(tenant, "second@example.test", &hash, Timestamp::now_utc())
            .await
            .expect("second user")
    };
    assert_eq!(
        stored_membership(&database, key, tenant, second.id).await,
        None,
        "the second user starts without a membership"
    );

    // Delete the original administrator; the completion row still names it.
    soft_delete_user(&database, administrator).await;

    // The next start leaves the second user alone: recovery needs a single
    // account, and the row already names the deleted administrator, so this user
    // is not promoted in its place.
    let router = app_with(
        Settings::new(&database)
            .with_key(key)
            .with_admin("third@example.test", random_password()),
    )
    .await
    .expect("the later start");
    drop(router);

    assert_eq!(
        stored_membership(&database, key, tenant, second.id).await,
        None,
        "a later start does not give the second user a membership"
    );
    assert_eq!(
        admin_roles(&database, tenant, second.id).await,
        0,
        "a later start does not give the second user the admin role"
    );
    assert_eq!(
        bootstrap_rows(&database).await,
        vec![administrator],
        "the row still names the deleted original administrator"
    );
}

#[tokio::test]
async fn a_start_that_stopped_after_membership_grants_the_role_once() {
    let directory = canonical_tempdir().expect("temp dir");
    let database = directory.path().join("vaelguard.sqlite");
    let key = random_key();
    let admin_password = random_password();

    // A first start that stopped after the membership: the account and an active
    // membership exist, but the admin role and the completion row do not.
    let stopped = {
        let store = vaelx_auth_store_sqlite::open(&database)
            .await
            .expect("store");
        let tenant = Id::now_v7();
        store
            .create_tenant(tenant, "vaelguard", Timestamp::now_utc())
            .await
            .expect("tenant");
        let hash = hash_password(admin_password.as_bytes()).expect("hash");
        let auth = Auth::new(&store, key, Policy::default());
        let user = auth
            .sign_up(tenant, "admin@example.test", &hash, Timestamp::now_utc())
            .await
            .expect("user");
        auth.create_membership(
            tenant,
            user.id,
            MembershipStatus::Active,
            Timestamp::now_utc(),
        )
        .await
        .expect("membership");
        user
    };
    let (tenant, user) = tenant_and_first_user(&database).await;
    assert_eq!(user, stopped.id);
    assert_eq!(
        admin_roles(&database, tenant, user).await,
        0,
        "the stopped start granted no admin role"
    );
    assert_eq!(bootstrap_rows(&database).await, Vec::<Id>::new());

    // The next start grants the missing role for that user and records it.
    let router = app_with(
        Settings::new(&database)
            .with_key(key)
            .with_admin("admin@example.test", random_password()),
    )
    .await
    .expect("the application starts");
    assert_eq!(
        admin_roles(&database, tenant, user).await,
        1,
        "the missing admin role is granted"
    );
    assert_eq!(
        stored_membership(&database, key, tenant, user).await,
        Some(MembershipStatus::Active),
        "the existing membership is kept"
    );
    assert_eq!(bootstrap_rows(&database).await, vec![user]);

    // It happens once: another start adds no role and no row.
    let again = app_with(
        Settings::new(&database)
            .with_key(key)
            .with_admin("third@example.test", random_password()),
    )
    .await
    .expect("the later start");
    drop(again);
    assert_eq!(admin_roles(&database, tenant, user).await, 1);
    assert_eq!(bootstrap_rows(&database).await, vec![user]);

    let mut client = Client::new(router);
    client.issue_csrf().await;
    let (status, body) = client.sign_in("admin@example.test", &admin_password).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_second_database_in_the_same_directory_creates_its_own_administrator() {
    let directory = canonical_tempdir().expect("temp dir");
    let first_database = directory.path().join("vaelguard.sqlite");
    let second_database = directory.path().join("other.sqlite");

    let first_password = random_password();
    let first = app_with(
        Settings::new(&first_database)
            .with_key(random_key())
            .with_admin("first@example.test", &first_password),
    )
    .await
    .expect("the first database starts");
    let second_password = random_password();
    let second = app_with(
        Settings::new(&second_database)
            .with_key(random_key())
            .with_admin("second@example.test", &second_password),
    )
    .await
    .expect("the second database starts");

    // Each database records its own administrator; neither directory-wide file
    // decides for the other.
    let (_, first_user) = tenant_and_first_user(&first_database).await;
    let (_, second_user) = tenant_and_first_user(&second_database).await;
    assert_ne!(first_user, second_user);
    assert_eq!(bootstrap_rows(&first_database).await, vec![first_user]);
    assert_eq!(bootstrap_rows(&second_database).await, vec![second_user]);

    // Each administrator can sign in against its own database, and the other
    // database's administrator email does not exist there.
    let mut first_client = Client::new(first);
    first_client.issue_csrf().await;
    let (status, body) = first_client
        .sign_in("first@example.test", &first_password)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = first_client
        .sign_in("second@example.test", &second_password)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let mut second_client = Client::new(second);
    second_client.issue_csrf().await;
    let (status, body) = second_client
        .sign_in("second@example.test", &second_password)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn create_non_admin_fixtures(
    router: &Router,
    database: &std::path::Path,
    key: [u8; KEY_LEN],
    admin_password: &str,
) -> (String, Id, Id, Vec<(&'static str, String)>) {
    let mut admin = Client::new(router.clone());
    admin.issue_csrf().await;
    let (status, body) = admin.sign_in("admin@example.test", admin_password).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, group_body) = admin.post("/groups", r#"{"name":"ops"}"#).await;
    assert_eq!(status, StatusCode::CREATED, "{group_body}");
    let group_id = serde_json::from_str::<Json>(&group_body).expect("group json")["id"]
        .as_str()
        .expect("group id")
        .to_owned();

    let creds = [
        ("member@example.test", random_password()),
        ("unassigned@example.test", random_password()),
        ("suspended@example.test", random_password()),
    ];
    let mut user_ids = Vec::new();
    for (email, password) in &creds {
        let (status, body) = admin
            .post(
                "/sign-up",
                &format!(r#"{{"email":"{email}","password":"{password}"}}"#),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        user_ids.push(
            Id::parse_str(
                serde_json::from_str::<Json>(&body).expect("user json")["user"]["id"]
                    .as_str()
                    .expect("user id"),
            )
            .expect("uuid"),
        );
    }

    let (status, mm_body) = admin
        .post(
            "/memberships",
            &format!(r#"{{"user_id":"{}","status":"active"}}"#, user_ids[0]),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{mm_body}");
    let member_membership_id = Id::parse_str(
        serde_json::from_str::<Json>(&mm_body).expect("membership json")["id"]
            .as_str()
            .expect("membership id"),
    )
    .expect("uuid");

    let (status, sm_body) = admin
        .post(
            "/memberships",
            &format!(r#"{{"user_id":"{}","status":"active"}}"#, user_ids[2]),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{sm_body}");
    let suspended_membership_id = Id::parse_str(
        serde_json::from_str::<Json>(&sm_body).expect("membership json")["id"]
            .as_str()
            .expect("membership id"),
    )
    .expect("uuid");

    let (tenant, _) = tenant_and_first_user(database).await;
    let store = vaelx_auth_store_sqlite::open(database)
        .await
        .expect("store");
    let auth = Auth::new(&store, key, Policy::default());
    let viewer_role = auth.create_role(tenant, "viewer").await.expect("role");
    auth.assign_role(member_membership_id, viewer_role, Timestamp::now_utc())
        .await
        .expect("grant viewer role");

    (
        group_id,
        member_membership_id,
        suspended_membership_id,
        creds.into(),
    )
}

async fn signed_in_client_for_ip(
    router: &Router,
    email: &str,
    password: &str,
    peer: std::net::SocketAddr,
) -> Client {
    use axum::extract::ConnectInfo;

    let mut client = Client::new(router.clone());
    let session_req = Request::get("/session")
        .header(header::HOST, "127.0.0.1:8787")
        .extension(ConnectInfo(peer))
        .body(Body::empty())
        .expect("req");
    let res = router.clone().oneshot(session_req).await.expect("res");
    client.remember(&res);

    let csrf = client.csrf.clone().unwrap_or_default();
    let req = Request::post("/sign-in")
        .header(header::HOST, "127.0.0.1:8787")
        .header(header::ORIGIN, "http://127.0.0.1:8787")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, client.cookie_header().unwrap())
        .header("x-csrf-token", csrf)
        .extension(ConnectInfo(peer))
        .body(Body::from(format!(
            r#"{{"email":"{email}","password":"{password}"}}"#
        )))
        .expect("req");
    let res = router.clone().oneshot(req).await.expect("res");
    assert_eq!(res.status(), StatusCode::OK, "{email}");
    client.remember(&res);
    client
}

#[tokio::test]
async fn non_admin_unassigned_and_suspended_users_are_denied_all_admin_and_list_routes() {
    use axum::extract::ConnectInfo;
    use axum::http::Method;
    use std::net::SocketAddr;

    let directory = canonical_tempdir().expect("temp dir");
    let database = directory.path().join("vaelguard.sqlite");
    let key = random_key();
    let admin_password = random_password();
    let router = app_with(
        Settings::new(&database)
            .with_key(key)
            .with_admin("admin@example.test", &admin_password),
    )
    .await
    .expect("app");

    let (group_id, member_membership_id, suspended_membership_id, creds) =
        create_non_admin_fixtures(&router, &database, key, &admin_password).await;
    let fake_id = Id::now_v7();
    let protected_writes = [
        (Method::POST, "/sign-up".to_owned(), "{bad json".to_owned()),
        (
            Method::POST,
            "/roles".to_owned(),
            r#"{"name":"x"}"#.to_owned(),
        ),
        (
            Method::POST,
            "/permissions".to_owned(),
            r#"{"name":"x"}"#.to_owned(),
        ),
        (
            Method::POST,
            "/groups".to_owned(),
            r#"{"name":"x"}"#.to_owned(),
        ),
        (
            Method::POST,
            format!("/groups/{group_id}/members"),
            format!(r#"{{"membership_id":"{member_membership_id}"}}"#),
        ),
        (
            Method::DELETE,
            format!("/groups/{group_id}/members/{fake_id}"),
            String::new(),
        ),
        (
            Method::POST,
            "/memberships".to_owned(),
            format!(r#"{{"user_id":"{fake_id}","status":"active"}}"#),
        ),
    ];

    for (idx, (email, password)) in creds.into_iter().enumerate() {
        let peer: SocketAddr = format!("127.0.0.{}:4000", 10 + idx).parse().expect("addr");
        let client = signed_in_client_for_ip(&router, email, &password, peer).await;
        if email == "suspended@example.test" {
            let store = vaelx_auth_store_sqlite::open(&database)
                .await
                .expect("store");
            Auth::new(&store, key, Policy::default())
                .set_membership_status(
                    suspended_membership_id,
                    MembershipStatus::Suspended,
                    Timestamp::now_utc(),
                )
                .await
                .expect("suspend membership");
        }

        let expected = if email == "suspended@example.test" {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::FORBIDDEN
        };
        for path in ["/users", "/groups", "/permissions"] {
            let mut req = Request::get(path)
                .header(header::HOST, "127.0.0.1:8787")
                .header(header::COOKIE, client.cookie_header().unwrap())
                .body(Body::empty())
                .expect("req");
            req.extensions_mut().insert(ConnectInfo(peer));
            let res = router.clone().oneshot(req).await.expect("res");
            assert_eq!(res.status(), expected, "{email} GET {path}");
        }
        for (method, path, payload) in &protected_writes {
            let csrf = client.csrf.clone().unwrap_or_default();
            let mut req = Request::builder()
                .method(method.clone())
                .uri(path)
                .header(header::HOST, "127.0.0.1:8787")
                .header(header::ORIGIN, "http://127.0.0.1:8787")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, client.cookie_header().unwrap())
                .header("x-csrf-token", csrf)
                .body(Body::from(payload.clone()))
                .expect("req");
            req.extensions_mut().insert(ConnectInfo(peer));
            let res = router.clone().oneshot(req).await.expect("res");
            assert_eq!(res.status(), expected, "{email} {method} {path}");
        }
    }
}

#[tokio::test]
async fn host_header_and_exact_origin_allowlists_and_vite_dev_origin() {
    let directory = canonical_tempdir().expect("temp dir");
    let database = directory.path().join("vaelguard.sqlite");
    let key = random_key();
    let admin_password = random_password();
    let router = app_with(
        Settings::new(&database)
            .with_key(key)
            .with_admin("admin@example.test", &admin_password),
    )
    .await
    .expect("app");

    // Host header allowlist stops DNS rebinding on GET routes too.
    for bad_host in [
        "evil.test:8787",
        "127.0.0.1:9999",
        "127.0.0.1",
        "localhost:0",
    ] {
        for path in ["/health", "/session"] {
            let response = router
                .clone()
                .oneshot(
                    Request::get(path)
                        .header(header::HOST, bad_host)
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(
                response.status(),
                StatusCode::MISDIRECTED_REQUEST,
                "bad host {bad_host} on {path}"
            );
        }
    }

    let mut client = Client::new(router.clone());
    client.issue_csrf().await;
    let csrf = client.csrf.clone().unwrap();
    let cookie = client.cookie_header().unwrap();

    // Without with_vite_dev_origin(true), :5173 and malformed origins are rejected.
    for bad_origin in [
        "http://127.0.0.1:5173",
        "http://127.0.0.1:0",
        "http://127.0.0.1:0008787",
        "http://127.0.0.1:8787/path",
        "http://127.0.0.1:8787?q=1",
        "http://127.0.0.1:8787.evil.test",
    ] {
        let response = router
            .clone()
            .oneshot(
                Request::post("/sign-in")
                    .header(header::HOST, "127.0.0.1:8787")
                    .header(header::ORIGIN, bad_origin)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(format!(
                        r#"{{"email":"admin@example.test","password":"{admin_password}"}}"#
                    )))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{bad_origin}");
    }

    // With with_vite_dev_origin(true), exact http://127.0.0.1:5173 is accepted.
    let dev_router = app_with(
        Settings::new(&database)
            .with_key(key)
            .with_vite_dev_origin(true),
    )
    .await
    .expect("dev app");
    let response = dev_router
        .clone()
        .oneshot(
            Request::post("/sign-in")
                .header(header::HOST, "127.0.0.1:8787")
                .header(header::ORIGIN, "http://127.0.0.1:5173")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from(format!(
                    r#"{{"email":"admin@example.test","password":"{admin_password}"}}"#
                )))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn security_headers_csrf_rotation_and_split_cookies() {
    let directory = canonical_tempdir().expect("temp dir");
    let database = directory.path().join("vaelguard.sqlite");
    let key = random_key();
    let admin_password = random_password();
    let router = app_with(
        Settings::new(&database)
            .with_key(key)
            .with_admin("admin@example.test", &admin_password),
    )
    .await
    .expect("app");

    let health = router
        .clone()
        .oneshot(
            Request::get("/health")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(health.status(), StatusCode::OK);
    for (name, expected) in [
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'",
        ),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CACHE_CONTROL, "no-store"),
    ] {
        assert_eq!(
            health.headers().get(&name).and_then(|v| v.to_str().ok()),
            Some(expected),
            "missing/wrong {name}"
        );
    }

    let mut client = Client::new(router.clone());
    client.issue_csrf().await;
    let csrf_initial = client.csrf.clone().expect("initial csrf");

    let (status, body) = client.sign_in("admin@example.test", &admin_password).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let csrf_after_sign_in = client.csrf.clone().expect("rotated csrf");
    assert_ne!(csrf_after_sign_in, csrf_initial, "CSRF rotates on sign-in");

    let session = client.session.clone().expect("session cookie");
    let split_response = router
        .clone()
        .oneshot(
            Request::post("/roles")
                .header(header::HOST, "127.0.0.1:8787")
                .header(header::ORIGIN, "http://127.0.0.1:8787")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("neotales.session={session}"))
                .header(
                    header::COOKIE,
                    format!("neotales.csrf={csrf_after_sign_in}"),
                )
                .header("x-csrf-token", &csrf_after_sign_in)
                .body(Body::from(r#"{"name":"auditor"}"#))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(split_response.status(), StatusCode::CREATED);

    let (status, body) = client.post("/sign-out", "{}").await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let csrf_after_sign_out = client.csrf.clone().expect("rotated csrf on sign-out");
    assert_ne!(csrf_after_sign_out, csrf_after_sign_in);
}

#[tokio::test]
async fn cookie_secure_uses_host_prefix_and_secure_flag() {
    let directory = canonical_tempdir().expect("temp dir");
    let secure_router = app_with(
        Settings::new(directory.path().join("vaelguard.sqlite"))
            .with_key(random_key())
            .with_admin("admin@example.test", random_password())
            .with_cookie_secure(true),
    )
    .await
    .expect("secure app");
    let session_res = secure_router
        .oneshot(
            Request::get("/session")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let set_cookies: Vec<String> = session_res
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_owned))
        .collect();
    assert!(
        set_cookies
            .iter()
            .any(|c| c.starts_with("__Host-neotales.csrf=") && c.contains("Secure")),
        "expected __Host-neotales.csrf with Secure in {set_cookies:?}"
    );
}

#[tokio::test]
async fn management_mutations_write_audit_rows_with_actor_subject_and_connect_info_ip() {
    use axum::extract::ConnectInfo;
    use std::net::SocketAddr;

    let directory = canonical_tempdir().expect("temp dir");
    let database = directory.path().join("vaelguard.sqlite");
    let admin_password = random_password();
    let router = app_with(
        Settings::new(&database)
            .with_key(random_key())
            .with_admin("admin@example.test", &admin_password),
    )
    .await
    .expect("app");

    let peer: SocketAddr = "127.0.0.1:45678".parse().expect("addr");
    let send = |req: Request<Body>| {
        let mut req = req;
        req.extensions_mut().insert(ConnectInfo(peer));
        router.clone().oneshot(req)
    };

    let csrf_res = send(
        Request::get("/session")
            .header(header::HOST, "127.0.0.1:8787")
            .body(Body::empty())
            .expect("req"),
    )
    .await
    .expect("res");
    let mut jar = Client::new(router.clone());
    jar.remember(&csrf_res);

    let post_with_ip = |path: &str, body: String, jar: &Client| {
        Request::post(path)
            .header(header::HOST, "127.0.0.1:8787")
            .header(header::ORIGIN, "http://127.0.0.1:8787")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, jar.cookie_header().unwrap())
            .header("x-csrf-token", jar.csrf.clone().unwrap())
            .header(header::USER_AGENT, "vaelguard-test-agent/1.0")
            .body(Body::from(body))
            .expect("req")
    };

    let sign_in_res = send(post_with_ip(
        "/sign-in",
        format!(r#"{{"email":"admin@example.test","password":"{admin_password}"}}"#),
        &jar,
    ))
    .await
    .expect("res");
    assert_eq!(sign_in_res.status(), StatusCode::OK);
    jar.remember(&sign_in_res);

    let group_res = send(post_with_ip(
        "/groups",
        r#"{"name":"audited-group"}"#.to_owned(),
        &jar,
    ))
    .await
    .expect("res");
    assert_eq!(group_res.status(), StatusCode::CREATED);

    let (_, admin_id) = tenant_and_first_user(&database).await;
    let store = vaelx_auth_store_sqlite::open(&database)
        .await
        .expect("store");
    let rows = store
        .provider()
        .fetch_all_async(
            "SELECT actor_id,action,subject_kind,subject_id,ip,user_agent FROM auth_audit",
            QueryOptions::new(),
        )
        .await
        .expect("audit query");

    let has_create_group = rows.iter().any(|row| {
        row.read::<String>("action").ok().as_deref() == Some("auth.group.created")
            && row
                .read::<Option<Vec<u8>>>("actor_id")
                .ok()
                .flatten()
                .and_then(|bytes| Id::from_slice(&bytes).ok())
                == Some(admin_id)
            && row
                .read::<Option<String>>("subject_kind")
                .ok()
                .flatten()
                .as_deref()
                == Some("group")
            && row
                .read::<Option<Vec<u8>>>("subject_id")
                .ok()
                .flatten()
                .is_some()
            && row.read::<Option<String>>("ip").ok().flatten().as_deref() == Some("127.0.0.1")
            && row
                .read::<Option<String>>("user_agent")
                .ok()
                .flatten()
                .as_deref()
                == Some("vaelguard-test-agent/1.0")
    });
    assert!(has_create_group, "expected audited group.create row");
}

#[tokio::test]
async fn recover_single_user_refuses_mismatched_admin_email() {
    let directory = canonical_tempdir().expect("temp dir");
    let database = directory.path().join("vaelguard.sqlite");
    let key = random_key();
    let admin_password = random_password();

    let stopped = {
        let store = vaelx_auth_store_sqlite::open(&database)
            .await
            .expect("store");
        let tenant = Id::now_v7();
        store
            .create_tenant(tenant, "vaelguard", Timestamp::now_utc())
            .await
            .expect("tenant");
        let hash = hash_password(admin_password.as_bytes()).expect("hash");
        Auth::new(&store, key, Policy::default())
            .sign_up(tenant, "actual@example.test", &hash, Timestamp::now_utc())
            .await
            .expect("user")
    };

    let err = app_with(
        Settings::new(&database)
            .with_key(key)
            .with_admin("attacker@example.test", random_password()),
    )
    .await
    .expect_err("mismatched single-user recovery must fail closed");
    assert!(matches!(
        err,
        vaelguard_server::StartupError::Auth(AuthError::Unauthorized)
    ));

    let (tenant, _) = tenant_and_first_user(&database).await;
    assert_eq!(admin_roles(&database, tenant, stopped.id).await, 0);
    assert_eq!(bootstrap_rows(&database).await, Vec::<Id>::new());
}

#[tokio::test]
async fn bootstrap_refuses_suspended_single_user() {
    let directory = canonical_tempdir().expect("temp dir");
    let database = directory.path().join("vaelguard.sqlite");
    let key = random_key();
    let admin_password = random_password();
    {
        let store = vaelx_auth_store_sqlite::open(&database)
            .await
            .expect("store");
        let tenant = Id::now_v7();
        store
            .create_tenant(tenant, "vaelguard", Timestamp::now_utc())
            .await
            .expect("tenant");
        let auth = Auth::new(&store, key, Policy::default());
        let hash = hash_password(admin_password.as_bytes()).expect("hash");
        let user = auth
            .sign_up(tenant, "admin@example.test", &hash, Timestamp::now_utc())
            .await
            .expect("user");
        auth.create_membership(
            tenant,
            user.id,
            MembershipStatus::Suspended,
            Timestamp::now_utc(),
        )
        .await
        .expect("suspended membership");
    }
    let err = app_with(
        Settings::new(&database)
            .with_key(key)
            .with_admin("admin@example.test", &admin_password),
    )
    .await
    .expect_err("suspended single-user recovery must fail closed");
    assert!(matches!(
        err,
        vaelguard_server::StartupError::Auth(AuthError::Unauthorized)
    ));
    assert_eq!(bootstrap_rows(&database).await, Vec::<Id>::new());
}

#[tokio::test]
async fn bootstrap_refuses_suspended_admin_adoption_and_inactive_user() {
    let key = random_key();
    let admin_password = random_password();
    // 1. Deleted or suspended admin without bootstrap row is not adopted, and >1 user without an
    // active admin fails closed.
    let directory2 = canonical_tempdir().expect("temp dir");
    let database2 = directory2.path().join("vaelguard.sqlite");
    let router = boot(&directory2, "admin@example.test", &admin_password).await;
    drop(router);
    let (tenant2, admin_id) = tenant_and_first_user(&database2).await;
    {
        let store = vaelx_auth_store_sqlite::open(&database2)
            .await
            .expect("store");
        let auth = Auth::new(&store, key, Policy::default());
        let hash = hash_password(random_password().as_bytes()).expect("hash");
        auth.sign_up(tenant2, "member@example.test", &hash, Timestamp::now_utc())
            .await
            .expect("second user");
        let membership = auth
            .membership(tenant2, admin_id)
            .await
            .expect("admin membership");
        auth.set_membership_status(
            membership.id,
            MembershipStatus::Suspended,
            Timestamp::now_utc(),
        )
        .await
        .expect("suspend admin");
    }
    clear_bootstrap_row(&database2).await;
    let err = app_with(
        Settings::new(&database2)
            .with_key(key)
            .with_admin("admin@example.test", &admin_password),
    )
    .await
    .expect_err("suspended admin adoption and >1-user unbootstrapped store must fail closed");
    assert!(matches!(
        err,
        vaelguard_server::StartupError::Auth(AuthError::Unauthorized)
    ));
    assert_eq!(bootstrap_rows(&database2).await, Vec::<Id>::new());

    // 2. Inactive (suspended/pending) auth_user status is refused by single-user recovery.
    let directory3 = canonical_tempdir().expect("temp dir");
    let database3 = directory3.path().join("vaelguard.sqlite");
    {
        let store = vaelx_auth_store_sqlite::open(&database3)
            .await
            .expect("store");
        let tenant3 = Id::now_v7();
        store
            .create_tenant(tenant3, "vaelguard", Timestamp::now_utc())
            .await
            .expect("tenant");
        let auth = Auth::new(&store, key, Policy::default());
        let hash = hash_password(admin_password.as_bytes()).expect("hash");
        auth.sign_up(tenant3, "admin@example.test", &hash, Timestamp::now_utc())
            .await
            .expect("user");
        store
            .provider()
            .execute_async(
                "UPDATE auth_user SET status='suspended'",
                QueryOptions::new(),
            )
            .await
            .expect("suspend user");
    }
    let err = app_with(
        Settings::new(&database3)
            .with_key(key)
            .with_admin("admin@example.test", &admin_password),
    )
    .await
    .expect_err("inactive auth_user must not be promoted to singleton admin");
    assert!(matches!(
        err,
        vaelguard_server::StartupError::Auth(AuthError::Unauthorized)
    ));
    assert_eq!(bootstrap_rows(&database3).await, Vec::<Id>::new());
}

#[tokio::test]
async fn admin_session_renewal_records_request_metadata_and_list_queries_run() {
    use axum::extract::ConnectInfo;
    use std::net::SocketAddr;

    let directory = canonical_tempdir().expect("temp dir");
    let database = directory.path().join("vaelguard.sqlite");
    let admin_password = random_password();
    let router = app_with(
        Settings::new(&database)
            .with_key(random_key())
            .with_admin("admin@example.test", &admin_password),
    )
    .await
    .expect("app");

    let peer: SocketAddr = "198.51.100.24:54321".parse().expect("addr");
    let send = |req: Request<Body>| {
        let mut req = req;
        req.extensions_mut().insert(ConnectInfo(peer));
        router.clone().oneshot(req)
    };

    let csrf_res = send(
        Request::get("/session")
            .header(header::HOST, "127.0.0.1:8787")
            .body(Body::empty())
            .expect("req"),
    )
    .await
    .expect("res");
    let mut jar = Client::new(router.clone());
    jar.remember(&csrf_res);

    let sign_in_res = send(
        Request::post("/sign-in")
            .header(header::HOST, "127.0.0.1:8787")
            .header(header::ORIGIN, "http://127.0.0.1:8787")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, jar.cookie_header().unwrap())
            .header("x-csrf-token", jar.csrf.clone().unwrap())
            .body(Body::from(format!(
                r#"{{"email":"admin@example.test","password":"{admin_password}"}}"#
            )))
            .expect("req"),
    )
    .await
    .expect("res");
    assert_eq!(sign_in_res.status(), StatusCode::OK);
    jar.remember(&sign_in_res);

    // Push the admin session inside the sliding renewal window.
    let store = vaelx_auth_store_sqlite::open(&database)
        .await
        .expect("store");
    store
        .provider()
        .execute_async(
            "UPDATE auth_session SET expires_at = strftime('%Y-%m-%dT%H:%M:%S.000000000Z', 'now', '+1 hour')",
            QueryOptions::new(),
        )
        .await
        .expect("update expiry");

    let users_res = send(
        Request::get("/users")
            .header(header::HOST, "127.0.0.1:8787")
            .header(header::COOKIE, jar.cookie_header().unwrap())
            .header(header::USER_AGENT, "vaelguard-admin-list/2.0")
            .body(Body::empty())
            .expect("req"),
    )
    .await
    .expect("res");
    assert_eq!(users_res.status(), StatusCode::OK);

    let row = store
        .provider()
        .fetch_one_async(
            "SELECT ip,user_agent FROM auth_audit WHERE action='auth.session.extended'",
            QueryOptions::new(),
        )
        .await
        .expect("extended audit row");
    assert_eq!(
        row.read::<Option<String>>("ip").unwrap().as_deref(),
        Some("198.51.100.24")
    );
    assert_eq!(
        row.read::<Option<String>>("user_agent").unwrap().as_deref(),
        Some("vaelguard-admin-list/2.0")
    );
}

#[tokio::test]
async fn laravel_app_container_registers_vaelx_services_and_db_models_without_leaking_secrets() {
    use std::sync::Arc;
    use vaelguard_server::models::{
        VaelGroupModel, VaelPermissionModel, VaelUserModel, VaultBootstrapModel,
    };
    use vaelguard_server::{Settings, build_laravel_app};
    use vaelx_audit::AuditPipeline;
    use vaelx_laravel_auth::VaelAuth;
    use vaelx_laravel_config::NeotalesConfig;
    use vaelx_laravel_dbapi::{DbModel as _, DbapiManager, MigrationRegistry};
    use vaelx_laravel_resilience::ResilientHttpClient;

    let directory = canonical_tempdir().expect("temp dir");
    let database = directory.path().join("vaelguard.sqlite");
    let key = random_key();
    let admin_password = random_password();

    let app = build_laravel_app(
        Settings::new(&database)
            .with_key(key)
            .with_admin("laravel-admin@example.test", &admin_password),
    )
    .await
    .expect("laravel app boots");

    // 1. neotales-config snapshot is registered and contains non-secret app config only.
    let cfg = app.resolve::<NeotalesConfig>().await;
    assert_eq!(
        cfg.get::<String>("app.name").expect("app.name"),
        "vaelguard"
    );
    assert_eq!(
        cfg.get::<String>("vaelguard.db_mode").expect("db_mode"),
        "shared"
    );
    assert!(!cfg.has("vaelguard.auth_key").unwrap_or(false));
    assert!(!cfg.has("vaelguard.vault_kek").unwrap_or(false));
    assert!(!cfg.has("vaelguard.admin_password").unwrap_or(false));

    // 2. DbapiManager, MigrationRegistry, VaelAuth, AuditPipeline, and ResilientHttpClient resolve.
    let dbapi = app.resolve::<DbapiManager>().await;
    let _registry = app.resolve::<MigrationRegistry>().await;
    let vael_auth = app.resolve::<VaelAuth>().await;
    let _audit = app.resolve::<Arc<AuditPipeline>>().await;
    let _http = app.resolve::<ResilientHttpClient>().await;

    // 3. Laravel DbModel projections query identity and bootstrap tables over neotales-dbapi.
    let pool = dbapi.pool(None).expect("default sqlite pool");
    let bootstrap = VaultBootstrapModel::find(pool.as_ref(), 1)
        .await
        .expect("bootstrap query")
        .expect("bootstrap row exists");
    let users = VaelUserModel::for_tenant(pool.as_ref(), vael_auth.tenant_id())
        .get()
        .await
        .expect("users model query");
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].id, bootstrap.user_id);
    assert_eq!(users[0].email, "laravel-admin@example.test");

    let groups = VaelGroupModel::query(pool.as_ref())
        .get()
        .await
        .expect("groups model query");
    assert_eq!(groups.len(), 0);

    let perms = VaelPermissionModel::list_for_tenant(pool.as_ref(), vael_auth.tenant_id())
        .await
        .expect("permissions model query");
    assert_eq!(perms.len(), 0);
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
