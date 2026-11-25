//! Router behaviour against a real SQLite file.

#[cfg(all(feature = "password", feature = "session"))]
use axum::Extension;
use axum::Router;
use axum::body::{Body, to_bytes};
#[cfg(all(feature = "password", feature = "session"))]
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, StatusCode, header};
use neotales_x_auth_axum::AuthRouter;
#[cfg(any(
    all(feature = "password", feature = "session"),
    feature = "email-signin"
))]
use neotales_x_auth_axum::Paths;
#[cfg(feature = "session")]
use neotales_x_auth_axum::TokenKind;
use neotales_x_auth_core::{AuthStore, Id, Timestamp};
use neotales_x_auth_store_sqlite::{SqliteStore, open};
use serde_json::{Value, json};
#[cfg(all(feature = "password", feature = "session"))]
use sqlx::Row;
use sqlx::SqlitePool;
#[cfg(all(feature = "password", feature = "session"))]
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
#[cfg(feature = "apikeys")]
use time::Duration;
use tower::ServiceExt;

#[cfg(feature = "password")]
const PASSWORD: &str = "correct horse battery staple";

struct Database {
    _file: tempfile::NamedTempFile,
    #[allow(dead_code)]
    pool: SqlitePool,
    store: Arc<SqliteStore>,
}

async fn database() -> Database {
    let file = tempfile::NamedTempFile::new().expect("temporary database");
    let path = file.path().to_str().expect("UTF-8 path");
    let store = Arc::new(open(path).await.expect("schema"));
    let pool = SqlitePool::connect(path).await.expect("inspection pool");
    Database {
        _file: file,
        pool,
        store,
    }
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn rate_limit_rejects_request_after_configured_max() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false)
        .rate_limit(2, std::time::Duration::from_secs(60))
        .into_router();

    for _ in 0..2 {
        let (status, _, _) = send(&app, post("/sign-up", &json!({}), None, None)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, _, body) = send(&app, post("/sign-up", &json!({}), None, None)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"error":"rate limit"})
    );
}

#[cfg(feature = "session")]
#[tokio::test]
async fn rate_limit_applies_to_get_endpoints() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false)
        .rate_limit(1, std::time::Duration::from_secs(60))
        .into_router();

    let (status, _, _) = send(&app, get("/session", None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, body) = send(&app, get("/session", None)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"error":"rate limit"})
    );
}

async fn tenant(store: &SqliteStore) -> Id {
    let id = Id::now_v7();
    store
        .create_tenant(id, "router", Timestamp::now_utc())
        .await
        .expect("tenant");
    id
}

/// The mount every test starts from. `cookie_secure` is `false` because the test
/// client speaks plain HTTP and no TLS terminator is in front of it.
fn router(database: &Database, tenant: Id, audited: bool) -> AuthRouter<SqliteStore> {
    AuthRouter::new(Arc::clone(&database.store), tenant, [9; 32], false).auditing(audited)
}

fn get(path: &str, cookie: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder().method("GET").uri(path);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    builder.body(Body::empty()).expect("request")
}

fn post(path: &str, body: &Value, csrf: Option<&str>, user_agent: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ORIGIN, "http://localhost");
    if let Some(csrf) = csrf {
        builder = builder
            .header(header::COOKIE, format!("neotales.csrf={csrf}"))
            .header("x-csrf-token", csrf);
    }
    if let Some(user_agent) = user_agent {
        builder = builder.header(header::USER_AGENT, user_agent);
    }
    builder.body(Body::from(body.to_string())).expect("request")
}

/// A `POST` carrying the session cookie and the double-submit pair.
#[cfg(feature = "session")]
fn post_signed(path: &str, body: &Value, session: &str, csrf: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ORIGIN, "http://localhost")
        .header(
            header::COOKIE,
            format!("neotales.session={session}; neotales.csrf={csrf}"),
        )
        .header("x-csrf-token", csrf)
        .body(Body::from(body.to_string()))
        .expect("request")
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let response = app.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (status, headers, bytes.to_vec())
}

/// Replace the `Origin` the request helpers send, or remove it with `None`.
fn with_origin(mut request: Request<Body>, origin: Option<&str>) -> Request<Body> {
    request.headers_mut().remove(header::ORIGIN);
    if let Some(origin) = origin {
        request.headers_mut().insert(
            header::ORIGIN,
            origin.parse().expect("an origin header value"),
        );
    }
    request
}

/// The `error` string a refusal carries.
fn error_of(bytes: &[u8]) -> String {
    let body: Value = serde_json::from_slice(bytes).expect("json");
    body.get("error")
        .and_then(Value::as_str)
        .expect("an error string")
        .to_owned()
}

#[cfg(feature = "session")]
fn set_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(|text| {
            let first = text.split(';').next()?;
            let (key, value) = first.split_once('=')?;
            (key == name).then(|| value.to_owned())
        })
}

/// The CSRF token a browser would read from the cookie, obtained from a safe GET.
#[cfg(any(
    all(feature = "password", feature = "session"),
    feature = "email-signin"
))]
async fn csrf(app: &Router) -> String {
    let (_, headers, _) = send(app, get("/session", None)).await;
    set_cookie(&headers, "neotales.csrf").expect("csrf cookie")
}

/// The whole `Set-Cookie` value for `name`, attributes included.
#[cfg(feature = "session")]
fn cookie_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|text| {
            text.split(';')
                .next()
                .and_then(|first| first.split_once('='))
                .is_some_and(|(key, _)| key == name)
        })
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn path_override_moves_the_route() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false)
        .paths(Paths::new().sign_in("/login"))
        .into_router();

    let csrf = csrf(&app).await;
    let credentials = json!({ "email": "path@example.test", "password": PASSWORD });
    let (status, _, _) = send(&app, post("/sign-up", &credentials, Some(&csrf), None)).await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _, _) = send(&app, post("/sign-in", &credentials, Some(&csrf), None)).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the default sign-in path is not registered"
    );

    let (status, headers, bytes) =
        send(&app, post("/login", &credentials, Some(&csrf), None)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        set_cookie(&headers, "neotales.session").is_some(),
        "the new path sets the session cookie"
    );
    let body: Value = serde_json::from_slice(&bytes).expect("json");
    assert!(body.get("user_id").is_some());
}

#[cfg(all(feature = "password", feature = "session"))]
async fn custom_sign_in() -> (StatusCode, &'static str) {
    (StatusCode::IM_A_TEAPOT, "custom sign in")
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn handler_override_replaces_only_that_route() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false)
        .sign_in(custom_sign_in)
        .into_router();

    let csrf = csrf(&app).await;
    let credentials = json!({ "email": "override@example.test", "password": PASSWORD });

    // The default sign-up handler is untouched.
    let (status, _, _) = send(&app, post("/sign-up", &credentials, Some(&csrf), None)).await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _, bytes) = send(&app, post("/sign-in", &credentials, None, None)).await;
    assert_eq!(status, StatusCode::IM_A_TEAPOT);
    assert_eq!(String::from_utf8(bytes).expect("utf-8"), "custom sign in");
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn the_default_handler_can_be_passed_back() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false)
        .sign_in(neotales_x_auth_axum::default::sign_in::<SqliteStore>)
        .into_router();

    let csrf = csrf(&app).await;
    let credentials = json!({ "email": "again@example.test", "password": PASSWORD });
    let (status, _, _) = send(&app, post("/sign-up", &credentials, Some(&csrf), None)).await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, headers, _) = send(&app, post("/sign-in", &credentials, Some(&csrf), None)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(set_cookie(&headers, "neotales.session").is_some());
}

/// Group routes are mounted by `roles(true)`, use the router's tenant, and a moved path
/// leaves the default unregistered. Cross-tenant refusal and a repeated add are the
/// store suite's job.
#[cfg(all(feature = "password", feature = "session"))]
async fn create_admin_session(
    database: &Database,
    app: &Router,
    tenant: Id,
    email: &str,
    csrf: &str,
) -> String {
    let admin_id = Id::now_v7();
    let admin_user = neotales_x_auth_core::User {
        id: admin_id,
        tenant_id: tenant,
        email: email.to_owned(),
    };
    database
        .store
        .create_user(
            &admin_user,
            &neotales_x_auth::hash_password(PASSWORD.as_bytes()).expect("hash"),
            None,
            Timestamp::now_utc(),
        )
        .await
        .expect("admin user");
    let auth = neotales_x_auth::Auth::new(
        &*database.store,
        [9; 32],
        neotales_x_auth::Policy::default(),
    );
    let admin_membership = auth
        .create_membership(
            tenant,
            admin_id,
            neotales_x_auth_core::MembershipStatus::Active,
            Timestamp::now_utc(),
        )
        .await
        .expect("admin membership");
    let admin_role_raw: Vec<u8> =
        sqlx::query_scalar("SELECT id FROM auth_role WHERE tenant_id=? AND name='admin'")
            .bind(tenant.as_bytes().as_slice())
            .fetch_one(&database.pool)
            .await
            .expect("admin role");
    let admin_role = Id::from_slice(&admin_role_raw).expect("role id");
    auth.assign_role(admin_membership.id, admin_role, Timestamp::now_utc())
        .await
        .expect("assign admin");
    sign_in(app, email, csrf).await
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn group_routes_are_opt_in_and_their_paths_move() {
    let database = database().await;
    let tenant = tenant(&database.store).await;

    let off = router(&database, tenant, false).into_router();
    let csrf = csrf(&off).await;
    let (status, _, _) = send(
        &off,
        post("/groups", &json!({ "name": "platform" }), Some(&csrf), None),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "group routes stay off until roles(true)"
    );

    let app = router(&database, tenant, false)
        .roles(true)
        .paths(Paths::new().groups("/catalog/groups"))
        .into_router();

    let admin_session =
        create_admin_session(&database, &app, tenant, "admin-groups@example.test", &csrf).await;

    let (status, _, _) = send(
        &app,
        post("/groups", &json!({ "name": "platform" }), Some(&csrf), None),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the default group path is not mounted"
    );

    let (status, _, _) = send(
        &app,
        post(
            "/catalog/groups",
            &json!({ "name": "platform" }),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the CSRF pair is required");

    let (status, _, bytes) = send(
        &app,
        post_signed(
            "/catalog/groups",
            &json!({ "name": "platform" }),
            &admin_session,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let body: Value = serde_json::from_slice(&bytes).expect("json");
    let group = body["id"].as_str().expect("group id").to_owned();

    let (status, _, _) = send(
        &app,
        post_signed(
            "/catalog/groups",
            &json!({ "name": "platform" }),
            &admin_session,
            &csrf,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "a duplicate name in the tenant"
    );

    let credentials = json!({ "email": "group@example.test", "password": PASSWORD });
    let (status, _, bytes) = send(&app, post("/sign-up", &credentials, Some(&csrf), None)).await;
    assert_eq!(status, StatusCode::CREATED);
    let body: Value = serde_json::from_slice(&bytes).expect("json");
    let user = body["user"]["id"].as_str().expect("user id").to_owned();
    let (status, _, bytes) = send(
        &app,
        post_signed(
            "/memberships",
            &json!({ "user_id": user }),
            &admin_session,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let body: Value = serde_json::from_slice(&bytes).expect("json");
    let membership = body["id"].as_str().expect("membership id").to_owned();

    // Only the create path moved; the two member paths keep their defaults.
    let add = format!("/groups/{group}/members");
    let member = json!({ "membership_id": membership });
    let (status, _, _) = send(&app, post_signed(&add, &member, &admin_session, &csrf)).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "the membership is added");
    let (status, _, _) = send(&app, post_signed(&add, &member, &admin_session, &csrf)).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "a repeated add succeeds");

    let remove = format!("/groups/{group}/members/{membership}");
    let (status, _, _) = send(
        &app,
        delete(&remove, Some(&admin_session), Some(&csrf), None),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "the membership is removed");
    let (status, _, _) = send(
        &app,
        delete(&remove, Some(&admin_session), Some(&csrf), None),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "the pair is gone");
}

#[cfg(feature = "password")]
#[tokio::test]
async fn csrf_is_required_and_the_get_sets_the_cookie() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false).into_router();

    let credentials = json!({ "email": "csrf@example.test", "password": PASSWORD });
    let (status, _, _) = send(&app, post("/sign-up", &credentials, None, None)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "no cookie and no header");

    let (status, headers, _) = send(&app, get("/session", None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let cookie = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|text| text.starts_with("neotales.csrf="))
        .expect("csrf cookie on a safe GET")
        .to_owned();
    assert!(
        !cookie.contains("HttpOnly"),
        "the CSRF cookie must be readable by script"
    );

    let csrf = set_cookie(&headers, "neotales.csrf").expect("token");
    let (status, _, _) = send(&app, post("/sign-up", &credentials, Some(&csrf), None)).await;
    assert_eq!(status, StatusCode::CREATED, "a matching pair passes");
}

/// `/memberships` is registered in every build, so the origin rule can be exercised
/// without a session or a CSRF cookie.
#[tokio::test]
async fn a_state_changing_request_from_an_unlisted_origin_is_forbidden() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false).into_router();

    let (status, _, bytes) = send(
        &app,
        with_origin(post("/memberships", &json!({}), None, None), None),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a missing Origin is not localhost"
    );
    assert_eq!(error_of(&bytes), "origin");

    let (status, _, bytes) = send(
        &app,
        with_origin(
            post("/memberships", &json!({}), None, None),
            Some("https://evil.example"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(error_of(&bytes), "origin");
    let body: Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(
        body.as_object().map(serde_json::Map::len),
        Some(1),
        "the refusal names only the failed check: {body}"
    );

    // A local origin passes this check and then meets CSRF, which is still on: the
    // origin rule is in addition to it, not instead of it.
    let (status, _, bytes) = send(
        &app,
        with_origin(
            post("/memberships", &json!({}), None, None),
            Some("http://localhost:3000"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(error_of(&bytes), "csrf");
}

#[tokio::test]
async fn a_configured_origin_list_accepts_only_its_entry() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false)
        .allowed_origins(["https://app.example.test"])
        // Turning CSRF off leaves the origin rule standing.
        .csrf_disabled()
        .into_router();

    let (status, _, _) = send(
        &app,
        with_origin(
            post("/memberships", &json!({}), None, None),
            Some("https://app.example.test"),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the listed origin passes the origin check and reaches the session check"
    );

    for origin in [
        "https://app.example.test:8443",
        "http://app.example.test",
        "https://sub.app.example.test",
        "https://app.example.test.evil.example",
        "http://localhost",
        "http://localhost:3000",
        "http://127.0.0.1",
        "null",
    ] {
        let (status, _, bytes) = send(
            &app,
            with_origin(post("/memberships", &json!({}), None, None), Some(origin)),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{origin} is not listed");
        assert_eq!(error_of(&bytes), "origin", "{origin}");
    }

    let (status, _, bytes) = send(
        &app,
        with_origin(post("/memberships", &json!({}), None, None), None),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a missing Origin is refused too"
    );
    assert_eq!(error_of(&bytes), "origin");
}

#[tokio::test]
async fn an_empty_origin_list_refuses_localhost() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false)
        .allowed_origins(std::iter::empty::<&str>())
        .csrf_disabled()
        .into_router();

    for origin in [
        "http://localhost",
        "http://localhost:3000",
        "http://127.0.0.1:8080",
        "http://[::1]",
    ] {
        let (status, _, bytes) = send(
            &app,
            with_origin(post("/memberships", &json!({}), None, None), Some(origin)),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{origin} is not listed");
        assert_eq!(error_of(&bytes), "origin", "{origin}");
    }
}

/// The Origin rule is for state-changing routes only.
#[cfg(feature = "session")]
#[tokio::test]
async fn a_safe_get_is_not_refused_for_origin() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false).into_router();

    let (status, _, _) = send(
        &app,
        with_origin(get("/session", None), Some("https://evil.example")),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "GET /session answers without a session instead of 403"
    );
}

#[cfg(feature = "apikeys")]
#[tokio::test]
async fn api_key_verify_is_not_refused_for_origin() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false)
        .api_keys(None)
        .expect("api-key prefix")
        .into_router();

    let (status, _, _) = send(
        &app,
        with_origin(get("/api-keys/verify", None), Some("https://evil.example")),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "GET /api-keys/verify answers on its key, not on Origin"
    );
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn the_session_token_is_only_in_the_cookie() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false).into_router();

    let csrf = csrf(&app).await;
    let credentials = json!({ "email": "cookie@example.test", "password": PASSWORD });
    let (status, _, _) = send(&app, post("/sign-up", &credentials, Some(&csrf), None)).await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, headers, bytes) =
        send(&app, post("/sign-in", &credentials, Some(&csrf), None)).await;
    assert_eq!(status, StatusCode::OK);

    let token = set_cookie(&headers, "neotales.session").expect("session cookie");
    assert_ne!(token, "");
    let text = String::from_utf8(bytes).expect("utf-8");
    assert!(
        !text.contains(&token),
        "the session token must not appear in the JSON body: {text}"
    );
    assert!(
        headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .any(|text| text.starts_with("neotales.session=") && text.contains("HttpOnly")),
        "the session cookie is HttpOnly"
    );
}

/// A `DELETE` carrying the session cookie and, when given, the double-submit pair.
#[cfg(feature = "session")]
fn delete(
    path: &str,
    session: Option<&str>,
    csrf: Option<&str>,
    user_agent: Option<&str>,
) -> Request<Body> {
    let mut cookies = Vec::new();
    if let Some(session) = session {
        cookies.push(format!("neotales.session={session}"));
    }
    if let Some(csrf) = csrf {
        cookies.push(format!("neotales.csrf={csrf}"));
    }
    let mut builder = Request::builder()
        .method("DELETE")
        .uri(path)
        .header(header::ORIGIN, "http://localhost");
    if !cookies.is_empty() {
        builder = builder.header(header::COOKIE, cookies.join("; "));
    }
    if let Some(csrf) = csrf {
        builder = builder.header("x-csrf-token", csrf);
    }
    if let Some(user_agent) = user_agent {
        builder = builder.header(header::USER_AGENT, user_agent);
    }
    builder.body(Body::empty()).expect("request")
}

#[cfg(all(feature = "password", feature = "session"))]
async fn register(app: &Router, email: &str, csrf: &str) {
    let credentials = json!({ "email": email, "password": PASSWORD });
    let (status, _, _) = send(app, post("/sign-up", &credentials, Some(csrf), None)).await;
    assert_eq!(status, StatusCode::CREATED);
}

#[cfg(all(feature = "password", feature = "session"))]
async fn sign_in(app: &Router, email: &str, csrf: &str) -> String {
    let credentials = json!({ "email": email, "password": PASSWORD });
    let (status, headers, _) = send(app, post("/sign-in", &credentials, Some(csrf), None)).await;
    assert_eq!(status, StatusCode::OK);
    set_cookie(&headers, "neotales.session").expect("session cookie")
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn near_expiry_session_slides_and_sets_cookie() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, true).into_router();
    let csrf = csrf(&app).await;
    register(&app, "sliding@example.test", &csrf).await;
    let token = sign_in(&app, "sliding@example.test", &csrf).await;
    let expiry = (Timestamp::now_utc() + time::Duration::minutes(1))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    sqlx::query("UPDATE auth_session SET expires_at=?")
        .bind(&expiry)
        .execute(&database.pool)
        .await
        .unwrap();
    let app = router(&database, tenant, true)
        .into_router()
        .layer(Extension(ConnectInfo(SocketAddr::from((
            [198, 51, 100, 42],
            44444,
        )))));
    let (status, headers, _) = send(
        &app,
        Request::builder()
            .method("GET")
            .uri("/session")
            .header(header::COOKIE, format!("neotales.session={token}"))
            .header(header::USER_AGENT, "sliding-agent/3")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        cookie_header(&headers, "neotales.session")
            .is_some_and(|value| value.contains("Max-Age=86400"))
    );
    let updated: String = sqlx::query_scalar("SELECT expires_at FROM auth_session")
        .fetch_one(&database.pool)
        .await
        .unwrap();
    assert!(
        Timestamp::parse(&updated, &time::format_description::well_known::Rfc3339).unwrap()
            > Timestamp::now_utc() + time::Duration::hours(23)
    );
    let audit =
        sqlx::query("SELECT ip, user_agent FROM auth_audit WHERE action='auth.session.extended'")
            .fetch_all(&database.pool)
            .await
            .unwrap();
    assert_eq!(audit.len(), 1);
    assert_eq!(
        audit[0].get::<Option<String>, _>("ip").as_deref(),
        Some("198.51.100.42")
    );
    assert_eq!(
        audit[0].get::<Option<String>, _>("user_agent").as_deref(),
        Some("sliding-agent/3")
    );
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn fresh_cookie_is_not_rewritten_and_revoke_invalidates_cached_session() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false).into_router();
    let csrf = csrf(&app).await;
    register(&app, "cached@example.test", &csrf).await;
    let token = sign_in(&app, "cached@example.test", &csrf).await;
    let before: (String, String) =
        sqlx::query_as("SELECT expires_at,last_seen_at FROM auth_session")
            .fetch_one(&database.pool)
            .await
            .unwrap();
    for _ in 0..2 {
        let (status, headers, _) = send(
            &app,
            get("/session", Some(&format!("neotales.session={token}"))),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(cookie_header(&headers, "neotales.session").is_none());
    }
    let after: (String, String) =
        sqlx::query_as("SELECT expires_at,last_seen_at FROM auth_session")
            .fetch_one(&database.pool)
            .await
            .unwrap();
    assert_eq!(before, after);
    let second_router = router(&database, tenant, false).into_router();
    let (status, _, _) = send(
        &second_router,
        post_signed("/sign-out", &json!({}), &token, &csrf),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = send(
        &app,
        get("/session", Some(&format!("neotales.session={token}"))),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn zero_cache_duration_reads_the_store_each_time() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false).into_router();
    let csrf = csrf(&app).await;
    register(&app, "no-cache@example.test", &csrf).await;
    let token = sign_in(&app, "no-cache@example.test", &csrf).await;
    let cookie = format!("neotales.session={token}");
    assert_eq!(
        send(&app, get("/session", Some(&cookie))).await.0,
        StatusCode::OK
    );
    sqlx::query("UPDATE auth_session SET revoked_at=created_at")
        .execute(&database.pool)
        .await
        .unwrap();
    assert_eq!(
        send(&app, get("/session", Some(&cookie))).await.0,
        StatusCode::UNAUTHORIZED
    );
}

/// `GET /sessions` as the caller, returning the listed entries.
#[cfg(feature = "session")]
async fn session_list(app: &Router, path: &str, session: &str) -> Vec<Value> {
    let cookie = format!("neotales.session={session}");
    let (status, _, bytes) = send(app, get(path, Some(&cookie))).await;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_slice(&bytes).expect("json");
    body.get("sessions")
        .and_then(Value::as_array)
        .cloned()
        .expect("sessions array")
}

#[cfg(feature = "session")]
fn listed_id(entry: &Value) -> String {
    entry
        .get("id")
        .and_then(Value::as_str)
        .expect("session id")
        .to_owned()
}

#[cfg(feature = "session")]
fn is_current(entry: &Value) -> bool {
    entry.get("current").and_then(Value::as_bool) == Some(true)
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn sessions_list_the_callers_live_sessions_without_a_token() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false).into_router();
    let csrf = csrf(&app).await;
    register(&app, "list@example.test", &csrf).await;
    let first = sign_in(&app, "list@example.test", &csrf).await;
    let second = sign_in(&app, "list@example.test", &csrf).await;
    register(&app, "elsewhere@example.test", &csrf).await;
    let other = sign_in(&app, "elsewhere@example.test", &csrf).await;
    let list_uid = session_user(&app, &first).await;
    let other_uid = session_user(&app, &other).await;
    activate_memberships(&database, tenant, &[&list_uid, &other_uid]).await;

    let (status, _, _) = send(&app, get("/sessions", None)).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a list needs a signed-in caller"
    );

    let cookie = format!("neotales.session={first}");
    let (status, _, bytes) = send(&app, get("/sessions", Some(&cookie))).await;
    assert_eq!(status, StatusCode::OK);
    let text = String::from_utf8(bytes.clone()).expect("utf-8");
    let body: Value = serde_json::from_slice(&bytes).expect("json");
    let sessions = body
        .get("sessions")
        .and_then(Value::as_array)
        .expect("sessions array");
    assert_eq!(sessions.len(), 2, "the caller's two sessions");
    assert_eq!(
        sessions.iter().filter(|entry| is_current(entry)).count(),
        1,
        "exactly one is the current session"
    );
    for entry in sessions {
        assert!(entry.get("id").and_then(Value::as_str).is_some());
        assert!(entry.get("expires_at").and_then(Value::as_i64).is_some());
        assert!(entry.get("token").is_none(), "no bearer value");
        assert!(entry.get("token_digest").is_none(), "no digest");
    }
    assert!(!text.contains(&first), "the token is not echoed: {text}");
    assert!(!text.contains(&second), "the token is not echoed: {text}");
    assert!(
        !text.contains(&other),
        "another account's token is absent: {text}"
    );

    // The other account's session is not in the caller's list, and the caller's are not
    // in the other account's.
    let theirs = session_list(&app, "/sessions", &other).await;
    assert_eq!(
        theirs.len(),
        1,
        "the other account has its own session only"
    );
    let theirs = listed_id(&theirs[0]);
    let mine: Vec<String> = sessions.iter().map(listed_id).collect();
    assert!(!mine.contains(&theirs), "another account's session id");
    let their_view = session_list(&app, "/sessions", &other).await;
    assert_eq!(
        listed_id(&their_view[0]),
        theirs,
        "the list is a store read"
    );
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn revoke_one_moves_only_the_named_session_of_the_caller() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false).into_router();
    let csrf = csrf(&app).await;
    register(&app, "revoke@example.test", &csrf).await;
    let first = sign_in(&app, "revoke@example.test", &csrf).await;
    let second = sign_in(&app, "revoke@example.test", &csrf).await;
    register(&app, "stranger@example.test", &csrf).await;
    let stranger = sign_in(&app, "stranger@example.test", &csrf).await;
    activate_session_members(&app, &database, tenant, &[&first, &stranger]).await;

    let listed = session_list(&app, "/sessions", &first).await;
    let pick = |current: bool| {
        listed
            .iter()
            .find(|entry| is_current(entry) == current)
            .map(listed_id)
            .expect("session entry")
    };
    let (current, retired) = (pick(true), pick(false));

    // The CSRF check guards the revoke.
    let (status, _, _) = send(
        &app,
        delete(&format!("/sessions/{retired}"), Some(&first), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "no CSRF pair, no revoke");

    // Another account's identifier is not a revoke.
    let stranger_id = listed_id(&session_list(&app, "/sessions", &stranger).await[0]);
    let (status, _, _) = send(
        &app,
        delete(
            &format!("/sessions/{stranger_id}"),
            Some(&first),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = send(
        &app,
        get("/session", Some(&format!("neotales.session={stranger}"))),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "another account's session stays live"
    );

    // The caller's own identifier is revoked.
    let (status, headers, _) = send(
        &app,
        delete(
            &format!("/sessions/{retired}"),
            Some(&first),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        cookie_header(&headers, "neotales.session").is_none(),
        "revoking another session leaves the caller's cookie alone"
    );
    let (status, _, _) = send(
        &app,
        get("/session", Some(&format!("neotales.session={second}"))),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the revoked session is gone"
    );
    let (status, _, _) = send(
        &app,
        get("/session", Some(&format!("neotales.session={first}"))),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the presented session survives");

    // Revoking the presented session clears its cookie.
    let (status, headers, _) = send(
        &app,
        delete(
            &format!("/sessions/{current}"),
            Some(&first),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        cookie_header(&headers, "neotales.session").is_some_and(|text| text.contains("Max-Age=0")),
        "the current session's cookie is cleared"
    );
    let (status, _, _) = send(
        &app,
        get("/session", Some(&format!("neotales.session={first}"))),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn revoke_current_session_rotates_csrf_cookie() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false).into_router();
    let csrf = csrf(&app).await;
    register(&app, "rotate-revoke@example.test", &csrf).await;
    let session = sign_in(&app, "rotate-revoke@example.test", &csrf).await;
    let uid = session_user(&app, &session).await;
    activate_memberships(&database, tenant, &[&uid]).await;
    let current = session_list(&app, "/sessions", &session)
        .await
        .iter()
        .find(|entry| is_current(entry))
        .map(listed_id)
        .expect("current session");

    let (status, headers, _) = send(
        &app,
        delete(
            &format!("/sessions/{current}"),
            Some(&session),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let rotated_csrf = cookie_header(&headers, "neotales.csrf")
        .and_then(|text| text.split(';').next())
        .and_then(|pair| pair.split_once('='))
        .map(|(_, value)| value.to_owned())
        .expect("revoking current session must rotate CSRF cookie");
    assert_ne!(rotated_csrf, csrf);
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn revoke_others_keeps_the_presented_cookie() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false).into_router();
    let csrf = csrf(&app).await;
    register(&app, "others@example.test", &csrf).await;
    let first = sign_in(&app, "others@example.test", &csrf).await;
    let second = sign_in(&app, "others@example.test", &csrf).await;
    register(&app, "untouched@example.test", &csrf).await;
    let untouched = sign_in(&app, "untouched@example.test", &csrf).await;
    let others_uid = session_user(&app, &first).await;
    let untouched_uid = session_user(&app, &untouched).await;
    activate_memberships(&database, tenant, &[&others_uid, &untouched_uid]).await;

    let (status, headers, _) =
        send(&app, delete("/sessions", Some(&first), Some(&csrf), None)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        cookie_header(&headers, "neotales.session").is_none(),
        "revoke-others sets no cookie"
    );
    let (status, _, _) = send(
        &app,
        get("/session", Some(&format!("neotales.session={second}"))),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the other session is gone"
    );
    let (status, _, _) = send(
        &app,
        get("/session", Some(&format!("neotales.session={first}"))),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the presented session stays");
    let (status, _, _) = send(
        &app,
        get("/session", Some(&format!("neotales.session={untouched}"))),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "another account's session is untouched"
    );
    assert_eq!(
        session_list(&app, "/sessions", &first).await.len(),
        1,
        "only the presented session is left"
    );
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn revoke_all_clears_the_cookie_and_every_session() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false).into_router();
    let csrf = csrf(&app).await;
    register(&app, "all@example.test", &csrf).await;
    let first = sign_in(&app, "all@example.test", &csrf).await;
    let second = sign_in(&app, "all@example.test", &csrf).await;
    register(&app, "unrelated@example.test", &csrf).await;
    let unrelated = sign_in(&app, "unrelated@example.test", &csrf).await;
    let all_uid = session_user(&app, &first).await;
    let unrelated_uid = session_user(&app, &unrelated).await;
    activate_memberships(&database, tenant, &[&all_uid, &unrelated_uid]).await;

    let (status, headers, _) = send(
        &app,
        delete("/sessions/all", Some(&first), Some(&csrf), None),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        cookie_header(&headers, "neotales.session").is_some_and(|text| text.contains("Max-Age=0")),
        "revoke-all clears the cookie"
    );
    for token in [&first, &second] {
        let (status, _, _) = send(
            &app,
            get("/session", Some(&format!("neotales.session={token}"))),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "every session is gone");
    }
    let (status, _, _) = send(
        &app,
        get("/session", Some(&format!("neotales.session={unrelated}"))),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "another account's session is untouched"
    );
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn a_revoke_is_audited_without_the_token() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let address = SocketAddr::from(([203, 0, 113, 11], 51515));
    let app = router(&database, tenant, true)
        .into_router()
        .layer(Extension(ConnectInfo(address)));
    let csrf = csrf(&app).await;
    register(&app, "audited-revoke@example.test", &csrf).await;
    let first = sign_in(&app, "audited-revoke@example.test", &csrf).await;
    let second = sign_in(&app, "audited-revoke@example.test", &csrf).await;
    let uid = session_user(&app, &first).await;
    activate_memberships(&database, tenant, &[&uid]).await;

    let (status, _, _) = send(
        &app,
        delete(
            "/sessions",
            Some(&first),
            Some(&csrf),
            Some("router-test/2"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let rows = sqlx::query(
        "SELECT actor_id, outcome, ip, user_agent FROM auth_audit WHERE action = 'auth.session.revoked'",
    )
    .fetch_all(&database.pool)
    .await
    .expect("audit rows");
    assert_eq!(rows.len(), 1, "one revoke writes one row");
    let row = &rows[0];
    let actor: Vec<u8> = sqlx::query_scalar("SELECT id FROM auth_user WHERE email = ?")
        .bind("audited-revoke@example.test")
        .fetch_one(&database.pool)
        .await
        .expect("user id");
    assert_eq!(row.get::<Vec<u8>, _>("actor_id"), actor);
    assert_eq!(row.get::<String, _>("outcome"), "ok");
    assert_eq!(
        row.get::<Option<String>, _>("ip").as_deref(),
        Some("203.0.113.11")
    );
    assert_eq!(
        row.get::<Option<String>, _>("user_agent").as_deref(),
        Some("router-test/2")
    );
    let text = format!(
        "{}{}{}",
        row.get::<String, _>("outcome"),
        row.get::<Option<String>, _>("ip").unwrap_or_default(),
        row.get::<Option<String>, _>("user_agent")
            .unwrap_or_default(),
    );
    assert!(!text.contains(&first), "the row has no token");
    assert!(!text.contains(&second), "the row has no token");
}

#[cfg(feature = "session")]
async fn custom_revoke_others() -> (StatusCode, &'static str) {
    (StatusCode::IM_A_TEAPOT, "custom revoke others")
}

#[cfg(feature = "session")]
#[tokio::test]
async fn the_revoke_others_handler_is_overridable() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false)
        .revoke_others(custom_revoke_others)
        .into_router();

    let (status, _, bytes) = send(&app, delete("/sessions", None, None, None)).await;
    assert_eq!(status, StatusCode::IM_A_TEAPOT);
    assert_eq!(
        String::from_utf8(bytes).expect("utf-8"),
        "custom revoke others"
    );
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn session_paths_move_and_the_defaults_stop_answering() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false)
        .paths(
            Paths::new()
                .sessions("/auth/sessions")
                .sessions_others("/auth/sessions/others")
                .sessions_all("/auth/sessions/all")
                .session_id("/auth/sessions/{session_id}"),
        )
        .into_router();
    let csrf = csrf(&app).await;
    register(&app, "moved@example.test", &csrf).await;
    let first = sign_in(&app, "moved@example.test", &csrf).await;
    let second = sign_in(&app, "moved@example.test", &csrf).await;
    activate_session_members(&app, &database, tenant, &[&first]).await;

    let (status, _, _) = send(
        &app,
        get("/sessions", Some(&format!("neotales.session={first}"))),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the default list path is not registered"
    );
    let listed = session_list(&app, "/auth/sessions", &first).await;
    assert_eq!(listed.len(), 2);
    let retired = listed
        .iter()
        .find(|entry| !is_current(entry))
        .map(listed_id)
        .expect("the other session");

    let (status, _, _) = send(
        &app,
        delete(
            &format!("/sessions/{retired}"),
            Some(&first),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the default revoke-one path is not registered"
    );
    let (status, _, _) = send(
        &app,
        delete(
            &format!("/auth/sessions/{retired}"),
            Some(&first),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = send(
        &app,
        get("/session", Some(&format!("neotales.session={second}"))),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "the moved route revoked");

    let (status, _, _) = send(
        &app,
        delete("/sessions/others", Some(&first), Some(&csrf), None),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the default revoke-others path is not registered"
    );
    let (status, _, _) = send(
        &app,
        delete("/auth/sessions/others", Some(&first), Some(&csrf), None),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = send(
        &app,
        delete("/sessions/all", Some(&first), Some(&csrf), None),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the default revoke-all path is not registered"
    );
    let (status, headers, _) = send(
        &app,
        delete("/auth/sessions/all", Some(&first), Some(&csrf), None),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        cookie_header(&headers, "neotales.session").is_some_and(|text| text.contains("Max-Age=0"))
    );
}

#[cfg(all(feature = "email-signin", not(feature = "password")))]
#[tokio::test]
async fn session_routes_work_with_password_compiled_out() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let user_id = email_user(&database, tenant).await;
    activate_memberships(&database, tenant, &[&user_id.to_string()]).await;
    let (issued, sink) = proof_recorder();
    let app = router(&database, tenant, false)
        .on_proof(sink)
        .into_router();
    let csrf = csrf(&app).await;

    let (status, _, _) = send(
        &app,
        post(
            "/email/sign-in/request",
            &json!({ "email": "signin@example.test" }),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let proof = issued.lock().expect("hook")[0].2.clone();
    let (status, headers, _) = send(
        &app,
        post(
            "/email/sign-in",
            &json!({ "token": proof }),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let session = set_cookie(&headers, "neotales.session").expect("session cookie");

    let listed = session_list(&app, "/sessions", &session).await;
    assert_eq!(listed.len(), 1, "the proof's session is listed");
    assert!(is_current(&listed[0]));
    let (status, headers, _) = send(
        &app,
        delete("/sessions/all", Some(&session), Some(&csrf), None),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        cookie_header(&headers, "neotales.session").is_some_and(|text| text.contains("Max-Age=0"))
    );
    let (status, _, _) = send(
        &app,
        get("/session", Some(&format!("neotales.session={session}"))),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn a_denied_sign_in_is_audited_with_the_connection_ip() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let address = SocketAddr::from(([203, 0, 113, 9], 51515));
    let app = router(&database, tenant, true)
        .into_router()
        .layer(Extension(ConnectInfo(address)));

    let csrf = csrf(&app).await;
    let credentials = json!({ "email": "audit@example.test", "password": PASSWORD });
    let (status, _, _) = send(&app, post("/sign-up", &credentials, Some(&csrf), None)).await;
    assert_eq!(status, StatusCode::CREATED);

    let wrong = json!({ "email": "audit@example.test", "password": "not the password" });
    let (status, _, _) = send(
        &app,
        post("/sign-in", &wrong, Some(&csrf), Some("router-test/1")),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let rows = sqlx::query(
        "SELECT outcome, ip, user_agent FROM auth_audit WHERE action = 'auth.session.denied'",
    )
    .fetch_all(&database.pool)
    .await
    .expect("audit rows");
    assert_eq!(rows.len(), 1, "one denied sign-in writes one row");
    let row = &rows[0];
    assert_eq!(row.get::<String, _>("outcome"), "denied");
    assert_eq!(
        row.get::<Option<String>, _>("ip").as_deref(),
        Some("203.0.113.9")
    );
    assert_eq!(
        row.get::<Option<String>, _>("user_agent").as_deref(),
        Some("router-test/1")
    );
}

#[cfg(feature = "session")]
#[tokio::test]
async fn the_secure_choice_comes_from_the_constructor() {
    let database = database().await;
    let tenant = tenant(&database.store).await;

    let secure = AuthRouter::new(Arc::clone(&database.store), tenant, [9; 32], true).into_router();
    let (_, headers, _) = send(&secure, get("/session", None)).await;
    assert!(
        cookie_header(&headers, "__Host-neotales.csrf")
            .is_some_and(|text| text.contains("; Secure") && text.contains("; Path=/")),
        "the constructor's `true` defaults to __Host- and marks the cookie Secure"
    );

    let plain = router(&database, tenant, false).into_router();
    let (_, headers, _) = send(&plain, get("/session", None)).await;
    assert!(
        cookie_header(&headers, "neotales.csrf").is_some_and(|text| !text.contains("; Secure")),
        "the constructor's `false` omits Secure"
    );
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn token_routes_are_absent_without_a_proof_hook() {
    let database = database().await;
    let tenant = tenant(&database.store).await;

    let closed = router(&database, tenant, false).into_router();
    let closed_csrf = csrf(&closed).await;
    for path in [
        "/email/verify/request",
        "/password/reset/request",
        "/invitations",
    ] {
        let (status, _, _) = send(&closed, post(path, &json!({}), Some(&closed_csrf), None)).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "{path} is not registered without a proof hook"
        );
    }

    // The consume routes accept a request; an empty body is a 400, not a 404.
    let (status, _, _) = send(
        &closed,
        post("/email/verify", &json!({}), Some(&closed_csrf), None),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = send(
        &closed,
        post("/password/reset", &json!({}), Some(&closed_csrf), None),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = send(
        &closed,
        post("/invitations/accept", &json!({}), Some(&closed_csrf), None),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The same paths with a hook are mounted.
    let open = router(&database, tenant, false)
        .on_proof(|_, _, _| {})
        .into_router();
    let open_csrf = csrf(&open).await;
    let (status, _, _) = send(
        &open,
        post(
            "/email/verify/request",
            &json!({ "email": "nobody@example.test" }),
            Some(&open_csrf),
            None,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::ACCEPTED,
        "unknown email still answers 202, so the route exists"
    );
    let (status, _, _) = send(
        &open,
        post(
            "/password/reset/request",
            &json!({ "email": "nobody@example.test" }),
            Some(&open_csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (status, _, _) = send(
        &open,
        post("/invitations", &json!({}), Some(&open_csrf), None),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "mounted, so the auth check runs before body parsing"
    );
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn invitation_issue_delivers_the_token_and_returns_none() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let issued: Arc<Mutex<Vec<(String, TokenKind, String)>>> = Arc::default();
    let sink = Arc::clone(&issued);
    let app = router(&database, tenant, false)
        .on_proof(move |email, kind, token| {
            sink.lock()
                .expect("hook")
                .push((email.to_owned(), kind, token.expose().to_owned()));
        })
        .into_router();

    let (_, headers, _) = send(&app, get("/session", None)).await;
    let csrf = set_cookie(&headers, "neotales.csrf").expect("csrf cookie");
    let admin_session =
        create_admin_session(&database, &app, tenant, "invite-admin@example.test", &csrf).await;

    let expires = (Timestamp::now_utc() + time::Duration::hours(1))
        .format(&time::format_description::well_known::Rfc3339)
        .expect("timestamp");
    let body = json!({ "email": "invite@example.test", "expires_at": expires });
    let (status, _, bytes) = send(
        &app,
        post_signed("/invitations", &body, &admin_session, &csrf),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::ACCEPTED,
        "the same accepted body as a proof"
    );

    let received = issued.lock().expect("hook");
    assert_eq!(received.len(), 1, "the hook receives the invitation token");
    assert_eq!(received[0].0, "invite@example.test");
    assert_eq!(received[0].1, TokenKind::Invitation);
    assert_ne!(received[0].2, "");

    let text = String::from_utf8(bytes).expect("utf-8");
    let parsed: Value = serde_json::from_str(&text).expect("json");
    assert!(
        parsed.get("token").is_none(),
        "the body has no token: {text}"
    );
    assert!(
        !text.contains(&received[0].2),
        "the token never reaches the body: {text}"
    );
    assert_eq!(
        parsed.get("status").and_then(Value::as_str),
        Some("accepted")
    );
}

#[cfg(feature = "email-signin")]
async fn email_user(database: &Database, tenant: Id) -> Id {
    let id = Id::now_v7();
    let user = neotales_x_auth_core::User {
        id,
        tenant_id: tenant,
        email: "signin@example.test".to_owned(),
    };
    database
        .store
        .create_user(
            &user,
            "$argon2id$v=19$m=64,t=1,p=1$c2FsdA$aGFzaA",
            None,
            Timestamp::now_utc(),
        )
        .await
        .expect("user");
    id
}

#[cfg(feature = "email-signin")]
type IssuedProofs = Arc<Mutex<Vec<(String, TokenKind, String)>>>;

#[cfg(feature = "email-signin")]
fn proof_recorder() -> (
    IssuedProofs,
    impl Fn(&str, TokenKind, &neotales_x_auth::Secret) + Send + Sync,
) {
    let issued: IssuedProofs = Arc::default();
    let sink = Arc::clone(&issued);
    (issued, move |email, kind, token| {
        sink.lock()
            .expect("hook")
            .push((email.to_owned(), kind, token.expose().to_owned()));
    })
}

#[cfg(feature = "email-signin")]
#[tokio::test]
async fn email_sign_in_issues_a_session_once_and_keeps_the_token_out_of_the_body() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let user = email_user(&database, tenant).await;
    let (issued, sink) = proof_recorder();
    let app = router(&database, tenant, false)
        .on_proof(sink)
        .into_router();
    let csrf = csrf(&app).await;

    let (status, _, _) = send(
        &app,
        post(
            "/email/sign-in/request",
            &json!({ "email": "not-an-email" }),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a malformed email is invalid input, not a conflict"
    );

    let (status, _, bytes) = send(
        &app,
        post(
            "/email/sign-in/request",
            &json!({ "email": "  SignIn@Example.Test  " }),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let text = String::from_utf8(bytes).expect("utf-8");
    let token = {
        let received = issued.lock().expect("hook");
        assert_eq!(received.len(), 1, "the hook receives the proof");
        assert_eq!(
            received[0].0, "signin@example.test",
            "the hook receives the normalized address, not the raw body"
        );
        assert_eq!(received[0].1, TokenKind::EmailSignIn);
        let token = received[0].2.clone();
        assert_ne!(token, "");
        assert!(
            !text.contains(&token),
            "the proof token never reaches the response body: {text}"
        );
        token
    };

    let (status, headers, bytes) = send(
        &app,
        post(
            "/email/sign-in",
            &json!({ "token": token }),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let session_token = set_cookie(&headers, "neotales.session").expect("session cookie");
    assert_ne!(session_token, "");
    let body: Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(
        body.get("user_id").and_then(Value::as_str),
        Some(user.to_string().as_str())
    );
    assert!(
        !String::from_utf8_lossy(&bytes).contains(&token),
        "the proof token is not echoed"
    );
    assert!(
        !String::from_utf8_lossy(&bytes).contains(&session_token),
        "the session token is only in the cookie"
    );

    let cookie = format!("neotales.session={session_token}");
    let (status, _, _) = send(&app, get("/session", Some(&cookie))).await;
    assert_eq!(status, StatusCode::OK, "the issued session resolves");

    let (status, _, _) = send(
        &app,
        post(
            "/email/sign-in",
            &json!({ "token": token }),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "a proof is spent once");
}

#[cfg(feature = "email-signin")]
#[tokio::test]
async fn email_sign_in_paths_move_and_the_defaults_stop_answering() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    email_user(&database, tenant).await;
    let (issued, sink) = proof_recorder();
    let app = router(&database, tenant, false)
        .paths(
            Paths::new()
                .email_signin_request("/auth/email/start")
                .email_signin("/auth/email/finish"),
        )
        .on_proof(sink)
        .into_router();
    let csrf = csrf(&app).await;

    let (status, _, _) = send(
        &app,
        post(
            "/email/sign-in/request",
            &json!({ "email": "signin@example.test" }),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the default issue path is not registered"
    );
    let (status, _, _) = send(
        &app,
        post(
            "/auth/email/start",
            &json!({ "email": "signin@example.test" }),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let token = issued.lock().expect("hook")[0].2.clone();

    let (status, _, _) = send(
        &app,
        post(
            "/auth/email/finish",
            &json!({ "token": token }),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = send(
        &app,
        post(
            "/email/sign-in",
            &json!({ "token": token }),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the default spend path is not registered either"
    );
}

#[cfg(feature = "email-signin")]
async fn custom_email_sign_in() -> (StatusCode, &'static str) {
    (StatusCode::IM_A_TEAPOT, "custom email sign in")
}

#[cfg(feature = "email-signin")]
#[tokio::test]
async fn email_sign_in_handler_is_overridable() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false)
        .email_signin(custom_email_sign_in)
        .into_router();

    let (status, _, bytes) = send(
        &app,
        post("/email/sign-in", &json!({ "token": "unused" }), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::IM_A_TEAPOT);
    assert_eq!(
        String::from_utf8(bytes).expect("utf-8"),
        "custom email sign in"
    );
}

#[cfg(feature = "email-signin")]
#[tokio::test]
async fn the_email_sign_in_issue_route_is_absent_without_a_proof_hook() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false).into_router();
    let csrf = csrf(&app).await;

    let (status, _, _) = send(
        &app,
        post(
            "/email/sign-in/request",
            &json!({ "email": "signin@example.test" }),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the issue route needs the hook"
    );
    let (status, _, _) = send(&app, post("/email/sign-in", &json!({}), Some(&csrf), None)).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "the spend route is mounted and checks its body"
    );
}

#[cfg(all(feature = "email-signin", not(feature = "password")))]
#[tokio::test]
async fn email_sign_in_works_with_password_compiled_out() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    email_user(&database, tenant).await;
    let (issued, sink) = proof_recorder();
    let app = router(&database, tenant, false)
        .on_proof(sink)
        .into_router();
    let csrf = csrf(&app).await;

    let (status, _, _) = send(&app, post("/sign-in", &json!({}), Some(&csrf), None)).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "password sign-in is not compiled in"
    );

    let (status, _, _) = send(
        &app,
        post(
            "/email/sign-in/request",
            &json!({ "email": "signin@example.test" }),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let token = issued.lock().expect("hook")[0].2.clone();
    let (status, headers, _) = send(
        &app,
        post(
            "/email/sign-in",
            &json!({ "token": token }),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(set_cookie(&headers, "neotales.session").is_some());
}

#[cfg(feature = "apikeys")]
async fn key_user(database: &Database, tenant: Id) -> Id {
    let id = Id::now_v7();
    let user = neotales_x_auth_core::User {
        id,
        tenant_id: tenant,
        email: "key@example.test".to_owned(),
    };
    database
        .store
        .create_user(
            &user,
            "$argon2id$v=19$m=64,t=1,p=1$c2FsdA$aGFzaA",
            None,
            Timestamp::now_utc(),
        )
        .await
        .expect("user");
    let auth = neotales_x_auth::Auth::new(
        &*database.store,
        [9; 32],
        neotales_x_auth::Policy::default(),
    );
    auth.create_membership(
        tenant,
        id,
        neotales_x_auth_core::MembershipStatus::Active,
        Timestamp::now_utc(),
    )
    .await
    .expect("membership");
    id
}

#[cfg(all(feature = "apikeys", feature = "session"))]
async fn key_user_session(database: &Database, tenant: Id, user_id: Id) -> String {
    let raw = format!("session-token-{}", Id::now_v7());
    let auth = neotales_x_auth::Auth::new(
        &*database.store,
        [9; 32],
        neotales_x_auth::Policy::default(),
    );
    let (digest, _) = auth.session_digest(&raw);
    let mut versioned = Vec::with_capacity(33);
    versioned.push(1);
    versioned.extend_from_slice(&digest);
    let now_str = Timestamp::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .expect("now");
    let exp_str = (Timestamp::now_utc() + Duration::hours(1))
        .format(&time::format_description::well_known::Rfc3339)
        .expect("exp");
    sqlx::query(
        "INSERT INTO auth_session(id,user_id,tenant_id,token_digest,expires_at,created_at) VALUES(?,?,?,?,?,?)",
    )
    .bind(Id::now_v7().as_bytes().as_slice())
    .bind(user_id.as_bytes().as_slice())
    .bind(tenant.as_bytes().as_slice())
    .bind(versioned)
    .bind(exp_str)
    .bind(now_str)
    .execute(&database.pool)
    .await
    .expect("session");
    raw
}

#[cfg(all(feature = "apikeys", feature = "session"))]
#[tokio::test]
async fn api_key_route_issues_the_key_once() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let user = key_user(&database, tenant).await;
    let session = key_user_session(&database, tenant, user).await;
    let app = router(&database, tenant, false)
        .api_keys(None)
        .expect("api-key prefix")
        .csrf_disabled()
        .into_router();

    let expires = (Timestamp::now_utc() + Duration::hours(1))
        .format(&time::format_description::well_known::Rfc3339)
        .expect("timestamp");
    let request = Request::builder()
        .method("POST")
        .uri("/api-keys")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ORIGIN, "http://localhost")
        .header(header::COOKIE, format!("neotales.session={session}"))
        .body(Body::from(
            json!({ "user_id": user.to_string(), "scopes": ["read"], "expires_at": expires })
                .to_string(),
        ))
        .expect("request");
    let (status, _, bytes) = send(&app, request).await;
    assert_eq!(status, StatusCode::CREATED);
    let body: Value = serde_json::from_slice(&bytes).expect("json");
    let key = body.get("key").and_then(Value::as_str).expect("key");
    assert!(
        key.starts_with("nak_"),
        "presented key uses the default prefix"
    );

    let (status, _, bytes) = send(&app, get("/api-keys/verify", None).layer_request(key)).await;
    assert_eq!(status, StatusCode::OK);
    let verified: Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(
        verified.get("user_id").and_then(Value::as_str),
        Some(user.to_string().as_str())
    );
}

/// A tiny extension trait so the API-key lookup test can attach a bearer header.
#[cfg(feature = "apikeys")]
trait WithKey {
    fn layer_request(self, key: &str) -> Self;
}

#[cfg(feature = "apikeys")]
impl WithKey for Request<Body> {
    fn layer_request(mut self, key: &str) -> Self {
        self.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {key}").parse().expect("header"),
        );
        self
    }
}

#[cfg(all(feature = "apikeys", feature = "session", feature = "password"))]
async fn issue_key(app: &Router, user_id: &str, session: &str, csrf: &str) -> String {
    let expires = (Timestamp::now_utc() + Duration::hours(1))
        .format(&time::format_description::well_known::Rfc3339)
        .expect("timestamp");
    let (status, _, bytes) = send(
        app,
        post_signed(
            "/api-keys",
            &json!({ "user_id": user_id, "scopes": [], "expires_at": expires }),
            session,
            csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let body: Value = serde_json::from_slice(&bytes).expect("json");
    body.get("key")
        .and_then(Value::as_str)
        .expect("presented key")
        .to_owned()
}

#[cfg(all(feature = "apikeys", feature = "session", feature = "password"))]
async fn verified_key_id(app: &Router, key: &str) -> String {
    let (status, _, bytes) = send(app, get("/api-keys/verify", None).layer_request(key)).await;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_slice(&bytes).expect("json");
    body.get("id")
        .and_then(Value::as_str)
        .expect("key id")
        .to_owned()
}

#[cfg(feature = "session")]
async fn session_user(app: &Router, session: &str) -> String {
    let cookie = format!("neotales.session={session}");
    let (status, _, bytes) = send(app, get("/session", Some(&cookie))).await;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_slice(&bytes).expect("json");
    body.get("user_id")
        .and_then(Value::as_str)
        .expect("user id")
        .to_owned()
}

#[cfg(feature = "session")]
async fn activate_memberships(database: &Database, tenant: Id, user_ids: &[&str]) {
    let auth = neotales_x_auth::Auth::new(
        &*database.store,
        [9; 32],
        neotales_x_auth::Policy::default(),
    );
    for id in user_ids {
        auth.create_membership(
            tenant,
            Id::parse_str(id).expect("user id"),
            neotales_x_auth_core::MembershipStatus::Active,
            Timestamp::now_utc(),
        )
        .await
        .expect("membership");
    }
}

#[cfg(feature = "session")]
async fn activate_session_members(
    app: &Router,
    database: &Database,
    tenant: Id,
    sessions: &[&str],
) {
    let mut ids = Vec::with_capacity(sessions.len());
    for session in sessions {
        ids.push(session_user(app, session).await);
    }
    let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    activate_memberships(database, tenant, &refs).await;
}

#[cfg(all(feature = "apikeys", feature = "session", feature = "password"))]
#[tokio::test]
async fn api_key_revoke_is_owner_scoped_and_not_repeatable() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, true)
        .api_keys(None)
        .expect("api-key prefix")
        .into_router();
    let csrf = csrf(&app).await;
    register(&app, "key-owner@example.test", &csrf).await;
    register(&app, "key-stranger@example.test", &csrf).await;
    let session = sign_in(&app, "key-owner@example.test", &csrf).await;
    let stranger = sign_in(&app, "key-stranger@example.test", &csrf).await;
    let owner = session_user(&app, &session).await;
    let stranger_id = session_user(&app, &stranger).await;
    activate_memberships(&database, tenant, &[&owner, &stranger_id]).await;

    let key = issue_key(&app, &owner, &session, &csrf).await;
    let key_id = verified_key_id(&app, &key).await;
    let stranger_key = issue_key(&app, &stranger_id, &stranger, &csrf).await;
    let stranger_key_id = verified_key_id(&app, &stranger_key).await;

    // CSRF guards the revoke, and the caller must be signed in.
    let (status, _, _) = send(
        &app,
        delete(&format!("/api-keys/{key_id}"), Some(&session), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "no CSRF pair, no revoke");
    let (status, _, _) = send(
        &app,
        delete(&format!("/api-keys/{key_id}"), None, Some(&csrf), None),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "no session, no revoke");

    // Another account's identifier is not a revoke, and its key stays usable.
    let (status, _, _) = send(
        &app,
        delete(
            &format!("/api-keys/{stranger_key_id}"),
            Some(&session),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = send(
        &app,
        get("/api-keys/verify", None).layer_request(&stranger_key),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "a stranger's key stays live");

    // The caller's own identifier is revoked, and the response carries no secret.
    let (status, _, bytes) = send(
        &app,
        delete(
            &format!("/api-keys/{key_id}"),
            Some(&session),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(bytes.is_empty(), "the revoke response has no body");
    assert!(!String::from_utf8_lossy(&bytes).contains(&key));

    let (status, _, _) = send(&app, get("/api-keys/verify", None).layer_request(&key)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "a revoked key fails");
    let (status, _, _) = send(
        &app,
        delete(
            &format!("/api-keys/{key_id}"),
            Some(&session),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "a second revoke is not found"
    );

    let rows = sqlx::query(
        "SELECT actor_id, outcome FROM auth_audit WHERE action = 'auth.api_key.revoked'",
    )
    .fetch_all(&database.pool)
    .await
    .expect("audit rows");
    assert_eq!(rows.len(), 1, "one successful revoke writes one row");
    assert_eq!(rows[0].get::<String, _>("outcome"), "ok");
    let actor: Vec<u8> = sqlx::query_scalar("SELECT id FROM auth_user WHERE email = ?")
        .bind("key-owner@example.test")
        .fetch_one(&database.pool)
        .await
        .expect("owner id");
    assert_eq!(rows[0].get::<Vec<u8>, _>("actor_id"), actor);
    let recorded: String = sqlx::query_scalar(
        "SELECT action || coalesce(ip, '') || coalesce(user_agent, '') FROM auth_audit \
         WHERE action = 'auth.api_key.revoked'",
    )
    .fetch_one(&database.pool)
    .await
    .expect("audit text");
    assert!(!recorded.contains(&key), "the row has no presented key");
}

#[cfg(all(feature = "apikeys", feature = "session", feature = "password"))]
#[tokio::test]
async fn api_key_revoke_path_moves_and_the_default_stops_answering() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false)
        .api_keys(None)
        .expect("api-key prefix")
        .paths(Paths::new().api_keys_revoke("/auth/api-keys/{id}"))
        .into_router();
    let csrf = csrf(&app).await;
    register(&app, "key-moved@example.test", &csrf).await;
    let session = sign_in(&app, "key-moved@example.test", &csrf).await;
    let owner = session_user(&app, &session).await;
    neotales_x_auth::Auth::new(
        &*database.store,
        [9; 32],
        neotales_x_auth::Policy::default(),
    )
    .create_membership(
        tenant,
        Id::parse_str(&owner).expect("user id"),
        neotales_x_auth_core::MembershipStatus::Active,
        Timestamp::now_utc(),
    )
    .await
    .expect("membership");
    let key = issue_key(&app, &owner, &session, &csrf).await;
    let key_id = verified_key_id(&app, &key).await;

    let (status, _, _) = send(
        &app,
        delete(
            &format!("/api-keys/{key_id}"),
            Some(&session),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the default revoke path is not registered"
    );
    let (status, _, _) = send(
        &app,
        delete(
            &format!("/auth/api-keys/{key_id}"),
            Some(&session),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = send(&app, get("/api-keys/verify", None).layer_request(&key)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "the moved route revoked");
}

#[cfg(all(feature = "apikeys", feature = "session"))]
async fn custom_api_key_revoke() -> (StatusCode, &'static str) {
    (StatusCode::IM_A_TEAPOT, "custom api key revoke")
}

#[cfg(all(feature = "apikeys", feature = "session"))]
#[tokio::test]
async fn the_api_key_revoke_handler_is_overridable() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false)
        .api_key_revoke(custom_api_key_revoke)
        .into_router();

    let (status, _, bytes) = send(&app, delete("/api-keys/anything", None, None, None)).await;
    assert_eq!(status, StatusCode::IM_A_TEAPOT);
    assert_eq!(
        String::from_utf8(bytes).expect("utf-8"),
        "custom api key revoke"
    );
}

#[cfg(all(feature = "apikeys", feature = "session", not(feature = "password")))]
#[tokio::test]
async fn a_disabled_feature_route_is_not_registered() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let user = key_user(&database, tenant).await;
    let session = key_user_session(&database, tenant, user).await;
    let app = router(&database, tenant, false)
        .api_keys(None)
        .expect("api-key prefix")
        .csrf_disabled()
        .into_router();

    let (status, _, _) = send(&app, post("/sign-in", &json!({}), None, None)).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "sign-in is not compiled in this build"
    );

    let expires = (Timestamp::now_utc() + Duration::hours(1))
        .format(&time::format_description::well_known::Rfc3339)
        .expect("timestamp");
    let request = Request::builder()
        .method("POST")
        .uri("/api-keys")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ORIGIN, "http://localhost")
        .header(header::COOKIE, format!("neotales.session={session}"))
        .body(Body::from(
            json!({ "user_id": user.to_string(), "scopes": [], "expires_at": expires }).to_string(),
        ))
        .expect("request");
    let (status, _, _) = send(&app, request).await;
    assert_eq!(status, StatusCode::CREATED, "the API-key route is present");
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn change_password_keeps_the_cookie_and_revokes_the_other_sessions() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, true).into_router();
    let csrf = csrf(&app).await;
    register(&app, "change-password@example.test", &csrf).await;
    let first = sign_in(&app, "change-password@example.test", &csrf).await;
    let second = sign_in(&app, "change-password@example.test", &csrf).await;
    let uid = session_user(&app, &first).await;
    activate_memberships(&database, tenant, &[&uid]).await;

    let (status, headers, _) = send(
        &app,
        post_signed(
            "/password/change",
            &json!({ "current_password": PASSWORD, "new_password": "a replacement password" }),
            &first,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        cookie_header(&headers, "neotales.session").is_none(),
        "the presented cookie is neither replaced nor cleared"
    );
    let (status, _, _) = send(
        &app,
        get("/session", Some(&format!("neotales.session={first}"))),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the presented session survives");
    let (status, _, _) = send(
        &app,
        get("/session", Some(&format!("neotales.session={second}"))),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the other session is revoked"
    );

    let old = json!({ "email": "change-password@example.test", "password": PASSWORD });
    let (status, _, _) = send(&app, post("/sign-in", &old, Some(&csrf), None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "the old password fails");
    let new = json!({
        "email": "change-password@example.test",
        "password": "a replacement password",
    });
    let (status, _, _) = send(&app, post("/sign-in", &new, Some(&csrf), None)).await;
    assert_eq!(status, StatusCode::OK, "the new password signs in");

    let rows = sqlx::query(
        "SELECT outcome, ip, user_agent FROM auth_audit WHERE action = 'auth.password.changed'",
    )
    .fetch_all(&database.pool)
    .await
    .expect("audit rows");
    assert_eq!(rows.len(), 1, "one change writes one row");
    let row = &rows[0];
    assert_eq!(row.get::<String, _>("outcome"), "ok");
    let text = format!(
        "{}{}{}",
        row.get::<String, _>("outcome"),
        row.get::<Option<String>, _>("ip").unwrap_or_default(),
        row.get::<Option<String>, _>("user_agent")
            .unwrap_or_default(),
    );
    assert!(!text.contains(PASSWORD), "the row has no current password");
    assert!(
        !text.contains("a replacement password"),
        "the row has no new password"
    );
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn a_wrong_current_password_leaves_the_stored_hash() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false).into_router();
    let csrf = csrf(&app).await;
    register(&app, "wrong-current@example.test", &csrf).await;
    let session = sign_in(&app, "wrong-current@example.test", &csrf).await;
    let uid = session_user(&app, &session).await;
    activate_memberships(&database, tenant, &[&uid]).await;

    let stored: String = sqlx::query_scalar(
        "SELECT p.password_hash FROM auth_password p JOIN auth_user u ON u.id = p.user_id WHERE u.email = ?",
    )
    .bind("wrong-current@example.test")
    .fetch_one(&database.pool)
    .await
    .expect("stored hash");

    let (status, _, _) = send(
        &app,
        post_signed(
            "/password/change",
            &json!({ "current_password": "not the password", "new_password": "another password" }),
            &session,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let after: String = sqlx::query_scalar(
        "SELECT p.password_hash FROM auth_password p JOIN auth_user u ON u.id = p.user_id WHERE u.email = ?",
    )
    .bind("wrong-current@example.test")
    .fetch_one(&database.pool)
    .await
    .expect("stored hash");
    assert_eq!(after, stored, "a wrong current password changes nothing");
    let (status, _, _) = send(
        &app,
        get("/session", Some(&format!("neotales.session={session}"))),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the session stays signed in");
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn change_email_moves_the_address_and_clears_verification() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false).into_router();
    let csrf = csrf(&app).await;
    register(&app, "before@example.test", &csrf).await;
    register(&app, "taken@example.test", &csrf).await;
    let session = sign_in(&app, "before@example.test", &csrf).await;
    let uid = session_user(&app, &session).await;
    activate_memberships(&database, tenant, &[&uid]).await;

    let (status, _, _) = send(
        &app,
        post_signed(
            "/email/change",
            &json!({ "email": "not-an-email" }),
            &session,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = send(
        &app,
        post_signed(
            "/email/change",
            &json!({ "email": "taken@example.test" }),
            &session,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, headers, _) = send(
        &app,
        post_signed(
            "/email/change",
            &json!({ "email": "  Moved@Example.Test  " }),
            &session,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        cookie_header(&headers, "neotales.session").is_none(),
        "the presented cookie is untouched"
    );
    let (status, _, _) = send(
        &app,
        get("/session", Some(&format!("neotales.session={session}"))),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the presented session survives");

    let old = json!({ "email": "before@example.test", "password": PASSWORD });
    let (status, _, _) = send(&app, post("/sign-in", &old, Some(&csrf), None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "the old address is gone");
    let new = json!({ "email": "moved@example.test", "password": PASSWORD });
    let (status, _, _) = send(&app, post("/sign-in", &new, Some(&csrf), None)).await;
    assert_eq!(status, StatusCode::OK, "the new address signs in");
    let unverified: bool =
        sqlx::query_scalar("SELECT email_verified_at IS NULL FROM auth_user WHERE email = ?")
            .bind("moved@example.test")
            .fetch_one(&database.pool)
            .await
            .expect("verification state");
    assert!(unverified, "a changed address is unverified");
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn delete_marks_the_account_revokes_every_session_and_clears_the_cookie() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, true).into_router();
    let csrf = csrf(&app).await;
    register(&app, "delete-me@example.test", &csrf).await;
    let first = sign_in(&app, "delete-me@example.test", &csrf).await;
    let second = sign_in(&app, "delete-me@example.test", &csrf).await;
    let uid = session_user(&app, &first).await;
    activate_memberships(&database, tenant, &[&uid]).await;

    let (status, headers, _) = send(&app, delete("/user", Some(&first), Some(&csrf), None)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        cookie_header(&headers, "neotales.session").is_some_and(|text| text.contains("Max-Age=0")),
        "the presented cookie is cleared"
    );
    for token in [&first, &second] {
        let (status, _, _) = send(
            &app,
            get("/session", Some(&format!("neotales.session={token}"))),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "every session is revoked");
    }

    let credentials = json!({ "email": "delete-me@example.test", "password": PASSWORD });
    let (status, _, _) = send(&app, post("/sign-in", &credentials, Some(&csrf), None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "a later sign-in fails");
    let retained: bool =
        sqlx::query_scalar("SELECT deleted_at IS NOT NULL FROM auth_user WHERE email = ?")
            .bind("delete-me@example.test")
            .fetch_one(&database.pool)
            .await
            .expect("the row is kept and marked");
    assert!(retained, "the account is marked deleted, not hard-deleted");

    let rows = sqlx::query("SELECT outcome FROM auth_audit WHERE action = 'auth.user.deleted'")
        .fetch_all(&database.pool)
        .await
        .expect("audit rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get::<String, _>("outcome"), "ok");
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn the_account_routes_need_csrf_and_a_live_session() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false).into_router();
    let csrf = csrf(&app).await;

    for (method, path, body) in [
        ("POST", "/password/change", json!({})),
        ("POST", "/email/change", json!({})),
        ("DELETE", "/user", json!({})),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ORIGIN, "http://localhost")
            .body(Body::from(body.to_string()))
            .expect("request");
        let (status, _, _) = send(&app, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path} checks CSRF first");

        let request = if method == "DELETE" {
            delete(path, None, Some(&csrf), None)
        } else {
            post(path, &json!({}), Some(&csrf), None)
        };
        let (status, _, _) = send(&app, request).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{path} needs a signed-in caller"
        );
    }

    register(&app, "csrf-change@example.test", &csrf).await;
    let session = sign_in(&app, "csrf-change@example.test", &csrf).await;
    let request = Request::builder()
        .method("POST")
        .uri("/email/change")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ORIGIN, "http://localhost")
        .header(header::COOKIE, format!("neotales.session={session}"))
        .body(Body::from(
            json!({ "email": "csrf-error@example.test" }).to_string(),
        ))
        .expect("request");
    let (status, _, _) = send(&app, request).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a signed-in caller still needs the pair"
    );
}

#[cfg(all(feature = "password", feature = "session"))]
async fn custom_password_change() -> (StatusCode, &'static str) {
    (StatusCode::IM_A_TEAPOT, "custom password change")
}

#[cfg(all(feature = "password", feature = "session"))]
async fn custom_email_change() -> (StatusCode, &'static str) {
    (StatusCode::IM_A_TEAPOT, "custom email change")
}

#[cfg(all(feature = "password", feature = "session"))]
async fn custom_delete_user() -> (StatusCode, &'static str) {
    (StatusCode::IM_A_TEAPOT, "custom delete user")
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn the_account_handlers_are_overridable() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false)
        .password_change(custom_password_change)
        .email_change(custom_email_change)
        .delete_user(custom_delete_user)
        .into_router();

    let (status, _, bytes) = send(&app, post("/password/change", &json!({}), None, None)).await;
    assert_eq!(status, StatusCode::IM_A_TEAPOT);
    assert_eq!(
        String::from_utf8(bytes).expect("utf-8"),
        "custom password change"
    );
    let (status, _, bytes) = send(&app, post("/email/change", &json!({}), None, None)).await;
    assert_eq!(status, StatusCode::IM_A_TEAPOT);
    assert_eq!(
        String::from_utf8(bytes).expect("utf-8"),
        "custom email change"
    );
    let (status, _, bytes) = send(&app, delete("/user", None, None, None)).await;
    assert_eq!(status, StatusCode::IM_A_TEAPOT);
    assert_eq!(
        String::from_utf8(bytes).expect("utf-8"),
        "custom delete user"
    );
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn account_change_paths_move_and_the_defaults_stop_answering() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false)
        .paths(
            Paths::new()
                .password_change("/auth/password")
                .email_change("/auth/email")
                .user("/auth/account"),
        )
        .into_router();
    let csrf = csrf(&app).await;
    register(&app, "moved-change@example.test", &csrf).await;
    let session = sign_in(&app, "moved-change@example.test", &csrf).await;
    let uid = session_user(&app, &session).await;
    activate_memberships(&database, tenant, &[&uid]).await;

    let (status, _, _) = send(
        &app,
        post_signed(
            "/password/change",
            &json!({ "current_password": PASSWORD, "new_password": "another password" }),
            &session,
            &csrf,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the default change-password path is not registered"
    );
    let (status, _, _) = send(
        &app,
        post_signed(
            "/auth/password",
            &json!({ "current_password": PASSWORD, "new_password": "another password" }),
            &session,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, _, _) = send(
        &app,
        post_signed(
            "/email/change",
            &json!({ "email": "moved-address@example.test" }),
            &session,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = send(
        &app,
        post_signed(
            "/auth/email",
            &json!({ "email": "moved-address@example.test" }),
            &session,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, _, _) = send(&app, delete("/user", Some(&session), Some(&csrf), None)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = send(
        &app,
        delete("/auth/account", Some(&session), Some(&csrf), None),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

/// With `password` compiled out the address and deletion routes still exist, because they
/// only need `session`; the password route does not.
#[cfg(all(
    feature = "session",
    feature = "email-signin",
    not(feature = "password")
))]
#[tokio::test]
async fn the_account_changes_work_with_password_compiled_out() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let user_id = email_user(&database, tenant).await;
    activate_memberships(&database, tenant, &[&user_id.to_string()]).await;
    let (issued, sink) = proof_recorder();
    let app = router(&database, tenant, false)
        .on_proof(sink)
        .into_router();
    let csrf = csrf(&app).await;

    let (status, _, _) = send(
        &app,
        post(
            "/email/sign-in/request",
            &json!({ "email": "signin@example.test" }),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let proof = issued.lock().expect("hook")[0].2.clone();
    let (status, headers, _) = send(
        &app,
        post(
            "/email/sign-in",
            &json!({ "token": proof }),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let session = set_cookie(&headers, "neotales.session").expect("session cookie");

    let (status, _, _) = send(
        &app,
        post("/password/change", &json!({}), Some(&csrf), None),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the password route needs the password feature"
    );

    let (status, headers, _) = send(
        &app,
        post_signed(
            "/email/change",
            &json!({ "email": "moved@example.test" }),
            &session,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(cookie_header(&headers, "neotales.session").is_none());

    let (status, headers, _) = send(&app, delete("/user", Some(&session), Some(&csrf), None)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        cookie_header(&headers, "neotales.session").is_some_and(|text| text.contains("Max-Age=0"))
    );
    let (status, _, _) = send(
        &app,
        get("/session", Some(&format!("neotales.session={session}"))),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn csrf_rotates_on_sign_in_and_sign_out_and_split_cookie_headers_work() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false).into_router();
    let initial_csrf = csrf(&app).await;

    register(&app, "rotate@example.test", &initial_csrf).await;

    let (status, headers, _) = send(
        &app,
        post(
            "/sign-in",
            &json!({ "email": "rotate@example.test", "password": PASSWORD }),
            Some(&initial_csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let session = set_cookie(&headers, "neotales.session").expect("session cookie");
    let login_csrf = set_cookie(&headers, "neotales.csrf").expect("rotated csrf on sign-in");
    assert_ne!(login_csrf, initial_csrf, "CSRF rotates on sign-in");

    // HTTP/2 split Cookie headers must both be read.
    let split_get = Request::builder()
        .method("GET")
        .uri("/session")
        .header(header::COOKIE, "other=1")
        .header(header::COOKIE, format!("neotales.session={session}"))
        .header(header::COOKIE, format!("neotales.csrf={login_csrf}"))
        .body(Body::empty())
        .expect("request");
    let (status, _, _) = send(&app, split_get).await;
    assert_eq!(status, StatusCode::OK);

    let split_sign_out = Request::builder()
        .method("POST")
        .uri("/sign-out")
        .header(header::ORIGIN, "http://localhost")
        .header(header::COOKIE, format!("neotales.session={session}"))
        .header(header::COOKIE, format!("neotales.csrf={login_csrf}"))
        .header("x-csrf-token", &login_csrf)
        .body(Body::empty())
        .expect("request");
    let (status, headers, _) = send(&app, split_sign_out).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let logout_csrf = set_cookie(&headers, "neotales.csrf").expect("rotated csrf on sign-out");
    assert_ne!(logout_csrf, login_csrf, "CSRF rotates on sign-out");
}

#[cfg(all(feature = "password", feature = "session", feature = "apikeys"))]
#[tokio::test]
async fn issue_api_key_rejects_unauthenticated_and_non_admin_cross_user_requests() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false)
        .api_keys(None)
        .expect("api-key prefix")
        .into_router();
    let csrf = csrf(&app).await;

    register(&app, "member1@example.test", &csrf).await;
    register(&app, "member2@example.test", &csrf).await;
    let s1 = sign_in(&app, "member1@example.test", &csrf).await;
    let s2 = sign_in(&app, "member2@example.test", &csrf).await;
    let u1 = session_user(&app, &s1).await;
    let u2 = session_user(&app, &s2).await;

    let auth = neotales_x_auth::Auth::new(
        &*database.store,
        [9; 32],
        neotales_x_auth::Policy::default(),
    );
    let m1 = auth
        .create_membership(
            tenant,
            Id::parse_str(&u1).expect("u1"),
            neotales_x_auth_core::MembershipStatus::Active,
            Timestamp::now_utc(),
        )
        .await
        .expect("m1");
    auth.create_membership(
        tenant,
        Id::parse_str(&u2).expect("u2"),
        neotales_x_auth_core::MembershipStatus::Active,
        Timestamp::now_utc(),
    )
    .await
    .expect("m2");

    let expires = (Timestamp::now_utc() + Duration::hours(1))
        .format(&time::format_description::well_known::Rfc3339)
        .expect("timestamp");
    let body_for_u2 = json!({ "user_id": u2, "scopes": [], "expires_at": expires });

    // 1. Unauthenticated caller -> 401
    let (status, _, _) = send(&app, post("/api-keys", &body_for_u2, Some(&csrf), None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 2. Non-admin caller requesting key for another user -> 403
    let (status, _, _) = send(&app, post_signed("/api-keys", &body_for_u2, &s1, &csrf)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 3. Same caller requesting key for themselves -> 201
    let body_for_u1 = json!({ "user_id": u1, "scopes": [], "expires_at": expires });
    let (status, _, _) = send(&app, post_signed("/api-keys", &body_for_u1, &s1, &csrf)).await;
    assert_eq!(status, StatusCode::CREATED);

    // 4. Admin caller requesting key for u2 -> 201
    let role_raw: Vec<u8> =
        sqlx::query_scalar("SELECT id FROM auth_role WHERE tenant_id=? AND name='admin'")
            .bind(tenant.as_bytes().as_slice())
            .fetch_one(&database.pool)
            .await
            .expect("admin role");
    auth.assign_role(
        m1.id,
        Id::from_slice(&role_raw).expect("role"),
        Timestamp::now_utc(),
    )
    .await
    .expect("assign admin");
    let (status, _, _) = send(&app, post_signed("/api-keys", &body_for_u2, &s1, &csrf)).await;
    assert_eq!(status, StatusCode::CREATED);
}

#[cfg(all(feature = "password", feature = "session"))]
#[tokio::test]
async fn default_management_handlers_enforce_active_membership_and_admin_role() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false)
        .roles(true)
        .on_proof(|_, _, _| {})
        .into_router();
    let csrf = csrf(&app).await;

    register(&app, "unassigned@example.test", &csrf).await;
    register(&app, "member@example.test", &csrf).await;
    register(&app, "suspended@example.test", &csrf).await;

    let unassigned_s = sign_in(&app, "unassigned@example.test", &csrf).await;
    let member_s = sign_in(&app, "member@example.test", &csrf).await;
    let suspended_s = sign_in(&app, "suspended@example.test", &csrf).await;

    let auth = neotales_x_auth::Auth::new(
        &*database.store,
        [9; 32],
        neotales_x_auth::Policy::default(),
    );
    let member_uid = Id::parse_str(&session_user_id(&app, &member_s).await).expect("uid");
    let suspended_uid = Id::parse_str(&session_user_id(&app, &suspended_s).await).expect("uid");
    let m_member = auth
        .create_membership(
            tenant,
            member_uid,
            neotales_x_auth_core::MembershipStatus::Active,
            Timestamp::now_utc(),
        )
        .await
        .expect("member");
    let member_role_raw: Vec<u8> =
        sqlx::query_scalar("SELECT id FROM auth_role WHERE tenant_id=? AND name='member'")
            .bind(tenant.as_bytes().as_slice())
            .fetch_one(&database.pool)
            .await
            .expect("member role");
    auth.assign_role(
        m_member.id,
        Id::from_slice(&member_role_raw).expect("role"),
        Timestamp::now_utc(),
    )
    .await
    .expect("assign member");
    auth.create_membership(
        tenant,
        suspended_uid,
        neotales_x_auth_core::MembershipStatus::Suspended,
        Timestamp::now_utc(),
    )
    .await
    .expect("suspended");

    let expires = (Timestamp::now_utc() + time::Duration::hours(1))
        .format(&time::format_description::well_known::Rfc3339)
        .expect("timestamp");
    let endpoints = [
        ("POST", "/roles".to_owned(), json!({ "name": "r" })),
        ("POST", "/permissions".to_owned(), json!({ "name": "p" })),
        ("POST", "/groups".to_owned(), json!({ "name": "g" })),
        (
            "POST",
            format!("/groups/{}/members", Id::now_v7()),
            json!({ "membership_id": Id::now_v7().to_string() }),
        ),
        (
            "DELETE",
            format!("/groups/{}/members/{}", Id::now_v7(), Id::now_v7()),
            json!({}),
        ),
        (
            "POST",
            "/memberships".to_owned(),
            json!({ "user_id": Id::now_v7().to_string() }),
        ),
        (
            "POST",
            "/invitations".to_owned(),
            json!({ "email": "inv@example.test", "expires_at": expires }),
        ),
    ];

    for (method, path, body) in &endpoints {
        for caller in [&unassigned_s, &member_s, &suspended_s] {
            let req = if *method == "POST" {
                post_signed(path, body, caller, &csrf)
            } else {
                delete(path, Some(caller), Some(&csrf), None)
            };
            let (status, _, _) = send(&app, req).await;
            assert!(
                status == StatusCode::FORBIDDEN || status == StatusCode::UNAUTHORIZED,
                "{method} {path} returned {status}"
            );
        }
    }
}

#[cfg(all(feature = "password", feature = "session"))]
async fn session_user_id(app: &Router, session: &str) -> String {
    let cookie = format!("neotales.session={session}");
    let (status, _, bytes) = send(app, get("/session", Some(&cookie))).await;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_slice(&bytes).expect("json");
    body.get("user_id")
        .and_then(Value::as_str)
        .expect("user id")
        .to_owned()
}

#[cfg(all(feature = "apikeys", feature = "session", feature = "password"))]
#[tokio::test]
async fn verify_api_key_rejects_cross_tenant_keys_without_updating_last_used_at() {
    let database = database().await;
    let tenant_a = tenant(&database.store).await;
    let tenant_b = Id::now_v7();
    database
        .store
        .create_tenant(tenant_b, "tenant-b", Timestamp::now_utc())
        .await
        .expect("tenant b");

    let app_a = router(&database, tenant_a, false)
        .api_keys(None)
        .expect("api keys a")
        .into_router();
    let app_b = router(&database, tenant_b, false)
        .api_keys(None)
        .expect("api keys b")
        .into_router();

    let csrf = csrf(&app_a).await;
    register(&app_a, "tenant-a-key@example.test", &csrf).await;
    let session_a = sign_in(&app_a, "tenant-a-key@example.test", &csrf).await;
    let user_a = session_user(&app_a, &session_a).await;
    activate_memberships(&database, tenant_a, &[&user_a]).await;
    let key_a = issue_key(&app_a, &user_a, &session_a, &csrf).await;

    let last_used_before: Option<String> =
        sqlx::query_scalar("SELECT last_used_at FROM auth_api_key WHERE tenant_id = ?")
            .bind(tenant_a.as_bytes().as_slice())
            .fetch_one(&database.pool)
            .await
            .expect("row");
    assert!(last_used_before.is_none());

    // Presenting tenant A's key to tenant B's router must return 401 and leave last_used_at NULL.
    let (status, _, _) = send(&app_b, get("/api-keys/verify", None).layer_request(&key_a)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let last_used_after: Option<String> =
        sqlx::query_scalar("SELECT last_used_at FROM auth_api_key WHERE tenant_id = ?")
            .bind(tenant_a.as_bytes().as_slice())
            .fetch_one(&database.pool)
            .await
            .expect("row");
    assert!(
        last_used_after.is_none(),
        "cross-tenant key verification must not update last_used_at"
    );

    // Same-tenant verification succeeds and sets last_used_at.
    let (status, _, _) = send(&app_a, get("/api-keys/verify", None).layer_request(&key_a)).await;
    assert_eq!(status, StatusCode::OK);
    let last_used_same: Option<String> =
        sqlx::query_scalar("SELECT last_used_at FROM auth_api_key WHERE tenant_id = ?")
            .bind(tenant_a.as_bytes().as_slice())
            .fetch_one(&database.pool)
            .await
            .expect("row");
    assert!(last_used_same.is_some());
}

#[cfg(all(feature = "apikeys", feature = "session", feature = "password"))]
#[tokio::test]
async fn revoke_api_key_requires_active_membership_before_parsing_id() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false)
        .api_keys(None)
        .expect("api keys")
        .into_router();
    let csrf = csrf(&app).await;
    register(&app, "no-member-revoke@example.test", &csrf).await;
    let session = sign_in(&app, "no-member-revoke@example.test", &csrf).await;

    // Even with a malformed id, a non-member session is rejected 403 before parse_id.
    let (status, _, _) = send(
        &app,
        delete("/api-keys/not-a-uuid", Some(&session), Some(&csrf), None),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[cfg(all(feature = "password", feature = "session", feature = "apikeys"))]
#[tokio::test]
async fn denied_403_requests_never_extend_sliding_session_expiry() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false)
        .roles(true)
        .api_keys(None)
        .expect("api keys")
        .into_router();
    let csrf = csrf(&app).await;
    register(&app, "member-403-no-slide@example.test", &csrf).await;
    let session = sign_in(&app, "member-403-no-slide@example.test", &csrf).await;
    let user_id = session_user(&app, &session).await;
    activate_memberships(&database, tenant, &[&user_id]).await;

    // Push expires_at within the sliding window (< half of 86400s TTL).
    let near_expiry = (Timestamp::now_utc() + time::Duration::hours(1))
        .format(&time::format_description::well_known::Rfc3339)
        .expect("rfc3339");
    sqlx::query("UPDATE auth_session SET expires_at = ?")
        .bind(&near_expiry)
        .execute(&database.pool)
        .await
        .expect("update expiry");

    // 1. Non-admin calling POST /roles gets 403 and must NOT extend session.
    let (status, headers, _) = send(
        &app,
        post_signed("/roles", &json!({ "name": "blocked" }), &session, &csrf),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        cookie_header(&headers, "neotales.session").is_none(),
        "403 denied request must not emit sliding Set-Cookie"
    );
    let stored_after_role: String = sqlx::query_scalar("SELECT expires_at FROM auth_session")
        .fetch_one(&database.pool)
        .await
        .expect("expiry");
    assert_eq!(stored_after_role, near_expiry);

    // 2. Non-admin calling POST /api-keys for another user gets 403 and must NOT extend session.
    let other_user = Id::now_v7();
    let expires = (Timestamp::now_utc() + time::Duration::hours(2))
        .format(&time::format_description::well_known::Rfc3339)
        .expect("rfc3339");
    let (status, headers, _) = send(
        &app,
        post_signed(
            "/api-keys",
            &json!({ "user_id": other_user.to_string(), "scopes": ["read"], "expires_at": expires }),
            &session,
            &csrf,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        cookie_header(&headers, "neotales.session").is_none(),
        "403 cross-user api key issue must not emit sliding Set-Cookie"
    );
    let stored_after_key: String = sqlx::query_scalar("SELECT expires_at FROM auth_session")
        .fetch_one(&database.pool)
        .await
        .expect("expiry");
    assert_eq!(stored_after_key, near_expiry);
}

#[cfg(all(feature = "password", feature = "session", feature = "apikeys"))]
#[tokio::test]
async fn self_account_session_and_api_key_routes_check_membership_and_outcome_before_renewal() {
    let database = database().await;
    let tenant = tenant(&database.store).await;
    let app = router(&database, tenant, false)
        .api_keys(None)
        .expect("api keys")
        .into_router();
    let csrf = csrf(&app).await;
    register(&app, "no-member-self@example.test", &csrf).await;
    let non_member = sign_in(&app, "no-member-self@example.test", &csrf).await;
    let non_member_uid = session_user(&app, &non_member).await;

    let near_expiry = (Timestamp::now_utc() + time::Duration::hours(1))
        .format(&time::format_description::well_known::Rfc3339)
        .expect("rfc3339");
    sqlx::query("UPDATE auth_session SET expires_at = ?")
        .bind(&near_expiry)
        .execute(&database.pool)
        .await
        .expect("update expiry");

    let bogus_id = Id::now_v7();
    for request in [
        get("/sessions", Some(&format!("neotales.session={non_member}"))),
        delete(
            &format!("/sessions/{bogus_id}"),
            Some(&non_member),
            Some(&csrf),
            None,
        ),
        delete("/sessions", Some(&non_member), Some(&csrf), None),
        delete("/sessions/all", Some(&non_member), Some(&csrf), None),
        post_signed(
            "/password/change",
            &json!({ "current_password": PASSWORD, "new_password": "another strong password" }),
            &non_member,
            &csrf,
        ),
        post_signed(
            "/email/change",
            &json!({ "email": "updated@example.test" }),
            &non_member,
            &csrf,
        ),
        delete("/user", Some(&non_member), Some(&csrf), None),
    ] {
        let (status, headers, _) = send(&app, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(cookie_header(&headers, "neotales.session").is_none());
    }

    let stored: String = sqlx::query_scalar("SELECT expires_at FROM auth_session")
        .fetch_one(&database.pool)
        .await
        .expect("expiry");
    assert_eq!(stored, near_expiry);

    // Active member calling DELETE /api-keys/{missing} gets 404 without extending session.
    activate_memberships(&database, tenant, &[&non_member_uid]).await;
    let (status, headers, _) = send(
        &app,
        delete(
            &format!("/api-keys/{bogus_id}"),
            Some(&non_member),
            Some(&csrf),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(cookie_header(&headers, "neotales.session").is_none());
    let stored_after_404: String = sqlx::query_scalar("SELECT expires_at FROM auth_session")
        .fetch_one(&database.pool)
        .await
        .expect("expiry");
    assert_eq!(stored_after_404, near_expiry);
}
