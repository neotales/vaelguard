//! OIDC routes against local HTTP issuers and SQLite.
#![cfg(feature = "oidc")]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread::JoinHandle;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Request, StatusCode, header};
use neotales_x_auth_axum::{AuthRouter, OidcConfig};
use neotales_x_auth_core::{AuthStore, Id, OidcProvider, Timestamp, User};
use neotales_x_auth_store_sqlite::{SqliteStore, open};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use sqlx::SqlitePool;
use tower::ServiceExt;
use url::Url;

struct Database {
    _file: tempfile::NamedTempFile,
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

async fn tenant(store: &SqliteStore) -> Id {
    let id = Id::now_v7();
    store
        .create_tenant(id, "social", Timestamp::now_utc())
        .await
        .expect("tenant");
    id
}

fn get(path: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(path)
        .body(Body::empty())
        .expect("request")
}

fn get_with_cookie(path: &str, cookie: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(path)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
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

fn headers_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn read_request(stream: &mut std::net::TcpStream) -> String {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        let read = stream.read(&mut chunk).expect("read");
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
        let Some(end) = headers_end(&buffer) else {
            continue;
        };
        let headers = String::from_utf8_lossy(&buffer[..end]);
        let length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        if buffer.len() >= end + 4 + length {
            break;
        }
    }
    String::from_utf8_lossy(&buffer).into_owned()
}

/// Bind a loopback listener and spawn a single-response thread after `begin()` supplies `nonce`.
fn bind_once() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("fake provider");
    let address = listener.local_addr().expect("address");
    (listener, format!("http://{address}/"))
}

fn spawn_token_once(
    listener: TcpListener,
    body: String,
    expected_path: Option<String>,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let request = read_request(&mut stream);
        if let Some(path) = expected_path {
            assert!(request.starts_with(&format!("POST {path} ")));
            assert!(request.contains("redirect_uri="));
            assert!(request.contains("code_verifier="));
        }
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(response.as_bytes()).expect("write");
        stream.flush().expect("flush");
    })
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed: [u8; 32] = Sha256::digest(key).into();
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0u8; 64];
    let mut outer_pad = [0u8; 64];
    for i in 0..64 {
        inner_pad[i] = k_block[i] ^ 0x36;
        outer_pad[i] = k_block[i] ^ 0x5c;
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn hs256_id_token(secret: &str, iss: &str, aud: &str, exp: i64, nonce: &str, sub: &str) -> String {
    let header = serde_json::json!({ "alg": "HS256", "typ": "JWT" }).to_string();
    let payload = serde_json::json!({
        "iss": iss,
        "aud": aud,
        "exp": exp,
        "nonce": nonce,
        "sub": sub,
        "email_verified": true,
    })
    .to_string();
    let signing_input = format!(
        "{}.{}",
        b64url(header.as_bytes()),
        b64url(payload.as_bytes())
    );
    let mac = hmac_sha256(secret.as_bytes(), signing_input.as_bytes());
    format!("{signing_input}.{}", b64url(&mac))
}

async fn begin(app: &Router, name: &str) -> (String, String, String) {
    let (status, headers, _) = send(
        app,
        get(&format!(
            "/oidc/{name}/start?redirect_uri=http://evil.invalid"
        )),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    let url = Url::parse(headers[header::LOCATION].to_str().unwrap()).unwrap();
    let params: HashMap<String, String> = url.query_pairs().into_owned().collect();
    assert_eq!(params["redirect_uri"], "https://app.test/callback");
    assert_eq!(params["code_challenge_method"], "S256");
    let cookie = set_cookie(&headers, "neotales.oauth_state").expect("oauth state cookie");
    (
        params["state"].clone(),
        format!("neotales.oauth_state={cookie}"),
        params["nonce"].clone(),
    )
}

/// A loopback HTTP server that answers one request with `body` and closes.
fn serve_once(body: impl Into<String>) -> (String, JoinHandle<()>) {
    let (listener, url) = bind_once();
    let handle = spawn_token_once(listener, body.into(), None);
    (url, handle)
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Three issuers, replay, and takeover in one fixture.
async fn each_issuer_signs_in_and_refuses_replay_and_email_takeover() {
    for provider in [
        OidcProvider::Authentik,
        OidcProvider::Zitadel,
        OidcProvider::Keycloak,
    ] {
        let db = database().await;
        let tenant = tenant(&db.store).await;
        let name = provider.as_str();
        let mut first_user = None;
        for attempt in 0..3 {
            let expected = if provider == OidcProvider::Keycloak {
                "/protocol/openid-connect/token"
            } else {
                "/configured-token"
            };
            let (token_listener, token_base) = bind_once();
            let token = format!("{token_base}configured-token");
            let email = if attempt == 2 {
                "taken@example.test"
            } else {
                "person@example.test"
            };
            let subject = if attempt == 2 { "other" } else { "stable" };
            let (userinfo, user_thread) = serve_once(format!(
                r#"{{"sub":"{subject}","email":"{email}","email_verified":true}}"#
            ));
            if attempt == 2 {
                db.store
                    .create_user(
                        &User {
                            id: Id::now_v7(),
                            tenant_id: tenant,
                            email: email.to_owned(),
                        },
                        "$argon2id$v=19$m=64,t=1,p=1$c2FsdA$aGFzaA",
                        None,
                        Timestamp::now_utc(),
                    )
                    .await
                    .unwrap();
            }
            let issuer = token_base.trim_end_matches('/');
            let mut config = OidcConfig::new(
                provider,
                issuer,
                "client",
                "fake-secret",
                "https://app.test/callback",
            )
            .user_info_url(userinfo)
            .allow_insecure_http_for_tests(true);
            if provider != OidcProvider::Keycloak {
                config = config.token_url(token);
            }
            let app = AuthRouter::new(Arc::clone(&db.store), tenant, [11; 32], false)
                .auditing(true)
                .oidc(config)
                .into_router();
            let (state, oauth_cookie, nonce) = begin(&app, name).await;
            let id_token = hs256_id_token(
                "fake-secret",
                issuer,
                "client",
                Timestamp::now_utc().unix_timestamp() + 600,
                &nonce,
                subject,
            );
            let token_body = serde_json::json!({
                "access_token": "fake-access",
                "refresh_token": "fake-refresh",
                "id_token": id_token,
            })
            .to_string();
            let token_thread =
                spawn_token_once(token_listener, token_body, Some(expected.to_owned()));
            let digest: Vec<u8> = sqlx::query_scalar(
                "SELECT token_digest FROM auth_social_state ORDER BY rowid DESC LIMIT 1",
            )
            .fetch_one(&db.pool)
            .await
            .unwrap();
            assert_ne!(digest, state.as_bytes());
            let path = format!("/oidc/{name}/callback?code=abc&state={state}");
            let (status, headers, body) = send(&app, get_with_cookie(&path, &oauth_cookie)).await;
            if attempt == 2 {
                assert_eq!(status, StatusCode::CONFLICT);
                assert!(set_cookie(&headers, "neotales.session").is_none());
            } else {
                assert_eq!(status, StatusCode::OK);
                let text = String::from_utf8(body).unwrap();
                for secret in ["fake-access", "fake-refresh", "fake-secret"] {
                    assert!(!text.contains(secret));
                }
                let user = serde_json::from_str::<Value>(&text).unwrap()["user_id"].clone();
                if let Some(previous) = &first_user {
                    assert_eq!(&user, previous);
                } else {
                    first_user = Some(user);
                }
                assert!(set_cookie(&headers, "neotales.session").is_some());
                assert_eq!(
                    send(&app, get_with_cookie(&path, &oauth_cookie)).await.0,
                    StatusCode::UNAUTHORIZED
                );
            }
            token_thread.join().unwrap();
            user_thread.join().unwrap();
        }
        let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_session")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(sessions, 2);
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT json_object('action',action,'outcome',outcome) FROM auth_audit",
        )
        .fetch_all(&db.pool)
        .await
        .unwrap();
        assert!(rows.iter().any(|row| row.contains("auth.session.issued")));
        for row in rows {
            for secret in ["fake-access", "fake-refresh", "fake-secret"] {
                assert!(!row.contains(secret));
            }
        }
    }
}

#[tokio::test]
async fn audit_insert_failure_rolls_back_session() {
    let db = database().await;
    let tenant = tenant(&db.store).await;
    sqlx::query("CREATE TRIGGER fail_audit BEFORE INSERT ON auth_audit BEGIN SELECT RAISE(ABORT, 'rejected'); END").execute(&db.pool).await.unwrap();
    let (token_listener, token) = bind_once();
    let issuer = token.trim_end_matches('/');
    let (user, user_thread) =
        serve_once(r#"{"sub":"new","email":"new@example.test","email_verified":true}"#);
    let config = OidcConfig::new(
        OidcProvider::Zitadel,
        issuer,
        "client",
        "fake-secret",
        "https://app.test/callback",
    )
    .token_url(token.clone())
    .user_info_url(user)
    .allow_insecure_http_for_tests(true);
    let app = AuthRouter::new(Arc::clone(&db.store), tenant, [11; 32], false)
        .auditing(true)
        .oidc(config)
        .into_router();
    let (state, oauth_cookie, nonce) = begin(&app, "zitadel").await;
    let id_token = hs256_id_token(
        "fake-secret",
        issuer,
        "client",
        Timestamp::now_utc().unix_timestamp() + 600,
        &nonce,
        "new",
    );
    let token_thread = spawn_token_once(
        token_listener,
        serde_json::json!({ "access_token": "fake", "id_token": id_token }).to_string(),
        None,
    );
    let (status, headers, _) = send(
        &app,
        get_with_cookie(
            &format!("/oidc/zitadel/callback?code=abc&state={state}"),
            &oauth_cookie,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(set_cookie(&headers, "neotales.session").is_none());
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_session")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(sessions, 0);
    token_thread.join().unwrap();
    user_thread.join().unwrap();
}

fn b64url(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let w =
            (u32::from(bytes[i]) << 16) | (u32::from(bytes[i + 1]) << 8) | u32::from(bytes[i + 2]);
        out.push(char::from(TABLE[((w >> 18) & 63) as usize]));
        out.push(char::from(TABLE[((w >> 12) & 63) as usize]));
        out.push(char::from(TABLE[((w >> 6) & 63) as usize]));
        out.push(char::from(TABLE[(w & 63) as usize]));
        i += 3;
    }
    let rem = bytes.len() - i;
    if rem == 1 {
        let w = u32::from(bytes[i]) << 16;
        out.push(char::from(TABLE[((w >> 18) & 63) as usize]));
        out.push(char::from(TABLE[((w >> 12) & 63) as usize]));
    } else if rem == 2 {
        let w = (u32::from(bytes[i]) << 16) | (u32::from(bytes[i + 1]) << 8);
        out.push(char::from(TABLE[((w >> 18) & 63) as usize]));
        out.push(char::from(TABLE[((w >> 12) & 63) as usize]));
        out.push(char::from(TABLE[((w >> 6) & 63) as usize]));
    }
    out
}

fn unverified_id_token(alg: &str, iss: &str, aud: &str, exp: i64, nonce: &str) -> String {
    let header_json = serde_json::json!({ "alg": alg, "typ": "JWT" }).to_string();
    let payload_json = serde_json::json!({
        "iss": iss,
        "aud": aud,
        "exp": exp,
        "nonce": nonce,
        "sub": "oidc-sub",
        "email_verified": true,
    })
    .to_string();
    format!(
        "{}.{}.{}",
        b64url(header_json.as_bytes()),
        b64url(payload_json.as_bytes()),
        b64url(b"signature")
    )
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn id_token_rejects_alg_none_asymmetric_without_opt_in_bad_sig_and_mismatched_claims() {
    let db = database().await;
    let tenant = tenant(&db.store).await;
    let future_exp = Timestamp::now_utc().unix_timestamp() + 600;
    let past_exp = Timestamp::now_utc().unix_timestamp() - 60;

    for (label, alg, secret, iss_override, aud, exp, nonce_override) in [
        (
            "alg none",
            "none",
            "fake-secret",
            None,
            "client",
            future_exp,
            None,
        ),
        (
            "rs256 without direct-tls opt-in",
            "RS256",
            "fake-secret",
            None,
            "client",
            future_exp,
            None,
        ),
        (
            "hs256 bad signature",
            "HS256",
            "wrong-secret",
            None,
            "client",
            future_exp,
            None,
        ),
        (
            "wrong issuer",
            "HS256",
            "fake-secret",
            Some("https://evil.example"),
            "client",
            future_exp,
            None,
        ),
        (
            "wrong audience",
            "HS256",
            "fake-secret",
            None,
            "other-client",
            future_exp,
            None,
        ),
        (
            "expired",
            "HS256",
            "fake-secret",
            None,
            "client",
            past_exp,
            None,
        ),
        (
            "wrong nonce",
            "HS256",
            "fake-secret",
            None,
            "client",
            future_exp,
            Some("wrong-nonce"),
        ),
    ] {
        let (listener, base_url) = bind_once();
        let issuer = base_url.trim_end_matches('/');
        let (user_url, user_thread) =
            serve_once(r#"{"sub":"oidc-sub","email":"oidc@example.test","email_verified":true}"#);
        let config = OidcConfig::new(
            OidcProvider::Authentik,
            issuer,
            "client",
            "fake-secret",
            "https://app.test/callback",
        )
        .user_info_url(user_url)
        .allow_insecure_http_for_tests(true);
        let app = AuthRouter::new(Arc::clone(&db.store), tenant, [11; 32], false)
            .oidc(config)
            .into_router();
        let (state, oauth_cookie, issued_nonce) = begin(&app, "authentik").await;
        let id_token = if alg == "HS256" {
            hs256_id_token(
                secret,
                iss_override.unwrap_or(issuer),
                aud,
                exp,
                nonce_override.unwrap_or(&issued_nonce),
                "oidc-sub",
            )
        } else {
            unverified_id_token(
                alg,
                iss_override.unwrap_or(issuer),
                aud,
                exp,
                nonce_override.unwrap_or(&issued_nonce),
            )
        };
        let token_body = serde_json::json!({
            "access_token": "fake",
            "id_token": id_token,
        })
        .to_string();
        let token_thread = spawn_token_once(listener, token_body, None);

        let (status, headers, _) = send(
            &app,
            get_with_cookie(
                &format!("/oidc/authentik/callback?code=abc&state={state}"),
                &oauth_cookie,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{label}");
        assert!(
            set_cookie(&headers, "neotales.session").is_none(),
            "{label}"
        );
        token_thread.join().unwrap();
        user_thread.join().unwrap();
    }
}

#[tokio::test]
async fn missing_id_token_is_unauthorized() {
    let db = database().await;
    let tenant = tenant(&db.store).await;
    let (token_listener, base_url) = bind_once();
    let issuer = base_url.trim_end_matches('/');
    let (user_url, user_thread) =
        serve_once(r#"{"sub":"missing-idt","email":"missing@example.test","email_verified":true}"#);
    let config = OidcConfig::new(
        OidcProvider::Authentik,
        issuer,
        "client",
        "fake-secret",
        "https://app.test/callback",
    )
    .user_info_url(user_url)
    .allow_insecure_http_for_tests(true);
    let app = AuthRouter::new(Arc::clone(&db.store), tenant, [11; 32], false)
        .oidc(config)
        .into_router();
    let (state, oauth_cookie, _) = begin(&app, "authentik").await;
    let token_thread = spawn_token_once(
        token_listener,
        r#"{"access_token":"fake"}"#.to_owned(),
        None,
    );
    let (status, headers, _) = send(
        &app,
        get_with_cookie(
            &format!("/oidc/authentik/callback?code=abc&state={state}"),
            &oauth_cookie,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(set_cookie(&headers, "neotales.session").is_none());
    token_thread.join().unwrap();
    user_thread.join().unwrap();
}

#[tokio::test]
async fn rs256_is_rejected_over_plain_http_even_with_direct_tls_opt_in() {
    let db = database().await;
    let tenant = tenant(&db.store).await;
    let (token_listener, base_url) = bind_once();
    let issuer = base_url.trim_end_matches('/');
    let (user_url, user_thread) =
        serve_once(r#"{"sub":"oidc-sub","email":"rs@example.test","email_verified":true}"#);
    let config = OidcConfig::new(
        OidcProvider::Authentik,
        issuer,
        "client",
        "fake-secret",
        "https://app.test/callback",
    )
    .user_info_url(user_url)
    .allow_insecure_http_for_tests(true)
    .trust_direct_tls_id_token(true);
    let app = AuthRouter::new(Arc::clone(&db.store), tenant, [11; 32], false)
        .oidc(config)
        .into_router();
    let (state, oauth_cookie, nonce) = begin(&app, "authentik").await;
    let rs_id_token = unverified_id_token(
        "RS256",
        issuer,
        "client",
        Timestamp::now_utc().unix_timestamp() + 600,
        &nonce,
    );
    let token_thread = spawn_token_once(
        token_listener,
        serde_json::json!({"access_token":"fake","id_token":rs_id_token}).to_string(),
        None,
    );
    let (status, headers, _) = send(
        &app,
        get_with_cookie(
            &format!("/oidc/authentik/callback?code=abc&state={state}"),
            &oauth_cookie,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(set_cookie(&headers, "neotales.session").is_none());
    token_thread.join().unwrap();
    user_thread.join().unwrap();
}

#[tokio::test]
async fn oidc_requires_https_unless_loopback_test_opt_in_is_set() {
    let db = database().await;
    let tenant = tenant(&db.store).await;

    let no_opt_in = OidcConfig::new(
        OidcProvider::Authentik,
        "http://127.0.0.1:9999",
        "client",
        "fake-secret",
        "https://app.test/callback",
    );
    let app_no_opt_in = AuthRouter::new(Arc::clone(&db.store), tenant, [11; 32], false)
        .oidc(no_opt_in)
        .into_router();
    assert_eq!(
        send(&app_no_opt_in, get("/oidc/authentik/start")).await.0,
        StatusCode::BAD_REQUEST
    );

    let non_loopback = OidcConfig::new(
        OidcProvider::Authentik,
        "http://issuer.example.test",
        "client",
        "fake-secret",
        "https://app.test/callback",
    )
    .allow_insecure_http_for_tests(true);
    let app_non_loopback = AuthRouter::new(Arc::clone(&db.store), tenant, [11; 32], false)
        .oidc(non_loopback)
        .into_router();
    assert_eq!(
        send(&app_non_loopback, get("/oidc/authentik/start"))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    let bad_redirect = OidcConfig::new(
        OidcProvider::Authentik,
        "https://issuer.example.test",
        "client",
        "fake-secret",
        "http://app.test/callback",
    )
    .allow_insecure_http_for_tests(true);
    let app_bad_redirect = AuthRouter::new(Arc::clone(&db.store), tenant, [11; 32], false)
        .oidc(bad_redirect)
        .into_router();
    assert_eq!(
        send(&app_bad_redirect, get("/oidc/authentik/start"))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
}
