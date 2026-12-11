//! Mock and opt-in real-binary integration tests for the Vaelspire HTTP contract.
#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines)]

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use axum::{
    Json, Router,
    body::Body,
    http::{Request, StatusCode},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use http_body_util::BodyExt as _;
use ring::{
    rand::SystemRandom,
    signature::{self, KeyPair as _},
};
use serde_json::{Value, json};
use tokio::sync::RwLock;
use tower::ServiceExt as _;
use url::Url;
use vaelguard_server::{
    AuthMode, AuthSettings, Settings, app_with,
    vaelspire::{self, VaelspireAuth},
};

enum Key {
    Ec(signature::EcdsaKeyPair, &'static str),
    Ed(signature::Ed25519KeyPair),
    Rsa(signature::RsaKeyPair, Vec<u8>, Vec<u8>),
}

impl Key {
    fn new(alg: &str) -> Self {
        let rng = SystemRandom::new();
        match alg {
            "RS256" => {
                use rsa::{pkcs8::DecodePrivateKey as _, traits::PublicKeyParts as _};
                let body = vaelguard_seal::generate_key(
                    vaelguard_core::KeyKind::Rsa2048,
                    vaelguard_core::KeyUsage::Signing,
                    "",
                    false,
                )
                .unwrap();
                let vaelguard_core::KeyBodyFormat::Unified(material) = body.format else {
                    panic!("unified key");
                };
                let der = material.private_key.unwrap();
                let private = rsa::PrivateKey::from_pkcs8_der(der.expose()).unwrap();
                Self::Rsa(
                    signature::RsaKeyPair::from_pkcs8(der.expose()).unwrap(),
                    private.n_bytes().to_vec(),
                    private.e_bytes().to_vec(),
                )
            }
            "ES256" | "ES384" => {
                let (sign, name) = if alg == "ES256" {
                    (&signature::ECDSA_P256_SHA256_FIXED_SIGNING, "ES256")
                } else {
                    (&signature::ECDSA_P384_SHA384_FIXED_SIGNING, "ES384")
                };
                let pkcs = signature::EcdsaKeyPair::generate_pkcs8(sign, &rng).unwrap();
                Self::Ec(
                    signature::EcdsaKeyPair::from_pkcs8(sign, pkcs.as_ref(), &rng).unwrap(),
                    name,
                )
            }
            _ => {
                let pkcs = signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
                Self::Ed(signature::Ed25519KeyPair::from_pkcs8(pkcs.as_ref()).unwrap())
            }
        }
    }
    fn alg(&self) -> &str {
        match self {
            Self::Ec(_, a) => a,
            Self::Ed(_) => "EdDSA",
            Self::Rsa(..) => "RS256",
        }
    }
    fn jwk(&self, kid: &str) -> Value {
        match self {
            Self::Ec(k, alg) => {
                let point = k.public_key().as_ref();
                let len = (point.len() - 1) / 2;
                json!({"kid":kid,"alg":alg,"kty":"EC","crv":if *alg=="ES384" {"P-384"} else {"P-256"},
                    "x":B64.encode(&point[1..=len]),"y":B64.encode(&point[len+1..]),"use":"sig"})
            }
            Self::Ed(k) => json!({"kid":kid,"alg":"EdDSA","kty":"OKP","crv":"Ed25519",
                "x":B64.encode(k.public_key().as_ref())}),
            Self::Rsa(_, n, e) => {
                json!({"kid":kid,"alg":"RS256","kty":"RSA","n":B64.encode(n),"e":B64.encode(e)})
            }
        }
    }
    fn token(&self, kid: &str, claims: &Value, override_alg: Option<&str>) -> String {
        let h = B64.encode(
            serde_json::to_vec(&json!({"kid":kid,"alg":override_alg.unwrap_or(self.alg())}))
                .unwrap(),
        );
        let p = B64.encode(serde_json::to_vec(claims).unwrap());
        let input = format!("{h}.{p}");
        let sig = match self {
            Self::Ec(k, _) => k
                .sign(&SystemRandom::new(), input.as_bytes())
                .unwrap()
                .as_ref()
                .to_vec(),
            Self::Ed(k) => k.sign(input.as_bytes()).as_ref().to_vec(),
            Self::Rsa(k, ..) => {
                let mut sig = vec![0; k.public().modulus_len()];
                k.sign(
                    &signature::RSA_PKCS1_SHA256,
                    &SystemRandom::new(),
                    input.as_bytes(),
                    &mut sig,
                )
                .unwrap();
                sig
            }
        };
        format!("{input}.{}", B64.encode(sig))
    }
}

struct Mock {
    url: String,
    keys: Arc<RwLock<Value>>,
    info: Arc<RwLock<Value>>,
    status: Arc<RwLock<StatusCode>>,
    token_response: Arc<RwLock<Value>>,
    token_request: Arc<RwLock<Option<Value>>>,
    revoke_request: Arc<RwLock<Option<Value>>>,
    fetches: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Mock {
    async fn new() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let keys = Arc::new(RwLock::new(json!({"keys":[]})));
        let info = Arc::new(RwLock::new(json!({})));
        let status = Arc::new(RwLock::new(StatusCode::OK));
        let token_response = Arc::new(RwLock::new(json!({})));
        let token_request = Arc::new(RwLock::new(None));
        let revoke_request = Arc::new(RwLock::new(None));
        let fetches = Arc::new(AtomicUsize::new(0));
        let router = Router::new()
            .route(
                "/.well-known/jwks.json",
                get({
                    let keys = keys.clone();
                    let fetches = fetches.clone();
                    move || {
                        let keys = keys.clone();
                        let fetches = fetches.clone();
                        async move {
                            fetches.fetch_add(1, Ordering::SeqCst);
                            Json(keys.read().await.clone())
                        }
                    }
                }),
            )
            .route(
                "/oauth2/userinfo",
                get({
                    let info = info.clone();
                    let status = status.clone();
                    move || {
                        let info = info.clone();
                        let status = status.clone();
                        async move { (*status.read().await, Json(info.read().await.clone())) }
                    }
                }),
            )
            .route(
                "/oauth2/token",
                post({
                    let token_response = token_response.clone();
                    let token_request = token_request.clone();
                    move |axum::extract::Json(body): axum::extract::Json<Value>| {
                        let token_response = token_response.clone();
                        let token_request = token_request.clone();
                        async move {
                            *token_request.write().await = Some(body);
                            Json(token_response.read().await.clone())
                        }
                    }
                }),
            )
            .route(
                "/oauth2/revoke",
                post({
                    let revoke_request = revoke_request.clone();
                    move |axum::extract::Json(body): axum::extract::Json<Value>| {
                        let revoke_request = revoke_request.clone();
                        async move {
                            *revoke_request.write().await = Some(body);
                            Json(json!({}))
                        }
                    }
                }),
            )
            .route(
                "/forward-auth",
                get({
                    let status = status.clone();
                    move || {
                        let status = status.clone();
                        async move {
                            (
                                *status.read().await,
                                [
                                    ("x-vaelspire-auth-method", "session"),
                                    ("x-vaelspire-user-id", "external-user"),
                                    ("x-vaelspire-tenant-id", "org"),
                                    ("x-vaelspire-roles", "reader"),
                                    ("x-vaelspire-groups", "ops, staff"),
                                    ("x-vaelspire-is-bot", "false"),
                                ],
                            )
                        }
                    }
                }),
            );
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self {
            url,
            keys,
            info,
            status,
            token_response,
            token_request,
            revoke_request,
            fetches,
            task,
        }
    }
    fn settings(&self, mode: AuthMode) -> AuthSettings {
        AuthSettings {
            mode,
            vaelspire_url: Some(self.url.clone()),
            vaelspire_issuer: Some(self.url.clone()),
            vaelspire_audience: Some("vaelguard".into()),
            vaelspire_client_id: Some("vaelguard-test".into()),
            vaelspire_allow_loopback_http: true,
            vaelspire_forward_auth_url: Some(format!("{}/forward-auth", self.url)),
            vaelspire_admin_groups: vec!["ops".into()],
            vaelspire_admin_org: Some("org".into()),
            ..AuthSettings::default()
        }
    }
    fn claims(&self) -> Value {
        json!({"sub":"external-user","tenant_id":"org","iss":self.url,"aud":"vaelguard",
            "exp":time::OffsetDateTime::now_utc().unix_timestamp()+3600,
            "roles":["reader"],"groups":["ops"],"scope":"vault:read","token_use":"access",
            "account_kind":"human","is_bot":false})
    }
}

async fn request(
    app: &Router,
    path: &str,
    token: Option<&str>,
    cookie: Option<&str>,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .uri(path)
        .header("host", "127.0.0.1:8787");
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    if let Some(c) = cookie {
        req = req.header("cookie", c);
    }
    let response = app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn signatures_registered_claims_and_live_revocation_fail_closed() {
    for alg in ["ES384", "ES256", "EdDSA", "RS256"] {
        let mock = Mock::new().await;
        let key = Key::new(alg);
        *mock.keys.write().await = json!({"keys":[key.jwk("key")]});
        let claims = mock.claims();
        *mock.info.write().await = claims.clone();
        let verifier = VaelspireAuth::new(mock.settings(AuthMode::Vaelspire)).unwrap();
        let token = key.token("key", &claims, None);
        let authenticated = verifier.authenticate(&token).await.unwrap();
        assert_eq!(authenticated.groups, vec!["ops"]);
        for (name, value) in [
            ("iss", json!("https://wrong.example")),
            ("aud", json!("wrong")),
            ("exp", json!(0)),
            ("nbf", json!(i64::MAX)),
            ("token_use", json!("id")),
            ("cnf", json!({"jkt":"bound"})),
        ] {
            let mut bad = claims.clone();
            bad[name] = value;
            assert!(
                verifier
                    .authenticate(&key.token("key", &bad, None))
                    .await
                    .is_err(),
                "{alg}: {name}"
            );
        }
        for wrong in ["none", "HS256", "HS384"] {
            assert!(
                verifier
                    .authenticate(&key.token("key", &claims, Some(wrong)))
                    .await
                    .is_err()
            );
        }
        let other = if alg == "RS256" { "ES256" } else { "RS256" };
        assert!(
            verifier
                .authenticate(&key.token("key", &claims, Some(other)))
                .await
                .is_err()
        );
        let mut changed = claims.clone();
        changed["sub"] = json!("different-user");
        *mock.info.write().await = changed;
        assert!(verifier.authenticate(&token).await.is_err());
        *mock.info.write().await = claims.clone();
        let mut altered = token.clone();
        altered.push('A');
        assert!(verifier.authenticate(&altered).await.is_err());
        *mock.status.write().await = StatusCode::UNAUTHORIZED;
        assert!(verifier.authenticate(&token).await.is_err());
        *mock.status.write().await = StatusCode::SERVICE_UNAVAILABLE;
        assert!(verifier.authenticate(&token).await.is_err());
    }
}

#[tokio::test]
async fn jwks_rotation_kid_miss_is_rate_limited_and_refreshes() {
    let mock = Mock::new().await;
    let first = Key::new("EdDSA");
    let next = Key::new("ES384");
    *mock.keys.write().await = json!({"keys":[first.jwk("first")]});
    *mock.info.write().await = mock.claims();
    let verifier = VaelspireAuth::new(mock.settings(AuthMode::Vaelspire)).unwrap();
    verifier
        .authenticate(&first.token("first", &mock.claims(), None))
        .await
        .unwrap();
    *mock.keys.write().await = json!({"keys":[next.jwk("next")]});
    for n in 0..20 {
        assert!(
            verifier
                .authenticate(&next.token(&format!("unknown{n}"), &mock.claims(), None))
                .await
                .is_err()
        );
    }
    assert_eq!(mock.fetches.load(Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_millis(5100)).await;
    verifier
        .authenticate(&next.token("next", &mock.claims(), None))
        .await
        .unwrap();
    assert_eq!(mock.fetches.load(Ordering::SeqCst), 2);
    assert!(
        verifier
            .authenticate(&first.token("first", &mock.claims(), None))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn all_modes_discovery_channels_and_identity_mapping() {
    let mock = Mock::new().await;
    let key = Key::new("ES384");
    *mock.keys.write().await = json!({"keys":[key.jwk("key")]});
    *mock.info.write().await = mock.claims();
    let token = key.token("key", &mock.claims(), None);
    for mode in [AuthMode::Standalone, AuthMode::Vaelspire, AuthMode::Hybrid] {
        let dir = canonical_tempdir().unwrap();
        let app = app_with(
            Settings::new(dir.path().join("vault.db"))
                .with_key([11; 32])
                .with_admin("admin@local.test", "StrongLocalPassword123!")
                .with_auth(mock.settings(mode)),
        )
        .await
        .unwrap();
        if mode == AuthMode::Standalone {
            let stale = app
                .clone()
                .oneshot(
                    Request::get("/session")
                        .header("host", "127.0.0.1:8787")
                        .header("cookie", "neotales.vaelspire_session=stale-token")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(stale.status(), StatusCode::UNAUTHORIZED);
            let set_cookies: Vec<_> = stale
                .headers()
                .get_all("set-cookie")
                .iter()
                .filter_map(|value| value.to_str().ok())
                .collect();
            assert!(set_cookies.iter().any(
                |cookie| cookie.contains("vaelspire_session=") && cookie.contains("Max-Age=0")
            ));
            assert!(set_cookies.iter().any(|cookie| cookie.contains("csrf=")));
        }
        let (status, discovery) = request(&app, "/api/v1/auth/mode", None, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(discovery["standalone_enabled"], mode.standalone_enabled());
        if mode.vaelspire_enabled() {
            let login = app
                .clone()
                .oneshot(
                    Request::get("/api/v1/auth/vaelspire")
                        .header("host", "127.0.0.1:8787")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(login.status(), StatusCode::FOUND);
            let authorize =
                Url::parse(login.headers().get("location").unwrap().to_str().unwrap()).unwrap();
            let query: std::collections::HashMap<_, _> =
                authorize.query_pairs().into_owned().collect();
            assert_eq!(query.get("response_type").map(String::as_str), Some("code"));
            assert_eq!(
                query.get("code_challenge_method").map(String::as_str),
                Some("S256")
            );
            assert_eq!(
                query.get("redirect_uri").map(String::as_str),
                Some("http://127.0.0.1:8787/api/v1/auth/vaelspire/callback")
            );
            let tx_cookie = login
                .headers()
                .get_all("set-cookie")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .find(|v| v.starts_with("neotales.oidc_tx="))
                .unwrap();
            assert!(tx_cookie.contains("HttpOnly"));
            let mut id_claims = mock.claims();
            let id_claims = id_claims.as_object_mut().unwrap();
            id_claims.remove("token_use");
            id_claims.insert("aud".into(), json!("vaelguard-test"));
            id_claims.insert(
                "iat".into(),
                json!(time::OffsetDateTime::now_utc().unix_timestamp()),
            );
            id_claims.insert("nonce".into(), query["nonce"].clone().into());
            let id_token = key.token("key", &Value::Object(id_claims.clone()), None);
            let oidc_verifier = VaelspireAuth::new(mock.settings(mode)).unwrap();
            oidc_verifier.authenticate(&token).await.unwrap();
            oidc_verifier
                .verify_id_token(&id_token, &query["nonce"], "external-user")
                .await
                .unwrap();
            for (claim, value) in [
                ("iss", json!("https://wrong.example")),
                ("aud", json!("wrong-client")),
                ("exp", json!(0)),
                ("nbf", json!(i64::MAX)),
                ("sub", json!("other-user")),
                ("nonce", json!("wrong-nonce")),
                ("cnf", json!({"jkt":"bound"})),
                ("token_use", json!("access")),
                ("is_bot", json!(true)),
                ("act", json!({"sub":"delegate"})),
                ("account_kind", json!("bot")),
            ] {
                let mut bad_claims = Value::Object(id_claims.clone());
                bad_claims[claim] = value;
                let bad_token = key.token("key", &bad_claims, None);
                assert!(
                    oidc_verifier
                        .verify_id_token(&bad_token, &query["nonce"], "external-user")
                        .await
                        .is_err(),
                    "{claim}"
                );
            }
            let mut missing_iat = Value::Object(id_claims.clone());
            missing_iat.as_object_mut().unwrap().remove("iat");
            let missing_iat = key.token("key", &missing_iat, None);
            assert!(
                oidc_verifier
                    .verify_id_token(&missing_iat, &query["nonce"], "external-user")
                    .await
                    .is_err()
            );
            *mock.token_response.write().await = json!({
                "access_token": token.clone(),
                "id_token": id_token,
                "expires_in": 3600
            });
            let tx = tx_cookie.split(';').next().unwrap().to_owned();
            let callback = app
                .clone()
                .oneshot(
                    Request::get(format!(
                        "/api/v1/auth/vaelspire/callback?code=auth-code&state={}",
                        query["state"]
                    ))
                    .header("host", "127.0.0.1:8787")
                    .header("cookie", tx)
                    .body(Body::empty())
                    .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(callback.status(), StatusCode::FOUND);
            assert_eq!(callback.headers().get("location").unwrap(), "/");
            let denied = app
                .clone()
                .oneshot(
                    Request::get("/api/v1/auth/vaelspire/callback?error=access_denied")
                        .header("host", "127.0.0.1:8787")
                        .header("cookie", tx_cookie.split(';').next().unwrap())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(denied.status(), StatusCode::FOUND);
            assert_eq!(
                denied.headers().get("location").unwrap(),
                "/?auth_error=vaelspire_denied"
            );
            let fresh_login = app
                .clone()
                .oneshot(
                    Request::get("/api/v1/auth/vaelspire")
                        .header("host", "127.0.0.1:8787")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let fresh_authorize = Url::parse(
                fresh_login
                    .headers()
                    .get("location")
                    .unwrap()
                    .to_str()
                    .unwrap(),
            )
            .unwrap();
            let fresh_query: std::collections::HashMap<_, _> =
                fresh_authorize.query_pairs().into_owned().collect();
            let fresh_cookie = fresh_login
                .headers()
                .get_all("set-cookie")
                .iter()
                .filter_map(|value| value.to_str().ok())
                .find(|value| value.starts_with("neotales.oidc_tx="))
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned();
            let mut denied_claims = mock.claims();
            let denied_claims = denied_claims.as_object_mut().unwrap();
            denied_claims.remove("token_use");
            denied_claims.insert("aud".into(), json!("vaelguard-test"));
            denied_claims.insert(
                "iat".into(),
                json!(time::OffsetDateTime::now_utc().unix_timestamp()),
            );
            denied_claims.insert("nonce".into(), fresh_query["nonce"].clone().into());
            *mock.token_response.write().await = json!({
                "access_token": token.clone(),
                "id_token": key.token("key", &Value::Object(denied_claims.clone()), None),
                "expires_in": 3600
            });
            *mock.token_request.write().await = None;
            let _ = app
                .clone()
                .oneshot(
                    Request::get("/api/v1/auth/vaelspire/callback?error=access_denied")
                        .header("host", "127.0.0.1:8787")
                        .header("cookie", &fresh_cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            *mock.token_request.write().await = None;
            let replay = app
                .clone()
                .oneshot(
                    Request::get(format!(
                        "/api/v1/auth/vaelspire/callback?code=replayed&state={}",
                        fresh_query["state"]
                    ))
                    .header("host", "127.0.0.1:8787")
                    .header("cookie", fresh_cookie)
                    .body(Body::empty())
                    .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                replay.headers().get("location").unwrap(),
                "/?auth_error=vaelspire_failed"
            );
            assert!(mock.token_request.read().await.is_none());
            let malformed_login = app
                .clone()
                .oneshot(
                    Request::get("/api/v1/auth/vaelspire")
                        .header("host", "127.0.0.1:8787")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let malformed_authorize = Url::parse(
                malformed_login
                    .headers()
                    .get("location")
                    .unwrap()
                    .to_str()
                    .unwrap(),
            )
            .unwrap();
            let malformed_query: std::collections::HashMap<_, _> =
                malformed_authorize.query_pairs().into_owned().collect();
            let malformed_cookie = malformed_login
                .headers()
                .get_all("set-cookie")
                .iter()
                .filter_map(|value| value.to_str().ok())
                .find(|value| value.starts_with("neotales.oidc_tx="))
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned();
            let mut malformed_claims = mock.claims();
            let malformed_claims = malformed_claims.as_object_mut().unwrap();
            malformed_claims.remove("token_use");
            malformed_claims.insert("aud".into(), json!("vaelguard-test"));
            malformed_claims.insert(
                "iat".into(),
                json!(time::OffsetDateTime::now_utc().unix_timestamp()),
            );
            malformed_claims.insert("nonce".into(), malformed_query["nonce"].clone().into());
            *mock.token_response.write().await = json!({
                "access_token": token.clone(),
                "id_token": key.token("key", &Value::Object(malformed_claims.clone()), None),
                "expires_in": 3600
            });
            *mock.token_request.write().await = None;
            let malformed = app
                .clone()
                .oneshot(
                    Request::get("/api/v1/auth/vaelspire/callback?unknown=1&code=x")
                        .header("host", "127.0.0.1:8787")
                        .header("cookie", &malformed_cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(malformed.status(), StatusCode::FOUND);
            let malformed_replay = app
                .clone()
                .oneshot(
                    Request::get(format!(
                        "/api/v1/auth/vaelspire/callback?code=good&state={}",
                        malformed_query["state"]
                    ))
                    .header("host", "127.0.0.1:8787")
                    .header("cookie", malformed_cookie)
                    .body(Body::empty())
                    .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                malformed_replay.headers().get("location").unwrap(),
                "/?auth_error=vaelspire_failed"
            );
            assert!(mock.token_request.read().await.is_none());
            let cookies: Vec<String> = callback
                .headers()
                .get_all("set-cookie")
                .iter()
                .filter_map(|value| value.to_str().ok())
                .map(str::to_owned)
                .collect();
            let browser_session = cookies
                .iter()
                .find(|value| value.starts_with("neotales.vaelspire_session="))
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned();
            let csrf = cookies
                .iter()
                .find(|value| value.starts_with("neotales.csrf="))
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .split_once('=')
                .unwrap()
                .1
                .to_owned();
            let (status, session) = request(&app, "/session", None, Some(&browser_session)).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(session["auth_source"], "vaelspire");
            let mixed_session = app
                .clone()
                .oneshot(
                    Request::get("/session")
                        .header("host", "127.0.0.1:8787")
                        .header("authorization", "Bearer ignored")
                        .header("cookie", &browser_session)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(mixed_session.status(), StatusCode::BAD_REQUEST);
            let duplicate_cookie = app
                .clone()
                .oneshot(
                    Request::get("/session")
                        .header("host", "127.0.0.1:8787")
                        .header("cookie", format!("{browser_session}; {browser_session}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(duplicate_cookie.status(), StatusCode::BAD_REQUEST);
            assert_eq!(
                request(&app, "/api/v1/me", None, Some(&browser_session))
                    .await
                    .0,
                StatusCode::OK
            );
            assert_eq!(
                request(
                    &app,
                    "/api/v1/me",
                    None,
                    Some(&format!("{browser_session}; neotales.session=other"))
                )
                .await
                .0,
                StatusCode::BAD_REQUEST
            );
            assert_eq!(
                request(&app, "/api/v1/me", Some(&token), Some(&browser_session))
                    .await
                    .0,
                StatusCode::BAD_REQUEST
            );
            let csrf_rejected = app
                .clone()
                .oneshot(
                    Request::post("/api/v1/vaults")
                        .header("host", "127.0.0.1:8787")
                        .header("cookie", &browser_session)
                        .header("content-type", "application/json")
                        .body(Body::from(r#"{"name":"browser-test"}"#))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(csrf_rejected.status(), StatusCode::FORBIDDEN);
            let mixed_signout = app
                .clone()
                .oneshot(
                    Request::post("/sign-out")
                        .header("host", "127.0.0.1:8787")
                        .header("origin", "http://127.0.0.1:8787")
                        .header("authorization", "Bearer ignored")
                        .header("cookie", format!("{browser_session}; neotales.csrf={csrf}"))
                        .header("x-csrf-token", &csrf)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(mixed_signout.status(), StatusCode::BAD_REQUEST);
            let signed_out = app
                .clone()
                .oneshot(
                    Request::post("/sign-out")
                        .header("host", "127.0.0.1:8787")
                        .header("origin", "http://127.0.0.1:8787")
                        .header("cookie", format!("{browser_session}; neotales.csrf={csrf}"))
                        .header("x-csrf-token", &csrf)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(signed_out.status(), StatusCode::NO_CONTENT);
            let expired_signout = app
                .clone()
                .oneshot(
                    Request::post("/sign-out")
                        .header("host", "127.0.0.1:8787")
                        .header("origin", "http://127.0.0.1:8787")
                        .header("cookie", format!("{browser_session}; neotales.csrf={csrf}"))
                        .header("x-csrf-token", &csrf)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(expired_signout.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                request(&app, "/session", None, Some(&browser_session))
                    .await
                    .0,
                StatusCode::UNAUTHORIZED
            );
        } else {
            let disabled_login = app
                .clone()
                .oneshot(
                    Request::get("/api/v1/auth/vaelspire")
                        .header("host", "127.0.0.1:8787")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(disabled_login.status(), StatusCode::NOT_FOUND);
        }
        let (status, me) = request(&app, "/api/v1/me", Some(&token), None).await;
        if mode == AuthMode::Standalone {
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        } else {
            assert_eq!(status, StatusCode::OK, "{me}");
            assert_eq!(me["groups"], json!(["ops"]));
            assert_eq!(me["auth_source"], "vaelspire");
            assert_eq!(me["is_admin"], true);
            let (status, opaque) = request(&app, "/api/v1/me", Some("opaque-session"), None).await;
            assert_eq!(status, StatusCode::OK, "{opaque}");
            assert_eq!(opaque["groups"], json!(["ops", "staff"]));
            let (status, disabled) = request(&app, "/api/v1/api-keys", Some(&token), None).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(disabled["error"], "auth_mode_disabled");
            for path in ["/api/v1/members", "/api/v1/roles", "/api/v1/passkeys"] {
                let (status, disabled) = request(&app, path, Some(&token), None).await;
                assert_eq!(status, StatusCode::FORBIDDEN);
                assert_eq!(disabled["error"], "auth_mode_disabled");
            }
        }
        assert_eq!(
            request(&app, "/api/v1/me", Some(&token), Some("unrelated=value"))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        for local_key in ["vg_invalid", "vgk_invalid"] {
            let expected = if mode == AuthMode::Vaelspire {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::UNAUTHORIZED
            };
            assert_eq!(
                request(&app, "/api/v1/me", Some(local_key), None).await.0,
                expected
            );
        }
        let req = Request::builder()
            .method("POST")
            .uri("/sign-in")
            .header("host", "127.0.0.1:8787")
            .header("origin", "http://127.0.0.1:8787")
            .header("cookie", "neotales.csrf=test")
            .header("x-csrf-token", "test")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"email":"admin@local.test","password":"StrongLocalPassword123!"}"#,
            ))
            .unwrap();
        let response = app.clone().oneshot(req).await.unwrap();
        if mode == AuthMode::Vaelspire {
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        } else {
            assert_eq!(response.status(), StatusCode::OK);
            let session = response
                .headers()
                .get_all("set-cookie")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .find(|v| v.starts_with("neotales.session="))
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned();
            let (status, me) = request(&app, "/api/v1/me", None, Some(&session)).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(me["auth_source"], "standalone");
            let issued = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/api-keys")
                        .header("host", "127.0.0.1:8787")
                        .header("origin", "http://127.0.0.1:8787")
                        .header("cookie", format!("{session}; neotales.csrf=test"))
                        .header("x-csrf-token", "test")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            r#"{"name":"hybrid-test","scopes":["vault:read"]}"#,
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(issued.status(), StatusCode::CREATED);
            let bytes = issued.into_body().collect().await.unwrap().to_bytes();
            let issued: Value = serde_json::from_slice(&bytes).unwrap();
            let (status, me) = request(&app, "/api/v1/me", issued["key"].as_str(), None).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(me["auth_source"], "standalone");
        }
    }
    let verifier = VaelspireAuth::new(mock.settings(AuthMode::Vaelspire)).unwrap();
    let mut claims = vaelspire::parse_claims(&serde_json::to_vec(&mock.claims()).unwrap()).unwrap();
    let local = uuid::Uuid::now_v7();
    let caller = verifier.caller(&claims, local);
    assert_eq!(
        caller.group_ids[0],
        vaelspire::external_id(&mock.url, "org", "group", "ops")
    );
    claims.is_bot = Some(true);
    assert!(!verifier.caller(&claims, local).is_admin);
    claims.is_bot = Some(false);
    claims.act = Some(vaelspire::Actor {
        sub: "agent".into(),
        client_id: None,
        act: None,
    });
    assert!(!verifier.caller(&claims, local).is_admin);
    claims.act = None;
    claims.tenant_id = Some("untrusted-other-org".into());
    assert!(!verifier.caller(&claims, local).is_admin);
    claims.tenant_id = Some("org".into());
    claims.is_bot = None;
    claims.account_kind = None;
    assert!(!verifier.caller(&claims, local).is_admin);
}

#[tokio::test]
async fn live_restrictions_are_preserved_and_responses_are_bounded() {
    let mock = Mock::new().await;
    let key = Key::new("ES256");
    *mock.keys.write().await = json!({"keys":[key.jwk("key")]});
    let signed = mock.claims();
    let token = key.token("key", &signed, None);
    let verifier = VaelspireAuth::new(mock.settings(AuthMode::Vaelspire)).unwrap();
    let mut live = signed.clone();
    live["account_kind"] = json!("bot");
    live["act"] = json!({"sub":"live-agent"});
    *mock.info.write().await = live;
    let claims = verifier.authenticate(&token).await.unwrap();
    assert_eq!(claims.act.as_ref().unwrap().sub, "live-agent");
    assert!(!verifier.caller(&claims, uuid::Uuid::now_v7()).is_admin);
    let mut oversized = signed.clone();
    oversized["email"] = json!("a".repeat(vaelspire::MAX_DOCUMENT_BYTES));
    *mock.info.write().await = oversized;
    assert!(verifier.authenticate(&token).await.is_err());
    *mock.status.write().await = StatusCode::FOUND;
    assert!(verifier.authenticate(&token).await.is_err());
}

#[tokio::test]
async fn secure_cookie_mode_uses_host_cookies_end_to_end() {
    let mock = Mock::new().await;
    let key = Key::new("EdDSA");
    *mock.keys.write().await = json!({"keys":[key.jwk("key")]});
    *mock.info.write().await = mock.claims();
    let settings = mock.settings(AuthMode::Vaelspire);
    let dir = canonical_tempdir().unwrap();
    let app = app_with(
        Settings::new(dir.path().join("vault.db"))
            .with_key([21; 32])
            .with_auth(settings)
            .with_allowed_origins(["https://127.0.0.1:8787"])
            .with_cookie_secure(true),
    )
    .await
    .unwrap();
    let login = app
        .clone()
        .oneshot(
            Request::get("/api/v1/auth/vaelspire")
                .header("host", "127.0.0.1:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let tx_cookie = login
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("__Host-neotales.oidc_tx="))
        .unwrap();
    for attr in [
        "HttpOnly",
        "SameSite=Lax",
        "Path=/",
        "Max-Age=600",
        "Secure",
    ] {
        assert!(tx_cookie.contains(attr), "{tx_cookie}");
    }
    assert!(!tx_cookie.contains("Domain="));
    let authorize = Url::parse(login.headers().get("location").unwrap().to_str().unwrap()).unwrap();
    let query: std::collections::HashMap<_, _> = authorize.query_pairs().into_owned().collect();
    let mut id_claims = mock.claims();
    let id_claims = id_claims.as_object_mut().unwrap();
    id_claims.remove("token_use");
    id_claims.insert("aud".into(), json!("vaelguard-test"));
    id_claims.insert(
        "iat".into(),
        json!(time::OffsetDateTime::now_utc().unix_timestamp()),
    );
    id_claims.insert("nonce".into(), query["nonce"].clone().into());
    *mock.token_response.write().await = json!({
        "access_token": key.token("key", &mock.claims(), None),
        "id_token": key.token("key", &Value::Object(id_claims.clone()), None),
        "expires_in": 2
    });
    let tx = tx_cookie.split(';').next().unwrap();
    let callback = app
        .clone()
        .oneshot(
            Request::get(format!(
                "/api/v1/auth/vaelspire/callback?code=good&state={}",
                query["state"]
            ))
            .header("host", "127.0.0.1:8787")
            .header("cookie", tx)
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    let cookies: Vec<_> = callback
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    for cookie_name in [
        "__Host-neotales.oidc_tx=",
        "__Host-neotales.vaelspire_session=",
        "__Host-neotales.csrf=",
    ] {
        let cookie = cookies
            .iter()
            .find(|value| value.starts_with(cookie_name))
            .unwrap();
        assert!(cookie.contains("Secure"), "{cookie}");
        assert!(!cookie.contains("Domain="), "{cookie}");
    }
    let session = cookies
        .iter()
        .find(|value| value.starts_with("__Host-neotales.vaelspire_session="))
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let csrf = cookies
        .iter()
        .find(|value| value.starts_with("__Host-neotales.csrf="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1;
    let (status, _) = request(&app, "/session", None, Some(session)).await;
    assert_eq!(status, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(2200)).await;
    let signed_out = app
        .clone()
        .oneshot(
            Request::post("/sign-out")
                .header("host", "127.0.0.1:8787")
                .header("origin", "https://127.0.0.1:8787")
                .header("cookie", format!("{session}; __Host-neotales.csrf={csrf}"))
                .header("x-csrf-token", csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(signed_out.status(), StatusCode::UNAUTHORIZED);
    let signed_out_cookies: Vec<_> = signed_out
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    assert!(signed_out_cookies.iter().any(|value| {
        value.starts_with("__Host-neotales.vaelspire_session=") && value.contains("Max-Age=0")
    }));
    let rotated_csrf = signed_out_cookies
        .iter()
        .find(|value| value.starts_with("__Host-neotales.csrf="))
        .unwrap();
    assert!(rotated_csrf.contains("Secure"));
    let rotated_csrf_value = rotated_csrf
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1;
    assert_ne!(rotated_csrf_value, csrf);
    assert!(mock.revoke_request.read().await.is_some());
}

#[tokio::test]
async fn confidential_oidc_exchange_and_revocation_send_secret_without_empty_secret() {
    let mock = Mock::new().await;
    *mock.token_response.write().await = json!({
        "access_token":"opaque-access","expires_in":60,"token_type":"Bearer",
        "scope":"openid email profile","refresh_token":"rt-1"
    });
    let settings = mock.settings(AuthMode::Vaelspire);
    let confidential = VaelspireAuth::new_with_client_secret(
        settings.clone(),
        Some(zeroize::Zeroizing::new("confidential-secret".to_owned())),
    )
    .unwrap();
    confidential
        .exchange_authorization_code(
            "one-time-code",
            "http://127.0.0.1/callback",
            "pkce-verifier",
        )
        .await
        .unwrap();
    assert_eq!(
        mock.token_request.read().await.as_ref().unwrap()["client_secret"],
        "confidential-secret"
    );
    confidential.revoke_token_best_effort("opaque-access").await;
    assert_eq!(
        mock.revoke_request.read().await.as_ref().unwrap()["client_secret"],
        "confidential-secret"
    );
    let public = VaelspireAuth::new_with_client_secret(
        settings,
        Some(zeroize::Zeroizing::new(String::new())),
    )
    .unwrap();
    public
        .exchange_authorization_code(
            "one-time-code",
            "http://127.0.0.1/callback",
            "pkce-verifier",
        )
        .await
        .unwrap();
    assert!(
        mock.token_request
            .read()
            .await
            .as_ref()
            .unwrap()
            .get("client_secret")
            .is_none()
    );
}

#[test]
fn urls_parsers_and_config_are_bounded_and_secret_free() {
    for raw in [
        "http://example.com",
        "https://user:pass@example.com",
        "https://example.com/?token=secret",
        "https://169.254.169.254",
        "https://10.0.0.1",
        "https://192.88.99.1",
        "https://[3fff::1]",
        "http://127.0.0.1:18788",
    ] {
        assert!(vaelspire::validate_url(raw, false).is_err());
    }
    assert!(vaelspire::validate_url("http://127.0.0.1:18788", true).is_ok());
    assert!(vaelspire::validate_url("http://localhost:18788", true).is_err());
    assert!(vaelspire::parse_claims(br#"{"sub":"a","sub":"b"}"#).is_err());
    assert!(vaelspire::parse_claims(&vec![b' '; vaelspire::MAX_DOCUMENT_BYTES + 1]).is_err());
    assert!(vaelspire::parse_forward_auth_headers(&axum::http::HeaderMap::new()).is_err());
    assert_ne!(
        vaelspire::external_id("issuer", "one", "user", "sub"),
        vaelspire::external_id("issuer", "two", "user", "sub")
    );
    assert_eq!(AuthSettings::default().mode, AuthMode::Standalone);
    let invalid = AuthSettings {
        vaelspire_admin_org: Some(String::new()),
        ..AuthSettings::default()
    };
    assert!(vaelspire::validate_settings(&invalid).is_err());
}

#[test]
fn trusted_cidrs_are_explicit_https_only_and_never_link_local() {
    let mut settings = AuthSettings::default();
    assert_eq!(settings.vaelspire_trusted_cidrs, Vec::<String>::new());
    for host in ["100.64.0.1", "10.0.0.1"] {
        settings.vaelspire_url = Some(format!("https://{host}"));
        assert!(vaelspire::validate_settings(&settings).is_err());
    }
    settings.vaelspire_trusted_cidrs = vec!["100.64.0.0/10".into()];
    settings.vaelspire_url = Some("https://100.64.0.1".into());
    assert!(vaelspire::validate_settings(&settings).is_ok());
    for url in [
        "http://100.64.0.1",
        "https://10.0.0.1",
        "https://169.254.169.254",
    ] {
        settings.vaelspire_url = Some(url.into());
        assert!(vaelspire::validate_settings(&settings).is_err(), "{url}");
    }
    settings.vaelspire_url = None;
    for cidr in ["0.0.0.0/0", "::/0", "invalid", "10.0.0.0/33"] {
        settings.vaelspire_trusted_cidrs = vec![cidr.into()];
        assert!(vaelspire::validate_settings(&settings).is_err(), "{cidr}");
    }
    for (cidr, url) in [
        ("128.0.0.0/1", "https://169.254.169.254"),
        ("::/1", "https://[fe80::1]"),
        ("128.0.0.0/1", "https://[::ffff:169.254.169.254]"),
    ] {
        settings.vaelspire_trusted_cidrs = vec![cidr.into()];
        settings.vaelspire_url = Some(url.into());
        assert!(vaelspire::validate_settings(&settings).is_err(), "{url}");
    }
}

#[tokio::test]
async fn public_debug_implementations_redact_oauth_credentials() {
    use zeroize::Zeroizing;

    let mock = Mock::new().await;
    let auth = VaelspireAuth::new_with_client_secret(
        mock.settings(AuthMode::Vaelspire),
        Some(Zeroizing::new("secret-client-secret".to_owned())),
    )
    .unwrap();
    let token = vaelspire::OidcTokenResponse {
        access_token: Zeroizing::new("secret-access-token".to_owned()),
        id_token: Some(Zeroizing::new("secret-id-token".to_owned())),
        expires_in: Some(60),
    };
    let callback = vaelspire::OidcCallbackQuery {
        code: Some(Zeroizing::new("secret-code".to_owned())),
        state: Some(Zeroizing::new("secret-state".to_owned())),
        error: Some("secret-provider-error".to_owned()),
    };
    let tx = vaelspire::OidcTransaction {
        state: Zeroizing::new("secret-tx-state".to_owned()),
        nonce: Zeroizing::new("secret-nonce".to_owned()),
        code_verifier: Zeroizing::new("secret-verifier".to_owned()),
        redirect_uri: "https://example.test/callback".to_owned(),
        expires_at: 1,
    };
    let session = vaelspire::VaelspireSession {
        access_token: Zeroizing::new("secret-session-token".to_owned()),
        expires_at: 1,
    };
    for (debug, secret) in [
        (format!("{auth:?}"), "secret-client-secret"),
        (format!("{token:?}"), "secret-access-token"),
        (format!("{token:?}"), "secret-id-token"),
        (format!("{callback:?}"), "secret-code"),
        (format!("{callback:?}"), "secret-state"),
        (format!("{callback:?}"), "secret-provider-error"),
        (format!("{tx:?}"), "secret-tx-state"),
        (format!("{tx:?}"), "secret-nonce"),
        (format!("{tx:?}"), "secret-verifier"),
        (format!("{session:?}"), "secret-session-token"),
    ] {
        assert!(!debug.contains(secret), "{debug}");
        assert!(debug.contains("[redacted]"), "{debug}");
    }
}

#[test]
fn config_env_overrides_without_process_global_mutation() {
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "config_env_child", "--nocapture"])
        .env("VAELGUARD_AUTH_CONFIG_CHILD", "1")
        .env_remove("VAELGUARD_CONFIG")
        .env("VAELGUARD_AUTH_MODE", "hybrid")
        .env("VAELGUARD_VAELSPIRE_URL", "http://127.0.0.1:18788")
        .env("VAELGUARD_VAELSPIRE_ISSUER", "http://127.0.0.1:18788")
        .env("VAELGUARD_VAELSPIRE_AUDIENCE", "vault-api")
        .env("VAELGUARD_VAELSPIRE_CLIENT_ID", "vault-client")
        .env("VAELGUARD_VAELSPIRE_APP_SLUG", "vault")
        .env(
            "VAELGUARD_VAELSPIRE_JWKS_URL",
            "http://127.0.0.1:18788/keys",
        )
        .env(
            "VAELGUARD_VAELSPIRE_USERINFO_URL",
            "http://127.0.0.1:18788/info",
        )
        .env(
            "VAELGUARD_VAELSPIRE_FORWARD_AUTH_URL",
            "http://127.0.0.1:18788/forward",
        )
        .env("VAELGUARD_VAELSPIRE_JWKS_CACHE_SECS", "42")
        .env("VAELGUARD_VAELSPIRE_ALLOW_LOOPBACK_HTTP", "true")
        .env("VAELGUARD_VAELSPIRE_ADMIN_ROLES", r#"["vault:admin"]"#)
        .env("VAELGUARD_VAELSPIRE_ADMIN_GROUPS", r#"["ops"]"#)
        .env(
            "VAELGUARD_VAELSPIRE_TRUSTED_CIDRS",
            "100.64.0.0/10, 10.0.0.0/8",
        )
        .env("VAELGUARD_VAELSPIRE_ADMIN_ORG", "tenant")
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn config_env_child() {
    if std::env::var("VAELGUARD_AUTH_CONFIG_CHILD").as_deref() != Ok("1") {
        return;
    }
    let config = vaelguard_server::ServerConfig::load(None).unwrap();
    let s = config.auth;
    assert_eq!(s.mode, AuthMode::Hybrid);
    assert_eq!(s.vaelspire_url.as_deref(), Some("http://127.0.0.1:18788"));
    assert_eq!(s.vaelspire_issuer, s.vaelspire_url);
    assert_eq!(s.vaelspire_audience.as_deref(), Some("vault-api"));
    assert_eq!(s.vaelspire_client_id.as_deref(), Some("vault-client"));
    assert_eq!(s.vaelspire_app_slug.as_deref(), Some("vault"));
    assert_eq!(
        s.vaelspire_jwks_url.as_deref(),
        Some("http://127.0.0.1:18788/keys")
    );
    assert_eq!(
        s.vaelspire_userinfo_url.as_deref(),
        Some("http://127.0.0.1:18788/info")
    );
    assert_eq!(
        s.vaelspire_forward_auth_url.as_deref(),
        Some("http://127.0.0.1:18788/forward")
    );
    assert_eq!(s.vaelspire_jwks_cache_secs, 42);
    assert!(s.vaelspire_allow_loopback_http);
    assert_eq!(s.vaelspire_admin_roles, vec!["vault:admin"]);
    assert_eq!(s.vaelspire_admin_groups, vec!["ops"]);
    assert_eq!(
        s.vaelspire_trusted_cidrs,
        vec!["100.64.0.0/10", "10.0.0.0/8"]
    );
    assert_eq!(s.vaelspire_admin_org.as_deref(), Some("tenant"));
}

struct ChildGuard(std::process::Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn live_json(request: reqwest::RequestBuilder, expected: u16) -> Value {
    let response = request.send().await.expect("live HTTP request");
    assert_eq!(response.status().as_u16(), expected, "live API status");
    if expected == 204 {
        return Value::Null;
    }
    response.json().await.expect("live JSON")
}

/// Builds no binary implicitly. The caller must supply the locally built Vaelspire executable.
#[tokio::test]
#[ignore = "set VAELSPIRE_TEST_BINARY to the locally built vaelspire binary"]
async fn live_vaelspire_binary_auth_token_jwks_userinfo_forward_auth_rbac_revocation() {
    use sha2::{Digest as _, Sha256};
    let binary = std::env::var("VAELSPIRE_TEST_BINARY").expect("VAELSPIRE_TEST_BINARY required");
    let dir = canonical_tempdir().unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let url = format!("http://{addr}");
    let log = std::fs::File::create(dir.path().join("vaelspire.log")).unwrap();
    let mut child = std::process::Command::new(binary);
    child
        .current_dir(dir.path())
        .env("APP_ENV", "testing")
        .env(
            "APP_KEY",
            format!(
                "base64:{}",
                base64::engine::general_purpose::STANDARD.encode([51; 32])
            ),
        )
        .env("VAELSPIRE_DIGEST_KEY", "42".repeat(32))
        .env("VAELSPIRE_ALLOWED_ORIGINS", &url)
        .args([
            "--bind",
            &addr.to_string(),
            "--issuer-url",
            &url,
            "--database-url",
            dir.path().join("vaelspire.sqlite").to_str().unwrap(),
            "--ui-mode",
            "api-only",
            "serve",
            "--insecure-http",
            "--admin-email",
            "admin@live.test",
            "--admin-password",
            "DisposableLivePassword123!",
            "--cleanup-interval-secs",
            "0",
        ])
        .stdout(log.try_clone().unwrap())
        .stderr(log);
    let _guard = ChildGuard(child.spawn().expect("start local Vaelspire"));
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let mut ready = false;
    for _ in 0..200 {
        if client
            .get(format!("{url}/health"))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "local Vaelspire startup failed");
    let csrf = "live-csrf";
    let signin = client
        .post(format!("{url}/sign-in"))
        .header("origin", &url)
        .header("cookie", format!("neotales.csrf={csrf}"))
        .header("x-csrf-token", csrf)
        .json(&json!({"email":"admin@live.test","password":"DisposableLivePassword123!"}))
        .send()
        .await
        .unwrap();
    assert_eq!(signin.status(), StatusCode::OK);
    let session = signin
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("neotales.session="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let cookie = format!("{session}; neotales.csrf={csrf}");
    let post = |path: &str| {
        client
            .post(format!("{url}{path}"))
            .header("origin", &url)
            .header("cookie", &cookie)
            .header("x-csrf-token", csrf)
    };
    live_json(
        client.get(format!("{url}/.well-known/openid-configuration")),
        200,
    )
    .await;
    let jwks = live_json(client.get(format!("{url}/.well-known/jwks.json")), 200).await;
    assert_ne!(jwks["keys"].as_array().unwrap().len(), 0);
    let created = live_json(
        post("/admin/oidc/clients").json(&json!({
            "client_id":"vaelguard-live","name":"Vaelguard integration test","confidential":true,
            "redirect_uris":["https://vaelguard.example/callback"],
            "allowed_scopes":["openid","email","vault:read","vault:admin"]
        })),
        201,
    )
    .await;
    let verifier = "vaelguard-live-pkce-verifier-012345678901234567890123";
    let challenge = B64.encode(Sha256::digest(verifier.as_bytes()));
    let approved=live_json(post("/oauth2/authorize").json(&json!({
        "client_id":"vaelguard-live","redirect_uri":"https://vaelguard.example/callback",
        "scope":"openid email vault:read vault:admin","code_challenge":challenge,"code_challenge_method":"S256"
    })),200).await;
    let tokens=live_json(client.post(format!("{url}/oauth2/token")).json(&json!({
        "grant_type":"authorization_code","client_id":"vaelguard-live","client_secret":created["client_secret"],
        "code":approved["code"],"redirect_uri":"https://vaelguard.example/callback","code_verifier":verifier
    })),200).await;
    let token = tokens["access_token"].as_str().unwrap();
    let info = live_json(
        client
            .get(format!("{url}/oauth2/userinfo"))
            .bearer_auth(token),
        200,
    )
    .await;
    let sub = info["sub"].as_str().unwrap();
    let group = live_json(
        post("/admin/rbac/groups").json(&json!({"name":"vault-ops"})),
        201,
    )
    .await;
    let role = live_json(
        post("/admin/rbac/roles").json(&json!({"app_id":"vaelguard","name":"reader"})),
        201,
    )
    .await;
    live_json(
        post(&format!(
            "/admin/rbac/groups/{}/members/{sub}",
            group["id"].as_str().unwrap()
        )),
        204,
    )
    .await;
    live_json(
        post(&format!(
            "/admin/rbac/groups/{}/roles/{}",
            group["id"].as_str().unwrap(),
            role["id"].as_str().unwrap()
        )),
        204,
    )
    .await;
    let access = live_json(
        client
            .get(format!("{url}/admin/rbac/users/{sub}/effective"))
            .header("cookie", &cookie),
        200,
    )
    .await;
    assert_eq!(access["groups"], json!(["vault-ops"]));
    assert_eq!(access["roles"], json!(["vaelguard:reader"]));
    let fwd = client
        .get(format!("{url}/forward-auth"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(fwd.status(), StatusCode::OK);
    assert_eq!(
        vaelspire::parse_forward_auth_headers(fwd.headers())
            .unwrap()
            .groups,
        vec!["vault-ops"]
    );
    let fwd_session = client
        .get(format!("{url}/forward-auth"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(fwd_session.status(), StatusCode::OK);
    assert_eq!(
        vaelspire::parse_forward_auth_headers(fwd_session.headers())
            .unwrap()
            .sub,
        sub
    );
    let settings = AuthSettings {
        mode: AuthMode::Vaelspire,
        vaelspire_url: Some(url.clone()),
        vaelspire_issuer: Some(url.clone()),
        vaelspire_audience: Some("vaelguard-live".into()),
        vaelspire_app_slug: Some("vaelguard".into()),
        vaelspire_allow_loopback_http: true,
        vaelspire_admin_groups: vec!["vault-ops".into()],
        vaelspire_admin_org: info["tenant_id"].as_str().map(str::to_owned),
        vaelspire_forward_auth_url: Some(format!("{url}/forward-auth")),
        ..AuthSettings::default()
    };
    let external = VaelspireAuth::new(settings.clone()).unwrap();
    let session_token = session.split_once('=').unwrap().1;
    assert_eq!(
        external
            .authenticate(session_token)
            .await
            .expect("real session via forward-auth")
            .groups,
        vec!["vault-ops"]
    );
    let authenticated = external
        .authenticate(token)
        .await
        .expect("real API token verifies");
    assert_eq!(authenticated.groups, vec!["vault-ops"]);
    let app = app_with(
        Settings::new(dir.path().join("vaelguard.sqlite"))
            .with_key([12; 32])
            .with_auth(settings),
    )
    .await
    .unwrap();
    let (status, me) = request(&app, "/api/v1/me", Some(token), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["groups"], json!(["vault-ops"]));
    assert_eq!(me["roles"], json!(["vaelguard:reader"]));
    assert_eq!(me["is_admin"], true);
    live_json(
        client
            .delete(format!(
                "{url}/admin/rbac/groups/{}/members/{sub}",
                group["id"].as_str().unwrap()
            ))
            .header("origin", &url)
            .header("cookie", &cookie)
            .header("x-csrf-token", csrf),
        204,
    )
    .await;
    let (status, changed) = request(&app, "/api/v1/me", Some(token), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(changed["groups"], json!([]));
    assert_eq!(
        changed["is_admin"], false,
        "live RBAC changes must not be cached"
    );
    live_json(
        client.post(format!("{url}/oauth2/revoke")).json(&json!({
            "token":token,"client_id":"vaelguard-live","client_secret":created["client_secret"]
        })),
        200,
    )
    .await;
    assert!(
        external.authenticate(token).await.is_err(),
        "revoked live token must fail closed"
    );
    assert_eq!(
        request(&app, "/api/v1/me", Some(token), None).await.0,
        StatusCode::UNAUTHORIZED
    );
    // ChildGuard synchronously kills and reaps on success and on panic.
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
