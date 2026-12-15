//! Integration tests for Track 3: native `rustls` TLS serving & fail-closed PEM loading,
//! graceful shutdown KEK zeroization & bounded audit flush, trusted-proxy IP recording in
//! `vault_audit`, and W3C `traceparent`/`tracestate` correlation into `vaelx_audit_events`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use neotales_dbapi::QueryOptions;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;
use tower::ServiceExt;
use vaelguard_server::{
    LoggingSettings, Settings, app_with_handles, flush_audit_bounded, init_logging,
    load_rustls_server_config, router, run_graceful_shutdown, serve_tls_with_shutdown,
};

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("valid json body")
}

#[tokio::test]
async fn native_rustls_tls_serves_health_and_rejects_bad_pem() {
    let tmp = canonical_tempdir().expect("tempdir");

    // 1. Missing/malformed PEM fails closed.
    let bad_cert = tmp.path().join("bad.crt");
    let bad_key = tmp.path().join("bad.key");
    std::fs::write(&bad_cert, "not a pem cert").expect("write bad cert");
    std::fs::write(&bad_key, "not a pem key").expect("write bad key");
    assert!(load_rustls_server_config(&bad_cert, &bad_key).is_err());

    // 2. Valid self-signed cert/key serves HTTPS `/health` and shuts down cleanly.
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .expect("generate self-signed cert");
    let cert_path = tmp.path().join("server.crt");
    let key_path = tmp.path().join("server.key");
    std::fs::write(&cert_path, cert.cert.pem()).expect("write cert");
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).expect("write key");

    let tls_cfg = load_rustls_server_config(&cert_path, &key_path).expect("load rustls config");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let (tx, rx) = oneshot::channel::<()>();

    let server_task = tokio::spawn(serve_tls_with_shutdown(
        listener,
        tls_cfg,
        router(),
        async move {
            let _ = rx.await;
        },
    ));

    // Build rustls client trusting the test self-signed cert.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).expect("add test root");
    #[allow(deprecated)]
    let client_provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_cfg = rustls::ClientConfig::builder_with_provider(client_provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_cfg));

    let tcp = TcpStream::connect(addr).await.expect("connect tls");
    let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("server name");
    let mut tls_stream = connector
        .connect(server_name, tcp)
        .await
        .expect("tls handshake");

    tls_stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write http over tls");
    tls_stream.flush().await.expect("flush");

    let mut raw_resp = Vec::new();
    tls_stream
        .read_to_end(&mut raw_resp)
        .await
        .expect("read tls response");
    let text = String::from_utf8(raw_resp).expect("utf8 http response");
    assert!(
        text.starts_with("HTTP/1.1 200 OK"),
        "unexpected response: {text}"
    );
    assert!(
        text.contains(r#"{"status":"ok","vault":false}"#),
        "body: {text}"
    );

    let _ = tx.send(());
    server_task
        .await
        .expect("join tls task")
        .expect("tls server clean shutdown");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn trusted_proxy_ip_otel_trace_and_graceful_shutdown_zeroize_kek() {
    init_logging(&LoggingSettings {
        format: "json".to_owned(),
        level: "warn".to_owned(),
    });

    let tmp = canonical_tempdir().expect("tempdir");
    let settings = Settings::new(tmp.path().join("track3.sqlite"))
        .with_key([0x44u8; 32])
        .with_admin("track3@example.com", "CorrectHorseBatteryStaple!42")
        .with_trusted_proxies(vec!["127.0.0.0/8".to_owned()]);
    let built = app_with_handles(settings).await.expect("boot app");
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 44123);

    // 1. Sign in via trusted loopback proxy forwarding client IP 203.0.113.55.
    let init_csrf = "csrf-track3-0123456789abcdef0123";
    let mut signin_req = Request::builder()
        .method("POST")
        .uri("/sign-in")
        .header(header::HOST, "127.0.0.1:8787")
        .header(header::ORIGIN, "http://127.0.0.1:8787")
        .header(header::COOKIE, format!("neotales.csrf={init_csrf}"))
        .header("x-csrf-token", init_csrf)
        .header("x-forwarded-for", "203.0.113.55")
        .header(
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )
        .header("tracestate", "vendor=vaelguard")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "email": "track3@example.com",
                "password": "CorrectHorseBatteryStaple!42"
            })
            .to_string(),
        ))
        .expect("signin req");
    signin_req.extensions_mut().insert(ConnectInfo(peer));
    let signin = built
        .router
        .clone()
        .oneshot(signin_req)
        .await
        .expect("signin");
    assert_eq!(signin.status(), StatusCode::OK);

    let mut session_cookie = String::new();
    let mut csrf_cookie = init_csrf.to_owned();
    for val in signin.headers().get_all(header::SET_COOKIE) {
        let s = val.to_str().expect("cookie str");
        let pair = s.split(';').next().unwrap_or("");
        if pair.starts_with("neotales.session=") {
            session_cookie = pair.to_owned();
        } else if let Some(v) = pair.strip_prefix("neotales.csrf=") {
            csrf_cookie = v.to_owned();
        }
    }
    let cookie_hdr = format!("{session_cookie}; neotales.csrf={csrf_cookie}");

    // 2. Unlock server KEK with W3C traceparent + X-Forwarded-For from trusted proxy.
    let mut unlock_req = Request::builder()
        .method("POST")
        .uri("/api/v1/system/unlock")
        .header(header::HOST, "127.0.0.1:8787")
        .header(header::ORIGIN, "http://127.0.0.1:8787")
        .header(header::COOKIE, &cookie_hdr)
        .header("x-csrf-token", &csrf_cookie)
        .header("x-forwarded-for", "203.0.113.55")
        .header(
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"kek_hex": "bb".repeat(32)}).to_string()))
        .expect("unlock req");
    unlock_req.extensions_mut().insert(ConnectInfo(peer));
    let unlock = built
        .router
        .clone()
        .oneshot(unlock_req)
        .await
        .expect("unlock");
    assert_eq!(unlock.status(), StatusCode::OK);
    assert!(!built.vault_state.is_locked().await);

    // Verify `vault_audit` captured resolved client IP `203.0.113.55`.
    // Mark 2 audit chains are keyed by chain scope (`scope_id`), not the
    // auth tenant id.
    let audit_rows = built
        .vault_state
        .vault_store
        .list_audit(built.vault_state.scope_id, None, 0, 50)
        .await
        .expect("list vault audit");
    assert!(
        audit_rows
            .iter()
            .any(|row| row.action == "system.unlock" && row.ip.as_deref() == Some("203.0.113.55")),
        "expected system.unlock audit entry with resolved trusted-proxy IP 203.0.113.55"
    );

    // 3. Flush audit pipeline and verify OTel trace_id was persisted in `vaelx_audit_events`.
    flush_audit_bounded(&built.audit_pipeline, Duration::from_secs(5)).await;
    let trace_row = built
        .vault_state
        .auth_fetch_first(
            "SELECT trace_id, ip FROM vaelx_audit_events WHERE trace_id = '4bf92f3577b34da6a3ce929d0e0e4736' LIMIT 1",
            QueryOptions::new(),
        )
        .await
        .expect("query vaelx_audit_events");
    let row = trace_row.expect("expected OTel trace_id row in vaelx_audit_events");
    let trace_id: String = row.read("trace_id").expect("trace_id");
    assert_eq!(trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");

    // 4. Graceful shutdown immediately locks & zeroizes the server KEK.
    run_graceful_shutdown(&built, Duration::from_secs(5), Duration::from_secs(2)).await;
    assert!(
        built.vault_state.is_locked().await,
        "graceful shutdown must lock and zeroize the server KEK"
    );
    let status_resp = built
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Body::empty())
                .expect("health req"),
        )
        .await
        .expect("health resp");
    let body = body_json(status_resp).await;
    assert_eq!(body["locked"], true);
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
