//! Integration tests for Track 4A: atomic server KEK rotation (`POST /api/v1/system/rotate-kek`),
//! idle auto-lock (`auto_lock_secs`), and M-of-N GF(256) Shamir quorum unlock
//! (`POST /api/v1/system/quorum/{init,share,reset}`).

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use vaelguard_server::{Settings, app_with_handles};

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("valid json body")
}

struct AdminSession {
    cookie_hdr: String,
    csrf: String,
}

impl AdminSession {
    async fn sign_in(app: &axum::Router, email: &str, password: &str) -> Self {
        let init_csrf = "csrf-track4a-0123456789abcdef012";
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/sign-in")
                    .header(header::HOST, "127.0.0.1:8787")
                    .header(header::ORIGIN, "http://127.0.0.1:8787")
                    .header(header::COOKIE, format!("neotales.csrf={init_csrf}"))
                    .header("x-csrf-token", init_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"email": email, "password": password}).to_string(),
                    ))
                    .expect("signin req"),
            )
            .await
            .expect("signin resp");
        assert_eq!(resp.status(), StatusCode::OK);
        let mut session_cookie = String::new();
        let mut csrf = init_csrf.to_owned();
        for val in resp.headers().get_all(header::SET_COOKIE) {
            let s = val.to_str().expect("cookie str");
            let pair = s.split(';').next().unwrap_or("");
            if pair.starts_with("neotales.session=") {
                pair.clone_into(&mut session_cookie);
            } else if let Some(v) = pair.strip_prefix("neotales.csrf=") {
                v.clone_into(&mut csrf);
            }
        }
        Self {
            cookie_hdr: format!("{session_cookie}; neotales.csrf={csrf}"),
            csrf,
        }
    }

    fn update_csrf(&mut self, resp: &axum::response::Response) {
        for val in resp.headers().get_all(header::SET_COOKIE) {
            let s = val.to_str().expect("cookie str");
            let pair = s.split(';').next().unwrap_or("");
            if let Some(v) = pair.strip_prefix("neotales.csrf=") {
                let session_part = self.cookie_hdr.split(';').next().unwrap_or("").to_owned();
                v.clone_into(&mut self.csrf);
                self.cookie_hdr = format!("{session_part}; neotales.csrf={}", self.csrf);
            }
        }
    }

    async fn post(
        &mut self,
        app: &axum::Router,
        uri: &str,
        payload: &Value,
    ) -> axum::response::Response {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header(header::HOST, "127.0.0.1:8787")
                    .header(header::ORIGIN, "http://127.0.0.1:8787")
                    .header(header::COOKIE, &self.cookie_hdr)
                    .header("x-csrf-token", &self.csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(payload.to_string()))
                    .expect("post req"),
            )
            .await
            .expect("post resp");
        self.update_csrf(&resp);
        resp
    }

    async fn get(&self, app: &axum::Router, uri: &str) -> axum::response::Response {
        app.clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(uri)
                    .header(header::HOST, "127.0.0.1:8787")
                    .header(header::COOKIE, &self.cookie_hdr)
                    .body(Body::empty())
                    .expect("get req"),
            )
            .await
            .expect("get resp")
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn kek_rotation_idle_autolock_and_quorum_unlock_end_to_end() {
    let tmp = canonical_tempdir().expect("tempdir");
    let settings = Settings::new(tmp.path().join("track4a.sqlite"))
        .with_key([0x55u8; 32])
        .with_admin("kek-admin@example.com", "CorrectHorseBatteryStaple!42")
        .with_auto_lock_secs(60);
    let built = app_with_handles(settings).await.expect("boot app");
    let app = &built.router;

    let mut admin =
        AdminSession::sign_in(app, "kek-admin@example.com", "CorrectHorseBatteryStaple!42").await;

    let kek_v1 = "aa".repeat(32);
    let kek_v2 = "bb".repeat(32);
    let wrong_kek = "cc".repeat(32);

    // 1. Unlock with kek-v1, create vault and secret.
    let resp = admin
        .post(app, "/api/v1/system/unlock", &json!({"kek_hex": kek_v1}))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = admin
        .post(
            app,
            "/api/v1/vaults",
            &json!({"slug": "kek-ops", "name": "KEK Ops", "vault_kind": "shared"}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let vault_id = body_json(resp).await["id"]
        .as_str()
        .expect("vault id")
        .to_owned();

    let secret_b64 = base64::engine::general_purpose::STANDARD.encode(b"top-secret-db-pass");
    let resp = admin
        .post(
            app,
            &format!("/api/v1/vaults/{vault_id}/secrets"),
            &json!({
                "secret_kind": "secret",
                "path": "prod/db",
                "title": "Prod DB",
                "payload": {
                    "kind": "secret",
                    "mode": "opaque",
                    "value": secret_b64,
                }
            }),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let secret_id = body_json(resp).await["id"]
        .as_str()
        .expect("secret id")
        .to_owned();

    // 2. Wrong current KEK is rejected on rotate-kek.
    let resp = admin
        .post(
            app,
            "/api/v1/system/rotate-kek",
            &json!({
                "current_kek_hex": wrong_kek,
                "new_kek_hex": kek_v2,
                "new_kek_id": "kek-v2"
            }),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 3. Atomic KEK rotation succeeds, re-wraps slot, and secret reveals cleanly.
    let resp = admin
        .post(
            app,
            "/api/v1/system/rotate-kek",
            &json!({
                "current_kek_hex": kek_v1,
                "new_kek_hex": kek_v2,
                "new_kek_id": "kek-v2"
            }),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let rot_json = body_json(resp).await;
    assert_eq!(rot_json["kek_id"], "kek-v2");
    assert_eq!(rot_json["rotated_slots"], 1);

    let reveal = admin
        .post(
            app,
            &format!("/api/v1/vaults/{vault_id}/secrets/{secret_id}/reveal"),
            &json!({}),
        )
        .await;
    assert_eq!(reveal.status(), StatusCode::OK);
    assert_eq!(body_json(reveal).await["payload"]["value"], secret_b64);

    // 4. Lock -> old kek-v1 MUST be rejected, new kek-v2 unlocks cleanly.
    let resp = admin.post(app, "/api/v1/system/lock", &json!({})).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = admin
        .post(
            app,
            "/api/v1/system/unlock",
            &json!({"kek_hex": kek_v1, "kek_id": "kek-v1"}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = admin
        .post(
            app,
            "/api/v1/system/unlock",
            &json!({"kek_hex": kek_v2, "kek_id": "kek-v2"}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // 5. Split active kek-v2 into 3-of-5 authenticated Shamir shares.
    let resp = admin
        .post(
            app,
            "/api/v1/system/quorum/init",
            &json!({"threshold": 3, "total_shares": 5}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let q_init = body_json(resp).await;
    let shares: Vec<String> = q_init["shares"]
        .as_array()
        .expect("shares array")
        .iter()
        .map(|v| v.as_str().expect("share str").to_owned())
        .collect();
    assert_eq!(shares.len(), 5);

    // 6. Idle auto-lock triggers once idle exceeds auto_lock_secs.
    built.vault_state.set_last_activity_for_test(0);
    assert!(built.vault_state.check_and_apply_idle_autolock().await);
    assert!(built.vault_state.is_locked().await);
    assert_eq!(
        admin.get(app, "/api/v1/vaults").await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    // 7. Quorum unlock: submit share 1 -> duplicate rejected -> reset -> tampered rejected ->
    //    submit 3 distinct shares (indices 1, 3, 5) -> unlocked!
    let resp = admin
        .post(
            app,
            "/api/v1/system/quorum/share",
            &json!({"share": shares[0], "kek_id": "kek-v2"}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let s1_body = body_json(resp).await;
    assert_eq!(s1_body["unlocked"], false);
    assert_eq!(s1_body["received"], 1);

    let dup = admin
        .post(
            app,
            "/api/v1/system/quorum/share",
            &json!({"share": shares[0], "kek_id": "kek-v2"}),
        )
        .await;
    assert_eq!(dup.status(), StatusCode::CONFLICT);

    let reset = admin
        .post(app, "/api/v1/system/quorum/reset", &json!({}))
        .await;
    assert_eq!(reset.status(), StatusCode::OK);
    assert_eq!(body_json(reset).await["cleared"], true);

    let mut bad = shares[1].clone();
    let ch = bad.pop().expect("char");
    bad.push(if ch == 'A' { 'B' } else { 'A' });
    let tampered = admin
        .post(
            app,
            "/api/v1/system/quorum/share",
            &json!({"share": bad, "kek_id": "kek-v2"}),
        )
        .await;
    assert_eq!(tampered.status(), StatusCode::BAD_REQUEST);

    for (idx, share_idx) in [0usize, 2, 4].iter().enumerate() {
        let resp = admin
            .post(
                app,
                "/api/v1/system/quorum/share",
                &json!({"share": shares[*share_idx], "kek_id": "kek-v2"}),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_json(resp).await;
        if idx < 2 {
            assert_eq!(body["unlocked"], false);
        } else {
            assert_eq!(body["unlocked"], true);
            assert_eq!(body["kek_id"], "kek-v2");
        }
    }

    // Secret reveals cleanly after quorum unlock!
    let reveal2 = admin
        .post(
            app,
            &format!("/api/v1/vaults/{vault_id}/secrets/{secret_id}/reveal"),
            &json!({}),
        )
        .await;
    assert_eq!(reveal2.status(), StatusCode::OK);
    assert_eq!(body_json(reveal2).await["payload"]["value"], secret_b64);

    // Audit hash chain remains cryptographically valid across lock/unlock/rotate/quorum!
    let verify = admin.get(app, "/api/v1/audit/verify").await;
    assert_eq!(verify.status(), StatusCode::OK);
    assert_eq!(body_json(verify).await["valid"], true);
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
