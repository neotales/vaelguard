//! MFA enrollment storage against a real SQLite database.
#![cfg(feature = "mfa")]
#![cfg(feature = "sqlx-compat")]

use neotales_x_auth::{Auth, Policy, SignInOutcome, SignInResult, hash_password, mfa};
use neotales_x_auth_core::{AuthError, AuthStore, Id, Timestamp};
use neotales_x_auth_store_sqlite::open;

#[tokio::test]
#[allow(clippy::too_many_lines)] // One enrollment, challenge, replay, and recovery scenario.
async fn enrollment_confirms_only_the_current_code_and_denies_password_only_login() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let path = file.path().to_str().unwrap();
    let store = open(path).await.unwrap();
    let pool = sqlx::SqlitePool::connect(path).await.unwrap();
    let now = Timestamp::from_unix_timestamp(59).unwrap();
    let tenant = Id::now_v7();
    store.create_tenant(tenant, "mfa", now).await.unwrap();
    let auth = Auth::new(&store, [1; 32], Policy::default());
    let hash = hash_password(b"a sufficient password").unwrap();
    let user = auth
        .sign_up(tenant, "user@example.test", &hash, now)
        .await
        .unwrap();
    let key = [2; 32];
    let secret = b"12345678901234567890";
    let ciphertext = mfa::encrypt_secret(&key, secret, user.id.as_bytes()).unwrap();
    store
        .save_mfa(user.id, &ciphertext, "test-key", None, now)
        .await
        .unwrap();
    assert!(store.load_mfa(user.id).await.unwrap().enabled_at.is_none());
    assert_eq!(
        auth.confirm_totp(user.id, "test-key", &key, "000000", now)
            .await,
        Err(AuthError::Unauthorized)
    );
    auth.confirm_totp(user.id, "test-key", &key, "287082", now)
        .await
        .unwrap();
    assert_eq!(store.load_mfa(user.id).await.unwrap().enabled_at, Some(now));
    let attempt = auth.begin_sign_in(tenant, &user.email, now).await.unwrap();
    let SignInResult::Pending(pending) = auth
        .finish_sign_in(
            attempt,
            SignInOutcome::Verified {
                replacement_hash: None,
            },
            now,
        )
        .await
        .unwrap()
    else {
        panic!("expected pending login")
    };
    assert!(matches!(
        auth.finish_mfa(pending.token().expose(), "000000", "test-key", &key, now)
            .await,
        Err(AuthError::Unauthorized)
    ));
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_session")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sessions, 0);
    let session = auth
        .finish_mfa(pending.token().expose(), "287082", "test-key", &key, now)
        .await
        .unwrap();
    auth.resolve_session(session.token().expose(), now)
        .await
        .unwrap();
    assert!(
        auth.finish_mfa(pending.token().expose(), "287082", "test-key", &key, now)
            .await
            .is_err()
    );

    let recovery = auth.issue_recovery_code(user.id).await.unwrap();
    assert_ne!(recovery.expose(), "");
    assert!(!format!("{recovery:?}").contains(recovery.expose()));
    let attempt = auth.begin_sign_in(tenant, &user.email, now).await.unwrap();
    let SignInResult::Pending(pending) = auth
        .finish_sign_in(
            attempt,
            SignInOutcome::Verified {
                replacement_hash: None,
            },
            now,
        )
        .await
        .unwrap()
    else {
        panic!("expected pending")
    };
    auth.finish_mfa(
        pending.token().expose(),
        recovery.expose(),
        "test-key",
        &key,
        now,
    )
    .await
    .unwrap();
    let attempt = auth.begin_sign_in(tenant, &user.email, now).await.unwrap();
    let SignInResult::Pending(pending) = auth
        .finish_sign_in(
            attempt,
            SignInOutcome::Verified {
                replacement_hash: None,
            },
            now,
        )
        .await
        .unwrap()
    else {
        panic!("expected pending")
    };
    assert!(matches!(
        auth.finish_mfa(
            pending.token().expose(),
            recovery.expose(),
            "test-key",
            &key,
            now
        )
        .await,
        Err(AuthError::Unauthorized)
    ));
    assert!(
        auth.finish_mfa(
            pending.token().expose(),
            "287082",
            "test-key",
            &key,
            now + std::time::Duration::from_secs(360)
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn recovery_digest_is_consumed_once_for_its_owner() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let store = open(file.path().to_str().unwrap()).await.unwrap();
    let now = Timestamp::from_unix_timestamp(1_800_000_000).unwrap();
    let tenant = Id::now_v7();
    store.create_tenant(tenant, "mfa", now).await.unwrap();
    let auth = Auth::new(&store, [1; 32], Policy::default());
    let hash = hash_password(b"a sufficient password").unwrap();
    let user = auth
        .sign_up(tenant, "user@example.test", &hash, now)
        .await
        .unwrap();
    let digest = [3; 32];
    store
        .insert_recovery_code(Id::now_v7(), user.id, &digest)
        .await
        .unwrap();
    assert_eq!(
        store
            .consume_recovery_code(Id::now_v7(), &digest, now)
            .await,
        Err(AuthError::Unauthorized)
    );
    store
        .consume_recovery_code(user.id, &digest, now)
        .await
        .unwrap();
    assert_eq!(
        store.consume_recovery_code(user.id, &digest, now).await,
        Err(AuthError::Unauthorized)
    );
}

#[tokio::test]
async fn enroll_does_not_store_plaintext_allows_unconfirmed_restart_and_blocks_confirmed_replace() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let file = tempfile::NamedTempFile::new().unwrap();
    let store = open(file.path().to_str().unwrap()).await.unwrap();
    let now = Timestamp::from_unix_timestamp(59).unwrap();
    let tenant = Id::now_v7();
    store.create_tenant(tenant, "mfa", now).await.unwrap();
    let auth = Auth::new(&store, [1; 32], Policy::default());
    let hash = hash_password(b"a sufficient password").unwrap();
    let user = auth
        .sign_up(tenant, "user@example.test", &hash, now)
        .await
        .unwrap();
    let secret_1 = auth
        .enroll_totp(user.id, "test-key", &[2; 32])
        .await
        .unwrap();
    let factor = store.load_mfa(user.id).await.unwrap();
    assert!(factor.enabled_at.is_none());
    assert!(
        !factor
            .secret_crypt
            .windows(secret_1.expose().len())
            .any(|w| w == secret_1.expose().as_bytes())
    );
    // Restarting enrollment while unconfirmed succeeds and replaces the secret.
    let secret_2 = auth
        .enroll_totp(user.id, "test-key", &[2; 32])
        .await
        .unwrap();
    let decoded_2 = URL_SAFE_NO_PAD.decode(secret_2.expose()).unwrap();
    let code_2 = mfa::totp_code(&decoded_2, u64::try_from(now.unix_timestamp()).unwrap());
    auth.confirm_totp(user.id, "test-key", &[2; 32], &code_2, now)
        .await
        .unwrap();
    // Once confirmed, re-enrolling must be refused with Conflict.
    assert!(matches!(
        auth.enroll_totp(user.id, "test-key", &[2; 32]).await,
        Err(AuthError::Conflict)
    ));
}

#[tokio::test]
async fn password_change_invalidates_pending_mfa() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let path = file.path().to_str().unwrap();
    let store = open(path).await.unwrap();
    let pool = sqlx::SqlitePool::connect(path).await.unwrap();
    let now = Timestamp::from_unix_timestamp(59).unwrap();
    let tenant = Id::now_v7();
    store.create_tenant(tenant, "mfa", now).await.unwrap();
    let auth = Auth::new(&store, [1; 32], Policy::default());
    let hash = hash_password(b"a sufficient password").unwrap();
    let user = auth
        .sign_up(tenant, "user@example.test", &hash, now)
        .await
        .unwrap();
    let key = [2; 32];
    let ciphertext =
        mfa::encrypt_secret(&key, b"12345678901234567890", user.id.as_bytes()).unwrap();
    store
        .save_mfa(user.id, &ciphertext, "test-key", None, now)
        .await
        .unwrap();
    auth.confirm_totp(user.id, "test-key", &key, "287082", now)
        .await
        .unwrap();
    let attempt = auth.begin_sign_in(tenant, &user.email, now).await.unwrap();
    let SignInResult::Pending(pending) = auth
        .finish_sign_in(
            attempt,
            SignInOutcome::Verified {
                replacement_hash: None,
            },
            now,
        )
        .await
        .unwrap()
    else {
        panic!("expected pending")
    };
    let new_hash = hash_password(b"a different sufficient password").unwrap();
    sqlx::query("UPDATE auth_password SET password_hash=? WHERE user_id=?")
        .bind(new_hash)
        .bind(user.id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        auth.finish_mfa(pending.token().expose(), "287082", "test-key", &key, now)
            .await,
        Err(AuthError::Unauthorized)
    ));
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_session")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn mfa_challenge_locks_out_after_max_attempts_and_prevents_totp_replay() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let path = file.path().to_str().unwrap();
    let store = open(path).await.unwrap();
    let t0 = Timestamp::from_unix_timestamp(35).unwrap();
    let tenant = Id::now_v7();
    store
        .create_tenant(tenant, "mfa-lockout", t0)
        .await
        .unwrap();
    let policy = Policy {
        failure_limit: 3,
        ..Policy::default()
    };
    let auth = Auth::new(&store, [1; 32], policy);
    let hash = hash_password(b"a sufficient password").unwrap();
    let user = auth
        .sign_up(tenant, "mfa-lock@example.test", &hash, t0)
        .await
        .unwrap();
    let key = [2; 32];
    let ciphertext =
        mfa::encrypt_secret(&key, b"12345678901234567890", user.id.as_bytes()).unwrap();
    store
        .save_mfa(user.id, &ciphertext, "test-key", None, t0)
        .await
        .unwrap();
    // At t=35 (step 1), RFC 6238 sample code for 12345678901234567890 is 287082.
    auth.confirm_totp(user.id, "test-key", &key, "287082", t0)
        .await
        .unwrap();

    // 1. Wrong attempts exhaust the challenge limit, then even the valid code is rejected.
    let attempt = auth.begin_sign_in(tenant, &user.email, t0).await.unwrap();
    let SignInResult::Pending(pending) = auth
        .finish_sign_in(
            attempt,
            SignInOutcome::Verified {
                replacement_hash: None,
            },
            t0,
        )
        .await
        .unwrap()
    else {
        panic!("expected pending");
    };
    for _ in 0..3 {
        assert!(matches!(
            auth.finish_mfa(pending.token().expose(), "000000", "test-key", &key, t0)
                .await,
            Err(AuthError::Unauthorized)
        ));
    }
    assert!(matches!(
        auth.finish_mfa(pending.token().expose(), "287082", "test-key", &key, t0)
            .await,
        Err(AuthError::Unauthorized)
    ));

    // 2. TOTP step replay denial within the same 30-second window (t=35 and t=45 are both step 1).
    let attempt_1 = auth.begin_sign_in(tenant, &user.email, t0).await.unwrap();
    let SignInResult::Pending(pending_1) = auth
        .finish_sign_in(
            attempt_1,
            SignInOutcome::Verified {
                replacement_hash: None,
            },
            t0,
        )
        .await
        .unwrap()
    else {
        panic!("expected pending_1");
    };
    auth.finish_mfa(pending_1.token().expose(), "287082", "test-key", &key, t0)
        .await
        .expect("first use of TOTP step 1 succeeds");

    let t_same_step = Timestamp::from_unix_timestamp(45).unwrap();
    let attempt_2 = auth
        .begin_sign_in(tenant, &user.email, t_same_step)
        .await
        .unwrap();
    let SignInResult::Pending(pending_2) = auth
        .finish_sign_in(
            attempt_2,
            SignInOutcome::Verified {
                replacement_hash: None,
            },
            t_same_step,
        )
        .await
        .unwrap()
    else {
        panic!("expected pending_2");
    };
    assert!(matches!(
        auth.finish_mfa(
            pending_2.token().expose(),
            "287082",
            "test-key",
            &key,
            t_same_step
        )
        .await,
        Err(AuthError::Unauthorized)
    ));

    // Next 30s window (t=65 -> step 2) succeeds.
    let t_next_step = Timestamp::from_unix_timestamp(65).unwrap();
    let next_code = mfa::totp_code(
        b"12345678901234567890",
        u64::try_from(t_next_step.unix_timestamp()).unwrap(),
    );
    let attempt_3 = auth
        .begin_sign_in(tenant, &user.email, t_next_step)
        .await
        .unwrap();
    let SignInResult::Pending(pending_3) = auth
        .finish_sign_in(
            attempt_3,
            SignInOutcome::Verified {
                replacement_hash: None,
            },
            t_next_step,
        )
        .await
        .unwrap()
    else {
        panic!("expected pending_3");
    };
    auth.finish_mfa(
        pending_3.token().expose(),
        &next_code,
        "test-key",
        &key,
        t_next_step,
    )
    .await
    .expect("next 30s window TOTP succeeds");
}

#[tokio::test]
async fn six_char_recovery_code_and_email_otp_mfa_challenge_work() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let path = file.path().to_str().unwrap();
    let store = open(path).await.unwrap();
    let pool = sqlx::SqlitePool::connect(path).await.unwrap();
    let now = Timestamp::from_unix_timestamp(59).unwrap();
    let tenant = Id::now_v7();
    store.create_tenant(tenant, "mfa-email", now).await.unwrap();
    let auth = Auth::new(&store, [1; 32], Policy::default());
    let hash = hash_password(b"a sufficient password").unwrap();
    let user = auth
        .sign_up(tenant, "email-mfa@example.test", &hash, now)
        .await
        .unwrap();
    let key = [2; 32];
    let ciphertext =
        mfa::encrypt_secret(&key, b"12345678901234567890", user.id.as_bytes()).unwrap();
    store
        .save_mfa(user.id, &ciphertext, "test-key", None, now)
        .await
        .unwrap();
    auth.confirm_totp(user.id, "test-key", &key, "287082", now)
        .await
        .unwrap();

    // Insert a 6-digit recovery code ("999888") to verify 6-char recovery codes are NOT misclassified.
    let (keyed, _) = neotales_x_auth::token_digest(&[1; 32], "mfa-recovery", "999888");
    let mut six_char_digest = Vec::with_capacity(33);
    six_char_digest.push(1);
    six_char_digest.extend_from_slice(&keyed);
    store
        .insert_recovery_code(Id::now_v7(), user.id, &six_char_digest)
        .await
        .unwrap();

    // Email OTP sign-in MUST return Pending when MFA is enabled and NOT issue a session yet.
    let proof = auth
        .issue_proof(
            tenant,
            &user.email,
            neotales_x_auth_core::Purpose::EmailOtp,
            now,
        )
        .await
        .unwrap();
    let SignInResult::Pending(pending) = auth
        .sign_in_with_email_proof(proof.expose(), now)
        .await
        .unwrap()
    else {
        panic!("email OTP sign-in must enforce MFA challenge");
    };
    let sessions_before: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_session")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sessions_before, 0);

    // Complete MFA via the 6-char recovery code ("999888" != TOTP "287082").
    let session = auth
        .finish_mfa(pending.token().expose(), "999888", "test-key", &key, now)
        .await
        .expect("6-char recovery code must succeed");
    auth.resolve_session(session.token().expose(), now)
        .await
        .unwrap();
}

#[cfg(feature = "social")]
#[tokio::test]
async fn social_sign_in_enforces_mfa_challenge() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let path = file.path().to_str().unwrap();
    let store = open(path).await.unwrap();
    let pool = sqlx::SqlitePool::connect(path).await.unwrap();
    let now = Timestamp::from_unix_timestamp(59).unwrap();
    let tenant = Id::now_v7();
    store
        .create_tenant(tenant, "mfa-social", now)
        .await
        .unwrap();
    let auth = Auth::new(&store, [1; 32], Policy::default());
    let state = auth
        .start_social_state(tenant, "github", time::Duration::minutes(10), now)
        .await
        .unwrap();
    let SignInResult::Session(first) = auth
        .complete_social_sign_in(
            tenant,
            "github",
            "gh-subj-1",
            "social-mfa@example.test",
            true,
            state.expose(),
            now,
        )
        .await
        .unwrap()
    else {
        panic!("expected initial session before MFA enrollment");
    };
    let user_id = auth
        .resolve_session(first.token().expose(), now)
        .await
        .unwrap()
        .user_id;
    let key = [2; 32];
    let ciphertext =
        mfa::encrypt_secret(&key, b"12345678901234567890", user_id.as_bytes()).unwrap();
    store
        .save_mfa(user_id, &ciphertext, "test-key", None, now)
        .await
        .unwrap();
    auth.confirm_totp(user_id, "test-key", &key, "287082", now)
        .await
        .unwrap();

    let state2 = auth
        .start_social_state(tenant, "github", time::Duration::minutes(10), now)
        .await
        .unwrap();
    let SignInResult::Pending(pending) = auth
        .complete_social_sign_in(
            tenant,
            "github",
            "gh-subj-1",
            "social-mfa@example.test",
            true,
            state2.expose(),
            now,
        )
        .await
        .unwrap()
    else {
        panic!("social sign-in must enforce MFA challenge once enrolled");
    };
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_session")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sessions, 1, "only initial pre-MFA session exists");

    let second = auth
        .finish_mfa(pending.token().expose(), "287082", "test-key", &key, now)
        .await
        .unwrap();
    auth.resolve_session(second.token().expose(), now)
        .await
        .unwrap();
}

#[tokio::test]
async fn complete_mfa_login_enforces_max_attempts_inside_transaction_and_call_audits_mfa() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let path = file.path().to_str().unwrap();
    let store = open(path).await.unwrap();
    let pool = sqlx::SqlitePool::connect(path).await.unwrap();
    let now = Timestamp::from_unix_timestamp(59).unwrap();
    let tenant = Id::now_v7();
    store.create_tenant(tenant, "mfa-audit", now).await.unwrap();
    let auth = Auth::new(&store, [1; 32], Policy::default()).auditing(true);
    let hash = hash_password(b"a sufficient password").unwrap();
    let user = auth
        .sign_up(tenant, "audit-mfa@example.test", &hash, now)
        .await
        .unwrap();
    let key = [2; 32];

    let call = auth.call().actor(user.id).ip("127.0.0.1");
    let secret = call
        .enroll_totp(user.id, "test-key", &key, now)
        .await
        .unwrap();
    let raw = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        secret.expose(),
    )
    .unwrap();
    let code = mfa::totp_code(&raw, 59);
    call.confirm_totp(user.id, "test-key", &key, &code, now)
        .await
        .unwrap();

    let enrolled_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_audit WHERE action='auth.mfa.enrolled' AND tenant_id=? AND actor_id=?",
    )
    .bind(tenant.as_bytes().as_slice())
    .bind(user.id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(enrolled_rows, 1);

    let enabled_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_audit WHERE action='auth.mfa.enabled' AND tenant_id=? AND actor_id=?",
    )
    .bind(tenant.as_bytes().as_slice())
    .bind(user.id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(enabled_rows, 1);

    // Direct store call to complete_mfa_login must refuse when attempt_count == max_attempts.
    let mut challenge_digest = vec![1_u8];
    challenge_digest.extend_from_slice(&[9_u8; 32]);
    store
        .create_mfa_pending(
            &challenge_digest,
            user.id,
            tenant,
            None,
            now + time::Duration::minutes(5),
            now,
        )
        .await
        .unwrap();
    store
        .record_mfa_failure(&challenge_digest, 2, now)
        .await
        .unwrap();
    store
        .record_mfa_failure(&challenge_digest, 2, now)
        .await
        .unwrap();
    let session = neotales_x_auth_core::Session {
        id: Id::now_v7(),
        user_id: user.id,
        tenant_id: tenant,
        token_digest: vec![1_u8; 33],
        expires_at: now + time::Duration::hours(1),
    };
    let err = store
        .complete_mfa_login(&challenge_digest, 2, &session, None, None, None, now)
        .await
        .unwrap_err();
    assert_eq!(err, AuthError::Unauthorized);
}
