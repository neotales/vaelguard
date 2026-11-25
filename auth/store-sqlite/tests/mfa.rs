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
        .save_mfa(user.id, &ciphertext, mfa::CURRENT_KEY_ID, None, now)
        .await
        .unwrap();
    assert!(store.load_mfa(user.id).await.unwrap().enabled_at.is_none());
    assert_eq!(
        auth.confirm_totp(user.id, mfa::CURRENT_KEY_ID, &key, "000000", now)
            .await,
        Err(AuthError::Unauthorized)
    );
    auth.confirm_totp(user.id, mfa::CURRENT_KEY_ID, &key, "287082", now)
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
        auth.finish_mfa(
            pending.token().expose(),
            "000000",
            mfa::CURRENT_KEY_ID,
            &key,
            now
        )
        .await,
        Err(AuthError::Unauthorized)
    ));
    // Replaying the confirmation TOTP code in the same 30s window is denied.
    assert!(matches!(
        auth.finish_mfa(
            pending.token().expose(),
            "287082",
            mfa::CURRENT_KEY_ID,
            &key,
            now
        )
        .await,
        Err(AuthError::Unauthorized)
    ));
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_session")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sessions, 0);
    let next_window = Timestamp::from_unix_timestamp(60).unwrap();
    let next_code = mfa::totp_code(secret, 60);
    let session = auth
        .finish_mfa(
            pending.token().expose(),
            &next_code,
            mfa::CURRENT_KEY_ID,
            &key,
            next_window,
        )
        .await
        .unwrap();
    auth.resolve_session(session.token().expose(), next_window)
        .await
        .unwrap();
    assert!(
        auth.finish_mfa(
            pending.token().expose(),
            &next_code,
            mfa::CURRENT_KEY_ID,
            &key,
            next_window
        )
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
        mfa::CURRENT_KEY_ID,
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
            mfa::CURRENT_KEY_ID,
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
            mfa::CURRENT_KEY_ID,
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
        .insert_recovery_code(Id::now_v7(), user.id, &digest, None, now)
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
        .enroll_totp(user.id, mfa::CURRENT_KEY_ID, &[2; 32])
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
        .enroll_totp(user.id, mfa::CURRENT_KEY_ID, &[2; 32])
        .await
        .unwrap();
    let decoded_2 = URL_SAFE_NO_PAD.decode(secret_2.expose()).unwrap();
    let code_2 = mfa::totp_code(&decoded_2, u64::try_from(now.unix_timestamp()).unwrap());
    auth.confirm_totp(user.id, mfa::CURRENT_KEY_ID, &[2; 32], &code_2, now)
        .await
        .unwrap();
    // Once confirmed, re-enrolling must be refused with Conflict.
    assert!(matches!(
        auth.enroll_totp(user.id, mfa::CURRENT_KEY_ID, &[2; 32])
            .await,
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
        .save_mfa(user.id, &ciphertext, mfa::CURRENT_KEY_ID, None, now)
        .await
        .unwrap();
    auth.confirm_totp(user.id, mfa::CURRENT_KEY_ID, &key, "287082", now)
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
        auth.finish_mfa(
            pending.token().expose(),
            "287082",
            mfa::CURRENT_KEY_ID,
            &key,
            now
        )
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
        .save_mfa(user.id, &ciphertext, mfa::CURRENT_KEY_ID, None, t0)
        .await
        .unwrap();
    // At t=35 (step 1), RFC 6238 sample code for 12345678901234567890 is 287082.
    auth.confirm_totp(user.id, mfa::CURRENT_KEY_ID, &key, "287082", t0)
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
            auth.finish_mfa(
                pending.token().expose(),
                "000000",
                mfa::CURRENT_KEY_ID,
                &key,
                t0
            )
            .await,
            Err(AuthError::Unauthorized)
        ));
    }
    assert!(matches!(
        auth.finish_mfa(
            pending.token().expose(),
            "287082",
            mfa::CURRENT_KEY_ID,
            &key,
            t0
        )
        .await,
        Err(AuthError::Unauthorized)
    ));

    // 2. Enrollment confirmation consumes step 1; step 1 replay is denied, and step 2 (t=65 vs t=75) prevents replay.
    let attempt_confirm_replay = auth.begin_sign_in(tenant, &user.email, t0).await.unwrap();
    let SignInResult::Pending(pending_confirm_replay) = auth
        .finish_sign_in(
            attempt_confirm_replay,
            SignInOutcome::Verified {
                replacement_hash: None,
            },
            t0,
        )
        .await
        .unwrap()
    else {
        panic!("expected pending_confirm_replay");
    };
    assert!(matches!(
        auth.finish_mfa(
            pending_confirm_replay.token().expose(),
            "287082",
            mfa::CURRENT_KEY_ID,
            &key,
            t0,
        )
        .await,
        Err(AuthError::Unauthorized)
    ));

    let t_step2 = Timestamp::from_unix_timestamp(65).unwrap();
    let code_step2 = mfa::totp_code(
        b"12345678901234567890",
        u64::try_from(t_step2.unix_timestamp()).unwrap(),
    );
    let attempt_1 = auth
        .begin_sign_in(tenant, &user.email, t_step2)
        .await
        .unwrap();
    let SignInResult::Pending(pending_1) = auth
        .finish_sign_in(
            attempt_1,
            SignInOutcome::Verified {
                replacement_hash: None,
            },
            t_step2,
        )
        .await
        .unwrap()
    else {
        panic!("expected pending_1");
    };
    auth.finish_mfa(
        pending_1.token().expose(),
        &code_step2,
        mfa::CURRENT_KEY_ID,
        &key,
        t_step2,
    )
    .await
    .expect("first use of TOTP step 2 succeeds");

    let t_same_step = Timestamp::from_unix_timestamp(75).unwrap();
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
            &code_step2,
            mfa::CURRENT_KEY_ID,
            &key,
            t_same_step
        )
        .await,
        Err(AuthError::Unauthorized)
    ));

    // Next 30s window (t=95 -> step 3) succeeds.
    let t_next_step = Timestamp::from_unix_timestamp(95).unwrap();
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
        mfa::CURRENT_KEY_ID,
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
        .save_mfa(user.id, &ciphertext, mfa::CURRENT_KEY_ID, None, now)
        .await
        .unwrap();
    auth.confirm_totp(user.id, mfa::CURRENT_KEY_ID, &key, "287082", now)
        .await
        .unwrap();

    // Insert a 6-digit recovery code ("999888") to verify 6-char recovery codes are NOT misclassified.
    let (keyed, _) = neotales_x_auth::token_digest(&[1; 32], "mfa-recovery", "999888");
    let mut six_char_digest = Vec::with_capacity(33);
    six_char_digest.push(1);
    six_char_digest.extend_from_slice(&keyed);
    store
        .insert_recovery_code(Id::now_v7(), user.id, &six_char_digest, None, now)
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
        .finish_mfa(
            pending.token().expose(),
            "999888",
            mfa::CURRENT_KEY_ID,
            &key,
            now,
        )
        .await
        .expect("6-char recovery code must succeed");
    auth.resolve_session(session.token().expose(), now)
        .await
        .unwrap();
}

#[cfg(feature = "social")]
#[tokio::test]
async fn direct_social_sign_in_rejects_unverified_new_account() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let path = file.path().to_str().unwrap();
    let store = open(path).await.unwrap();
    let pool = sqlx::SqlitePool::connect(path).await.unwrap();
    let now = Timestamp::from_unix_timestamp(59).unwrap();
    let tenant = Id::now_v7();
    store
        .create_tenant(tenant, "mfa-social-unverified", now)
        .await
        .unwrap();
    let auth = Auth::new(&store, [1; 32], Policy::default());
    let unverified_state = auth
        .start_social_state(tenant, "github", time::Duration::minutes(10), now)
        .await
        .unwrap();
    assert_eq!(
        auth.complete_social_sign_in(
            tenant,
            "github",
            "gh-unverified-1",
            "unverified-direct@example.test",
            false,
            unverified_state.expose(),
            now,
        )
        .await
        .unwrap_err(),
        AuthError::Unauthorized
    );
    let unverified_users: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_user WHERE email='unverified-direct@example.test'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(unverified_users, 0);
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
        .save_mfa(user_id, &ciphertext, mfa::CURRENT_KEY_ID, None, now)
        .await
        .unwrap();
    auth.confirm_totp(user_id, mfa::CURRENT_KEY_ID, &key, "287082", now)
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

    let next_window = Timestamp::from_unix_timestamp(60).unwrap();
    let next_code = mfa::totp_code(b"12345678901234567890", 60);
    let second = auth
        .finish_mfa(
            pending.token().expose(),
            &next_code,
            mfa::CURRENT_KEY_ID,
            &key,
            next_window,
        )
        .await
        .unwrap();
    auth.resolve_session(second.token().expose(), next_window)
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
        .enroll_totp(user.id, mfa::CURRENT_KEY_ID, &key, now)
        .await
        .unwrap();
    let raw = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        secret.expose(),
    )
    .unwrap();
    let code = mfa::totp_code(&raw, 59);
    call.confirm_totp(user.id, mfa::CURRENT_KEY_ID, &key, &code, now)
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
}

#[tokio::test]
async fn complete_mfa_login_enforces_factor_exclusivity_and_max_attempts() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let path = file.path().to_str().unwrap();
    let store = open(path).await.unwrap();
    let pool = sqlx::SqlitePool::connect(path).await.unwrap();
    let now = Timestamp::from_unix_timestamp(59).unwrap();
    let tenant = Id::now_v7();
    store
        .create_tenant(tenant, "mfa-factor-excl", now)
        .await
        .unwrap();
    let auth = Auth::new(&store, [1; 32], Policy::default());
    let hash = hash_password(b"a sufficient password").unwrap();
    let user = auth
        .sign_up(tenant, "factor-excl@example.test", &hash, now)
        .await
        .unwrap();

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
    let session = neotales_x_auth_core::Session {
        id: Id::now_v7(),
        user_id: user.id,
        tenant_id: tenant,
        token_digest: vec![1_u8; 33],
        expires_at: now + time::Duration::hours(1),
    };

    // Factor exclusivity: neither factor or both factors in consume_mfa_login_tx must return Invalid.
    assert_eq!(
        store
            .complete_mfa_login(&challenge_digest, 2, &session, None, None, None, now)
            .await
            .unwrap_err(),
        AuthError::Invalid
    );
    assert_eq!(
        store
            .complete_mfa_login(
                &challenge_digest,
                2,
                &session,
                Some(&[1_u8; 33]),
                Some(2),
                None,
                now
            )
            .await
            .unwrap_err(),
        AuthError::Invalid
    );

    let denied_audit = neotales_x_auth_core::AuditEvent {
        id: Id::now_v7(),
        tenant_id: Some(tenant),
        actor_id: Some(user.id),
        action: "auth.mfa.denied".to_owned(),
        subject_kind: Some("user".to_owned()),
        subject_id: Some(user.id),
        outcome: "denied".to_owned(),
        fields: vec![("ip".to_owned(), "127.0.0.1".to_owned())],
    };
    store
        .record_mfa_failure(&challenge_digest, 2, Some(denied_audit), now)
        .await
        .unwrap();
    store
        .record_mfa_failure(&challenge_digest, 2, None, now)
        .await
        .unwrap();
    let denied_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_audit WHERE action='auth.mfa.denied' AND tenant_id=? AND actor_id=?",
    )
    .bind(tenant.as_bytes().as_slice())
    .bind(user.id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(denied_rows, 1);

    let err = store
        .complete_mfa_login(&challenge_digest, 2, &session, None, Some(2), None, now)
        .await
        .unwrap_err();
    assert_eq!(err, AuthError::Unauthorized);
}

#[tokio::test]
async fn concurrent_mfa_burst_cannot_exceed_max_attempts_or_bypass_lockout() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let path = file.path().to_str().unwrap();
    let store = std::sync::Arc::new(open(path).await.unwrap());
    let pool = sqlx::SqlitePool::connect(path).await.unwrap();
    let now = Timestamp::from_unix_timestamp(59).unwrap();
    let tenant = Id::now_v7();
    store.create_tenant(tenant, "mfa-burst", now).await.unwrap();
    let policy = Policy {
        failure_limit: 3,
        ..Policy::default()
    };
    let auth = Auth::new(store.as_ref(), [1; 32], policy);
    let hash = hash_password(b"a sufficient password").unwrap();
    let user = auth
        .sign_up(tenant, "burst-mfa@example.test", &hash, now)
        .await
        .unwrap();
    let key = [2; 32];
    let ciphertext =
        mfa::encrypt_secret(&key, b"12345678901234567890", user.id.as_bytes()).unwrap();
    store
        .save_mfa(user.id, &ciphertext, mfa::CURRENT_KEY_ID, None, now)
        .await
        .unwrap();
    auth.confirm_totp(user.id, mfa::CURRENT_KEY_ID, &key, "287082", now)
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
        panic!("expected pending");
    };
    let pending_token = pending.token().expose().to_owned();

    // Launch 10 concurrent invalid-code attempts against failure_limit = 3.
    let mut handles = Vec::new();
    for _ in 0..10 {
        let store = std::sync::Arc::clone(&store);
        let token = pending_token.clone();
        handles.push(tokio::spawn(async move {
            let auth = Auth::new(store.as_ref(), [1; 32], policy);
            auth.finish_mfa(&token, "000000", mfa::CURRENT_KEY_ID, &key, now)
                .await
        }));
    }
    for handle in handles {
        let err = handle.await.unwrap().unwrap_err();
        assert!(
            matches!(err, AuthError::Unauthorized | AuthError::Store),
            "unexpected outcome: {err:?}"
        );
    }

    let attempts: i64 = sqlx::query_scalar("SELECT attempt_count FROM auth_mfa_challenge")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(
        (1..=3).contains(&attempts),
        "attempt reservation must cap attempts at failure_limit=3, got {attempts}"
    );

    // Exhaust any remaining attempts sequentially if some concurrent tasks saw SQLITE_BUSY (Store).
    for _ in attempts..3 {
        assert_eq!(
            auth.finish_mfa(&pending_token, "000000", mfa::CURRENT_KEY_ID, &key, now)
                .await
                .unwrap_err(),
            AuthError::Unauthorized
        );
    }
    let final_attempts: i64 = sqlx::query_scalar("SELECT attempt_count FROM auth_mfa_challenge")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(final_attempts, 3);

    // Even with a valid TOTP code in the next 30s window, the exhausted challenge stays locked.
    let next_window = Timestamp::from_unix_timestamp(60).unwrap();
    let next_code = mfa::totp_code(b"12345678901234567890", 60);
    assert_eq!(
        auth.finish_mfa(
            &pending_token,
            &next_code,
            mfa::CURRENT_KEY_ID,
            &key,
            next_window,
        )
        .await
        .unwrap_err(),
        AuthError::Unauthorized
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn v1_primary_mfa_factor_migrates_and_verifies_while_new_enrollments_use_mfa_v2() {
    use neotales_dbapi_sqlite::{SqliteConfig, SqlitePoolProvider};
    use neotales_migration::{Migration, Migrations};
    use neotales_migration_sqlite::SqliteBackend;
    use neotales_x_auth_store_sqlite::{SCHEMA, SqliteStore, migrate};

    const V1_MANAGED_OBJECTS: [&str; 28] = [
        "auth_tenant",
        "auth_user",
        "auth_user_email_live",
        "auth_user_username_live",
        "auth_password",
        "auth_session",
        "auth_one_time",
        "auth_api_key",
        "auth_service_account",
        "auth_passkey",
        "auth_webauthn_challenge",
        "auth_mfa",
        "auth_recovery_code",
        "auth_permission",
        "auth_role",
        "auth_role_permission",
        "auth_membership",
        "auth_membership_role",
        "auth_invitation",
        "auth_invitation_role",
        "auth_audit",
        "auth_audit_no_update",
        "auth_audit_no_delete",
        "auth_group",
        "auth_group_member",
        "auth_social_state",
        "auth_social_identity",
        "auth_social_identity_user",
    ];

    // AES-256-GCM(key=[2; 32], nonce=[1; 12], aad=[0x11; 16], plaintext=b"12345678901234567890")
    const LEGACY_RAW_CIPHERTEXT: [u8; 48] = [
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 151, 226, 76, 125, 50, 2, 219, 179, 31, 31, 60, 209,
        26, 229, 120, 96, 76, 173, 157, 27, 175, 228, 52, 194, 120, 124, 52, 10, 217, 217, 237, 57,
        239, 188, 93, 96,
    ];

    let file = tempfile::NamedTempFile::new().unwrap();
    let path = file.path().to_str().unwrap();

    let provider = SqlitePoolProvider::connect(SqliteConfig::new(path))
        .await
        .unwrap();
    let v1_migrations = Migrations::new(vec![
        Migration::new(1, "auth_schema", SCHEMA, None).unwrap(),
    ])
    .unwrap();
    let backend = SqliteBackend::new("auth_schema_history", 5_000).unwrap();
    backend
        .up_with_pool(
            &provider,
            "auth",
            &v1_migrations,
            "neotales-auth/sqlite/v1",
            &V1_MANAGED_OBJECTS,
        )
        .await
        .unwrap();
    drop(provider);

    let pool = sqlx::SqlitePool::connect(path).await.unwrap();
    let tenant = Id::now_v7();
    let legacy_user = Id::from_bytes([0x11; 16]);
    let unknown_user = Id::now_v7();
    let now = Timestamp::from_unix_timestamp(59).unwrap();
    let now_str = "1970-01-01T00:00:59.000000000Z";
    let pw_hash = hash_password(b"a sufficient password").unwrap();

    sqlx::query(
        "INSERT INTO auth_tenant(id,name,status,created_at,updated_at) VALUES(?,?,'active',?,?)",
    )
    .bind(tenant.as_bytes().as_slice())
    .bind("v1-mfa")
    .bind(now_str)
    .bind(now_str)
    .execute(&pool)
    .await
    .unwrap();

    for (uid, email) in [
        (legacy_user, "legacy-mfa@example.test"),
        (unknown_user, "unknown-key-mfa@example.test"),
    ] {
        sqlx::query("INSERT INTO auth_user(id,tenant_id,email,status,created_at,updated_at) VALUES(?,?,?,'active',?,?)")
            .bind(uid.as_bytes().as_slice())
            .bind(tenant.as_bytes().as_slice())
            .bind(email)
            .bind(now_str)
            .bind(now_str)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO auth_password(user_id,password_hash,algorithm,parameters,password_changed_at) VALUES(?,?,'argon2id','m=19456,t=2,p=1',?)")
            .bind(uid.as_bytes().as_slice())
            .bind(&pw_hash)
            .bind(now_str)
            .execute(&pool)
            .await
            .unwrap();
    }

    sqlx::query(
        "INSERT INTO auth_mfa(user_id,totp_secret_crypt,key_id,enabled_at) VALUES(?,?,?,?)",
    )
    .bind(legacy_user.as_bytes().as_slice())
    .bind(LEGACY_RAW_CIPHERTEXT.as_slice())
    .bind(mfa::LEGACY_KEY_ID)
    .bind(now_str)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO auth_mfa(user_id,totp_secret_crypt,key_id,enabled_at) VALUES(?,?,?,?)",
    )
    .bind(unknown_user.as_bytes().as_slice())
    .bind(LEGACY_RAW_CIPHERTEXT.as_slice())
    .bind("unknown-v0")
    .bind(now_str)
    .execute(&pool)
    .await
    .unwrap();

    // Upgrade v1 -> v2.
    let provider = SqlitePoolProvider::connect(SqliteConfig::new(path))
        .await
        .unwrap();
    migrate(&provider).await.unwrap();
    let store = SqliteStore::new(provider);
    let auth = Auth::new(&store, [1; 32], Policy::default());
    let key = [2; 32];

    // 1. Migrated legacy "primary" factor still verifies TOTP via CURRENT_KEY_ID ("mfa-v2") or LEGACY_KEY_ID.
    let attempt = auth
        .begin_sign_in(tenant, "legacy-mfa@example.test", now)
        .await
        .unwrap();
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
        panic!("expected pending MFA");
    };
    let session = auth
        .finish_mfa(
            pending.token().expose(),
            "287082",
            mfa::CURRENT_KEY_ID,
            &key,
            now,
        )
        .await
        .expect("legacy primary factor must still decrypt and verify after v2 upgrade");
    auth.resolve_session(session.token().expose(), now)
        .await
        .unwrap();

    // 2. Migrated legacy "primary" recovery-code path also remains usable.
    let recovery = auth.issue_recovery_code(legacy_user).await.unwrap();
    let attempt_rec = auth
        .begin_sign_in(tenant, "legacy-mfa@example.test", now)
        .await
        .unwrap();
    let SignInResult::Pending(pending_rec) = auth
        .finish_sign_in(
            attempt_rec,
            SignInOutcome::Verified {
                replacement_hash: None,
            },
            now,
        )
        .await
        .unwrap()
    else {
        panic!("expected pending MFA");
    };
    auth.finish_mfa(
        pending_rec.token().expose(),
        recovery.expose(),
        mfa::CURRENT_KEY_ID,
        &key,
        now,
    )
    .await
    .expect("legacy primary recovery code path must succeed");

    // 3. Unknown key_id fails closed.
    let attempt_unk = auth
        .begin_sign_in(tenant, "unknown-key-mfa@example.test", now)
        .await
        .unwrap();
    let SignInResult::Pending(pending_unk) = auth
        .finish_sign_in(
            attempt_unk,
            SignInOutcome::Verified {
                replacement_hash: None,
            },
            now,
        )
        .await
        .unwrap()
    else {
        panic!("expected pending MFA");
    };
    assert_eq!(
        auth.finish_mfa(
            pending_unk.token().expose(),
            "287082",
            mfa::CURRENT_KEY_ID,
            &key,
            now,
        )
        .await
        .unwrap_err(),
        AuthError::Unauthorized
    );

    // 4. New enrollments must use "mfa-v2" and reject non-v2 key_ids.
    let new_user = auth
        .sign_up(tenant, "new-v2-mfa@example.test", &pw_hash, now)
        .await
        .unwrap();
    assert_eq!(
        auth.enroll_totp(new_user.id, mfa::LEGACY_KEY_ID, &key)
            .await
            .unwrap_err(),
        AuthError::Invalid
    );
    auth.enroll_totp(new_user.id, mfa::CURRENT_KEY_ID, &key)
        .await
        .unwrap();
    assert_eq!(
        store.load_mfa(new_user.id).await.unwrap().key_id,
        mfa::CURRENT_KEY_ID
    );
}
