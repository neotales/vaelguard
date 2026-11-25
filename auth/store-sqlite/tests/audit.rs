//! The audit switch and invitation acceptance against a real SQLite file.
#![cfg(feature = "sqlx-compat")]

use neotales_x_auth::{Auth, IssuedSession, Policy, SignInOutcome, hash_password, verify_password};
use neotales_x_auth_core::{AuthError, AuthStore, Id, MembershipStatus, Purpose, Timestamp};
use neotales_x_auth_store_sqlite::{SqliteStore, open};
use sqlx::{Row, SqlitePool};
use time::Duration;

const PASSWORD: &[u8] = b"correct horse battery staple";

/// Hash where the application does: before the async workflow, not inside it.
fn hashed(password: &[u8]) -> String {
    hash_password(password).expect("hash")
}

/// Sign in through the split workflow: load, verify here, then finish.
async fn sign_in<S: AuthStore>(
    auth: &Auth<'_, S>,
    tenant: Id,
    email: &str,
    password: &[u8],
    now: Timestamp,
) -> Result<IssuedSession, AuthError> {
    let attempt = auth.begin_sign_in(tenant, email, now).await?;
    let verified = verify_password(password, attempt.password_hash()).unwrap_or(false);
    let replacement_hash = if verified && attempt.needs_rehash() {
        Some(hash_password(password)?)
    } else {
        None
    };
    let outcome = if verified {
        SignInOutcome::Verified {
            replacement_hash: replacement_hash.as_deref(),
        }
    } else {
        SignInOutcome::Failed
    };
    let result = auth.finish_sign_in(attempt, outcome, now).await?;
    #[cfg(feature = "mfa")]
    let result = match result {
        neotales_x_auth::SignInResult::Session(session) => session,
        neotales_x_auth::SignInResult::Pending(_) => panic!("unexpected MFA challenge"),
    };
    Ok(result)
}

struct Database {
    file: tempfile::NamedTempFile,
    pool: SqlitePool,
    store: SqliteStore,
}

async fn database() -> Database {
    let file = tempfile::NamedTempFile::new().expect("temporary database");
    let path = file.path().to_str().expect("UTF-8 path");
    let store = open(path).await.expect("schema");
    let pool = SqlitePool::connect(path).await.expect("inspection pool");
    Database { file, pool, store }
}

async fn tenant(store: &SqliteStore, now: Timestamp) -> Id {
    let id = Id::now_v7();
    store.create_tenant(id, "audit", now).await.expect("tenant");
    id
}

/// `(action, outcome, actor, ip, user_agent)` for every audit row, oldest first.
async fn events(
    pool: &SqlitePool,
) -> Vec<(
    String,
    String,
    Option<Vec<u8>>,
    Option<String>,
    Option<String>,
)> {
    sqlx::query("SELECT action,outcome,actor_id,ip,user_agent FROM auth_audit ORDER BY created_at")
        .fetch_all(pool)
        .await
        .expect("audit rows")
        .into_iter()
        .map(|row| {
            (
                row.try_get("action").expect("action"),
                row.try_get("outcome").expect("outcome"),
                row.try_get::<Option<Vec<u8>>, _>("actor_id")
                    .expect("actor"),
                row.try_get("ip").expect("ip"),
                row.try_get("user_agent").expect("user agent"),
            )
        })
        .collect()
}

#[tokio::test]
async fn audit_off_writes_nothing() {
    let database = database().await;
    let now = Timestamp::from_unix_timestamp(1_800_000_000).expect("instant");
    let tenant = tenant(&database.store, now).await;
    let auth = Auth::new(&database.store, [21; 32], Policy::default());
    let user = auth
        .sign_up(tenant, "quiet@example.test", &hashed(PASSWORD), now)
        .await
        .expect("register");
    sign_in(&auth, tenant, &user.email, PASSWORD, now)
        .await
        .expect("sign in");
    assert!(matches!(
        sign_in(&auth, tenant, &user.email, b"wrong", now).await,
        Err(AuthError::Unauthorized)
    ));
    assert!(matches!(
        sign_in(&auth, tenant, "missing@example.test", PASSWORD, now).await,
        Err(AuthError::Unauthorized)
    ));
    let proof = auth
        .issue_proof(tenant, &user.email, Purpose::EmailOtp, now)
        .await
        .expect("email sign-in proof");
    let _ = auth
        .sign_in_with_email_proof(proof.expose(), now)
        .await
        .expect("email sign-in");
    assert!(matches!(
        auth.sign_in_with_email_proof(proof.expose(), now).await,
        Err(AuthError::Unauthorized)
    ));
    assert!(
        events(&database.pool).await.is_empty(),
        "audit is off unless the caller turns it on"
    );
    drop(database.store);
    database.pool.close().await;
    drop(database.file);
}

#[tokio::test]
async fn audit_on_records_issued_and_denied() {
    let database = database().await;
    let now = Timestamp::from_unix_timestamp(1_800_000_000).expect("instant");
    let tenant = tenant(&database.store, now).await;
    let auth = Auth::new(&database.store, [22; 32], Policy::default()).auditing(true);
    let user = auth
        .sign_up(tenant, "loud@example.test", &hashed(PASSWORD), now)
        .await
        .expect("register");
    let issued = sign_in(
        &auth,
        tenant,
        &user.email,
        PASSWORD,
        now + Duration::seconds(1),
    )
    .await
    .expect("sign in");
    assert!(matches!(
        sign_in(
            &auth,
            tenant,
            &user.email,
            b"wrong",
            now + Duration::seconds(2)
        )
        .await,
        Err(AuthError::Unauthorized)
    ));
    assert!(matches!(
        sign_in(
            &auth,
            tenant,
            "missing@example.test",
            PASSWORD,
            now + Duration::seconds(3)
        )
        .await,
        Err(AuthError::Unauthorized)
    ));
    auth.call()
        .ip("203.0.113.7")
        .user_agent("sqlite-test/1")
        .sign_out(issued.token().expose(), now + Duration::seconds(4))
        .await
        .expect("sign out");

    let rows = events(&database.pool).await;
    let summary: Vec<(&str, &str)> = rows
        .iter()
        .map(|(action, outcome, ..)| (action.as_str(), outcome.as_str()))
        .collect();
    assert_eq!(
        summary,
        vec![
            ("auth.user.created", "ok"),
            ("auth.session.issued", "ok"),
            ("auth.session.denied", "denied"),
            ("auth.session.denied", "denied"),
            ("auth.session.revoked", "ok"),
        ]
    );
    assert_eq!(rows[1].2.as_deref(), Some(user.id.as_bytes().as_slice()));
    assert_eq!(
        rows[2].2.as_deref(),
        Some(user.id.as_bytes().as_slice()),
        "a wrong password names the account"
    );
    assert_eq!(rows[3].2, None, "an unknown account has no actor");
    assert_eq!(rows[1].3, None, "no carrier means a null ip");
    assert_eq!(rows[1].4, None);
    assert_eq!(rows[4].3.as_deref(), Some("203.0.113.7"));
    assert_eq!(rows[4].4.as_deref(), Some("sqlite-test/1"));
    drop(database.store);
    database.pool.close().await;
    drop(database.file);
}

#[tokio::test]
async fn invitation_accepts_once_and_the_seed_is_roles_only() {
    let database = database().await;
    let now = Timestamp::from_unix_timestamp(1_800_000_000).expect("instant");
    let tenant = tenant(&database.store, now).await;
    let auth = Auth::new(&database.store, [23; 32], Policy::default());
    let invitee = auth
        .sign_up(tenant, "invitee@example.test", &hashed(PASSWORD), now)
        .await
        .expect("register");
    let token = auth
        .issue_invitation(
            tenant,
            " Invitee@Example.Test ",
            now + Duration::hours(1),
            vec![],
            now,
        )
        .await
        .expect("invitation");

    let stored: Vec<u8> = sqlx::query_scalar("SELECT token_digest FROM auth_invitation")
        .fetch_one(&database.pool)
        .await
        .expect("stored digest");
    assert_ne!(
        stored,
        token.expose().as_bytes(),
        "the raw token is never stored"
    );
    let email: String = sqlx::query_scalar("SELECT email FROM auth_invitation")
        .fetch_one(&database.pool)
        .await
        .expect("stored email");
    assert_eq!(email, "invitee@example.test");

    let membership = auth
        .accept_invitation(token.expose(), now)
        .await
        .expect("first acceptance");
    assert_eq!(membership.user_id, invitee.id);
    assert_eq!(membership.status, MembershipStatus::Active);
    assert_eq!(
        auth.accept_invitation(token.expose(), now).await,
        Err(AuthError::Unauthorized),
        "an invitation is spent once"
    );

    let seeded: Vec<String> = sqlx::query_scalar("SELECT name FROM auth_role ORDER BY name")
        .fetch_all(&database.pool)
        .await
        .expect("role catalogue");
    assert_eq!(
        seeded,
        ["admin", "member", "owner"],
        "the tenant was created with the three role names"
    );
    let permissions: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_permission")
        .fetch_one(&database.pool)
        .await
        .expect("permission catalogue");
    assert_eq!(permissions, 0, "the library inserts no permission name");
    assert!(
        events(&database.pool).await.is_empty(),
        "audit stays off by default"
    );
    drop(database.store);
    database.pool.close().await;
    drop(database.file);
}

#[tokio::test]
async fn audited_rbac_and_api_key_mutations_record_subject_kind_and_id() {
    let database = database().await;
    let now = Timestamp::from_unix_timestamp(1_800_000_000).expect("instant");
    let tenant = tenant(&database.store, now).await;
    let auth = Auth::new(&database.store, [24; 32], Policy::default()).auditing(true);
    let user = auth
        .sign_up(tenant, "subject-audit@example.test", &hashed(PASSWORD), now)
        .await
        .expect("register");
    let membership = auth
        .create_membership(tenant, user.id, MembershipStatus::Active, now)
        .await
        .expect("membership");
    let role = auth.create_role(tenant, "auditor").await.expect("role");
    let perm = auth
        .create_permission(tenant, "audit.read")
        .await
        .expect("permission");
    auth.assign_role_permission(tenant, role, perm, now)
        .await
        .expect("role perm");
    let group = auth
        .create_group(tenant, "auditors", now)
        .await
        .expect("group");
    auth.assign_group_role(tenant, group, role, now)
        .await
        .expect("group role");
    auth.add_group_member(tenant, group, membership.id)
        .await
        .expect("group member");
    let keys = neotales_x_auth::ApiKeys::new(&database.store, [24; 32], None)
        .expect("keys")
        .auditing(true);
    let key_secret = keys
        .issue_named(&user, "audited-key", vec![], now + Duration::hours(1), now)
        .await
        .expect("issue key");
    let key = keys.lookup(key_secret.expose(), now).await.expect("lookup");
    let session = sign_in(&auth, tenant, &user.email, PASSWORD, now)
        .await
        .expect("sign in");
    let session_record = auth
        .resolve_session(session.token().expose(), now)
        .await
        .expect("session");
    keys.revoke(&session_record, key.id, now)
        .await
        .expect("revoke key");

    let rows: Vec<(String, Option<String>, Option<Vec<u8>>)> =
        sqlx::query("SELECT action, subject_kind, subject_id FROM auth_audit ORDER BY rowid ASC")
            .fetch_all(&database.pool)
            .await
            .expect("audit rows")
            .into_iter()
            .map(|row| {
                (
                    row.try_get("action").expect("action"),
                    row.try_get("subject_kind").expect("subject_kind"),
                    row.try_get("subject_id").expect("subject_id"),
                )
            })
            .collect();

    assert!(rows.iter().any(|(a, k, id)| {
        a == "auth.role.created"
            && k.as_deref() == Some("role")
            && id.as_deref() == Some(role.as_bytes().as_slice())
    }));
    assert!(rows.iter().any(|(a, k, id)| {
        a == "auth.permission.created"
            && k.as_deref() == Some("permission")
            && id.as_deref() == Some(perm.as_bytes().as_slice())
    }));
    assert!(rows.iter().any(|(a, k, id)| {
        a == "auth.group.created"
            && k.as_deref() == Some("group")
            && id.as_deref() == Some(group.as_bytes().as_slice())
    }));
    assert!(rows.iter().any(|(a, k, id)| {
        a == "auth.api_key.created"
            && k.as_deref() == Some("api_key")
            && id.as_deref() == Some(key.id.as_bytes().as_slice())
    }));
    assert!(rows.iter().any(|(a, k, id)| {
        a == "auth.api_key.revoked"
            && k.as_deref() == Some("api_key")
            && id.as_deref() == Some(key.id.as_bytes().as_slice())
    }));

    drop(database.store);
    database.pool.close().await;
    drop(database.file);
}

#[tokio::test]
async fn one_time_and_invitation_acceptance_audit_records_tenant_and_subject() {
    type AuditSubjectRow = (String, Option<Vec<u8>>, Option<String>, Option<Vec<u8>>);
    let database = database().await;
    let now = Timestamp::from_unix_timestamp(1_800_000_000).expect("instant");
    let tenant = tenant(&database.store, now).await;
    let auth = Auth::new(&database.store, [25; 32], Policy::default()).auditing(true);
    let user = auth
        .sign_up(
            tenant,
            "one-time-audit@example.test",
            &hashed(PASSWORD),
            now,
        )
        .await
        .expect("register");

    let verify_token = auth
        .issue_proof(
            tenant,
            &user.email,
            neotales_x_auth_core::Purpose::VerifyEmail,
            now,
        )
        .await
        .expect("verify proof");
    auth.verify_email(verify_token.expose(), now)
        .await
        .expect("verify email");

    let reset_token = auth
        .issue_proof(
            tenant,
            &user.email,
            neotales_x_auth_core::Purpose::ResetPassword,
            now,
        )
        .await
        .expect("reset proof");
    auth.reset_password(
        reset_token.expose(),
        &hashed(b"new-long-password-1234"),
        now,
    )
    .await
    .expect("reset password");

    let invite_token = auth
        .issue_invitation(tenant, &user.email, now + Duration::hours(1), vec![], now)
        .await
        .expect("issue invitation");
    let membership = auth
        .accept_invitation(invite_token.expose(), now)
        .await
        .expect("accept invitation");

    let rows: Vec<AuditSubjectRow> = sqlx::query(
        "SELECT action, tenant_id, subject_kind, subject_id FROM auth_audit ORDER BY rowid ASC",
    )
    .fetch_all(&database.pool)
    .await
    .expect("audit rows")
    .into_iter()
    .map(|row| {
        (
            row.try_get("action").expect("action"),
            row.try_get("tenant_id").expect("tenant_id"),
            row.try_get("subject_kind").expect("subject_kind"),
            row.try_get("subject_id").expect("subject_id"),
        )
    })
    .collect();

    for action in ["auth.email.verified", "auth.password.reset"] {
        assert!(
            rows.iter().any(|(a, tid, kind, sid)| {
                a == action
                    && tid.as_deref() == Some(tenant.as_bytes().as_slice())
                    && kind.as_deref() == Some("user")
                    && sid.as_deref() == Some(user.id.as_bytes().as_slice())
            }),
            "missing tenant/subject audit metadata for {action}"
        );
    }
    assert!(
        rows.iter().any(|(a, tid, kind, sid)| {
            a == "auth.invitation.accepted"
                && tid.as_deref() == Some(tenant.as_bytes().as_slice())
                && kind.as_deref() == Some("membership")
                && sid.as_deref() == Some(membership.id.as_bytes().as_slice())
        }),
        "missing membership subject metadata on auth.invitation.accepted"
    );

    drop(database.store);
    database.pool.close().await;
    drop(database.file);
}

#[cfg(feature = "mfa")]
#[tokio::test]
async fn issue_recovery_code_is_audited_atomically_with_request_metadata() {
    let database = database().await;
    let now = Timestamp::from_unix_timestamp(1_800_000_000).expect("instant");
    let tenant = tenant(&database.store, now).await;
    let auth = Auth::new(&database.store, [26; 32], Policy::default()).auditing(true);
    let user = auth
        .sign_up(
            tenant,
            "recovery-audit@example.test",
            &hashed(PASSWORD),
            now,
        )
        .await
        .expect("register");
    let mfa_key = [7_u8; 32];
    let totp_secret = b"12345678901234567890";
    let ciphertext =
        neotales_x_auth::mfa::encrypt_secret(&mfa_key, totp_secret, user.id.as_bytes())
            .expect("encrypt totp");
    database
        .store
        .save_mfa(
            user.id,
            &ciphertext,
            neotales_x_auth::mfa::CURRENT_KEY_ID,
            None,
            now,
        )
        .await
        .expect("save mfa");
    let totp = neotales_x_auth::mfa::totp_code(
        totp_secret,
        u64::try_from(now.unix_timestamp()).expect("unix"),
    );
    auth.confirm_totp(
        user.id,
        neotales_x_auth::mfa::CURRENT_KEY_ID,
        &mfa_key,
        &totp,
        now,
    )
    .await
    .expect("confirm");

    let _code = auth
        .call()
        .ip("198.51.100.77")
        .user_agent("audit-cli/2")
        .issue_recovery_code(user.id)
        .await
        .expect("issue recovery code");

    let row = sqlx::query(
        "SELECT tenant_id, actor_id, subject_kind, subject_id, outcome, ip, user_agent FROM auth_audit WHERE action = 'auth.mfa.recovery_issued'",
    )
    .fetch_one(&database.pool)
    .await
    .expect("recovery audit row");
    assert_eq!(
        row.try_get::<Option<Vec<u8>>, _>("tenant_id")
            .expect("tenant_id")
            .as_deref(),
        Some(tenant.as_bytes().as_slice())
    );
    assert_eq!(
        row.try_get::<Option<Vec<u8>>, _>("actor_id")
            .expect("actor_id")
            .as_deref(),
        Some(user.id.as_bytes().as_slice())
    );
    assert_eq!(
        row.try_get::<Option<String>, _>("subject_kind")
            .expect("subject_kind")
            .as_deref(),
        Some("user")
    );
    assert_eq!(
        row.try_get::<Option<Vec<u8>>, _>("subject_id")
            .expect("subject_id")
            .as_deref(),
        Some(user.id.as_bytes().as_slice())
    );
    assert_eq!(row.try_get::<String, _>("outcome").expect("outcome"), "ok");
    assert_eq!(
        row.try_get::<Option<String>, _>("ip")
            .expect("ip")
            .as_deref(),
        Some("198.51.100.77")
    );
    assert_eq!(
        row.try_get::<Option<String>, _>("user_agent")
            .expect("user_agent")
            .as_deref(),
        Some("audit-cli/2")
    );

    drop(database.store);
    database.pool.close().await;
    drop(database.file);
}

#[tokio::test]
async fn verify_otp_audits_ok_and_denied_atomically_with_call_metadata() {
    let database = database().await;
    let now = Timestamp::from_unix_timestamp(1_800_000_000).expect("instant");
    let tenant = tenant(&database.store, now).await;
    let auth = Auth::new(&database.store, [25; 32], Policy::default()).auditing(true);
    let user = auth
        .sign_up(tenant, "otp-audit@example.test", &hashed(PASSWORD), now)
        .await
        .expect("register");
    let otp = auth
        .issue_proof(tenant, &user.email, Purpose::EmailOtp, now)
        .await
        .expect("otp");

    let verified = auth
        .call()
        .ip("198.51.100.88")
        .user_agent("otp-verifier/1")
        .verify_otp(otp.expose(), now)
        .await
        .expect("verify otp");
    assert_eq!(verified, user.id);

    assert_eq!(
        auth.call()
            .ip("198.51.100.88")
            .user_agent("otp-verifier/1")
            .verify_otp(otp.expose(), now)
            .await,
        Err(AuthError::Unauthorized)
    );

    let rows = sqlx::query(
        "SELECT tenant_id, actor_id, subject_kind, subject_id, outcome, ip, user_agent FROM auth_audit WHERE action = 'auth.otp.verified' ORDER BY created_at",
    )
    .fetch_all(&database.pool)
    .await
    .expect("otp audit rows");
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows[0]
            .try_get::<Option<Vec<u8>>, _>("tenant_id")
            .expect("tenant_id")
            .as_deref(),
        Some(tenant.as_bytes().as_slice())
    );
    assert_eq!(
        rows[0]
            .try_get::<Option<Vec<u8>>, _>("actor_id")
            .expect("actor_id")
            .as_deref(),
        Some(user.id.as_bytes().as_slice())
    );
    assert_eq!(
        rows[0]
            .try_get::<Option<String>, _>("subject_kind")
            .expect("subject_kind")
            .as_deref(),
        Some("user")
    );
    assert_eq!(
        rows[0]
            .try_get::<Option<Vec<u8>>, _>("subject_id")
            .expect("subject_id")
            .as_deref(),
        Some(user.id.as_bytes().as_slice())
    );
    assert_eq!(
        rows[0].try_get::<String, _>("outcome").expect("outcome"),
        "ok"
    );
    assert_eq!(
        rows[0]
            .try_get::<Option<String>, _>("ip")
            .expect("ip")
            .as_deref(),
        Some("198.51.100.88")
    );
    assert_eq!(
        rows[0]
            .try_get::<Option<String>, _>("user_agent")
            .expect("user_agent")
            .as_deref(),
        Some("otp-verifier/1")
    );
    assert_eq!(
        rows[1].try_get::<String, _>("outcome").expect("outcome"),
        "denied"
    );
    assert_eq!(
        rows[1]
            .try_get::<Option<String>, _>("ip")
            .expect("ip")
            .as_deref(),
        Some("198.51.100.88")
    );

    drop(database.store);
    database.pool.close().await;
    drop(database.file);
}
