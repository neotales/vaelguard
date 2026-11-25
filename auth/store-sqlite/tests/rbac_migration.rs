//! Migration v1->v2 upgrade, fresh schema RBAC FKs, bootstrap singleton, and M3 SQLite hygiene.
#![cfg(feature = "sqlx-compat")]

use neotales_dbapi::{Pool, QueryOptions, Value};
use neotales_dbapi_sqlite::{SqliteConfig, SqlitePoolProvider};
use neotales_migration::{Migration, Migrations};
use neotales_migration_sqlite::SqliteBackend;
use neotales_x_auth_core::{AuthStore, Id, Timestamp};
use neotales_x_auth_store_sqlite::{OpenError, SCHEMA, SqliteStore, migrate, open};
use sqlx::{Row, SqlitePool};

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

#[cfg(unix)]
#[tokio::test]
async fn open_enforces_unix_permissions_refuses_symlinks_and_enables_pragmas() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let existing_mode = std::fs::metadata(dir.path())
        .expect("dir metadata")
        .permissions()
        .mode()
        & 0o777;

    let nested_dir = dir.path().join("vault-data").join("sqlite");
    let db_path = nested_dir.join("auth.sqlite");
    let store = open(&db_path).await.expect("open fresh db");

    // Pre-existing tempdir permissions stay untouched; newly created parents are 0700.
    assert_eq!(
        std::fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777,
        existing_mode
    );
    assert_eq!(
        std::fs::metadata(dir.path().join("vault-data"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Executing a store transaction enables PRAGMA foreign_keys = 1 and PRAGMA secure_delete = 1.
    let tenant = Id::now_v7();
    let now = Timestamp::from_unix_timestamp(1_800_000_000).expect("instant");
    store.create_tenant(tenant, "pragmas", now).await.unwrap();
    let mut session = store.provider().acquire_async().await.unwrap();
    assert_eq!(
        session
            .fetch_scalar_async("PRAGMA foreign_keys", QueryOptions::new())
            .await
            .unwrap(),
        Value::I64(1)
    );
    assert_eq!(
        session
            .fetch_scalar_async("PRAGMA secure_delete = ON", QueryOptions::new())
            .await
            .unwrap(),
        Value::I64(1)
    );
    assert_eq!(
        session
            .fetch_scalar_async("PRAGMA secure_delete", QueryOptions::new())
            .await
            .unwrap(),
        Value::I64(1)
    );
    drop(session);
    drop(store);

    // Symlink database path is refused before connecting.
    let link_path = dir.path().join("symlink.sqlite");
    std::os::unix::fs::symlink(&db_path, &link_path).expect("symlink");
    let err = open(&link_path).await.expect_err("symlink must be refused");
    assert!(matches!(err, OpenError::Database(_)));

    // Disk-backed file: SQLite URIs are rejected so 0700/0600 + symlink checks cannot be bypassed.
    let uri_path = format!("file:{}?mode=rwc", dir.path().join("uri.sqlite").display());
    let uri_err = open(&uri_path)
        .await
        .expect_err("file: URI must be refused");
    assert!(matches!(uri_err, OpenError::Database(_)));
    let upper_uri_err = open("FILE:/tmp/bypass.sqlite")
        .await
        .expect_err("uppercase FILE: URI must be refused");
    assert!(matches!(upper_uri_err, OpenError::Database(_)));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn upgrade_from_v1_preserves_rows_and_migrates_mfa_and_rbac_links() {
    let file = tempfile::NamedTempFile::new().expect("temp db");
    let path = file.path().to_str().expect("utf8 path");

    // 1. Initialize database at v1 only.
    let provider = SqlitePoolProvider::connect(SqliteConfig::new(path))
        .await
        .expect("connect");
    let v1_migrations = Migrations::new(vec![
        Migration::new(1, "auth_schema", SCHEMA, None).expect("v1 migration"),
    ])
    .expect("v1 collection");
    let backend = SqliteBackend::new("auth_schema_history", 5_000).expect("backend");
    backend
        .up_with_pool(
            &provider,
            "auth",
            &v1_migrations,
            "neotales-auth/sqlite/v1",
            &V1_MANAGED_OBJECTS,
        )
        .await
        .expect("apply v1");
    drop(provider);

    // 2. Seed v1 rows directly via sqlx.
    let pool = SqlitePool::connect(path).await.expect("sqlx pool");
    let tenant = Id::now_v7();
    let user_unconfirmed = Id::now_v7();
    let user_confirmed = Id::now_v7();
    let role = Id::now_v7();
    let perm = Id::now_v7();
    let membership = Id::now_v7();
    let group = Id::now_v7();
    let sa = Id::now_v7();
    let key_with_exp = Id::now_v7();
    let key_without_exp = Id::now_v7();
    let mfa_challenge_id = Id::now_v7();
    let now_str = "2026-11-24T00:00:00.000000000Z";
    let exp_str = "2027-11-24T00:00:00.000000000Z";

    sqlx::query("INSERT INTO auth_tenant(id,name,status,created_at,updated_at) VALUES(?,?,?,?,?)")
        .bind(tenant.as_bytes().as_slice())
        .bind("v1-tenant")
        .bind("active")
        .bind(now_str)
        .bind(now_str)
        .execute(&pool)
        .await
        .unwrap();

    for (uid, email) in [
        (user_unconfirmed, "u1@example.test"),
        (user_confirmed, "u2@example.test"),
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
    }

    sqlx::query("INSERT INTO auth_role(id,tenant_id,name) VALUES(?,?,?)")
        .bind(role.as_bytes().as_slice())
        .bind(tenant.as_bytes().as_slice())
        .bind("v1-role")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO auth_permission(id,tenant_id,name) VALUES(?,?,?)")
        .bind(perm.as_bytes().as_slice())
        .bind(tenant.as_bytes().as_slice())
        .bind("v1.perm")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO auth_role_permission(role_id,permission_id) VALUES(?,?)")
        .bind(role.as_bytes().as_slice())
        .bind(perm.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO auth_membership(id,tenant_id,user_id,status) VALUES(?,?,?,'active')")
        .bind(membership.as_bytes().as_slice())
        .bind(tenant.as_bytes().as_slice())
        .bind(user_confirmed.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO auth_membership_role(membership_id,role_id) VALUES(?,?)")
        .bind(membership.as_bytes().as_slice())
        .bind(role.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO auth_group(id,tenant_id,name,created_at) VALUES(?,?,?,?)")
        .bind(group.as_bytes().as_slice())
        .bind(tenant.as_bytes().as_slice())
        .bind("v1-group")
        .bind(now_str)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO auth_group_member(group_id,membership_id) VALUES(?,?)")
        .bind(group.as_bytes().as_slice())
        .bind(membership.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO auth_service_account(id,tenant_id,name,status,created_at,updated_at) VALUES(?,?,?,'active',?,?)")
        .bind(sa.as_bytes().as_slice())
        .bind(tenant.as_bytes().as_slice())
        .bind("v1-sa")
        .bind(now_str)
        .bind(now_str)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO auth_api_key(id,tenant_id,user_id,service_account_id,name,prefix,secret_digest,scopes,expires_at,created_at) VALUES(?,?,?,NULL,'','nak',?,?,?,?)")
        .bind(key_with_exp.as_bytes().as_slice())
        .bind(tenant.as_bytes().as_slice())
        .bind(user_confirmed.as_bytes().as_slice())
        .bind(vec![1_u8; 33])
        .bind("[]")
        .bind(exp_str)
        .bind(now_str)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO auth_api_key(id,tenant_id,user_id,service_account_id,name,prefix,secret_digest,scopes,expires_at,created_at) VALUES(?,?,NULL,?,'sa-key','nak',?,?,NULL,?)")
        .bind(key_without_exp.as_bytes().as_slice())
        .bind(tenant.as_bytes().as_slice())
        .bind(sa.as_bytes().as_slice())
        .bind(vec![2_u8; 33])
        .bind("[\"read\"]")
        .bind(now_str)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO auth_mfa(user_id,totp_secret_crypt,key_id,enabled_at) VALUES(?,?,?,?)",
    )
    .bind(user_unconfirmed.as_bytes().as_slice())
    .bind(vec![9_u8; 24])
    .bind("k1")
    .bind("1970-01-01T00:00:00.000000000Z")
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO auth_mfa(user_id,totp_secret_crypt,key_id,enabled_at) VALUES(?,?,?,?)",
    )
    .bind(user_confirmed.as_bytes().as_slice())
    .bind(vec![8_u8; 24])
    .bind("k1")
    .bind(now_str)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO auth_webauthn_challenge(id,user_id,kind,challenge,expires_at,expected_password_hash) VALUES(?,?,'mfa_login',?,?,?)")
        .bind(mfa_challenge_id.as_bytes().as_slice())
        .bind(user_confirmed.as_bytes().as_slice())
        .bind(vec![3_u8; 33])
        .bind(exp_str)
        .bind("$argon2id$hash")
        .execute(&pool)
        .await
        .unwrap();

    // 3. Upgrade v1 -> v2 via migrate().
    let provider = SqlitePoolProvider::connect(SqliteConfig::new(path))
        .await
        .expect("reconnect");
    migrate(&provider).await.expect("upgrade v1 -> v2");
    let store = SqliteStore::new(provider);

    // 4. Verify migrated data and new invariants.
    let unconfirmed_factor = store.load_mfa(user_unconfirmed).await.unwrap();
    assert!(unconfirmed_factor.enabled_at.is_none());
    let confirmed_factor = store.load_mfa(user_confirmed).await.unwrap();
    assert!(confirmed_factor.enabled_at.is_some());

    let effective_perms = store
        .user_permissions(tenant, user_confirmed)
        .await
        .unwrap();
    assert_eq!(effective_perms, vec!["v1.perm"]);

    let legacy_challenges: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_webauthn_challenge WHERE kind='mfa_login'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(legacy_challenges, 0);
    let migrated_challenges: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_mfa_challenge WHERE id=?")
            .bind(mfa_challenge_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(migrated_challenges, 1);

    let key_count: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_api_key")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(key_count, 2);
}

#[tokio::test]
async fn fresh_schema_enforces_bootstrap_singleton_and_tenant_aligned_fks() {
    let file = tempfile::NamedTempFile::new().expect("temp db");
    let path = file.path().to_str().expect("utf8 path");
    let store = open(path).await.expect("open");
    let pool = SqlitePool::connect(path).await.expect("sqlx pool");
    let now = Timestamp::from_unix_timestamp(1_800_000_000).expect("instant");

    let tenant_a = Id::now_v7();
    let tenant_b = Id::now_v7();
    store
        .create_tenant(tenant_a, "tenant-a", now)
        .await
        .unwrap();
    store
        .create_tenant(tenant_b, "tenant-b", now)
        .await
        .unwrap();
    let user_a = Id::now_v7();
    store
        .create_user(
            &neotales_x_auth_core::User {
                id: user_a,
                tenant_id: tenant_a,
                email: "boot@example.test".to_owned(),
            },
            "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            None,
            now,
        )
        .await
        .unwrap();

    // nav_system_bootstrap accepts singleton = 1 once, rejects singleton != 1 and second row.
    assert!(
        sqlx::query(
            "INSERT INTO nav_system_bootstrap(singleton,user_id,completed_at) VALUES(2,?,?)"
        )
        .bind(user_a.as_bytes().as_slice())
        .bind("2026-11-24T00:00:00.000000000Z")
        .execute(&pool)
        .await
        .is_err()
    );
    sqlx::query("INSERT INTO nav_system_bootstrap(singleton,user_id,completed_at) VALUES(1,?,?)")
        .bind(user_a.as_bytes().as_slice())
        .bind("2026-11-24T00:00:00.000000000Z")
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        sqlx::query(
            "INSERT INTO nav_system_bootstrap(singleton,user_id,completed_at) VALUES(1,?,?)"
        )
        .bind(user_a.as_bytes().as_slice())
        .bind("2026-11-24T00:00:00.000000000Z")
        .execute(&pool)
        .await
        .is_err()
    );

    // Cross-tenant FK enforcement on auth_group_role.
    let group_a = Id::now_v7();
    let role_b = Id::now_v7();
    store
        .create_group(group_a, tenant_a, "grp-a", None, now)
        .await
        .unwrap();
    store
        .create_role(role_b, tenant_b, "role-b", None, now)
        .await
        .unwrap();
    let fk_err = sqlx::query(
        "PRAGMA foreign_keys = ON; INSERT INTO auth_group_role(tenant_id,group_id,role_id,created_at) VALUES(?,?,?,?)",
    )
    .bind(tenant_a.as_bytes().as_slice())
    .bind(group_a.as_bytes().as_slice())
    .bind(role_b.as_bytes().as_slice())
    .bind("2026-11-24T00:00:00.000000000Z")
    .execute(&pool)
    .await;
    assert!(
        fk_err.is_err(),
        "composite tenant FK must block cross-tenant group_role"
    );

    let count: i64 = sqlx::query("SELECT singleton FROM nav_system_bootstrap")
        .fetch_one(&pool)
        .await
        .unwrap()
        .try_get("singleton")
        .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn upgrade_from_v1_with_foreign_keys_on_drops_cross_tenant_edge_rows() {
    let file = tempfile::NamedTempFile::new().expect("temp db");
    let path = file.path().to_str().expect("utf8 path");

    // 1. Initialize database at v1.
    let provider = SqlitePoolProvider::connect(SqliteConfig::new(path))
        .await
        .expect("connect");
    let v1_migrations = Migrations::new(vec![
        Migration::new(1, "auth_schema", SCHEMA, None).expect("v1 migration"),
    ])
    .expect("v1 collection");
    let backend = SqliteBackend::new("auth_schema_history", 5_000).expect("backend");
    backend
        .up_with_pool(
            &provider,
            "auth",
            &v1_migrations,
            "neotales-auth/sqlite/v1",
            &V1_MANAGED_OBJECTS,
        )
        .await
        .expect("apply v1");
    drop(provider);

    // 2. Seed two tenants plus same-tenant and cross-tenant edge rows in v1.
    let pool = SqlitePool::connect(path).await.expect("sqlx pool");
    let tenant_a = Id::now_v7();
    let tenant_b = Id::now_v7();
    let user_a = Id::now_v7();
    let user_b = Id::now_v7();
    let membership_a = Id::now_v7();
    let membership_b = Id::now_v7();
    let role_a = Id::now_v7();
    let role_b = Id::now_v7();
    let perm_a = Id::now_v7();
    let perm_b = Id::now_v7();
    let group_a = Id::now_v7();
    let inv_a = Id::now_v7();
    let cross_membership = Id::now_v7();
    let now_str = "2026-11-24T00:00:00.000000000Z";

    for (tid, name) in [(tenant_a, "ta"), (tenant_b, "tb")] {
        sqlx::query("INSERT INTO auth_tenant(id,name,status,created_at,updated_at) VALUES(?,?,'active',?,?)")
            .bind(tid.as_bytes().as_slice())
            .bind(name)
            .bind(now_str)
            .bind(now_str)
            .execute(&pool)
            .await
            .unwrap();
    }
    for (uid, tid, email) in [
        (user_a, tenant_a, "a@example.test"),
        (user_b, tenant_b, "b@example.test"),
    ] {
        sqlx::query("INSERT INTO auth_user(id,tenant_id,email,status,created_at,updated_at) VALUES(?,?,?,'active',?,?)")
            .bind(uid.as_bytes().as_slice())
            .bind(tid.as_bytes().as_slice())
            .bind(email)
            .bind(now_str)
            .bind(now_str)
            .execute(&pool)
            .await
            .unwrap();
    }
    for (mid, tid, uid) in [
        (membership_a, tenant_a, user_a),
        (membership_b, tenant_b, user_b),
        // Cross-tenant membership pointing tenant_a -> user_b (must be dropped on upgrade).
        (cross_membership, tenant_a, user_b),
    ] {
        sqlx::query(
            "INSERT INTO auth_membership(id,tenant_id,user_id,status) VALUES(?,?,?,'active')",
        )
        .bind(mid.as_bytes().as_slice())
        .bind(tid.as_bytes().as_slice())
        .bind(uid.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    }
    for (rid, tid, name) in [(role_a, tenant_a, "ra"), (role_b, tenant_b, "rb")] {
        sqlx::query("INSERT INTO auth_role(id,tenant_id,name) VALUES(?,?,?)")
            .bind(rid.as_bytes().as_slice())
            .bind(tid.as_bytes().as_slice())
            .bind(name)
            .execute(&pool)
            .await
            .unwrap();
    }
    for (pid, tid, name) in [(perm_a, tenant_a, "pa"), (perm_b, tenant_b, "pb")] {
        sqlx::query("INSERT INTO auth_permission(id,tenant_id,name) VALUES(?,?,?)")
            .bind(pid.as_bytes().as_slice())
            .bind(tid.as_bytes().as_slice())
            .bind(name)
            .execute(&pool)
            .await
            .unwrap();
    }
    sqlx::query("INSERT INTO auth_group(id,tenant_id,name,created_at) VALUES(?,?,?,?)")
        .bind(group_a.as_bytes().as_slice())
        .bind(tenant_a.as_bytes().as_slice())
        .bind("ga")
        .bind(now_str)
        .execute(&pool)
        .await
        .unwrap();

    // Same-tenant edges (must survive) and cross-tenant edges (must be dropped).
    sqlx::query("INSERT INTO auth_group_member(group_id,membership_id) VALUES(?,?)")
        .bind(group_a.as_bytes().as_slice())
        .bind(membership_a.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO auth_group_member(group_id,membership_id) VALUES(?,?)")
        .bind(group_a.as_bytes().as_slice())
        .bind(membership_b.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();

    sqlx::query("INSERT INTO auth_membership_role(membership_id,role_id) VALUES(?,?)")
        .bind(membership_a.as_bytes().as_slice())
        .bind(role_a.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO auth_membership_role(membership_id,role_id) VALUES(?,?)")
        .bind(membership_a.as_bytes().as_slice())
        .bind(role_b.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();

    sqlx::query("INSERT INTO auth_role_permission(role_id,permission_id) VALUES(?,?)")
        .bind(role_a.as_bytes().as_slice())
        .bind(perm_a.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO auth_role_permission(role_id,permission_id) VALUES(?,?)")
        .bind(role_a.as_bytes().as_slice())
        .bind(perm_b.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();

    sqlx::query(
        "INSERT INTO auth_invitation(id,tenant_id,email,token_digest,expires_at) VALUES(?,?,?,?,?)",
    )
    .bind(inv_a.as_bytes().as_slice())
    .bind(tenant_a.as_bytes().as_slice())
    .bind("inv@example.test")
    .bind(b"inv-digest-1".as_slice())
    .bind(now_str)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO auth_invitation_role(invitation_id,role_id) VALUES(?,?)")
        .bind(inv_a.as_bytes().as_slice())
        .bind(role_a.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO auth_invitation_role(invitation_id,role_id) VALUES(?,?)")
        .bind(inv_a.as_bytes().as_slice())
        .bind(role_b.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();

    // 3. Upgrade v1 -> v2 via open() with PRAGMA foreign_keys = ON enforced on every connection.
    let store = open(path).await.expect("upgrade v1 -> v2 with FK ON");
    drop(store);

    // 4. Verify FK integrity and that only same-tenant edges remain.
    let fk_violations = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert!(fk_violations.is_empty());

    let membership_count: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_membership")
        .fetch_one(&pool)
        .await
        .unwrap();
    let gm_count: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_group_member")
        .fetch_one(&pool)
        .await
        .unwrap();
    let mr_count: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_membership_role")
        .fetch_one(&pool)
        .await
        .unwrap();
    let rp_count: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_role_permission")
        .fetch_one(&pool)
        .await
        .unwrap();
    let ir_count: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_invitation_role")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(membership_count, 2);
    assert_eq!(gm_count, 1);
    assert_eq!(mr_count, 1);
    assert_eq!(rp_count, 1);
    assert_eq!(ir_count, 1);

    // Composite FKs must reject cross-tenant inserts after upgrade.
    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&pool)
        .await
        .unwrap();
    let cross_m = sqlx::query(
        "INSERT INTO auth_membership(id,tenant_id,user_id,status) VALUES(?,?,?,'active')",
    )
    .bind(Id::now_v7().as_bytes().as_slice())
    .bind(tenant_a.as_bytes().as_slice())
    .bind(user_b.as_bytes().as_slice())
    .execute(&pool)
    .await;
    assert!(
        cross_m.is_err(),
        "composite FK must reject cross-tenant auth_membership"
    );

    let cross_ir = sqlx::query(
        "INSERT INTO auth_invitation_role(tenant_id,invitation_id,role_id) VALUES(?,?,?)",
    )
    .bind(tenant_a.as_bytes().as_slice())
    .bind(inv_a.as_bytes().as_slice())
    .bind(role_b.as_bytes().as_slice())
    .execute(&pool)
    .await;
    assert!(
        cross_ir.is_err(),
        "composite FK must reject cross-tenant auth_invitation_role"
    );
}
