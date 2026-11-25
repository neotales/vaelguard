-- Auth RBAC, tenant-aligned foreign keys, dedicated MFA challenge, and hot-path indexes.
-- 0001_auth.sql remains immutable; this migration upgrades both fresh and v1 databases.

-- 1. Composite tenant-scoped unique indexes for tenant-aligned foreign keys.
CREATE UNIQUE INDEX auth_user_tenant_id ON auth_user(tenant_id, id);
CREATE UNIQUE INDEX auth_role_tenant_id ON auth_role(tenant_id, id);
CREATE UNIQUE INDEX auth_permission_tenant_id ON auth_permission(tenant_id, id);
CREATE UNIQUE INDEX auth_group_tenant_id ON auth_group(tenant_id, id);
CREATE UNIQUE INDEX auth_service_account_tenant_id ON auth_service_account(tenant_id, id);
CREATE UNIQUE INDEX auth_invitation_tenant_id ON auth_invitation(tenant_id, id);

-- 2. Rebuild auth_membership and join tables with explicit tenant_id and composite tenant-aligned foreign keys.
-- auth_membership_new is built first so child tables can reference it before dropping the v1 auth_membership table under foreign_keys=ON.
CREATE TABLE auth_membership_new(
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    tenant_id BLOB NOT NULL CHECK(length(tenant_id)=16) REFERENCES auth_tenant(id),
    user_id BLOB NOT NULL CHECK(length(user_id)=16),
    status TEXT NOT NULL,
    FOREIGN KEY (tenant_id, user_id) REFERENCES auth_user(tenant_id, id)
);
CREATE UNIQUE INDEX auth_membership_tenant_user ON auth_membership_new(tenant_id, user_id);
CREATE UNIQUE INDEX auth_membership_tenant_id ON auth_membership_new(tenant_id, id);
INSERT INTO auth_membership_new(id, tenant_id, user_id, status)
SELECT m.id, m.tenant_id, m.user_id, m.status
FROM auth_membership m
JOIN auth_user u ON u.id = m.user_id AND u.tenant_id = m.tenant_id;

CREATE TABLE auth_group_member_new(
    tenant_id BLOB NOT NULL CHECK(length(tenant_id)=16),
    group_id BLOB NOT NULL CHECK(length(group_id)=16),
    membership_id BLOB NOT NULL CHECK(length(membership_id)=16),
    PRIMARY KEY(group_id, membership_id),
    FOREIGN KEY (tenant_id, group_id) REFERENCES auth_group(tenant_id, id),
    FOREIGN KEY (tenant_id, membership_id) REFERENCES auth_membership_new(tenant_id, id)
);
INSERT INTO auth_group_member_new(tenant_id, group_id, membership_id)
SELECT g.tenant_id, gm.group_id, gm.membership_id
FROM auth_group_member gm
JOIN auth_group g ON g.id = gm.group_id
JOIN auth_membership_new m ON m.id = gm.membership_id AND m.tenant_id = g.tenant_id;
DROP TABLE auth_group_member;
ALTER TABLE auth_group_member_new RENAME TO auth_group_member;
CREATE INDEX auth_group_member_membership ON auth_group_member(tenant_id, membership_id);

CREATE TABLE auth_membership_role_new(
    tenant_id BLOB NOT NULL CHECK(length(tenant_id)=16),
    membership_id BLOB NOT NULL CHECK(length(membership_id)=16),
    role_id BLOB NOT NULL CHECK(length(role_id)=16),
    PRIMARY KEY(membership_id, role_id),
    FOREIGN KEY (tenant_id, membership_id) REFERENCES auth_membership_new(tenant_id, id),
    FOREIGN KEY (tenant_id, role_id) REFERENCES auth_role(tenant_id, id)
);
INSERT INTO auth_membership_role_new(tenant_id, membership_id, role_id)
SELECT m.tenant_id, mr.membership_id, mr.role_id
FROM auth_membership_role mr
JOIN auth_membership_new m ON m.id = mr.membership_id
JOIN auth_role r ON r.id = mr.role_id AND r.tenant_id = m.tenant_id;
DROP TABLE auth_membership_role;
ALTER TABLE auth_membership_role_new RENAME TO auth_membership_role;
CREATE INDEX auth_membership_role_role ON auth_membership_role(tenant_id, role_id);

DROP TABLE auth_membership;
ALTER TABLE auth_membership_new RENAME TO auth_membership;

CREATE TABLE auth_role_permission_new(
    tenant_id BLOB NOT NULL CHECK(length(tenant_id)=16),
    role_id BLOB NOT NULL CHECK(length(role_id)=16),
    permission_id BLOB NOT NULL CHECK(length(permission_id)=16),
    PRIMARY KEY(role_id, permission_id),
    FOREIGN KEY (tenant_id, role_id) REFERENCES auth_role(tenant_id, id),
    FOREIGN KEY (tenant_id, permission_id) REFERENCES auth_permission(tenant_id, id)
);
INSERT INTO auth_role_permission_new(tenant_id, role_id, permission_id)
SELECT r.tenant_id, rp.role_id, rp.permission_id
FROM auth_role_permission rp
JOIN auth_role r ON r.id = rp.role_id
JOIN auth_permission p ON p.id = rp.permission_id AND p.tenant_id = r.tenant_id;
DROP TABLE auth_role_permission;
ALTER TABLE auth_role_permission_new RENAME TO auth_role_permission;
CREATE INDEX auth_role_permission_perm ON auth_role_permission(tenant_id, permission_id);

CREATE TABLE auth_invitation_role_new(
    tenant_id BLOB NOT NULL CHECK(length(tenant_id)=16),
    invitation_id BLOB NOT NULL CHECK(length(invitation_id)=16),
    role_id BLOB NOT NULL CHECK(length(role_id)=16),
    PRIMARY KEY(invitation_id, role_id),
    FOREIGN KEY (tenant_id, invitation_id) REFERENCES auth_invitation(tenant_id, id),
    FOREIGN KEY (tenant_id, role_id) REFERENCES auth_role(tenant_id, id)
);
INSERT INTO auth_invitation_role_new(tenant_id, invitation_id, role_id)
SELECT i.tenant_id, ir.invitation_id, ir.role_id
FROM auth_invitation_role ir
JOIN auth_invitation i ON i.id = ir.invitation_id
JOIN auth_role r ON r.id = ir.role_id AND r.tenant_id = i.tenant_id;
DROP TABLE auth_invitation_role;
ALTER TABLE auth_invitation_role_new RENAME TO auth_invitation_role;
CREATE INDEX auth_invitation_role_role ON auth_invitation_role(tenant_id, role_id);

-- 3. Group roles, service-account roles, and group service-account memberships.
CREATE TABLE auth_group_role(
    tenant_id BLOB NOT NULL CHECK(length(tenant_id)=16),
    group_id BLOB NOT NULL CHECK(length(group_id)=16),
    role_id BLOB NOT NULL CHECK(length(role_id)=16),
    created_at TEXT NOT NULL,
    PRIMARY KEY(group_id, role_id),
    FOREIGN KEY (tenant_id, group_id) REFERENCES auth_group(tenant_id, id),
    FOREIGN KEY (tenant_id, role_id) REFERENCES auth_role(tenant_id, id)
);
CREATE INDEX auth_group_role_role ON auth_group_role(tenant_id, role_id);

CREATE TABLE auth_service_account_role(
    tenant_id BLOB NOT NULL CHECK(length(tenant_id)=16),
    service_account_id BLOB NOT NULL CHECK(length(service_account_id)=16),
    role_id BLOB NOT NULL CHECK(length(role_id)=16),
    created_at TEXT NOT NULL,
    PRIMARY KEY(service_account_id, role_id),
    FOREIGN KEY (tenant_id, service_account_id) REFERENCES auth_service_account(tenant_id, id),
    FOREIGN KEY (tenant_id, role_id) REFERENCES auth_role(tenant_id, id)
);
CREATE INDEX auth_service_account_role_role ON auth_service_account_role(tenant_id, role_id);

CREATE TABLE auth_group_service_account(
    tenant_id BLOB NOT NULL CHECK(length(tenant_id)=16),
    group_id BLOB NOT NULL CHECK(length(group_id)=16),
    service_account_id BLOB NOT NULL CHECK(length(service_account_id)=16),
    created_at TEXT NOT NULL,
    PRIMARY KEY(group_id, service_account_id),
    FOREIGN KEY (tenant_id, group_id) REFERENCES auth_group(tenant_id, id),
    FOREIGN KEY (tenant_id, service_account_id) REFERENCES auth_service_account(tenant_id, id)
);
CREATE INDEX auth_group_service_account_sa ON auth_group_service_account(tenant_id, service_account_id);

-- 4. Dedicated MFA challenge table (replaces auth_webauthn_challenge overloading).
CREATE TABLE auth_mfa_challenge(
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    user_id BLOB NOT NULL CHECK(length(user_id)=16),
    tenant_id BLOB NOT NULL CHECK(length(tenant_id)=16),
    token_digest BLOB NOT NULL UNIQUE,
    expected_password_hash TEXT,
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK(attempt_count >= 0),
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id, user_id) REFERENCES auth_user(tenant_id, id)
);
CREATE INDEX auth_mfa_challenge_user ON auth_mfa_challenge(user_id, consumed_at, expires_at);

INSERT INTO auth_mfa_challenge(id, user_id, tenant_id, token_digest, expected_password_hash, attempt_count, expires_at, consumed_at, created_at)
SELECT c.id, c.user_id, u.tenant_id, c.challenge, c.expected_password_hash, 0, c.expires_at, c.consumed_at, c.expires_at
FROM auth_webauthn_challenge c
JOIN auth_user u ON u.id = c.user_id
WHERE c.kind = 'mfa_login' AND c.user_id IS NOT NULL;
DELETE FROM auth_webauthn_challenge WHERE kind = 'mfa_login';

-- 5. Singleton system bootstrap table.
CREATE TABLE nav_system_bootstrap(
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    user_id BLOB NOT NULL CHECK(length(user_id)=16) REFERENCES auth_user(id),
    completed_at TEXT NOT NULL
);

-- 6. Rebuild auth_mfa with nullable enabled_at and atomic TOTP step replay guard.
CREATE TABLE auth_mfa_new(
    user_id BLOB PRIMARY KEY CHECK(length(user_id)=16) REFERENCES auth_user(id),
    totp_secret_crypt BLOB NOT NULL,
    key_id TEXT NOT NULL,
    enabled_at TEXT,
    last_used_totp_step INTEGER
);
INSERT INTO auth_mfa_new(user_id, totp_secret_crypt, key_id, enabled_at, last_used_totp_step)
SELECT
    user_id,
    totp_secret_crypt,
    key_id,
    CASE WHEN enabled_at IN ('1970-01-01T00:00:00Z', '1970-01-01T00:00:00.000000000Z') THEN NULL ELSE enabled_at END,
    NULL
FROM auth_mfa;
DROP TABLE auth_mfa;
ALTER TABLE auth_mfa_new RENAME TO auth_mfa;

-- 7. Rebuild auth_api_key to enforce tenant-aligned FKs for both users and service accounts.
CREATE TABLE auth_api_key_new(
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    tenant_id BLOB NOT NULL CHECK(length(tenant_id)=16) REFERENCES auth_tenant(id),
    user_id BLOB CHECK(user_id IS NULL OR length(user_id)=16),
    service_account_id BLOB CHECK(service_account_id IS NULL OR length(service_account_id)=16),
    name TEXT NOT NULL,
    prefix TEXT NOT NULL,
    secret_digest BLOB NOT NULL UNIQUE,
    scopes TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    last_used_at TEXT,
    created_at TEXT NOT NULL,
    CHECK((user_id IS NULL) != (service_account_id IS NULL)),
    FOREIGN KEY (tenant_id, user_id) REFERENCES auth_user(tenant_id, id),
    FOREIGN KEY (tenant_id, service_account_id) REFERENCES auth_service_account(tenant_id, id)
);
INSERT INTO auth_api_key_new(id, tenant_id, user_id, service_account_id, name, prefix, secret_digest, scopes, expires_at, revoked_at, last_used_at, created_at)
SELECT
    id,
    tenant_id,
    user_id,
    service_account_id,
    name,
    prefix,
    secret_digest,
    scopes,
    COALESCE(expires_at, '9999-12-31T23:59:59.000000000Z'),
    revoked_at,
    last_used_at,
    created_at
FROM auth_api_key;
DROP TABLE auth_api_key;
ALTER TABLE auth_api_key_new RENAME TO auth_api_key;

-- 8. Hot-path lookup indexes.
CREATE INDEX auth_session_user_live ON auth_session(user_id, revoked_at, expires_at);
CREATE INDEX auth_webauthn_challenge_lookup ON auth_webauthn_challenge(kind, challenge);
CREATE INDEX auth_one_time_user_purpose ON auth_one_time(user_id, purpose, consumed_at);
CREATE INDEX auth_recovery_code_user ON auth_recovery_code(user_id, consumed_at);
CREATE INDEX auth_passkey_user ON auth_passkey(user_id, created_at);
CREATE INDEX auth_audit_tenant_created ON auth_audit(tenant_id, created_at);
CREATE INDEX auth_audit_actor_created ON auth_audit(actor_id, created_at);
CREATE INDEX auth_api_key_owner ON auth_api_key(tenant_id, user_id, service_account_id);
