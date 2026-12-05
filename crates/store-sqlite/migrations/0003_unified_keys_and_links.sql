-- Schema v3: Unified KeyKind metadata column, widened public_blob bound (<= 8192),
-- passphrase and login_passkey link constraints, and partial unique passphrase index.

CREATE TABLE vault_key_meta_new (
    item_id BLOB PRIMARY KEY CHECK (length(item_id) = 16),
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    item_kind TEXT NOT NULL DEFAULT 'key' CHECK (item_kind = 'key'),
    key_usage TEXT NOT NULL CHECK (key_usage IN ('ssh', 'tls', 'signing', 'symmetric', 'age', 'pgp')),
    key_kind TEXT CHECK (key_kind IS NULL OR key_kind IN ('rsa-2048', 'rsa-3072', 'rsa-4096', 'ec-p256', 'ec-p384', 'ec-p521', 'ed25519', 'x25519', 'symmetric-128', 'symmetric-192', 'symmetric-256')),
    visibility TEXT NOT NULL CHECK (visibility IN ('public', 'private')),
    algorithm TEXT NOT NULL CHECK (length(algorithm) BETWEEN 1 AND 64),
    fingerprint TEXT NOT NULL CHECK (length(fingerprint) = 64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
    public_blob BLOB CHECK (public_blob IS NULL OR length(public_blob) <= 8192),
    comment TEXT CHECK (comment IS NULL OR length(CAST(comment AS BLOB)) <= 256),
    revoked_at TEXT CHECK (revoked_at IS NULL OR revoked_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    updated_at TEXT NOT NULL CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    row_version INTEGER NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    FOREIGN KEY (tenant_id, vault_id, item_id, item_kind) REFERENCES vault_secrets(tenant_id, vault_id, id, item_kind) ON DELETE RESTRICT
);

INSERT INTO vault_key_meta_new (
    item_id, tenant_id, vault_id, item_kind, key_usage, key_kind, visibility,
    algorithm, fingerprint, public_blob, comment, revoked_at, updated_at, row_version
)
SELECT
    item_id, tenant_id, vault_id, item_kind, key_usage, NULL, visibility,
    algorithm, fingerprint, public_blob, comment, revoked_at, updated_at, row_version
FROM vault_key_meta;

CREATE TABLE vault_secret_links_new (
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    link_kind TEXT NOT NULL CHECK (link_kind IN ('cert_key', 'login_ssh_key', 'rotates_with', 'passphrase', 'login_passkey')),
    source_id BLOB NOT NULL CHECK (length(source_id) = 16),
    source_kind TEXT NOT NULL CHECK (source_kind IN ('secret', 'login', 'key', 'certificate', 'note', 'passkey')),
    target_id BLOB NOT NULL CHECK (length(target_id) = 16),
    target_kind TEXT NOT NULL CHECK (target_kind IN ('secret', 'login', 'key', 'certificate', 'note', 'passkey')),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    PRIMARY KEY (tenant_id, link_kind, source_id, target_id),
    CHECK (source_id <> target_id),
    CHECK (link_kind <> 'cert_key' OR (source_kind = 'certificate' AND target_kind = 'key')),
    CHECK (link_kind <> 'login_ssh_key' OR (source_kind = 'login' AND target_kind = 'key')),
    CHECK (link_kind <> 'passphrase' OR (source_kind IN ('key', 'certificate') AND target_kind = 'secret')),
    CHECK (link_kind <> 'login_passkey' OR (source_kind = 'login' AND target_kind = 'passkey')),
    FOREIGN KEY (tenant_id, source_id, source_kind) REFERENCES vault_secrets(tenant_id, id, item_kind) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, target_id, target_kind) REFERENCES vault_secrets(tenant_id, id, item_kind) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, source_id) REFERENCES vault_secrets(tenant_id, vault_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, target_id) REFERENCES vault_secrets(tenant_id, vault_id, id) ON DELETE RESTRICT
);

INSERT INTO vault_secret_links_new SELECT * FROM vault_secret_links;

DROP TABLE vault_secret_links;
DROP TABLE vault_key_meta;

ALTER TABLE vault_key_meta_new RENAME TO vault_key_meta;
ALTER TABLE vault_secret_links_new RENAME TO vault_secret_links;

CREATE INDEX vault_key_meta_fingerprint
    ON vault_key_meta(tenant_id, vault_id, key_usage, fingerprint);

CREATE UNIQUE INDEX vault_secret_links_cert_one_key
    ON vault_secret_links(tenant_id, source_id)
    WHERE link_kind = 'cert_key';

CREATE UNIQUE INDEX vault_secret_links_one_passphrase
    ON vault_secret_links(tenant_id, source_id)
    WHERE link_kind = 'passphrase';

CREATE INDEX vault_secret_links_target
    ON vault_secret_links(tenant_id, target_id, link_kind);

UPDATE vault_meta
SET schema_version = 3,
    min_reader_version = 3,
    updated_at = strftime('%Y-%m-%dT%H:%M:%f000000Z', 'now')
WHERE singleton = 1;
