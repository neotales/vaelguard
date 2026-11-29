-- Schema v2: Passkey item kind, icons, tags, encrypted item files, passkey RP index,
-- agent policy/token tables, local hardware factor hints, and supporting indexes/triggers.

CREATE TABLE vault_icons (
    id TEXT NOT NULL CHECK (
        length(CAST(id AS BLOB)) BETWEEN 1 AND 64
        AND instr(CAST(id AS BLOB), X'00') = 0
        AND id NOT GLOB ('*[' || char(1) || '-' || char(31) || char(127) || ']*')
    ),
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    kind TEXT NOT NULL CHECK (kind IN ('built_in', 'custom_png')),
    slug TEXT CHECK (
        slug IS NULL
        OR (
            length(slug) BETWEEN 1 AND 32
            AND slug NOT GLOB '*[^a-z0-9_-]*'
            AND substr(slug, 1, 1) NOT IN ('-', '_')
            AND substr(slug, length(slug), 1) NOT IN ('-', '_')
        )
    ),
    png_bytes BLOB CHECK (
        png_bytes IS NULL
        OR (
            length(png_bytes) BETWEEN 67 AND 131072
            AND substr(png_bytes, 1, 8) = X'89504E470D0A1A0A'
        )
    ),
    width INTEGER CHECK (width IS NULL OR width BETWEEN 1 AND 256),
    height INTEGER CHECK (height IS NULL OR height BETWEEN 1 AND 256),
    sha256 BLOB CHECK (sha256 IS NULL OR length(sha256) = 32),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    PRIMARY KEY (tenant_id, vault_id, id),
    CHECK (
        (
            kind = 'built_in'
            AND slug IN (
                'dragon', 'shield', 'key', 'lock', 'ssh', 'cert', 'passkey', 'server',
                'db', 'cloud', 'globe', 'terminal', 'folder', 'note', 'card', 'tag'
            )
            AND id = slug
            AND png_bytes IS NULL
            AND width IS NULL
            AND height IS NULL
            AND sha256 IS NULL
        )
        OR (kind = 'custom_png' AND png_bytes IS NOT NULL AND width IS NOT NULL AND height IS NOT NULL AND sha256 IS NOT NULL)
    ),
    FOREIGN KEY (tenant_id, vault_id) REFERENCES vault(tenant_id, id) ON DELETE RESTRICT
);

CREATE TRIGGER vault_icons_no_custom_in_e2ee_server_ins
BEFORE INSERT ON vault_icons
WHEN NEW.kind = 'custom_png'
BEGIN
    SELECT RAISE(ABORT, 'custom_png icons forbidden on server client_e2ee_double vault')
    WHERE (SELECT store_kind FROM vault_meta WHERE singleton = 1) = 'server'
      AND EXISTS (
          SELECT 1 FROM vault
          WHERE tenant_id = NEW.tenant_id
            AND id = NEW.vault_id
            AND encryption_mode = 'client_e2ee_double'
      );
END;

CREATE TRIGGER vault_icons_immutable_ids
BEFORE UPDATE ON vault_icons
WHEN NEW.id <> OLD.id
  OR NEW.tenant_id <> OLD.tenant_id
  OR NEW.vault_id <> OLD.vault_id
  OR NEW.kind <> OLD.kind
  OR IFNULL(NEW.slug, '') <> IFNULL(OLD.slug, '')
  OR IFNULL(NEW.sha256, X'') <> IFNULL(OLD.sha256, X'')
BEGIN
    SELECT RAISE(ABORT, 'vault_icons identity and sha256 fields are immutable');
END;

CREATE TABLE vault_secrets_new (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    folder_id BLOB CHECK (folder_id IS NULL OR length(folder_id) = 16),
    item_kind TEXT NOT NULL CHECK (item_kind IN ('secret', 'login', 'key', 'certificate', 'note', 'passkey')),
    path TEXT NOT NULL CHECK (
        length(CAST(path AS BLOB)) BETWEEN 1 AND 1024
        AND instr(CAST(path AS BLOB), X'00') = 0
        AND path NOT GLOB ('*[' || char(1) || '-' || char(31) || char(127) || ']*')
        AND path NOT GLOB '*[?#]*'
        AND substr(path, 1, 1) <> '/'
        AND substr(path, length(path), 1) <> '/'
        AND instr(path, '//') = 0
        AND path <> '.'
        AND instr('/' || path || '/', '/./') = 0
        AND path <> '..'
        AND path NOT LIKE '../%'
        AND path NOT LIKE '%/..'
        AND path NOT LIKE '%/../%'
    ),
    title TEXT CHECK (title IS NULL OR length(CAST(title AS BLOB)) <= 256),
    icon_id TEXT CHECK (icon_id IS NULL OR length(CAST(icon_id AS BLOB)) BETWEEN 1 AND 64),
    metadata_cipher BLOB NOT NULL CHECK (length(metadata_cipher) >= 73),
    current_version_id BLOB CHECK (current_version_id IS NULL OR length(current_version_id) = 16),
    current_version_num INTEGER NOT NULL DEFAULT 0 CHECK (current_version_num >= 0),
    dek_epoch INTEGER NOT NULL DEFAULT 1 CHECK (dek_epoch >= 1),
    outer_dek_epoch INTEGER CHECK (outer_dek_epoch IS NULL OR outer_dek_epoch >= 1),
    disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
    expires_at TEXT CHECK (expires_at IS NULL OR expires_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    deleted_at TEXT CHECK (deleted_at IS NULL OR deleted_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    created_by_kind TEXT NOT NULL CHECK (created_by_kind IN ('user', 'service_account', 'system')),
    created_by_id BLOB CHECK (created_by_id IS NULL OR length(created_by_id) = 16),
    updated_by_kind TEXT NOT NULL CHECK (updated_by_kind IN ('user', 'service_account', 'system')),
    updated_by_id BLOB CHECK (updated_by_id IS NULL OR length(updated_by_id) = 16),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    updated_at TEXT NOT NULL CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    row_version INTEGER NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    UNIQUE (tenant_id, id, item_kind),
    UNIQUE (tenant_id, vault_id, id),
    UNIQUE (tenant_id, vault_id, id, item_kind),
    FOREIGN KEY (tenant_id, vault_id) REFERENCES vault(tenant_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, folder_id) REFERENCES vault_folder(tenant_id, vault_id, id) ON DELETE RESTRICT
);

INSERT INTO vault_secrets_new (
    id, tenant_id, vault_id, folder_id, item_kind, path, title, icon_id, metadata_cipher,
    current_version_id, current_version_num, dek_epoch, outer_dek_epoch, disabled,
    expires_at, deleted_at, created_by_kind, created_by_id, updated_by_kind, updated_by_id,
    created_at, updated_at, row_version
)
SELECT
    id, tenant_id, vault_id, folder_id, item_kind, path, title, NULL, metadata_cipher,
    current_version_id, current_version_num, dek_epoch, outer_dek_epoch, disabled,
    expires_at, deleted_at, created_by_kind, created_by_id, updated_by_kind, updated_by_id,
    created_at, updated_at, row_version
FROM vault_secrets;

CREATE TABLE vault_secret_versions_new (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    item_id BLOB NOT NULL CHECK (length(item_id) = 16),
    item_kind TEXT NOT NULL CHECK (item_kind IN ('secret', 'login', 'key', 'certificate', 'note', 'passkey')),
    version_num INTEGER NOT NULL CHECK (version_num >= 1),
    dek_id BLOB NOT NULL CHECK (length(dek_id) = 16),
    dek_epoch INTEGER NOT NULL CHECK (dek_epoch >= 1),
    outer_dek_id BLOB CHECK (outer_dek_id IS NULL OR length(outer_dek_id) = 16),
    outer_dek_epoch INTEGER CHECK (outer_dek_epoch IS NULL OR outer_dek_epoch >= 1),
    ciphertext BLOB NOT NULL CHECK (length(ciphertext) >= 73),
    field_manifest TEXT CHECK (field_manifest IS NULL OR (item_kind = 'secret' AND length(CAST(field_manifest AS BLOB)) <= 8192)),
    created_by_kind TEXT NOT NULL CHECK (created_by_kind IN ('user', 'service_account', 'system')),
    created_by_id BLOB CHECK (created_by_id IS NULL OR length(created_by_id) = 16),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    UNIQUE (item_id, version_num),
    UNIQUE (tenant_id, item_id, id),
    CHECK ((outer_dek_id IS NULL AND outer_dek_epoch IS NULL) OR (outer_dek_id IS NOT NULL AND outer_dek_epoch IS NOT NULL AND outer_dek_epoch >= 1)),
    FOREIGN KEY (tenant_id, vault_id, item_id) REFERENCES vault_secrets_new(tenant_id, vault_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, item_id, item_kind) REFERENCES vault_secrets_new(tenant_id, id, item_kind) ON DELETE RESTRICT
);

INSERT INTO vault_secret_versions_new SELECT * FROM vault_secret_versions;

CREATE TABLE vault_key_meta_new (
    item_id BLOB PRIMARY KEY CHECK (length(item_id) = 16),
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    item_kind TEXT NOT NULL DEFAULT 'key' CHECK (item_kind = 'key'),
    key_usage TEXT NOT NULL CHECK (key_usage IN ('ssh', 'tls', 'signing', 'symmetric', 'age', 'pgp')),
    visibility TEXT NOT NULL CHECK (visibility IN ('public', 'private')),
    algorithm TEXT NOT NULL CHECK (length(algorithm) BETWEEN 1 AND 64),
    fingerprint TEXT NOT NULL CHECK (length(fingerprint) = 64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
    public_blob BLOB CHECK (public_blob IS NULL OR length(public_blob) <= 4096),
    comment TEXT CHECK (comment IS NULL OR length(CAST(comment AS BLOB)) <= 256),
    revoked_at TEXT CHECK (revoked_at IS NULL OR revoked_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    updated_at TEXT NOT NULL CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    row_version INTEGER NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    FOREIGN KEY (tenant_id, vault_id, item_id, item_kind) REFERENCES vault_secrets_new(tenant_id, vault_id, id, item_kind) ON DELETE RESTRICT
);

INSERT INTO vault_key_meta_new SELECT * FROM vault_key_meta;

CREATE TABLE vault_cert_meta_new (
    item_id BLOB PRIMARY KEY CHECK (length(item_id) = 16),
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    item_kind TEXT NOT NULL DEFAULT 'certificate' CHECK (item_kind = 'certificate'),
    encoding TEXT NOT NULL CHECK (encoding IN ('pem', 'der', 'openssh_cert')),
    fingerprint TEXT NOT NULL CHECK (length(fingerprint) = 64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
    subject TEXT NOT NULL CHECK (length(CAST(subject AS BLOB)) <= 512),
    issuer TEXT NOT NULL CHECK (length(CAST(issuer AS BLOB)) <= 512),
    serial TEXT NOT NULL CHECK (length(CAST(serial AS BLOB)) BETWEEN 1 AND 128),
    not_before TEXT NOT NULL CHECK (not_before GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    not_after TEXT NOT NULL CHECK (not_after GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    updated_at TEXT NOT NULL CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    FOREIGN KEY (tenant_id, vault_id, item_id, item_kind) REFERENCES vault_secrets_new(tenant_id, vault_id, id, item_kind) ON DELETE RESTRICT
);

INSERT INTO vault_cert_meta_new SELECT * FROM vault_cert_meta;

CREATE TABLE vault_login_index_new (
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    item_id BLOB NOT NULL CHECK (length(item_id) = 16),
    item_kind TEXT NOT NULL DEFAULT 'login' CHECK (item_kind = 'login'),
    dek_epoch INTEGER NOT NULL DEFAULT 1 CHECK (dek_epoch >= 1),
    match_kind TEXT NOT NULL CHECK (match_kind IN ('origin', 'etld1')),
    origin_hmac BLOB NOT NULL CHECK (length(origin_hmac) = 32),
    PRIMARY KEY (item_id, match_kind, origin_hmac),
    FOREIGN KEY (tenant_id, item_id, item_kind) REFERENCES vault_secrets_new(tenant_id, id, item_kind) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, item_id) REFERENCES vault_secrets_new(tenant_id, vault_id, id) ON DELETE RESTRICT
);

INSERT INTO vault_login_index_new SELECT * FROM vault_login_index;

CREATE TABLE vault_secret_links_new (
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    link_kind TEXT NOT NULL CHECK (link_kind IN ('cert_key', 'login_ssh_key', 'rotates_with')),
    source_id BLOB NOT NULL CHECK (length(source_id) = 16),
    source_kind TEXT NOT NULL CHECK (source_kind IN ('secret', 'login', 'key', 'certificate', 'note', 'passkey')),
    target_id BLOB NOT NULL CHECK (length(target_id) = 16),
    target_kind TEXT NOT NULL CHECK (target_kind IN ('secret', 'login', 'key', 'certificate', 'note', 'passkey')),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    PRIMARY KEY (tenant_id, link_kind, source_id, target_id),
    CHECK (source_id <> target_id),
    CHECK (link_kind <> 'cert_key' OR (source_kind = 'certificate' AND target_kind = 'key')),
    CHECK (link_kind <> 'login_ssh_key' OR (source_kind = 'login' AND target_kind = 'key')),
    FOREIGN KEY (tenant_id, source_id, source_kind) REFERENCES vault_secrets_new(tenant_id, id, item_kind) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, target_id, target_kind) REFERENCES vault_secrets_new(tenant_id, id, item_kind) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, source_id) REFERENCES vault_secrets_new(tenant_id, vault_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, target_id) REFERENCES vault_secrets_new(tenant_id, vault_id, id) ON DELETE RESTRICT
);

INSERT INTO vault_secret_links_new SELECT * FROM vault_secret_links;

CREATE TABLE vault_grant_new (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    scope_kind TEXT NOT NULL CHECK (scope_kind IN ('vault', 'folder', 'item')),
    folder_id BLOB CHECK (folder_id IS NULL OR length(folder_id) = 16),
    item_id BLOB CHECK (item_id IS NULL OR length(item_id) = 16),
    principal_kind TEXT NOT NULL CHECK (principal_kind IN ('user', 'group', 'service_account')),
    principal_id BLOB NOT NULL CHECK (length(principal_id) = 16),
    effect TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
    permissions TEXT NOT NULL CHECK (length(CAST(permissions AS BLOB)) BETWEEN 2 AND 1024),
    expires_at TEXT CHECK (expires_at IS NULL OR expires_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    granted_by_kind TEXT NOT NULL CHECK (granted_by_kind IN ('user', 'service_account', 'system')),
    granted_by_id BLOB CHECK (granted_by_id IS NULL OR length(granted_by_id) = 16),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    updated_at TEXT NOT NULL CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    revoked_at TEXT CHECK (revoked_at IS NULL OR revoked_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    CHECK (
        (scope_kind = 'vault' AND folder_id IS NULL AND item_id IS NULL) OR
        (scope_kind = 'folder' AND folder_id IS NOT NULL AND item_id IS NULL) OR
        (scope_kind = 'item' AND folder_id IS NULL AND item_id IS NOT NULL)
    ),
    FOREIGN KEY (tenant_id, vault_id) REFERENCES vault(tenant_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, folder_id) REFERENCES vault_folder(tenant_id, vault_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, item_id) REFERENCES vault_secrets_new(tenant_id, vault_id, id) ON DELETE RESTRICT
);

INSERT INTO vault_grant_new SELECT * FROM vault_grant;

DROP TRIGGER vault_encryption_mode_upgrade_check;
DROP TABLE vault_grant;
DROP TABLE vault_secret_links;
DROP TABLE vault_login_index;
DROP TABLE vault_cert_meta;
DROP TABLE vault_key_meta;
DROP TABLE vault_secret_versions;
DROP TABLE vault_secrets;

ALTER TABLE vault_secrets_new RENAME TO vault_secrets;
ALTER TABLE vault_secret_versions_new RENAME TO vault_secret_versions;
ALTER TABLE vault_key_meta_new RENAME TO vault_key_meta;
ALTER TABLE vault_cert_meta_new RENAME TO vault_cert_meta;
ALTER TABLE vault_login_index_new RENAME TO vault_login_index;
ALTER TABLE vault_secret_links_new RENAME TO vault_secret_links;
ALTER TABLE vault_grant_new RENAME TO vault_grant;

CREATE UNIQUE INDEX vault_secrets_path_live
    ON vault_secrets(tenant_id, vault_id, item_kind, path)
    WHERE deleted_at IS NULL;

CREATE INDEX vault_secrets_folder_live
    ON vault_secrets(tenant_id, vault_id, folder_id, item_kind)
    WHERE deleted_at IS NULL;

CREATE INDEX vault_secrets_dek_epoch
    ON vault_secrets(tenant_id, vault_id, dek_epoch);

CREATE INDEX vault_secrets_outer_dek_epoch
    ON vault_secrets(tenant_id, vault_id, outer_dek_epoch);

CREATE INDEX vault_secrets_updated
    ON vault_secrets(tenant_id, vault_id, updated_at);

CREATE INDEX vault_secrets_icon
    ON vault_secrets(tenant_id, vault_id, icon_id)
    WHERE icon_id IS NOT NULL;

CREATE TRIGGER vault_secrets_no_plaintext_title_in_e2ee_ins
BEFORE INSERT ON vault_secrets
WHEN NEW.title IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'plaintext title forbidden on client_e2ee_double vault')
    WHERE EXISTS (
        SELECT 1 FROM vault
        WHERE tenant_id = NEW.tenant_id
          AND id = NEW.vault_id
          AND encryption_mode = 'client_e2ee_double'
    );
END;

CREATE TRIGGER vault_secrets_no_plaintext_title_in_e2ee_upd
BEFORE UPDATE OF title, vault_id, tenant_id ON vault_secrets
WHEN NEW.title IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'plaintext title forbidden on client_e2ee_double vault')
    WHERE EXISTS (
        SELECT 1 FROM vault
        WHERE tenant_id = NEW.tenant_id
          AND id = NEW.vault_id
          AND encryption_mode = 'client_e2ee_double'
    );
END;

CREATE TRIGGER vault_secrets_outer_layer_ins
BEFORE INSERT ON vault_secrets
BEGIN
    SELECT RAISE(ABORT, 'outer_dek forbidden on offline_replica, local_single_user, or server_sealed')
    WHERE NEW.outer_dek_epoch IS NOT NULL
      AND (
          (SELECT store_kind FROM vault_meta WHERE singleton = 1) IN ('offline_replica', 'local_single_user')
          OR EXISTS (SELECT 1 FROM vault WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'server_sealed')
      );

    SELECT RAISE(ABORT, 'outer_dek required on server client_e2ee_double')
    WHERE NEW.outer_dek_epoch IS NULL
      AND (SELECT store_kind FROM vault_meta WHERE singleton = 1) = 'server'
      AND EXISTS (SELECT 1 FROM vault WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'client_e2ee_double');
END;

CREATE TRIGGER vault_secrets_outer_layer_upd
BEFORE UPDATE OF dek_epoch, outer_dek_epoch, vault_id, tenant_id ON vault_secrets
BEGIN
    SELECT RAISE(ABORT, 'outer_dek forbidden on offline_replica or local_single_user')
    WHERE NEW.outer_dek_epoch IS NOT NULL
      AND (SELECT store_kind FROM vault_meta WHERE singleton = 1) IN ('offline_replica', 'local_single_user');

    SELECT RAISE(ABORT, 'outer_dek required on server client_e2ee_double')
    WHERE NEW.outer_dek_epoch IS NULL
      AND (SELECT store_kind FROM vault_meta WHERE singleton = 1) = 'server'
      AND EXISTS (SELECT 1 FROM vault WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'client_e2ee_double');

    SELECT RAISE(ABORT, 'outer_dek forbidden on server_sealed outside upgrade')
    WHERE NEW.outer_dek_epoch IS NOT NULL
      AND (SELECT store_kind FROM vault_meta WHERE singleton = 1) = 'server'
      AND EXISTS (SELECT 1 FROM vault WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'server_sealed')
      AND (
          NEW.dek_epoch <= OLD.dek_epoch
          OR EXISTS (
              SELECT 1 FROM vault_key_slot
              WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.vault_id
                AND slot_layer = 'vault_dek' AND principal_kind = 'server_kek' AND status <> 'revoked'
          )
      );
END;

CREATE TRIGGER vault_secrets_icon_ref_ins
BEFORE INSERT ON vault_secrets
WHEN NEW.icon_id IS NOT NULL
  AND NEW.icon_id NOT IN (
      'dragon', 'shield', 'key', 'lock', 'ssh', 'cert', 'passkey', 'server',
      'db', 'cloud', 'globe', 'terminal', 'folder', 'note', 'card', 'tag'
  )
BEGIN
    SELECT RAISE(ABORT, 'unknown vault_secrets.icon_id')
    WHERE NOT EXISTS (
        SELECT 1 FROM vault_icons
        WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.vault_id AND id = NEW.icon_id
    );
END;

CREATE TRIGGER vault_secrets_icon_ref_upd
BEFORE UPDATE OF icon_id, vault_id, tenant_id ON vault_secrets
WHEN NEW.icon_id IS NOT NULL
  AND NEW.icon_id NOT IN (
      'dragon', 'shield', 'key', 'lock', 'ssh', 'cert', 'passkey', 'server',
      'db', 'cloud', 'globe', 'terminal', 'folder', 'note', 'card', 'tag'
  )
BEGIN
    SELECT RAISE(ABORT, 'unknown vault_secrets.icon_id')
    WHERE NOT EXISTS (
        SELECT 1 FROM vault_icons
        WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.vault_id AND id = NEW.icon_id
    );
END;

CREATE INDEX vault_secret_versions_history
    ON vault_secret_versions(item_id, version_num DESC, id DESC);

CREATE INDEX vault_secret_versions_dek_epoch
    ON vault_secret_versions(tenant_id, vault_id, dek_epoch);

CREATE INDEX vault_secret_versions_outer_dek_epoch
    ON vault_secret_versions(tenant_id, vault_id, outer_dek_epoch);

CREATE TRIGGER vault_secret_versions_no_manifest_in_e2ee_ins
BEFORE INSERT ON vault_secret_versions
WHEN NEW.field_manifest IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'field_manifest forbidden on client_e2ee_double vault')
    WHERE EXISTS (
        SELECT 1 FROM vault
        WHERE tenant_id = NEW.tenant_id
          AND id = NEW.vault_id
          AND encryption_mode = 'client_e2ee_double'
    );
END;

CREATE TRIGGER vault_secret_versions_no_manifest_in_e2ee_upd
BEFORE UPDATE OF field_manifest, vault_id, tenant_id ON vault_secret_versions
WHEN NEW.field_manifest IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'field_manifest forbidden on client_e2ee_double vault')
    WHERE EXISTS (
        SELECT 1 FROM vault
        WHERE tenant_id = NEW.tenant_id
          AND id = NEW.vault_id
          AND encryption_mode = 'client_e2ee_double'
    );
END;

CREATE TRIGGER vault_secret_versions_outer_layer_ins
BEFORE INSERT ON vault_secret_versions
BEGIN
    SELECT RAISE(ABORT, 'outer_dek forbidden on offline_replica, local_single_user, or server_sealed')
    WHERE (NEW.outer_dek_id IS NOT NULL OR NEW.outer_dek_epoch IS NOT NULL)
      AND (
          (SELECT store_kind FROM vault_meta WHERE singleton = 1) IN ('offline_replica', 'local_single_user')
          OR EXISTS (SELECT 1 FROM vault WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'server_sealed')
      );

    SELECT RAISE(ABORT, 'outer_dek required on server client_e2ee_double')
    WHERE (NEW.outer_dek_id IS NULL OR NEW.outer_dek_epoch IS NULL)
      AND (SELECT store_kind FROM vault_meta WHERE singleton = 1) = 'server'
      AND EXISTS (SELECT 1 FROM vault WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'client_e2ee_double');
END;

CREATE TRIGGER vault_secret_versions_outer_layer_upd
BEFORE UPDATE OF dek_epoch, outer_dek_id, outer_dek_epoch, vault_id, tenant_id ON vault_secret_versions
BEGIN
    SELECT RAISE(ABORT, 'outer_dek forbidden on offline_replica or local_single_user')
    WHERE (NEW.outer_dek_id IS NOT NULL OR NEW.outer_dek_epoch IS NOT NULL)
      AND (SELECT store_kind FROM vault_meta WHERE singleton = 1) IN ('offline_replica', 'local_single_user');

    SELECT RAISE(ABORT, 'outer_dek required on server client_e2ee_double')
    WHERE (NEW.outer_dek_id IS NULL OR NEW.outer_dek_epoch IS NULL)
      AND (SELECT store_kind FROM vault_meta WHERE singleton = 1) = 'server'
      AND EXISTS (SELECT 1 FROM vault WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'client_e2ee_double');

    SELECT RAISE(ABORT, 'outer_dek forbidden on server_sealed outside upgrade')
    WHERE (NEW.outer_dek_id IS NOT NULL OR NEW.outer_dek_epoch IS NOT NULL)
      AND (SELECT store_kind FROM vault_meta WHERE singleton = 1) = 'server'
      AND EXISTS (SELECT 1 FROM vault WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'server_sealed')
      AND (
          NEW.dek_epoch <= OLD.dek_epoch
          OR EXISTS (
              SELECT 1 FROM vault_key_slot
              WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.vault_id
                AND slot_layer = 'vault_dek' AND principal_kind = 'server_kek' AND status <> 'revoked'
          )
      );
END;

CREATE INDEX vault_key_meta_fingerprint
    ON vault_key_meta(tenant_id, vault_id, key_usage, fingerprint);

CREATE INDEX vault_cert_meta_fingerprint
    ON vault_cert_meta(tenant_id, vault_id, fingerprint);

CREATE INDEX vault_cert_meta_expiry
    ON vault_cert_meta(tenant_id, not_after);

CREATE INDEX vault_login_index_lookup
    ON vault_login_index(tenant_id, vault_id, match_kind, origin_hmac, dek_epoch);

CREATE INDEX vault_login_index_dek_epoch
    ON vault_login_index(tenant_id, vault_id, dek_epoch);

CREATE UNIQUE INDEX vault_secret_links_cert_one_key
    ON vault_secret_links(tenant_id, source_id)
    WHERE link_kind = 'cert_key';

CREATE INDEX vault_secret_links_target
    ON vault_secret_links(tenant_id, target_id, link_kind);

CREATE INDEX vault_grant_principal
    ON vault_grant(tenant_id, vault_id, principal_kind, principal_id)
    WHERE revoked_at IS NULL;

CREATE INDEX vault_grant_scope
    ON vault_grant(tenant_id, vault_id, scope_kind, folder_id, item_id)
    WHERE revoked_at IS NULL;

ALTER TABLE vault_folder
    ADD COLUMN icon_id TEXT CHECK (icon_id IS NULL OR length(CAST(icon_id AS BLOB)) BETWEEN 1 AND 64);

CREATE INDEX vault_folder_icon
    ON vault_folder(tenant_id, vault_id, icon_id)
    WHERE icon_id IS NOT NULL;

CREATE TRIGGER vault_folder_icon_ref_ins
BEFORE INSERT ON vault_folder
WHEN NEW.icon_id IS NOT NULL
  AND NEW.icon_id NOT IN (
      'dragon', 'shield', 'key', 'lock', 'ssh', 'cert', 'passkey', 'server',
      'db', 'cloud', 'globe', 'terminal', 'folder', 'note', 'card', 'tag'
  )
BEGIN
    SELECT RAISE(ABORT, 'unknown vault_folder.icon_id')
    WHERE NOT EXISTS (
        SELECT 1 FROM vault_icons
        WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.vault_id AND id = NEW.icon_id
    );
END;

CREATE TRIGGER vault_folder_icon_ref_upd
BEFORE UPDATE OF icon_id, vault_id, tenant_id ON vault_folder
WHEN NEW.icon_id IS NOT NULL
  AND NEW.icon_id NOT IN (
      'dragon', 'shield', 'key', 'lock', 'ssh', 'cert', 'passkey', 'server',
      'db', 'cloud', 'globe', 'terminal', 'folder', 'note', 'card', 'tag'
  )
BEGIN
    SELECT RAISE(ABORT, 'unknown vault_folder.icon_id')
    WHERE NOT EXISTS (
        SELECT 1 FROM vault_icons
        WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.vault_id AND id = NEW.icon_id
    );
END;

CREATE TRIGGER vault_icons_no_delete_in_use
BEFORE DELETE ON vault_icons
BEGIN
    SELECT RAISE(ABORT, 'cannot delete vault_icons row referenced by vault_secrets or vault_folder')
    WHERE EXISTS (
        SELECT 1 FROM vault_secrets
        WHERE tenant_id = OLD.tenant_id AND vault_id = OLD.vault_id
          AND icon_id = OLD.id AND icon_id IS NOT NULL
    )
    OR EXISTS (
        SELECT 1 FROM vault_folder
        WHERE tenant_id = OLD.tenant_id AND vault_id = OLD.vault_id
          AND icon_id = OLD.id AND icon_id IS NOT NULL
    );
END;

CREATE TABLE vault_change_log_new (
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    sync_seq INTEGER NOT NULL CHECK (sync_seq >= 1),
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    folder_id BLOB CHECK (folder_id IS NULL OR length(folder_id) = 16),
    entity_kind TEXT NOT NULL CHECK (entity_kind IN (
        'vault', 'folder', 'key_slot', 'item', 'item_version', 'item_link', 'grant',
        'file', 'icon', 'tag', 'agent_policy'
    )),
    entity_id BLOB NOT NULL CHECK (length(entity_id) = 16),
    item_kind TEXT CHECK (item_kind IS NULL OR item_kind IN ('secret', 'login', 'key', 'certificate', 'note', 'passkey')),
    op TEXT NOT NULL CHECK (op IN ('upsert', 'trash', 'restore', 'delete')),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    PRIMARY KEY (vault_id, sync_seq),
    FOREIGN KEY (tenant_id, vault_id) REFERENCES vault(tenant_id, id) ON DELETE RESTRICT
);

INSERT INTO vault_change_log_new SELECT * FROM vault_change_log;
DROP TABLE vault_change_log;
ALTER TABLE vault_change_log_new RENAME TO vault_change_log;

CREATE INDEX vault_change_log_entity
    ON vault_change_log(tenant_id, vault_id, entity_kind, entity_id);

CREATE TABLE vault_secret_tags (
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    item_id BLOB NOT NULL CHECK (length(item_id) = 16),
    tag_key TEXT NOT NULL CHECK (
        length(CAST(tag_key AS BLOB)) BETWEEN 1 AND 64
        AND instr(tag_key, '=') = 0
        AND instr(CAST(tag_key AS BLOB), X'00') = 0
        AND tag_key NOT GLOB ('*[' || char(1) || '-' || char(31) || char(127) || ']*')
    ),
    has_value INTEGER NOT NULL DEFAULT 0 CHECK (has_value IN (0, 1)),
    tag_value TEXT NOT NULL DEFAULT '' CHECK (
        length(CAST(tag_value AS BLOB)) <= 128
        AND (has_value = 1 OR tag_value = '')
        AND instr(CAST(tag_value AS BLOB), X'00') = 0
        AND tag_value NOT GLOB ('*[' || char(1) || '-' || char(31) || char(127) || ']*')
    ),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    PRIMARY KEY (tenant_id, vault_id, item_id, tag_key),
    FOREIGN KEY (tenant_id, vault_id, item_id) REFERENCES vault_secrets(tenant_id, vault_id, id) ON DELETE RESTRICT
);

CREATE INDEX vault_secret_tags_lookup
    ON vault_secret_tags(tenant_id, vault_id, tag_key, has_value, tag_value);

CREATE TRIGGER vault_secret_tags_no_e2ee_server_ins
BEFORE INSERT ON vault_secret_tags
BEGIN
    SELECT RAISE(ABORT, 'plaintext tags forbidden on server client_e2ee_double vault')
    WHERE (SELECT store_kind FROM vault_meta WHERE singleton = 1) = 'server'
      AND EXISTS (
          SELECT 1 FROM vault
          WHERE tenant_id = NEW.tenant_id
            AND id = NEW.vault_id
            AND encryption_mode = 'client_e2ee_double'
      );
END;

CREATE TRIGGER vault_secret_tags_no_e2ee_server_upd
BEFORE UPDATE ON vault_secret_tags
BEGIN
    SELECT RAISE(ABORT, 'plaintext tags forbidden on server client_e2ee_double vault')
    WHERE (SELECT store_kind FROM vault_meta WHERE singleton = 1) = 'server'
      AND EXISTS (
          SELECT 1 FROM vault
          WHERE tenant_id = NEW.tenant_id
            AND id = NEW.vault_id
            AND encryption_mode = 'client_e2ee_double'
      );
END;

CREATE TABLE vault_secret_files (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    item_id BLOB NOT NULL CHECK (length(item_id) = 16),
    dek_id BLOB NOT NULL CHECK (length(dek_id) = 16),
    dek_epoch INTEGER NOT NULL CHECK (dek_epoch >= 1),
    outer_dek_id BLOB CHECK (outer_dek_id IS NULL OR length(outer_dek_id) = 16),
    outer_dek_epoch INTEGER CHECK (outer_dek_epoch IS NULL OR outer_dek_epoch >= 1),
    meta_cipher BLOB NOT NULL CHECK (length(meta_cipher) >= 73),
    ciphertext BLOB NOT NULL CHECK (length(ciphertext) BETWEEN 73 AND 16779400),
    plaintext_size INTEGER NOT NULL CHECK (plaintext_size BETWEEN 0 AND 16777216),
    created_by_kind TEXT NOT NULL CHECK (created_by_kind IN ('user', 'service_account', 'system')),
    created_by_id BLOB CHECK (created_by_id IS NULL OR length(created_by_id) = 16),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    CHECK ((outer_dek_id IS NULL AND outer_dek_epoch IS NULL) OR (outer_dek_id IS NOT NULL AND outer_dek_epoch IS NOT NULL AND outer_dek_epoch >= 1)),
    FOREIGN KEY (tenant_id, vault_id, item_id) REFERENCES vault_secrets(tenant_id, vault_id, id) ON DELETE RESTRICT
);

CREATE INDEX vault_secret_files_item
    ON vault_secret_files(tenant_id, vault_id, item_id, created_at);

CREATE INDEX vault_secret_files_dek_epoch
    ON vault_secret_files(tenant_id, vault_id, dek_epoch);

CREATE INDEX vault_secret_files_outer_dek_epoch
    ON vault_secret_files(tenant_id, vault_id, outer_dek_epoch);

CREATE TRIGGER vault_secret_files_outer_layer_ins
BEFORE INSERT ON vault_secret_files
BEGIN
    SELECT RAISE(ABORT, 'outer_dek forbidden on offline_replica, local_single_user, or server_sealed')
    WHERE (NEW.outer_dek_id IS NOT NULL OR NEW.outer_dek_epoch IS NOT NULL)
      AND (
          (SELECT store_kind FROM vault_meta WHERE singleton = 1) IN ('offline_replica', 'local_single_user')
          OR EXISTS (SELECT 1 FROM vault WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'server_sealed')
      );

    SELECT RAISE(ABORT, 'outer_dek required on server client_e2ee_double')
    WHERE (NEW.outer_dek_id IS NULL OR NEW.outer_dek_epoch IS NULL)
      AND (SELECT store_kind FROM vault_meta WHERE singleton = 1) = 'server'
      AND EXISTS (SELECT 1 FROM vault WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'client_e2ee_double');
END;

CREATE TRIGGER vault_secret_files_outer_layer_upd
BEFORE UPDATE OF dek_epoch, outer_dek_id, outer_dek_epoch, vault_id, tenant_id ON vault_secret_files
BEGIN
    SELECT RAISE(ABORT, 'outer_dek forbidden on offline_replica or local_single_user')
    WHERE (NEW.outer_dek_id IS NOT NULL OR NEW.outer_dek_epoch IS NOT NULL)
      AND (SELECT store_kind FROM vault_meta WHERE singleton = 1) IN ('offline_replica', 'local_single_user');

    SELECT RAISE(ABORT, 'outer_dek required on server client_e2ee_double')
    WHERE (NEW.outer_dek_id IS NULL OR NEW.outer_dek_epoch IS NULL)
      AND (SELECT store_kind FROM vault_meta WHERE singleton = 1) = 'server'
      AND EXISTS (SELECT 1 FROM vault WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'client_e2ee_double');

    SELECT RAISE(ABORT, 'outer_dek forbidden on server_sealed outside upgrade')
    WHERE (NEW.outer_dek_id IS NOT NULL OR NEW.outer_dek_epoch IS NOT NULL)
      AND (SELECT store_kind FROM vault_meta WHERE singleton = 1) = 'server'
      AND EXISTS (SELECT 1 FROM vault WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'server_sealed')
      AND (
          NEW.dek_epoch <= OLD.dek_epoch
          OR EXISTS (
              SELECT 1 FROM vault_key_slot
              WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.vault_id
                AND slot_layer = 'vault_dek' AND principal_kind = 'server_kek' AND status <> 'revoked'
          )
      );
END;

CREATE TABLE vault_passkey_index (
    item_id BLOB NOT NULL CHECK (length(item_id) = 16),
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    item_kind TEXT NOT NULL DEFAULT 'passkey' CHECK (item_kind = 'passkey'),
    dek_epoch INTEGER NOT NULL DEFAULT 1 CHECK (dek_epoch >= 1),
    rp_id_hmac BLOB NOT NULL CHECK (length(rp_id_hmac) = 32),
    cred_id_hmac BLOB NOT NULL CHECK (length(cred_id_hmac) = 32),
    PRIMARY KEY (tenant_id, vault_id, item_id, cred_id_hmac),
    FOREIGN KEY (tenant_id, item_id, item_kind) REFERENCES vault_secrets(tenant_id, id, item_kind) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, item_id) REFERENCES vault_secrets(tenant_id, vault_id, id) ON DELETE RESTRICT
);

CREATE INDEX vault_passkey_index_lookup
    ON vault_passkey_index(tenant_id, vault_id, rp_id_hmac, dek_epoch);

CREATE INDEX vault_passkey_index_dek_epoch
    ON vault_passkey_index(tenant_id, vault_id, dek_epoch);

CREATE TABLE vault_agent_policy (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    name TEXT NOT NULL CHECK (
        length(CAST(name AS BLOB)) BETWEEN 1 AND 128
        AND instr(CAST(name AS BLOB), X'00') = 0
        AND name NOT GLOB ('*[' || char(1) || '-' || char(31) || char(127) || ']*')
    ),
    description TEXT CHECK (
        description IS NULL
        OR (
            length(CAST(description AS BLOB)) <= 512
            AND instr(CAST(description AS BLOB), X'00') = 0
            AND description NOT GLOB ('*[' || char(1) || '-' || char(31) || char(127) || ']*')
        )
    ),
    effect TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
    folder_id BLOB CHECK (folder_id IS NULL OR length(folder_id) = 16),
    include_subfolders INTEGER NOT NULL DEFAULT 0 CHECK (include_subfolders IN (0, 1)),
    item_id BLOB CHECK (item_id IS NULL OR length(item_id) = 16),
    path_pattern TEXT CHECK (path_pattern IS NULL OR length(CAST(path_pattern AS BLOB)) BETWEEN 1 AND 1024),
    tag_key TEXT CHECK (tag_key IS NULL OR (length(CAST(tag_key AS BLOB)) BETWEEN 1 AND 64 AND instr(tag_key, '=') = 0 AND instr(CAST(tag_key AS BLOB), X'00') = 0)),
    tag_value TEXT CHECK (tag_value IS NULL OR (length(CAST(tag_value AS BLOB)) <= 128 AND instr(CAST(tag_value AS BLOB), X'00') = 0)),
    allowed_fields TEXT NOT NULL CHECK (length(CAST(allowed_fields AS BLOB)) BETWEEN 2 AND 16384),
    can_use INTEGER NOT NULL CHECK (can_use IN (0, 1)),
    can_read_meta INTEGER NOT NULL CHECK (can_read_meta IN (0, 1)),
    can_reveal INTEGER NOT NULL CHECK (can_reveal IN (0, 1)),
    can_write INTEGER NOT NULL CHECK (can_write IN (0, 1)),
    allowed_commands TEXT NOT NULL CHECK (length(CAST(allowed_commands AS BLOB)) BETWEEN 2 AND 16384),
    priority INTEGER NOT NULL DEFAULT 0,
    disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    updated_at TEXT NOT NULL CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    revoked_at TEXT CHECK (revoked_at IS NULL OR revoked_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    row_version INTEGER NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    CHECK (tag_value IS NULL OR tag_key IS NOT NULL),
    FOREIGN KEY (tenant_id, vault_id) REFERENCES vault(tenant_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, folder_id) REFERENCES vault_folder(tenant_id, vault_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, item_id) REFERENCES vault_secrets(tenant_id, vault_id, id) ON DELETE RESTRICT
);

CREATE INDEX vault_agent_policy_vault
    ON vault_agent_policy(tenant_id, vault_id, created_at);

CREATE INDEX vault_agent_policy_item
    ON vault_agent_policy(tenant_id, vault_id, item_id)
    WHERE item_id IS NOT NULL;

CREATE INDEX vault_agent_policy_folder
    ON vault_agent_policy(tenant_id, vault_id, folder_id)
    WHERE folder_id IS NOT NULL;

CREATE INDEX vault_agent_policy_active_lookup
    ON vault_agent_policy(tenant_id, vault_id, effect)
    WHERE revoked_at IS NULL;

CREATE TRIGGER vault_agent_policy_immutable
BEFORE UPDATE ON vault_agent_policy
WHEN NEW.id <> OLD.id
  OR NEW.tenant_id <> OLD.tenant_id
  OR NEW.vault_id <> OLD.vault_id
  OR IFNULL(NEW.folder_id, X'') <> IFNULL(OLD.folder_id, X'')
  OR IFNULL(NEW.item_id, X'') <> IFNULL(OLD.item_id, X'')
  OR NEW.effect <> OLD.effect
  OR NEW.created_at <> OLD.created_at
BEGIN
    SELECT RAISE(ABORT, 'vault_agent_policy identity and effect are immutable');
END;

CREATE TRIGGER vault_agent_policy_no_unrevoke
BEFORE UPDATE ON vault_agent_policy
WHEN OLD.revoked_at IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'cannot clear or alter revoked vault_agent_policy');
END;

CREATE TRIGGER vault_agent_policy_no_delete
BEFORE DELETE ON vault_agent_policy
BEGIN
    SELECT RAISE(ABORT, 'cannot delete vault_agent_policy row; revoke instead');
END;

CREATE TABLE vault_agent_token (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    label TEXT NOT NULL CHECK (
        length(CAST(label AS BLOB)) BETWEEN 1 AND 128
        AND instr(CAST(label AS BLOB), X'00') = 0
        AND label NOT GLOB ('*[' || char(1) || '-' || char(31) || char(127) || ']*')
    ),
    token_prefix TEXT NOT NULL CHECK (
        length(token_prefix) = 16
        AND token_prefix GLOB 'vgc_*'
        AND substr(token_prefix, 5) NOT GLOB '*[^A-Za-z0-9_-]*'
    ),
    token_hash BLOB NOT NULL CHECK (length(token_hash) = 32),
    policy_ids TEXT NOT NULL CHECK (length(CAST(policy_ids AS BLOB)) BETWEEN 38 AND 2048),
    expires_at TEXT CHECK (expires_at IS NULL OR expires_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    max_uses INTEGER CHECK (max_uses IS NULL OR max_uses >= 1),
    used_count INTEGER NOT NULL DEFAULT 0 CHECK (used_count >= 0 AND (max_uses IS NULL OR used_count <= max_uses)),
    last_used_at TEXT CHECK (last_used_at IS NULL OR last_used_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    revoked_at TEXT CHECK (revoked_at IS NULL OR revoked_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    row_version INTEGER NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    CHECK (expires_at IS NULL OR expires_at > created_at),
    FOREIGN KEY (tenant_id, vault_id) REFERENCES vault(tenant_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX vault_agent_token_prefix
    ON vault_agent_token(token_prefix);

CREATE INDEX vault_agent_token_vault
    ON vault_agent_token(tenant_id, vault_id, created_at);

CREATE TRIGGER vault_agent_token_immutable
BEFORE UPDATE ON vault_agent_token
WHEN NEW.id <> OLD.id
  OR NEW.tenant_id <> OLD.tenant_id
  OR NEW.vault_id <> OLD.vault_id
  OR NEW.token_prefix <> OLD.token_prefix
  OR NEW.token_hash <> OLD.token_hash
  OR NEW.policy_ids <> OLD.policy_ids
  OR NEW.expires_at IS NOT OLD.expires_at
  OR NEW.max_uses IS NOT OLD.max_uses
  OR NEW.created_at <> OLD.created_at
  OR NEW.used_count < OLD.used_count
BEGIN
    SELECT RAISE(ABORT, 'vault_agent_token identity fields are immutable and used_count cannot decrease');
END;

CREATE TRIGGER vault_agent_token_no_unrevoke
BEFORE UPDATE ON vault_agent_token
WHEN OLD.revoked_at IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'cannot clear or alter revoked vault_agent_token');
END;

CREATE TRIGGER vault_agent_token_no_delete
BEFORE DELETE ON vault_agent_token
BEGIN
    SELECT RAISE(ABORT, 'cannot delete vault_agent_token row');
END;

CREATE TABLE vault_local_factor_hint (
    slot_id BLOB NOT NULL CHECK (length(slot_id) = 16),
    factor_idx INTEGER NOT NULL CHECK (factor_idx BETWEEN 0 AND 7),
    factor_kind TEXT NOT NULL CHECK (factor_kind IN ('fido2_hmac_secret', 'os_keyring', 'yubikey_challenge')),
    hint_json TEXT NOT NULL CHECK (
        length(CAST(hint_json AS BLOB)) BETWEEN 2 AND 1024
        AND instr(CAST(hint_json AS BLOB), X'00') = 0
        AND hint_json NOT GLOB ('*[' || char(1) || '-' || char(31) || char(127) || ']*')
    ),
    updated_at TEXT NOT NULL CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    PRIMARY KEY (slot_id, factor_idx),
    FOREIGN KEY (slot_id) REFERENCES vault_local_unlock_slot(id) ON DELETE RESTRICT
);

CREATE TRIGGER vault_encryption_mode_upgrade_check
BEFORE UPDATE OF encryption_mode ON vault
WHEN OLD.encryption_mode = 'server_sealed' AND NEW.encryption_mode = 'client_e2ee_double'
BEGIN
    SELECT RAISE(ABORT, 'upgrade requires server store, clean re-encrypted state, slots, and sync_seq reset')
    WHERE (SELECT store_kind FROM vault_meta WHERE singleton = 1) <> 'server'
       OR NEW.outer_dek_id IS NULL
       OR NEW.outer_dek_epoch IS NULL
       OR NEW.current_dek_epoch <= OLD.current_dek_epoch
       OR NEW.sync_seq <= OLD.sync_seq
       OR NEW.min_sync_seq <> NEW.sync_seq
       OR EXISTS (
           SELECT 1 FROM vault_secrets
           WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
             AND (title IS NOT NULL OR dek_epoch <> NEW.current_dek_epoch OR outer_dek_epoch IS NULL OR outer_dek_epoch <> NEW.outer_dek_epoch)
       )
       OR EXISTS (
           SELECT 1 FROM vault_folder
           WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
             AND (dek_epoch <> NEW.current_dek_epoch OR outer_dek_epoch IS NULL OR outer_dek_epoch <> NEW.outer_dek_epoch)
       )
       OR EXISTS (
           SELECT 1 FROM vault_secret_versions
           WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
             AND (field_manifest IS NOT NULL OR dek_id <> NEW.current_dek_id OR dek_epoch <> NEW.current_dek_epoch OR outer_dek_id IS NULL OR outer_dek_id <> NEW.outer_dek_id OR outer_dek_epoch IS NULL OR outer_dek_epoch <> NEW.outer_dek_epoch)
       )
       OR EXISTS (
           SELECT 1 FROM vault_secret_files
           WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
             AND (dek_id <> NEW.current_dek_id OR dek_epoch <> NEW.current_dek_epoch OR outer_dek_id IS NULL OR outer_dek_id <> NEW.outer_dek_id OR outer_dek_epoch IS NULL OR outer_dek_epoch <> NEW.outer_dek_epoch)
       )
       OR EXISTS (
           SELECT 1 FROM vault_login_index
           WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
             AND dek_epoch <> NEW.current_dek_epoch
       )
       OR EXISTS (
           SELECT 1 FROM vault_passkey_index
           WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
             AND dek_epoch <> NEW.current_dek_epoch
       )
       OR EXISTS (
           SELECT 1 FROM vault_secret_tags
           WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
       )
       OR EXISTS (
           SELECT 1 FROM vault_icons
           WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
             AND kind = 'custom_png'
       )
       OR EXISTS (
           SELECT 1 FROM vault_key_slot
           WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
             AND slot_layer = 'vault_dek' AND principal_kind = 'server_kek' AND status <> 'revoked'
       )
       OR NOT EXISTS (
           SELECT 1 FROM vault_key_slot
           WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
             AND slot_layer = 'outer_server_dek' AND principal_kind = 'server_kek'
             AND dek_id = NEW.outer_dek_id AND dek_epoch = NEW.outer_dek_epoch AND status = 'active'
       )
       OR NOT EXISTS (
           SELECT 1 FROM vault_key_slot
           WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
             AND slot_layer = 'vault_dek' AND principal_kind IN ('user', 'service_account', 'org_escrow', 'recovery', 'local_mk')
             AND dek_id = NEW.current_dek_id AND dek_epoch = NEW.current_dek_epoch AND status = 'active'
       )
       OR (
           EXISTS (
               SELECT 1 FROM vault_encryption_policy p
               WHERE p.tenant_id = NEW.tenant_id AND p.scope_kind = 'tenant' AND p.scope_id = NEW.tenant_id
                 AND (
                     (NEW.owner_kind IN ('tenant', 'service_account') AND p.require_org_escrow = 1)
                     OR (NEW.owner_kind = 'user' AND p.require_escrow_on_user_vaults = 1)
                 )
           )
           AND NOT EXISTS (
               SELECT 1 FROM vault_key_slot s
               JOIN vault_principal_key k ON k.tenant_id = s.tenant_id AND k.id = s.recipient_key_id
               WHERE s.tenant_id = NEW.tenant_id AND s.vault_id = NEW.id
                 AND s.slot_layer = 'vault_dek' AND s.principal_kind = 'org_escrow' AND s.principal_id = NEW.tenant_id
                 AND s.dek_id = NEW.current_dek_id AND s.dek_epoch = NEW.current_dek_epoch AND s.status = 'active'
                 AND k.status = 'active' AND (k.expires_at IS NULL OR k.expires_at > NEW.updated_at)
           )
       );
END;

UPDATE vault_meta
SET schema_version = 2,
    min_reader_version = 2,
    updated_at = strftime('%Y-%m-%dT%H:%M:%f000000Z', 'now')
WHERE singleton = 1;
