-- Vaelsguard SQLite Schema v1 (neotales-dbapi / neotales-migration-sqlite)
-- Zero hard FKs into auth_* tables. All UUIDs are 16-byte big-endian UUIDv7.
-- All timestamps are 9-digit UTC RFC3339 floored to microsecond resolution (*000Z).

CREATE TABLE vault_meta (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    schema_version INTEGER NOT NULL CHECK (schema_version >= 1),
    min_reader_version INTEGER NOT NULL CHECK (min_reader_version >= 1 AND min_reader_version <= schema_version),
    store_kind TEXT NOT NULL CHECK (store_kind IN ('server', 'offline_replica', 'local_single_user')),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    updated_at TEXT NOT NULL CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z')
);

INSERT INTO vault_meta (singleton, schema_version, min_reader_version, store_kind, created_at, updated_at)
VALUES (1, 1, 1, 'server', strftime('%Y-%m-%dT%H:%M:%f000000Z', 'now'), strftime('%Y-%m-%dT%H:%M:%f000000Z', 'now'));

CREATE TABLE vault_encryption_policy (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    scope_kind TEXT NOT NULL CHECK (scope_kind IN ('tenant', 'user')),
    scope_id BLOB NOT NULL CHECK (length(scope_id) = 16),
    mode_policy TEXT NOT NULL DEFAULT 'allow_choice'
        CHECK (mode_policy IN ('allow_choice', 'require_client_e2ee', 'require_server_sealed')),
    default_mode TEXT NOT NULL DEFAULT 'server_sealed'
        CHECK (default_mode IN ('server_sealed', 'client_e2ee_double')),
    enforce_on_user_vaults INTEGER NOT NULL DEFAULT 0 CHECK (enforce_on_user_vaults IN (0, 1)),
    require_org_escrow INTEGER NOT NULL DEFAULT 0 CHECK (require_org_escrow IN (0, 1)),
    require_escrow_on_user_vaults INTEGER NOT NULL DEFAULT 0 CHECK (require_escrow_on_user_vaults IN (0, 1)),
    block_unmigrated_writes INTEGER NOT NULL DEFAULT 0 CHECK (block_unmigrated_writes IN (0, 1)),
    block_dirty_epoch_writes INTEGER NOT NULL DEFAULT 0 CHECK (block_dirty_epoch_writes IN (0, 1)),
    updated_by_kind TEXT NOT NULL CHECK (updated_by_kind IN ('user', 'service_account', 'system')),
    updated_by_id BLOB CHECK (updated_by_id IS NULL OR length(updated_by_id) = 16),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    updated_at TEXT NOT NULL CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    row_version INTEGER NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    UNIQUE (tenant_id, scope_kind, scope_id),
    CHECK (scope_kind <> 'tenant' OR scope_id = tenant_id),
    CHECK (scope_kind = 'tenant' OR (enforce_on_user_vaults = 0 AND require_org_escrow = 0 AND require_escrow_on_user_vaults = 0 AND block_unmigrated_writes = 0 AND block_dirty_epoch_writes = 0)),
    CHECK (
        mode_policy = 'allow_choice'
        OR (mode_policy = 'require_client_e2ee' AND default_mode = 'client_e2ee_double')
        OR (mode_policy = 'require_server_sealed' AND default_mode = 'server_sealed')
    )
);

CREATE TABLE vault_org_ca (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    ca_level TEXT NOT NULL CHECK (ca_level IN ('root', 'intermediate')),
    parent_ca_id BLOB CHECK (parent_ca_id IS NULL OR (length(parent_ca_id) = 16 AND parent_ca_id <> id)),
    ca_pub_ed25519 BLOB NOT NULL CHECK (length(ca_pub_ed25519) = 32),
    cert_der BLOB NOT NULL CHECK (length(cert_der) BETWEEN 64 AND 16384),
    cert_sha256 BLOB NOT NULL CHECK (length(cert_sha256) = 32),
    serial TEXT NOT NULL CHECK (length(serial) BETWEEN 1 AND 64 AND serial NOT GLOB '*[^0-9a-f]*'),
    subject TEXT NOT NULL CHECK (length(CAST(subject AS BLOB)) BETWEEN 1 AND 512),
    not_before TEXT NOT NULL CHECK (not_before GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    not_after TEXT NOT NULL CHECK (not_after GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    cross_signed_by_ca_id BLOB CHECK (cross_signed_by_ca_id IS NULL OR (length(cross_signed_by_ca_id) = 16 AND cross_signed_by_ca_id <> id)),
    cross_cert_der BLOB CHECK (cross_cert_der IS NULL OR length(cross_cert_der) BETWEEN 64 AND 16384),
    latest_crl_seq INTEGER NOT NULL DEFAULT 0 CHECK (latest_crl_seq >= 0),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'rotated', 'revoked')),
    created_by_kind TEXT NOT NULL CHECK (created_by_kind IN ('user', 'service_account', 'system')),
    created_by_id BLOB CHECK (created_by_id IS NULL OR length(created_by_id) = 16),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    updated_at TEXT NOT NULL CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    revoked_at TEXT CHECK (revoked_at IS NULL OR revoked_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    row_version INTEGER NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, cert_sha256),
    CHECK (not_before < not_after),
    CHECK ((ca_level = 'root' AND parent_ca_id IS NULL) OR (ca_level = 'intermediate' AND parent_ca_id IS NOT NULL)),
    CHECK ((cross_signed_by_ca_id IS NULL AND cross_cert_der IS NULL) OR (cross_signed_by_ca_id IS NOT NULL AND cross_cert_der IS NOT NULL AND ca_level = 'root')),
    FOREIGN KEY (tenant_id, parent_ca_id) REFERENCES vault_org_ca(tenant_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, cross_signed_by_ca_id) REFERENCES vault_org_ca(tenant_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX vault_org_ca_active_root
    ON vault_org_ca(tenant_id)
    WHERE ca_level = 'root' AND status = 'active';

CREATE TRIGGER vault_org_ca_ins_refs
BEFORE INSERT ON vault_org_ca
BEGIN
    SELECT RAISE(ABORT, 'cross_signed_by_ca_id must reference non-revoked root CA')
    WHERE NEW.cross_signed_by_ca_id IS NOT NULL
      AND NOT EXISTS (
          SELECT 1 FROM vault_org_ca
          WHERE tenant_id = NEW.tenant_id AND id = NEW.cross_signed_by_ca_id
            AND ca_level = 'root' AND status <> 'revoked'
      );

    SELECT RAISE(ABORT, 'parent_ca_id must reference non-revoked CA')
    WHERE NEW.parent_ca_id IS NOT NULL
      AND NOT EXISTS (
          SELECT 1 FROM vault_org_ca
          WHERE tenant_id = NEW.tenant_id AND id = NEW.parent_ca_id
            AND status <> 'revoked'
      );
END;

CREATE TRIGGER vault_org_ca_immutable_fields
BEFORE UPDATE ON vault_org_ca
BEGIN
    SELECT RAISE(ABORT, 'vault_org_ca identity and certificate fields are immutable')
    WHERE NEW.tenant_id <> OLD.tenant_id
       OR NEW.ca_level <> OLD.ca_level
       OR NEW.parent_ca_id IS NOT OLD.parent_ca_id
       OR NEW.ca_pub_ed25519 <> OLD.ca_pub_ed25519
       OR NEW.cert_der <> OLD.cert_der
       OR NEW.cert_sha256 <> OLD.cert_sha256
       OR NEW.serial <> OLD.serial
       OR NEW.subject <> OLD.subject
       OR NEW.not_before <> OLD.not_before
       OR NEW.not_after <> OLD.not_after
       OR NEW.cross_signed_by_ca_id IS NOT OLD.cross_signed_by_ca_id
       OR NEW.cross_cert_der IS NOT OLD.cross_cert_der;

    SELECT RAISE(ABORT, 'revoked CA cannot be un-revoked')
    WHERE OLD.status = 'revoked' AND NEW.status <> 'revoked';

    SELECT RAISE(ABORT, 'latest_crl_seq cannot decrease')
    WHERE NEW.latest_crl_seq < OLD.latest_crl_seq;
END;

CREATE TABLE vault_org_ca_crl (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    ca_id BLOB NOT NULL CHECK (length(ca_id) = 16),
    crl_seq INTEGER NOT NULL CHECK (crl_seq >= 1),
    crl_der BLOB NOT NULL CHECK (length(crl_der) BETWEEN 64 AND 1048576),
    crl_sha256 BLOB NOT NULL CHECK (length(crl_sha256) = 32),
    this_update TEXT NOT NULL CHECK (this_update GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    next_update TEXT NOT NULL CHECK (next_update GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    UNIQUE (tenant_id, ca_id, crl_seq),
    CHECK (this_update < next_update),
    FOREIGN KEY (tenant_id, ca_id) REFERENCES vault_org_ca(tenant_id, id) ON DELETE RESTRICT
);

CREATE TRIGGER vault_org_ca_crl_monotonic
BEFORE INSERT ON vault_org_ca_crl
BEGIN
    SELECT RAISE(ABORT, 'crl_seq must strictly exceed vault_org_ca.latest_crl_seq')
    WHERE EXISTS (
        SELECT 1 FROM vault_org_ca
        WHERE tenant_id = NEW.tenant_id AND id = NEW.ca_id AND latest_crl_seq >= NEW.crl_seq
    );
END;

CREATE TRIGGER vault_org_ca_crl_advance_seq
AFTER INSERT ON vault_org_ca_crl
BEGIN
    UPDATE vault_org_ca
       SET latest_crl_seq = NEW.crl_seq,
           updated_at = NEW.created_at,
           row_version = row_version + 1
     WHERE tenant_id = NEW.tenant_id AND id = NEW.ca_id;
END;

CREATE TRIGGER vault_org_ca_crl_no_update
BEFORE UPDATE ON vault_org_ca_crl
BEGIN
    SELECT RAISE(ABORT, 'vault_org_ca_crl is append-only');
END;

CREATE TRIGGER vault_org_ca_crl_no_delete
BEFORE DELETE ON vault_org_ca_crl
BEGIN
    SELECT RAISE(ABORT, 'vault_org_ca_crl is append-only');
END;

CREATE TABLE vault_principal_key (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    principal_kind TEXT NOT NULL CHECK (principal_kind IN ('user', 'service_account', 'org_escrow')),
    principal_id BLOB NOT NULL CHECK (length(principal_id) = 16),
    key_epoch INTEGER NOT NULL DEFAULT 1 CHECK (key_epoch >= 1),
    device_label TEXT CHECK (device_label IS NULL OR length(CAST(device_label AS BLOB)) BETWEEN 1 AND 128),
    identity_pub BLOB NOT NULL CHECK (length(identity_pub) = 32),
    encryption_pub BLOB NOT NULL CHECK (length(encryption_pub) = 32),
    self_sig BLOB NOT NULL CHECK (length(self_sig) = 64),
    prev_key_id BLOB CHECK (prev_key_id IS NULL OR (length(prev_key_id) = 16 AND prev_key_id <> id)),
    prev_key_sig BLOB CHECK (prev_key_sig IS NULL OR length(prev_key_sig) = 64),
    delegating_key_id BLOB CHECK (delegating_key_id IS NULL OR (length(delegating_key_id) = 16 AND delegating_key_id <> id)),
    delegating_sig BLOB CHECK (delegating_sig IS NULL OR length(delegating_sig) = 64),
    ca_id BLOB CHECK (ca_id IS NULL OR length(ca_id) = 16),
    cert_serial TEXT CHECK (cert_serial IS NULL OR (length(cert_serial) BETWEEN 1 AND 64 AND cert_serial NOT GLOB '*[^0-9a-f]*')),
    cert_der BLOB CHECK (cert_der IS NULL OR length(cert_der) BETWEEN 64 AND 16384),
    cert_sha256 BLOB CHECK (cert_sha256 IS NULL OR length(cert_sha256) = 32),
    cert_not_before TEXT CHECK (cert_not_before IS NULL OR cert_not_before GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    cert_not_after TEXT CHECK (cert_not_after IS NULL OR cert_not_after GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    encrypted_private_bundle BLOB CHECK (encrypted_private_bundle IS NULL OR length(encrypted_private_bundle) >= 135),
    expires_at TEXT CHECK (expires_at IS NULL OR expires_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'rotated', 'revoked')),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    updated_at TEXT NOT NULL CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    revoked_at TEXT CHECK (revoked_at IS NULL OR revoked_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    revoked_reason TEXT CHECK (revoked_reason IS NULL OR length(CAST(revoked_reason AS BLOB)) <= 128),
    row_version INTEGER NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, principal_kind, principal_id, id),
    CHECK (principal_kind = 'user' OR encrypted_private_bundle IS NULL),
    CHECK (principal_kind <> 'org_escrow' OR principal_id = tenant_id),
    CHECK (expires_at IS NULL OR expires_at > created_at),
    CHECK ((prev_key_id IS NULL AND prev_key_sig IS NULL) OR (prev_key_id IS NOT NULL AND prev_key_sig IS NOT NULL)),
    CHECK ((delegating_key_id IS NULL AND delegating_sig IS NULL) OR (delegating_key_id IS NOT NULL AND delegating_sig IS NOT NULL)),
    CHECK (
        (ca_id IS NULL AND cert_serial IS NULL AND cert_der IS NULL AND cert_sha256 IS NULL AND cert_not_before IS NULL AND cert_not_after IS NULL)
        OR (ca_id IS NOT NULL AND cert_serial IS NOT NULL AND cert_der IS NOT NULL AND cert_sha256 IS NOT NULL AND cert_not_before IS NOT NULL AND cert_not_after IS NOT NULL AND cert_not_before < cert_not_after)
    ),
    FOREIGN KEY (tenant_id, principal_kind, principal_id, prev_key_id) REFERENCES vault_principal_key(tenant_id, principal_kind, principal_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, principal_kind, principal_id, delegating_key_id) REFERENCES vault_principal_key(tenant_id, principal_kind, principal_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, ca_id) REFERENCES vault_org_ca(tenant_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX vault_principal_key_cert_serial_uniq
    ON vault_principal_key(tenant_id, ca_id, cert_serial)
    WHERE ca_id IS NOT NULL;

CREATE UNIQUE INDEX vault_principal_key_prev_uniq
    ON vault_principal_key(tenant_id, prev_key_id)
    WHERE prev_key_id IS NOT NULL;

CREATE INDEX vault_principal_key_lookup
    ON vault_principal_key(tenant_id, principal_kind, principal_id, status);

CREATE TRIGGER vault_principal_key_chain_guard_ins
BEFORE INSERT ON vault_principal_key
BEGIN
    SELECT RAISE(ABORT, 'cannot rotate from revoked key')
    WHERE NEW.prev_key_id IS NOT NULL
      AND EXISTS (
          SELECT 1 FROM vault_principal_key
          WHERE tenant_id = NEW.tenant_id AND id = NEW.prev_key_id AND status = 'revoked'
      );

    SELECT RAISE(ABORT, 'delegating_key_id must reference active non-revoked key')
    WHERE NEW.delegating_key_id IS NOT NULL
      AND NOT EXISTS (
          SELECT 1 FROM vault_principal_key
          WHERE tenant_id = NEW.tenant_id AND id = NEW.delegating_key_id AND status = 'active'
      );
END;

CREATE TRIGGER vault_principal_key_immutable_fields
BEFORE UPDATE ON vault_principal_key
BEGIN
    SELECT RAISE(ABORT, 'vault_principal_key cryptographic and certificate fields are immutable')
    WHERE NEW.tenant_id <> OLD.tenant_id
       OR NEW.principal_kind <> OLD.principal_kind
       OR NEW.principal_id <> OLD.principal_id
       OR NEW.key_epoch <> OLD.key_epoch
       OR NEW.identity_pub <> OLD.identity_pub
       OR NEW.encryption_pub <> OLD.encryption_pub
       OR NEW.self_sig <> OLD.self_sig
       OR NEW.prev_key_id IS NOT OLD.prev_key_id
       OR NEW.prev_key_sig IS NOT OLD.prev_key_sig
       OR NEW.delegating_key_id IS NOT OLD.delegating_key_id
       OR NEW.delegating_sig IS NOT OLD.delegating_sig
       OR NEW.ca_id IS NOT OLD.ca_id
       OR NEW.cert_serial IS NOT OLD.cert_serial
       OR NEW.cert_der IS NOT OLD.cert_der
       OR NEW.cert_sha256 IS NOT OLD.cert_sha256
       OR NEW.cert_not_before IS NOT OLD.cert_not_before
       OR NEW.cert_not_after IS NOT OLD.cert_not_after;
END;

CREATE TRIGGER vault_principal_key_no_unrevoke
BEFORE UPDATE OF status ON vault_principal_key
WHEN OLD.status = 'revoked' AND NEW.status <> 'revoked'
BEGIN
    SELECT RAISE(ABORT, 'revoked principal key cannot be un-revoked');
END;

CREATE TABLE vault (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_kind TEXT NOT NULL DEFAULT 'shared' CHECK (vault_kind IN ('personal', 'shared', 'service')),
    owner_kind TEXT NOT NULL CHECK (owner_kind IN ('tenant', 'user', 'service_account')),
    owner_id BLOB NOT NULL CHECK (length(owner_id) = 16),
    slug TEXT NOT NULL CHECK (
        length(slug) BETWEEN 1 AND 64
        AND slug NOT GLOB '*[^a-z0-9-]*'
        AND substr(slug, 1, 1) <> '-'
        AND substr(slug, length(slug), 1) <> '-'
    ),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
    description TEXT CHECK (description IS NULL OR length(description) <= 512),
    encryption_mode TEXT NOT NULL CHECK (encryption_mode IN ('server_sealed', 'client_e2ee_double')),
    current_dek_id BLOB NOT NULL CHECK (length(current_dek_id) = 16),
    current_dek_epoch INTEGER NOT NULL DEFAULT 1 CHECK (current_dek_epoch >= 1),
    outer_dek_id BLOB CHECK (outer_dek_id IS NULL OR length(outer_dek_id) = 16),
    outer_dek_epoch INTEGER CHECK (outer_dek_epoch IS NULL OR outer_dek_epoch >= 1),
    rekey_required INTEGER NOT NULL DEFAULT 0 CHECK (rekey_required IN (0, 1)),
    sync_seq INTEGER NOT NULL DEFAULT 0 CHECK (sync_seq >= 0),
    min_sync_seq INTEGER NOT NULL DEFAULT 0 CHECK (min_sync_seq >= 0 AND min_sync_seq <= sync_seq),
    created_by_kind TEXT NOT NULL CHECK (created_by_kind IN ('user', 'service_account', 'system')),
    created_by_id BLOB CHECK (created_by_id IS NULL OR length(created_by_id) = 16),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    updated_at TEXT NOT NULL CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    deleted_at TEXT CHECK (deleted_at IS NULL OR deleted_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    row_version INTEGER NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    UNIQUE (tenant_id, id),
    CHECK (owner_kind <> 'tenant' OR owner_id = tenant_id),
    CHECK ((outer_dek_id IS NULL AND outer_dek_epoch IS NULL) OR (outer_dek_id IS NOT NULL AND outer_dek_epoch >= 1)),
    CHECK (encryption_mode <> 'server_sealed' OR (outer_dek_id IS NULL AND outer_dek_epoch IS NULL AND rekey_required = 0))
);

CREATE UNIQUE INDEX vault_slug_live
    ON vault(tenant_id, slug)
    WHERE deleted_at IS NULL;

CREATE INDEX vault_tenant_live
    ON vault(tenant_id, deleted_at, updated_at);

CREATE INDEX vault_tenant_owner
    ON vault(tenant_id, owner_kind, owner_id)
    WHERE deleted_at IS NULL;

CREATE TRIGGER vault_owner_immutable
BEFORE UPDATE OF owner_kind, owner_id, tenant_id ON vault
WHEN NEW.owner_kind <> OLD.owner_kind OR NEW.owner_id <> OLD.owner_id OR NEW.tenant_id <> OLD.tenant_id
BEGIN
    SELECT RAISE(ABORT, 'vault.owner_kind, owner_id, and tenant_id are immutable');
END;

CREATE TRIGGER vault_outer_dek_store_mode_ins
BEFORE INSERT ON vault
BEGIN
    SELECT RAISE(ABORT, 'offline_replica or local_single_user vault must not carry outer_dek')
    WHERE (SELECT store_kind FROM vault_meta WHERE singleton = 1) IN ('offline_replica', 'local_single_user')
      AND (NEW.outer_dek_id IS NOT NULL OR NEW.outer_dek_epoch IS NOT NULL);

    SELECT RAISE(ABORT, 'server client_e2ee_double vault requires outer_dek')
    WHERE (SELECT store_kind FROM vault_meta WHERE singleton = 1) = 'server'
      AND NEW.encryption_mode = 'client_e2ee_double'
      AND (NEW.outer_dek_id IS NULL OR NEW.outer_dek_epoch IS NULL);
END;

CREATE TRIGGER vault_outer_dek_store_mode_upd
BEFORE UPDATE OF encryption_mode, outer_dek_id, outer_dek_epoch ON vault
BEGIN
    SELECT RAISE(ABORT, 'offline_replica or local_single_user vault must not carry outer_dek')
    WHERE (SELECT store_kind FROM vault_meta WHERE singleton = 1) IN ('offline_replica', 'local_single_user')
      AND (NEW.outer_dek_id IS NOT NULL OR NEW.outer_dek_epoch IS NOT NULL);

    SELECT RAISE(ABORT, 'server client_e2ee_double vault requires outer_dek')
    WHERE (SELECT store_kind FROM vault_meta WHERE singleton = 1) = 'server'
      AND NEW.encryption_mode = 'client_e2ee_double'
      AND (NEW.outer_dek_id IS NULL OR NEW.outer_dek_epoch IS NULL);
END;

CREATE TRIGGER vault_encryption_mode_no_downgrade
BEFORE UPDATE OF encryption_mode ON vault
WHEN OLD.encryption_mode = 'client_e2ee_double' AND NEW.encryption_mode <> 'client_e2ee_double'
BEGIN
    SELECT RAISE(ABORT, 'vault.encryption_mode downgrade forbidden');
END;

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
           SELECT 1 FROM vault_login_index
           WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
             AND dek_epoch <> NEW.current_dek_epoch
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

CREATE TABLE vault_folder (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    parent_id BLOB CHECK (parent_id IS NULL OR (length(parent_id) = 16 AND parent_id <> id)),
    label_cipher BLOB NOT NULL CHECK (length(label_cipher) >= 73),
    dek_epoch INTEGER NOT NULL DEFAULT 1 CHECK (dek_epoch >= 1),
    outer_dek_epoch INTEGER CHECK (outer_dek_epoch IS NULL OR outer_dek_epoch >= 1),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    updated_at TEXT NOT NULL CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    deleted_at TEXT CHECK (deleted_at IS NULL OR deleted_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    row_version INTEGER NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    UNIQUE (tenant_id, vault_id, id),
    FOREIGN KEY (tenant_id, vault_id) REFERENCES vault(tenant_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, parent_id) REFERENCES vault_folder(tenant_id, vault_id, id) ON DELETE RESTRICT
);

CREATE INDEX vault_folder_tree
    ON vault_folder(tenant_id, vault_id, parent_id)
    WHERE deleted_at IS NULL;

CREATE INDEX vault_folder_dek_epoch
    ON vault_folder(tenant_id, vault_id, dek_epoch);

CREATE INDEX vault_folder_outer_dek_epoch
    ON vault_folder(tenant_id, vault_id, outer_dek_epoch);

CREATE TRIGGER vault_folder_outer_layer_ins
BEFORE INSERT ON vault_folder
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

CREATE TRIGGER vault_folder_outer_layer_upd
BEFORE UPDATE OF dek_epoch, outer_dek_epoch, vault_id, tenant_id ON vault_folder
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

CREATE TABLE vault_key_slot (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    slot_layer TEXT NOT NULL DEFAULT 'vault_dek' CHECK (slot_layer IN ('vault_dek', 'outer_server_dek')),
    dek_id BLOB NOT NULL CHECK (length(dek_id) = 16),
    dek_epoch INTEGER NOT NULL CHECK (dek_epoch >= 1),
    principal_kind TEXT NOT NULL CHECK (principal_kind IN ('user', 'service_account', 'org_escrow', 'server_kek', 'recovery', 'local_mk')),
    principal_id BLOB NOT NULL CHECK (length(principal_id) = 16),
    recipient_key_id BLOB CHECK (recipient_key_id IS NULL OR length(recipient_key_id) = 16),
    wrapped_dek BLOB NOT NULL CHECK (length(wrapped_dek) >= 62),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'rotated', 'revoked')),
    expires_at TEXT CHECK (expires_at IS NULL OR expires_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    updated_at TEXT NOT NULL CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    revoked_at TEXT CHECK (revoked_at IS NULL OR revoked_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    row_version INTEGER NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    CHECK (slot_layer <> 'outer_server_dek' OR principal_kind = 'server_kek'),
    CHECK (
        (principal_kind IN ('user', 'service_account', 'org_escrow') AND recipient_key_id IS NOT NULL AND slot_layer = 'vault_dek')
        OR (principal_kind IN ('server_kek', 'recovery', 'local_mk') AND recipient_key_id IS NULL)
    ),
    FOREIGN KEY (tenant_id, vault_id) REFERENCES vault(tenant_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, principal_kind, principal_id, recipient_key_id)
        REFERENCES vault_principal_key(tenant_id, principal_kind, principal_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX vault_key_slot_active_keyed_uniq
    ON vault_key_slot(tenant_id, vault_id, slot_layer, dek_epoch, principal_kind, principal_id, recipient_key_id)
    WHERE status = 'active' AND recipient_key_id IS NOT NULL;

CREATE UNIQUE INDEX vault_key_slot_active_unkeyed_uniq
    ON vault_key_slot(tenant_id, vault_id, slot_layer, dek_epoch, principal_kind, principal_id)
    WHERE status = 'active' AND recipient_key_id IS NULL;

CREATE INDEX vault_key_slot_epoch_lookup
    ON vault_key_slot(tenant_id, vault_id, slot_layer, dek_epoch, status);

CREATE INDEX vault_key_slot_principal_lookup
    ON vault_key_slot(tenant_id, principal_kind, principal_id, status);

CREATE TRIGGER vault_key_slot_no_server_kek_in_e2ee_ins
BEFORE INSERT ON vault_key_slot
WHEN NEW.slot_layer = 'vault_dek' AND NEW.principal_kind = 'server_kek' AND NEW.status <> 'revoked'
BEGIN
    SELECT RAISE(ABORT, 'vault_dek server_kek slot forbidden on client_e2ee_double vault')
    WHERE EXISTS (
        SELECT 1 FROM vault
        WHERE tenant_id = NEW.tenant_id
          AND id = NEW.vault_id
          AND encryption_mode = 'client_e2ee_double'
    );
END;

CREATE TRIGGER vault_key_slot_no_server_kek_in_e2ee_upd
BEFORE UPDATE OF vault_id, tenant_id, slot_layer, principal_kind, status ON vault_key_slot
WHEN NEW.slot_layer = 'vault_dek' AND NEW.principal_kind = 'server_kek' AND NEW.status <> 'revoked'
BEGIN
    SELECT RAISE(ABORT, 'vault_dek server_kek slot forbidden on client_e2ee_double vault')
    WHERE EXISTS (
        SELECT 1 FROM vault
        WHERE tenant_id = NEW.tenant_id
          AND id = NEW.vault_id
          AND encryption_mode = 'client_e2ee_double'
    );
END;

CREATE TRIGGER vault_key_slot_outer_layer_guard_ins
BEFORE INSERT ON vault_key_slot
WHEN NEW.slot_layer = 'outer_server_dek'
BEGIN
    SELECT RAISE(ABORT, 'outer_server_dek slot forbidden on offline_replica or local_single_user')
    WHERE (SELECT store_kind FROM vault_meta WHERE singleton = 1) IN ('offline_replica', 'local_single_user');

    SELECT RAISE(ABORT, 'outer_server_dek slot forbidden on server_sealed outside upgrade')
    WHERE EXISTS (
        SELECT 1 FROM vault
        WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'server_sealed'
    )
    AND EXISTS (
        SELECT 1 FROM vault_key_slot
        WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.vault_id
          AND slot_layer = 'vault_dek' AND principal_kind = 'server_kek' AND status <> 'revoked'
    );
END;

CREATE TRIGGER vault_key_slot_outer_layer_guard_upd
BEFORE UPDATE OF vault_id, tenant_id, slot_layer ON vault_key_slot
WHEN NEW.slot_layer = 'outer_server_dek'
BEGIN
    SELECT RAISE(ABORT, 'outer_server_dek slot forbidden on offline_replica or local_single_user')
    WHERE (SELECT store_kind FROM vault_meta WHERE singleton = 1) IN ('offline_replica', 'local_single_user');

    SELECT RAISE(ABORT, 'outer_server_dek slot forbidden on server_sealed outside upgrade')
    WHERE EXISTS (
        SELECT 1 FROM vault
        WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'server_sealed'
    )
    AND EXISTS (
        SELECT 1 FROM vault_key_slot
        WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.vault_id
          AND slot_layer = 'vault_dek' AND principal_kind = 'server_kek' AND status <> 'revoked'
    );
END;

CREATE TRIGGER vault_key_slot_no_unrevoke
BEFORE UPDATE OF status ON vault_key_slot
WHEN OLD.status = 'revoked' AND NEW.status <> 'revoked'
BEGIN
    SELECT RAISE(ABORT, 'revoked key slot cannot be un-revoked');
END;

CREATE TRIGGER vault_key_slot_no_delete_revoked
BEFORE DELETE ON vault_key_slot
WHEN OLD.status = 'revoked'
BEGIN
    SELECT RAISE(ABORT, 'revoked key slot cannot be deleted');
END;

CREATE TRIGGER vault_key_slot_escrow_guard_upd
BEFORE UPDATE ON vault_key_slot
WHEN OLD.slot_layer = 'vault_dek'
 AND OLD.principal_kind = 'org_escrow'
 AND OLD.status = 'active'
 AND (
     NEW.status <> 'active'
     OR NEW.slot_layer <> OLD.slot_layer
     OR NEW.principal_kind <> OLD.principal_kind
     OR NEW.principal_id <> OLD.principal_id
     OR NEW.tenant_id <> OLD.tenant_id
     OR NEW.vault_id <> OLD.vault_id
     OR NEW.dek_epoch <> OLD.dek_epoch
 )
BEGIN
    SELECT RAISE(ABORT, 'cannot deactivate sole active org_escrow slot while policy requires escrow')
    WHERE EXISTS (
        SELECT 1 FROM vault v
        JOIN vault_encryption_policy p
          ON p.tenant_id = v.tenant_id AND p.scope_kind = 'tenant' AND p.scope_id = v.tenant_id
        WHERE v.tenant_id = OLD.tenant_id AND v.id = OLD.vault_id
          AND v.encryption_mode = 'client_e2ee_double'
          AND v.current_dek_epoch = OLD.dek_epoch
          AND (
              (v.owner_kind IN ('tenant', 'service_account') AND p.require_org_escrow = 1)
              OR (v.owner_kind = 'user' AND p.require_escrow_on_user_vaults = 1)
          )
    )
    AND NOT EXISTS (
        SELECT 1 FROM vault_key_slot s2
        JOIN vault_principal_key k2 ON k2.tenant_id = s2.tenant_id AND k2.id = s2.recipient_key_id
        WHERE s2.tenant_id = OLD.tenant_id AND s2.vault_id = OLD.vault_id
          AND s2.id <> OLD.id
          AND s2.slot_layer = 'vault_dek' AND s2.principal_kind = 'org_escrow'
          AND s2.principal_id = OLD.tenant_id AND s2.dek_epoch = OLD.dek_epoch
          AND s2.status = 'active' AND k2.status = 'active'
    )
    AND NOT (
        NEW.status = 'revoked'
        AND NEW.slot_layer = OLD.slot_layer
        AND NEW.principal_kind = OLD.principal_kind
        AND NEW.principal_id = OLD.principal_id
        AND NEW.tenant_id = OLD.tenant_id
        AND NEW.vault_id = OLD.vault_id
        AND NEW.dek_epoch = OLD.dek_epoch
        AND EXISTS (
            SELECT 1 FROM vault_principal_key k
            WHERE k.tenant_id = OLD.tenant_id AND k.id = OLD.recipient_key_id AND k.status = 'revoked'
        )
    );
END;

CREATE TRIGGER vault_key_slot_escrow_guard_del
BEFORE DELETE ON vault_key_slot
WHEN OLD.slot_layer = 'vault_dek'
 AND OLD.principal_kind = 'org_escrow'
 AND OLD.status = 'active'
BEGIN
    SELECT RAISE(ABORT, 'cannot delete sole active org_escrow slot while policy requires escrow')
    WHERE EXISTS (
        SELECT 1 FROM vault v
        JOIN vault_encryption_policy p
          ON p.tenant_id = v.tenant_id AND p.scope_kind = 'tenant' AND p.scope_id = v.tenant_id
        WHERE v.tenant_id = OLD.tenant_id AND v.id = OLD.vault_id
          AND v.encryption_mode = 'client_e2ee_double'
          AND v.current_dek_epoch = OLD.dek_epoch
          AND (
              (v.owner_kind IN ('tenant', 'service_account') AND p.require_org_escrow = 1)
              OR (v.owner_kind = 'user' AND p.require_escrow_on_user_vaults = 1)
          )
    )
    AND NOT EXISTS (
        SELECT 1 FROM vault_key_slot s2
        JOIN vault_principal_key k2 ON k2.tenant_id = s2.tenant_id AND k2.id = s2.recipient_key_id
        WHERE s2.tenant_id = OLD.tenant_id AND s2.vault_id = OLD.vault_id
          AND s2.id <> OLD.id
          AND s2.slot_layer = 'vault_dek' AND s2.principal_kind = 'org_escrow'
          AND s2.principal_id = OLD.tenant_id AND s2.dek_epoch = OLD.dek_epoch
          AND s2.status = 'active' AND k2.status = 'active'
    );
END;

CREATE TABLE vault_secrets (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    folder_id BLOB CHECK (folder_id IS NULL OR length(folder_id) = 16),
    item_kind TEXT NOT NULL CHECK (item_kind IN ('secret', 'login', 'key', 'certificate', 'note')),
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

CREATE TABLE vault_secret_versions (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    item_id BLOB NOT NULL CHECK (length(item_id) = 16),
    item_kind TEXT NOT NULL CHECK (item_kind IN ('secret', 'login', 'key', 'certificate', 'note')),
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
    CHECK ((outer_dek_id IS NULL AND outer_dek_epoch IS NULL) OR (outer_dek_id IS NOT NULL AND outer_dek_epoch >= 1)),
    FOREIGN KEY (tenant_id, vault_id, item_id) REFERENCES vault_secrets(tenant_id, vault_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, item_id, item_kind) REFERENCES vault_secrets(tenant_id, id, item_kind) ON DELETE RESTRICT
);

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

CREATE TABLE vault_key_meta (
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
    FOREIGN KEY (tenant_id, vault_id, item_id, item_kind) REFERENCES vault_secrets(tenant_id, vault_id, id, item_kind) ON DELETE RESTRICT
);

CREATE INDEX vault_key_meta_fingerprint
    ON vault_key_meta(tenant_id, vault_id, key_usage, fingerprint);

CREATE TABLE vault_cert_meta (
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
    FOREIGN KEY (tenant_id, vault_id, item_id, item_kind) REFERENCES vault_secrets(tenant_id, vault_id, id, item_kind) ON DELETE RESTRICT
);

CREATE INDEX vault_cert_meta_fingerprint
    ON vault_cert_meta(tenant_id, vault_id, fingerprint);

CREATE INDEX vault_cert_meta_expiry
    ON vault_cert_meta(tenant_id, not_after);

CREATE TABLE vault_login_index (
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    item_id BLOB NOT NULL CHECK (length(item_id) = 16),
    item_kind TEXT NOT NULL DEFAULT 'login' CHECK (item_kind = 'login'),
    dek_epoch INTEGER NOT NULL DEFAULT 1 CHECK (dek_epoch >= 1),
    match_kind TEXT NOT NULL CHECK (match_kind IN ('origin', 'etld1')),
    origin_hmac BLOB NOT NULL CHECK (length(origin_hmac) = 32),
    PRIMARY KEY (item_id, match_kind, origin_hmac),
    FOREIGN KEY (tenant_id, item_id, item_kind) REFERENCES vault_secrets(tenant_id, id, item_kind) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, item_id) REFERENCES vault_secrets(tenant_id, vault_id, id) ON DELETE RESTRICT
);

CREATE INDEX vault_login_index_lookup
    ON vault_login_index(tenant_id, vault_id, match_kind, origin_hmac, dek_epoch);

CREATE INDEX vault_login_index_dek_epoch
    ON vault_login_index(tenant_id, vault_id, dek_epoch);

CREATE TABLE vault_secret_links (
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    link_kind TEXT NOT NULL CHECK (link_kind IN ('cert_key', 'login_ssh_key', 'rotates_with')),
    source_id BLOB NOT NULL CHECK (length(source_id) = 16),
    source_kind TEXT NOT NULL CHECK (source_kind IN ('secret', 'login', 'key', 'certificate', 'note')),
    target_id BLOB NOT NULL CHECK (length(target_id) = 16),
    target_kind TEXT NOT NULL CHECK (target_kind IN ('secret', 'login', 'key', 'certificate', 'note')),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    PRIMARY KEY (tenant_id, link_kind, source_id, target_id),
    CHECK (source_id <> target_id),
    CHECK (link_kind <> 'cert_key' OR (source_kind = 'certificate' AND target_kind = 'key')),
    CHECK (link_kind <> 'login_ssh_key' OR (source_kind = 'login' AND target_kind = 'key')),
    FOREIGN KEY (tenant_id, source_id, source_kind) REFERENCES vault_secrets(tenant_id, id, item_kind) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, target_id, target_kind) REFERENCES vault_secrets(tenant_id, id, item_kind) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, source_id) REFERENCES vault_secrets(tenant_id, vault_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, target_id) REFERENCES vault_secrets(tenant_id, vault_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX vault_secret_links_cert_one_key
    ON vault_secret_links(tenant_id, source_id)
    WHERE link_kind = 'cert_key';

CREATE INDEX vault_secret_links_target
    ON vault_secret_links(tenant_id, target_id, link_kind);

CREATE TABLE vault_grant (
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
    FOREIGN KEY (tenant_id, vault_id, item_id) REFERENCES vault_secrets(tenant_id, vault_id, id) ON DELETE RESTRICT
);

CREATE INDEX vault_grant_principal
    ON vault_grant(tenant_id, vault_id, principal_kind, principal_id)
    WHERE revoked_at IS NULL;

CREATE INDEX vault_grant_scope
    ON vault_grant(tenant_id, vault_id, scope_kind, folder_id, item_id)
    WHERE revoked_at IS NULL;

CREATE TABLE vault_audit (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    chain_scope BLOB NOT NULL CHECK (length(chain_scope) = 16),
    chain_seq INTEGER NOT NULL CHECK (chain_seq >= 1),
    tenant_id BLOB CHECK (tenant_id IS NULL OR length(tenant_id) = 16),
    vault_id BLOB CHECK (vault_id IS NULL OR length(vault_id) = 16),
    actor_kind TEXT NOT NULL CHECK (actor_kind IN ('user', 'service_account', 'system', 'anonymous')),
    actor_id BLOB CHECK (actor_id IS NULL OR length(actor_id) = 16),
    token_id BLOB CHECK (token_id IS NULL OR length(token_id) = 16),
    action TEXT NOT NULL CHECK (length(CAST(action AS BLOB)) BETWEEN 1 AND 128),
    subject_kind TEXT CHECK (subject_kind IS NULL OR length(CAST(subject_kind AS BLOB)) <= 64),
    subject_id BLOB CHECK (subject_id IS NULL OR length(subject_id) = 16),
    outcome TEXT NOT NULL CHECK (outcome IN ('ok', 'denied', 'error')),
    ip TEXT CHECK (ip IS NULL OR length(CAST(ip AS BLOB)) <= 64),
    user_agent TEXT CHECK (user_agent IS NULL OR length(CAST(user_agent AS BLOB)) <= 512),
    detail_code TEXT CHECK (detail_code IS NULL OR length(CAST(detail_code AS BLOB)) <= 64),
    prev_hash BLOB NOT NULL CHECK (length(prev_hash) = 32),
    entry_hash BLOB NOT NULL CHECK (length(entry_hash) = 32),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    UNIQUE (chain_scope, chain_seq),
    CHECK (
        (tenant_id IS NULL AND chain_scope = X'00000000000000000000000000000000') OR
        (tenant_id IS NOT NULL AND chain_scope = tenant_id)
    )
);

CREATE INDEX vault_audit_tenant_time
    ON vault_audit(tenant_id, created_at DESC, id DESC);

CREATE INDEX vault_audit_vault_time
    ON vault_audit(vault_id, created_at DESC, id DESC);

CREATE TRIGGER vault_audit_chain_guard_ins
BEFORE INSERT ON vault_audit
BEGIN
    SELECT RAISE(ABORT, 'vault_audit.chain_seq must be monotonic per chain_scope')
    WHERE NEW.chain_seq <> COALESCE((SELECT MAX(chain_seq) FROM vault_audit WHERE chain_scope = NEW.chain_scope), 0) + 1;

    SELECT RAISE(ABORT, 'vault_audit.prev_hash must match previous entry_hash or 32 zero bytes')
    WHERE (
        NEW.chain_seq = 1
        AND NEW.prev_hash <> X'0000000000000000000000000000000000000000000000000000000000000000'
    )
    OR (
        NEW.chain_seq > 1
        AND NEW.prev_hash <> (
            SELECT entry_hash FROM vault_audit
            WHERE chain_scope = NEW.chain_scope AND chain_seq = NEW.chain_seq - 1
        )
    );
END;

CREATE TRIGGER vault_audit_no_update
BEFORE UPDATE ON vault_audit
BEGIN
    SELECT RAISE(ABORT, 'vault_audit is append-only');
END;

CREATE TRIGGER vault_audit_no_delete
BEFORE DELETE ON vault_audit
BEGIN
    SELECT RAISE(ABORT, 'vault_audit is append-only');
END;

CREATE TABLE vault_change_log (
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    sync_seq INTEGER NOT NULL CHECK (sync_seq >= 1),
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    folder_id BLOB CHECK (folder_id IS NULL OR length(folder_id) = 16),
    entity_kind TEXT NOT NULL CHECK (entity_kind IN ('vault', 'folder', 'key_slot', 'item', 'item_version', 'item_link', 'grant')),
    entity_id BLOB NOT NULL CHECK (length(entity_id) = 16),
    item_kind TEXT CHECK (item_kind IS NULL OR item_kind IN ('secret', 'login', 'key', 'certificate', 'note')),
    op TEXT NOT NULL CHECK (op IN ('upsert', 'trash', 'restore', 'delete')),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    PRIMARY KEY (vault_id, sync_seq),
    FOREIGN KEY (tenant_id, vault_id) REFERENCES vault(tenant_id, id) ON DELETE RESTRICT
);

CREATE INDEX vault_change_log_entity
    ON vault_change_log(tenant_id, vault_id, entity_kind, entity_id);

CREATE TABLE vault_sync_cursor (
    tenant_id BLOB NOT NULL CHECK (length(tenant_id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    device_id BLOB NOT NULL CHECK (length(device_id) = 16),
    last_sync_seq INTEGER NOT NULL DEFAULT 0 CHECK (last_sync_seq >= 0),
    last_synced_at TEXT NOT NULL CHECK (last_synced_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    PRIMARY KEY (tenant_id, vault_id, device_id),
    FOREIGN KEY (tenant_id, vault_id) REFERENCES vault(tenant_id, id) ON DELETE RESTRICT
);

CREATE TABLE vault_local_unlock_slot (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    slot_label TEXT NOT NULL CHECK (length(CAST(slot_label AS BLOB)) BETWEEN 1 AND 128),
    factor_manifest BLOB NOT NULL CHECK (length(factor_manifest) BETWEEN 2 AND 4096),
    wrapped_local_mk BLOB CHECK (
        (status = 'active' AND wrapped_local_mk IS NOT NULL AND length(wrapped_local_mk) >= 62)
        OR (status = 'revoked' AND wrapped_local_mk IS NULL)
    ),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    updated_at TEXT NOT NULL CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    revoked_at TEXT CHECK (revoked_at IS NULL OR revoked_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    row_version INTEGER NOT NULL DEFAULT 0 CHECK (row_version >= 0)
);

CREATE INDEX vault_local_unlock_slot_active
    ON vault_local_unlock_slot(status);

CREATE TRIGGER vault_local_unlock_slot_no_lockout_upd
BEFORE UPDATE OF status ON vault_local_unlock_slot
WHEN OLD.status = 'active' AND NEW.status <> 'active'
BEGIN
    SELECT RAISE(ABORT, 'cannot deactivate sole remaining active local unlock slot')
    WHERE NOT EXISTS (
        SELECT 1 FROM vault_local_unlock_slot s2
        WHERE s2.id <> OLD.id AND s2.status = 'active'
    );
END;

CREATE TRIGGER vault_local_unlock_slot_no_lockout_del
BEFORE DELETE ON vault_local_unlock_slot
WHEN OLD.status = 'active'
BEGIN
    SELECT RAISE(ABORT, 'cannot delete sole remaining active local unlock slot')
    WHERE NOT EXISTS (
        SELECT 1 FROM vault_local_unlock_slot s2
        WHERE s2.id <> OLD.id AND s2.status = 'active'
    );
END;

CREATE TRIGGER vault_local_unlock_slot_no_unrevoke
BEFORE UPDATE OF status ON vault_local_unlock_slot
WHEN OLD.status = 'revoked' AND NEW.status <> 'revoked'
BEGIN
    SELECT RAISE(ABORT, 'revoked local unlock slot cannot be un-revoked');
END;

CREATE TRIGGER vault_local_unlock_slot_no_delete_revoked
BEFORE DELETE ON vault_local_unlock_slot
WHEN OLD.status = 'revoked'
BEGIN
    SELECT RAISE(ABORT, 'revoked local unlock slot cannot be deleted');
END;

CREATE TABLE vault_sync_remote (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    remote_url TEXT NOT NULL CHECK (length(CAST(remote_url AS BLOB)) BETWEEN 1 AND 512),
    remote_tenant_id BLOB NOT NULL CHECK (length(remote_tenant_id) = 16),
    remote_vault_id BLOB NOT NULL CHECK (length(remote_vault_id) = 16),
    last_pushed_seq INTEGER NOT NULL DEFAULT 0 CHECK (last_pushed_seq >= 0),
    last_pulled_seq INTEGER NOT NULL DEFAULT 0 CHECK (last_pulled_seq >= 0),
    last_synced_at TEXT CHECK (last_synced_at IS NULL OR last_synced_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    updated_at TEXT NOT NULL CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'),
    UNIQUE (vault_id, remote_url),
    FOREIGN KEY (vault_id) REFERENCES vault(id) ON DELETE RESTRICT
);

CREATE INDEX vault_sync_remote_vault
    ON vault_sync_remote(vault_id);
