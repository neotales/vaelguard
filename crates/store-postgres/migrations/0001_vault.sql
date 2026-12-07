-- Vaelguard PostgreSQL Vault Schema v3 (neotales-dbapi-postgres / neotales-migration-postgres)
-- Zero hard FKs into auth_* tables. All UUIDs are 16-byte big-endian UUIDv7 (bytea).
-- All timestamps are 9-digit UTC RFC3339 floored to microsecond resolution (*000Z).
-- Integer/boolean columns use BIGINT to align 1:1 with neotales-dbapi DbType::I64.

CREATE TABLE public.vault_meta (
    singleton BIGINT PRIMARY KEY CHECK (singleton = 1),
    schema_version BIGINT NOT NULL CHECK (schema_version >= 1),
    min_reader_version BIGINT NOT NULL CHECK (min_reader_version >= 1 AND min_reader_version <= schema_version),
    store_kind TEXT NOT NULL CHECK (store_kind IN ('server', 'offline_replica', 'local_single_user')),
    created_at TEXT NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    updated_at TEXT NOT NULL CHECK (updated_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$')
);

INSERT INTO public.vault_meta (singleton, schema_version, min_reader_version, store_kind, created_at, updated_at)
VALUES (
    1,
    3,
    3,
    'server',
    to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"000Z"'),
    to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"000Z"')
);

CREATE TABLE public.vault_encryption_policy (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    tenant_id BYTEA NOT NULL CHECK (octet_length(tenant_id) = 16),
    scope_kind TEXT NOT NULL CHECK (scope_kind IN ('tenant', 'user')),
    scope_id BYTEA NOT NULL CHECK (octet_length(scope_id) = 16),
    mode_policy TEXT NOT NULL DEFAULT 'allow_choice'
        CHECK (mode_policy IN ('allow_choice', 'require_client_e2ee', 'require_server_sealed')),
    default_mode TEXT NOT NULL DEFAULT 'server_sealed'
        CHECK (default_mode IN ('server_sealed', 'client_e2ee_double')),
    enforce_on_user_vaults BIGINT NOT NULL DEFAULT 0 CHECK (enforce_on_user_vaults IN (0, 1)),
    require_org_escrow BIGINT NOT NULL DEFAULT 0 CHECK (require_org_escrow IN (0, 1)),
    require_escrow_on_user_vaults BIGINT NOT NULL DEFAULT 0 CHECK (require_escrow_on_user_vaults IN (0, 1)),
    block_unmigrated_writes BIGINT NOT NULL DEFAULT 0 CHECK (block_unmigrated_writes IN (0, 1)),
    block_dirty_epoch_writes BIGINT NOT NULL DEFAULT 0 CHECK (block_dirty_epoch_writes IN (0, 1)),
    updated_by_kind TEXT NOT NULL CHECK (updated_by_kind IN ('user', 'service_account', 'system')),
    updated_by_id BYTEA CHECK (updated_by_id IS NULL OR octet_length(updated_by_id) = 16),
    created_at TEXT NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    updated_at TEXT NOT NULL CHECK (updated_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    row_version BIGINT NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    UNIQUE (tenant_id, scope_kind, scope_id),
    CHECK (scope_kind <> 'tenant' OR scope_id = tenant_id),
    CHECK (scope_kind = 'tenant' OR (enforce_on_user_vaults = 0 AND require_org_escrow = 0 AND require_escrow_on_user_vaults = 0 AND block_unmigrated_writes = 0 AND block_dirty_epoch_writes = 0)),
    CHECK (
        mode_policy = 'allow_choice'
        OR (mode_policy = 'require_client_e2ee' AND default_mode = 'client_e2ee_double')
        OR (mode_policy = 'require_server_sealed' AND default_mode = 'server_sealed')
    )
);

CREATE TABLE public.vault_org_ca (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    tenant_id BYTEA NOT NULL CHECK (octet_length(tenant_id) = 16),
    ca_level TEXT NOT NULL CHECK (ca_level IN ('root', 'intermediate')),
    parent_ca_id BYTEA CHECK (parent_ca_id IS NULL OR (octet_length(parent_ca_id) = 16 AND parent_ca_id <> id)),
    ca_pub_ed25519 BYTEA NOT NULL CHECK (octet_length(ca_pub_ed25519) = 32),
    cert_der BYTEA NOT NULL CHECK (octet_length(cert_der) BETWEEN 64 AND 16384),
    cert_sha256 BYTEA NOT NULL CHECK (octet_length(cert_sha256) = 32),
    serial TEXT NOT NULL CHECK (char_length(serial) BETWEEN 1 AND 64 AND serial ~ '^[0-9a-f]+$'),
    subject TEXT NOT NULL CHECK (octet_length(subject) BETWEEN 1 AND 512),
    not_before TEXT NOT NULL CHECK (not_before ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    not_after TEXT NOT NULL CHECK (not_after ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    cross_signed_by_ca_id BYTEA CHECK (cross_signed_by_ca_id IS NULL OR (octet_length(cross_signed_by_ca_id) = 16 AND cross_signed_by_ca_id <> id)),
    cross_cert_der BYTEA CHECK (cross_cert_der IS NULL OR octet_length(cross_cert_der) BETWEEN 64 AND 16384),
    latest_crl_seq BIGINT NOT NULL DEFAULT 0 CHECK (latest_crl_seq >= 0),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'rotated', 'revoked')),
    created_by_kind TEXT NOT NULL CHECK (created_by_kind IN ('user', 'service_account', 'system')),
    created_by_id BYTEA CHECK (created_by_id IS NULL OR octet_length(created_by_id) = 16),
    created_at TEXT NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    updated_at TEXT NOT NULL CHECK (updated_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    revoked_at TEXT CHECK (revoked_at IS NULL OR revoked_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    row_version BIGINT NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, cert_sha256),
    CHECK (not_before < not_after),
    CHECK ((ca_level = 'root' AND parent_ca_id IS NULL) OR (ca_level = 'intermediate' AND parent_ca_id IS NOT NULL)),
    CHECK ((cross_signed_by_ca_id IS NULL AND cross_cert_der IS NULL) OR (cross_signed_by_ca_id IS NOT NULL AND cross_cert_der IS NOT NULL AND ca_level = 'root')),
    FOREIGN KEY (tenant_id, parent_ca_id) REFERENCES public.vault_org_ca(tenant_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, cross_signed_by_ca_id) REFERENCES public.vault_org_ca(tenant_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX vault_org_ca_active_root
    ON public.vault_org_ca(tenant_id)
    WHERE ca_level = 'root' AND status = 'active';

CREATE FUNCTION public.fn_vault_org_ca_ins_refs() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF NEW.cross_signed_by_ca_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM public.vault_org_ca
        WHERE tenant_id = NEW.tenant_id AND id = NEW.cross_signed_by_ca_id
          AND ca_level = 'root' AND status <> 'revoked'
    ) THEN
        RAISE EXCEPTION 'cross_signed_by_ca_id must reference non-revoked root CA' USING ERRCODE = '23514';
    END IF;
    IF NEW.parent_ca_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM public.vault_org_ca
        WHERE tenant_id = NEW.tenant_id AND id = NEW.parent_ca_id
          AND status <> 'revoked'
    ) THEN
        RAISE EXCEPTION 'parent_ca_id must reference non-revoked CA' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_org_ca_ins_refs
BEFORE INSERT ON public.vault_org_ca
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_org_ca_ins_refs();

CREATE FUNCTION public.fn_vault_org_ca_immutable_fields() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF NEW.tenant_id <> OLD.tenant_id
       OR NEW.ca_level <> OLD.ca_level
       OR NEW.parent_ca_id IS DISTINCT FROM OLD.parent_ca_id
       OR NEW.ca_pub_ed25519 <> OLD.ca_pub_ed25519
       OR NEW.cert_der <> OLD.cert_der
       OR NEW.cert_sha256 <> OLD.cert_sha256
       OR NEW.serial <> OLD.serial
       OR NEW.subject <> OLD.subject
       OR NEW.not_before <> OLD.not_before
       OR NEW.not_after <> OLD.not_after
       OR NEW.cross_signed_by_ca_id IS DISTINCT FROM OLD.cross_signed_by_ca_id
       OR NEW.cross_cert_der IS DISTINCT FROM OLD.cross_cert_der THEN
        RAISE EXCEPTION 'vault_org_ca identity and certificate fields are immutable' USING ERRCODE = '23514';
    END IF;
    IF OLD.status = 'revoked' AND NEW.status <> 'revoked' THEN
        RAISE EXCEPTION 'revoked CA cannot be un-revoked' USING ERRCODE = '23514';
    END IF;
    IF NEW.latest_crl_seq < OLD.latest_crl_seq THEN
        RAISE EXCEPTION 'latest_crl_seq cannot decrease' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_org_ca_immutable_fields
BEFORE UPDATE ON public.vault_org_ca
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_org_ca_immutable_fields();

CREATE TABLE public.vault_org_ca_crl (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    tenant_id BYTEA NOT NULL CHECK (octet_length(tenant_id) = 16),
    ca_id BYTEA NOT NULL CHECK (octet_length(ca_id) = 16),
    crl_seq BIGINT NOT NULL CHECK (crl_seq >= 1),
    crl_der BYTEA NOT NULL CHECK (octet_length(crl_der) BETWEEN 64 AND 1048576),
    crl_sha256 BYTEA NOT NULL CHECK (octet_length(crl_sha256) = 32),
    this_update TEXT NOT NULL CHECK (this_update ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    next_update TEXT NOT NULL CHECK (next_update ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    created_at TEXT NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    UNIQUE (tenant_id, ca_id, crl_seq),
    CHECK (this_update < next_update),
    FOREIGN KEY (tenant_id, ca_id) REFERENCES public.vault_org_ca(tenant_id, id) ON DELETE RESTRICT
);

CREATE FUNCTION public.fn_vault_org_ca_crl_monotonic() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM public.vault_org_ca
        WHERE tenant_id = NEW.tenant_id AND id = NEW.ca_id AND latest_crl_seq >= NEW.crl_seq
    ) THEN
        RAISE EXCEPTION 'crl_seq must strictly exceed vault_org_ca.latest_crl_seq' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_org_ca_crl_monotonic
BEFORE INSERT ON public.vault_org_ca_crl
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_org_ca_crl_monotonic();

CREATE FUNCTION public.fn_vault_org_ca_crl_advance_seq() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    UPDATE public.vault_org_ca
       SET latest_crl_seq = NEW.crl_seq,
           updated_at = NEW.created_at,
           row_version = row_version + 1
     WHERE tenant_id = NEW.tenant_id AND id = NEW.ca_id;
    RETURN NULL;
END $$;

CREATE TRIGGER vault_org_ca_crl_advance_seq
AFTER INSERT ON public.vault_org_ca_crl
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_org_ca_crl_advance_seq();

CREATE FUNCTION public.fn_append_only_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'table is append-only' USING ERRCODE = '23514';
END $$;

CREATE TRIGGER vault_org_ca_crl_no_update
BEFORE UPDATE ON public.vault_org_ca_crl
FOR EACH ROW EXECUTE FUNCTION public.fn_append_only_guard();

CREATE TRIGGER vault_org_ca_crl_no_delete
BEFORE DELETE ON public.vault_org_ca_crl
FOR EACH ROW EXECUTE FUNCTION public.fn_append_only_guard();

CREATE TABLE public.vault_principal_key (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    tenant_id BYTEA NOT NULL CHECK (octet_length(tenant_id) = 16),
    principal_kind TEXT NOT NULL CHECK (principal_kind IN ('user', 'service_account', 'org_escrow')),
    principal_id BYTEA NOT NULL CHECK (octet_length(principal_id) = 16),
    key_epoch BIGINT NOT NULL DEFAULT 1 CHECK (key_epoch >= 1),
    device_label TEXT CHECK (device_label IS NULL OR octet_length(device_label) BETWEEN 1 AND 128),
    identity_pub BYTEA NOT NULL CHECK (octet_length(identity_pub) = 32),
    encryption_pub BYTEA NOT NULL CHECK (octet_length(encryption_pub) = 32),
    self_sig BYTEA NOT NULL CHECK (octet_length(self_sig) = 64),
    prev_key_id BYTEA CHECK (prev_key_id IS NULL OR (octet_length(prev_key_id) = 16 AND prev_key_id <> id)),
    prev_key_sig BYTEA CHECK (prev_key_sig IS NULL OR octet_length(prev_key_sig) = 64),
    delegating_key_id BYTEA CHECK (delegating_key_id IS NULL OR (octet_length(delegating_key_id) = 16 AND delegating_key_id <> id)),
    delegating_sig BYTEA CHECK (delegating_sig IS NULL OR octet_length(delegating_sig) = 64),
    ca_id BYTEA CHECK (ca_id IS NULL OR octet_length(ca_id) = 16),
    cert_serial TEXT CHECK (cert_serial IS NULL OR (char_length(cert_serial) BETWEEN 1 AND 64 AND cert_serial ~ '^[0-9a-f]+$')),
    cert_der BYTEA CHECK (cert_der IS NULL OR octet_length(cert_der) BETWEEN 64 AND 16384),
    cert_sha256 BYTEA CHECK (cert_sha256 IS NULL OR octet_length(cert_sha256) = 32),
    cert_not_before TEXT CHECK (cert_not_before IS NULL OR cert_not_before ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    cert_not_after TEXT CHECK (cert_not_after IS NULL OR cert_not_after ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    encrypted_private_bundle BYTEA CHECK (encrypted_private_bundle IS NULL OR octet_length(encrypted_private_bundle) >= 135),
    expires_at TEXT CHECK (expires_at IS NULL OR expires_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'rotated', 'revoked')),
    created_at TEXT NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    updated_at TEXT NOT NULL CHECK (updated_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    revoked_at TEXT CHECK (revoked_at IS NULL OR revoked_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    revoked_reason TEXT CHECK (revoked_reason IS NULL OR octet_length(revoked_reason) <= 128),
    row_version BIGINT NOT NULL DEFAULT 0 CHECK (row_version >= 0),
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
    FOREIGN KEY (tenant_id, principal_kind, principal_id, prev_key_id) REFERENCES public.vault_principal_key(tenant_id, principal_kind, principal_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, principal_kind, principal_id, delegating_key_id) REFERENCES public.vault_principal_key(tenant_id, principal_kind, principal_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, ca_id) REFERENCES public.vault_org_ca(tenant_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX vault_principal_key_cert_serial_uniq
    ON public.vault_principal_key(tenant_id, ca_id, cert_serial)
    WHERE ca_id IS NOT NULL;

CREATE UNIQUE INDEX vault_principal_key_prev_uniq
    ON public.vault_principal_key(tenant_id, prev_key_id)
    WHERE prev_key_id IS NOT NULL;

CREATE INDEX vault_principal_key_lookup
    ON public.vault_principal_key(tenant_id, principal_kind, principal_id, status);

CREATE FUNCTION public.fn_vault_principal_key_chain_guard_ins() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF NEW.prev_key_id IS NOT NULL AND EXISTS (
        SELECT 1 FROM public.vault_principal_key
        WHERE tenant_id = NEW.tenant_id AND id = NEW.prev_key_id AND status = 'revoked'
    ) THEN
        RAISE EXCEPTION 'cannot rotate from revoked key' USING ERRCODE = '23514';
    END IF;
    IF NEW.delegating_key_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM public.vault_principal_key
        WHERE tenant_id = NEW.tenant_id AND id = NEW.delegating_key_id AND status = 'active'
    ) THEN
        RAISE EXCEPTION 'delegating_key_id must reference active non-revoked key' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_principal_key_chain_guard_ins
BEFORE INSERT ON public.vault_principal_key
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_principal_key_chain_guard_ins();

CREATE FUNCTION public.fn_vault_principal_key_immutable_fields() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF NEW.tenant_id <> OLD.tenant_id
       OR NEW.principal_kind <> OLD.principal_kind
       OR NEW.principal_id <> OLD.principal_id
       OR NEW.key_epoch <> OLD.key_epoch
       OR NEW.identity_pub <> OLD.identity_pub
       OR NEW.encryption_pub <> OLD.encryption_pub
       OR NEW.self_sig <> OLD.self_sig
       OR NEW.prev_key_id IS DISTINCT FROM OLD.prev_key_id
       OR NEW.prev_key_sig IS DISTINCT FROM OLD.prev_key_sig
       OR NEW.delegating_key_id IS DISTINCT FROM OLD.delegating_key_id
       OR NEW.delegating_sig IS DISTINCT FROM OLD.delegating_sig
       OR NEW.ca_id IS DISTINCT FROM OLD.ca_id
       OR NEW.cert_serial IS DISTINCT FROM OLD.cert_serial
       OR NEW.cert_der IS DISTINCT FROM OLD.cert_der
       OR NEW.cert_sha256 IS DISTINCT FROM OLD.cert_sha256
       OR NEW.cert_not_before IS DISTINCT FROM OLD.cert_not_before
       OR NEW.cert_not_after IS DISTINCT FROM OLD.cert_not_after THEN
        RAISE EXCEPTION 'vault_principal_key cryptographic and certificate fields are immutable' USING ERRCODE = '23514';
    END IF;
    IF OLD.status = 'revoked' AND NEW.status <> 'revoked' THEN
        RAISE EXCEPTION 'revoked principal key cannot be un-revoked' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_principal_key_immutable_fields
BEFORE UPDATE ON public.vault_principal_key
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_principal_key_immutable_fields();

CREATE TABLE public.vault (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    tenant_id BYTEA NOT NULL CHECK (octet_length(tenant_id) = 16),
    vault_kind TEXT NOT NULL DEFAULT 'shared' CHECK (vault_kind IN ('personal', 'shared', 'service')),
    owner_kind TEXT NOT NULL CHECK (owner_kind IN ('tenant', 'user', 'service_account')),
    owner_id BYTEA NOT NULL CHECK (octet_length(owner_id) = 16),
    slug TEXT NOT NULL CHECK (
        char_length(slug) BETWEEN 1 AND 64
        AND slug ~ '^[a-z0-9-]+$'
        AND left(slug, 1) <> '-'
        AND right(slug, 1) <> '-'
    ),
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 128),
    description TEXT CHECK (description IS NULL OR char_length(description) <= 512),
    encryption_mode TEXT NOT NULL CHECK (encryption_mode IN ('server_sealed', 'client_e2ee_double')),
    current_dek_id BYTEA NOT NULL CHECK (octet_length(current_dek_id) = 16),
    current_dek_epoch BIGINT NOT NULL DEFAULT 1 CHECK (current_dek_epoch >= 1),
    outer_dek_id BYTEA CHECK (outer_dek_id IS NULL OR octet_length(outer_dek_id) = 16),
    outer_dek_epoch BIGINT CHECK (outer_dek_epoch IS NULL OR outer_dek_epoch >= 1),
    rekey_required BIGINT NOT NULL DEFAULT 0 CHECK (rekey_required IN (0, 1)),
    sync_seq BIGINT NOT NULL DEFAULT 0 CHECK (sync_seq >= 0),
    min_sync_seq BIGINT NOT NULL DEFAULT 0 CHECK (min_sync_seq >= 0 AND min_sync_seq <= sync_seq),
    created_by_kind TEXT NOT NULL CHECK (created_by_kind IN ('user', 'service_account', 'system')),
    created_by_id BYTEA CHECK (created_by_id IS NULL OR octet_length(created_by_id) = 16),
    created_at TEXT NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    updated_at TEXT NOT NULL CHECK (updated_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    deleted_at TEXT CHECK (deleted_at IS NULL OR deleted_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    row_version BIGINT NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    UNIQUE (tenant_id, id),
    CHECK (owner_kind <> 'tenant' OR owner_id = tenant_id),
    CHECK ((outer_dek_id IS NULL AND outer_dek_epoch IS NULL) OR (outer_dek_id IS NOT NULL AND outer_dek_epoch >= 1)),
    CHECK (encryption_mode <> 'server_sealed' OR (outer_dek_id IS NULL AND outer_dek_epoch IS NULL AND rekey_required = 0))
);

CREATE UNIQUE INDEX vault_slug_live
    ON public.vault(tenant_id, slug)
    WHERE deleted_at IS NULL;

CREATE INDEX vault_tenant_live
    ON public.vault(tenant_id, deleted_at, updated_at);

CREATE INDEX vault_tenant_owner
    ON public.vault(tenant_id, owner_kind, owner_id)
    WHERE deleted_at IS NULL;

CREATE FUNCTION public.fn_vault_owner_immutable() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF NEW.owner_kind <> OLD.owner_kind OR NEW.owner_id <> OLD.owner_id OR NEW.tenant_id <> OLD.tenant_id THEN
        RAISE EXCEPTION 'vault.owner_kind, owner_id, and tenant_id are immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_owner_immutable
BEFORE UPDATE OF owner_kind, owner_id, tenant_id ON public.vault
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_owner_immutable();

CREATE FUNCTION public.fn_vault_outer_dek_store_mode() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
DECLARE
    v_store_kind TEXT;
BEGIN
    SELECT store_kind INTO v_store_kind FROM public.vault_meta WHERE singleton = 1;
    IF v_store_kind IN ('offline_replica', 'local_single_user')
       AND (NEW.outer_dek_id IS NOT NULL OR NEW.outer_dek_epoch IS NOT NULL) THEN
        RAISE EXCEPTION 'offline_replica or local_single_user vault must not carry outer_dek' USING ERRCODE = '23514';
    END IF;
    IF v_store_kind = 'server'
       AND NEW.encryption_mode = 'client_e2ee_double'
       AND (NEW.outer_dek_id IS NULL OR NEW.outer_dek_epoch IS NULL) THEN
        RAISE EXCEPTION 'server client_e2ee_double vault requires outer_dek' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_outer_dek_store_mode_ins
BEFORE INSERT ON public.vault
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_outer_dek_store_mode();

CREATE TRIGGER vault_outer_dek_store_mode_upd
BEFORE UPDATE OF encryption_mode, outer_dek_id, outer_dek_epoch ON public.vault
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_outer_dek_store_mode();

CREATE FUNCTION public.fn_vault_encryption_mode_no_downgrade() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF OLD.encryption_mode = 'client_e2ee_double' AND NEW.encryption_mode <> 'client_e2ee_double' THEN
        RAISE EXCEPTION 'vault.encryption_mode downgrade forbidden' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_encryption_mode_no_downgrade
BEFORE UPDATE OF encryption_mode ON public.vault
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_encryption_mode_no_downgrade();

CREATE TABLE public.vault_icons (
    id TEXT NOT NULL CHECK (
        octet_length(id) BETWEEN 1 AND 64
        AND id !~ '[\x01-\x1F\x7F]'
    ),
    tenant_id BYTEA NOT NULL CHECK (octet_length(tenant_id) = 16),
    vault_id BYTEA NOT NULL CHECK (octet_length(vault_id) = 16),
    kind TEXT NOT NULL CHECK (kind IN ('built_in', 'custom_png')),
    slug TEXT CHECK (
        slug IS NULL
        OR (
            char_length(slug) BETWEEN 1 AND 32
            AND slug ~ '^[a-z0-9_-]+$'
            AND left(slug, 1) NOT IN ('-', '_')
            AND right(slug, 1) NOT IN ('-', '_')
        )
    ),
    png_bytes BYTEA CHECK (
        png_bytes IS NULL
        OR (
            octet_length(png_bytes) BETWEEN 67 AND 131072
            AND substring(png_bytes FROM 1 FOR 8) = E'\\x89504e470d0a1a0a'::bytea
        )
    ),
    width BIGINT CHECK (width IS NULL OR width BETWEEN 1 AND 256),
    height BIGINT CHECK (height IS NULL OR height BETWEEN 1 AND 256),
    sha256 BYTEA CHECK (sha256 IS NULL OR octet_length(sha256) = 32),
    created_at TEXT NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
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
    FOREIGN KEY (tenant_id, vault_id) REFERENCES public.vault(tenant_id, id) ON DELETE RESTRICT
);

CREATE FUNCTION public.fn_vault_icons_no_custom_in_e2ee_server_ins() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF NEW.kind = 'custom_png'
       AND (SELECT store_kind FROM public.vault_meta WHERE singleton = 1) = 'server'
       AND EXISTS (
           SELECT 1 FROM public.vault
           WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'client_e2ee_double'
       ) THEN
        RAISE EXCEPTION 'custom_png icons forbidden on server client_e2ee_double vault' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_icons_no_custom_in_e2ee_server_ins
BEFORE INSERT ON public.vault_icons
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_icons_no_custom_in_e2ee_server_ins();

CREATE FUNCTION public.fn_vault_icons_immutable_ids() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF NEW.id <> OLD.id
       OR NEW.tenant_id <> OLD.tenant_id
       OR NEW.vault_id <> OLD.vault_id
       OR NEW.kind <> OLD.kind
       OR NEW.slug IS DISTINCT FROM OLD.slug
       OR NEW.sha256 IS DISTINCT FROM OLD.sha256 THEN
        RAISE EXCEPTION 'vault_icons identity and sha256 fields are immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_icons_immutable_ids
BEFORE UPDATE ON public.vault_icons
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_icons_immutable_ids();

CREATE TABLE public.vault_folder (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    tenant_id BYTEA NOT NULL CHECK (octet_length(tenant_id) = 16),
    vault_id BYTEA NOT NULL CHECK (octet_length(vault_id) = 16),
    parent_id BYTEA CHECK (parent_id IS NULL OR (octet_length(parent_id) = 16 AND parent_id <> id)),
    icon_id TEXT CHECK (icon_id IS NULL OR octet_length(icon_id) BETWEEN 1 AND 64),
    label_cipher BYTEA NOT NULL CHECK (octet_length(label_cipher) >= 73),
    dek_epoch BIGINT NOT NULL DEFAULT 1 CHECK (dek_epoch >= 1),
    outer_dek_epoch BIGINT CHECK (outer_dek_epoch IS NULL OR outer_dek_epoch >= 1),
    created_at TEXT NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    updated_at TEXT NOT NULL CHECK (updated_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    deleted_at TEXT CHECK (deleted_at IS NULL OR deleted_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    row_version BIGINT NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    UNIQUE (tenant_id, vault_id, id),
    FOREIGN KEY (tenant_id, vault_id) REFERENCES public.vault(tenant_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, parent_id) REFERENCES public.vault_folder(tenant_id, vault_id, id) ON DELETE RESTRICT
);

CREATE INDEX vault_folder_tree
    ON public.vault_folder(tenant_id, vault_id, parent_id)
    WHERE deleted_at IS NULL;

CREATE INDEX vault_folder_dek_epoch
    ON public.vault_folder(tenant_id, vault_id, dek_epoch);

CREATE INDEX vault_folder_outer_dek_epoch
    ON public.vault_folder(tenant_id, vault_id, outer_dek_epoch);

CREATE INDEX vault_folder_icon
    ON public.vault_folder(tenant_id, vault_id, icon_id)
    WHERE icon_id IS NOT NULL;

CREATE TABLE public.vault_key_slot (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    tenant_id BYTEA NOT NULL CHECK (octet_length(tenant_id) = 16),
    vault_id BYTEA NOT NULL CHECK (octet_length(vault_id) = 16),
    slot_layer TEXT NOT NULL DEFAULT 'vault_dek' CHECK (slot_layer IN ('vault_dek', 'outer_server_dek')),
    dek_id BYTEA NOT NULL CHECK (octet_length(dek_id) = 16),
    dek_epoch BIGINT NOT NULL CHECK (dek_epoch >= 1),
    principal_kind TEXT NOT NULL CHECK (principal_kind IN ('user', 'service_account', 'org_escrow', 'server_kek', 'recovery', 'local_mk')),
    principal_id BYTEA NOT NULL CHECK (octet_length(principal_id) = 16),
    recipient_key_id BYTEA CHECK (recipient_key_id IS NULL OR octet_length(recipient_key_id) = 16),
    wrapped_dek BYTEA NOT NULL CHECK (octet_length(wrapped_dek) >= 62),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'rotated', 'revoked')),
    expires_at TEXT CHECK (expires_at IS NULL OR expires_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    created_at TEXT NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    updated_at TEXT NOT NULL CHECK (updated_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    revoked_at TEXT CHECK (revoked_at IS NULL OR revoked_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    row_version BIGINT NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    CHECK (slot_layer <> 'outer_server_dek' OR principal_kind = 'server_kek'),
    CHECK (
        (principal_kind IN ('user', 'service_account', 'org_escrow') AND recipient_key_id IS NOT NULL AND slot_layer = 'vault_dek')
        OR (principal_kind IN ('server_kek', 'recovery', 'local_mk') AND recipient_key_id IS NULL)
    ),
    FOREIGN KEY (tenant_id, vault_id) REFERENCES public.vault(tenant_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, principal_kind, principal_id, recipient_key_id)
        REFERENCES public.vault_principal_key(tenant_id, principal_kind, principal_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX vault_key_slot_active_keyed_uniq
    ON public.vault_key_slot(tenant_id, vault_id, slot_layer, dek_epoch, principal_kind, principal_id, recipient_key_id)
    WHERE status = 'active' AND recipient_key_id IS NOT NULL;

CREATE UNIQUE INDEX vault_key_slot_active_unkeyed_uniq
    ON public.vault_key_slot(tenant_id, vault_id, slot_layer, dek_epoch, principal_kind, principal_id)
    WHERE status = 'active' AND recipient_key_id IS NULL;

CREATE INDEX vault_key_slot_epoch_lookup
    ON public.vault_key_slot(tenant_id, vault_id, slot_layer, dek_epoch, status);

CREATE INDEX vault_key_slot_principal_lookup
    ON public.vault_key_slot(tenant_id, principal_kind, principal_id, status);

CREATE FUNCTION public.fn_vault_folder_outer_layer_ins() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
DECLARE
    v_store_kind TEXT;
BEGIN
    SELECT store_kind INTO v_store_kind FROM public.vault_meta WHERE singleton = 1;
    IF NEW.outer_dek_epoch IS NOT NULL AND (
        v_store_kind IN ('offline_replica', 'local_single_user')
        OR EXISTS (SELECT 1 FROM public.vault WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'server_sealed')
    ) THEN
        RAISE EXCEPTION 'outer_dek forbidden on offline_replica, local_single_user, or server_sealed' USING ERRCODE = '23514';
    END IF;
    IF NEW.outer_dek_epoch IS NULL
       AND v_store_kind = 'server'
       AND EXISTS (SELECT 1 FROM public.vault WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'client_e2ee_double') THEN
        RAISE EXCEPTION 'outer_dek required on server client_e2ee_double' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_folder_outer_layer_ins
BEFORE INSERT ON public.vault_folder
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_folder_outer_layer_ins();

CREATE FUNCTION public.fn_vault_folder_outer_layer_upd() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
DECLARE
    v_store_kind TEXT;
BEGIN
    SELECT store_kind INTO v_store_kind FROM public.vault_meta WHERE singleton = 1;
    IF NEW.outer_dek_epoch IS NOT NULL AND v_store_kind IN ('offline_replica', 'local_single_user') THEN
        RAISE EXCEPTION 'outer_dek forbidden on offline_replica or local_single_user' USING ERRCODE = '23514';
    END IF;
    IF NEW.outer_dek_epoch IS NULL
       AND v_store_kind = 'server'
       AND EXISTS (SELECT 1 FROM public.vault WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'client_e2ee_double') THEN
        RAISE EXCEPTION 'outer_dek required on server client_e2ee_double' USING ERRCODE = '23514';
    END IF;
    IF NEW.outer_dek_epoch IS NOT NULL
       AND v_store_kind = 'server'
       AND EXISTS (SELECT 1 FROM public.vault WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'server_sealed')
       AND (
           NEW.dek_epoch <= OLD.dek_epoch
           OR EXISTS (
               SELECT 1 FROM public.vault_key_slot
               WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.vault_id
                 AND slot_layer = 'vault_dek' AND principal_kind = 'server_kek' AND status <> 'revoked'
           )
       ) THEN
        RAISE EXCEPTION 'outer_dek forbidden on server_sealed outside upgrade' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_folder_outer_layer_upd
BEFORE UPDATE OF dek_epoch, outer_dek_epoch, vault_id, tenant_id ON public.vault_folder
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_folder_outer_layer_upd();

CREATE FUNCTION public.fn_vault_icon_ref_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF NEW.icon_id IS NOT NULL
       AND NEW.icon_id NOT IN (
           'dragon', 'shield', 'key', 'lock', 'ssh', 'cert', 'passkey', 'server',
           'db', 'cloud', 'globe', 'terminal', 'folder', 'note', 'card', 'tag'
       )
       AND NOT EXISTS (
           SELECT 1 FROM public.vault_icons
           WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.vault_id AND id = NEW.icon_id
       ) THEN
        RAISE EXCEPTION 'unknown icon_id reference' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_folder_icon_ref_ins
BEFORE INSERT ON public.vault_folder
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_icon_ref_guard();

CREATE TRIGGER vault_folder_icon_ref_upd
BEFORE UPDATE OF icon_id, vault_id, tenant_id ON public.vault_folder
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_icon_ref_guard();

CREATE FUNCTION public.fn_vault_key_slot_no_server_kek_in_e2ee() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF NEW.slot_layer = 'vault_dek'
       AND NEW.principal_kind = 'server_kek'
       AND NEW.status <> 'revoked'
       AND EXISTS (
           SELECT 1 FROM public.vault
           WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'client_e2ee_double'
       ) THEN
        RAISE EXCEPTION 'vault_dek server_kek slot forbidden on client_e2ee_double vault' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_key_slot_no_server_kek_in_e2ee_ins
BEFORE INSERT ON public.vault_key_slot
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_key_slot_no_server_kek_in_e2ee();

CREATE TRIGGER vault_key_slot_no_server_kek_in_e2ee_upd
BEFORE UPDATE OF vault_id, tenant_id, slot_layer, principal_kind, status ON public.vault_key_slot
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_key_slot_no_server_kek_in_e2ee();

CREATE FUNCTION public.fn_vault_key_slot_outer_layer_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF NEW.slot_layer = 'outer_server_dek' THEN
        IF (SELECT store_kind FROM public.vault_meta WHERE singleton = 1) IN ('offline_replica', 'local_single_user') THEN
            RAISE EXCEPTION 'outer_server_dek slot forbidden on offline_replica or local_single_user' USING ERRCODE = '23514';
        END IF;
        IF EXISTS (
            SELECT 1 FROM public.vault
            WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'server_sealed'
        ) AND EXISTS (
            SELECT 1 FROM public.vault_key_slot
            WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.vault_id
              AND slot_layer = 'vault_dek' AND principal_kind = 'server_kek' AND status <> 'revoked'
        ) THEN
            RAISE EXCEPTION 'outer_server_dek slot forbidden on server_sealed outside upgrade' USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_key_slot_outer_layer_guard_ins
BEFORE INSERT ON public.vault_key_slot
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_key_slot_outer_layer_guard();

CREATE TRIGGER vault_key_slot_outer_layer_guard_upd
BEFORE UPDATE OF vault_id, tenant_id, slot_layer ON public.vault_key_slot
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_key_slot_outer_layer_guard();

CREATE FUNCTION public.fn_vault_key_slot_no_unrevoke() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF OLD.status = 'revoked' AND NEW.status <> 'revoked' THEN
        RAISE EXCEPTION 'revoked key slot cannot be un-revoked' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_key_slot_no_unrevoke
BEFORE UPDATE OF status ON public.vault_key_slot
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_key_slot_no_unrevoke();

CREATE FUNCTION public.fn_vault_key_slot_no_delete_revoked() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF OLD.status = 'revoked' THEN
        RAISE EXCEPTION 'revoked key slot cannot be deleted' USING ERRCODE = '23514';
    END IF;
    RETURN OLD;
END $$;

CREATE TRIGGER vault_key_slot_no_delete_revoked
BEFORE DELETE ON public.vault_key_slot
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_key_slot_no_delete_revoked();

CREATE FUNCTION public.fn_vault_key_slot_escrow_guard_upd() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF OLD.slot_layer = 'vault_dek'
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
       ) THEN
        IF EXISTS (
            SELECT 1 FROM public.vault v
            JOIN public.vault_encryption_policy p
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
            SELECT 1 FROM public.vault_key_slot s2
            JOIN public.vault_principal_key k2 ON k2.tenant_id = s2.tenant_id AND k2.id = s2.recipient_key_id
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
                SELECT 1 FROM public.vault_principal_key k
                WHERE k.tenant_id = OLD.tenant_id AND k.id = OLD.recipient_key_id AND k.status = 'revoked'
            )
        ) THEN
            RAISE EXCEPTION 'cannot deactivate sole active org_escrow slot while policy requires escrow' USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_key_slot_escrow_guard_upd
BEFORE UPDATE ON public.vault_key_slot
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_key_slot_escrow_guard_upd();

CREATE FUNCTION public.fn_vault_key_slot_escrow_guard_del() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF OLD.slot_layer = 'vault_dek'
       AND OLD.principal_kind = 'org_escrow'
       AND OLD.status = 'active' THEN
        IF EXISTS (
            SELECT 1 FROM public.vault v
            JOIN public.vault_encryption_policy p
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
            SELECT 1 FROM public.vault_key_slot s2
            JOIN public.vault_principal_key k2 ON k2.tenant_id = s2.tenant_id AND k2.id = s2.recipient_key_id
            WHERE s2.tenant_id = OLD.tenant_id AND s2.vault_id = OLD.vault_id
              AND s2.id <> OLD.id
              AND s2.slot_layer = 'vault_dek' AND s2.principal_kind = 'org_escrow'
              AND s2.principal_id = OLD.tenant_id AND s2.dek_epoch = OLD.dek_epoch
              AND s2.status = 'active' AND k2.status = 'active'
        ) THEN
            RAISE EXCEPTION 'cannot delete sole active org_escrow slot while policy requires escrow' USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN OLD;
END $$;

CREATE TRIGGER vault_key_slot_escrow_guard_del
BEFORE DELETE ON public.vault_key_slot
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_key_slot_escrow_guard_del();

CREATE TABLE public.vault_secrets (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    tenant_id BYTEA NOT NULL CHECK (octet_length(tenant_id) = 16),
    vault_id BYTEA NOT NULL CHECK (octet_length(vault_id) = 16),
    folder_id BYTEA CHECK (folder_id IS NULL OR octet_length(folder_id) = 16),
    item_kind TEXT NOT NULL CHECK (item_kind IN ('secret', 'login', 'key', 'certificate', 'note', 'passkey')),
    path TEXT NOT NULL CHECK (
        octet_length(path) BETWEEN 1 AND 1024
        AND path !~ '[\x01-\x1F\x7F]'
        AND path !~ '[?#]'
        AND left(path, 1) <> '/'
        AND right(path, 1) <> '/'
        AND position('//' IN path) = 0
        AND path <> '.'
        AND position('/./' IN ('/' || path || '/')) = 0
        AND path <> '..'
        AND path NOT LIKE '../%'
        AND path NOT LIKE '%/..'
        AND path NOT LIKE '%/../%'
    ),
    title TEXT CHECK (title IS NULL OR octet_length(title) <= 256),
    icon_id TEXT CHECK (icon_id IS NULL OR octet_length(icon_id) BETWEEN 1 AND 64),
    metadata_cipher BYTEA NOT NULL CHECK (octet_length(metadata_cipher) >= 73),
    current_version_id BYTEA CHECK (current_version_id IS NULL OR octet_length(current_version_id) = 16),
    current_version_num BIGINT NOT NULL DEFAULT 0 CHECK (current_version_num >= 0),
    dek_epoch BIGINT NOT NULL DEFAULT 1 CHECK (dek_epoch >= 1),
    outer_dek_epoch BIGINT CHECK (outer_dek_epoch IS NULL OR outer_dek_epoch >= 1),
    disabled BIGINT NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
    expires_at TEXT CHECK (expires_at IS NULL OR expires_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    deleted_at TEXT CHECK (deleted_at IS NULL OR deleted_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    created_by_kind TEXT NOT NULL CHECK (created_by_kind IN ('user', 'service_account', 'system')),
    created_by_id BYTEA CHECK (created_by_id IS NULL OR octet_length(created_by_id) = 16),
    updated_by_kind TEXT NOT NULL CHECK (updated_by_kind IN ('user', 'service_account', 'system')),
    updated_by_id BYTEA CHECK (updated_by_id IS NULL OR octet_length(updated_by_id) = 16),
    created_at TEXT NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    updated_at TEXT NOT NULL CHECK (updated_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    row_version BIGINT NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    UNIQUE (tenant_id, id, item_kind),
    UNIQUE (tenant_id, vault_id, id),
    UNIQUE (tenant_id, vault_id, id, item_kind),
    FOREIGN KEY (tenant_id, vault_id) REFERENCES public.vault(tenant_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, folder_id) REFERENCES public.vault_folder(tenant_id, vault_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX vault_secrets_path_live
    ON public.vault_secrets(tenant_id, vault_id, item_kind, path)
    WHERE deleted_at IS NULL;

CREATE INDEX vault_secrets_folder_live
    ON public.vault_secrets(tenant_id, vault_id, folder_id, item_kind)
    WHERE deleted_at IS NULL;

CREATE INDEX vault_secrets_dek_epoch
    ON public.vault_secrets(tenant_id, vault_id, dek_epoch);

CREATE INDEX vault_secrets_outer_dek_epoch
    ON public.vault_secrets(tenant_id, vault_id, outer_dek_epoch);

CREATE INDEX vault_secrets_updated
    ON public.vault_secrets(tenant_id, vault_id, updated_at);

CREATE INDEX vault_secrets_icon
    ON public.vault_secrets(tenant_id, vault_id, icon_id)
    WHERE icon_id IS NOT NULL;

CREATE FUNCTION public.fn_vault_secrets_no_plaintext_title_in_e2ee() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF NEW.title IS NOT NULL AND EXISTS (
        SELECT 1 FROM public.vault
        WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'client_e2ee_double'
    ) THEN
        RAISE EXCEPTION 'plaintext title forbidden on client_e2ee_double vault' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_secrets_no_plaintext_title_in_e2ee_ins
BEFORE INSERT ON public.vault_secrets
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_secrets_no_plaintext_title_in_e2ee();

CREATE TRIGGER vault_secrets_no_plaintext_title_in_e2ee_upd
BEFORE UPDATE OF title, vault_id, tenant_id ON public.vault_secrets
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_secrets_no_plaintext_title_in_e2ee();

CREATE TRIGGER vault_secrets_outer_layer_ins
BEFORE INSERT ON public.vault_secrets
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_folder_outer_layer_ins();

CREATE TRIGGER vault_secrets_outer_layer_upd
BEFORE UPDATE OF dek_epoch, outer_dek_epoch, vault_id, tenant_id ON public.vault_secrets
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_folder_outer_layer_upd();

CREATE TRIGGER vault_secrets_icon_ref_ins
BEFORE INSERT ON public.vault_secrets
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_icon_ref_guard();

CREATE TRIGGER vault_secrets_icon_ref_upd
BEFORE UPDATE OF icon_id, vault_id, tenant_id ON public.vault_secrets
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_icon_ref_guard();

CREATE FUNCTION public.fn_vault_icons_no_delete_in_use() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM public.vault_secrets
        WHERE tenant_id = OLD.tenant_id AND vault_id = OLD.vault_id
          AND icon_id = OLD.id AND icon_id IS NOT NULL
    ) OR EXISTS (
        SELECT 1 FROM public.vault_folder
        WHERE tenant_id = OLD.tenant_id AND vault_id = OLD.vault_id
          AND icon_id = OLD.id AND icon_id IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'cannot delete vault_icons row referenced by vault_secrets or vault_folder' USING ERRCODE = '23514';
    END IF;
    RETURN OLD;
END $$;

CREATE TRIGGER vault_icons_no_delete_in_use
BEFORE DELETE ON public.vault_icons
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_icons_no_delete_in_use();

CREATE TABLE public.vault_secret_versions (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    tenant_id BYTEA NOT NULL CHECK (octet_length(tenant_id) = 16),
    vault_id BYTEA NOT NULL CHECK (octet_length(vault_id) = 16),
    item_id BYTEA NOT NULL CHECK (octet_length(item_id) = 16),
    item_kind TEXT NOT NULL CHECK (item_kind IN ('secret', 'login', 'key', 'certificate', 'note', 'passkey')),
    version_num BIGINT NOT NULL CHECK (version_num >= 1),
    dek_id BYTEA NOT NULL CHECK (octet_length(dek_id) = 16),
    dek_epoch BIGINT NOT NULL CHECK (dek_epoch >= 1),
    outer_dek_id BYTEA CHECK (outer_dek_id IS NULL OR octet_length(outer_dek_id) = 16),
    outer_dek_epoch BIGINT CHECK (outer_dek_epoch IS NULL OR outer_dek_epoch >= 1),
    ciphertext BYTEA NOT NULL CHECK (octet_length(ciphertext) >= 73),
    field_manifest TEXT CHECK (field_manifest IS NULL OR (item_kind = 'secret' AND octet_length(field_manifest) <= 8192)),
    created_by_kind TEXT NOT NULL CHECK (created_by_kind IN ('user', 'service_account', 'system')),
    created_by_id BYTEA CHECK (created_by_id IS NULL OR octet_length(created_by_id) = 16),
    created_at TEXT NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    UNIQUE (item_id, version_num),
    UNIQUE (tenant_id, item_id, id),
    CHECK ((outer_dek_id IS NULL AND outer_dek_epoch IS NULL) OR (outer_dek_id IS NOT NULL AND outer_dek_epoch IS NOT NULL AND outer_dek_epoch >= 1)),
    FOREIGN KEY (tenant_id, vault_id, item_id) REFERENCES public.vault_secrets(tenant_id, vault_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, item_id, item_kind) REFERENCES public.vault_secrets(tenant_id, id, item_kind) ON DELETE RESTRICT
);

CREATE INDEX vault_secret_versions_history
    ON public.vault_secret_versions(item_id, version_num DESC, id DESC);

CREATE INDEX vault_secret_versions_dek_epoch
    ON public.vault_secret_versions(tenant_id, vault_id, dek_epoch);

CREATE INDEX vault_secret_versions_outer_dek_epoch
    ON public.vault_secret_versions(tenant_id, vault_id, outer_dek_epoch);

CREATE FUNCTION public.fn_vault_secret_versions_no_manifest_in_e2ee() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF NEW.field_manifest IS NOT NULL AND EXISTS (
        SELECT 1 FROM public.vault
        WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'client_e2ee_double'
    ) THEN
        RAISE EXCEPTION 'field_manifest forbidden on client_e2ee_double vault' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_secret_versions_no_manifest_in_e2ee_ins
BEFORE INSERT ON public.vault_secret_versions
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_secret_versions_no_manifest_in_e2ee();

CREATE TRIGGER vault_secret_versions_no_manifest_in_e2ee_upd
BEFORE UPDATE OF field_manifest, vault_id, tenant_id ON public.vault_secret_versions
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_secret_versions_no_manifest_in_e2ee();

CREATE FUNCTION public.fn_vault_outer_id_epoch_ins() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
DECLARE
    v_store_kind TEXT;
BEGIN
    SELECT store_kind INTO v_store_kind FROM public.vault_meta WHERE singleton = 1;
    IF (NEW.outer_dek_id IS NOT NULL OR NEW.outer_dek_epoch IS NOT NULL) AND (
        v_store_kind IN ('offline_replica', 'local_single_user')
        OR EXISTS (SELECT 1 FROM public.vault WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'server_sealed')
    ) THEN
        RAISE EXCEPTION 'outer_dek forbidden on offline_replica, local_single_user, or server_sealed' USING ERRCODE = '23514';
    END IF;
    IF (NEW.outer_dek_id IS NULL OR NEW.outer_dek_epoch IS NULL)
       AND v_store_kind = 'server'
       AND EXISTS (SELECT 1 FROM public.vault WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'client_e2ee_double') THEN
        RAISE EXCEPTION 'outer_dek required on server client_e2ee_double' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE FUNCTION public.fn_vault_outer_id_epoch_upd() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
DECLARE
    v_store_kind TEXT;
BEGIN
    SELECT store_kind INTO v_store_kind FROM public.vault_meta WHERE singleton = 1;
    IF (NEW.outer_dek_id IS NOT NULL OR NEW.outer_dek_epoch IS NOT NULL)
       AND v_store_kind IN ('offline_replica', 'local_single_user') THEN
        RAISE EXCEPTION 'outer_dek forbidden on offline_replica or local_single_user' USING ERRCODE = '23514';
    END IF;
    IF (NEW.outer_dek_id IS NULL OR NEW.outer_dek_epoch IS NULL)
       AND v_store_kind = 'server'
       AND EXISTS (SELECT 1 FROM public.vault WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'client_e2ee_double') THEN
        RAISE EXCEPTION 'outer_dek required on server client_e2ee_double' USING ERRCODE = '23514';
    END IF;
    IF (NEW.outer_dek_id IS NOT NULL OR NEW.outer_dek_epoch IS NOT NULL)
       AND v_store_kind = 'server'
       AND EXISTS (SELECT 1 FROM public.vault WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'server_sealed')
       AND (
           NEW.dek_epoch <= OLD.dek_epoch
           OR EXISTS (
               SELECT 1 FROM public.vault_key_slot
               WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.vault_id
                 AND slot_layer = 'vault_dek' AND principal_kind = 'server_kek' AND status <> 'revoked'
           )
       ) THEN
        RAISE EXCEPTION 'outer_dek forbidden on server_sealed outside upgrade' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_secret_versions_outer_layer_ins
BEFORE INSERT ON public.vault_secret_versions
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_outer_id_epoch_ins();

CREATE TRIGGER vault_secret_versions_outer_layer_upd
BEFORE UPDATE OF dek_epoch, outer_dek_id, outer_dek_epoch, vault_id, tenant_id ON public.vault_secret_versions
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_outer_id_epoch_upd();

CREATE TABLE public.vault_key_meta (
    item_id BYTEA PRIMARY KEY CHECK (octet_length(item_id) = 16),
    tenant_id BYTEA NOT NULL CHECK (octet_length(tenant_id) = 16),
    vault_id BYTEA NOT NULL CHECK (octet_length(vault_id) = 16),
    item_kind TEXT NOT NULL DEFAULT 'key' CHECK (item_kind = 'key'),
    key_usage TEXT NOT NULL CHECK (key_usage IN ('ssh', 'tls', 'signing', 'symmetric', 'age', 'pgp')),
    key_kind TEXT CHECK (key_kind IS NULL OR key_kind IN ('rsa-2048', 'rsa-3072', 'rsa-4096', 'ec-p256', 'ec-p384', 'ec-p521', 'ed25519', 'x25519', 'symmetric-128', 'symmetric-192', 'symmetric-256')),
    visibility TEXT NOT NULL CHECK (visibility IN ('public', 'private')),
    algorithm TEXT NOT NULL CHECK (char_length(algorithm) BETWEEN 1 AND 64),
    fingerprint TEXT NOT NULL CHECK (char_length(fingerprint) = 64 AND fingerprint ~ '^[0-9a-f]+$'),
    public_blob BYTEA CHECK (public_blob IS NULL OR octet_length(public_blob) <= 8192),
    comment TEXT CHECK (comment IS NULL OR octet_length(comment) <= 256),
    revoked_at TEXT CHECK (revoked_at IS NULL OR revoked_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    updated_at TEXT NOT NULL CHECK (updated_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    row_version BIGINT NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    FOREIGN KEY (tenant_id, vault_id, item_id, item_kind) REFERENCES public.vault_secrets(tenant_id, vault_id, id, item_kind) ON DELETE RESTRICT
);

CREATE INDEX vault_key_meta_fingerprint
    ON public.vault_key_meta(tenant_id, vault_id, key_usage, fingerprint);

CREATE TABLE public.vault_cert_meta (
    item_id BYTEA PRIMARY KEY CHECK (octet_length(item_id) = 16),
    tenant_id BYTEA NOT NULL CHECK (octet_length(tenant_id) = 16),
    vault_id BYTEA NOT NULL CHECK (octet_length(vault_id) = 16),
    item_kind TEXT NOT NULL DEFAULT 'certificate' CHECK (item_kind = 'certificate'),
    encoding TEXT NOT NULL CHECK (encoding IN ('pem', 'der', 'openssh_cert')),
    fingerprint TEXT NOT NULL CHECK (char_length(fingerprint) = 64 AND fingerprint ~ '^[0-9a-f]+$'),
    subject TEXT NOT NULL CHECK (octet_length(subject) <= 512),
    issuer TEXT NOT NULL CHECK (octet_length(issuer) <= 512),
    serial TEXT NOT NULL CHECK (octet_length(serial) BETWEEN 1 AND 128),
    not_before TEXT NOT NULL CHECK (not_before ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    not_after TEXT NOT NULL CHECK (not_after ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    updated_at TEXT NOT NULL CHECK (updated_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    FOREIGN KEY (tenant_id, vault_id, item_id, item_kind) REFERENCES public.vault_secrets(tenant_id, vault_id, id, item_kind) ON DELETE RESTRICT
);

CREATE INDEX vault_cert_meta_fingerprint
    ON public.vault_cert_meta(tenant_id, vault_id, fingerprint);

CREATE INDEX vault_cert_meta_expiry
    ON public.vault_cert_meta(tenant_id, not_after);

CREATE TABLE public.vault_login_index (
    tenant_id BYTEA NOT NULL CHECK (octet_length(tenant_id) = 16),
    vault_id BYTEA NOT NULL CHECK (octet_length(vault_id) = 16),
    item_id BYTEA NOT NULL CHECK (octet_length(item_id) = 16),
    item_kind TEXT NOT NULL DEFAULT 'login' CHECK (item_kind = 'login'),
    dek_epoch BIGINT NOT NULL DEFAULT 1 CHECK (dek_epoch >= 1),
    match_kind TEXT NOT NULL CHECK (match_kind IN ('origin', 'etld1')),
    origin_hmac BYTEA NOT NULL CHECK (octet_length(origin_hmac) = 32),
    PRIMARY KEY (item_id, match_kind, origin_hmac),
    FOREIGN KEY (tenant_id, item_id, item_kind) REFERENCES public.vault_secrets(tenant_id, id, item_kind) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, item_id) REFERENCES public.vault_secrets(tenant_id, vault_id, id) ON DELETE RESTRICT
);

CREATE INDEX vault_login_index_lookup
    ON public.vault_login_index(tenant_id, vault_id, match_kind, origin_hmac, dek_epoch);

CREATE INDEX vault_login_index_dek_epoch
    ON public.vault_login_index(tenant_id, vault_id, dek_epoch);

CREATE TABLE public.vault_secret_links (
    tenant_id BYTEA NOT NULL CHECK (octet_length(tenant_id) = 16),
    vault_id BYTEA NOT NULL CHECK (octet_length(vault_id) = 16),
    link_kind TEXT NOT NULL CHECK (link_kind IN ('cert_key', 'login_ssh_key', 'rotates_with', 'passphrase', 'login_passkey')),
    source_id BYTEA NOT NULL CHECK (octet_length(source_id) = 16),
    source_kind TEXT NOT NULL CHECK (source_kind IN ('secret', 'login', 'key', 'certificate', 'note', 'passkey')),
    target_id BYTEA NOT NULL CHECK (octet_length(target_id) = 16),
    target_kind TEXT NOT NULL CHECK (target_kind IN ('secret', 'login', 'key', 'certificate', 'note', 'passkey')),
    created_at TEXT NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    PRIMARY KEY (tenant_id, link_kind, source_id, target_id),
    CHECK (source_id <> target_id),
    CHECK (link_kind <> 'cert_key' OR (source_kind = 'certificate' AND target_kind = 'key')),
    CHECK (link_kind <> 'login_ssh_key' OR (source_kind = 'login' AND target_kind = 'key')),
    CHECK (link_kind <> 'passphrase' OR (source_kind IN ('key', 'certificate') AND target_kind = 'secret')),
    CHECK (link_kind <> 'login_passkey' OR (source_kind = 'login' AND target_kind = 'passkey')),
    FOREIGN KEY (tenant_id, source_id, source_kind) REFERENCES public.vault_secrets(tenant_id, id, item_kind) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, target_id, target_kind) REFERENCES public.vault_secrets(tenant_id, id, item_kind) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, source_id) REFERENCES public.vault_secrets(tenant_id, vault_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, target_id) REFERENCES public.vault_secrets(tenant_id, vault_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX vault_secret_links_cert_one_key
    ON public.vault_secret_links(tenant_id, source_id)
    WHERE link_kind = 'cert_key';

CREATE UNIQUE INDEX vault_secret_links_one_passphrase
    ON public.vault_secret_links(tenant_id, source_id)
    WHERE link_kind = 'passphrase';

CREATE INDEX vault_secret_links_target
    ON public.vault_secret_links(tenant_id, target_id, link_kind);

CREATE TABLE public.vault_grant (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    tenant_id BYTEA NOT NULL CHECK (octet_length(tenant_id) = 16),
    vault_id BYTEA NOT NULL CHECK (octet_length(vault_id) = 16),
    scope_kind TEXT NOT NULL CHECK (scope_kind IN ('vault', 'folder', 'item')),
    folder_id BYTEA CHECK (folder_id IS NULL OR octet_length(folder_id) = 16),
    item_id BYTEA CHECK (item_id IS NULL OR octet_length(item_id) = 16),
    principal_kind TEXT NOT NULL CHECK (principal_kind IN ('user', 'group', 'service_account')),
    principal_id BYTEA NOT NULL CHECK (octet_length(principal_id) = 16),
    effect TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
    permissions TEXT NOT NULL CHECK (octet_length(permissions) BETWEEN 2 AND 1024),
    expires_at TEXT CHECK (expires_at IS NULL OR expires_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    granted_by_kind TEXT NOT NULL CHECK (granted_by_kind IN ('user', 'service_account', 'system')),
    granted_by_id BYTEA CHECK (granted_by_id IS NULL OR octet_length(granted_by_id) = 16),
    created_at TEXT NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    updated_at TEXT NOT NULL CHECK (updated_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    revoked_at TEXT CHECK (revoked_at IS NULL OR revoked_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    CHECK (
        (scope_kind = 'vault' AND folder_id IS NULL AND item_id IS NULL) OR
        (scope_kind = 'folder' AND folder_id IS NOT NULL AND item_id IS NULL) OR
        (scope_kind = 'item' AND folder_id IS NULL AND item_id IS NOT NULL)
    ),
    FOREIGN KEY (tenant_id, vault_id) REFERENCES public.vault(tenant_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, folder_id) REFERENCES public.vault_folder(tenant_id, vault_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, item_id) REFERENCES public.vault_secrets(tenant_id, vault_id, id) ON DELETE RESTRICT
);

CREATE INDEX vault_grant_principal
    ON public.vault_grant(tenant_id, vault_id, principal_kind, principal_id)
    WHERE revoked_at IS NULL;

CREATE INDEX vault_grant_scope
    ON public.vault_grant(tenant_id, vault_id, scope_kind, folder_id, item_id)
    WHERE revoked_at IS NULL;

CREATE TABLE public.vault_audit (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    chain_scope BYTEA NOT NULL CHECK (octet_length(chain_scope) = 16),
    chain_seq BIGINT NOT NULL CHECK (chain_seq >= 1),
    tenant_id BYTEA CHECK (tenant_id IS NULL OR octet_length(tenant_id) = 16),
    vault_id BYTEA CHECK (vault_id IS NULL OR octet_length(vault_id) = 16),
    actor_kind TEXT NOT NULL CHECK (actor_kind IN ('user', 'service_account', 'system', 'anonymous')),
    actor_id BYTEA CHECK (actor_id IS NULL OR octet_length(actor_id) = 16),
    token_id BYTEA CHECK (token_id IS NULL OR octet_length(token_id) = 16),
    action TEXT NOT NULL CHECK (octet_length(action) BETWEEN 1 AND 128),
    subject_kind TEXT CHECK (subject_kind IS NULL OR octet_length(subject_kind) <= 64),
    subject_id BYTEA CHECK (subject_id IS NULL OR octet_length(subject_id) = 16),
    outcome TEXT NOT NULL CHECK (outcome IN ('ok', 'denied', 'error')),
    ip TEXT CHECK (ip IS NULL OR octet_length(ip) <= 64),
    user_agent TEXT CHECK (user_agent IS NULL OR octet_length(user_agent) <= 512),
    detail_code TEXT CHECK (detail_code IS NULL OR octet_length(detail_code) <= 64),
    prev_hash BYTEA NOT NULL CHECK (octet_length(prev_hash) = 32),
    entry_hash BYTEA NOT NULL CHECK (octet_length(entry_hash) = 32),
    created_at TEXT NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    UNIQUE (chain_scope, chain_seq),
    CHECK (
        (tenant_id IS NULL AND chain_scope = decode('00000000000000000000000000000000', 'hex')) OR
        (tenant_id IS NOT NULL AND chain_scope = tenant_id)
    )
);

CREATE INDEX vault_audit_tenant_time
    ON public.vault_audit(tenant_id, created_at DESC, id DESC);

CREATE INDEX vault_audit_vault_time
    ON public.vault_audit(vault_id, created_at DESC, id DESC);

CREATE FUNCTION public.fn_vault_audit_chain_guard_ins() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
DECLARE
    v_max_seq BIGINT;
    v_prev_hash BYTEA;
BEGIN
    SELECT COALESCE(MAX(chain_seq), 0) INTO v_max_seq
    FROM public.vault_audit WHERE chain_scope = NEW.chain_scope;
    IF NEW.chain_seq <> v_max_seq + 1 THEN
        RAISE EXCEPTION 'vault_audit.chain_seq must be monotonic per chain_scope' USING ERRCODE = '23514';
    END IF;
    IF NEW.chain_seq = 1 THEN
        IF NEW.prev_hash <> decode('0000000000000000000000000000000000000000000000000000000000000000', 'hex') THEN
            RAISE EXCEPTION 'vault_audit.prev_hash must be 32 zero bytes for chain_seq = 1' USING ERRCODE = '23514';
        END IF;
    ELSE
        SELECT entry_hash INTO v_prev_hash
        FROM public.vault_audit
        WHERE chain_scope = NEW.chain_scope AND chain_seq = NEW.chain_seq - 1;
        IF v_prev_hash IS NULL OR NEW.prev_hash <> v_prev_hash THEN
            RAISE EXCEPTION 'vault_audit.prev_hash must match previous entry_hash' USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_audit_chain_guard_ins
BEFORE INSERT ON public.vault_audit
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_audit_chain_guard_ins();

CREATE TRIGGER vault_audit_no_update
BEFORE UPDATE ON public.vault_audit
FOR EACH ROW EXECUTE FUNCTION public.fn_append_only_guard();

CREATE TRIGGER vault_audit_no_delete
BEFORE DELETE ON public.vault_audit
FOR EACH ROW EXECUTE FUNCTION public.fn_append_only_guard();

CREATE TABLE public.vault_change_log (
    vault_id BYTEA NOT NULL CHECK (octet_length(vault_id) = 16),
    sync_seq BIGINT NOT NULL CHECK (sync_seq >= 1),
    tenant_id BYTEA NOT NULL CHECK (octet_length(tenant_id) = 16),
    folder_id BYTEA CHECK (folder_id IS NULL OR octet_length(folder_id) = 16),
    entity_kind TEXT NOT NULL CHECK (entity_kind IN (
        'vault', 'folder', 'key_slot', 'item', 'item_version', 'item_link', 'grant',
        'file', 'icon', 'tag', 'agent_policy'
    )),
    entity_id BYTEA NOT NULL CHECK (octet_length(entity_id) = 16),
    item_kind TEXT CHECK (item_kind IS NULL OR item_kind IN ('secret', 'login', 'key', 'certificate', 'note', 'passkey')),
    op TEXT NOT NULL CHECK (op IN ('upsert', 'trash', 'restore', 'delete')),
    created_at TEXT NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    PRIMARY KEY (vault_id, sync_seq),
    FOREIGN KEY (tenant_id, vault_id) REFERENCES public.vault(tenant_id, id) ON DELETE RESTRICT
);

CREATE INDEX vault_change_log_entity
    ON public.vault_change_log(tenant_id, vault_id, entity_kind, entity_id);

CREATE TABLE public.vault_sync_cursor (
    tenant_id BYTEA NOT NULL CHECK (octet_length(tenant_id) = 16),
    vault_id BYTEA NOT NULL CHECK (octet_length(vault_id) = 16),
    device_id BYTEA NOT NULL CHECK (octet_length(device_id) = 16),
    last_sync_seq BIGINT NOT NULL DEFAULT 0 CHECK (last_sync_seq >= 0),
    last_synced_at TEXT NOT NULL CHECK (last_synced_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    PRIMARY KEY (tenant_id, vault_id, device_id),
    FOREIGN KEY (tenant_id, vault_id) REFERENCES public.vault(tenant_id, id) ON DELETE RESTRICT
);

CREATE TABLE public.vault_local_unlock_slot (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    slot_label TEXT NOT NULL CHECK (octet_length(slot_label) BETWEEN 1 AND 128),
    factor_manifest BYTEA NOT NULL CHECK (octet_length(factor_manifest) BETWEEN 2 AND 4096),
    wrapped_local_mk BYTEA CHECK (
        (status = 'active' AND wrapped_local_mk IS NOT NULL AND octet_length(wrapped_local_mk) >= 62)
        OR (status = 'revoked' AND wrapped_local_mk IS NULL)
    ),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    created_at TEXT NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    updated_at TEXT NOT NULL CHECK (updated_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    revoked_at TEXT CHECK (revoked_at IS NULL OR revoked_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    row_version BIGINT NOT NULL DEFAULT 0 CHECK (row_version >= 0)
);

CREATE INDEX vault_local_unlock_slot_active
    ON public.vault_local_unlock_slot(status);

CREATE FUNCTION public.fn_vault_local_unlock_slot_upd() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF OLD.status = 'revoked' AND NEW.status <> 'revoked' THEN
        RAISE EXCEPTION 'revoked local unlock slot cannot be un-revoked' USING ERRCODE = '23514';
    END IF;
    IF OLD.status = 'active' AND NEW.status <> 'active' AND NOT EXISTS (
        SELECT 1 FROM public.vault_local_unlock_slot s2
        WHERE s2.id <> OLD.id AND s2.status = 'active'
    ) THEN
        RAISE EXCEPTION 'cannot deactivate sole remaining active local unlock slot' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_local_unlock_slot_upd
BEFORE UPDATE OF status ON public.vault_local_unlock_slot
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_local_unlock_slot_upd();

CREATE FUNCTION public.fn_vault_local_unlock_slot_del() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF OLD.status = 'revoked' THEN
        RAISE EXCEPTION 'revoked local unlock slot cannot be deleted' USING ERRCODE = '23514';
    END IF;
    IF OLD.status = 'active' AND NOT EXISTS (
        SELECT 1 FROM public.vault_local_unlock_slot s2
        WHERE s2.id <> OLD.id AND s2.status = 'active'
    ) THEN
        RAISE EXCEPTION 'cannot delete sole remaining active local unlock slot' USING ERRCODE = '23514';
    END IF;
    RETURN OLD;
END $$;

CREATE TRIGGER vault_local_unlock_slot_del
BEFORE DELETE ON public.vault_local_unlock_slot
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_local_unlock_slot_del();

CREATE TABLE public.vault_sync_remote (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    vault_id BYTEA NOT NULL CHECK (octet_length(vault_id) = 16),
    remote_url TEXT NOT NULL CHECK (octet_length(remote_url) BETWEEN 1 AND 512),
    remote_tenant_id BYTEA NOT NULL CHECK (octet_length(remote_tenant_id) = 16),
    remote_vault_id BYTEA NOT NULL CHECK (octet_length(remote_vault_id) = 16),
    last_pushed_seq BIGINT NOT NULL DEFAULT 0 CHECK (last_pushed_seq >= 0),
    last_pulled_seq BIGINT NOT NULL DEFAULT 0 CHECK (last_pulled_seq >= 0),
    last_synced_at TEXT CHECK (last_synced_at IS NULL OR last_synced_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    created_at TEXT NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    updated_at TEXT NOT NULL CHECK (updated_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    UNIQUE (vault_id, remote_url),
    FOREIGN KEY (vault_id) REFERENCES public.vault(id) ON DELETE RESTRICT
);

CREATE INDEX vault_sync_remote_vault
    ON public.vault_sync_remote(vault_id);

CREATE TABLE public.vault_secret_tags (
    tenant_id BYTEA NOT NULL CHECK (octet_length(tenant_id) = 16),
    vault_id BYTEA NOT NULL CHECK (octet_length(vault_id) = 16),
    item_id BYTEA NOT NULL CHECK (octet_length(item_id) = 16),
    tag_key TEXT NOT NULL CHECK (
        octet_length(tag_key) BETWEEN 1 AND 64
        AND position('=' IN tag_key) = 0
        AND tag_key !~ '[\x01-\x1F\x7F]'
    ),
    has_value BIGINT NOT NULL DEFAULT 0 CHECK (has_value IN (0, 1)),
    tag_value TEXT NOT NULL DEFAULT '' CHECK (
        octet_length(tag_value) <= 128
        AND (has_value = 1 OR tag_value = '')
        AND tag_value !~ '[\x01-\x1F\x7F]'
    ),
    created_at TEXT NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    PRIMARY KEY (tenant_id, vault_id, item_id, tag_key),
    FOREIGN KEY (tenant_id, vault_id, item_id) REFERENCES public.vault_secrets(tenant_id, vault_id, id) ON DELETE RESTRICT
);

CREATE INDEX vault_secret_tags_lookup
    ON public.vault_secret_tags(tenant_id, vault_id, tag_key, has_value, tag_value);

CREATE FUNCTION public.fn_vault_secret_tags_no_e2ee_server() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF (SELECT store_kind FROM public.vault_meta WHERE singleton = 1) = 'server'
       AND EXISTS (
           SELECT 1 FROM public.vault
           WHERE tenant_id = NEW.tenant_id AND id = NEW.vault_id AND encryption_mode = 'client_e2ee_double'
       ) THEN
        RAISE EXCEPTION 'plaintext tags forbidden on server client_e2ee_double vault' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_secret_tags_no_e2ee_server_ins
BEFORE INSERT ON public.vault_secret_tags
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_secret_tags_no_e2ee_server();

CREATE TRIGGER vault_secret_tags_no_e2ee_server_upd
BEFORE UPDATE ON public.vault_secret_tags
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_secret_tags_no_e2ee_server();

CREATE TABLE public.vault_secret_files (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    tenant_id BYTEA NOT NULL CHECK (octet_length(tenant_id) = 16),
    vault_id BYTEA NOT NULL CHECK (octet_length(vault_id) = 16),
    item_id BYTEA NOT NULL CHECK (octet_length(item_id) = 16),
    dek_id BYTEA NOT NULL CHECK (octet_length(dek_id) = 16),
    dek_epoch BIGINT NOT NULL CHECK (dek_epoch >= 1),
    outer_dek_id BYTEA CHECK (outer_dek_id IS NULL OR octet_length(outer_dek_id) = 16),
    outer_dek_epoch BIGINT CHECK (outer_dek_epoch IS NULL OR outer_dek_epoch >= 1),
    meta_cipher BYTEA NOT NULL CHECK (octet_length(meta_cipher) >= 73),
    ciphertext BYTEA NOT NULL CHECK (octet_length(ciphertext) BETWEEN 73 AND 16779400),
    plaintext_size BIGINT NOT NULL CHECK (plaintext_size BETWEEN 0 AND 16777216),
    created_by_kind TEXT NOT NULL CHECK (created_by_kind IN ('user', 'service_account', 'system')),
    created_by_id BYTEA CHECK (created_by_id IS NULL OR octet_length(created_by_id) = 16),
    created_at TEXT NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    CHECK ((outer_dek_id IS NULL AND outer_dek_epoch IS NULL) OR (outer_dek_id IS NOT NULL AND outer_dek_epoch IS NOT NULL AND outer_dek_epoch >= 1)),
    FOREIGN KEY (tenant_id, vault_id, item_id) REFERENCES public.vault_secrets(tenant_id, vault_id, id) ON DELETE RESTRICT
);

CREATE INDEX vault_secret_files_item
    ON public.vault_secret_files(tenant_id, vault_id, item_id, created_at);

CREATE INDEX vault_secret_files_dek_epoch
    ON public.vault_secret_files(tenant_id, vault_id, dek_epoch);

CREATE INDEX vault_secret_files_outer_dek_epoch
    ON public.vault_secret_files(tenant_id, vault_id, outer_dek_epoch);

CREATE TRIGGER vault_secret_files_outer_layer_ins
BEFORE INSERT ON public.vault_secret_files
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_outer_id_epoch_ins();

CREATE TRIGGER vault_secret_files_outer_layer_upd
BEFORE UPDATE OF dek_epoch, outer_dek_id, outer_dek_epoch, vault_id, tenant_id ON public.vault_secret_files
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_outer_id_epoch_upd();

CREATE TABLE public.vault_passkey_index (
    item_id BYTEA NOT NULL CHECK (octet_length(item_id) = 16),
    tenant_id BYTEA NOT NULL CHECK (octet_length(tenant_id) = 16),
    vault_id BYTEA NOT NULL CHECK (octet_length(vault_id) = 16),
    item_kind TEXT NOT NULL DEFAULT 'passkey' CHECK (item_kind = 'passkey'),
    dek_epoch BIGINT NOT NULL DEFAULT 1 CHECK (dek_epoch >= 1),
    rp_id_hmac BYTEA NOT NULL CHECK (octet_length(rp_id_hmac) = 32),
    cred_id_hmac BYTEA NOT NULL CHECK (octet_length(cred_id_hmac) = 32),
    PRIMARY KEY (tenant_id, vault_id, item_id, cred_id_hmac),
    FOREIGN KEY (tenant_id, item_id, item_kind) REFERENCES public.vault_secrets(tenant_id, id, item_kind) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, item_id) REFERENCES public.vault_secrets(tenant_id, vault_id, id) ON DELETE RESTRICT
);

CREATE INDEX vault_passkey_index_lookup
    ON public.vault_passkey_index(tenant_id, vault_id, rp_id_hmac, dek_epoch);

CREATE INDEX vault_passkey_index_dek_epoch
    ON public.vault_passkey_index(tenant_id, vault_id, dek_epoch);

CREATE TABLE public.vault_agent_policy (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    tenant_id BYTEA NOT NULL CHECK (octet_length(tenant_id) = 16),
    vault_id BYTEA NOT NULL CHECK (octet_length(vault_id) = 16),
    name TEXT NOT NULL CHECK (
        octet_length(name) BETWEEN 1 AND 128
        AND name !~ '[\x01-\x1F\x7F]'
    ),
    description TEXT CHECK (
        description IS NULL
        OR (octet_length(description) <= 512 AND description !~ '[\x01-\x1F\x7F]')
    ),
    effect TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
    folder_id BYTEA CHECK (folder_id IS NULL OR octet_length(folder_id) = 16),
    include_subfolders BIGINT NOT NULL DEFAULT 0 CHECK (include_subfolders IN (0, 1)),
    item_id BYTEA CHECK (item_id IS NULL OR octet_length(item_id) = 16),
    path_pattern TEXT CHECK (path_pattern IS NULL OR octet_length(path_pattern) BETWEEN 1 AND 1024),
    tag_key TEXT CHECK (tag_key IS NULL OR (octet_length(tag_key) BETWEEN 1 AND 64 AND position('=' IN tag_key) = 0)),
    tag_value TEXT CHECK (tag_value IS NULL OR octet_length(tag_value) <= 128),
    allowed_fields TEXT NOT NULL CHECK (octet_length(allowed_fields) BETWEEN 2 AND 16384),
    can_use BIGINT NOT NULL CHECK (can_use IN (0, 1)),
    can_read_meta BIGINT NOT NULL CHECK (can_read_meta IN (0, 1)),
    can_reveal BIGINT NOT NULL CHECK (can_reveal IN (0, 1)),
    can_write BIGINT NOT NULL CHECK (can_write IN (0, 1)),
    allowed_commands TEXT NOT NULL CHECK (octet_length(allowed_commands) BETWEEN 2 AND 16384),
    priority BIGINT NOT NULL DEFAULT 0,
    disabled BIGINT NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
    created_at TEXT NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    updated_at TEXT NOT NULL CHECK (updated_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    revoked_at TEXT CHECK (revoked_at IS NULL OR revoked_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    row_version BIGINT NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    CHECK (tag_value IS NULL OR tag_key IS NOT NULL),
    FOREIGN KEY (tenant_id, vault_id) REFERENCES public.vault(tenant_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, folder_id) REFERENCES public.vault_folder(tenant_id, vault_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, vault_id, item_id) REFERENCES public.vault_secrets(tenant_id, vault_id, id) ON DELETE RESTRICT
);

CREATE INDEX vault_agent_policy_vault
    ON public.vault_agent_policy(tenant_id, vault_id, created_at);

CREATE INDEX vault_agent_policy_item
    ON public.vault_agent_policy(tenant_id, vault_id, item_id)
    WHERE item_id IS NOT NULL;

CREATE INDEX vault_agent_policy_folder
    ON public.vault_agent_policy(tenant_id, vault_id, folder_id)
    WHERE folder_id IS NOT NULL;

CREATE INDEX vault_agent_policy_active_lookup
    ON public.vault_agent_policy(tenant_id, vault_id, effect)
    WHERE revoked_at IS NULL;

CREATE FUNCTION public.fn_vault_agent_policy_upd() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF OLD.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'cannot clear or alter revoked vault_agent_policy' USING ERRCODE = '23514';
    END IF;
    IF NEW.id <> OLD.id
       OR NEW.tenant_id <> OLD.tenant_id
       OR NEW.vault_id <> OLD.vault_id
       OR NEW.folder_id IS DISTINCT FROM OLD.folder_id
       OR NEW.item_id IS DISTINCT FROM OLD.item_id
       OR NEW.effect <> OLD.effect
       OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'vault_agent_policy identity and effect are immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_agent_policy_upd
BEFORE UPDATE ON public.vault_agent_policy
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_agent_policy_upd();

CREATE TRIGGER vault_agent_policy_no_delete
BEFORE DELETE ON public.vault_agent_policy
FOR EACH ROW EXECUTE FUNCTION public.fn_append_only_guard();

CREATE TABLE public.vault_agent_token (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    tenant_id BYTEA NOT NULL CHECK (octet_length(tenant_id) = 16),
    vault_id BYTEA NOT NULL CHECK (octet_length(vault_id) = 16),
    label TEXT NOT NULL CHECK (
        octet_length(label) BETWEEN 1 AND 128
        AND label !~ '[\x01-\x1F\x7F]'
    ),
    token_prefix TEXT NOT NULL CHECK (
        char_length(token_prefix) = 16
        AND token_prefix ~ '^vgc_[A-Za-z0-9_-]{12}$'
    ),
    token_hash BYTEA NOT NULL CHECK (octet_length(token_hash) = 32),
    policy_ids TEXT NOT NULL CHECK (octet_length(policy_ids) BETWEEN 38 AND 2048),
    expires_at TEXT CHECK (expires_at IS NULL OR expires_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    max_uses BIGINT CHECK (max_uses IS NULL OR max_uses >= 1),
    used_count BIGINT NOT NULL DEFAULT 0 CHECK (used_count >= 0 AND (max_uses IS NULL OR used_count <= max_uses)),
    last_used_at TEXT CHECK (last_used_at IS NULL OR last_used_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    created_at TEXT NOT NULL CHECK (created_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    revoked_at TEXT CHECK (revoked_at IS NULL OR revoked_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    row_version BIGINT NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    CHECK (expires_at IS NULL OR expires_at > created_at),
    FOREIGN KEY (tenant_id, vault_id) REFERENCES public.vault(tenant_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX vault_agent_token_prefix
    ON public.vault_agent_token(token_prefix);

CREATE INDEX vault_agent_token_vault
    ON public.vault_agent_token(tenant_id, vault_id, created_at);

CREATE FUNCTION public.fn_vault_agent_token_upd() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF OLD.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'cannot clear or alter revoked vault_agent_token' USING ERRCODE = '23514';
    END IF;
    IF NEW.id <> OLD.id
       OR NEW.tenant_id <> OLD.tenant_id
       OR NEW.vault_id <> OLD.vault_id
       OR NEW.token_prefix <> OLD.token_prefix
       OR NEW.token_hash <> OLD.token_hash
       OR NEW.policy_ids <> OLD.policy_ids
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
       OR NEW.max_uses IS DISTINCT FROM OLD.max_uses
       OR NEW.created_at <> OLD.created_at
       OR NEW.used_count < OLD.used_count THEN
        RAISE EXCEPTION 'vault_agent_token identity fields are immutable and used_count cannot decrease' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_agent_token_upd
BEFORE UPDATE ON public.vault_agent_token
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_agent_token_upd();

CREATE TRIGGER vault_agent_token_no_delete
BEFORE DELETE ON public.vault_agent_token
FOR EACH ROW EXECUTE FUNCTION public.fn_append_only_guard();

CREATE TABLE public.vault_local_factor_hint (
    slot_id BYTEA NOT NULL CHECK (octet_length(slot_id) = 16),
    factor_idx BIGINT NOT NULL CHECK (factor_idx BETWEEN 0 AND 7),
    factor_kind TEXT NOT NULL CHECK (factor_kind IN ('fido2_hmac_secret', 'os_keyring', 'yubikey_challenge')),
    hint_json TEXT NOT NULL CHECK (
        octet_length(hint_json) BETWEEN 2 AND 1024
        AND hint_json !~ '[\x01-\x1F\x7F]'
    ),
    updated_at TEXT NOT NULL CHECK (updated_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}000Z$'),
    PRIMARY KEY (slot_id, factor_idx),
    FOREIGN KEY (slot_id) REFERENCES public.vault_local_unlock_slot(id) ON DELETE RESTRICT
);

CREATE FUNCTION public.fn_vault_encryption_mode_upgrade_check() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_catalog AS $$
BEGIN
    IF OLD.encryption_mode = 'server_sealed' AND NEW.encryption_mode = 'client_e2ee_double' THEN
        IF (SELECT store_kind FROM public.vault_meta WHERE singleton = 1) <> 'server'
           OR NEW.outer_dek_id IS NULL
           OR NEW.outer_dek_epoch IS NULL
           OR NEW.current_dek_epoch <= OLD.current_dek_epoch
           OR NEW.sync_seq <= OLD.sync_seq
           OR NEW.min_sync_seq <> NEW.sync_seq
           OR EXISTS (
               SELECT 1 FROM public.vault_secrets
               WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
                 AND (title IS NOT NULL OR dek_epoch <> NEW.current_dek_epoch OR outer_dek_epoch IS NULL OR outer_dek_epoch <> NEW.outer_dek_epoch)
           )
           OR EXISTS (
               SELECT 1 FROM public.vault_folder
               WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
                 AND (dek_epoch <> NEW.current_dek_epoch OR outer_dek_epoch IS NULL OR outer_dek_epoch <> NEW.outer_dek_epoch)
           )
           OR EXISTS (
               SELECT 1 FROM public.vault_secret_versions
               WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
                 AND (field_manifest IS NOT NULL OR dek_id <> NEW.current_dek_id OR dek_epoch <> NEW.current_dek_epoch OR outer_dek_id IS NULL OR outer_dek_id <> NEW.outer_dek_id OR outer_dek_epoch IS NULL OR outer_dek_epoch <> NEW.outer_dek_epoch)
           )
           OR EXISTS (
               SELECT 1 FROM public.vault_secret_files
               WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
                 AND (dek_id <> NEW.current_dek_id OR dek_epoch <> NEW.current_dek_epoch OR outer_dek_id IS NULL OR outer_dek_id <> NEW.outer_dek_id OR outer_dek_epoch IS NULL OR outer_dek_epoch <> NEW.outer_dek_epoch)
           )
           OR EXISTS (
               SELECT 1 FROM public.vault_login_index
               WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
                 AND dek_epoch <> NEW.current_dek_epoch
           )
           OR EXISTS (
               SELECT 1 FROM public.vault_passkey_index
               WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
                 AND dek_epoch <> NEW.current_dek_epoch
           )
           OR EXISTS (
               SELECT 1 FROM public.vault_secret_tags
               WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
           )
           OR EXISTS (
               SELECT 1 FROM public.vault_icons
               WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
                 AND kind = 'custom_png'
           )
           OR EXISTS (
               SELECT 1 FROM public.vault_key_slot
               WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
                 AND slot_layer = 'vault_dek' AND principal_kind = 'server_kek' AND status <> 'revoked'
           )
           OR NOT EXISTS (
               SELECT 1 FROM public.vault_key_slot
               WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
                 AND slot_layer = 'outer_server_dek' AND principal_kind = 'server_kek'
                 AND dek_id = NEW.outer_dek_id AND dek_epoch = NEW.outer_dek_epoch AND status = 'active'
           )
           OR NOT EXISTS (
               SELECT 1 FROM public.vault_key_slot
               WHERE tenant_id = NEW.tenant_id AND vault_id = NEW.id
                 AND slot_layer = 'vault_dek' AND principal_kind IN ('user', 'service_account', 'org_escrow', 'recovery', 'local_mk')
                 AND dek_id = NEW.current_dek_id AND dek_epoch = NEW.current_dek_epoch AND status = 'active'
           )
           OR (
               EXISTS (
                   SELECT 1 FROM public.vault_encryption_policy p
                   WHERE p.tenant_id = NEW.tenant_id AND p.scope_kind = 'tenant' AND p.scope_id = NEW.tenant_id
                     AND (
                         (NEW.owner_kind IN ('tenant', 'service_account') AND p.require_org_escrow = 1)
                         OR (NEW.owner_kind = 'user' AND p.require_escrow_on_user_vaults = 1)
                     )
               )
               AND NOT EXISTS (
                   SELECT 1 FROM public.vault_key_slot s
                   JOIN public.vault_principal_key k ON k.tenant_id = s.tenant_id AND k.id = s.recipient_key_id
                   WHERE s.tenant_id = NEW.tenant_id AND s.vault_id = NEW.id
                     AND s.slot_layer = 'vault_dek' AND s.principal_kind = 'org_escrow' AND s.principal_id = NEW.tenant_id
                     AND s.dek_id = NEW.current_dek_id AND s.dek_epoch = NEW.current_dek_epoch AND s.status = 'active'
                     AND k.status = 'active' AND (k.expires_at IS NULL OR k.expires_at > NEW.updated_at)
               )
           ) THEN
            RAISE EXCEPTION 'upgrade requires server store, clean re-encrypted state, slots, and sync_seq reset' USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER vault_encryption_mode_upgrade_check
BEFORE UPDATE OF encryption_mode ON public.vault
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_encryption_mode_upgrade_check();
