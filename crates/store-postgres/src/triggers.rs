//! Defense-in-depth PostgreSQL PL/pgSQL trigger functions and triggers enforcing
//! append-only audit/CRL chains, irreversible revocation, anti-lockout, and E2EE non-downgrade.

/// Rendered PostgreSQL defense-in-depth trigger DDL.
pub const POSTGRES_VAULT_TRIGGERS: &str = r"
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

CREATE TRIGGER vault_secret_files_outer_layer_ins
BEFORE INSERT ON public.vault_secret_files
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_outer_id_epoch_ins();

CREATE TRIGGER vault_secret_files_outer_layer_upd
BEFORE UPDATE OF dek_epoch, outer_dek_id, outer_dek_epoch, vault_id, tenant_id ON public.vault_secret_files
FOR EACH ROW EXECUTE FUNCTION public.fn_vault_outer_id_epoch_upd();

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
";
