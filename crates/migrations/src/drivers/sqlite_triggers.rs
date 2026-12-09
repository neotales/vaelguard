//! Defense-in-depth SQLite triggers enforcing append-only audit/CRL chains,
//! irreversible slot/policy/token revocation, anti-lockout, and E2EE non-downgrade.

/// All SQLite trigger names owned by the `"vault"` migration ledger.
pub const SQLITE_TRIGGER_NAMES: [&str; 56] = [
    "vault_org_ca_ins_refs",
    "vault_org_ca_immutable_fields",
    "vault_org_ca_crl_monotonic",
    "vault_org_ca_crl_advance_seq",
    "vault_org_ca_crl_no_update",
    "vault_org_ca_crl_no_delete",
    "vault_principal_key_chain_guard_ins",
    "vault_principal_key_immutable_fields",
    "vault_principal_key_no_unrevoke",
    "vault_owner_immutable",
    "vault_outer_dek_store_mode_ins",
    "vault_outer_dek_store_mode_upd",
    "vault_encryption_mode_no_downgrade",
    "vault_encryption_mode_upgrade_check",
    "vault_folder_outer_layer_ins",
    "vault_folder_outer_layer_upd",
    "vault_key_slot_no_server_kek_in_e2ee_ins",
    "vault_key_slot_no_server_kek_in_e2ee_upd",
    "vault_key_slot_outer_layer_guard_ins",
    "vault_key_slot_outer_layer_guard_upd",
    "vault_key_slot_no_unrevoke",
    "vault_key_slot_no_delete_revoked",
    "vault_key_slot_escrow_guard_upd",
    "vault_key_slot_escrow_guard_del",
    "vault_secrets_no_plaintext_title_in_e2ee_ins",
    "vault_secrets_no_plaintext_title_in_e2ee_upd",
    "vault_secrets_outer_layer_ins",
    "vault_secrets_outer_layer_upd",
    "vault_secret_versions_no_manifest_in_e2ee_ins",
    "vault_secret_versions_no_manifest_in_e2ee_upd",
    "vault_secret_versions_outer_layer_ins",
    "vault_secret_versions_outer_layer_upd",
    "vault_audit_chain_guard_ins",
    "vault_audit_no_update",
    "vault_audit_no_delete",
    "vault_local_unlock_slot_no_lockout_upd",
    "vault_local_unlock_slot_no_lockout_del",
    "vault_local_unlock_slot_no_unrevoke",
    "vault_local_unlock_slot_no_delete_revoked",
    "vault_icons_no_custom_in_e2ee_server_ins",
    "vault_icons_immutable_ids",
    "vault_secrets_icon_ref_ins",
    "vault_secrets_icon_ref_upd",
    "vault_folder_icon_ref_ins",
    "vault_folder_icon_ref_upd",
    "vault_icons_no_delete_in_use",
    "vault_secret_tags_no_e2ee_server_ins",
    "vault_secret_tags_no_e2ee_server_upd",
    "vault_secret_files_outer_layer_ins",
    "vault_secret_files_outer_layer_upd",
    "vault_agent_policy_immutable",
    "vault_agent_policy_no_unrevoke",
    "vault_agent_policy_no_delete",
    "vault_agent_token_immutable",
    "vault_agent_token_no_unrevoke",
    "vault_agent_token_no_delete",
];

/// Rendered SQLite defense-in-depth trigger DDL.
pub const SQLITE_VAULT_TRIGGERS: &str = r"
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
";
