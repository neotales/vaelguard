//! Members, member groups, grants, expiring member shares, and agent
//! policies/tokens. Every multi-user operation is server-only
//! (`StoreFormat::RemoteServer`); `local_sqlite` rejects them all with
//! [`StoreError::Unsupported`].

use neotales_dbapi::query::prelude::{Delete, Insert, Select, Update, col};
use vaelguard_core::{
    ActorKind, AgentPolicyDecision, AgentPolicyEvalContext, AgentTokenConsumeRequest,
    AgentTokenConsumeResult, AuditOutcome, ChangeEntityKind, ChangeOp, EncryptionMode,
    EvalGrantRequest, GrantEffect, GrantScopeKind, Id, KeyBytes, KeyVisibility,
    MAX_MEMBER_SHARE_TTL_SECS, MAX_MEMBER_SHARE_VIEWS, MemberRole, MemberShareRedemption,
    MemberState, RedeemMemberShareRequest, ShareDomain, StoreError, Timestamp, VaultAgentPolicy,
    VaultAgentToken, VaultAuditInput, VaultCapability, VaultGrant, VaultMember, VaultMemberGroup,
    VaultMemberShare, encode_agent_allowed_commands, encode_agent_allowed_fields,
    encode_agent_policy_ids, encode_canonical_permissions, evaluate_agent_policies,
    validate_agent_policy, validate_token_prefix,
};

use super::{
    DbapiVaultStore, DialectExec, append_audit_opt, bump_and_log, cas_check, insert_row,
    lock_and_require_writable, row_limit, values,
};
use crate::params::{
    bool_p, bytes, i64_p, id, map_db_error, opt_id, opt_text, opt_ts_p, text, ts_p, u64_p,
};
use crate::provider::VaultSessionProvider;
use crate::rows::{
    row_to_agent_policy, row_to_agent_token, row_to_grant, row_to_member, row_to_member_group,
    row_to_member_share,
};
use crate::tx_helpers::{append_audit_row, eval_grants_with_denies_in_tx, lock_vault_meta};

impl<P: VaultSessionProvider> DbapiVaultStore<P> {
    // -- Members ------------------------------------------------------------

    pub(crate) async fn upsert_member_impl(
        &self,
        member: &VaultMember,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        self.ensure_remote()?;
        if member.principal_id == vaelguard_core::ROOT_UUID {
            return Err(StoreError::Invalid);
        }
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        super::load_scope_tx(&mut tx, member.scope_id).await?;
        let existing = tx
            .fetch_first_query_async(
                &Select::from_table("vault_member")
                    .select("principal_id")
                    .where_eq("scope_id", id(member.scope_id).value().clone())
                    .where_eq("principal_id", id(member.principal_id).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?;
        if existing.is_some() {
            let params = [
                text(member.role.as_str()),
                text(member.state.as_str()),
                ts_p(member.updated_at)?,
                id(member.scope_id),
                id(member.principal_id),
            ];
            tx.execute_query_async(
                &Update::table("vault_member")
                    .set("role", params[0].value().clone())
                    .set("state", params[1].value().clone())
                    .set("updated_at", params[2].value().clone())
                    .set("row_version", col("row_version").plus(1_i64))
                    .where_eq("scope_id", params[3].value().clone())
                    .where_eq("principal_id", params[4].value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        } else {
            const COLS: [&str; 7] = [
                "scope_id",
                "principal_id",
                "role",
                "state",
                "created_at",
                "updated_at",
                "row_version",
            ];
            let params = vec![
                id(member.scope_id),
                id(member.principal_id),
                text(member.role.as_str()),
                text(member.state.as_str()),
                ts_p(member.created_at)?,
                ts_p(member.updated_at)?,
                u64_p(member.row_version)?,
            ];
            insert_row(&mut tx, "vault_member", &COLS, &params).await?;
        }
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    pub(crate) async fn get_member_impl(
        &self,
        scope_id: Id,
        principal_id: Id,
    ) -> Result<VaultMember, StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        let member = load_member_tx(&mut session, scope_id, principal_id).await?;
        Ok(member)
    }

    pub(crate) async fn list_members_impl(
        &self,
        scope_id: Id,
        include_revoked: bool,
    ) -> Result<Vec<VaultMember>, StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        super::load_scope_tx(&mut session, scope_id).await?;
        let mut query = Select::from_table("vault_member")
            .select_all()
            .where_eq("scope_id", id(scope_id).value().clone())
            .order_asc("created_at")
            .order_asc("principal_id");
        if !include_revoked {
            query = query.where_ne("state", "revoked");
        }
        let rows = session
            .fetch_all_query_async(&query, row_limit(8192))
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_member).collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn set_member_role_state_impl(
        &self,
        scope_id: Id,
        principal_id: Id,
        role: MemberRole,
        state: MemberState,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        let existing = load_member_tx(&mut tx, scope_id, principal_id).await?;
        cas_check(existing.row_version, expected_row_version)?;
        let params = [
            text(role.as_str()),
            text(state.as_str()),
            ts_p(now)?,
            id(scope_id),
            id(principal_id),
            u64_p(expected_row_version)?,
        ];
        let affected = tx
            .execute_query_async(
                &Update::table("vault_member")
                    .set("role", params[0].value().clone())
                    .set("state", params[1].value().clone())
                    .set("updated_at", params[2].value().clone())
                    .set("row_version", col("row_version").plus(1_i64))
                    .where_eq("scope_id", params[3].value().clone())
                    .where_eq("principal_id", params[4].value().clone())
                    .where_eq("row_version", params[5].value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::PreconditionFailed);
        }
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    // -- Member groups ------------------------------------------------------

    pub(crate) async fn upsert_member_group_impl(
        &self,
        group: &VaultMemberGroup,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        self.ensure_remote()?;
        if group.id == vaelguard_core::ROOT_UUID || group.name.is_empty() || group.name.len() > 128
        {
            return Err(StoreError::Invalid);
        }
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        super::load_scope_tx(&mut tx, group.scope_id).await?;
        let existing = tx
            .fetch_first_query_async(
                &Select::from_table("vault_member_group")
                    .select("id")
                    .where_eq("scope_id", id(group.scope_id).value().clone())
                    .where_eq("id", id(group.id).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?;
        if existing.is_some() {
            let params = [
                text(&group.name),
                ts_p(group.updated_at)?,
                id(group.scope_id),
                id(group.id),
            ];
            tx.execute_query_async(
                &Update::table("vault_member_group")
                    .set("name", params[0].value().clone())
                    .set("updated_at", params[1].value().clone())
                    .set("row_version", col("row_version").plus(1_i64))
                    .where_eq("scope_id", params[2].value().clone())
                    .where_eq("id", params[3].value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        } else {
            const COLS: [&str; 6] = [
                "scope_id",
                "id",
                "name",
                "created_at",
                "updated_at",
                "row_version",
            ];
            let params = vec![
                id(group.scope_id),
                id(group.id),
                text(&group.name),
                ts_p(group.created_at)?,
                ts_p(group.updated_at)?,
                u64_p(group.row_version)?,
            ];
            insert_row(&mut tx, "vault_member_group", &COLS, &params).await?;
        }
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    pub(crate) async fn get_member_group_impl(
        &self,
        scope_id: Id,
        group_id: Id,
    ) -> Result<VaultMemberGroup, StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        let group = load_member_group_tx(&mut session, scope_id, group_id).await?;
        Ok(group)
    }

    pub(crate) async fn list_member_groups_impl(
        &self,
        scope_id: Id,
    ) -> Result<Vec<VaultMemberGroup>, StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        super::load_scope_tx(&mut session, scope_id).await?;
        let rows = session
            .fetch_all_query_async(
                &Select::from_table("vault_member_group")
                    .select_all()
                    .where_eq("scope_id", id(scope_id).value().clone())
                    .order_asc("created_at")
                    .order_asc("id"),
                row_limit(8192),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_member_group).collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn delete_member_group_impl(
        &self,
        scope_id: Id,
        group_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        self.ensure_remote()?;
        let _ = now;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        let existing = load_member_group_tx(&mut tx, scope_id, group_id).await?;
        cas_check(existing.row_version, expected_row_version)?;
        tx.execute_query_async(
            &Delete::from("vault_member_group_member")
                .where_eq("scope_id", id(scope_id).value().clone())
                .where_eq("group_id", id(group_id).value().clone()),
            None,
        )
        .await
        .map_err(map_db_error)?;
        let params = [id(scope_id), id(group_id), u64_p(expected_row_version)?];
        let affected = tx
            .execute_query_async(
                &Delete::from("vault_member_group")
                    .where_eq("scope_id", params[0].value().clone())
                    .where_eq("id", params[1].value().clone())
                    .where_eq("row_version", params[2].value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::PreconditionFailed);
        }
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    #[allow(clippy::items_after_statements)]
    pub(crate) async fn add_member_group_member_impl(
        &self,
        scope_id: Id,
        group_id: Id,
        principal_id: Id,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        load_member_group_tx(&mut tx, scope_id, group_id).await?;
        load_member_tx(&mut tx, scope_id, principal_id).await?;
        const COLS: [&str; 3] = ["scope_id", "group_id", "principal_id"];
        let params = vec![id(scope_id), id(group_id), id(principal_id)];
        insert_row(&mut tx, "vault_member_group_member", &COLS, &params).await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    pub(crate) async fn remove_member_group_member_impl(
        &self,
        scope_id: Id,
        group_id: Id,
        principal_id: Id,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        let affected = tx
            .execute_query_async(
                &Delete::from("vault_member_group_member")
                    .where_eq("scope_id", id(scope_id).value().clone())
                    .where_eq("group_id", id(group_id).value().clone())
                    .where_eq("principal_id", id(principal_id).value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::NotFound);
        }
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    pub(crate) async fn list_member_group_members_impl(
        &self,
        scope_id: Id,
        group_id: Id,
    ) -> Result<Vec<Id>, StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        load_member_group_tx(&mut session, scope_id, group_id).await?;
        let rows = session
            .fetch_all_query_async(
                &Select::from_table("vault_member_group_member")
                    .select(["principal_id"])
                    .where_eq("scope_id", id(scope_id).value().clone())
                    .where_eq("group_id", id(group_id).value().clone())
                    .order_asc("principal_id"),
                row_limit(8192),
            )
            .await
            .map_err(map_db_error)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            out.push(crate::params::read_id(row, "principal_id")?);
        }
        Ok(out)
    }

    // -- Grants -------------------------------------------------------------

    #[allow(clippy::items_after_statements)]
    pub(crate) async fn create_grant_impl(
        &self,
        scope_id: Id,
        grant: &VaultGrant,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        self.ensure_remote()?;
        if grant.scope_id != scope_id || grant.id == vaelguard_core::ROOT_UUID {
            return Err(StoreError::Invalid);
        }
        let shape_ok = match grant.grant_scope {
            GrantScopeKind::Vault => grant.group_id.is_none() && grant.secret_id.is_none(),
            GrantScopeKind::Group => grant.group_id.is_some() && grant.secret_id.is_none(),
            GrantScopeKind::Secret => grant.group_id.is_none() && grant.secret_id.is_some(),
        };
        if !shape_ok {
            return Err(StoreError::Invalid);
        }
        let perms = encode_canonical_permissions(&grant.permissions)?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, grant.vault_id).await?;
        let params = vec![
            id(grant.scope_id),
            id(grant.vault_id),
            id(grant.id),
            text(grant.grant_scope.as_str()),
            opt_id(grant.group_id),
            opt_id(grant.secret_id),
            text(grant.principal_kind.as_str()),
            id(grant.principal_id),
            text(grant.effect.as_str()),
            text(&perms),
            opt_ts_p(grant.expires_at)?,
            text(grant.granted_by_kind.as_str()),
            opt_id(grant.granted_by_id),
            ts_p(grant.created_at)?,
            ts_p(grant.updated_at)?,
            opt_ts_p(grant.revoked_at)?,
            u64_p(grant.row_version)?,
        ];
        let cols: [&str; 17] = [
            "scope_id",
            "vault_id",
            "id",
            "grant_scope",
            "group_id",
            "secret_id",
            "principal_kind",
            "principal_id",
            "effect",
            "permissions",
            "expires_at",
            "granted_by_kind",
            "granted_by_id",
            "created_at",
            "updated_at",
            "revoked_at",
            "row_version",
        ];
        insert_row(&mut tx, "vault_grant", &cols, &params).await?;
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            grant.vault_id,
            grant.created_at,
            grant.group_id,
            ChangeEntityKind::Grant,
            grant.id,
            ChangeOp::Upsert,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    pub(crate) async fn get_grant_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        grant_id: Id,
    ) -> Result<VaultGrant, StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let row = session
            .fetch_first_query_async(
                &Select::from_table("vault_grant")
                    .select_all()
                    .where_eq("scope_id", id(scope_id).value().clone())
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("id", id(grant_id).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        let grant = row_to_grant(&row)?;
        Ok(grant)
    }

    pub(crate) async fn list_grants_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
    ) -> Result<Vec<VaultGrant>, StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let rows = session
            .fetch_all_query_async(
                &Select::from_table("vault_grant")
                    .select_all()
                    .where_eq("scope_id", id(scope_id).value().clone())
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .order_asc("created_at")
                    .order_asc("id"),
                row_limit(16384),
            )
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_grant).collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn revoke_grant_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        grant_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, vault_id).await?;
        let existing = {
            let row = tx
                .fetch_first_query_async(
                    &Select::from_table("vault_grant")
                        .select_all()
                        .where_eq("scope_id", id(scope_id).value().clone())
                        .where_eq("vault_id", id(vault_id).value().clone())
                        .where_eq("id", id(grant_id).value().clone()),
                    row_limit(1),
                )
                .await
                .map_err(map_db_error)?
                .ok_or(StoreError::NotFound)?;
            row_to_grant(&row)?
        };
        cas_check(existing.row_version, expected_row_version)?;
        if existing.revoked_at.is_some() {
            return Err(StoreError::Conflict);
        }
        let params = [
            ts_p(now)?,
            id(scope_id),
            id(grant_id),
            u64_p(expected_row_version)?,
        ];
        let affected = tx
            .execute_query_async(
                &Update::table("vault_grant")
                    .set("revoked_at", params[0].value().clone())
                    .set("updated_at", params[0].value().clone())
                    .set("row_version", col("row_version").plus(1_i64))
                    .where_eq("scope_id", params[1].value().clone())
                    .where_eq("id", params[2].value().clone())
                    .where_eq("row_version", params[3].value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::PreconditionFailed);
        }
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            vault_id,
            now,
            existing.group_id,
            ChangeEntityKind::Grant,
            grant_id,
            ChangeOp::Delete,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    pub(crate) async fn evaluate_permissions_impl(
        &self,
        req: &EvalGrantRequest,
    ) -> Result<Vec<VaultCapability>, StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_read_tx().await.map_err(map_db_error)?;
        let result = eval_grants_with_denies_in_tx(&mut tx, req).await;
        tx.commit_async().await.map_err(map_db_error)?;
        let (allowed, _denied) = result?;
        Ok(allowed)
    }

    pub(crate) async fn evaluate_effective_grants_impl(
        &self,
        req: &EvalGrantRequest,
    ) -> Result<(Vec<VaultCapability>, Vec<VaultCapability>), StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_read_tx().await.map_err(map_db_error)?;
        let result = eval_grants_with_denies_in_tx(&mut tx, req).await;
        tx.commit_async().await.map_err(map_db_error)?;
        result
    }

    // -- Member shares ------------------------------------------------------

    #[allow(clippy::items_after_statements)]
    pub(crate) async fn create_member_share_impl(
        &self,
        share: &VaultMemberShare,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        self.ensure_remote()?;
        validate_share_shape(share)?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, share.scope_id, share.vault_id).await?;
        require_active_member_tx(&mut tx, share.scope_id, share.issuer_principal_id).await?;
        require_active_member_tx(&mut tx, share.scope_id, share.recipient_principal_id).await?;
        check_share_target_tx(&mut tx, share, share.created_at).await?;
        const COLS: [&str; 15] = [
            "scope_id",
            "id",
            "token_digest",
            "issuer_principal_id",
            "recipient_principal_id",
            "vault_id",
            "domain",
            "item_id",
            "pinned_row_version",
            "projection_json",
            "created_at",
            "expires_at",
            "max_views",
            "view_count",
            "revoked_at",
        ];
        let params = vec![
            id(share.scope_id),
            id(share.id),
            bytes(&share.token_digest),
            id(share.issuer_principal_id),
            id(share.recipient_principal_id),
            id(share.vault_id),
            text(share.domain.as_str()),
            id(share.item_id),
            u64_p(share.pinned_row_version)?,
            text(&share.projection_json),
            ts_p(share.created_at)?,
            ts_p(share.expires_at)?,
            match share.max_views {
                Some(v) => u64_p(v)?,
                None => crate::params::i64_p(0),
            },
            u64_p(share.view_count)?,
            opt_ts_p(share.revoked_at)?,
        ];
        // max_views NULL must bind as typed null, not 0.
        let params = fix_opt_u64(params, 12, share.max_views);
        tx.execute_query_async(
            &Insert::into("vault_member_share")
                .columns(COLS)
                .values(values(&params)),
            None,
        )
        .await
        .map_err(map_db_error)?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    pub(crate) async fn get_member_share_impl(
        &self,
        scope_id: Id,
        share_id: Id,
    ) -> Result<VaultMemberShare, StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        let share = load_share_by_id_tx(&mut session, scope_id, share_id).await?;
        Ok(share)
    }

    /// Read-only share lookup by token digest: no `view_count` mutation and
    /// no audit row (unlike the serialized `redeem_member_share` consume).
    pub(crate) async fn peek_member_share_by_digest_impl(
        &self,
        scope_id: Id,
        token_digest: &KeyBytes,
    ) -> Result<VaultMemberShare, StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        let share = load_share_by_digest_tx(&mut session, scope_id, token_digest.expose()).await?;
        Ok(share)
    }

    pub(crate) async fn revoke_member_share_impl(
        &self,
        scope_id: Id,
        share_id: Id,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        let existing = load_share_by_id_tx(&mut tx, scope_id, share_id).await?;
        if existing.revoked_at.is_some() {
            return Err(StoreError::Conflict);
        }
        let params = [ts_p(now)?, id(scope_id), id(share_id)];
        let affected = tx
            .execute_query_async(
                &Update::table("vault_member_share")
                    .set("revoked_at", params[0].value().clone())
                    .where_eq("scope_id", params[1].value().clone())
                    .where_eq("id", params[2].value().clone())
                    .where_null("revoked_at"),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::Conflict);
        }
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    /// Serialized consume: take the DB write barrier first, then verify the
    /// pinned item, membership, capability state, and view budget, and only
    /// then atomically increment `view_count` and persist the audit row.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn redeem_member_share_impl(
        &self,
        req: &RedeemMemberShareRequest,
    ) -> Result<MemberShareRedemption, StoreError> {
        self.ensure_remote()?;
        if req.actor_kind != ActorKind::User {
            return Err(StoreError::Denied);
        }
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        // Write barrier first; the evaluation instant is then fixed for the
        // whole serialized consume transaction. Sample authoritative wall
        // time after the lock so a stale backdated caller timestamp can
        // never bypass expiry, while a future-dated caller instant (the
        // deterministic-test case) still governs via the max.
        lock_vault_meta(&mut tx).await?;
        let wall_now = vaelguard_core::floor_micros(vaelguard_core::Timestamp::now_utc())
            .map_err(|_| StoreError::Invalid)?;
        let requested_now =
            vaelguard_core::floor_micros(req.now).map_err(|_| StoreError::Invalid)?;
        let now = requested_now.max(wall_now);
        let share =
            load_share_by_digest_tx(&mut tx, req.scope_id, req.token_digest.expose()).await?;
        if share.recipient_principal_id != req.recipient_principal_id {
            return Err(StoreError::Denied);
        }
        if share.revoked_at.is_some() {
            return Err(StoreError::Refused);
        }
        if now >= share.expires_at || now < share.created_at {
            return Err(StoreError::Refused);
        }
        if let Some(max) = share.max_views
            && share.view_count >= max
        {
            return Err(StoreError::Refused);
        }
        require_active_member_tx(&mut tx, share.scope_id, share.issuer_principal_id).await?;
        require_active_member_tx(&mut tx, share.scope_id, share.recipient_principal_id).await?;
        let vault = super::require_live_vault_tx(&mut tx, share.scope_id, share.vault_id).await?;
        if vault.encryption_mode == EncryptionMode::ClientE2eeDouble {
            return Err(StoreError::Unsupported);
        }
        check_share_target_tx(&mut tx, &share, now).await?;
        // Atomic increment guarded by the observed view_count.
        let params = [id(share.scope_id), id(share.id), u64_p(share.view_count)?];
        let affected = tx
            .execute_query_async(
                &Update::table("vault_member_share")
                    .set("view_count", col("view_count").plus(1_i64))
                    .where_eq("scope_id", params[0].value().clone())
                    .where_eq("id", params[1].value().clone())
                    .where_eq("view_count", params[2].value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::Conflict);
        }
        // Always build the redacted audit row from verified transaction
        // data; caller-supplied audit input is never trusted verbatim.
        let new_view_count = share.view_count.saturating_add(1);
        let audit_input = VaultAuditInput {
            id: Id::now_v7(),
            scope_id: Some(share.scope_id),
            vault_id: Some(share.vault_id),
            actor_kind: ActorKind::User,
            actor_id: Some(share.recipient_principal_id),
            token_id: None,
            action: "member_share.redeem".to_owned(),
            subject_kind: Some("member_share".to_owned()),
            subject_id: Some(share.id),
            outcome: AuditOutcome::Ok,
            ip: None,
            user_agent: None,
            detail_code: Some(format!("view_count={new_view_count}")),
            created_at: now,
        };
        append_audit_row(&mut tx, audit_input).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        let mut redeemed = share;
        redeemed.view_count = redeemed.view_count.saturating_add(1);
        Ok(MemberShareRedemption { share: redeemed })
    }

    // -- Agent policies & tokens --------------------------------------------

    #[allow(clippy::too_many_lines, clippy::items_after_statements)]
    pub(crate) async fn upsert_agent_policy_impl(
        &self,
        scope_id: Id,
        policy: &VaultAgentPolicy,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        self.ensure_remote()?;
        if policy.scope_id != scope_id || policy.id == vaelguard_core::ROOT_UUID {
            return Err(StoreError::Invalid);
        }
        validate_agent_policy(policy)?;
        let fields_json = encode_agent_allowed_fields(&policy.allowed_fields)?;
        let commands_json = encode_agent_allowed_commands(&policy.allowed_commands)?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, policy.vault_id).await?;
        let existing = tx
            .fetch_first_query_async(
                &Select::from_table("vault_agent_policy")
                    .select("id")
                    .where_eq("scope_id", id(scope_id).value().clone())
                    .where_eq("id", id(policy.id).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?;
        const COLS: [&str; 24] = [
            "scope_id",
            "vault_id",
            "id",
            "name",
            "description",
            "effect",
            "group_id",
            "include_subgroups",
            "secret_id",
            "path_pattern",
            "tag_key",
            "tag_value",
            "allowed_fields",
            "can_use",
            "can_read_meta",
            "can_reveal",
            "can_write",
            "allowed_commands",
            "priority",
            "disabled",
            "created_at",
            "updated_at",
            "revoked_at",
            "row_version",
        ];
        let params = vec![
            id(policy.scope_id),
            id(policy.vault_id),
            id(policy.id),
            text(&policy.name),
            opt_text(policy.description.as_deref()),
            text(policy.effect.as_str()),
            opt_id(policy.group_id),
            bool_p(policy.include_subgroups),
            opt_id(policy.secret_id),
            opt_text(policy.path_pattern.as_deref()),
            varbinary_opt(policy.tag_key.as_deref()),
            varbinary_opt(policy.tag_value.as_deref()),
            text(&fields_json),
            bool_p(policy.can_use),
            bool_p(policy.can_read_meta),
            bool_p(policy.can_reveal),
            bool_p(policy.can_write),
            text(&commands_json),
            i64_p(policy.priority),
            bool_p(policy.disabled),
            ts_p(policy.created_at)?,
            ts_p(policy.updated_at)?,
            opt_ts_p(policy.revoked_at)?,
            u64_p(policy.row_version)?,
        ];
        if existing.is_some() {
            let affected = tx
                .execute_query_async(
                    &Update::table("vault_agent_policy")
                        .set("vault_id", params[1].value().clone())
                        .set("name", params[3].value().clone())
                        .set("description", params[4].value().clone())
                        .set("effect", params[5].value().clone())
                        .set("group_id", params[6].value().clone())
                        .set("include_subgroups", params[7].value().clone())
                        .set("secret_id", params[8].value().clone())
                        .set("path_pattern", params[9].value().clone())
                        .set("tag_key", params[10].value().clone())
                        .set("tag_value", params[11].value().clone())
                        .set("allowed_fields", params[12].value().clone())
                        .set("can_use", params[13].value().clone())
                        .set("can_read_meta", params[14].value().clone())
                        .set("can_reveal", params[15].value().clone())
                        .set("can_write", params[16].value().clone())
                        .set("allowed_commands", params[17].value().clone())
                        .set("priority", params[18].value().clone())
                        .set("disabled", params[19].value().clone())
                        .set("updated_at", params[21].value().clone())
                        .set("revoked_at", params[22].value().clone())
                        .set("row_version", col("row_version").plus(1_i64))
                        .where_eq("scope_id", id(scope_id).value().clone())
                        .where_eq("id", id(policy.id).value().clone()),
                    None,
                )
                .await
                .map_err(map_db_error)?;
            if affected != 1 {
                return Err(StoreError::Conflict);
            }
        } else {
            tx.execute_query_async(
                &Insert::into("vault_agent_policy")
                    .columns(COLS)
                    .values(values(&params)),
                None,
            )
            .await
            .map_err(map_db_error)?;
        }
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            policy.vault_id,
            policy.updated_at,
            policy.group_id,
            ChangeEntityKind::AgentPolicy,
            policy.id,
            ChangeOp::Upsert,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    pub(crate) async fn get_agent_policy_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        policy_id: Id,
    ) -> Result<VaultAgentPolicy, StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let policy = load_agent_policy_tx(&mut session, scope_id, vault_id, policy_id).await?;
        Ok(policy)
    }

    pub(crate) async fn list_agent_policies_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        include_revoked: bool,
    ) -> Result<Vec<VaultAgentPolicy>, StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let mut query = Select::from_table("vault_agent_policy")
            .select_all()
            .where_eq("scope_id", id(scope_id).value().clone())
            .where_eq("vault_id", id(vault_id).value().clone())
            .order_asc("created_at")
            .order_asc("id");
        if !include_revoked {
            query = query.where_null("revoked_at");
        }
        let rows = session
            .fetch_all_query_async(&query, row_limit(8192))
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_agent_policy).collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn revoke_agent_policy_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        policy_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, vault_id).await?;
        let existing = load_agent_policy_tx(&mut tx, scope_id, vault_id, policy_id).await?;
        cas_check(existing.row_version, expected_row_version)?;
        if existing.revoked_at.is_some() {
            return Err(StoreError::Conflict);
        }
        let params = [
            ts_p(now)?,
            id(scope_id),
            id(policy_id),
            u64_p(expected_row_version)?,
        ];
        let affected = tx
            .execute_query_async(
                &Update::table("vault_agent_policy")
                    .set("revoked_at", params[0].value().clone())
                    .set("updated_at", params[0].value().clone())
                    .set("row_version", col("row_version").plus(1_i64))
                    .where_eq("scope_id", params[1].value().clone())
                    .where_eq("id", params[2].value().clone())
                    .where_eq("row_version", params[3].value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::PreconditionFailed);
        }
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            vault_id,
            now,
            existing.group_id,
            ChangeEntityKind::AgentPolicy,
            policy_id,
            ChangeOp::Delete,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    #[allow(clippy::items_after_statements)]
    pub(crate) async fn create_agent_token_impl(
        &self,
        scope_id: Id,
        token: &VaultAgentToken,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        self.ensure_remote()?;
        validate_token_prefix(&token.token_prefix)?;
        if token.scope_id != scope_id
            || token.id == vaelguard_core::ROOT_UUID
            || token.label.is_empty()
            || token.label.len() > 128
            || token.label.bytes().any(|b| b < 0x20 || b == 0x7F)
            || token.max_uses == Some(0)
            || token.used_count != 0
            || token.expires_at.is_some_and(|exp| exp <= token.created_at)
        {
            return Err(StoreError::Invalid);
        }
        let policy_json = encode_agent_policy_ids(&token.policy_ids)?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, token.vault_id).await?;
        for pid in &token.policy_ids {
            let policy = load_agent_policy_tx(&mut tx, scope_id, token.vault_id, *pid).await?;
            if policy.revoked_at.is_some() {
                return Err(StoreError::Revoked);
            }
        }
        const COLS: [&str; 14] = [
            "scope_id",
            "vault_id",
            "id",
            "label",
            "token_prefix",
            "token_hash",
            "policy_ids",
            "expires_at",
            "max_uses",
            "used_count",
            "last_used_at",
            "created_at",
            "revoked_at",
            "row_version",
        ];
        let params = vec![
            id(token.scope_id),
            id(token.vault_id),
            id(token.id),
            text(&token.label),
            text(&token.token_prefix),
            bytes(token.token_hash.expose()),
            text(&policy_json),
            opt_ts_p(token.expires_at)?,
            match token.max_uses {
                Some(v) => u64_p(v)?,
                None => crate::params::opt_u32_p(None),
            },
            u64_p(token.used_count)?,
            opt_ts_p(token.last_used_at)?,
            ts_p(token.created_at)?,
            opt_ts_p(token.revoked_at)?,
            u64_p(token.row_version)?,
        ];
        tx.execute_query_async(
            &Insert::into("vault_agent_token")
                .columns(COLS)
                .values(values(&params)),
            None,
        )
        .await
        .map_err(map_db_error)?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    pub(crate) async fn list_agent_tokens_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        include_revoked: bool,
    ) -> Result<Vec<VaultAgentToken>, StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let mut query = Select::from_table("vault_agent_token")
            .select_all()
            .where_eq("scope_id", id(scope_id).value().clone())
            .where_eq("vault_id", id(vault_id).value().clone())
            .order_asc("created_at")
            .order_asc("id");
        if !include_revoked {
            query = query.where_null("revoked_at");
        }
        let rows = session
            .fetch_all_query_async(&query, row_limit(8192))
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_agent_token).collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn revoke_agent_token_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        token_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        self.ensure_remote()?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, vault_id).await?;
        let existing = load_agent_token_tx(&mut tx, scope_id, vault_id, token_id).await?;
        cas_check(existing.row_version, expected_row_version)?;
        if existing.revoked_at.is_some() {
            return Err(StoreError::Conflict);
        }
        let params = [
            ts_p(now)?,
            id(scope_id),
            id(token_id),
            u64_p(expected_row_version)?,
        ];
        let affected = tx
            .execute_query_async(
                &Update::table("vault_agent_token")
                    .set("revoked_at", params[0].value().clone())
                    .set("row_version", col("row_version").plus(1_i64))
                    .where_eq("scope_id", params[1].value().clone())
                    .where_eq("id", params[2].value().clone())
                    .where_eq("row_version", params[3].value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::PreconditionFailed);
        }
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)
    }

    pub(crate) async fn verify_and_consume_agent_token_impl(
        &self,
        req: &AgentTokenConsumeRequest,
    ) -> Result<AgentTokenConsumeResult, StoreError> {
        self.verify_and_consume_agent_token_batch_impl(std::slice::from_ref(req))
            .await
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) async fn verify_and_consume_agent_token_batch_impl(
        &self,
        reqs: &[AgentTokenConsumeRequest],
    ) -> Result<AgentTokenConsumeResult, StoreError> {
        self.ensure_remote()?;
        let first = reqs.first().ok_or(StoreError::Invalid)?;
        for req in reqs.iter().skip(1) {
            if req.scope_id != first.scope_id
                || req.vault_id != first.vault_id
                || req.token_prefix != first.token_prefix
                || req.presented_token_hash != first.presented_token_hash
                || req.now != first.now
            {
                return Err(StoreError::Denied);
            }
        }
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_vault_meta(&mut tx).await?;
        let mut token = verify_agent_token_row_tx(&mut tx, first).await?;
        let policies =
            load_active_agent_policies_tx(&mut tx, first.scope_id, first.vault_id).await?;
        let mut last_decision: Option<AgentPolicyDecision> = None;
        for req in reqs {
            let secret = load_active_secret_for_agent_tx(&mut tx, req).await?;
            let secret_key = secret_key_for_tx(&mut tx, &secret).await?;
            let ancestors = crate::tx_helpers::collect_ordered_ancestor_groups(
                &mut tx,
                req.vault_id,
                secret.group_id,
            )
            .await?;
            let tags = super::fields_tags::load_live_tags_tx(&mut tx, req.vault_id, req.secret_id)
                .await?
                .into_iter()
                .map(|t| (t.tag_key, t.tag_value))
                .collect::<Vec<_>>();
            let ctx = AgentPolicyEvalContext {
                scope_id: req.scope_id,
                vault_id: req.vault_id,
                secret_id: Some(req.secret_id),
                secret_key: Some(&secret_key),
                group_ancestors: &ancestors,
                tags: &tags,
                capability: req.capability,
                field_name: req.field_name.as_deref(),
                command: req.command.as_deref(),
            };
            let decision = evaluate_agent_policies(&token, &policies, &ctx);
            if decision.effect != GrantEffect::Allow {
                return Err(StoreError::Denied);
            }
            last_decision = Some(decision);
        }
        let decision = last_decision.ok_or(StoreError::Denied)?;
        let now_p = ts_p(first.now)?;
        let params = [now_p.clone(), id(token.id), u64_p(token.used_count)?, now_p];
        let affected = tx
            .execute_query_async(
                &Update::table("vault_agent_token")
                    .set("used_count", col("used_count").plus(1_i64))
                    .set("last_used_at", params[0].value().clone())
                    .set("row_version", col("row_version").plus(1_i64))
                    .where_eq("id", params[1].value().clone())
                    .where_eq("used_count", params[2].value().clone())
                    .where_expr(
                        col("max_uses")
                            .is_null()
                            .or(col("used_count").lt(col("max_uses"))),
                    )
                    .where_null("revoked_at")
                    .where_expr(
                        col("expires_at")
                            .is_null()
                            .or(col("expires_at").gt(params[3].value().clone())),
                    ),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected == 0 {
            return Err(StoreError::Denied);
        }
        token.used_count = token.used_count.saturating_add(1);
        token.last_used_at = Some(first.now);
        token.row_version = token.row_version.saturating_add(1);
        for req in reqs {
            append_audit_row(
                &mut tx,
                VaultAuditInput {
                    id: Id::now_v7(),
                    scope_id: Some(req.scope_id),
                    vault_id: Some(req.vault_id),
                    actor_kind: ActorKind::ServiceAccount,
                    actor_id: None,
                    token_id: Some(token.id),
                    action: format!("agent.{}", req.capability.as_str()),
                    subject_kind: Some("secret".to_owned()),
                    subject_id: Some(req.secret_id),
                    outcome: AuditOutcome::Ok,
                    ip: None,
                    user_agent: None,
                    detail_code: None,
                    created_at: req.now,
                },
            )
            .await?;
        }
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(AgentTokenConsumeResult { token, decision })
    }

    pub(crate) async fn verify_agent_token_status_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        token_prefix: &str,
        presented_token_hash: &vaelguard_core::KeyBytes,
        now: Timestamp,
    ) -> Result<VaultAgentToken, StoreError> {
        self.ensure_remote()?;
        if validate_token_prefix(token_prefix).is_err() {
            return Err(StoreError::Denied);
        }
        let mut session = self.acquire_session().await?;
        let row = session
            .fetch_first_query_async(
                &Select::from_table("vault_agent_token")
                    .select_all()
                    .where_eq("token_prefix", text(token_prefix).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::Denied)?;
        let stored = vaelguard_core::KeyBytes::new(
            crate::params::read_bytes32(&row, "token_hash").map_err(|_| StoreError::Denied)?,
        );
        if stored != *presented_token_hash {
            return Err(StoreError::Denied);
        }
        let token = row_to_agent_token(&row)?;
        if token.scope_id != scope_id
            || token.vault_id != vault_id
            || token.revoked_at.is_some()
            || token.expires_at.is_some_and(|exp| exp <= now)
            || token.max_uses.is_some_and(|max| token.used_count >= max)
        {
            return Err(StoreError::Denied);
        }
        Ok(token)
    }
}

/// Load a member row inside a transaction.
pub(crate) async fn load_member_tx(
    tx: &mut dyn DialectExec,
    scope_id: Id,
    principal_id: Id,
) -> Result<VaultMember, StoreError> {
    let row = tx
        .fetch_first_query_async(
            &Select::from_table("vault_member")
                .select_all()
                .where_eq("scope_id", id(scope_id).value().clone())
                .where_eq("principal_id", id(principal_id).value().clone()),
            row_limit(1),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    row_to_member(&row)
}

/// Require an `active` member row (transactional revocation barrier).
pub(crate) async fn require_active_member_tx(
    tx: &mut dyn DialectExec,
    scope_id: Id,
    principal_id: Id,
) -> Result<VaultMember, StoreError> {
    let member = load_member_tx(tx, scope_id, principal_id).await?;
    if member.state != MemberState::Active {
        return Err(StoreError::Denied);
    }
    Ok(member)
}

/// Load a member-group row inside a transaction.
pub(crate) async fn load_member_group_tx(
    tx: &mut dyn DialectExec,
    scope_id: Id,
    group_id: Id,
) -> Result<VaultMemberGroup, StoreError> {
    let row = tx
        .fetch_first_query_async(
            &Select::from_table("vault_member_group")
                .select_all()
                .where_eq("scope_id", id(scope_id).value().clone())
                .where_eq("id", id(group_id).value().clone()),
            row_limit(1),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    row_to_member_group(&row)
}

/// Load a member-share row by primary key.
pub(crate) async fn load_share_by_id_tx(
    tx: &mut dyn DialectExec,
    scope_id: Id,
    share_id: Id,
) -> Result<VaultMemberShare, StoreError> {
    let row = tx
        .fetch_first_query_async(
            &Select::from_table("vault_member_share")
                .select_all()
                .where_eq("scope_id", id(scope_id).value().clone())
                .where_eq("id", id(share_id).value().clone()),
            row_limit(1),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    row_to_member_share(&row)
}

/// Load a member-share row by token digest (uniform `NotFound`).
pub(crate) async fn load_share_by_digest_tx(
    tx: &mut dyn DialectExec,
    scope_id: Id,
    digest: &[u8],
) -> Result<VaultMemberShare, StoreError> {
    let row = tx
        .fetch_first_query_async(
            &Select::from_table("vault_member_share")
                .select_all()
                .where_eq("scope_id", id(scope_id).value().clone())
                .where_eq("token_digest", bytes(digest).value().clone()),
            row_limit(1),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    row_to_member_share(&row)
}

fn validate_share_shape(share: &VaultMemberShare) -> Result<(), StoreError> {
    if share.id == vaelguard_core::ROOT_UUID
        || share.expires_at <= share.created_at
        || share.projection_json.is_empty()
        || share.projection_json.len() > 16_384
        || share.max_views == Some(0)
        || share.max_views.is_some_and(|v| v > MAX_MEMBER_SHARE_VIEWS)
        || share.view_count != 0
        || share.revoked_at.is_some()
    {
        return Err(StoreError::Invalid);
    }
    let ttl_secs = (share.expires_at - share.created_at).whole_seconds();
    if ttl_secs <= 0
        || u64::try_from(ttl_secs).map_err(|_| StoreError::Invalid)? > MAX_MEMBER_SHARE_TTL_SECS
    {
        return Err(StoreError::Invalid);
    }
    Ok(())
}

/// Verify the pinned share target (domain item) state and row version.
///
/// Rejects `client_e2ee_double` vaults / outer-sealed secrets with
/// [`StoreError::Unsupported`], private/revoked keys, and
/// disabled/trashed/expired items with [`StoreError::Refused`]; a pinned
/// `row_version` mismatch is [`StoreError::PreconditionFailed`].
pub(crate) async fn check_share_target_tx(
    tx: &mut dyn DialectExec,
    share: &VaultMemberShare,
    now: Timestamp,
) -> Result<(), StoreError> {
    let vault = super::load_vault_tx(tx, share.scope_id, share.vault_id).await?;
    if vault.encryption_mode == EncryptionMode::ClientE2eeDouble {
        return Err(StoreError::Unsupported);
    }
    match share.domain {
        ShareDomain::Secret => {
            let secret = super::load_secret_tx(tx, share.vault_id, share.item_id).await?;
            if secret.value_outer_key_id.is_some() || secret.notes_outer_key_id.is_some() {
                return Err(StoreError::Unsupported);
            }
            if secret.disabled || secret.deleted_at.is_some() {
                return Err(StoreError::Refused);
            }
            if secret.expires_at.is_some_and(|exp| exp <= now) {
                return Err(StoreError::Refused);
            }
            if secret.row_version != share.pinned_row_version {
                return Err(StoreError::PreconditionFailed);
            }
            Ok(())
        }
        ShareDomain::Cert => {
            let cert = super::certs_keys::load_cert_tx(tx, share.vault_id, share.item_id).await?;
            if cert.disabled || cert.deleted_at.is_some() {
                return Err(StoreError::Refused);
            }
            if cert.expires_at.is_some_and(|exp| exp <= now) {
                return Err(StoreError::Refused);
            }
            if cert.row_version != share.pinned_row_version {
                return Err(StoreError::PreconditionFailed);
            }
            Ok(())
        }
        ShareDomain::Key => {
            let key = super::certs_keys::load_key_raw_tx(tx, share.vault_id, share.item_id).await?;
            if key.revoked_at.is_some() {
                return Err(StoreError::Revoked);
            }
            if key.visibility == KeyVisibility::Private {
                return Err(StoreError::Refused);
            }
            if key.disabled || key.deleted_at.is_some() {
                return Err(StoreError::Refused);
            }
            if key.expires_at.is_some_and(|exp| exp <= now) {
                return Err(StoreError::Refused);
            }
            if key.row_version != share.pinned_row_version {
                return Err(StoreError::PreconditionFailed);
            }
            Ok(())
        }
    }
}

/// Load an agent-policy row inside a transaction.
pub(crate) async fn load_agent_policy_tx(
    tx: &mut dyn DialectExec,
    scope_id: Id,
    vault_id: Id,
    policy_id: Id,
) -> Result<VaultAgentPolicy, StoreError> {
    let row = tx
        .fetch_first_query_async(
            &Select::from_table("vault_agent_policy")
                .select_all()
                .where_eq("scope_id", id(scope_id).value().clone())
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("id", id(policy_id).value().clone()),
            row_limit(1),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    row_to_agent_policy(&row)
}

/// Load an agent-token row inside a transaction.
pub(crate) async fn load_agent_token_tx(
    tx: &mut dyn DialectExec,
    scope_id: Id,
    vault_id: Id,
    token_id: Id,
) -> Result<VaultAgentToken, StoreError> {
    let row = tx
        .fetch_first_query_async(
            &Select::from_table("vault_agent_token")
                .select_all()
                .where_eq("scope_id", id(scope_id).value().clone())
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("id", id(token_id).value().clone()),
            row_limit(1),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    row_to_agent_token(&row)
}

/// Load all non-revoked agent policies in a vault.
pub(crate) async fn load_active_agent_policies_tx(
    tx: &mut dyn DialectExec,
    scope_id: Id,
    vault_id: Id,
) -> Result<Vec<VaultAgentPolicy>, StoreError> {
    let rows = tx
        .fetch_all_query_async(
            &Select::from_table("vault_agent_policy")
                .select_all()
                .where_eq("scope_id", id(scope_id).value().clone())
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_null("revoked_at"),
            row_limit(8192),
        )
        .await
        .map_err(map_db_error)?;
    rows.iter().map(row_to_agent_policy).collect()
}

/// Verify a token row: prefix lookup, constant-time hash compare, status.
pub(crate) async fn verify_agent_token_row_tx(
    tx: &mut dyn DialectExec,
    first: &AgentTokenConsumeRequest,
) -> Result<VaultAgentToken, StoreError> {
    if validate_token_prefix(&first.token_prefix).is_err() {
        return Err(StoreError::Denied);
    }
    let row = tx
        .fetch_first_query_async(
            &Select::from_table("vault_agent_token")
                .select_all()
                .where_eq("token_prefix", text(&first.token_prefix).value().clone()),
            row_limit(1),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::Denied)?;
    let stored = vaelguard_core::KeyBytes::new(
        crate::params::read_bytes32(&row, "token_hash").map_err(|_| StoreError::Denied)?,
    );
    if stored != first.presented_token_hash {
        return Err(StoreError::Denied);
    }
    let token = row_to_agent_token(&row)?;
    if token.scope_id != first.scope_id
        || token.vault_id != first.vault_id
        || token.revoked_at.is_some()
        || token.expires_at.is_some_and(|exp| exp <= first.now)
        || token.max_uses.is_some_and(|max| token.used_count >= max)
    {
        return Err(StoreError::Denied);
    }
    Ok(token)
}

/// Load a live secret for agent evaluation (missing/disabled/trashed/expired -> Denied).
pub(crate) async fn load_active_secret_for_agent_tx(
    tx: &mut dyn DialectExec,
    req: &AgentTokenConsumeRequest,
) -> Result<vaelguard_core::VaultSecret, StoreError> {
    let secret = super::load_secret_tx(tx, req.vault_id, req.secret_id)
        .await
        .map_err(|_| StoreError::Denied)?;
    if secret.disabled
        || secret.deleted_at.is_some()
        || secret.expires_at.is_some_and(|exp| exp <= req.now)
    {
        return Err(StoreError::Denied);
    }
    Ok(secret)
}

/// Full canonical key for a secret (prefix lookup for grouped secrets).
pub(crate) async fn secret_key_for_tx(
    tx: &mut dyn DialectExec,
    secret: &vaelguard_core::VaultSecret,
) -> Result<vaelguard_core::SecretKey, StoreError> {
    let prefix = match secret.group_id {
        None => None,
        Some(gid) => {
            let group = super::load_group_tx(tx, secret.vault_id, gid).await?;
            Some(group.full_prefix)
        }
    };
    secret.key(prefix.as_ref()).map_err(|_| StoreError::Corrupt)
}

fn varbinary_opt(value: Option<&str>) -> neotales_dbapi::Parameter {
    crate::params::opt_varbinary(value)
}

fn fix_opt_u64(
    mut params: Vec<neotales_dbapi::Parameter>,
    index: usize,
    value: Option<u64>,
) -> Vec<neotales_dbapi::Parameter> {
    if value.is_none() {
        params[index] = crate::params::i64_p(0);
        // Replace with a typed NULL BIGINT parameter.
        params[index] = neotales_dbapi::Parameter::new(
            neotales_dbapi::DbType::I64,
            neotales_dbapi::Value::Null(neotales_dbapi::DbType::I64),
        )
        .expect("null max_views");
    }
    params
}

// Capability re-exports used by tests/callers of this module's helpers.
#[allow(unused_imports)]
pub(crate) use vaelguard_core::{
    AgentCapability as _AgentCapabilityMarker, GrantPrincipalKind as _GrantPrincipalKindMarker,
};
