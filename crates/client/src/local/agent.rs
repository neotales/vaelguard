//! Agent policies/tokens (`vgc_*`) and agent-scoped `vg://` resolution.
//!
//! Token verification is delegated to the store's atomic consume transaction
//! (hash check + bound-policy evaluation + `used_count` increment + audit in
//! one transaction). Local resolution re-evaluates the target's canonical
//! selector against the token's policies before decrypting.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use vaelguard_core::{
    AgentCapability, AgentTokenConsumeRequest, AgentTokenConsumeResult, GrantEffect, Id, KeyBytes,
    SecretBytes, SecretText, StoreError, VaultAgentPolicy, VaultAgentToken, VaultStore, VgUri,
    validate_token_prefix,
};
use zeroize::Zeroizing;

use super::{LocalVaultClient, now_micros};
use crate::error::ClientError;

/// Parse and hash a raw `vgc_*` agent token, returning `(token_prefix, sha256_hash)`.
///
/// # Errors
/// Returns [`ClientError::Forbidden`] if the structure is malformed.
#[doc(hidden)]
pub fn parse_and_hash_agent_token(
    raw_token: &SecretText,
) -> Result<(String, KeyBytes), ClientError> {
    let bytes = raw_token.as_bytes();
    if bytes.len() < 18 || !bytes.starts_with(b"vgc_") || bytes[16] != b'_' {
        return Err(ClientError::Forbidden);
    }
    let prefix = std::str::from_utf8(&bytes[..16])
        .map_err(|_| ClientError::Forbidden)?
        .to_owned();
    if validate_token_prefix(&prefix).is_err() {
        return Err(ClientError::Forbidden);
    }
    let hash = KeyBytes::new(Sha256::digest(bytes).into());
    Ok((prefix, hash))
}

fn map_deny(err: StoreError) -> ClientError {
    match err {
        StoreError::Denied | StoreError::Revoked => ClientError::Forbidden,
        other => ClientError::Store(other),
    }
}

impl LocalVaultClient {
    /// Insert or update an agent policy for the singleton vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, scope/vault mismatch, invalid policy, or DB failure.
    pub async fn upsert_agent_policy(&self, policy: &VaultAgentPolicy) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        if policy.scope_id != self.scope_id || policy.vault_id != self.vault_id {
            return Err(ClientError::InvalidInput("policy scope/vault mismatch"));
        }
        vaelguard_core::validate_agent_policy(policy)?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "agent_policy.upsert",
            Some("agent_policy"),
            Some(policy.id),
            now,
        );
        Ok(self
            .store
            .upsert_agent_policy(self.scope_id, policy, Some(audit))
            .await?)
    }

    /// List agent policies of the singleton vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_agent_policies(
        &self,
        include_revoked: bool,
    ) -> Result<Vec<VaultAgentPolicy>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .list_agent_policies(self.scope_id, self.vault_id, include_revoked)
            .await?)
    }

    /// Revoke an agent policy. Returns `sync_seq`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, stale version, or DB failure.
    pub async fn revoke_agent_policy(
        &self,
        policy_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "agent_policy.revoke",
            Some("agent_policy"),
            Some(policy_id),
            now,
        );
        Ok(self
            .store
            .revoke_agent_policy(
                self.scope_id,
                self.vault_id,
                policy_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Issue a new `vgc_*` agent token bound to `1..=32` policies, returning
    /// the raw token once; only its prefix and SHA-256 hash are stored.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid label/bounds, or DB failure.
    pub async fn issue_agent_token(
        &self,
        label: &str,
        policy_ids: &[Id],
        expires_at: Option<vaelguard_core::Timestamp>,
        max_uses: Option<u64>,
    ) -> Result<(VaultAgentToken, SecretText), ClientError> {
        let _ = self.require_mk()?;
        if label.is_empty() || label.len() > 128 || label.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(ClientError::InvalidInput("invalid agent token label"));
        }
        if policy_ids.is_empty() || policy_ids.len() > 32 {
            return Err(ClientError::InvalidInput(
                "agent token policy count out of bounds",
            ));
        }
        if let Some(max) = max_uses
            && max == 0
        {
            return Err(ClientError::InvalidInput(
                "agent token max_uses must be >= 1",
            ));
        }
        let mut prefix_raw = [0u8; 9];
        getrandom::fill(&mut prefix_raw).map_err(|_| ClientError::Io("rng failure"))?;
        let prefix_tail = URL_SAFE_NO_PAD.encode(prefix_raw);
        let mut secret_raw = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *secret_raw).map_err(|_| ClientError::Io("rng failure"))?;
        let secret_tail = Zeroizing::new(URL_SAFE_NO_PAD.encode(*secret_raw));

        let mut full = Zeroizing::new(String::with_capacity(4 + 12 + 1 + 43));
        full.push_str("vgc_");
        full.push_str(&prefix_tail);
        full.push('_');
        full.push_str(&secret_tail);
        let raw_token = SecretText::from_utf8(full.as_bytes())
            .map_err(|_| ClientError::InvalidInput("token utf8 failure"))?;
        let token_prefix = format!("vgc_{prefix_tail}");
        let token_hash = KeyBytes::new(Sha256::digest(raw_token.as_bytes()).into());

        let now = now_micros()?;
        if let Some(exp) = expires_at
            && exp <= now
        {
            return Err(ClientError::InvalidInput(
                "agent token expiry must be in the future",
            ));
        }
        let token_id = Id::now_v7();
        let token = VaultAgentToken {
            scope_id: self.scope_id,
            vault_id: self.vault_id,
            id: token_id,
            label: label.to_owned(),
            token_prefix,
            token_hash,
            policy_ids: policy_ids.to_vec(),
            expires_at,
            max_uses,
            used_count: 0,
            last_used_at: None,
            created_at: now,
            revoked_at: None,
            row_version: 1,
        };
        let audit = self.make_audit(
            Some(self.vault_id),
            "agent_token.issue",
            Some("agent_token"),
            Some(token_id),
            now,
        );
        self.store
            .create_agent_token(self.scope_id, &token, Some(audit))
            .await?;
        Ok((token, raw_token))
    }

    /// List agent token metadata (hash redacted) for the singleton vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_agent_tokens(
        &self,
        include_revoked: bool,
    ) -> Result<Vec<VaultAgentToken>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .list_agent_tokens(self.scope_id, self.vault_id, include_revoked)
            .await?)
    }

    /// Revoke an agent token.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, stale version, or DB failure.
    pub async fn revoke_agent_token(
        &self,
        token_id: Id,
        expected_row_version: u64,
    ) -> Result<(), ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "agent_token.revoke",
            Some("agent_token"),
            Some(token_id),
            now,
        );
        self.store
            .revoke_agent_token(
                self.scope_id,
                self.vault_id,
                token_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?;
        Ok(())
    }

    /// Pre-check token hash/status without consuming a use or evaluating item policy.
    ///
    /// # Errors
    /// Returns [`ClientError::Forbidden`] if invalid/revoked/expired/exhausted.
    pub async fn verify_agent_token_precheck(
        &self,
        raw_token: &SecretText,
    ) -> Result<(), ClientError> {
        let _ = self.require_mk()?;
        let (token_prefix, presented_token_hash) = parse_and_hash_agent_token(raw_token)?;
        let now = now_micros()?;
        self.store
            .verify_agent_token_status(
                self.scope_id,
                self.vault_id,
                &token_prefix,
                &presented_token_hash,
                now,
            )
            .await
            .map_err(map_deny)?;
        Ok(())
    }

    /// Verify + consume a token for one `(secret, capability, field, command)`
    /// check in the store's atomic transaction.
    ///
    /// # Errors
    /// Returns [`ClientError::Forbidden`] if denied, or [`ClientError`] on DB failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn verify_and_consume_agent_token(
        &self,
        secret_id: Id,
        raw_token: &SecretText,
        capability: AgentCapability,
        field_name: Option<&str>,
        command: Option<&str>,
    ) -> Result<AgentTokenConsumeResult, ClientError> {
        let _ = self.require_mk()?;
        let (token_prefix, presented_token_hash) = parse_and_hash_agent_token(raw_token)?;
        let now = now_micros()?;
        let req = AgentTokenConsumeRequest {
            scope_id: self.scope_id,
            vault_id: self.vault_id,
            secret_id,
            token_prefix,
            presented_token_hash,
            capability,
            field_name: field_name.map(str::to_owned),
            command: command.map(str::to_owned),
            now,
        };
        self.store
            .verify_and_consume_agent_token(&req)
            .await
            .map_err(map_deny)
    }

    /// Atomically verify + consume a token across a batch of checks
    /// (single `used_count` increment for the whole batch).
    ///
    /// # Errors
    /// Returns [`ClientError`] on empty batch, lock, or denied/DB failure.
    pub async fn verify_and_consume_agent_token_batch(
        &self,
        raw_token: &SecretText,
        checks: &[(Id, AgentCapability, Option<&str>, Option<&str>)],
    ) -> Result<AgentTokenConsumeResult, ClientError> {
        let _ = self.require_mk()?;
        if checks.is_empty() {
            return Err(ClientError::InvalidInput("empty agent token check batch"));
        }
        let (token_prefix, presented_token_hash) = parse_and_hash_agent_token(raw_token)?;
        let now = now_micros()?;
        let mut reqs = Vec::with_capacity(checks.len());
        for &(secret_id, capability, field_name, command) in checks {
            reqs.push(AgentTokenConsumeRequest {
                scope_id: self.scope_id,
                vault_id: self.vault_id,
                secret_id,
                token_prefix: token_prefix.clone(),
                presented_token_hash: KeyBytes::new(*presented_token_hash.expose()),
                capability,
                field_name: field_name.map(str::to_owned),
                command: command.map(str::to_owned),
                now,
            });
        }
        self.store
            .verify_and_consume_agent_token_batch(&reqs)
            .await
            .map_err(map_deny)
    }

    /// Resolve a `vg://` URI for an agent token: consume one `ReadSecret` use
    /// (or `UseSecret` when `command` is supplied) against the canonical
    /// selector, enforcing bound `VaultAgentPolicy` rules (group/path/tag/
    /// allowed-field/can_use/can_reveal) inside the store transaction, then
    /// decrypt the target locally.
    ///
    /// Attachment selectors are rejected for agents (no blob disclosure).
    ///
    /// # Errors
    /// Returns [`ClientError::Forbidden`] on policy denial, or [`ClientError`]
    /// on lock/not-found/seal failure.
    pub async fn resolve_vg_uri_for_agent(
        &self,
        uri: &VgUri,
        raw_token: &SecretText,
        command: Option<&str>,
    ) -> Result<SecretBytes, ClientError> {
        let _ = self.require_mk()?;
        let slug = match uri.authority() {
            vaelguard_core::VgAuthority::Vault(s) => s.as_str().to_owned(),
            vaelguard_core::VgAuthority::Mount(_) => {
                return Err(ClientError::Unsupported(
                    "remote mount URIs are not supported by a local vault",
                ));
            }
        };
        let vault = self.vault().await?;
        if slug != vault.slug.as_str() {
            return Err(ClientError::NotFound);
        }
        let secret = self
            .store
            .get_secret_by_key(self.scope_id, self.vault_id, uri.key())
            .await?;
        if secret.deleted_at.is_some() {
            return Err(ClientError::NotFound);
        }
        let template = self
            .template_for(&secret.secret_type, secret.template_revision)
            .await?;
        let fields = self.list_secret_fields(secret.id).await?;
        let custom_keys: Vec<vaelguard_core::FieldKey> =
            fields.iter().map(|f| f.field_key.clone()).collect();
        let canonical = vaelguard_core::resolve_selector(&template, uri.selector(), &custom_keys)
            .map_err(|_| ClientError::NotFound)?;
        if matches!(canonical, vaelguard_core::CanonicalSelector::Attachment(_)) {
            return Err(ClientError::Forbidden);
        }
        let field_name = canonical.to_string();
        let capability = if command.is_some() {
            AgentCapability::UseSecret
        } else {
            AgentCapability::ReadSecret
        };
        let result = self
            .verify_and_consume_agent_token(
                secret.id,
                raw_token,
                capability,
                Some(field_name.as_str()),
                command,
            )
            .await?;
        if result.decision.effect != GrantEffect::Allow {
            return Err(ClientError::Forbidden);
        }
        // Policy allowed: decrypt the canonical target locally.
        self.resolve_vg_uri(uri).await
    }
}
