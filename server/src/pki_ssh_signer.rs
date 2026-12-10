//! Short-lived SSH signer for HTTP and JIT callers. No unlocked key is cached.
//!
//! Callers must authenticate and authorize before using this internal service.
//! The synchronous engine trait signs; `issue` additionally allocates/persists,
//! and `revoke` updates the same issuance index used by HTTP status and KRLs.
#![allow(clippy::result_large_err)]
use crate::vault_state::VaultServerState;
use std::sync::Arc;
use vaelguard_core::{Id, StoreError, Timestamp};
use vaelguard_pki::{
    CaAlgorithm, KeyBytes, PkiError, SignedSshCert, SshCaSigner, SshCertType, SshRolePolicy,
    SshSignRequest, open_ca_key, sign_ssh_certificate,
};
use vaelguard_store::ext::pki::{PkiStore, SshCa, SshCert, SshRole};

/// Process-wide PKI algorithm policy. The existing `FIPS_MODE` switch is used;
/// any present value other than an explicit false opts into restrictions.
#[must_use]
pub fn fips_mode() -> bool {
    std::env::var_os("FIPS_MODE").is_some_and(|v| v != "0" && v != "false")
}
/// Parse a persisted algorithm; corrupt or unknown algorithms fail closed.
///
/// # Errors
/// Unknown algorithm.
pub fn algorithm(value: &str) -> Result<CaAlgorithm, PkiError> {
    match value {
        "ed25519" => Ok(CaAlgorithm::Ed25519),
        "ec-p256" => Ok(CaAlgorithm::EcP256),
        _ => Err(PkiError::UnsupportedAlgorithm),
    }
}
/// Validate a stored SSH role before use by either HTTP or JIT.
///
/// # Errors
/// Corrupt, disabled, revoked, or invalid policy.
pub fn role_policy(role: &SshRole) -> Result<SshRolePolicy, PkiError> {
    if role.status != "active" || role.revoked_at.is_some() {
        return Err(PkiError::PolicyDenied);
    }
    let policy = SshRolePolicy {
        cert_type: match role.cert_type.as_str() {
            "user" => SshCertType::User,
            "host" => SshCertType::Host,
            _ => return Err(PkiError::PolicyDenied),
        },
        ttl_secs: role.ttl_secs,
        max_ttl_secs: role.max_ttl_secs,
        allowed_principals: serde_json::from_str(&role.allowed_principals_json)
            .map_err(|_| PkiError::PolicyDenied)?,
        allowed_extensions: serde_json::from_str(&role.allowed_extensions_json)
            .map_err(|_| PkiError::PolicyDenied)?,
        force_command: role.force_command.clone(),
        source_address: role.source_address.clone(),
    };
    policy.validate()?;
    Ok(policy)
}

/// Unlocked material valid only for the duration of one operation.
pub struct LoadedSshCaSigner {
    key: KeyBytes,
    algorithm: CaAlgorithm,
    fips: bool,
}
impl std::fmt::Debug for LoadedSshCaSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoadedSshCaSigner([redacted])")
    }
}
impl SshCaSigner for LoadedSshCaSigner {
    fn sign(
        &self,
        role: &SshRolePolicy,
        req: &SshSignRequest,
        serial: u64,
        now: u64,
    ) -> Result<SignedSshCert, PkiError> {
        sign_ssh_certificate(
            self.key.as_bytes(),
            self.algorithm,
            role,
            req,
            serial,
            now,
            self.fips,
        )
    }
}
/// Database-backed service shared with the future JIT VM driver.
pub struct ServerSshCaService {
    store: PkiStore,
}
impl ServerSshCaService {
    /// Construct without retaining a KEK or unsealed CA key.
    #[must_use]
    pub fn new(pool: Arc<dyn neotales_dbapi::Pool>, dialect: neotales_dbapi::Dialect) -> Self {
        Self {
            store: PkiStore::new(pool, dialect),
        }
    }
    /// Load a short-lived engine signer. This never authorizes a caller.
    ///
    /// # Errors
    /// Locked server, unavailable issuer, or invalid sealed material.
    pub(crate) async fn load(
        &self,
        state: &VaultServerState,
        tenant: Id,
        ca_id: Id,
    ) -> Result<LoadedSshCaSigner, StoreError> {
        let ca: SshCa = self.store.get(tenant, ca_id).await?;
        if ca.status != "active" || ca.revoked_at.is_some() {
            return Err(StoreError::Denied);
        }
        let (kek_id, kek) = state
            .require_unlocked_kek()
            .await
            .map_err(|_| StoreError::Refused)?;
        if ca.kek_id != kek_id {
            return Err(StoreError::Corrupt);
        }
        Ok(LoadedSshCaSigner {
            key: open_ca_key(&ca.ca_key_cipher, &kek, tenant, ca.id, "ssh-ca")
                .map_err(|_| StoreError::Corrupt)?,
            algorithm: algorithm(&ca.algorithm).map_err(|_| StoreError::Corrupt)?,
            fips: fips_mode(),
        })
    }
    /// Allocate, self-verify, and persist a role-constrained certificate. JIT
    /// should require a user role and pass only narrowed principals and TTL.
    ///
    /// # Errors
    /// Locked server, invalid policy/key, or persistence failure.
    pub async fn issue(
        &self,
        state: &VaultServerState,
        tenant: Id,
        ca: Id,
        role_id: Id,
        req: &SshSignRequest,
        now: Timestamp,
    ) -> Result<SshCert, StoreError> {
        let role: SshRole = self.store.get(tenant, role_id).await?;
        if role.ca_id != ca {
            return Err(StoreError::Denied);
        }
        let policy = role_policy(&role).map_err(|_| StoreError::Invalid)?;
        let signer = self.load(state, tenant, ca).await?;
        let seconds = u64::try_from(now.unix_timestamp()).map_err(|_| StoreError::Invalid)?;
        self.store
            .sign_ssh(tenant, ca, role_id, role.row_version, |serial| {
                let certificate = signer
                    .sign(&policy, req, serial, seconds)
                    .map_err(|_| StoreError::Invalid)?;
                Ok(SshCert {
                    id: Id::now_v7(),
                    tenant_id: tenant,
                    ca_id: ca,
                    role_id,
                    serial,
                    cert_type: role.cert_type.clone(),
                    key_id: format!("vaelguard-{serial}"),
                    principals_json: serde_json::to_string(&req.principals)
                        .map_err(|_| StoreError::Invalid)?,
                    valid_after: seconds,
                    valid_before: seconds
                        .checked_add(req.ttl_secs.min(policy.ttl_secs))
                        .ok_or(StoreError::Invalid)?,
                    force_command: role.force_command.clone(),
                    source_address: role.source_address.clone(),
                    cert_blob: certificate.blob,
                    status: "good".into(),
                    revoked_at: None,
                    created_at: now,
                    updated_at: now,
                })
            })
            .await
    }
    /// Revoke a persisted ephemeral certificate; the next KRL includes it.
    ///
    /// # Errors
    /// Missing certificate or persistence failure.
    pub async fn revoke(
        &self,
        tenant: Id,
        ca: Id,
        serial: u64,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        self.store.revoke_ssh(tenant, ca, serial, now).await
    }
}
