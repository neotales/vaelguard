//! SSH target/role intersection with no persistence or long-lived subject key.
use crate::{JitCredential, JitError, TargetConfig, TargetProvider, credential_hash};
use ipnet::IpNet;
use vaelguard_pki::{SshCaSigner, SshCertType, SshRolePolicy, SshSignRequest};
use zeroize::Zeroizing;

/// Persistence boundary for SSH revocation. Implementations must treat an
/// already-revoked serial as success and publish it through their CA's KRL.
pub trait SshCertificateRevoker {
    /// Mark a CA-scoped certificate serial revoked.
    ///
    /// # Errors
    /// Returns a category-only persistence failure; callers may retry.
    fn revoke(&self, ca_id: &crate::SqlIdentifier, serial: u64) -> Result<(), JitError>;
}
pub(crate) fn networks(s: &str) -> Result<Vec<IpNet>, JitError> {
    if s.is_empty() || s.len() > 256 {
        return Err(JitError::InvalidConfig);
    }
    s.split(',')
        .map(|n| {
            n.parse::<IpNet>()
                .or_else(|_| n.parse::<std::net::IpAddr>().map(IpNet::from))
                .map_err(|_| JitError::InvalidConfig)
        })
        .collect()
}
fn sources(a: Option<&str>, b: Option<&str>) -> Result<Option<String>, JitError> {
    match (a, b) {
        (None, None) => Ok(None),
        (Some(s), None) | (None, Some(s)) => {
            networks(s)?;
            Ok(Some(s.into()))
        }
        (Some(a), Some(b)) => {
            let a = networks(a)?;
            let b = networks(b)?;
            let mut intersection = Vec::new();
            for x in &a {
                for y in &b {
                    if x.contains(y) {
                        intersection.push(*y);
                    } else if y.contains(x) {
                        intersection.push(*x);
                    }
                }
            }
            intersection.sort();
            intersection.dedup();
            if intersection.is_empty() {
                return Err(JitError::PolicyDenied);
            }
            Ok(Some(
                intersection
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            ))
        }
    }
}
/// Resolved CA identity and role. The caller must bind these IDs to the actual
/// signer; targets never supply private CA material.
pub struct VmDriver<S> {
    signer: S,
    ca_id: crate::SqlIdentifier,
    role_id: crate::SqlIdentifier,
    role: SshRolePolicy,
}
impl<S: SshCaSigner> VmDriver<S> {
    /// Bind an externally resolved signer and role to their configured IDs.
    #[must_use]
    pub fn new(
        signer: S,
        ca_id: crate::SqlIdentifier,
        role_id: crate::SqlIdentifier,
        role: SshRolePolicy,
    ) -> Self {
        Self {
            signer,
            ca_id,
            role_id,
            role,
        }
    }
    /// Issue a self-verified user certificate through `SshCaSigner::sign_user`.
    ///
    /// # Errors
    /// Rejects identity mismatch, empty principal intersection, conflicting
    /// commands, disjoint networks, invalid roles, or failed signing.
    pub fn issue(
        &self,
        target: &TargetConfig,
        request: &SshSignRequest,
        serial: u64,
        now: u64,
    ) -> Result<JitCredential, JitError> {
        let TargetProvider::SshVm(c) = target.provider() else {
            return Err(JitError::InvalidConfig);
        };
        if c.ca_id != self.ca_id
            || c.role_id != self.role_id
            || self.role.cert_type != SshCertType::User
        {
            return Err(JitError::PolicyDenied);
        }
        self.role.validate().map_err(|_| JitError::PolicyDenied)?;
        let mut role = self.role.clone();
        role.allowed_principals.retain(|p| c.principals.contains(p));
        if request.principals.is_empty()
            || request
                .principals
                .iter()
                .any(|p| !role.allowed_principals.contains(p))
        {
            return Err(JitError::PolicyDenied);
        }
        role.ttl_secs = target
            .clamp_ttl(request.ttl_secs)?
            .min(role.ttl_secs)
            .min(role.max_ttl_secs);
        role.max_ttl_secs = role.ttl_secs;
        role.force_command = match (&c.force_command, &role.force_command) {
            (Some(a), Some(b)) if a != b => return Err(JitError::PolicyDenied),
            (Some(a), _) => Some(a.clone()),
            _ => role.force_command,
        };
        role.source_address = sources(c.source_address.as_deref(), role.source_address.as_deref())?;
        let expires_at = now.checked_add(role.ttl_secs).ok_or(JitError::InvalidTtl)?;
        let narrowed = SshSignRequest {
            public_key: request.public_key.clone(),
            principals: request.principals.clone(),
            ttl_secs: role.ttl_secs,
        };
        let cert = self
            .signer
            .sign_user(&role, &narrowed, serial, now)
            .map_err(|_| JitError::Crypto)?;
        Ok(JitCredential {
            username: String::new(),
            secret: None,
            secret_access_key: None,
            session_token: None,
            credential_hash: credential_hash(&cert.blob),
            certificate: Some(Zeroizing::new(cert.blob)),
            access_key_id: None,
            expires_at,
            serial: Some(serial),
        })
    }
    /// Revoke the certificate before recording logical lease revocation.
    ///
    /// # Errors
    /// Rejects mismatched target identity or missing serial; leaves the logical
    /// marker unchanged on persistence failure.
    pub fn revoke(
        &self,
        target: &TargetConfig,
        lease: &mut crate::JitLease,
        revoker: &impl SshCertificateRevoker,
    ) -> Result<(), JitError> {
        let TargetProvider::SshVm(c) = target.provider() else {
            return Err(JitError::InvalidConfig);
        };
        if c.ca_id != self.ca_id || c.role_id != self.role_id {
            return Err(JitError::PolicyDenied);
        }
        let serial = lease.serial.ok_or(JitError::InvalidConfig)?;
        if !lease.revoked {
            revoker.revoke(&c.ca_id, serial)?;
            lease.revoke_logically();
        }
        Ok(())
    }
}
