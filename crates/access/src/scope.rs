//! Single-instance `ScopeResolver` seam (Mark 2 Section 6).
//!
//! Core runs strictly one `vault_scope` for the instance — one user, one family, or
//! one organization — with **no** "default org" concept or fallback and no tenant
//! switching. This module is the extension seam enterprise composition implements
//! differently: a resolver turns an already-verified principal plus an explicitly
//! selected scope into a [`ScopedActor`] bound to that scope. Resolution can never
//! bypass [`PolicyDocument`](crate::PolicyDocument) evaluation; it only establishes
//! *which* scope a request belongs to.
//!
//! [`CoreScopeResolver`] is the Core implementation: it accepts only the sole instance
//! `scope_id` and rejects missing, zero (`ROOT_UUID`), or mismatched selections
//! fail-closed. The trait is synchronous because membership state is supplied by the
//! caller in [`VerifiedPrincipal`]; no I/O (and no `async-trait`) is needed here.

use std::fmt;

use vaelguard_core::{Id, ROOT_UUID};

use crate::{Principal, PrincipalKind};

/// An identity that has already been authenticated and verified upstream.
///
/// Carries no scope of its own: the scope is established by [`ScopeResolver`]
/// from an explicit [`ScopeSelection`], never assumed from the principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPrincipal {
    /// User, service-account, or agent-token principal UUID (never `ROOT_UUID`).
    pub principal_id: Id,
    /// Principal type.
    pub kind: PrincipalKind,
    /// Active member-group UUIDs within the (to be resolved) scope.
    pub group_ids: Vec<Id>,
    /// Case-sensitive group names from the authentication provider.
    pub external_group_names: Vec<String>,
    /// Optional agent token UUID.
    pub token_id: Option<Id>,
}

impl VerifiedPrincipal {
    /// Build a verified principal from an already scope-bound [`Principal`].
    #[must_use]
    pub fn from_principal(principal: &Principal) -> Self {
        Self {
            principal_id: principal.id,
            kind: principal.kind,
            group_ids: principal.group_ids.clone(),
            external_group_names: principal.external_group_names.clone(),
            token_id: principal.token_id,
        }
    }

    /// Bind this principal to a resolved `scope_id`, producing the [`Principal`]
    /// snapshot consumed by policy evaluation.
    #[must_use]
    pub fn to_principal(&self, scope_id: Id) -> Principal {
        Principal {
            scope_id,
            kind: self.kind,
            id: self.principal_id,
            group_ids: self.group_ids.clone(),
            external_group_names: self.external_group_names.clone(),
            token_id: self.token_id,
        }
    }
}

/// The scope a caller explicitly selects for a request.
///
/// `None` means **absent**: there is no implicit or "default org" selection, and a
/// resolver must reject it rather than guess. Scope selection is mandatory on every
/// request in Mark 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ScopeSelection {
    /// Explicitly selected `vault_scope.id`, when present.
    pub scope_id: Option<Id>,
}

impl ScopeSelection {
    /// Select an explicit `scope_id`.
    #[must_use]
    pub const fn new(scope_id: Id) -> Self {
        Self {
            scope_id: Some(scope_id),
        }
    }

    /// An absent selection. Resolvers must reject this; it never falls back to a
    /// default scope.
    #[must_use]
    pub const fn unspecified() -> Self {
        Self { scope_id: None }
    }

    /// Build a selection from an optional `scope_id`.
    #[must_use]
    pub const fn from_option(scope_id: Option<Id>) -> Self {
        Self { scope_id }
    }
}

/// A verified principal bound to a resolved scope: the actor policy evaluation runs as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedActor {
    /// Resolved (verified) instance `vault_scope.id`.
    pub scope_id: Id,
    /// Scope-bound principal snapshot for [`crate::evaluate`].
    pub principal: Principal,
}

impl ScopedActor {
    /// The actor's principal UUID.
    #[must_use]
    pub const fn principal_id(&self) -> Id {
        self.principal.id
    }
}

/// Scope resolution failure.
///
/// Variants are sanitized static categories; neither `Display` nor `Debug` embeds
/// principal or scope identifiers, so a failure cannot leak identity material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScopeError {
    /// The verified principal is invalid (for example its UUID is `ROOT_UUID`).
    InvalidPrincipal,
    /// The scope identifier is invalid (for example the all-zero `ROOT_UUID`).
    InvalidScope,
    /// No scope was selected; Core has no "default org" fallback.
    MissingScope,
    /// The selected scope is not the instance scope this resolver serves.
    ScopeMismatch,
}

impl ScopeError {
    /// Stable sanitized category string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidPrincipal => "invalid_principal",
            Self::InvalidScope => "invalid_scope",
            Self::MissingScope => "missing_scope",
            Self::ScopeMismatch => "scope_mismatch",
        }
    }
}

impl fmt::Display for ScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidPrincipal => "verified principal is invalid",
            Self::InvalidScope => "scope identifier is invalid",
            Self::MissingScope => "no scope was selected",
            Self::ScopeMismatch => "selected scope does not match this instance",
        })
    }
}

impl std::error::Error for ScopeError {}

/// Resolve `(VerifiedPrincipal, ScopeSelection)` into a scope-bound actor.
///
/// Implementations must fail closed on absent, zero, or mismatched selections and
/// must never invent a default scope. Enterprise composition supplies a multi-tenant
/// directory implementation; Core supplies [`CoreScopeResolver`].
pub trait ScopeResolver: Send + Sync {
    /// Resolve `principal` within the explicitly selected scope.
    ///
    /// # Errors
    /// Returns a [`ScopeError`] category if the principal is invalid or the selection
    /// is absent, zero, or not served by this resolver.
    fn resolve_scope(
        &self,
        principal: &VerifiedPrincipal,
        selection: ScopeSelection,
    ) -> Result<ScopedActor, ScopeError>;
}

/// Core single-instance resolver: accepts **only** the sole instance `scope_id`.
///
/// There is no "default org" fallback: an absent selection, the all-zero
/// `ROOT_UUID`, and any scope other than the instance scope are all rejected
/// fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreScopeResolver {
    scope_id: Id,
}

impl CoreScopeResolver {
    /// Build a resolver serving exactly `scope_id` (the sole instance scope).
    ///
    /// # Errors
    /// Returns [`ScopeError::InvalidScope`] if `scope_id` is the all-zero
    /// [`ROOT_UUID`], which is never allocated to any entity.
    pub fn new(scope_id: Id) -> Result<Self, ScopeError> {
        if scope_id == ROOT_UUID {
            return Err(ScopeError::InvalidScope);
        }
        Ok(Self { scope_id })
    }

    /// The sole instance `scope_id` this resolver serves.
    #[must_use]
    pub const fn scope_id(&self) -> Id {
        self.scope_id
    }
}

impl ScopeResolver for CoreScopeResolver {
    fn resolve_scope(
        &self,
        principal: &VerifiedPrincipal,
        selection: ScopeSelection,
    ) -> Result<ScopedActor, ScopeError> {
        if principal.principal_id == ROOT_UUID {
            return Err(ScopeError::InvalidPrincipal);
        }
        let Some(selected) = selection.scope_id else {
            return Err(ScopeError::MissingScope);
        };
        if selected == ROOT_UUID {
            return Err(ScopeError::InvalidScope);
        }
        if selected != self.scope_id {
            return Err(ScopeError::ScopeMismatch);
        }
        Ok(ScopedActor {
            scope_id: self.scope_id,
            principal: principal.to_principal(self.scope_id),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> Id {
        Id::from_u128(1)
    }

    fn other_scope() -> Id {
        Id::from_u128(9)
    }

    fn principal() -> VerifiedPrincipal {
        VerifiedPrincipal {
            principal_id: Id::from_u128(2),
            kind: PrincipalKind::User,
            group_ids: vec![Id::from_u128(5)],
            external_group_names: vec!["operators".into()],
            token_id: None,
        }
    }

    #[test]
    fn accepts_sole_instance_scope() {
        let resolver = CoreScopeResolver::new(scope()).unwrap();
        assert_eq!(resolver.scope_id(), scope());
        let actor = resolver
            .resolve_scope(&principal(), ScopeSelection::new(scope()))
            .unwrap();
        assert_eq!(actor.scope_id, scope());
        assert_eq!(actor.principal_id(), Id::from_u128(2));
        assert_eq!(actor.principal.scope_id, scope());
        assert_eq!(actor.principal.id, Id::from_u128(2));
        assert_eq!(actor.principal.group_ids, vec![Id::from_u128(5)]);
        assert_eq!(actor.principal.external_group_names, vec!["operators"]);
    }

    #[test]
    fn rejects_mismatched_and_absent_selection_without_default_fallback() {
        let resolver = CoreScopeResolver::new(scope()).unwrap();
        assert_eq!(
            resolver.resolve_scope(&principal(), ScopeSelection::new(other_scope())),
            Err(ScopeError::ScopeMismatch)
        );
        assert_eq!(
            resolver.resolve_scope(&principal(), ScopeSelection::unspecified()),
            Err(ScopeError::MissingScope)
        );
        assert_eq!(
            resolver.resolve_scope(&principal(), ScopeSelection::from_option(None)),
            Err(ScopeError::MissingScope)
        );
    }

    #[test]
    fn rejects_zero_uuid_scope_and_principal_fail_closed() {
        assert_eq!(
            CoreScopeResolver::new(ROOT_UUID),
            Err(ScopeError::InvalidScope)
        );
        assert_eq!(
            CoreScopeResolver::new(Id::nil()),
            Err(ScopeError::InvalidScope)
        );
        let resolver = CoreScopeResolver::new(scope()).unwrap();
        assert_eq!(
            resolver.resolve_scope(&principal(), ScopeSelection::new(ROOT_UUID)),
            Err(ScopeError::InvalidScope)
        );
        let mut invalid = principal();
        invalid.principal_id = ROOT_UUID;
        assert_eq!(
            resolver.resolve_scope(&invalid, ScopeSelection::new(scope())),
            Err(ScopeError::InvalidPrincipal)
        );
        for error in [
            ScopeError::InvalidPrincipal,
            ScopeError::InvalidScope,
            ScopeError::MissingScope,
            ScopeError::ScopeMismatch,
        ] {
            assert!(!error.as_str().contains("00000000"));
            assert!(!error.to_string().contains("00000000"));
        }
    }
}
