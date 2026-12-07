//! Dialect-neutral [`vaelguard_core::VaultStore`] engine over `neotales-dbapi`.
//!
//! Shared by `vaelguard-store-sqlite` and `vaelguard-store-postgres` so both database
//! backends execute identical domain, ACL, audit-chain, and optimistic-concurrency logic
//! without query duplication.

#![forbid(unsafe_code)]

mod delegate;
pub mod dialect;
pub mod params;
pub mod provider;
pub mod rows;
mod store_impl;
pub mod tx_helpers;

pub use dialect::{SqlDialect, rewrite_sql};
pub use provider::{
    DialectSession, DialectTx, GenericWriteSession, VaultSessionProvider, VaultWriteSession,
};
pub use store_impl::DbapiVaultStore;
