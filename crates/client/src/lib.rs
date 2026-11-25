//! Unified `vaelsguard` Client SDK.
//!
//! Supports:
//! - [`RemoteClient`]: async HTTP client for `vaelsguard-server` using session+CSRF or Bearer API key auth.
//! - [`LocalVaultClient`]: standalone 1-file SQLite (`StoreKind::LocalSingleUser`) multi-vault client
//!   with composite multi-factor unlock (`1..=8` AND-combined factors), `VACUUM INTO` backups, and
//!   [`generate_litestream_config`].
//! - [`sync_vault`]: bidirectional local ↔ remote vault sync with non-destructive conflict copies.

pub mod error;
pub mod local;
pub mod remote;
pub mod sync;
mod uri_extract;

pub use error::ClientError;
pub use local::{LocalVaultClient, generate_litestream_config};
pub use remote::RemoteClient;
pub use sync::{SyncConflict, SyncReport, sync_vault};
