//! Single owner of vaelguard schema definitions, migrations, and dialect drivers.

#![forbid(unsafe_code)]

#[cfg(feature = "server")]
pub mod audit_sink;
pub mod bootstrap;
pub mod drivers;
pub mod ext;
pub mod schema;
pub mod vault;
pub mod vault_schema;

#[cfg(feature = "server")]
pub use audit_sink::{VAELX_AUDIT_TABLE, vaelguard_audit_sink_module};
#[cfg(feature = "server")]
pub use bootstrap::vaelguard_bootstrap_module;
pub use bootstrap::{vg_system_bootstrap_blueprint, vg_system_bootstrap_schema};
pub use schema::{CheckExpr, ColumnDef, ColumnType, OnDelete, PORTABLE_DIALECTS, TableBlueprint};
#[cfg(feature = "server")]
pub use vault::vaelguard_vault_module;
pub use vault::{
    MIN_READER_VERSION, SCHEMA_FAMILY, SUPPORTED_SCHEMA_VERSION, VAULT_MIGRATION_LEDGER,
};
pub use vault_schema::{
    LOCAL_VAULT_TABLE_NAMES, REMOTE_VAULT_TABLE_NAMES, StoreFormat, VAULT_TABLE_NAMES,
    render_vault_drop, render_vault_meta_seed, render_vault_schema, vault_blueprints,
    vault_index_names, vault_index_names_for, vault_table_names,
};
