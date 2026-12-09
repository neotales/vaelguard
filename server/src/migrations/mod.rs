//! Server migration definitions.

mod audit_sink;
mod bootstrap;
mod vault;

pub use audit_sink::{VAELX_AUDIT_TABLE, vaelguard_audit_sink_module};
pub use bootstrap::{
    vaelguard_bootstrap_module, vg_system_bootstrap_blueprint, vg_system_bootstrap_schema,
};
pub use vault::vaelguard_vault_module;
