//! SQL and metadata identity pinned before migration consolidation at ea3e828.
//!
//! Upstream module debug representations include every dialect's SQL, rollback,
//! version, name, checksum, fingerprint, and managed-object list. Hashing those
//! representations catches accidental changes without duplicating frozen DDL.

#![cfg(all(feature = "server", feature = "sqlite", feature = "postgres"))]

use sha2::{Digest as _, Sha256};
use std::fmt::Write as _;
use vaelguard_migrations::{
    SUPPORTED_SCHEMA_VERSION, VAULT_MIGRATION_LEDGER, drivers, vaelguard_audit_sink_module,
    vaelguard_bootstrap_module, vaelguard_vault_module,
};

fn digest(value: &impl std::fmt::Debug) -> String {
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(format!("{value:?}")) {
        write!(hex, "{byte:02x}").expect("write to string");
    }
    hex
}

#[test]
fn portable_modules_preserve_sql_and_metadata() {
    for (module, expected) in [
        (
            vaelguard_bootstrap_module().expect("bootstrap"),
            "2970b15156095dffeb1a646a4a54c3e8e5effb1a7e3aa88b184be09dca244bc2",
        ),
        (
            vaelguard_vault_module().expect("vault"),
            "be8a8d1892ff585b66fb9b91f571622be2c34142a52860a423d1814f969cb33f",
        ),
        (
            vaelguard_audit_sink_module().expect("audit"),
            "fc8c8cc99117e0d601b8fbc8c8b1fcaa5439c9daf144b231ebe48d7968d10707",
        ),
    ] {
        assert_eq!(digest(&module), expected, "{}", module.name());
    }
}

#[test]
fn driver_migrations_preserve_sql_and_metadata() {
    assert_eq!(SUPPORTED_SCHEMA_VERSION, 3);
    assert_eq!(VAULT_MIGRATION_LEDGER, "vault_schema_history");
    for (migrations, expected) in [
        (
            drivers::sqlite::vault_migrations().expect("sqlite"),
            "83629485133cdd96ef71047f19b379b26ddc042e5b23caa428383431bb590b94",
        ),
        (
            drivers::postgres::vault_migrations().expect("postgres"),
            "6ebdf30d567b24e54c502b8bdf4df4da7f07b2871c9e864eeb68c1f350ce8b96",
        ),
    ] {
        assert_eq!(migrations.as_slice().len(), 1);
        assert_eq!(digest(&migrations.as_slice()[0]), expected);
    }
}
