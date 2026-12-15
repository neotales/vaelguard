//! SQL and metadata identity pinned before migration consolidation at ea3e828.
//!
//! neotales-migration 0.1.1 redacts raw SQL in `Migration`'s `Debug`; its
//! representation still pins every dialect's version, name, checksum, fingerprint,
//! and managed-object list. Explicit SQL digests below separately catch SQL drift.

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

fn digest_bytes(value: &[u8]) -> String {
    let mut hex = String::with_capacity(value.len() * 2);
    for byte in value {
        write!(hex, "{byte:02x}").expect("write to string");
    }
    hex
}

#[test]
fn portable_modules_preserve_sql_and_metadata() {
    for (module, expected) in [
        (
            vaelguard_bootstrap_module().expect("bootstrap"),
            "0ddde60f487e67d72bbe90db0e55ca585489ad152d2fe0ba26ab7c5818807fa3",
        ),
        (
            vaelguard_vault_module().expect("vault"),
            "a8e18b3df7f2a7bfee65c43af6ae1e72f0a2cbac0d18cb169fcf0eceac3fa220",
        ),
        (
            vaelguard_audit_sink_module().expect("audit"),
            "b54b7739274ad16165e456e571f97f13ce7eb646466341dad54a2555942d867d",
        ),
    ] {
        assert_eq!(digest(&module), expected, "{}", module.name());
    }
}

#[test]
fn driver_migrations_preserve_sql_and_metadata() {
    assert_eq!(SUPPORTED_SCHEMA_VERSION, 8);
    assert_eq!(VAULT_MIGRATION_LEDGER, "vault_schema_history");
    for (migrations, expected) in [
        (
            drivers::sqlite::vault_migrations().expect("sqlite"),
            "c26aa359a46743de121efd5f9deebd113f1dcd5f333af30ad5915e264c2f3127",
        ),
        (
            drivers::postgres::vault_migrations().expect("postgres"),
            "9d1818bcd51cc3b3e5c2d639127b9cec98c2df3a8165586642ed28b4ab9858e1",
        ),
    ] {
        assert_ne!(migrations.as_slice(), []);
        let migration = &migrations.as_slice()[0];
        assert_eq!(digest(migration), expected);
        let (checksum, up_digest) = match expected {
            "c26aa359a46743de121efd5f9deebd113f1dcd5f333af30ad5915e264c2f3127" => (
                "316e6287645e8199b9049794c4d439ee3e5bd283b3c0a77d7f8bd8091dfa26ff",
                "d2284ce915f11ba75e8fbb126e8fb31949307b8c091b3c23b2e9e2906f8199a4",
            ),
            _ => (
                "3ae765fb392af11094a655075f0d18693ea08a5296c0d6481ef9f2894bb0a97c",
                "aca4f9116a54a5aa3b3eb6e2f9ada7c90e4385df9895e41e92821de91fccd30d",
            ),
        };
        assert_eq!(migration.checksum(), checksum);
        assert_eq!(digest_bytes(&Sha256::digest(migration.up_sql())), up_digest);
        assert_eq!(migration.down_sql(), None);
    }
}
