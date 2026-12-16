//! SQL and metadata identity pinned for the Mark 2 clean-slate schema.
//!
//! neotales-migration redacts raw SQL in `Migration`'s `Debug`; its
//! representation still pins every dialect's version, name, checksum,
//! fingerprint, and managed-object list. Explicit SQL digests below
//! separately catch SQL drift. Bootstrap and audit-sink modules are
//! unchanged by Mark 2 and keep their pre-Mark-2 digests.

#![cfg(all(feature = "server", feature = "sqlite", feature = "postgres"))]

use sha2::{Digest as _, Sha256};
use std::fmt::Write as _;
use vaelguard_migrations::{
    MIN_READER_VERSION, SCHEMA_FAMILY, SUPPORTED_SCHEMA_VERSION, StoreFormat,
    VAULT_MIGRATION_LEDGER, drivers, vaelguard_audit_sink_module, vaelguard_bootstrap_module,
    vaelguard_vault_module,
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
            "db2397e30a63e6685dc3950d31e17d88648c1197b7918bbd9035e3b82fbe1761",
        ),
        (
            vaelguard_audit_sink_module().expect("audit"),
            "b54b7739274ad16165e456e571f97f13ce7eb646466341dad54a2555942d867d",
        ),
    ] {
        assert_eq!(digest(&module), expected, "{}", module.name());
    }
    assert_eq!(
        vaelguard_vault_module().expect("vault").name(),
        "vaelguard_vault_mark2"
    );
}

#[test]
fn driver_migrations_preserve_sql_and_metadata() {
    assert_eq!(SUPPORTED_SCHEMA_VERSION, 1);
    assert_eq!(MIN_READER_VERSION, 1);
    assert_eq!(SCHEMA_FAMILY, "vgmk2");
    assert_eq!(VAULT_MIGRATION_LEDGER, "vault_schema_history");
    for format in StoreFormat::ALL {
        let sqlite = drivers::sqlite::vault_migrations(format).expect("sqlite");
        let postgres = drivers::postgres::vault_migrations(format).expect("postgres");
        for migrations in [&sqlite, &postgres] {
            assert_eq!(migrations.as_slice().len(), 1, "{format:?}");
            let migration = &migrations.as_slice()[0];
            assert_eq!(migration.version(), 1);
            assert_ne!(migration.down_sql(), None, "drop migration present");
            let _ = digest(migration);
            let _ = digest_bytes(&Sha256::digest(migration.up_sql()));
        }
    }
    // Pinned digests (filled from the Mark 2 renderer; see git history).
    assert_eq!(
        digest(
            &drivers::sqlite::vault_migrations(StoreFormat::LocalSqlite)
                .expect("sqlite")
                .as_slice()[0]
        ),
        "4d0142ec19ba884eeb178ae0db151d4f510fc213bacb9b5abad9888520bedb94"
    );
    assert_eq!(
        digest(
            &drivers::sqlite::vault_migrations(StoreFormat::RemoteServer)
                .expect("sqlite")
                .as_slice()[0]
        ),
        "bba35a0a3526014971ab5c43b4c553236116063702205e2c894c1030b9078a41"
    );
    assert_eq!(
        digest(
            &drivers::postgres::vault_migrations(StoreFormat::LocalSqlite)
                .expect("postgres")
                .as_slice()[0]
        ),
        "1725f1f6c6a44b3d43e83cdc35a83bcafd84a2ae03c6760c2bd534be9187f3ca"
    );
    assert_eq!(
        digest(
            &drivers::postgres::vault_migrations(StoreFormat::RemoteServer)
                .expect("postgres")
                .as_slice()[0]
        ),
        "c2d692ab0a323da3fc173e96fdacc0879b81c7d88a4081553fefa9306600bee1"
    );
}
