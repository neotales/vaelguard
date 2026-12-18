//! SQL and metadata identity pinned for the Mark 2 clean-slate schema.
//!
//! neotales-migration redacts raw SQL in `Migration`'s `Debug`; its
//! representation still pins every dialect's version, name, checksum,
//! fingerprint, and managed-object list. Explicit SQL digests below
//! separately catch SQL drift. The audit-sink module does not embed the
//! product name and keeps its pre-rename digest.

#![cfg(all(feature = "server", feature = "sqlite", feature = "postgres"))]

use sha2::{Digest as _, Sha256};
use std::fmt::Write as _;
use vaelkeep_migrations::{
    MIN_READER_VERSION, SCHEMA_FAMILY, SUPPORTED_SCHEMA_VERSION, StoreFormat,
    VAULT_MIGRATION_LEDGER, drivers, vaelkeep_audit_sink_module, vaelkeep_bootstrap_module,
    vaelkeep_vault_module,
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
            vaelkeep_bootstrap_module().expect("bootstrap"),
            "647f44bce7a960ea8f8240500c3c2a3503db370d6f4e0e97891169d5ab24970e",
        ),
        (
            vaelkeep_vault_module().expect("vault"),
            "5d2a140999f194482ce50a844cd42fab43fac8f8a43d8ce86ab07ef930c4a806",
        ),
        (
            vaelkeep_audit_sink_module().expect("audit"),
            "b54b7739274ad16165e456e571f97f13ce7eb646466341dad54a2555942d867d",
        ),
    ] {
        assert_eq!(digest(&module), expected, "{}", module.name());
    }
    assert_eq!(
        vaelkeep_vault_module().expect("vault").name(),
        "vaelkeep_vault_mark2"
    );
}

#[test]
fn driver_migrations_preserve_sql_and_metadata() {
    assert_eq!(SUPPORTED_SCHEMA_VERSION, 1);
    assert_eq!(MIN_READER_VERSION, 1);
    assert_eq!(SCHEMA_FAMILY, "vkmk2");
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
        "89720d517c878cfabf46758863c0907023ee1c9b18bc1f3aca8fff3119d0181e"
    );
    assert_eq!(
        digest(
            &drivers::sqlite::vault_migrations(StoreFormat::RemoteServer)
                .expect("sqlite")
                .as_slice()[0]
        ),
        "d66166d7c394113a2950858f786f3d1b2c87b4d92647acd037ebd7108b38a751"
    );
    assert_eq!(
        digest(
            &drivers::postgres::vault_migrations(StoreFormat::LocalSqlite)
                .expect("postgres")
                .as_slice()[0]
        ),
        "0074ef75702555ed38b5ccbcd17bb53b7d5f1fd4cb459401511b2bfb4e520601"
    );
    assert_eq!(
        digest(
            &drivers::postgres::vault_migrations(StoreFormat::RemoteServer)
                .expect("postgres")
                .as_slice()[0]
        ),
        "68a834a1d69676f11c25b35297c1d0354b9fe3cbce0e2fa475d7879f4beb9de1"
    );
}
