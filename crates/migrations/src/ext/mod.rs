//! Additive schema extensions; the original vault schema remains frozen.
pub mod access;
pub mod jit;
pub mod pki;
pub mod remote;
pub mod wrap;

#[cfg(test)]
mod tests {
    use neotales_dbapi::Dialect;

    #[cfg(feature = "postgres")]
    #[test]
    fn postgres_vault_migrations_qualify_tables_with_an_empty_search_path() {
        let migrations = crate::drivers::postgres::vault_migrations().expect("postgres migrations");
        assert_eq!(
            migrations
                .as_slice()
                .iter()
                .map(neotales_migration::Migration::version)
                .collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5, 6],
        );
        for migration in migrations.as_slice() {
            for sql in std::iter::once(migration.up()).chain(migration.down()) {
                let normalized = sql.split_whitespace().collect::<Vec<_>>().join(" ");
                for unqualified in [
                    "UPDATE vault_meta",
                    "CREATE TABLE vault",
                    "REFERENCES vault",
                    "DROP TABLE IF EXISTS vault",
                    " ON vault",
                ] {
                    assert!(
                        !normalized.contains(unqualified),
                        "migration {} contains {unqualified}",
                        migration.version(),
                    );
                }
            }
        }
    }

    #[test]
    fn extension_version_updates_preserve_other_dialects() {
        for dialect in crate::PORTABLE_DIALECTS {
            for migration in super::access::migrations(dialect)
                .into_iter()
                .chain(super::remote::migrations(dialect))
                .chain(super::pki::migrations(dialect))
                .chain(super::jit::migrations(dialect))
                .chain(super::wrap::migrations(dialect))
            {
                let schema_version = migration.version() + 2;
                let table = if dialect == Dialect::Postgres {
                    "public.vault_meta"
                } else {
                    "vault_meta"
                };
                let expected = format!(
                    "\nUPDATE {table} SET schema_version = {schema_version}, min_reader_version = 3, updated_at = '1970-01-01T00:00:00.000000000Z' WHERE singleton = 1;"
                );
                assert!(migration.up().ends_with(&expected));
            }
        }
    }
}
