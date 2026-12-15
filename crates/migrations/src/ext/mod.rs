//! Server feature tables consolidated into the clean-slate Mark 2 schema
//! (`schema_version = 1`); no additive v2..v6 version bumps remain.
pub mod access;
pub mod jit;
pub mod pki;
pub mod remote;
pub mod wrap;

#[cfg(test)]
mod tests {
    use crate::StoreFormat;

    #[cfg(feature = "postgres")]
    #[test]
    fn postgres_vault_migrations_qualify_tables_with_an_empty_search_path() {
        for format in StoreFormat::ALL {
            let migrations =
                crate::drivers::postgres::vault_migrations(format).expect("postgres migrations");
            assert_eq!(
                migrations
                    .as_slice()
                    .iter()
                    .map(neotales_migration::Migration::version)
                    .collect::<Vec<_>>(),
                vec![1],
                "{format:?}",
            );
            for migration in migrations.as_slice() {
                for sql in std::iter::once(migration.up()).chain(migration.down()) {
                    let normalized = sql.split_whitespace().collect::<Vec<_>>().join(" ");
                    for unqualified in [
                        "UPDATE vault_meta",
                        "CREATE TABLE vault",
                        "REFERENCES vault",
                        "DROP TABLE IF EXISTS vault",
                        "INSERT INTO vault",
                        " ON vault",
                    ] {
                        assert!(
                            !normalized.contains(unqualified),
                            "migration {} ({format:?}) contains {unqualified}",
                            migration.version(),
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn extension_blueprints_render_without_version_bumps() {
        for dialect in crate::PORTABLE_DIALECTS {
            for migration in super::access::migrations(dialect)
                .into_iter()
                .chain(super::remote::migrations(dialect))
                .chain(super::pki::migrations(dialect))
                .chain(super::jit::migrations(dialect))
                .chain(super::wrap::migrations(dialect))
            {
                assert_eq!(migration.version(), 1);
                assert!(
                    !migration.up().contains("UPDATE vault_meta SET"),
                    "{}",
                    migration.up()
                );
                assert!(
                    !migration.up().contains("UPDATE public.vault_meta SET"),
                    "{}",
                    migration.up()
                );
            }
        }
    }
}
