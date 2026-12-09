# MySQL 8.4 startup compatibility

## Server prerequisite

The native `vaelx-auth-store-mysql` audit module installs two append-only
triggers. On MySQL 8.4 with binary logging enabled, a database-scoped user
cannot create these triggers by default (error 1419). For a disposable CI
instance, start MySQL with `--log-bin-trust-function-creators=ON`. Production
operators must approve the corresponding server policy or arrange appropriately
privileged migration execution. Do not give the runtime user `SUPER` merely
to get CI passing, disable the audit module, or omit its triggers.

The application does not change global MySQL policy. Startup errors log a
static step and error variant/category, never SQL, connection URLs, credentials,
or upstream error messages. The pinned DBAPI discards numeric server error
codes; generic migration registry errors also erase their typed DBAPI source.

## Boot path findings

Verified using the pinned alpha dependencies and MySQL **8.4.13**, including
initial boot and repeated boots of the live full-vault lifecycle test:

- `DbapiConnectionConfig::mysql_url` accepts `sslmode=plaintext_loopback` for
  numeric loopback. The pinned `neotales-mysql-wire` supports
  `caching_sha2_password` full authentication by requesting the server RSA key
  and encrypting the authentication response on that explicitly selected
  loopback transport. No native-password plugin or TLS downgrade is needed.
  Remote deployments should retain verified TLS; `insecure` is not a synonym
  for plaintext.
- Native auth migrations and `MigrationRegistry::migrate_up` both use
  `neotales-migration-mysql::MySqlBackend`. Sharing `auth_schema_history` is
  supported: the same backend owns and verifies the history and `_meta` tables,
  including markers, exact columns/collations, primary keys, and checks.
  Bootstrap and secondary audit use distinct module names; vault has its own
  `vault_schema_history` ledger.
- Trusted scripts are sent as multi-statement text to MySQL, not naively split
  at semicolons. `CREATE TABLE` followed by `CREATE INDEX`, native single-body
  audit triggers, and the final `vault_meta` seed work in one migration.
  DDL implicitly commits; the backend persists a dirty marker before execution
  and does not pretend DDL rollback is atomic.
- MySQL rejects **column-level** checks referencing another column (3813).
  Vault examples include `min_reader_version <= schema_version`,
  `min_sync_seq <= sync_seq`, `field_manifest` versus `item_kind`,
  `tag_value` versus `has_value`, and `used_count` versus `max_uses`.
  The blueprint renderer emits MySQL checks at **table level** instead.
- Inline `REFERENCES` is silently ignored by MySQL. The MySQL renderer now
  emits explicit table foreign keys. MariaDB 10.5+ enforces inline references,
  so its existing vault SQL/checksums are unchanged. Bootstrap compiles directly
  from upstream `Migration::from_schema_plan`; its single pre-alpha v1 migration
  includes the enforced table-level user FK, with no v2 repair. The vault renderer enforces the
  `vault_sync_remote.vault_id` reference too.
- All composite vault references, including secrets to folders, target complete
  unique keys with matching column types. Self-references and `ON DELETE
  RESTRICT` coexist with the checks. No auto-increment columns, indexed
  unbounded TEXT/BLOB columns, invalid BLOB defaults, or reserved-word syntax
  failures occur in the complete rendered schema. The path lookup uses a
  255-character prefix, keeping its utf8mb4 composite key below 3072 bytes.
  Unsupported partial unique indexes remain ordinary lookup indexes, as before;
  application transactional validation remains necessary.
- `octet_length`, integer/string defaults, binary `X'...'` literals,
  `PRIMARY KEY`, `UNIQUE`, secondary audit's inline indexes, and the text
  timestamps in `render_vault_meta_seed` are accepted.
- `bootstrap_network_db` acquires `GET_LOCK` before its transaction and releases
  it on the same checked-out connection after commit/rollback. Query failures
  during release are now logged and cannot hide behind an otherwise successful
  bootstrap.
- The live lifecycle fixture must use padded standard Base64 (`test-value`
  encodes to `dGVzdC12YWx1ZQ==`); otherwise secret creation fails `invalid_json`
  after successful boot.

## Local check

Use a fresh, dedicated database. For example, start a disposable `mysql:8.4`
container with database/user/password environment variables and a port bound
only to `127.0.0.1`, passing `--log-bin-trust-function-creators=ON` to MySQL.
Once it is ready:

```sh
VAELGUARD_TEST_MYSQL_URL='mysql://vaelguard:vaelguard@127.0.0.1:33306/vaelguard_test?sslmode=plaintext_loopback' \
  cargo test -p vaelguard-server --test providers mysql_live_full_vault_lifecycle -- --nocapture
```

The test also exercises repeat boot, schema constraint metadata, sign-in,
unlock, vault/secret creation, reveal, and audit verification.

If an earlier attempt failed mid-migration, correcting the server flag alone
does not clear the persisted dirty ledger. Use a new disposable CI database.
For retained databases, inspect and reconcile the partial migration under an
operator-approved recovery procedure; never automatically erase the marker or
adopt partial tables.
