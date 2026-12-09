# Running the server

The container serves the embedded web UI and API on loopback by default. Install
Docker with Compose v2 and `vjs` v0.0.0-alpha.11. From the repository root:

```sh
VAELGUARD_SERVER_ARGS='up --build' vjs eng/server.ts
VAELGUARD_SERVER_ARGS='status' vjs eng/server.ts
VAELGUARD_SERVER_ARGS='logs' vjs eng/server.ts
VAELGUARD_SERVER_ARGS='down' vjs eng/server.ts
```

The first `up` creates `.vaelguard/server.env` with mode `0600` and prints the
initial administrator password once. Store that file securely and back it up:
it contains the auth key, database credentials and initial password. The admin
password initializes only a new database; changing it in the file does not
reset an existing account. By default the vault starts locked; unlock it through
the UI. An optional `VAELGUARD_VAULT_KEK` in the env file starts it unlocked;
treat that key as highly sensitive.

`vjs` alpha.11 rejects arguments after a script name before running the script;
the environment variable above is the workaround. Options are separated by
spaces; paths containing whitespace are not supported. For example:

```sh
VAELGUARD_SERVER_ARGS='up --db postgres --build --port 8888 --env-file .vaelguard/postgres.env' vjs eng/server.ts
VAELGUARD_SERVER_ARGS='down --db postgres --port 8888 --env-file .vaelguard/postgres.env' vjs eng/server.ts
```

Use `mysql` or `mariadb` in place of `postgres`. Use a separate env file for
each database. Database containers expose their default ports on loopback; set
`VAELGUARD_DB_PORT` if the port is occupied. `down --volumes` **permanently
deletes** the project's named volumes. `dev` runs Cargo locally, and starts
the selected database container when necessary; it currently supports only
server port 8787. Set `VAELGUARD_DB_PORT` consistently when starting the
database and local server on a non-default database port.

## Raw Docker Compose: SQLite

The following creates fresh credentials. Do not run it over an existing file.
It requires OpenSSL; use a secure terminal and protect the generated file.

```sh
mkdir -p .vaelguard
umask 077
(
  set -C
  printf 'VAELGUARD_AUTH_KEY=%s\nVAELGUARD_ADMIN_EMAIL=admin@vaelguard.local\nVAELGUARD_ADMIN_PASSWORD=%s\n' \
    "$(openssl rand -hex 32)" "$(openssl rand -hex 24)" > .vaelguard/server.env
)
(set -C; cat > .vaelguard/server-8787.toml <<'EOF'
allowed_hosts = ["127.0.0.1:8787", "127.0.0.1:8787", "localhost:8787", "[::1]:8787"]
allowed_origins = ["http://127.0.0.1:8787", "http://localhost:8787", "http://[::1]:8787"]
EOF
)
chmod 644 .vaelguard/server-8787.toml
docker compose --env-file .vaelguard/server.env up -d --build vaelguard
curl -fsS http://127.0.0.1:8787/health
docker compose --env-file .vaelguard/server.env logs -f vaelguard
docker compose --env-file .vaelguard/server.env down
```

For PostgreSQL, MySQL or MariaDB, the `vjs` helper creates a matching env file.
The equivalent raw command is
`docker compose --env-file FILE --profile postgres up -d --build vaelguard-postgres`
(replace both occurrences of `postgres` for the other providers). Also set
`VAELGUARD_ENV_FILE=FILE` so the server container receives optional values
such as `VAELGUARD_VAULT_KEK`. Select the server service explicitly: enabling a
profile alone also enables the default SQLite service.

The server reads its allowlists from TOML, not `VAELGUARD_ALLOWED_HOSTS` or
`VAELGUARD_ALLOWED_ORIGINS`. The helper generates a non-secret TOML config
for the chosen port; Compose mounts it read-only and sets `VAELGUARD_LISTEN`
inside the container. For raw Compose with a custom port, create an appropriate
config and set both `VAELGUARD_PORT` and `VAELGUARD_CONFIG_FILE`.
SQLite uses `/data/vaelguard.sqlite` via the server's working directory; it
does not read `VAELGUARD_DB`. `VAELGUARD_DATABASE_URL` supports `postgres://`,
`mysql://`, and `mssql://` for authentication; `mariadb://` and `libsql://`
are vault-only URLs. The MariaDB profile uses `mysql://` for authentication.

Do not expose this HTTP setup to an untrusted network. Remote deployment needs
TLS, secure cookies, explicit host/origin allowlists, and carefully configured
trusted proxies in a reviewed server TOML configuration. Keep backups of the
database and key material separately and test recovery.
