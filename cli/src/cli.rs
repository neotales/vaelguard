//! `clap` command-line definition for `vaelsguard`.

use std::path::PathBuf;

use clap::{Arg, ArgAction, Command};

/// Build the full `vaelsguard` CLI [`Command`].
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn build_cli() -> Command {
    Command::new("vaelsguard")
        .about("Vaelsguard secret manager CLI (remote server and local single-user SQLite)")
        .subcommand_required(true)
        .arg_required_else_help(true)
        // Global connection / target flags
        .arg(
            Arg::new("server")
                .long("server")
                .value_name("URL")
                .env("VAELSGUARD_SERVER")
                .global(true)
                .help("Remote vaelsguard-server base URL"),
        )
        .arg(
            Arg::new("api-key")
                .long("api-key")
                .value_name("KEY")
                .env("VAELSGUARD_API_KEY")
                .global(true)
                .hide_env_values(true)
                .help("Remote API key (prefer VAELSGUARD_API_KEY or --api-key-file)"),
        )
        .arg(
            Arg::new("api-key-file")
                .long("api-key-file")
                .value_name("PATH")
                .value_parser(clap::value_parser!(PathBuf))
                .global(true)
                .help("Read remote API key from file"),
        )
        .arg(
            Arg::new("local-db")
                .long("local-db")
                .value_name("PATH")
                .env("VAELSGUARD_LOCAL_DB")
                .value_parser(clap::value_parser!(PathBuf))
                .global(true)
                .help("Local single-user SQLite vault file path"),
        )
        .arg(
            Arg::new("vault")
                .long("vault")
                .value_name("SLUG_OR_ID")
                .env("VAELSGUARD_VAULT")
                .global(true)
                .help("Target vault slug or UUID for item commands"),
        )
        // Global local unlock factor flags
        .arg(
            Arg::new("password-env")
                .long("password-env")
                .value_name("VAR")
                .action(ArgAction::Append)
                .global(true)
                .help("Read password from environment variable VAR"),
        )
        .arg(
            Arg::new("password-stdin")
                .long("password-stdin")
                .action(ArgAction::Count)
                .global(true)
                .help("Read password from stdin"),
        )
        .arg(
            Arg::new("unlock-password-env")
                .long("unlock-password-env")
                .value_name("VAR")
                .global(true)
                .help("Explicitly specify local DB unlock password env var"),
        )
        .arg(
            Arg::new("unlock-password-stdin")
                .long("unlock-password-stdin")
                .action(ArgAction::SetTrue)
                .global(true)
                .help("Explicitly read local DB unlock password from stdin"),
        )
        .arg(
            Arg::new("keyfile")
                .long("keyfile")
                .value_name("PATH")
                .action(ArgAction::Append)
                .value_parser(clap::value_parser!(PathBuf))
                .global(true)
                .help("Keyfile factor path (repeatable)"),
        )
        .arg(
            Arg::new("keyring-key-env")
                .long("keyring-key-env")
                .value_name("VAR")
                .action(ArgAction::Append)
                .global(true)
                .help("64-hex 32-byte OS keyring key env var"),
        )
        .arg(
            Arg::new("fido2-prf-env")
                .long("fido2-prf-env")
                .value_name("VAR")
                .action(ArgAction::Append)
                .global(true)
                .help("64-hex 32-byte FIDO2 hmac-secret PRF output env var"),
        )
        .arg(
            Arg::new("recovery-key-env")
                .long("recovery-key-env")
                .value_name("VAR")
                .action(ArgAction::Append)
                .global(true)
                .help("64-hex 32-byte offline recovery key env var"),
        )
        .arg(
            Arg::new("slot-id")
                .long("slot-id")
                .value_name("UUID")
                .action(ArgAction::Append)
                .global(true)
                .help("Unlock slot UUID override (or target slot UUID for local revoke-slot)"),
        )
        .arg(
            Arg::new("litestream")
                .long("litestream")
                .action(ArgAction::SetTrue)
                .global(true)
                .help("Enable Litestream-managed SQLite WAL mode"),
        )
        .arg(
            Arg::new("json")
                .long("json")
                .action(ArgAction::SetTrue)
                .global(true)
                .help("Emit machine-readable JSON output"),
        )
        // Subcommands
        .subcommand(local_cmd())
        .subcommand(server_cmd())
        .subcommand(api_key_cmd())
        .subcommand(role_cmd())
        .subcommand(vault_cmd())
        .subcommand(secret_cmd())
        .subcommand(cert_cmd())
        .subcommand(key_cmd())
        .subcommand(login_cmd())
        .subcommand(note_cmd())
        .subcommand(
            Command::new("resolve")
                .about("Resolve a vg://vault/kind/path[#field] URI and write secret bytes to stdout")
                .arg(
                    Arg::new("uri")
                        .required(true)
                        .value_name("VG_URI")
                        .help("Canonical vg:// URI"),
                ),
        )
        .subcommand(
            Command::new("sync")
                .about("Bidirectionally synchronize a local vault with a remote server vault")
                .arg(
                    Arg::new("local-vault")
                        .long("local-vault")
                        .required(true)
                        .value_name("SLUG_OR_ID")
                        .help("Local vault slug or UUID"),
                )
                .arg(
                    Arg::new("remote-vault")
                        .long("remote-vault")
                        .required(true)
                        .value_name("SLUG_OR_ID")
                        .help("Remote server vault slug or UUID"),
                ),
        )
        .subcommand(
            Command::new("run")
                .about("Inject resolved vg:// secrets into a child process environment (scrubs VAELSGUARD_*)")
                .arg(
                    Arg::new("env")
                        .long("env")
                        .required(true)
                        .action(ArgAction::Append)
                        .value_name("NAME=VG_URI")
                        .help("Environment variable mapping NAME=vg://vault/kind/path[#field]"),
                )
                .arg(
                    Arg::new("cmd")
                        .required(true)
                        .num_args(1..)
                        .trailing_var_arg(true)
                        .allow_hyphen_values(true)
                        .value_name("CMD")
                        .help("Command and arguments to execute after --"),
                ),
        )
}

fn db_arg() -> Arg {
    Arg::new("db")
        .long("db")
        .value_name("PATH")
        .value_parser(clap::value_parser!(PathBuf))
        .help("Local single-user SQLite vault path (falls back to --local-db)")
}

fn local_cmd() -> Command {
    Command::new("local")
        .about("Manage single-user 1-file SQLite vaults")
        .subcommand_required(true)
        .subcommand(
            Command::new("init")
                .about("Initialize a new 1-file local SQLite vault with 1..=8 unlock factors")
                .arg(db_arg())
                .arg(
                    Arg::new("label")
                        .long("label")
                        .value_name("NAME")
                        .default_value("primary")
                        .help("Initial unlock slot label"),
                ),
        )
        .subcommand(local_add_slot_cmd())
        .subcommand(
            Command::new("list-slots")
                .about("List local unlock slots")
                .arg(db_arg()),
        )
        .subcommand(
            Command::new("revoke-slot")
                .about("Revoke a local unlock slot (enforces no-lockout guard)")
                .arg(db_arg())
                .arg(
                    Arg::new("unlock-slot-id")
                        .long("unlock-slot-id")
                        .value_name("UUID")
                        .help("Optional unlock slot UUID if --slot-id specifies the target slot"),
                )
                .arg(
                    Arg::new("expected-row-version")
                        .long("expected-row-version")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64)),
                ),
        )
        .subcommand(
            Command::new("backup")
                .about("Create a crash-safe single-file SQLite backup via VACUUM INTO")
                .arg(db_arg())
                .arg(
                    Arg::new("out")
                        .long("out")
                        .required(true)
                        .value_name("DEST")
                        .value_parser(clap::value_parser!(PathBuf))
                        .help("Destination backup SQLite path"),
                ),
        )
        .subcommand(
            Command::new("litestream-config")
                .about("Generate a validated Litestream YAML replication configuration")
                .arg(db_arg())
                .arg(
                    Arg::new("replica")
                        .long("replica")
                        .required(true)
                        .value_name("URL")
                        .help("Litestream replica URL (s3://, file://, gcs://, abs://, sftp://, nats://)"),
                ),
        )
}

fn local_add_slot_cmd() -> Command {
    Command::new("add-slot")
        .about("Unlock and add a new composite or recovery unlock slot")
        .arg(db_arg())
        .arg(
            Arg::new("label")
                .long("label")
                .required(true)
                .value_name("NAME")
                .help("New unlock slot label"),
        )
        .arg(
            Arg::new("new-password-env")
                .long("new-password-env")
                .value_name("VAR"),
        )
        .arg(
            Arg::new("new-password-stdin")
                .long("new-password-stdin")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("new-keyfile")
                .long("new-keyfile")
                .value_name("PATH")
                .action(ArgAction::Append)
                .value_parser(clap::value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("new-recovery-key-env")
                .long("new-recovery-key-env")
                .value_name("VAR")
                .action(ArgAction::Append),
        )
        .arg(
            Arg::new("new-keyring-key-env")
                .long("new-keyring-key-env")
                .value_name("VAR")
                .action(ArgAction::Append),
        )
        .arg(
            Arg::new("new-fido2-prf-env")
                .long("new-fido2-prf-env")
                .value_name("VAR")
                .action(ArgAction::Append),
        )
}

fn server_cmd() -> Command {
    Command::new("server")
        .about("Manage remote vaelsguard-server lifecycle and authentication")
        .subcommand_required(true)
        .subcommand(Command::new("health").about("Query GET /health"))
        .subcommand(Command::new("status").about("Query GET /api/v1/vault/status"))
        .subcommand(
            Command::new("unseal")
                .about("Unseal the remote server KEK")
                .arg(
                    Arg::new("kek-hex-env")
                        .long("kek-hex-env")
                        .value_name("VAR")
                        .help("Env var holding 64-hex 32-byte server KEK"),
                )
                .arg(
                    Arg::new("passphrase-env")
                        .long("passphrase-env")
                        .value_name("VAR")
                        .help("Env var holding server unseal passphrase"),
                )
                .arg(
                    Arg::new("kek-id")
                        .long("kek-id")
                        .value_name("ID")
                        .help("Optional KEK identifier"),
                ),
        )
        .subcommand(Command::new("seal").about("Seal the remote server KEK"))
        .subcommand(
            Command::new("login")
                .about("Sign in with email and password, optionally issuing an API key")
                .arg(
                    Arg::new("email")
                        .long("email")
                        .required(true)
                        .value_name("EMAIL"),
                )
                .arg(
                    Arg::new("issue-api-key")
                        .long("issue-api-key")
                        .value_name("NAME")
                        .help("Issue a new API key after signing in"),
                )
                .arg(
                    Arg::new("scopes")
                        .long("scopes")
                        .value_name("CSV")
                        .help("Comma-separated scopes for --issue-api-key"),
                ),
        )
}

fn api_key_cmd() -> Command {
    Command::new("api-key")
        .about("Manage remote API keys")
        .subcommand_required(true)
        .subcommand(Command::new("list").about("List API keys"))
        .subcommand(
            Command::new("create")
                .about("Create a new API key (prints raw secret once)")
                .arg(
                    Arg::new("name")
                        .long("name")
                        .required(true)
                        .value_name("NAME"),
                )
                .arg(
                    Arg::new("scopes")
                        .long("scopes")
                        .value_name("CSV")
                        .help("Comma-separated scopes (defaults to vault:read,vault:reveal,vault:write,vault:delete)"),
                )
                .arg(
                    Arg::new("user-id")
                        .long("user-id")
                        .value_name("UUID")
                        .help("Optional target user UUID"),
                )
                .arg(
                    Arg::new("expires-at")
                        .long("expires-at")
                        .value_name("RFC3339"),
                ),
        )
        .subcommand(
            Command::new("revoke")
                .about("Revoke an API key")
                .arg(Arg::new("id").required(true).value_name("UUID")),
        )
}

fn role_cmd() -> Command {
    Command::new("role")
        .about("Manage remote tenant roles and member role assignments")
        .subcommand_required(true)
        .subcommand(Command::new("list").about("List tenant roles"))
        .subcommand(Command::new("members").about("List tenant members and roles"))
        .subcommand(
            Command::new("assign")
                .about("Assign a role to a member")
                .arg(Arg::new("user-id").required(true).value_name("UUID"))
                .arg(Arg::new("role").required(true).value_name("ROLE")),
        )
        .subcommand(
            Command::new("revoke")
                .about("Revoke a role from a member")
                .arg(Arg::new("user-id").required(true).value_name("UUID"))
                .arg(Arg::new("role").required(true).value_name("ROLE")),
        )
}

fn vault_cmd() -> Command {
    Command::new("vault")
        .about("Manage vaults (works with --local-db or --server)")
        .subcommand_required(true)
        .subcommand(Command::new("list").about("List accessible vaults"))
        .subcommand(
            Command::new("create")
                .about("Create a vault")
                .arg(Arg::new("slug").required(true).value_name("SLUG"))
                .arg(
                    Arg::new("name")
                        .long("name")
                        .required(true)
                        .value_name("NAME"),
                )
                .arg(
                    Arg::new("description")
                        .long("description")
                        .value_name("TEXT"),
                )
                .arg(
                    Arg::new("kind")
                        .long("kind")
                        .value_name("KIND")
                        .help("personal, shared, or service"),
                ),
        )
        .subcommand(
            Command::new("delete")
                .about("Soft-delete (trash) a vault")
                .arg(
                    Arg::new("vault-id-or-slug")
                        .required(true)
                        .value_name("VAULT"),
                )
                .arg(
                    Arg::new("expected-row-version")
                        .long("expected-row-version")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64)),
                ),
        )
}

fn list_args(cmd: Command) -> Command {
    cmd.arg(
        Arg::new("include-deleted")
            .long("include-deleted")
            .action(ArgAction::SetTrue)
            .help("Include trashed items"),
    )
    .arg(
        Arg::new("query")
            .long("query")
            .value_name("TEXT")
            .help("Filter by path/title substring"),
    )
}

fn secret_cmd() -> Command {
    Command::new("secret")
        .about("Manage Secret items (--local-db or --server)")
        .subcommand_required(true)
        .subcommand(list_args(Command::new("list").about("List secrets")))
        .subcommand(
            Command::new("get")
                .about("Get secret metadata (no payload)")
                .arg(Arg::new("name-or-id").required(true).value_name("ITEM")),
        )
        .subcommand(
            Command::new("set")
                .about("Create or update a secret (opaque or KV fields)")
                .arg(Arg::new("path").required(true).value_name("PATH"))
                .arg(Arg::new("title").long("title").value_name("TITLE"))
                .arg(Arg::new("value-env").long("value-env").value_name("VAR"))
                .arg(
                    Arg::new("value-stdin")
                        .long("value-stdin")
                        .action(ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("kv")
                        .long("kv")
                        .value_name("KEY=VAL")
                        .action(ArgAction::Append),
                ),
        )
        .subcommand(
            Command::new("reveal")
                .about("Decrypt and print secret value to stdout")
                .arg(Arg::new("name-or-id").required(true).value_name("ITEM"))
                .arg(Arg::new("version").long("version").value_name("VERSION"))
                .arg(Arg::new("field").long("field").value_name("FIELD")),
        )
        .subcommand(
            Command::new("versions")
                .about("List secret version history")
                .arg(Arg::new("name-or-id").required(true).value_name("ITEM")),
        )
        .subcommand(
            Command::new("delete")
                .about("Trash or hard-purge a secret")
                .arg(Arg::new("name-or-id").required(true).value_name("ITEM"))
                .arg(
                    Arg::new("purge")
                        .long("purge")
                        .action(ArgAction::SetTrue)
                        .help("Permanently purge ciphertext versions"),
                )
                .arg(
                    Arg::new("expected-row-version")
                        .long("expected-row-version")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64)),
                ),
        )
}

fn cert_cmd() -> Command {
    Command::new("cert")
        .about("Manage Certificate items (--local-db or --server)")
        .subcommand_required(true)
        .subcommand(list_args(Command::new("list").about("List certificates")))
        .subcommand(
            Command::new("get")
                .about("Get certificate metadata")
                .arg(Arg::new("name-or-id").required(true).value_name("ITEM")),
        )
        .subcommand(
            Command::new("import")
                .about("Import a PEM, DER, or OpenSSH certificate")
                .arg(Arg::new("path").required(true).value_name("PATH"))
                .arg(
                    Arg::new("file")
                        .long("file")
                        .required(true)
                        .value_name("FILE")
                        .value_parser(clap::value_parser!(PathBuf)),
                )
                .arg(
                    Arg::new("subject")
                        .long("subject")
                        .required(true)
                        .value_name("SUBJECT"),
                )
                .arg(
                    Arg::new("issuer")
                        .long("issuer")
                        .required(true)
                        .value_name("ISSUER"),
                )
                .arg(
                    Arg::new("serial")
                        .long("serial")
                        .required(true)
                        .value_name("SERIAL"),
                )
                .arg(
                    Arg::new("not-before")
                        .long("not-before")
                        .required(true)
                        .value_name("RFC3339"),
                )
                .arg(
                    Arg::new("not-after")
                        .long("not-after")
                        .required(true)
                        .value_name("RFC3339"),
                )
                .arg(
                    Arg::new("encoding")
                        .long("encoding")
                        .value_name("ENC")
                        .help("pem, x509_pem, der, or openssh_cert"),
                )
                .arg(Arg::new("title").long("title").value_name("TITLE")),
        )
        .subcommand(
            Command::new("reveal")
                .about("Reveal certificate leaf/chain")
                .arg(Arg::new("name-or-id").required(true).value_name("ITEM"))
                .arg(Arg::new("version").long("version").value_name("VERSION")),
        )
        .subcommand(
            Command::new("link-key")
                .about("Link a certificate item to its private key item")
                .arg(Arg::new("cert-id").required(true).value_name("CERT"))
                .arg(Arg::new("key-id").required(true).value_name("KEY")),
        )
}

fn key_cmd() -> Command {
    Command::new("key")
        .about("Manage Key items (--local-db or --server)")
        .subcommand_required(true)
        .subcommand(list_args(Command::new("list").about("List keys")))
        .subcommand(
            Command::new("get")
                .about("Get key metadata")
                .arg(Arg::new("name-or-id").required(true).value_name("ITEM")),
        )
        .subcommand(
            Command::new("import")
                .about("Import a cryptographic or SSH key")
                .arg(Arg::new("path").required(true).value_name("PATH"))
                .arg(
                    Arg::new("file")
                        .long("file")
                        .required(true)
                        .value_name("FILE")
                        .value_parser(clap::value_parser!(PathBuf)),
                )
                .arg(
                    Arg::new("usage")
                        .long("usage")
                        .required(true)
                        .value_name("USAGE")
                        .help("ssh_auth, tls_private, signing, generic, age, or pgp"),
                )
                .arg(
                    Arg::new("algorithm")
                        .long("algorithm")
                        .required(true)
                        .value_name("ALG"),
                )
                .arg(
                    Arg::new("visibility")
                        .long("visibility")
                        .value_name("VIS")
                        .default_value("private")
                        .help("public or private"),
                )
                .arg(
                    Arg::new("public-file")
                        .long("public-file")
                        .value_name("PUB_FILE")
                        .value_parser(clap::value_parser!(PathBuf)),
                )
                .arg(Arg::new("title").long("title").value_name("TITLE"))
                .arg(Arg::new("comment").long("comment").value_name("COMMENT")),
        )
        .subcommand(
            Command::new("reveal")
                .about("Reveal key payload")
                .arg(Arg::new("name-or-id").required(true).value_name("ITEM"))
                .arg(Arg::new("version").long("version").value_name("VERSION")),
        )
        .subcommand(
            Command::new("revoke")
                .about("Permanently revoke a key item")
                .arg(Arg::new("name-or-id").required(true).value_name("ITEM"))
                .arg(
                    Arg::new("expected-row-version")
                        .long("expected-row-version")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64)),
                ),
        )
}

fn login_cmd() -> Command {
    Command::new("login")
        .about("Manage Login items (--local-db or --server)")
        .subcommand_required(true)
        .subcommand(list_args(Command::new("list").about("List logins")))
        .subcommand(
            Command::new("get")
                .about("Get login metadata")
                .arg(Arg::new("name-or-id").required(true).value_name("ITEM")),
        )
        .subcommand(
            Command::new("set")
                .about("Create or update a login item")
                .arg(Arg::new("path").required(true).value_name("PATH"))
                .arg(
                    Arg::new("username")
                        .long("username")
                        .required(true)
                        .value_name("USER"),
                )
                .arg(
                    Arg::new("url")
                        .long("url")
                        .value_name("URL")
                        .action(ArgAction::Append),
                )
                .arg(Arg::new("notes").long("notes").value_name("TEXT"))
                .arg(Arg::new("title").long("title").value_name("TITLE")),
        )
        .subcommand(
            Command::new("reveal")
                .about("Reveal login payload")
                .arg(Arg::new("name-or-id").required(true).value_name("ITEM"))
                .arg(Arg::new("version").long("version").value_name("VERSION")),
        )
}

fn note_cmd() -> Command {
    Command::new("note")
        .about("Manage Note items (--local-db or --server)")
        .subcommand_required(true)
        .subcommand(list_args(Command::new("list").about("List notes")))
        .subcommand(
            Command::new("get")
                .about("Get note metadata")
                .arg(Arg::new("name-or-id").required(true).value_name("ITEM")),
        )
        .subcommand(
            Command::new("set")
                .about("Create or update a note item")
                .arg(Arg::new("path").required(true).value_name("PATH"))
                .arg(
                    Arg::new("body-file")
                        .long("body-file")
                        .value_name("FILE")
                        .value_parser(clap::value_parser!(PathBuf)),
                )
                .arg(
                    Arg::new("body-stdin")
                        .long("body-stdin")
                        .action(ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("tag")
                        .long("tag")
                        .value_name("TAG")
                        .action(ArgAction::Append),
                )
                .arg(Arg::new("title").long("title").value_name("TITLE")),
        )
        .subcommand(
            Command::new("reveal")
                .about("Reveal note payload")
                .arg(Arg::new("name-or-id").required(true).value_name("ITEM"))
                .arg(Arg::new("version").long("version").value_name("VERSION")),
        )
}

#[cfg(test)]
mod tests {
    use super::build_cli;

    #[test]
    fn cli_definition_is_valid() {
        build_cli().debug_assert();
    }
}
