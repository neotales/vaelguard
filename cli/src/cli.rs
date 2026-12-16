//! `clap` command-line definition for `vaelguard`.

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Arg, ArgAction, ArgMatches, Command};

/// Build the full `vaelguard` CLI [`Command`].
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn build_cli() -> Command {
    Command::new("vaelguard")
        .about("Vaelguard secret manager CLI (local-first .vgdb, daemon, and remote server)")
        .after_help("Examples:\n  vg init --password-env VAULT_PASSWORD\n  vg search --q production --kind secret\n  vg --server https://vault.example server auth-mode\n  vg --server https://vault.example --access-token-env ACCESS_TOKEN search\n\nCredentials belong in environment variables, files, or stdin, never command arguments.")
        .subcommand_required(true)
        .arg_required_else_help(true)
        // Global connection / target flags
        .arg(
            Arg::new("server")
                .long("server")
                .value_name("URL")
                .env("VAELGUARD_SERVER")
                .global(true)
                .help("Remote vaelguard-server base URL"),
        )
        .arg(
            Arg::new("api-key")
                .long("api-key")
                .visible_alias("api-key-env")
                .value_name("ENV")
                .global(true)
                .help("Read remote API key from named environment variable (not a raw key)"),
        )
        .arg(Arg::new("access-token-env").long("access-token-env").value_name("ENV").global(true)
            .help("Read Vaelspire Bearer token from ENV (defaults to VAELGUARD_ACCESS_TOKEN)"))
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
                .env("VAELGUARD_LOCAL_DB")
                .value_parser(clap::value_parser!(PathBuf))
                .global(true)
                .help("Local single-user SQLite vault file path"),
        )
        .arg(
            Arg::new("vault")
                .short('V')
                .long("vault")
                .value_name("SLUG_OR_ID")
                .env("VAELGUARD_VAULT")
                .global(true)
                .help("Target vault slug or UUID"),
        )
        .arg(
            Arg::new("socket-dir")
                .long("socket-dir")
                .value_name("DIR")
                .value_parser(clap::value_parser!(PathBuf))
                .global(true)
                .help("Override daemon runtime socket directory (daemon.sock / agent.sock)"),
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
        .arg(
            Arg::new("fips")
                .long("fips")
                .env("VAELGUARD_FIPS")
                .action(ArgAction::SetTrue)
                .global(true)
                .help("Enforce strict FIPS-approved cryptography (VGDB1 Suite 2/3, PBKDF2, SHA-256, AES-256-GCM, ES256)"),
        )
        // Succinct Local-First & Context Commands
        .subcommand(init_cmd())
        .subcommand(use_cmd())
        .subcommand(db_cmd())
        .subcommand(vault_cmd())
        .subcommand(ls_cmd())
        .subcommand(show_cmd())
        .subcommand(get_cmd())
        .subcommand(set_cmd())
        .subcommand(mv_cmd())
        .subcommand(rm_cmd())
        .subcommand(gen_cmd())
        .subcommand(otp_cmd())
        .subcommand(leak_cmd())
        .subcommand(group_cmd())
        .subcommand(tag_cmd())
        .subcommand(field_cmd())
        .subcommand(files_cmd())
        .subcommand(icon_cmd())
        .subcommand(passkey_cmd())
        .subcommand(export_cmd())
        .subcommand(import_cmd())
        .subcommand(merge_cmd())
        .subcommand(policy_cmd())
        .subcommand(exec_cmd())
        .subcommand(inject_cmd())
        .subcommand(shell_cmd())
        .subcommand(daemon_cmd())
        .subcommand(ssh_agent_cmd())
        .subcommand(unlock_cmd())
        .subcommand(lock_cmd())
        .subcommands(crate::cli_v2::commands())
        // Explicit Low-Level & Remote Server Commands (kept 100% compatible)
        .subcommand(local_cmd())
        .subcommand(server_cmd())
        .subcommand(api_key_cmd())
        .subcommand(role_cmd())
        .subcommand(secret_cmd())
        .subcommand(cert_cmd())
        .subcommand(key_cmd())
        .subcommand(login_cmd())
        .subcommand(note_cmd())
        .subcommand(typed_cmd("ssh", "Manage SSH key secrets (ssh template)"))
        .subcommand(typed_cmd("device", "Manage device secrets (device template)"))
        .subcommand(typed_cmd("wifi", "Manage Wi-Fi secrets (wifi template)"))
        .subcommand(typed_cmd("database", "Manage database secrets (database template)"))
        .subcommand(typed_cmd("credit-card", "Manage credit-card secrets (credit_card template)"))
        .subcommand(typed_cmd("bank-account", "Manage bank-account secrets (bank_account template)"))
        .subcommand(
            typed_cmd("ssn", "Manage Social Security Number secrets (ssn template)")
                .visible_alias("social-security"),
        )
        .subcommand(typed_cmd("apikey", "Manage API-key secrets (api_key template)"))
        .subcommand(template_cmd())
        .subcommand(member_share_cmd())
        .subcommand(version_cmd())
        .subcommand(archive_cmd())
        .subcommand(
            Command::new("resolve")
                .about("Resolve a vg://(<vault>|~<mount>)/<key>[#<selector>] URI and write secret bytes to stdout")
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
}

fn db_arg() -> Arg {
    Arg::new("db")
        .long("db")
        .value_name("PATH")
        .value_parser(clap::value_parser!(PathBuf))
        .help("Local single-user SQLite vault path (falls back to --local-db)")
}

fn init_cmd() -> Command {
    Command::new("init")
        .about(
            "Initialize a .vgdb database with default vault and save active profile in config.json",
        )
        .arg(
            Arg::new("file")
                .value_name("FILE.vgdb")
                .value_parser(clap::value_parser!(PathBuf))
                .help("Target .vgdb path (defaults to XDG data dir default.vgdb)"),
        )
        .arg(
            Arg::new("alias")
                .long("alias")
                .value_name("SLUG")
                .help("Profile alias in config.json (defaults to 'default')"),
        )
        .arg(
            Arg::new("label")
                .long("label")
                .value_name("NAME")
                .default_value("primary")
                .help("Initial unlock slot label"),
        )
        .arg(
            Arg::new("yubikey-slot")
                .long("yubikey-slot")
                .value_name("1|2")
                .value_parser(clap::value_parser!(u8))
                .help("Enroll YubiKey HMAC-SHA1 challenge-response slot (1 or 2)"),
        )
        .arg(
            Arg::new("fido2")
                .long("fido2")
                .action(ArgAction::SetTrue)
                .help("Enroll FIDO2 hmac-secret PRF factor"),
        )
        .arg(
            Arg::new("keyring")
                .long("keyring")
                .action(ArgAction::SetTrue)
                .help(
                    "Cache unlock password in OS keyring (refused if slot uses OsKeyring factor)",
                ),
        )
        .arg(
            Arg::new("plain-sqlite")
                .long("plain-sqlite")
                .action(ArgAction::SetTrue)
                .help("Initialize legacy plaintext SQLite database instead of VGDB1 (required for --litestream)"),
        )
        .arg(
            Arg::new("suite")
                .long("suite")
                .value_name("1|2|3")
                .value_parser(clap::value_parser!(u8))
                .help("VGDB1 cipher suite (1=XChaCha20-Poly1305, 2=AES-256-CTR+HMAC-SHA256, 3=AES-256-GCM)"),
        )
}

fn use_cmd() -> Command {
    Command::new("use")
        .about("Switch active database profile (and optional vault) in config.json")
        .arg(
            Arg::new("target")
                .required(true)
                .value_name("ALIAS_OR_VGDB")
                .help("Configured DB alias or path to .vgdb file"),
        )
        .arg(
            Arg::new("target-vault")
                .value_name("VAULT")
                .help("Optional active vault slug"),
        )
}

fn db_cmd() -> Command {
    Command::new("db")
        .alias("d")
        .about("Manage multi-.vgdb profiles, backups, and merges")
        .subcommand_required(true)
        .subcommand(
            Command::new("ls")
                .alias("list")
                .about("List configured .vgdb profiles"),
        )
        .subcommand(
            Command::new("add")
                .about("Register a .vgdb profile alias in config.json")
                .arg(Arg::new("alias").required(true).value_name("ALIAS"))
                .arg(
                    Arg::new("path")
                        .required(true)
                        .value_name("PATH.vgdb")
                        .value_parser(clap::value_parser!(PathBuf)),
                )
                .arg(
                    Arg::new("default-vault")
                        .long("default-vault")
                        .value_name("SLUG"),
                ),
        )
        .subcommand(
            Command::new("use")
                .about("Set active .vgdb profile in config.json")
                .arg(Arg::new("alias").required(true).value_name("ALIAS"))
                .arg(Arg::new("target-vault").value_name("VAULT")),
        )
        .subcommand(
            Command::new("rm")
                .alias("remove")
                .about("Remove a .vgdb alias from config.json (does not delete file)")
                .arg(Arg::new("alias").required(true).value_name("ALIAS")),
        )
        .subcommand(
            Command::new("backup")
                .about("Create a crash-safe SQLite backup via VACUUM INTO")
                .arg(db_arg())
                .arg(
                    Arg::new("out")
                        .required(true)
                        .value_name("OUT.vgdb")
                        .value_parser(clap::value_parser!(PathBuf)),
                ),
        )
        .subcommand(merge_args(
            Command::new("merge").about("Merge another .vgdb file into the active .vgdb vault"),
        ))
        .subcommand(
            Command::new("seal")
                .about("Upgrade a legacy plaintext SQLite .vgdb into an encrypted VGDB1 container atomically")
                .arg(
                    Arg::new("target")
                        .value_name("ALIAS_OR_VGDB")
                        .help("Configured DB alias or path to .vgdb file (defaults to active DB)"),
                )
                .arg(
                    Arg::new("suite")
                        .long("suite")
                        .value_name("1|2|3")
                        .value_parser(clap::value_parser!(u8))
                        .help("VGDB1 cipher suite (1=XChaCha20-Poly1305, 2=AES-256-CTR+HMAC-SHA256, 3=AES-256-GCM)"),
                ),
        )
}

fn ls_cmd() -> Command {
    Command::new("ls")
        .alias("list")
        .about("List entries in the active vault")
        .arg(
            Arg::new("query")
                .value_name("QUERY")
                .help("Optional path/title substring filter"),
        )
        .arg(
            Arg::new("group")
                .short('g')
                .long("group")
                .value_name("GROUP")
                .help("Filter by group path or UUID"),
        )
        .arg(
            Arg::new("tag")
                .short('t')
                .long("tag")
                .value_name("KEY=VAL")
                .help("Filter by KV tag (key=val or key)"),
        )
        .arg(
            Arg::new("kind")
                .long("kind")
                .value_name("KIND")
                .help("Filter by secret kind (secret, login, key, cert, note, passkey)"),
        )
        .arg(
            Arg::new("include-deleted")
                .long("include-deleted")
                .action(ArgAction::SetTrue)
                .help("Include trashed entries"),
        )
}

fn show_cmd() -> Command {
    Command::new("show")
        .about("Show complete redacted metadata for an entry (zero secret bytes)")
        .arg(Arg::new("secret").required(true).value_name("PATH_OR_ID"))
        .arg(
            Arg::new("kind")
                .long("kind")
                .value_name("KIND")
                .help("Disambiguate secret kind when path is shared across kinds"),
        )
}

fn get_cmd() -> Command {
    Command::new("get")
        .alias("g")
        .about("Retrieve a secret value to stdout or clipboard")
        .arg(Arg::new("secret").required(true).value_name("PATH_OR_ID"))
        .arg(
            Arg::new("field")
                .short('F')
                .long("field")
                .value_name("NAME")
                .help("Extract specific field (e.g. password, username, custom field)"),
        )
        .arg(
            Arg::new("clip")
                .short('c')
                .long("clip")
                .action(ArgAction::SetTrue)
                .help("Copy secret to timed clipboard instead of printing to stdout"),
        )
        .arg(
            Arg::new("ttl")
                .long("ttl")
                .value_name("SECS")
                .value_parser(clap::value_parser!(u64))
                .help("Clipboard auto-clear TTL in seconds (5..=300)"),
        )
        .arg(
            Arg::new("version")
                .long("version")
                .value_name("VER")
                .help("Specific version number, 'latest', or UUID"),
        )
        .arg(
            Arg::new("kind")
                .long("kind")
                .value_name("KIND")
                .help("Disambiguate secret kind"),
        )
}

fn set_cmd() -> Command {
    Command::new("set")
        .alias("s")
        .about("Create or update an entry succinctly")
        .arg(Arg::new("path").value_name("PATH"))
        .arg(
            Arg::new("stdin")
                .long("stdin")
                .action(ArgAction::SetTrue)
                .help("Read secret bytes from stdin"),
        )
        .arg(
            Arg::new("file")
                .short('f')
                .long("file")
                .value_name("PATH")
                .value_parser(clap::value_parser!(PathBuf))
                .help("Read secret bytes from a regular non-symlink file"),
        )
        .arg(
            Arg::new("env")
                .long("env")
                .value_name("VAR")
                .help("Read secret bytes from environment variable VAR"),
        )
        .arg(
            Arg::new("gen")
                .long("gen")
                .action(ArgAction::SetTrue)
                .help("Generate a CSPRNG password and store it"),
        )
        .arg(
            Arg::new("field")
                .short('F')
                .long("field")
                .value_name("KEY=ENV")
                .action(ArgAction::Append)
                .help("Set KV field from named environment variable (KEY=ENV; repeatable)"),
        )
        .arg(
            Arg::new("tag")
                .short('t')
                .long("tag")
                .value_name("KEY=VAL")
                .action(ArgAction::Append)
                .help("Attach KV tag (repeatable)"),
        )
        .arg(
            Arg::new("group")
                .short('g')
                .long("group")
                .value_name("GROUP")
                .help("Assign entry to group path or UUID"),
        )
        .arg(
            Arg::new("icon")
                .long("icon")
                .value_name("SLUG_OR_ID")
                .help("Set built-in or custom icon"),
        )
        .arg(
            Arg::new("title")
                .long("title")
                .value_name("TITLE")
                .help("Entry display title (derives canonical path when PATH is omitted)"),
        )
        .arg(
            Arg::new("kind")
                .long("kind")
                .value_name("KIND")
                .help("Entry kind (secret, note, login; defaults to secret)"),
        )
        .arg(
            Arg::new("username")
                .long("username")
                .value_name("USER")
                .help("Username when --kind login (required non-empty)"),
        )
        .arg(
            Arg::new("url")
                .long("url")
                .value_name("URL")
                .action(ArgAction::Append)
                .help("Associated URL for secret or login (repeatable)"),
        )
        .arg(
            Arg::new("note")
                .long("note")
                .visible_alias("notes")
                .value_name("TEXT")
                .help("Read encrypted notes from named environment variable"),
        )
        .arg(
            Arg::new("totp-uri")
                .long("totp-uri")
                .value_name("VAR")
                .help("Env var holding otpauth:// TOTP/HOTP URI when --kind login"),
        )
}

fn mv_cmd() -> Command {
    Command::new("mv")
        .about("Move or rename an entry in local mode, deriving its canonical path")
        .arg(Arg::new("secret").required(true).value_name("PATH_OR_ID"))
        .arg(
            Arg::new("group")
                .short('g')
                .long("group")
                .value_name("GROUP")
                .help("Target group path, UUID, or 'root'"),
        )
        .arg(
            Arg::new("title")
                .long("title")
                .value_name("TITLE")
                .help("New display title"),
        )
        .arg(
            Arg::new("kind")
                .long("kind")
                .value_name("KIND")
                .help("Disambiguate secret kind"),
        )
}

fn rm_cmd() -> Command {
    Command::new("rm")
        .alias("remove")
        .about("Trash or permanently purge an entry")
        .arg(Arg::new("secret").required(true).value_name("PATH_OR_ID"))
        .arg(
            Arg::new("yes")
                .short('y')
                .long("yes")
                .action(ArgAction::SetTrue)
                .help("Confirm deletion without interactive prompt"),
        )
        .arg(
            Arg::new("purge")
                .long("purge")
                .action(ArgAction::SetTrue)
                .help("Permanently purge ciphertext versions"),
        )
        .arg(
            Arg::new("kind")
                .long("kind")
                .value_name("KIND")
                .help("Disambiguate item kind"),
        )
        .arg(
            Arg::new("expected-row-version")
                .long("expected-row-version")
                .value_name("N")
                .value_parser(clap::value_parser!(u64)),
        )
}

fn gen_cmd() -> Command {
    Command::new("gen")
        .aliases(["gpw", "pwgen"])
        .about("Generate a CSPRNG password or Diceware passphrase with entropy estimate")
        .arg(
            Arg::new("length")
                .short('l')
                .long("length")
                .value_name("N")
                .default_value("24")
                .value_parser(clap::value_parser!(usize))
                .help("Password length (8..=256)"),
        )
        .arg(
            Arg::new("upper")
                .short('U')
                .long("upper")
                .action(ArgAction::SetTrue)
                .help("Include uppercase letters"),
        )
        .arg(
            Arg::new("lower")
                .short('L')
                .long("lower")
                .action(ArgAction::SetTrue)
                .help("Include lowercase letters"),
        )
        .arg(
            Arg::new("digits")
                .short('D')
                .long("digits")
                .action(ArgAction::SetTrue)
                .help("Include digits"),
        )
        .arg(
            Arg::new("symbols")
                .short('S')
                .long("symbols")
                .action(ArgAction::SetTrue)
                .help("Include symbols"),
        )
        .arg(
            Arg::new("no-ambiguous")
                .long("no-ambiguous")
                .action(ArgAction::SetTrue)
                .help("Exclude ambiguous characters (0, O, 1, l, I, |)"),
        )
        .arg(
            Arg::new("words")
                .long("words")
                .value_name("N")
                .value_parser(clap::value_parser!(usize))
                .help("Generate a Diceware passphrase of N words (4..=16)"),
        )
        .arg(
            Arg::new("sep")
                .long("sep")
                .value_name("CH")
                .default_value("-")
                .help("Word separator character for Diceware passphrases"),
        )
        .arg(
            Arg::new("capitalize")
                .long("capitalize")
                .action(ArgAction::SetTrue)
                .help("Capitalize words in Diceware passphrases"),
        )
        .arg(
            Arg::new("include-number")
                .long("include-number")
                .action(ArgAction::SetTrue)
                .help("Append a 4-digit number to one Diceware word"),
        )
        .arg(
            Arg::new("clip")
                .short('c')
                .long("clip")
                .action(ArgAction::SetTrue)
                .help("Copy generated secret to timed clipboard"),
        )
        .arg(
            Arg::new("ttl")
                .long("ttl")
                .value_name("SECS")
                .value_parser(clap::value_parser!(u64))
                .help("Clipboard auto-clear TTL in seconds (5..=300)"),
        )
}

fn otp_cmd() -> Command {
    Command::new("otp")
        .about("Compute a TOTP code (+ remaining seconds) or atomic HOTP code for a Login entry")
        .arg(Arg::new("secret").required(true).value_name("PATH_OR_ID"))
        .arg(
            Arg::new("clip")
                .short('c')
                .long("clip")
                .action(ArgAction::SetTrue)
                .help("Copy OTP code to timed clipboard"),
        )
        .arg(
            Arg::new("ttl")
                .long("ttl")
                .value_name("SECS")
                .value_parser(clap::value_parser!(u64))
                .help("Clipboard auto-clear TTL in seconds (5..=300)"),
        )
        .arg(
            Arg::new("hotp")
                .long("hotp")
                .action(ArgAction::SetTrue)
                .help("Compute HOTP code and atomically advance counter"),
        )
}

fn leak_cmd() -> Command {
    Command::new("leak")
        .aliases(["pwned", "breach"])
        .about("Check stored passwords against an offline HIBP hashlist (or opt-in --online)")
        .arg(
            Arg::new("secret")
                .value_name("PATH_OR_ID")
                .help("Entry to check (or pass --all)"),
        )
        .arg(
            Arg::new("all")
                .long("all")
                .action(ArgAction::SetTrue)
                .help("Check all Login and Secret passwords in the active vault"),
        )
        .arg(
            Arg::new("hashlist")
                .long("hashlist")
                .value_name("FILE")
                .value_parser(clap::value_parser!(PathBuf))
                .help("Sorted 40HEX:COUNT offline HIBP hashlist file"),
        )
        .arg(
            Arg::new("online")
                .long("online")
                .action(ArgAction::SetTrue)
                .help("Explicit opt-in online HIBP k-anonymity range check (Add-Padding: true)"),
        )
}

fn group_cmd() -> Command {
    Command::new("group")
        .aliases(["grp", "groups"])
        .about("Manage encrypted nested groups (folders)")
        .subcommand_required(true)
        .subcommand(
            Command::new("ls").alias("list").about("List groups").arg(
                Arg::new("include-deleted")
                    .long("include-deleted")
                    .action(ArgAction::SetTrue),
            ),
        )
        .subcommand(
            Command::new("add")
                .alias("create")
                .about("Create a group (supports nested a/b/c paths)")
                .arg(Arg::new("path").required(true).value_name("PATH"))
                .arg(Arg::new("parent").long("parent").value_name("GROUP"))
                .arg(Arg::new("icon").long("icon").value_name("SLUG"))
                .arg(
                    Arg::new("notes")
                        .long("notes")
                        .value_name("ENV")
                        .help("Read notes from environment variable"),
                ),
        )
        .subcommand(
            Command::new("mv")
                .about(
                    "Move a group to a new parent group (or 'root') and cascade descendant paths",
                )
                .arg(Arg::new("src").required(true).value_name("SRC"))
                .arg(
                    Arg::new("dst-parent")
                        .required(true)
                        .value_name("DST_PARENT"),
                )
                .arg(Arg::new("name").long("name").value_name("NEW_NAME")),
        )
        .subcommand(
            Command::new("rename")
                .about("Rename a group and cascade descendant item paths")
                .arg(Arg::new("src").required(true).value_name("GROUP"))
                .arg(Arg::new("name").required(true).value_name("NEW_NAME")),
        )
        .subcommand(
            Command::new("rm")
                .alias("remove")
                .about("Trash an empty group")
                .arg(Arg::new("path").required(true).value_name("PATH_OR_ID")),
        )
}

fn tag_cmd() -> Command {
    Command::new("tag")
        .alias("tags")
        .about("Manage key-value tags on entries")
        .subcommand_required(true)
        .subcommand(
            Command::new("ls")
                .alias("list")
                .about("List tags for an entry or across the vault")
                .arg(Arg::new("entry").value_name("ENTRY")),
        )
        .subcommand(
            Command::new("set")
                .about("Set one or more k=v tags on an entry")
                .arg(Arg::new("entry").required(true).value_name("ENTRY"))
                .arg(
                    Arg::new("kv")
                        .required(true)
                        .num_args(1..)
                        .value_name("K=V"),
                ),
        )
        .subcommand(
            Command::new("rm")
                .alias("remove")
                .about("Remove a tag key from an entry")
                .arg(Arg::new("entry").required(true).value_name("ENTRY"))
                .arg(Arg::new("key").required(true).value_name("KEY")),
        )
}

fn field_cmd() -> Command {
    Command::new("field")
        .aliases(["f", "custom-field"])
        .about("Manage encrypted custom fields on any entry")
        .subcommand_required(true)
        .subcommand(
            Command::new("ls")
                .alias("list")
                .about("List custom field names (values redacted)")
                .arg(Arg::new("entry").required(true).value_name("ENTRY")),
        )
        .subcommand(
            Command::new("get")
                .about("Get a custom field value")
                .arg(Arg::new("entry").required(true).value_name("ENTRY"))
                .arg(Arg::new("name").required(true).value_name("NAME"))
                .arg(
                    Arg::new("clip")
                        .short('c')
                        .long("clip")
                        .action(ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("ttl")
                        .long("ttl")
                        .value_name("SECS")
                        .value_parser(clap::value_parser!(u64)),
                ),
        )
        .subcommand(
            Command::new("set")
                .about("Create or update a custom field on an entry")
                .arg(Arg::new("entry").required(true).value_name("ENTRY"))
                .arg(Arg::new("name").required(true).value_name("NAME"))
                .arg(Arg::new("env").long("env").value_name("VAR"))
                .arg(Arg::new("stdin").long("stdin").action(ArgAction::SetTrue))
                .arg(
                    Arg::new("file")
                        .long("file")
                        .value_name("PATH")
                        .value_parser(clap::value_parser!(PathBuf)),
                )
                .arg(
                    Arg::new("protected")
                        .long("protected")
                        .action(ArgAction::SetTrue)
                        .help("Mark field as Hidden (secret)"),
                ),
        )
        .subcommand(
            Command::new("rm")
                .alias("remove")
                .about("Remove a custom field from an entry")
                .arg(Arg::new("entry").required(true).value_name("ENTRY"))
                .arg(Arg::new("name").required(true).value_name("NAME")),
        )
}

fn files_cmd() -> Command {
    Command::new("files")
        .aliases(["att", "attachment", "attachments"])
        .about("Manage encrypted attachments (<= 16 MiB) on entries")
        .subcommand_required(true)
        .subcommand(
            Command::new("ls")
                .alias("list")
                .about("List attachments on an entry")
                .arg(Arg::new("entry").required(true).value_name("ENTRY")),
        )
        .subcommand(
            Command::new("add")
                .about("Encrypt and attach a file to an entry")
                .arg(Arg::new("entry").required(true).value_name("ENTRY"))
                .arg(
                    Arg::new("file")
                        .required(true)
                        .value_name("FILE")
                        .value_parser(clap::value_parser!(PathBuf)),
                )
                .arg(Arg::new("name").short('n').long("name").value_name("NAME"))
                .arg(Arg::new("mime").long("mime").value_name("MIME")),
        )
        .subcommand(
            Command::new("get")
                .about("Decrypt and save an attachment to disk")
                .arg(Arg::new("entry").required(true).value_name("ENTRY"))
                .arg(Arg::new("file-id").required(true).value_name("ID_OR_NAME"))
                .arg(
                    Arg::new("out")
                        .short('o')
                        .long("out")
                        .required(true)
                        .value_name("OUT_PATH")
                        .value_parser(clap::value_parser!(PathBuf)),
                ),
        )
        .subcommand(
            Command::new("rm")
                .alias("remove")
                .about("Delete an attachment from an entry")
                .arg(Arg::new("entry").required(true).value_name("ENTRY"))
                .arg(Arg::new("file-id").required(true).value_name("ID_OR_NAME")),
        )
}

fn icon_cmd() -> Command {
    Command::new("icon")
        .alias("icons")
        .about("Manage built-in and custom normalized PNG icons")
        .subcommand_required(true)
        .subcommand(
            Command::new("ls")
                .alias("list")
                .about("List custom and built-in icons"),
        )
        .subcommand(
            Command::new("add")
                .about("Validate, normalize, and store a custom PNG/JPEG icon")
                .arg(Arg::new("slug").required(true).value_name("SLUG"))
                .arg(
                    Arg::new("file")
                        .required(true)
                        .value_name("PNG_OR_JPG")
                        .value_parser(clap::value_parser!(PathBuf)),
                ),
        )
        .subcommand(
            Command::new("set")
                .about("Assign an icon to an entry or group")
                .arg(
                    Arg::new("target")
                        .required(true)
                        .value_name("ENTRY_OR_GROUP"),
                )
                .arg(Arg::new("icon-id").required(true).value_name("ICON_ID"))
                .arg(
                    Arg::new("group")
                        .long("group")
                        .action(ArgAction::SetTrue)
                        .help("Force interpreting target as a group"),
                ),
        )
        .subcommand(
            Command::new("rm")
                .alias("remove")
                .about("Delete an unused custom icon")
                .arg(Arg::new("icon-id").required(true).value_name("ICON_ID")),
        )
}

fn passkey_cmd() -> Command {
    Command::new("passkey")
        .aliases(["pk", "passkeys"])
        .about("Manage WebAuthn/FIDO2 passkey entries")
        .subcommand_required(true)
        .subcommand(
            Command::new("ls")
                .alias("list")
                .about("List passkeys (optionally filtered by blind RP index)")
                .arg(Arg::new("rp").long("rp").value_name("DOMAIN")),
        )
        .subcommand(
            Command::new("add")
                .about("Generate and store a new passkey credential")
                .arg(Arg::new("path").required(true).value_name("PATH"))
                .arg(
                    Arg::new("rp")
                        .long("rp")
                        .required(true)
                        .value_name("DOMAIN"),
                )
                .arg(
                    Arg::new("user")
                        .long("user")
                        .required(true)
                        .value_name("USERNAME"),
                )
                .arg(Arg::new("rp-name").long("rp-name").value_name("NAME"))
                .arg(
                    Arg::new("alg")
                        .long("alg")
                        .value_name("es256|ed25519")
                        .default_value("es256"),
                )
                .arg(Arg::new("title").long("title").value_name("TITLE"))
                .arg(
                    Arg::new("group")
                        .short('g')
                        .long("group")
                        .value_name("GROUP"),
                ),
        )
        .subcommand(
            Command::new("show")
                .about("Show passkey metadata (private key redacted)")
                .arg(Arg::new("path").required(true).value_name("PATH_OR_ID")),
        )
        .subcommand(
            Command::new("rm")
                .alias("remove")
                .about("Trash or purge a passkey entry")
                .arg(Arg::new("path").required(true).value_name("PATH_OR_ID"))
                .arg(Arg::new("purge").long("purge").action(ArgAction::SetTrue)),
        )
}

fn export_cmd() -> Command {
    Command::new("export")
        .alias("exp")
        .about("Export active vault to an age-encrypted VGA2 archive")
        .arg(
            Arg::new("out")
                .required(true)
                .value_name("OUT.age")
                .value_parser(clap::value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("recipient")
                .short('r')
                .long("recipient")
                .value_name("RECIPIENT")
                .action(ArgAction::Append)
                .help("age1... X25519 or ssh-... recipient (repeatable)"),
        )
        .arg(
            Arg::new("passphrase-env")
                .long("passphrase-env")
                .value_name("VAR")
                .help("Env var holding age scrypt passphrase"),
        )
        .arg(
            Arg::new("passphrase-stdin")
                .long("passphrase-stdin")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("armor")
                .long("armor")
                .action(ArgAction::SetTrue)
                .help("ASCII-armored age output"),
        )
}

fn import_cmd() -> Command {
    Command::new("import")
        .alias("imp")
        .about("Decrypt an age-encrypted VGA2 archive and merge into active vault")
        .arg(
            Arg::new("in")
                .required(true)
                .value_name("IN.age")
                .value_parser(clap::value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("identity")
                .short('i')
                .long("identity")
                .value_name("FILE")
                .value_parser(clap::value_parser!(PathBuf))
                .help("age X25519 identity file or OpenSSH private key"),
        )
        .arg(
            Arg::new("identity-env")
                .long("identity-env")
                .value_name("VAR")
                .help("Env var holding AGE-SECRET-KEY-1... or SSH PEM identity"),
        )
        .arg(
            Arg::new("passphrase-env")
                .long("passphrase-env")
                .value_name("VAR"),
        )
        .arg(
            Arg::new("passphrase-stdin")
                .long("passphrase-stdin")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("strategy")
                .long("strategy")
                .value_name("STRATEGY")
                .default_value("keep-both")
                .help("keep-both, prefer-newer, prefer-local, or prefer-incoming"),
        )
}

fn merge_args(cmd: Command) -> Command {
    cmd.arg(
        Arg::new("other")
            .required(true)
            .value_name("OTHER.vgdb")
            .value_parser(clap::value_parser!(PathBuf)),
    )
    .arg(
        Arg::new("other-password-env")
            .long("other-password-env")
            .value_name("VAR"),
    )
    .arg(
        Arg::new("other-keyfile")
            .long("other-keyfile")
            .value_name("PATH")
            .action(ArgAction::Append)
            .value_parser(clap::value_parser!(PathBuf)),
    )
    .arg(
        Arg::new("other-recovery-key-env")
            .long("other-recovery-key-env")
            .value_name("VAR")
            .action(ArgAction::Append),
    )
    .arg(
        Arg::new("strategy")
            .long("strategy")
            .value_name("STRATEGY")
            .default_value("keep-both")
            .help("keep-both, prefer-newer, prefer-local, or prefer-incoming"),
    )
}

fn merge_cmd() -> Command {
    merge_args(
        Command::new("merge").about("Non-destructively merge another .vgdb into the active vault"),
    )
}

fn policy_cmd() -> Command {
    Command::new("policy")
        .alias("pol")
        .about("Manage scoped agent policies and vgc_* bearer tokens")
        .subcommand_required(true)
        .subcommand(
            Command::new("ls")
                .alias("list")
                .about("List agent policies")
                .arg(
                    Arg::new("include-revoked")
                        .long("include-revoked")
                        .action(ArgAction::SetTrue),
                ),
        )
        .subcommand(
            Command::new("add")
                .about("Create or update an agent policy")
                .arg(Arg::new("name").required(true).value_name("NAME"))
                .arg(
                    Arg::new("effect")
                        .long("effect")
                        .value_name("allow|deny")
                        .default_value("allow"),
                )
                .arg(Arg::new("group").long("group").value_name("GROUP"))
                .arg(
                    Arg::new("include-subfolders")
                        .long("include-subfolders")
                        .action(ArgAction::SetTrue),
                )
                .arg(Arg::new("tag").long("tag").value_name("K=V"))
                .arg(Arg::new("entry").long("entry").value_name("PATH_OR_ID"))
                .arg(
                    Arg::new("field")
                        .long("field")
                        .value_name("FIELD")
                        .action(ArgAction::Append),
                )
                .arg(
                    Arg::new("cmd")
                        .long("cmd")
                        .value_name("ABS_PATH")
                        .action(ArgAction::Append),
                )
                .arg(
                    Arg::new("cap")
                        .long("cap")
                        .value_name("use|read-meta|reveal|write")
                        .action(ArgAction::Append),
                )
                .arg(
                    Arg::new("priority")
                        .long("priority")
                        .value_name("N")
                        .default_value("0")
                        .value_parser(clap::value_parser!(i32)),
                )
                .arg(
                    Arg::new("description")
                        .long("description")
                        .value_name("TEXT"),
                ),
        )
        .subcommand(
            Command::new("rm")
                .alias("revoke")
                .about("Revoke an agent policy")
                .arg(Arg::new("id").required(true).value_name("UUID"))
                .arg(
                    Arg::new("expected-row-version")
                        .long("expected-row-version")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64)),
                ),
        )
        .subcommand(policy_token_cmd())
}

fn policy_token_cmd() -> Command {
    Command::new("token")
        .about("Issue, list, or revoke vgc_* agent bearer tokens")
        .subcommand_required(true)
        .subcommand(
            Command::new("issue")
                .about("Issue a new vgc_* bearer token (printed once)")
                .arg(
                    Arg::new("policy")
                        .long("policy")
                        .required(true)
                        .action(ArgAction::Append)
                        .value_name("POLICY_ID"),
                )
                .arg(
                    Arg::new("label")
                        .long("label")
                        .value_name("LABEL")
                        .default_value("cli-token"),
                )
                .arg(
                    Arg::new("ttl")
                        .long("ttl")
                        .value_name("SECS")
                        .value_parser(clap::value_parser!(u64)),
                )
                .arg(
                    Arg::new("max-uses")
                        .long("max-uses")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64)),
                ),
        )
        .subcommand(
            Command::new("ls")
                .alias("list")
                .about("List agent token metadata (hashes redacted)")
                .arg(
                    Arg::new("include-revoked")
                        .long("include-revoked")
                        .action(ArgAction::SetTrue),
                ),
        )
        .subcommand(
            Command::new("revoke")
                .alias("rm")
                .about("Revoke an agent token")
                .arg(Arg::new("id").required(true).value_name("UUID"))
                .arg(
                    Arg::new("expected-row-version")
                        .long("expected-row-version")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64)),
                ),
        )
}

fn exec_cmd() -> Command {
    Command::new("exec")
        .aliases(["x", "run"])
        .about("Inject resolved vg:// secrets, literals, or .env files into a child process (or via daemon agent.sock)")
        .arg(
            Arg::new("bind")
                .short('B')
                .long("bind")
                .action(ArgAction::Append)
                .value_name("NAME=VAL_OR_VG_URI")
                .help("Environment variable mapping NAME=vg://vault/kind/path[#field] or NAME=literal"),
        )
        .arg(
            Arg::new("env")
                .short('e')
                .long("env")
                .action(ArgAction::Append)
                .value_name("NAME=VAL_OR_VG_URI")
                .help("Environment variable mapping NAME=vg://vault/kind/path[#field] or NAME=literal"),
        )
        .arg(
            Arg::new("env-file")
                .short('E')
                .long("env-file")
                .action(ArgAction::Append)
                .value_parser(clap::value_parser!(PathBuf))
                .value_name("PATH")
                .help("Load .env file (vg:// references or literals; repeatable)"),
        )
        .arg(
            Arg::new("token-env")
                .long("token-env")
                .value_name("VAR")
                .help("Env var holding vgc_* agent bearer token (routes via agent.sock AgentExec)"),
        )
        .arg(
            Arg::new("timeout")
                .long("timeout")
                .value_name("SECS")
                .default_value("60")
                .value_parser(clap::value_parser!(u64))
                .help("AgentExec timeout in seconds (1..=300)"),
        )
        .arg(
            Arg::new("explicit-terminator")
                .long("explicit-terminator")
                .action(ArgAction::SetTrue)
                .hide(true),
        )
        .arg(
            Arg::new("cmd")
                .required(true)
                .num_args(1..)
                .trailing_var_arg(true)
                .allow_hyphen_values(true)
                .value_name("CMD")
                .help("Optional leading KEY=VAL / .env files followed by command and arguments"),
        )
}

fn inject_cmd() -> Command {
    Command::new("inject")
        .about("Render a script or config template by injecting {{ vg://... }} secret references")
        .arg(
            Arg::new("in")
                .short('i')
                .long("in")
                .value_parser(clap::value_parser!(PathBuf))
                .value_name("PATH")
                .help("Input template file path (reads stdin when omitted)"),
        )
        .arg(
            Arg::new("out")
                .short('o')
                .long("out")
                .value_parser(clap::value_parser!(PathBuf))
                .value_name("PATH")
                .help("Output file path written atomically with restricted permissions (writes stdout when omitted)"),
        )
        .arg(
            Arg::new("force")
                .short('f')
                .long("force")
                .action(ArgAction::SetTrue)
                .help("Overwrite --out if it already exists"),
        )
        .arg(
            Arg::new("file-mode")
                .long("file-mode")
                .default_value("0600")
                .value_name("OCTAL")
                .help("Unix permission bits for --out (default 0600, e.g. 0700 for executable scripts)"),
        )
}

fn shell_cmd() -> Command {
    Command::new("shell")
        .alias("sh")
        .about("Directory-scoped environment injection hooks, trust store, and 7-shell completions")
        .subcommand_required(true)
        .subcommand(
            Command::new("hook")
                .alias("activate")
                .about("Emit shell hook script for directory-scoped env injection")
                .arg(
                    Arg::new("shell")
                        .required(true)
                        .value_name("SHELL")
                        .help("Target shell: bash, sh, zsh, fish, nushell (nu), pwsh, powershell"),
                ),
        )
        .subcommand(
            Command::new("export")
                .alias("hook-env")
                .about("Emit non-interactive directory environment diff for the given shell")
                .arg(
                    Arg::new("shell")
                        .required(true)
                        .value_name("SHELL")
                        .help("Target shell: bash, sh, zsh, fish, nushell (nu), pwsh, powershell"),
                ),
        )
        .subcommand(
            Command::new("trust")
                .about("Verify and trust a .vaelguard.toml directory configuration")
                .arg(
                    Arg::new("path")
                        .value_name("PATH")
                        .value_parser(clap::value_parser!(PathBuf))
                        .help("Directory or .vaelguard.toml path (defaults to current directory)"),
                ),
        )
        .subcommand(
            Command::new("untrust")
                .about("Remove a directory (or --all) from shell_trust.json")
                .arg(
                    Arg::new("path")
                        .value_name("PATH")
                        .value_parser(clap::value_parser!(PathBuf))
                        .help("Directory or .vaelguard.toml path (defaults to current directory)"),
                )
                .arg(
                    Arg::new("all")
                        .long("all")
                        .action(ArgAction::SetTrue)
                        .help("Remove all trusted directories from shell_trust.json"),
                ),
        )
        .subcommand(
            Command::new("status")
                .about("Show discovered .vaelguard.toml trust state, daemon lock state, and exported var names")
                .arg(
                    Arg::new("path")
                        .value_name("PATH")
                        .value_parser(clap::value_parser!(PathBuf))
                        .help("Directory to inspect (defaults to current directory)"),
                ),
        )
        .subcommand(
            Command::new("completion")
                .alias("comp")
                .about("Emit shell completion script for vaelguard, vg, vguard, and vgd")
                .arg(
                    Arg::new("shell")
                        .required(true)
                        .value_name("SHELL")
                        .help("Target shell: bash, sh, zsh, fish, nushell (nu), pwsh, powershell"),
                ),
        )
}

fn daemon_cmd() -> Command {
    Command::new("daemon")
        .aliases(["dmn", "agent"])
        .about("Manage the local split-socket Vaelguard daemon (daemon.sock + agent.sock)")
        .subcommand_required(true)
        .subcommand(
            Command::new("start")
                .about("Start the split-socket local daemon in the foreground")
                .arg(
                    Arg::new("idle-secs")
                        .long("idle-secs")
                        .value_name("SECS")
                        .value_parser(clap::value_parser!(u64)),
                )
                .arg(
                    Arg::new("clip-ttl")
                        .long("clip-ttl")
                        .value_name("SECS")
                        .value_parser(clap::value_parser!(u64)),
                ),
        )
        .subcommand(Command::new("stop").about("Gracefully stop the running daemon"))
        .subcommand(
            Command::new("status").about("Show daemon unlocked databases and clipboard status"),
        )
        .subcommand(
            Command::new("clip-clear").about("Immediately clear the daemon timed clipboard"),
        )
}

fn unlock_cmd() -> Command {
    Command::new("unlock")
        .alias("u")
        .about("Unlock a .vgdb database into the running local daemon")
        .arg(
            Arg::new("target")
                .value_name("ALIAS_OR_DB")
                .help("Profile alias or .vgdb path (defaults to active DB)"),
        )
        .arg(
            Arg::new("idle-secs")
                .long("idle-secs")
                .value_name("SECS")
                .value_parser(clap::value_parser!(u64)),
        )
        .arg(
            Arg::new("keyring")
                .long("keyring")
                .action(ArgAction::SetTrue)
                .help("Use OS keyring provider for cached unlock password or OsKeyring factor"),
        )
        .arg(
            Arg::new("yubikey-slot")
                .long("yubikey-slot")
                .value_name("1|2")
                .value_parser(clap::value_parser!(u8)),
        )
        .arg(Arg::new("fido2").long("fido2").action(ArgAction::SetTrue))
}

fn lock_cmd() -> Command {
    Command::new("lock")
        .alias("l")
        .about("Lock one or all unlocked .vgdb databases in the running daemon")
        .arg(
            Arg::new("target")
                .value_name("ALIAS_OR_DB")
                .help("Profile alias or .vgdb path (defaults to active DB)"),
        )
        .arg(
            Arg::new("all")
                .long("all")
                .action(ArgAction::SetTrue)
                .help("Lock all unlocked databases in the daemon"),
        )
}

#[allow(clippy::too_many_lines)]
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
                .alias("litestream")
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
        .subcommand(
            Command::new("seal")
                .about("Upgrade a legacy plaintext SQLite .vgdb into an encrypted VGDB1 container atomically")
                .arg(db_arg())
                .arg(
                    Arg::new("suite")
                        .long("suite")
                        .value_name("1|2|3")
                        .value_parser(clap::value_parser!(u8))
                        .help("VGDB1 cipher suite (1=XChaCha20-Poly1305, 2=AES-256-CTR+HMAC-SHA256, 3=AES-256-GCM)"),
                ),
        )
        .subcommand(
            Command::new("factors")
                .about("List, add, or revoke composite unlock factors (slots)")
                .subcommand_required(false)
                .arg(db_arg())
                .arg(Arg::new("label").long("label").value_name("NAME"))
                .arg(
                    Arg::new("unlock-slot-id")
                        .long("unlock-slot-id")
                        .value_name("UUID"),
                )
                .arg(
                    Arg::new("expected-row-version")
                        .long("expected-row-version")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64)),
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
                .subcommand(
                    Command::new("ls")
                        .alias("list")
                        .about("List unlock factor slots"),
                )
                .subcommand(
                    Command::new("add")
                        .about("Add a new unlock factor slot")
                        .arg(Arg::new("label").long("label").required(true).value_name("NAME")),
                )
                .subcommand(Command::new("revoke").about("Revoke an unlock factor slot")),
        )
        .subcommand(
            Command::new("status")
                .about("Show local vault status (singleton vault metadata and counts)")
                .arg(db_arg()),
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
        .about("Manage remote vaelguard-server lifecycle and authentication")
        .subcommand_required(true)
        .subcommand(Command::new("health").about("Query GET /health"))
        .subcommand(
            Command::new("auth-mode").about("Discover authentication mode and login endpoints"),
        )
        .subcommand(Command::new("status").about("Query GET /api/v1/system/status"))
        .subcommand(
            Command::new("unlock")
                .about("Unlock the remote server KEK")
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
                        .help("Env var holding server unlock passphrase"),
                )
                .arg(
                    Arg::new("kek-id")
                        .long("kek-id")
                        .value_name("ID")
                        .help("Optional KEK identifier"),
                ),
        )
        .subcommand(Command::new("lock").about("Lock the remote server KEK"))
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
        .alias("v")
        .about("Manage vaults (works with local DB, daemon, or --server)")
        .subcommand_required(true)
        .subcommand(
            Command::new("list")
                .alias("ls")
                .about("List accessible vaults"),
        )
        .subcommand(
            Command::new("create")
                .alias("add")
                .about("Create a vault")
                .arg(Arg::new("slug").required(true).value_name("SLUG"))
                .arg(
                    Arg::new("name")
                        .long("name")
                        .value_name("NAME")
                        .help("Display name (defaults to slug)"),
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
            Command::new("use")
                .about("Set active vault slug in config.json")
                .arg(Arg::new("slug").required(true).value_name("SLUG")),
        )
        .subcommand(
            Command::new("get")
                .about("Get a vault by slug or UUID")
                .arg(
                    Arg::new("vault-id-or-slug")
                        .required(true)
                        .value_name("VAULT"),
                ),
        )
        .subcommand(
            Command::new("delete")
                .alias("rm")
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
            .help("Include trashed entries"),
    )
    .arg(
        Arg::new("query")
            .long("query")
            .value_name("TEXT")
            .help("Filter by path/title substring"),
    )
}

fn version_history_subcommands(cmd: Command) -> Command {
    cmd.subcommand(
        Command::new("versions")
            .about("List immutable version history")
            .arg(Arg::new("name-or-id").required(true).value_name("ITEM")),
    )
    .subcommand(
        Command::new("version-get")
            .about("Decrypt and inspect a specific historical version")
            .arg(Arg::new("name-or-id").required(true).value_name("ITEM"))
            .arg(Arg::new("version").required(true).value_name("VERSION")),
    )
    .subcommand(
        Command::new("version-restore")
            .about("Restore an older version by creating a new latest version (updating metadata indexes)")
            .arg(Arg::new("name-or-id").required(true).value_name("ITEM"))
            .arg(Arg::new("version").required(true).value_name("VERSION"))
            .arg(
                Arg::new("expected-row-version")
                    .long("expected-row-version")
                    .value_name("N")
                    .value_parser(clap::value_parser!(u64)),
            ),
    )
}

#[allow(clippy::too_many_lines)]
fn secret_cmd() -> Command {
    version_history_subcommands(
        Command::new("secret")
            .about("Manage secrets (--local-db or --server)")
            .subcommand_required(true)
            .subcommand(list_args(Command::new("list").about("List secrets")))
            .subcommand(
                Command::new("get")
                    .about("Get secret metadata (no payload)")
                    .arg(Arg::new("name-or-id").required(true).value_name("ITEM")),
            )
            .subcommand(
                Command::new("set")
                    .about("Create or update a secret (flat --key or tree --group + --title)")
                    .arg(Arg::new("path").value_name("PATH").help("Full secret key (flat addressing)"))
                    .arg(
                        Arg::new("key")
                            .long("key")
                            .value_name("KEY")
                            .help("Full canonical secret key (flat addressing; mutually exclusive with --group)",
                        ),
                    )
                    .arg(Arg::new("title").long("title").value_name("TITLE"))
                    .arg(
                        Arg::new("group")
                            .short('g')
                            .long("group")
                            .value_name("GROUP"),
                    )
                    .arg(
                        Arg::new("type")
                            .long("type")
                            .value_name("TEMPLATE")
                            .value_parser([
                                "login",
                                "api_key",
                                "ssh",
                                "device",
                                "wifi",
                                "database",
                                "credit_card",
                                "bank_account",
                                "ssn",
                                "social_security",
                            ])
                            .default_value("login")
                            .help("Secret template (secret_type)"),
                    )
                    .arg(Arg::new("username").long("username").value_name("USER"))
                    .arg(Arg::new("value-env").long("value-env").value_name("VAR"))
                    .arg(
                        Arg::new("value-stdin")
                            .long("value-stdin")
                            .action(ArgAction::SetTrue),
                    )
                    .arg(
                        Arg::new("file")
                            .long("file")
                            .value_name("PATH")
                            .value_parser(clap::value_parser!(PathBuf))
                            .help("Read primary value bytes from a regular non-symlink file"),
                    )
                    .arg(
                        Arg::new("kv")
                            .long("kv")
                            .value_name("KEY=ENV")
                            .action(ArgAction::Append),
                    )
                    .arg(
                        Arg::new("field")
                            .long("field")
                            .value_name("KEY=ENV")
                            .action(ArgAction::Append)
                            .help("Set a custom field from a named environment variable (repeatable)"),
                    )
                    .arg(
                        Arg::new("tag")
                            .long("tag")
                            .value_name("KEY=VALUE")
                            .action(ArgAction::Append)
                            .help("Attach a strict key=value tag (repeatable)"),
                    )
                    .arg(
                        Arg::new("url")
                            .long("url")
                            .value_name("URL")
                            .action(ArgAction::Append),
                    )
                    .arg(
                        Arg::new("note")
                            .long("note")
                            .visible_alias("notes")
                            .value_name("TEXT"),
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
            ),
    )
}

fn add_passphrase_args(cmd: Command) -> Command {
    cmd.arg(
        Arg::new("passphrase")
            .long("passphrase")
            .value_name("ENV")
            .help("Read passphrase from environment variable ENV (not a literal passphrase)"),
    )
    .arg(
        Arg::new("passphrase-env")
            .long("passphrase-env")
            .value_name("VAR"),
    )
    .arg(
        Arg::new("passphrase-stdin")
            .long("passphrase-stdin")
            .action(ArgAction::SetTrue),
    )
}

fn cert_import_cmd() -> Command {
    add_passphrase_args(
        Command::new("import")
            .about("Import a PEM, DER, OpenSSH certificate, or PKCS#12/PFX bundle")
            .arg(Arg::new("path").value_name("PATH"))
            .arg(
                Arg::new("file")
                    .long("file")
                    .visible_alias("import-file")
                    .required(true)
                    .value_name("FILE")
                    .value_parser(clap::value_parser!(PathBuf)),
            )
            .arg(Arg::new("subject").long("subject").value_name("SUBJECT"))
            .arg(Arg::new("issuer").long("issuer").value_name("ISSUER"))
            .arg(Arg::new("serial").long("serial").value_name("SERIAL"))
            .arg(
                Arg::new("not-before")
                    .long("not-before")
                    .value_name("RFC3339"),
            )
            .arg(
                Arg::new("not-after")
                    .long("not-after")
                    .value_name("RFC3339"),
            )
            .arg(
                Arg::new("encoding")
                    .long("encoding")
                    .value_name("ENC")
                    .help("pem, x509_pem, der, or openssh_cert"),
            )
            .arg(Arg::new("title").long("title").value_name("TITLE"))
            .arg(
                Arg::new("group")
                    .short('g')
                    .long("group")
                    .value_name("GROUP"),
            )
            .arg(
                Arg::new("passphrase-secret")
                    .long("passphrase-secret")
                    .value_name("SECRET"),
            ),
    )
}

fn cert_export_cmd() -> Command {
    add_passphrase_args(
        Command::new("export")
            .about("Export a certificate (PEM, DER, OpenSSH cert, or PKCS#12 .pfx)")
            .arg(Arg::new("name-or-id").required(true).value_name("ITEM"))
            .arg(
                Arg::new("export-file")
                    .long("export-file")
                    .visible_alias("out")
                    .required(true)
                    .value_name("FILE")
                    .value_parser(clap::value_parser!(PathBuf)),
            )
            .arg(
                Arg::new("format")
                    .long("format")
                    .value_name("FMT")
                    .help("pem, der, openssh-cert, or pfx (inferred from extension if omitted)"),
            ),
    )
}

fn cert_cmd() -> Command {
    version_history_subcommands(
        Command::new("cert")
            .about("Manage certificates (--local-db or --server)")
            .subcommand_required(true)
            .subcommand(list_args(Command::new("list").about("List certificates")))
            .subcommand(
                Command::new("get")
                    .about("Get certificate metadata")
                    .arg(Arg::new("name-or-id").required(true).value_name("ITEM")),
            )
            .subcommand(cert_import_cmd())
            .subcommand(cert_export_cmd())
            .subcommand(
                Command::new("reveal")
                    .about("Reveal certificate leaf/chain")
                    .arg(Arg::new("name-or-id").required(true).value_name("ITEM"))
                    .arg(Arg::new("version").long("version").value_name("VERSION")),
            )
            .subcommand(
                Command::new("link-key")
                    .about("Link a certificate to its private key")
                    .arg(Arg::new("cert-id").required(true).value_name("CERT"))
                    .arg(Arg::new("key-id").required(true).value_name("KEY")),
            ),
    )
}

fn key_generate_cmd() -> Command {
    add_passphrase_args(
        Command::new("generate")
            .alias("gen")
            .about("Generate a new cryptographic, SSH, age, or symmetric key in local mode")
            .arg(Arg::new("title").long("title").value_name("TITLE"))
            .arg(Arg::new("path").value_name("PATH"))
            .arg(Arg::new("group").short('g').long("group").value_name("GROUP"))
            .arg(
                Arg::new("key-kind")
                    .long("key-kind")
                    .visible_alias("kind")
                    .required(true)
                    .value_name("KIND")
                    .help("rsa-2048, rsa-3072, rsa-4096, ec-p256, ec-p384, ec-p521, ed25519, x25519, symmetric-128, symmetric-192, or symmetric-256"),
            )
            .arg(
                Arg::new("usage")
                    .long("usage")
                    .value_name("USAGE")
                    .help("ssh_auth, tls_private, signing, generic, age, or pgp"),
            )
            .arg(Arg::new("comment").long("comment").value_name("COMMENT")),
    )
}

fn key_import_cmd() -> Command {
    add_passphrase_args(
        Command::new("import")
            .about("Import or generate a cryptographic, SSH, or age key")
            .arg(Arg::new("path").value_name("PATH"))
            .arg(
                Arg::new("file")
                    .long("file")
                    .visible_alias("import-file")
                    .required_unless_present("generate")
                    .value_name("FILE")
                    .value_parser(clap::value_parser!(PathBuf)),
            )
            .arg(
                Arg::new("generate")
                    .long("generate")
                    .action(ArgAction::SetTrue)
                    .help("Generate a new keypair/symmetric key instead of reading --file"),
            )
            .arg(
                Arg::new("key-kind")
                    .long("key-kind")
                    .visible_alias("kind")
                    .value_name("KIND")
                    .help("Unified KeyKind (required with --generate)"),
            )
            .arg(
                Arg::new("usage")
                    .long("usage")
                    .value_name("USAGE")
                    .help("ssh_auth, tls_private, signing, generic, age, or pgp"),
            )
            .arg(Arg::new("algorithm").long("algorithm").value_name("ALG"))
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
            .arg(
                Arg::new("group")
                    .short('g')
                    .long("group")
                    .value_name("GROUP"),
            )
            .arg(Arg::new("comment").long("comment").value_name("COMMENT"))
            .arg(
                Arg::new("passphrase-secret")
                    .long("passphrase-secret")
                    .value_name("SECRET"),
            ),
    )
}

fn key_export_cmd() -> Command {
    add_passphrase_args(
        Command::new("export")
            .about("Export a key (PKCS#8 PEM, OpenSSH PEM/pub, SPKI PEM, or age)")
            .arg(Arg::new("name-or-id").required(true).value_name("ITEM"))
            .arg(
                Arg::new("export-file")
                    .long("export-file")
                    .visible_alias("out")
                    .required(true)
                    .value_name("FILE")
                    .value_parser(clap::value_parser!(PathBuf)),
            )
            .arg(
                Arg::new("format")
                    .long("format")
                    .value_name("FMT")
                    .help("pkcs8-encrypted-pem, pkcs8-plain-pem, openssh-encrypted-pem, openssh-plain-pem, openssh-public, spki-public, age-identity, or age-recipient"),
            ),
    )
}

fn key_cmd() -> Command {
    version_history_subcommands(
        Command::new("key")
            .about("Manage keys (--local-db or --server)")
            .subcommand_required(true)
            .subcommand(list_args(Command::new("list").about("List keys")))
            .subcommand(
                Command::new("get")
                    .about("Get key metadata")
                    .arg(Arg::new("name-or-id").required(true).value_name("ITEM")),
            )
            .subcommand(key_generate_cmd())
            .subcommand(key_import_cmd())
            .subcommand(key_export_cmd())
            .subcommand(
                Command::new("reveal")
                    .about("Reveal key payload")
                    .arg(Arg::new("name-or-id").required(true).value_name("ITEM"))
                    .arg(Arg::new("version").long("version").value_name("VERSION")),
            )
            .subcommand(
                Command::new("revoke")
                    .about("Permanently revoke a key")
                    .arg(Arg::new("name-or-id").required(true).value_name("SECRET"))
                    .arg(
                        Arg::new("expected-row-version")
                            .long("expected-row-version")
                            .value_name("N")
                            .value_parser(clap::value_parser!(u64)),
                    ),
            ),
    )
}

fn login_cmd() -> Command {
    version_history_subcommands(
        Command::new("login")
            .about("Manage logins (--local-db or --server)")
            .subcommand_required(true)
            .subcommand(list_args(Command::new("list").about("List logins")))
            .subcommand(
                Command::new("get")
                    .about("Get login metadata")
                    .arg(Arg::new("name-or-id").required(true).value_name("SECRET")),
            )
            .subcommand(
                Command::new("set")
                    .about("Create or update a login")
                    .arg(Arg::new("path").value_name("PATH"))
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
                    .arg(
                        Arg::new("notes")
                            .long("notes")
                            .value_name("ENV")
                            .help("Read notes from environment variable"),
                    )
                    .arg(Arg::new("title").long("title").value_name("TITLE"))
                    .arg(
                        Arg::new("group")
                            .short('g')
                            .long("group")
                            .value_name("GROUP"),
                    ),
            )
            .subcommand(
                Command::new("reveal")
                    .about("Reveal login payload")
                    .arg(Arg::new("name-or-id").required(true).value_name("SECRET"))
                    .arg(Arg::new("version").long("version").value_name("VERSION"))
                    .arg(Arg::new("field").long("field").value_name("FIELD")),
            ),
    )
}

fn note_cmd() -> Command {
    Command::new("note")
        .about("Manage notes (--local-db or --server)")
        .subcommand_required(true)
        .subcommand(list_args(Command::new("list").about("List notes")))
        .subcommand(
            Command::new("get")
                .about("Get note metadata")
                .arg(Arg::new("name-or-id").required(true).value_name("SECRET")),
        )
        .subcommand(
            Command::new("set")
                .about("Create or update a note")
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
                .arg(Arg::new("version").long("version").value_name("VERSION"))
                .arg(Arg::new("field").long("field").value_name("FIELD")),
        )
}

fn typed_cmd(name: &'static str, about: &'static str) -> Command {
    version_history_subcommands(
        Command::new(name)
            .about(about)
            .subcommand_required(true)
            .subcommand(list_args(Command::new("list").about("List entries of this type")))
            .subcommand(
                Command::new("get")
                    .about("Get entry metadata")
                    .arg(Arg::new("name-or-id").required(true).value_name("ITEM")),
            )
            .subcommand(
                Command::new("set")
                    .about("Create or update an entry of this type")
                    .arg(Arg::new("path").value_name("PATH"))
                    .arg(Arg::new("title").long("title").value_name("TITLE"))
                    .arg(
                        Arg::new("group")
                            .short('g')
                            .long("group")
                            .value_name("GROUP"),
                    )
                    .arg(Arg::new("username").long("username").value_name("USER"))
                    .arg(
                        Arg::new("url")
                            .long("url")
                            .value_name("URL")
                            .action(ArgAction::Append),
                    )
                    .arg(Arg::new("value-env").long("value-env").value_name("VAR"))
                    .arg(
                        Arg::new("value-stdin")
                            .long("value-stdin")
                            .action(ArgAction::SetTrue),
                    )
                    .arg(
                        Arg::new("file")
                            .long("file")
                            .value_name("PATH")
                            .value_parser(clap::value_parser!(PathBuf)),
                    )
                    .arg(
                        Arg::new("field")
                            .long("field")
                            .value_name("KEY=ENV")
                            .action(ArgAction::Append)
                            .help("Set a custom template field from a named environment variable (repeatable)"),
                    )
                    .arg(
                        Arg::new("kv")
                            .long("kv")
                            .value_name("KEY=ENV")
                            .action(ArgAction::Append),
                    )
                    .arg(
                        Arg::new("tag")
                            .long("tag")
                            .value_name("KEY=VALUE")
                            .action(ArgAction::Append),
                    ),
            )
            .subcommand(
                Command::new("reveal")
                    .about("Reveal entry value to stdout")
                    .arg(Arg::new("name-or-id").required(true).value_name("ITEM"))
                    .arg(Arg::new("version").long("version").value_name("VERSION"))
                    .arg(Arg::new("field").long("field").value_name("FIELD")),
            ),
    )
}

fn template_cmd() -> Command {
    Command::new("template")
        .about("Manage secret templates (list, inspect, publish custom revisions, retire)")
        .subcommand_required(true)
        .subcommand(Command::new("ls").alias("list").about("List templates"))
        .subcommand(
            Command::new("get")
                .about("Show one template revision")
                .arg(Arg::new("secret-type").required(true).value_name("TYPE"))
                .arg(
                    Arg::new("revision")
                        .long("revision")
                        .value_name("N")
                        .value_parser(clap::value_parser!(i64)),
                ),
        )
        .subcommand(
            Command::new("create")
                .alias("publish")
                .about("Publish a template revision from a TemplateDto JSON file")
                .arg(
                    Arg::new("file")
                        .long("file")
                        .required(true)
                        .value_name("FILE.json")
                        .value_parser(clap::value_parser!(PathBuf)),
                ),
        )
        .subcommand(
            Command::new("retire")
                .about("Retire a published template revision")
                .arg(Arg::new("secret-type").required(true).value_name("TYPE"))
                .arg(
                    Arg::new("revision")
                        .long("revision")
                        .value_name("N")
                        .value_parser(clap::value_parser!(i64)),
                ),
        )
}

fn member_share_cmd() -> Command {
    Command::new("member-share")
        .about("Manage one-time member shares (remote server vaults)")
        .subcommand_required(true)
        .subcommand(Command::new("ls").alias("list").about("List member shares"))
        .subcommand(
            Command::new("create")
                .about("Create a member share (token printed once)")
                .arg(
                    Arg::new("recipient")
                        .long("recipient")
                        .required(true)
                        .value_name("PRINCIPAL_ID"),
                )
                .arg(Arg::new("vault").long("vault").value_name("SLUG_OR_ID"))
                .arg(
                    Arg::new("domain")
                        .long("domain")
                        .required(true)
                        .value_parser(["secret", "cert", "key"])
                        .value_name("DOMAIN"),
                )
                .arg(
                    Arg::new("item")
                        .long("item")
                        .required(true)
                        .value_name("ITEM_ID"),
                )
                .arg(
                    Arg::new("pinned-row-version")
                        .long("pinned-row-version")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64))
                        .help("Pinned row_version (defaults to the item's current row_version)"),
                )
                .arg(
                    Arg::new("projection")
                        .long("projection")
                        .value_name("TARGET")
                        .action(ArgAction::Append)
                        .help("Projection target (value, notes, or field key; repeatable)"),
                )
                .arg(
                    Arg::new("ttl")
                        .long("ttl")
                        .value_name("SECS")
                        .value_parser(clap::value_parser!(u64)),
                )
                .arg(
                    Arg::new("max-views")
                        .long("max-views")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64)),
                )
                .arg(
                    Arg::new("expires-at")
                        .long("expires-at")
                        .value_name("RFC3339"),
                ),
        )
        .subcommand(
            Command::new("revoke")
                .about("Revoke a member share")
                .arg(Arg::new("id").required(true).value_name("SHARE_ID")),
        )
        .subcommand(
            Command::new("redeem")
                .about("Redeem a member share token from a named environment variable")
                .arg(
                    Arg::new("token-env")
                        .long("token-env")
                        .required(true)
                        .value_name("VAR")
                        .help("Env var holding the share token (never a raw argument)"),
                ),
        )
}

fn version_cmd() -> Command {
    Command::new("version")
        .about("Inspect and restore secret version history")
        .subcommand_required(true)
        .subcommand(
            Command::new("ls")
                .alias("list")
                .about("List version history for a secret")
                .arg(Arg::new("secret").required(true).value_name("ITEM")),
        )
        .subcommand(
            Command::new("get")
                .about("Reveal a specific historical version")
                .arg(Arg::new("secret").required(true).value_name("ITEM"))
                .arg(Arg::new("version").required(true).value_name("ROW_VERSION")),
        )
        .subcommand(
            Command::new("restore")
                .about("Restore an older version as the latest")
                .arg(Arg::new("secret").required(true).value_name("ITEM"))
                .arg(Arg::new("version").required(true).value_name("ROW_VERSION"))
                .arg(
                    Arg::new("expected-row-version")
                        .long("expected-row-version")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64)),
                ),
        )
}

fn archive_cmd() -> Command {
    Command::new("archive")
        .about("Age-encrypted VGA2 vault archives (aliases of export/import)")
        .subcommand_required(true)
        .subcommand(export_cmd())
        .subcommand(import_cmd())
}

fn ssh_agent_cmd() -> Command {
    Command::new("ssh-agent")
        .about("Control the daemon's dedicated OpenSSH ssh-agent (ssh-agent.sock)")
        .subcommand_required(true)
        .subcommand(Command::new("status").about("Show ssh-agent status from the daemon"))
        .subcommand(
            Command::new("env")
                .about("Print export SSH_AUTH_SOCK='...' for the daemon ssh-agent socket"),
        )
        .subcommand(
            Command::new("list")
                .about("List identities offered by ssh-agent.sock (public keys only)"),
        )
        .subcommand(
            Command::new("attach-remote")
                .about("Attach a remote server vault to the ssh-agent (API key via global --api-key-env <VAR> or --api-key-stdin)")
                .arg(
                    Arg::new("vault")
                        .long("vault")
                        .required(true)
                        .value_name("VAULT_ID"),
                )
                .arg(
                    Arg::new("url")
                        .long("url")
                        .value_name("URL")
                        .help("Remote server base URL (defaults to --server / VAELGUARD_SERVER)"),
                )
                .arg(
                    Arg::new("api-key-stdin")
                        .long("api-key-stdin")
                        .action(ArgAction::SetTrue)
                        .help("Read the remote API key from stdin (single line)"),
                )
                .arg(
                    Arg::new("ttl")
                        .long("ttl")
                        .value_name("SECS")
                        .value_parser(clap::value_parser!(u64).range(1..=86400))
                        .default_value("900")
                        .help("Lease TTL in seconds"),
                ),
        )
        .subcommand(
            Command::new("detach-remote")
                .about("Detach a remote vault (or all remote sessions) from ssh-agent")
                .arg(Arg::new("vault").long("vault").value_name("VAULT_ID"))
                .arg(
                    Arg::new("all")
                        .long("all")
                        .action(ArgAction::SetTrue)
                        .help("Detach every remote ssh-agent session"),
                ),
        )
        .subcommand(
            Command::new("lease")
                .about("Set, refresh, or revoke (ttl 0) an ssh-agent lease on unlocked local databases")
                .arg(
                    Arg::new("db")
                        .long("db")
                        .value_name("PATH.vgdb")
                        .value_parser(clap::value_parser!(PathBuf))
                        .help("Target unlocked .vgdb (defaults to all unlocked)"),
                )
                .arg(
                    Arg::new("ttl")
                        .long("ttl")
                        .required(true)
                        .value_name("SECS")
                        .value_parser(clap::value_parser!(u64).range(0..=86400))
                        .help("Lease TTL in seconds; 0 revokes"),
                ),
        )
}

/// Parse CLI arguments from `args`, preserving an explicit `--` terminator before any
/// positional token of `exec` / `x` / `run` via `--explicit-terminator`.
#[must_use]
pub fn parse_cli_from<I, T>(args: I) -> ArgMatches
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    try_parse_cli_from(args).unwrap_or_else(|err| {
        if matches!(
            err.kind(),
            clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
        ) {
            err.exit();
        }
        // clap diagnostics can echo rejected argument values. They may be accidental secrets.
        eprintln!(
            "error: invalid command or arguments; run 'vaelguard --help' or '<command> --help'"
        );
        std::process::exit(2)
    })
}

/// Fallibly parse CLI arguments from `args` (injecting `--explicit-terminator` when `--`
/// precedes any positional token of `exec` / `x` / `run`).
///
/// # Errors
/// Returns [`clap::Error`] if `clap` argument parsing fails or help/version is requested.
pub fn try_parse_cli_from<I, T>(args: I) -> Result<ArgMatches, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cmd = build_cli();
    let raw_args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let preprocessed = preprocess_exec_argv(&cmd, raw_args);
    cmd.try_get_matches_from(preprocessed)
}

#[derive(Default)]
struct FlagSpecs<'a> {
    val_longs: Vec<&'a str>,
    val_shorts: Vec<char>,
    bool_longs: Vec<&'a str>,
    bool_shorts: Vec<char>,
}

fn collect_flag_specs<'a>(cmd: &'a Command, global_only: bool, out: &mut FlagSpecs<'a>) {
    for arg in cmd.get_arguments() {
        if arg.is_positional() || (global_only && !arg.is_global_set()) {
            continue;
        }
        let takes_val = matches!(arg.get_action(), ArgAction::Set | ArgAction::Append);
        if let Some(long) = arg.get_long() {
            if takes_val {
                out.val_longs.push(long);
            } else {
                out.bool_longs.push(long);
            }
        }
        if let Some(short) = arg.get_short() {
            if takes_val {
                out.val_shorts.push(short);
            } else {
                out.bool_shorts.push(short);
            }
        }
    }
}

fn preprocess_exec_argv(cmd: &Command, mut argv: Vec<OsString>) -> Vec<OsString> {
    let mut specs = FlagSpecs {
        bool_longs: vec!["help"],
        bool_shorts: vec!['h'],
        ..FlagSpecs::default()
    };
    collect_flag_specs(cmd, true, &mut specs);

    let mut exec_sub_idx = None;
    let mut i = 1usize;
    while i < argv.len() {
        let Some(tok) = argv[i].to_str() else {
            return argv;
        };
        if tok == "--" {
            return argv;
        }
        if tok.starts_with('-') && tok != "-" {
            if tok.contains('=') || is_attached_short(tok, &specs.val_shorts) {
                i += 1;
                continue;
            }
            if matches_flag(tok, &specs.val_longs, &specs.val_shorts) {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if matches!(tok, "exec" | "x" | "run") {
            exec_sub_idx = Some(i);
            break;
        }
        return argv;
    }

    let Some(sub_idx) = exec_sub_idx else {
        return argv;
    };

    if let Some(exec_cmd) = cmd.find_subcommand("exec") {
        collect_flag_specs(exec_cmd, false, &mut specs);
    }

    let mut j = sub_idx + 1;
    while j < argv.len() {
        let Some(tok) = argv[j].to_str() else {
            return argv;
        };
        if tok == "--" {
            argv.insert(j, OsString::from("--explicit-terminator"));
            return argv;
        }
        if tok.starts_with('-') && tok != "-" {
            if is_attached_short(tok, &specs.val_shorts) {
                let short_end = 1 + tok[1..].chars().next().map_or(0, char::len_utf8);
                let short_opt = OsString::from(&tok[..short_end]);
                let rest = &tok[short_end..];
                let val = OsString::from(rest.strip_prefix('=').unwrap_or(rest));
                argv[j] = short_opt;
                argv.insert(j + 1, val);
                j += 2;
                continue;
            }
            if let Some((flag_part, _)) = tok.split_once('=') {
                if matches_long(flag_part, &specs.val_longs)
                    || matches_long(flag_part, &specs.bool_longs)
                {
                    j += 1;
                    continue;
                }
                return argv;
            }
            if matches_flag(tok, &specs.val_longs, &specs.val_shorts) {
                j += 2;
                continue;
            }
            if matches_flag(tok, &specs.bool_longs, &specs.bool_shorts) {
                j += 1;
                continue;
            }
            return argv;
        }
        return argv;
    }

    argv
}

fn matches_long(tok: &str, longs: &[&str]) -> bool {
    tok.strip_prefix("--").is_some_and(|l| longs.contains(&l))
}

fn matches_flag(tok: &str, longs: &[&str], shorts: &[char]) -> bool {
    if let Some(l) = tok.strip_prefix("--") {
        return longs.contains(&l);
    }
    if let Some(rest) = tok.strip_prefix('-') {
        let mut chars = rest.chars();
        if let (Some(c), None) = (chars.next(), chars.next()) {
            return shorts.contains(&c);
        }
    }
    false
}

fn is_attached_short(tok: &str, shorts: &[char]) -> bool {
    let Some(rest) = tok.strip_prefix('-') else {
        return false;
    };
    if rest.starts_with('-') {
        return false;
    }
    let mut chars = rest.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    chars.next().is_some() && shorts.contains(&first)
}

#[cfg(test)]
mod tests {
    use super::{build_cli, try_parse_cli_from};

    #[test]
    fn cli_definition_is_valid() {
        build_cli().debug_assert();
    }

    #[test]
    fn parse_cli_from_preserves_explicit_terminator_before_positional() {
        let m = try_parse_cli_from([
            "vg",
            "x",
            "-e",
            "API=vg://default/secrets/app#key",
            "--",
            "app.env",
            "--arg",
        ])
        .expect("parse");
        let ("exec", sub) = m.subcommand().expect("exec") else {
            panic!("expected exec");
        };
        let cmd: Vec<&str> = sub
            .get_many::<String>("cmd")
            .expect("cmd")
            .map(String::as_str)
            .collect();
        assert!(sub.get_flag("explicit-terminator"));
        assert_eq!(cmd, vec!["app.env", "--arg"]);
        let env_vals: Vec<&str> = sub
            .get_many::<String>("env")
            .expect("env")
            .map(String::as_str)
            .collect();
        assert_eq!(env_vals, vec!["API=vg://default/secrets/app#key"]);
    }

    #[test]
    fn parse_cli_from_preserves_explicit_terminator_for_kv_command() {
        let m =
            try_parse_cli_from(["vaelguard", "--fips", "exec", "--", "FOO=bar"]).expect("parse");
        assert!(m.get_flag("fips"));
        let ("exec", sub) = m.subcommand().expect("exec") else {
            panic!("expected exec");
        };
        assert!(sub.get_flag("explicit-terminator"));
        let cmd: Vec<&str> = sub
            .get_many::<String>("cmd")
            .expect("cmd")
            .map(String::as_str)
            .collect();
        assert_eq!(cmd, vec!["FOO=bar"]);
    }

    #[test]
    fn parse_cli_from_leaves_implicit_positional_without_explicit_terminator() {
        let m = try_parse_cli_from([
            "vg",
            "--local-db",
            "/tmp/a.vgdb",
            "x",
            "../.env",
            "FOO=bar",
            "--",
            "mycmd",
            "--flag",
        ])
        .expect("parse");
        let ("exec", sub) = m.subcommand().expect("exec") else {
            panic!("expected exec");
        };
        assert!(!sub.get_flag("explicit-terminator"));
        let cmd: Vec<&str> = sub
            .get_many::<String>("cmd")
            .expect("cmd")
            .map(String::as_str)
            .collect();
        assert_eq!(cmd, vec!["../.env", "FOO=bar", "--", "mycmd", "--flag"]);
    }

    #[test]
    fn parse_cli_from_preserves_explicit_terminator_after_attached_short_eq_flag() {
        let m = try_parse_cli_from([
            "vg",
            "x",
            "-eFOO=vg://default/secrets/app#key",
            "-EBAR=baz",
            "--",
            "app.env",
            "--arg",
        ])
        .expect("parse");
        let ("exec", sub) = m.subcommand().expect("exec") else {
            panic!("expected exec");
        };
        let cmd: Vec<&str> = sub
            .get_many::<String>("cmd")
            .expect("cmd")
            .map(String::as_str)
            .collect();
        assert!(sub.get_flag("explicit-terminator"));
        assert_eq!(cmd, vec!["app.env", "--arg"]);
        let env_vals: Vec<&str> = sub
            .get_many::<String>("env")
            .expect("env")
            .map(String::as_str)
            .collect();
        assert_eq!(env_vals, vec!["FOO=vg://default/secrets/app#key"]);
    }
}
