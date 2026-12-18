//! First-class metadata search, access, transfer, PKI, and ephemeral access commands.
#![forbid(unsafe_code)]

use clap::{Arg, ArgAction, Command};

fn flag(name: &'static str) -> Arg {
    Arg::new(name).long(name).value_name("VALUE")
}
fn switch(name: &'static str) -> Arg {
    flag(name).action(ArgAction::SetTrue)
}
fn pos(name: &'static str) -> Arg {
    Arg::new(name).required(true)
}
fn file(name: &'static str) -> Arg {
    flag(name).value_parser(clap::value_parser!(std::path::PathBuf))
}
fn number(name: &'static str) -> Arg {
    flag(name).value_parser(clap::value_parser!(u64))
}
fn repeated(name: &'static str) -> Arg {
    flag(name).action(ArgAction::Append)
}
fn group(name: &'static str, about: &'static str) -> Command {
    Command::new(name).about(about).subcommand_required(true)
}
fn cmd(name: &'static str, about: &'static str) -> Command {
    Command::new(name).about(about)
}
fn id(name: &'static str, about: &'static str) -> Command {
    cmd(name, about).arg(pos("id"))
}
fn ca(name: &'static str, about: &'static str) -> Command {
    cmd(name, about).arg(pos("ca-id"))
}
fn algorithm() -> Arg {
    flag("alg")
        .value_parser(["ed25519", "ec-p256"])
        .default_value("ed25519")
}

pub(crate) fn commands() -> Vec<Command> {
    vec![
        search(),
        policies(),
        backend(),
        kdbx(),
        pki(),
        jit(),
        wrap(),
        unwrap(),
    ]
}

fn search() -> Command {
    cmd("search", "Search accessible metadata without revealing secret values")
        .visible_aliases(["find", "q"])
        .arg(flag("q").help("Case-insensitive metadata text (maximum 256 bytes)"))
        .arg(flag("kind").value_parser(["secret", "cert", "certificate", "key", "login", "note", "passkey", "pki", "jit", "*"]))
        .arg(flag("backend")).arg(flag("group").visible_alias("folder")).arg(flag("tag"))
        .arg(flag("status").value_parser(["live", "disabled", "trashed", "expired", "revoked"]))
        .arg(number("expiring").value_parser(clap::value_parser!(u64).range(1..=365)))
        .arg(flag("sort").value_parser(["path", "updated", "expiry", "kind"]).default_value("path"))
        .arg(number("limit").value_parser(clap::value_parser!(u64).range(1..=200)).default_value("50"))
        .after_help("Examples:\n  vk search --q database --tag env=prod\n  vk search --kind cert --expiring 30 --sort expiry\n  vk --server https://vault.example search --backend shared\n  vk search --group infra/db")
}

fn policies() -> Command {
    group("access-policy", "Administer remote named access policies (not local agent policies)")
        .visible_aliases(["ap", "policies"])
        .subcommand(cmd("ls", "List policies").visible_alias("list"))
        .subcommand(id("get", "Show a policy"))
        .subcommand(cmd("create", "Create a policy from a policy document JSON file")
            .arg(flag("name").required(true)).arg(file("file").required(true))
            .arg(flag("priority").value_parser(clap::value_parser!(i64)).default_value("0"))
            .arg(switch("bind-caller")))
        .subcommand(id("update", "Update a policy; file contains a document or full update request")
            .arg(number("row-version").required(true)).arg(file("file").required(true)))
        .subcommand(id("rm", "Revoke a policy (server prevents administrator lockout)"))
        .subcommand(id("bindings", "List policy bindings"))
        .subcommand(id("bind", "Bind a policy to a principal")
            .arg(flag("kind").required(true).value_parser(["user", "group", "service_account", "agent_token"]))
            .arg(flag("principal-id")).arg(flag("external-name")))
        .subcommand(id("unbind", "Revoke a binding").arg(pos("binding-id")))
        .subcommand(cmd("eval", "Evaluate a request as the authenticated caller")
            .arg(flag("target").required(true)).arg(flag("kind").required(true))
            .arg(flag("cap").required(true)).arg(flag("entry-id")).arg(flag("path")))
        .after_help("Examples:\n  vk access-policy create --name administrators --file admin.json --bind-caller\n  vk ap eval --target slug:production --kind secret --cap read")
}

fn backend() -> Command {
    let mut root = group("backend", "Browse and manage mounted remote backends")
        .visible_aliases(["remote", "ext"])
        .subcommand(cmd("ls", "List configured backends").visible_alias("list"))
        .subcommand(
            cmd("items", "List permitted item metadata")
                .arg(pos("name"))
                .arg(flag("kind").value_parser(["secret", "cert", "key"]))
                .arg(flag("prefix"))
                .arg(number("limit").value_parser(clap::value_parser!(u64).range(1..=500))),
        );
    for (name, about) in [
        ("get", "Get metadata (no value)"),
        ("reveal", "Explicitly reveal a value to stdout"),
        ("set", "Write a value from an environment variable or stdin"),
        ("rm", "Delete a remote item"),
    ] {
        let mut c = cmd(name, about)
            .arg(pos("name"))
            .arg(pos("path"))
            .arg(flag("kind").value_parser(["secret", "cert", "key"]));
        if name == "set" {
            c = c
                .arg(
                    flag("value-env")
                        .conflicts_with("value-stdin")
                        .required_unless_present("value-stdin"),
                )
                .arg(switch("value-stdin"));
        }
        root = root.subcommand(c);
    }
    root.subcommand(cmd("kdbx-upload", "Upload a KDBX database to a writable kdbx_db mount")
        .arg(pos("name")).arg(file("file").required(true)))
        .after_help("Examples:\n  vk backend items shared --prefix apps\n  vk backend set shared apps/token --value-env APP_TOKEN\n  vk backend kdbx-upload keepass --file team.kdbx --password-env KDBX_PASSWORD")
}

fn kdbx() -> Command {
    group("kdbx", "Transfer KeePass KDBX files locally or through --server")
        .subcommand(cmd("import", "Import entries into the selected vault").arg(file("file").required(true)))
        .subcommand(cmd("export", "Export the selected vault to a new 0600 file").arg(file("out").required(true)))
        .after_help("Examples:\n  vk kdbx export --out backup.kdbx --password-env KDBX_PASSWORD --unlock-password-env VAULT_PASSWORD\n  vk kdbx import --file backup.kdbx --password-stdin --unlock-password-env VAULT_PASSWORD\n\n--password-* and --keyfile are KDBX credentials here. Use --unlock-password-* for the local database.\nRemote export supports passwords only; --keyfile is rejected.")
}

#[allow(clippy::too_many_lines)]
fn pki() -> Command {
    let mut root = group("pki", "Manage remote X.509 and SSH certificate authorities")
        .subcommand(cmd("ca-ls", "List X.509 authorities"))
        .subcommand(
            cmd("ca-create", "Create an X.509 authority")
                .arg(flag("name").required(true))
                .arg(
                    flag("level")
                        .value_parser(["root", "intermediate"])
                        .default_value("root"),
                )
                .arg(flag("parent-ca-id"))
                .arg(algorithm())
                .arg(flag("cn").required(true))
                .arg(number("path-len").value_parser(clap::value_parser!(u64).range(0..=255))),
        )
        .subcommand(id("ca-get", "Show authority and chain"))
        .subcommand(ca("role-ls", "List X.509 roles"))
        .subcommand(
            ca("role-create", "Create an X.509 role")
                .arg(flag("name").required(true))
                .arg(number("max-ttl").default_value("3600"))
                .arg(repeated("allowed-domain"))
                .arg(repeated("alg").value_parser(["ed25519", "ec-p256"]))
                .arg(switch("allow-any-name"))
                .arg(switch("server-flag"))
                .arg(switch("client-flag")),
        )
        .subcommand(
            ca(
                "issue",
                "Issue a certificate and return its new private key once",
            )
            .arg(flag("role").required(true))
            .arg(flag("cn").required(true))
            .arg(repeated("san"))
            .arg(number("ttl"))
            .arg(file("out-cert"))
            .arg(file("out-key")),
        )
        .subcommand(
            ca(
                "sign-csr",
                "Sign a PEM CSR; --cn/--san narrow the requested identity",
            )
            .arg(flag("role").required(true))
            .arg(file("csr").required(true))
            .arg(flag("cn").default_value(""))
            .arg(repeated("san"))
            .arg(number("ttl")),
        )
        .subcommand(ca("certs", "List issued X.509 certificates"))
        .subcommand(ca("crl", "Download a CRL (DER by default, base64 in JSON)").arg(switch("pem")))
        .subcommand(cmd("ssh-ca-ls", "List SSH authorities"))
        .subcommand(
            cmd("ssh-ca-create", "Create an SSH authority")
                .arg(flag("name").required(true))
                .arg(algorithm()),
        )
        .subcommand(ca("ssh-role-ls", "List SSH roles"))
        .subcommand(
            ca("ssh-role-create", "Create an SSH role")
                .arg(flag("name").required(true))
                .arg(
                    flag("cert-type")
                        .value_parser(["user", "host"])
                        .required(true),
                )
                .arg(repeated("principal").required(true))
                .arg(number("max-ttl").default_value("3600")),
        )
        .subcommand(
            ca("ssh-sign", "Sign an OpenSSH public key")
                .arg(flag("role").required(true))
                .arg(file("pubkey").required(true))
                .arg(repeated("principal"))
                .arg(number("ttl"))
                .arg(file("out")),
        )
        .subcommand(ca("ssh-certs", "List issued SSH certificates"))
        .subcommand(ca("ssh-krl", "Download an SSH KRL (base64 in JSON)"));
    for (name, about) in [
        ("status", "Get X.509 certificate status"),
        ("revoke", "Revoke an X.509 certificate"),
        ("ssh-status", "Get SSH certificate status"),
        ("ssh-revoke", "Revoke an SSH certificate"),
    ] {
        let mut c = cmd(name, about).arg(pos("serial")).arg(
            flag("ca-id")
                .required(true)
                .help("Issuer UUID; serial numbers are issuer-local"),
        );
        if name == "revoke" {
            c = c.arg(number("reason"));
        }
        root = root.subcommand(c);
    }
    root.after_help("Examples:\n  vk pki ca-create --name root --level root --cn 'Example CA'\n  vk pki issue CA_ID --role ROLE_ID --cn app.example.com --out-cert app.pem --out-key app.key\n  vk pki status SERIAL --ca-id CA_ID")
}

fn jit() -> Command {
    group("jit", "Request, approve, and revoke remote ephemeral access")
        .subcommand(cmd("targets", "List accessible targets"))
        .subcommand(cmd("target-create", "Create a target from non-secret provider config")
            .arg(flag("name").required(true)).arg(flag("kind").required(true))
            .arg(file("config-file").required(true))
            .arg(flag("credential-env").help("Name of a server-side credential variable, never its value"))
            .arg(number("max-ttl").required(true))
            .arg(flag("approval-required").action(ArgAction::Set).num_args(0..=1)
                .default_missing_value("true").default_value("true").value_parser(clap::value_parser!(bool))))
        .subcommand(id("target-rm", "Revoke a target"))
        .subcommand(cmd("request", "Request access to a target").arg(pos("target-id"))
            .arg(number("ttl").required(true)).arg(flag("reason").required(true)))
        .subcommand(cmd("requests", "List requests"))
        .subcommand(id("approve", "Approve another principal's request"))
        .subcommand(id("deny", "Deny a request"))
        .subcommand(cmd("issue", "Issue a credential once (explicit secret output)").arg(pos("target-id"))
            .arg(flag("request-id")).arg(number("ttl").default_value("3600")).arg(file("pubkey")))
        .subcommand(cmd("leases", "List leases (no credentials)"))
        .subcommand(id("revoke", "Revoke a lease"))
        .after_help("Examples:\n  vk jit targets\n  vk jit request TARGET_ID --ttl 900 --reason 'Database maintenance'\n  vk jit approve REQUEST_ID\n  vk jit issue TARGET_ID --request-id REQUEST_ID --ttl 900")
}

fn wrap() -> Command {
    Command::new("wrap")
        .about("Create a single-use wrapped response token (`vkw_...`)")
        .arg(number("ttl").value_parser(clap::value_parser!(u64).range(10..=86400)))
        .arg(file("file").help("Read the JSON payload from a regular file (stdin when omitted)"))
        .subcommand(
            cmd(
                "lookup",
                "Look up wrapped-response metadata without consuming it",
            )
            .arg(flag("token-env").required(true)),
        )
        .after_help("Examples:\n  vk wrap --ttl 300 --file response.json\n  printf '{\"ok\":true}' | vk wrap --json\n  vk wrap lookup --token-env WRAP_TOKEN\n\nTokens are accepted only from environment variables, never command arguments.")
}

fn unwrap() -> Command {
    cmd("unwrap", "Consume a single-use wrapped response token")
        .arg(flag("token-env").required(true))
        .after_help("Examples:\n  vk unwrap --token-env WRAP_TOKEN\n  vk unwrap --token-env WRAP_TOKEN --json")
}
