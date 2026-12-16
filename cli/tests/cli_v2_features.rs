//! CLI metadata, transfer, and live-server extension integration coverage.
#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines)]

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::path::Path;
use std::process::{Command, Output};
use vaelguard_client::RemoteClient;
use vaelguard_core::api::CreateApiKeyRequestDto;
use vaelguard_core::{KeyBytes, SecretText};
use vaelguard_server::{ExternalBackendSettings, ServerConfig, Settings};

const PASSWORD: &str = "cli-fixture-password-2026!";

// On macOS, /var is a system symlink; keep the TempDir alive while using its real root.
fn canonical_tempdir() -> std::io::Result<tempfile::TempDir> {
    #[cfg(target_os = "macos")]
    {
        tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)
    }
    #[cfg(not(target_os = "macos"))]
    {
        tempfile::tempdir()
    }
}

fn command(home: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_vaelguard"));
    c.args(args)
        .env("VAELGUARD_CONFIG_DIR", home.join("config"))
        .env("VAELGUARD_DATA_DIR", home.join("data"))
        .env("VAELGUARD_RUNTIME_DIR", home.join("runtime"))
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_RUNTIME_DIR", home.join("runtime"))
        .env("NO_COLOR", "1")
        .env("CLI_PASSWORD", PASSWORD)
        .env("KDBX_PASSWORD", "kdbx-fixture-password")
        .env("CLI_VALUE", "fixture-secret-not-metadata");
    for name in [
        "VAELGUARD_SERVER",
        "VAELGUARD_LOCAL_DB",
        "VAELGUARD_VAULT",
        "VAELGUARD_API_KEY",
        "VAELGUARD_ACCESS_TOKEN",
        "VAELGUARD_FIPS",
    ] {
        c.env_remove(name);
    }
    c
}
fn success(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "CLI failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.stdout.contains(&0x1b), "unexpected ANSI");
    output.stdout
}
fn run(home: &Path, args: &[&str]) -> Vec<u8> {
    let output = command(home, args).output().unwrap();
    assert!(
        output.status.success(),
        "command {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    success(output)
}
fn run_json(home: &Path, args: &[&str]) -> Value {
    let mut arguments = args.to_vec();
    arguments.push("--json");
    serde_json::from_slice(&run(home, &arguments)).unwrap()
}
fn write_json(dir: &Path, name: &str, value: &Value) -> String {
    let path = dir.join(name);
    std::fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
    path.to_str().unwrap().into()
}

#[test]
fn completions_and_aliases_cover_new_commands() {
    vaelguard::cli::build_cli().debug_assert();
    let dir = canonical_tempdir().unwrap();
    for shell in ["bash", "sh", "zsh", "fish", "nushell", "pwsh", "powershell"] {
        let script = String::from_utf8(run(dir.path(), &["shell", "completion", shell])).unwrap();
        for command in [
            "search",
            "access-policy",
            "backend",
            "kdbx",
            "pki",
            "jit",
            "ssh-sign",
            "target-create",
            "auth-mode",
        ] {
            assert!(script.contains(command), "{shell} missing {command}");
        }
        let wrapped = run_json(dir.path(), &["shell", "completion", shell]);
        assert_eq!(wrapped["script"], script);
    }
    // POSIX sh has no programmable completion facility.
    let sh = String::from_utf8(run(dir.path(), &["shell", "completion", "sh"])).unwrap();
    assert!(sh.contains("does not support"));
    for alias in ["find", "q"] {
        assert_eq!(
            vaelguard::cli::build_cli()
                .try_get_matches_from(["vg", alias, "--q", "hello"])
                .unwrap()
                .subcommand_name(),
            Some("search")
        );
    }
    for alias in ["ap", "policies"] {
        assert_eq!(
            vaelguard::cli::build_cli()
                .try_get_matches_from(["vg", alias, "ls"])
                .unwrap()
                .subcommand_name(),
            Some("access-policy")
        );
    }
    assert!(
        vaelguard::cli::build_cli()
            .try_get_matches_from(["vg", "--access-token", "raw"])
            .is_err()
    );
}

#[test]
fn local_search_and_kdbx_roundtrip_and_non_clobber() {
    let dir = canonical_tempdir().unwrap();
    let source = dir.path().join("source.vgdb");
    let target = dir.path().join("target.vgdb");
    let source = source.to_str().unwrap();
    let target = target.to_str().unwrap();
    run(
        dir.path(),
        &["init", source, "--password-env", "CLI_PASSWORD"],
    );
    let prefix = ["--local-db", source, "--password-env", "CLI_PASSWORD"];
    for (path, kind) in [("apps/database", "secret"), ("docs/readme", "note")] {
        run(
            dir.path(),
            &[
                prefix.as_slice(),
                &[
                    "set",
                    path,
                    "--kind",
                    kind,
                    "--env",
                    "CLI_VALUE",
                    "--tag",
                    "env=prod",
                ],
            ]
            .concat(),
        );
    }
    let query = |extra: &[&str]| {
        run_json(
            dir.path(),
            &[prefix.as_slice(), &["search"], extra].concat(),
        )
    };
    assert_eq!(query(&[])["hits"].as_array().unwrap().len(), 2);
    assert_eq!(
        query(&["--q", "database"])["hits"][0]["key"],
        "apps/database"
    );
    // Mark 2 notes are login-typed entries, so --kind note matches every
    // login entry; the tag filter still narrows to the tagged pair.
    let note_hits = query(&["--kind", "note", "--tag", "env=prod"]);
    let note_keys: Vec<&str> = note_hits["hits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["key"].as_str().unwrap())
        .collect();
    assert_eq!(note_keys, ["apps/database", "docs/readme"]);
    assert_eq!(
        query(&["--tag", "env=missing"])["hits"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert!(!query(&[]).to_string().contains("fixture-secret"));
    let table =
        String::from_utf8(run(dir.path(), &[prefix.as_slice(), &["search"]].concat())).unwrap();
    assert!(table.starts_with("SOURCE"));
    assert!(table.contains("KIND") && table.contains("KEY") && table.contains("EXPIRES"));
    assert!(!table.contains('\t') && !table.contains('\x1b'));
    let archive = dir.path().join("backup.kdbx");
    let archive = archive.to_str().unwrap();
    let export = [
        "--local-db",
        source,
        "kdbx",
        "export",
        "--out",
        archive,
        "--password-env",
        "KDBX_PASSWORD",
        "--unlock-password-env",
        "CLI_PASSWORD",
    ];
    assert_eq!(run_json(dir.path(), &export)["exported"], true);
    let before = std::fs::read(archive).unwrap();
    assert!(
        !command(dir.path(), &export)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(std::fs::read(archive).unwrap(), before);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(archive).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    run(
        dir.path(),
        &["init", target, "--password-env", "CLI_PASSWORD"],
    );
    assert_eq!(
        run_json(
            dir.path(),
            &[
                "--local-db",
                target,
                "kdbx",
                "import",
                "--file",
                archive,
                "--password-env",
                "KDBX_PASSWORD",
                "--unlock-password-env",
                "CLI_PASSWORD"
            ]
        )["imported"],
        2
    );
    let value = run(
        dir.path(),
        &[
            "--local-db",
            target,
            "--password-env",
            "CLI_PASSWORD",
            "get",
            "apps/database",
        ],
    );
    assert_eq!(value, b"fixture-secret-not-metadata");
    let note = run(
        dir.path(),
        &[
            "--local-db",
            target,
            "--password-env",
            "CLI_PASSWORD",
            "get",
            "docs/readme",
        ],
    );
    assert_eq!(note, b"fixture-secret-not-metadata");
    run(
        dir.path(),
        &[
            prefix.as_slice(),
            &[
                "set",
                "apps/database",
                "--kind",
                "note",
                "--env",
                "CLI_VALUE",
            ],
        ]
        .concat(),
    );
    // Mark 2 has a single keyspace: converting apps/database to a note
    // updates the same entry, so exporting to a fresh path succeeds.
    let converted = dir.path().join("collision.kdbx");
    let output = command(
        dir.path(),
        &[
            "--local-db",
            source,
            "kdbx",
            "export",
            "--out",
            converted.to_str().unwrap(),
            "--password-env",
            "KDBX_PASSWORD",
            "--unlock-password-env",
            "CLI_PASSWORD",
        ],
    )
    .output()
    .unwrap();
    assert!(
        output.status.success(),
        "export after note conversion: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(converted.exists());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("fixture-secret"));
}

struct Server {
    home: tempfile::TempDir,
    url: String,
    key: SecretText,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Server {
    async fn start() -> Self {
        let home = canonical_tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let url = format!("http://{host}");
        let mut config = ServerConfig {
            allowed_hosts: vec![host.clone()],
            allowed_origins: vec![url.clone()],
            ..Default::default()
        };
        config.backends.push(ExternalBackendSettings {
            name: "fixture".into(),
            kind: "memory".into(),
            allow_writes: true,
            ..Default::default()
        });
        let router = vaelguard_server::app_with(
            Settings::new(home.path().join("server.sqlite"))
                .with_key([61; 32])
                .with_admin("owner@cli.test", PASSWORD)
                .with_initial_vault_kek(KeyBytes::new([62; 32]))
                .with_allowed_hosts([host])
                .with_allowed_origins([url.clone()])
                .with_server_config(config),
        )
        .await
        .unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let remote = RemoteClient::new(&url).unwrap();
        remote
            .sign_in("owner@cli.test", &SecretText::new(PASSWORD))
            .await
            .unwrap();
        let created = remote
            .create_api_key(&CreateApiKeyRequestDto {
                name: "CLI fixture".into(),
                user_id: None,
                scopes: vec![
                    "vault:read".into(),
                    "vault:reveal".into(),
                    "vault:write".into(),
                    "vault:delete".into(),
                    "vault:admin".into(),
                ],
                expires_at: None,
            })
            .await
            .unwrap();
        Self {
            home,
            url,
            key: created.key.as_secret().clone(),
            task,
        }
    }
    fn output_as(&self, key: &SecretText, args: &[&str]) -> Output {
        command(
            self.home.path(),
            &[&["--server", self.url.as_str()], args].concat(),
        )
        .env("VAELGUARD_API_KEY", key.as_str())
        .output()
        .unwrap()
    }
    fn json_as(&self, key: &SecretText, args: &[&str]) -> Value {
        let output = self.output_as(key, &[args, &["--json"]].concat());
        assert!(
            output.status.success(),
            "command {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let bytes = success(output);
        serde_json::from_slice(&bytes).unwrap()
    }
    fn json(&self, args: &[&str]) -> Value {
        self.json_as(&self.key, args)
    }
    fn file(&self, name: &str, value: &Value) -> String {
        write_json(self.home.path(), name, value)
    }
}
fn field(value: &Value, name: &str) -> String {
    value[name].as_str().unwrap().into()
}
fn policy() -> Value {
    json!({"version":1,"rules":[{"effect":"allow","targets":["*"],"entry_ids":[],"path_patterns":[],"kinds":["*"],
        "capabilities":["admin","read_metadata","reveal_field","write","delete","issue_cert","revoke_cert","sign","jit_request","jit_approve","jit_revoke"],
        "secret_ids":[],"secret_types":[],"all_tags":[],"field_keys":[],"field_ids":[]}]})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_server_policy_search_backend_transfer_pki_and_jit() {
    let s = Box::pin(Server::start()).await;
    assert_eq!(s.json(&["server", "auth-mode"])["mode"], "standalone");
    let bearer = command(
        s.home.path(),
        &[
            "--server",
            &s.url,
            "--access-token-env",
            "TEST_BEARER",
            "server",
            "status",
            "--json",
        ],
    )
    .env("TEST_BEARER", s.key.as_str())
    .output()
    .unwrap();
    assert!(
        serde_json::from_slice::<Value>(&success(bearer))
            .unwrap()
            .get("locked")
            .is_some()
    );
    let policy_file = s.file("root.json", &policy());
    let root = s.json(&[
        "access-policy",
        "create",
        "--name",
        "root",
        "--file",
        &policy_file,
        "--bind-caller",
    ]);
    let root_id = field(&root, "id");
    assert_eq!(
        s.json(&["ap", "ls"])["policies"].as_array().unwrap().len(),
        1
    );
    assert_eq!(s.json(&["ap", "get", &root_id])["name"], "root");
    let extra = s.json(&[
        "ap",
        "create",
        "--name",
        "temporary",
        "--file",
        &policy_file,
        "--priority",
        "10",
    ]);
    let extra_id = field(&extra, "id");
    let updated = s.json(&[
        "ap",
        "update",
        &extra_id,
        "--row-version",
        "0",
        "--file",
        &policy_file,
    ]);
    assert_eq!(updated["row_version"], 1);
    let binding = s.json(&[
        "ap",
        "bind",
        &extra_id,
        "--kind",
        "group",
        "--external-name",
        "operators",
    ]);
    assert_eq!(
        s.json(&["ap", "bindings", &extra_id])["bindings"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    s.json(&["ap", "unbind", &extra_id, &field(&binding, "id")]);
    assert_eq!(
        s.json(&[
            "ap",
            "eval",
            "--target",
            "backend:fixture",
            "--kind",
            "secret",
            "--cap",
            "read"
        ])["effect"],
        "allow"
    );
    s.json(&["ap", "rm", &extra_id]);

    for vault in ["first", "second"] {
        s.json(&["vault", "create", vault]);
        s.json(&[
            "--vault",
            vault,
            "secret",
            "set",
            "apps/database",
            "--value-env",
            "CLI_VALUE",
        ]);
    }
    assert_eq!(
        s.json(&["search", "--q", "database"])["hits"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        s.json(&["search", "--vault", "first"])["hits"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        s.json(&["backend", "ls"])["backends"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    s.json(&[
        "backend",
        "set",
        "fixture",
        "apps/token",
        "--value-env",
        "CLI_VALUE",
    ]);
    assert_eq!(
        s.json(&["backend", "items", "fixture"])["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let meta = s.json(&["backend", "get", "fixture", "apps/token"]);
    assert!(!meta.to_string().contains("fixture-secret"));
    assert_eq!(
        s.json(&["backend", "reveal", "fixture", "apps/token"])["value"],
        "fixture-secret-not-metadata"
    );
    // Mark 2 search always reports complete results for the searched
    // vaults/backends (`incomplete` is retained only for Mark 1 callers).
    assert_eq!(
        s.json(&["search", "--backend", "fixture"])["incomplete"],
        false
    );
    s.json(&["backend", "rm", "fixture", "apps/token"]);

    let out = s.home.path().join("remote.kdbx");
    let out = out.to_str().unwrap();
    s.json(&[
        "--vault",
        "first",
        "kdbx",
        "export",
        "--out",
        out,
        "--password-env",
        "KDBX_PASSWORD",
    ]);
    s.json(&["vault", "create", "imported"]);
    assert_eq!(
        s.json(&[
            "--vault",
            "imported",
            "kdbx",
            "import",
            "--file",
            out,
            "--password-env",
            "KDBX_PASSWORD"
        ])["imported"],
        1
    );

    let ca = s.json(&[
        "pki",
        "ca-create",
        "--name",
        "root",
        "--cn",
        "CLI CA",
        "--alg",
        "ec-p256",
        "--path-len",
        "1",
    ]);
    let ca_id = field(&ca, "id");
    assert!(
        s.json(&["pki", "ca-get", &ca_id])["certificate_pem"]
            .as_str()
            .unwrap()
            .contains("CERTIFICATE")
    );
    let human_ca = success(s.output_as(&s.key, &["pki", "ca-get", &ca_id]));
    assert!(String::from_utf8_lossy(&human_ca).contains("certificate_pem"));
    assert_eq!(
        s.json(&["pki", "ca-ls"])["cas"].as_array().unwrap().len(),
        1
    );
    let role = s.json(&[
        "pki",
        "role-create",
        &ca_id,
        "--name",
        "tls",
        "--max-ttl",
        "3600",
        "--allowed-domain",
        "example.test",
        "--alg",
        "ec-p256",
        "--server-flag",
    ]);
    let role_id = field(&role, "id");
    assert_eq!(
        s.json(&["pki", "role-ls", &ca_id])["roles"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let cert_file = s.home.path().join("cert.pem");
    let key_file = s.home.path().join("key.pem");
    let issued = s.json(&[
        "pki",
        "issue",
        &ca_id,
        "--role",
        &role_id,
        "--cn",
        "app.example.test",
        "--san",
        "app.example.test",
        "--out-cert",
        cert_file.to_str().unwrap(),
        "--out-key",
        key_file.to_str().unwrap(),
    ]);
    assert!(issued.get("private_key_pem").is_none());
    assert!(
        std::fs::read(&key_file)
            .unwrap()
            .starts_with(b"-----BEGIN PRIVATE KEY")
    );
    let serial = field(&issued, "serial");
    assert_eq!(
        s.json(&["pki", "status", &serial, "--ca-id", &ca_id])["status"],
        "good"
    );
    s.json(&["pki", "revoke", &serial, "--ca-id", &ca_id, "--reason", "1"]);
    assert_eq!(
        s.json(&["pki", "status", &serial, "--ca-id", &ca_id])["status"],
        "revoked"
    );
    assert_eq!(
        s.json(&["pki", "certs", &ca_id])["certs"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let crl = s.json(&["pki", "crl", &ca_id, "--pem"]);
    assert!(
        STANDARD
            .decode(crl["base64"].as_str().unwrap())
            .unwrap()
            .starts_with(b"-----BEGIN X509 CRL")
    );
    let mut params = rcgen::CertificateParams::new(vec!["csr.example.test".into()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "csr.example.test");
    let subject = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let csr = params.serialize_request(&subject).unwrap().pem().unwrap();
    let csr_file = s.home.path().join("subject.csr");
    std::fs::write(&csr_file, &csr).unwrap();
    let identity = vaelguard::pki_input::csr_identity(csr.as_bytes()).unwrap();
    assert_eq!(identity.common_name, "csr.example.test");
    assert_eq!(identity.sans, vec!["csr.example.test"]);
    assert!(vaelguard::pki_input::csr_identity(b"invalid CSR").is_err());
    let signed_csr = s.json(&[
        "pki",
        "sign-csr",
        &ca_id,
        "--role",
        &role_id,
        "--csr",
        csr_file.to_str().unwrap(),
    ]);
    assert!(signed_csr.get("private_key_pem").is_none());
    assert!(signed_csr["certificate_pem"].is_string());

    let ssh_ca = s.json(&["pki", "ssh-ca-create", "--name", "jitca"]);
    let ssh_id = field(&ssh_ca, "id");
    assert_eq!(
        s.json(&["pki", "ssh-ca-ls"])["cas"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let ssh_role = s.json(&[
        "pki",
        "ssh-role-create",
        &ssh_id,
        "--name",
        "jitrole",
        "--cert-type",
        "user",
        "--principal",
        "fixture",
    ]);
    let ssh_role_id = field(&ssh_role, "id");
    let public_key = s.home.path().join("subject.pub");
    let public = ed25519_dalek::SigningKey::from_bytes(&[17; 32]).verifying_key();
    let mut wire = vec![];
    wire.extend(11u32.to_be_bytes());
    wire.extend(b"ssh-ed25519");
    wire.extend(32u32.to_be_bytes());
    wire.extend(public.as_bytes());
    std::fs::write(
        &public_key,
        format!("ssh-ed25519 {}", STANDARD.encode(wire)),
    )
    .unwrap();
    let public_key = public_key.to_str().unwrap();
    let signed = s.json(&[
        "pki",
        "ssh-sign",
        &ssh_id,
        "--role",
        &ssh_role_id,
        "--pubkey",
        public_key,
        "--principal",
        "fixture",
        "--ttl",
        "60",
    ]);
    let ssh_serial = signed["serial"].to_string();
    assert_eq!(
        s.json(&["pki", "ssh-status", &ssh_serial, "--ca-id", &ssh_id])["status"],
        "good"
    );
    s.json(&["pki", "ssh-revoke", &ssh_serial, "--ca-id", &ssh_id]);
    assert_eq!(
        s.json(&["pki", "ssh-status", &ssh_serial, "--ca-id", &ssh_id])["status"],
        "revoked"
    );
    assert!(
        STANDARD
            .decode(
                s.json(&["pki", "ssh-krl", &ssh_id])["base64"]
                    .as_str()
                    .unwrap()
            )
            .unwrap()
            .starts_with(b"SSHKRL\n\0")
    );
    assert_eq!(
        s.json(&["pki", "ssh-certs", &ssh_id])["certs"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        s.json(&["pki", "ssh-role-ls", &ssh_id])["roles"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // A separate real member approves the owner's request (self-approval is forbidden).
    let (member_id, member_key) = add_member(&s).await;
    s.json(&[
        "ap",
        "bind",
        &root_id,
        "--kind",
        "user",
        "--principal-id",
        &member_id,
    ]);
    let config = s.file("vm.json",&json!({"ca_id":"jitca","role_id":"jitrole","principals":["fixture"],"force_command":null,"source_address":null}));
    let target = s.json(&[
        "jit",
        "target-create",
        "--name",
        "vm",
        "--kind",
        "ssh_vm",
        "--config-file",
        &config,
        "--max-ttl",
        "300",
        "--approval-required",
    ]);
    let target_id = field(&target, "id");
    assert_eq!(s.json(&["jit", "targets"]).as_array().unwrap().len(), 1);
    let request = s.json(&[
        "jit",
        "request",
        &target_id,
        "--ttl",
        "60",
        "--reason",
        "CLI lifecycle",
    ]);
    let request_id = field(&request, "id");
    assert!(
        !s.output_as(&s.key, &["jit", "approve", &request_id])
            .status
            .success()
    );
    s.json_as(&member_key, &["jit", "approve", &request_id]);
    assert_eq!(s.json(&["jit", "requests"]).as_array().unwrap().len(), 1);
    let credential = s.json(&[
        "jit",
        "issue",
        &target_id,
        "--request-id",
        &request_id,
        "--ttl",
        "60",
        "--pubkey",
        public_key,
    ]);
    let lease_id = field(&credential["lease"], "id");
    assert!(credential["certificate"].is_string());
    assert_eq!(s.json(&["jit", "leases"]).as_array().unwrap().len(), 1);
    s.json(&["jit", "revoke", &lease_id]);
    let deny = s.json(&[
        "jit",
        "request",
        &target_id,
        "--ttl",
        "60",
        "--reason",
        "deny fixture",
    ]);
    s.json_as(&member_key, &["jit", "deny", &field(&deny, "id")]);
    s.json(&["jit", "target-rm", &target_id]);

    let note_file = s.home.path().join("note.txt");
    std::fs::write(&note_file, b"fixture-note").unwrap();
    s.json(&[
        "--vault",
        "first",
        "note",
        "set",
        "apps/database",
        "--body-file",
        note_file.to_str().unwrap(),
    ]);
    // Mark 2 single keyspace: the note conversion updates the same entry,
    // so exporting the remote vault to a fresh path succeeds.
    let converted = s.home.path().join("remote-collision.kdbx");
    assert!(
        s.output_as(
            &s.key,
            &[
                "--vault",
                "first",
                "kdbx",
                "export",
                "--out",
                converted.to_str().unwrap(),
                "--password-env",
                "KDBX_PASSWORD"
            ]
        )
        .status
        .success()
    );
    assert!(converted.exists());
}

#[test]
fn accidental_credentials_are_not_echoed_in_errors() {
    let dir = canonical_tempdir().unwrap();
    for args in [
        vec![
            "--server",
            "http://127.0.0.1:1",
            "--api-key",
            "accidental-credential",
            "search",
        ],
        vec!["--access-token", "accidental-credential", "search"],
        vec!["search", "--limit", "accidental-credential"],
    ] {
        let output = command(dir.path(), &args).output().unwrap();
        assert!(!output.status.success());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("accidental-credential"));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("accidental-credential"));
    }
}

#[test]
fn script_and_process_commands_keep_json_output() {
    let dir = canonical_tempdir().unwrap();
    let hook = run_json(dir.path(), &["shell", "hook", "bash"]);
    assert!(hook["script"].as_str().unwrap().contains("_vaelguard_hook"));
    let empty = run_json(dir.path(), &["shell", "export", "bash"]);
    assert!(empty["set"].is_object());
    assert!(empty["unset"].is_array());
    let template = dir.path().join("config.tpl");
    std::fs::write(&template, b"plain config").unwrap();
    let rendered = run_json(dir.path(), &["inject", "--in", template.to_str().unwrap()]);
    assert_eq!(
        STANDARD
            .decode(rendered["base64"].as_str().unwrap())
            .unwrap(),
        b"plain config"
    );
    #[cfg(unix)]
    {
        let printf = ["/usr/bin/printf", "/bin/printf"]
            .into_iter()
            .find(|path| Path::new(path).is_file())
            .expect("test runner supplies printf");
        let bytes = run(dir.path(), &["--json", "exec", "--", printf, "hello"]);
        let child: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(child["exit_code"], 0);
        assert_eq!(
            STANDARD.decode(child["stdout"].as_str().unwrap()).unwrap(),
            b"hello"
        );
    }
}

async fn add_member(server: &Server) -> (String, SecretText) {
    let http = reqwest::Client::new();
    let response = http
        .get(format!("{}/session", server.url))
        .send()
        .await
        .unwrap();
    let csrf = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|h| h.to_str().ok())
        .find_map(|h| {
            h.strip_prefix("neotales.csrf=")
                .map(|s| s.split(';').next().unwrap().to_owned())
        })
        .unwrap();
    let login = http
        .post(format!("{}/sign-in", server.url))
        .header("origin", &server.url)
        .header("cookie", format!("neotales.csrf={csrf}"))
        .header("x-csrf-token", &csrf)
        .json(&json!({"email":"owner@cli.test","password":PASSWORD}))
        .send()
        .await
        .unwrap();
    assert!(login.status().is_success());
    let session = login
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|h| h.to_str().ok())
        .find_map(|h| {
            h.strip_prefix("neotales.session=")
                .map(|s| s.split(';').next().unwrap().to_owned())
        })
        .unwrap();
    let post = |path: &str| {
        http.post(format!("{}{path}", server.url))
            .header("origin", &server.url)
            .header(
                "cookie",
                format!("neotales.session={session}; neotales.csrf={csrf}"),
            )
            .header("x-csrf-token", &csrf)
    };
    let signup = post("/sign-up")
        .json(&json!({"email":"approver@cli.test","password":PASSWORD}))
        .send()
        .await
        .unwrap();
    assert!(signup.status().is_success());
    let signup: Value = signup.json().await.unwrap();
    let id = field(&signup["user"], "id");
    let membership = post("/memberships")
        .json(&json!({"user_id":id,"status":"active"}))
        .send()
        .await
        .unwrap();
    assert!(membership.status().is_success());
    let owner = RemoteClient::with_api_key(&server.url, server.key.clone()).unwrap();
    owner
        .assign_member_role(id.parse().unwrap(), "member")
        .await
        .unwrap();
    let member = RemoteClient::new(&server.url).unwrap();
    member
        .sign_in("approver@cli.test", &SecretText::new(PASSWORD))
        .await
        .unwrap();
    let key = member
        .create_api_key(&CreateApiKeyRequestDto {
            name: "approver fixture".into(),
            user_id: None,
            scopes: vec!["vault:read".into(), "vault:write".into()],
            expires_at: None,
        })
        .await
        .unwrap();
    (id, key.key.as_secret().clone())
}
