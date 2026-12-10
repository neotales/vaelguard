//! End-to-end integration tests invoking the compiled `vaelguard` CLI binary.

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines
)]

use std::io::Write as _;
use std::process::{Command, Output, Stdio};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::Value;
use tokio::net::TcpListener;
use vaelguard_server::{KEY_LEN, Settings, app_with};

fn build_probe(dir: &std::path::Path) -> std::path::PathBuf {
    let output = dir.join(if cfg!(windows) {
        "cli-probe.exe"
    } else {
        "cli-probe"
    });
    let status = Command::new(option_env!("RUSTC").unwrap_or("rustc"))
        .arg("--edition=2024")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/probe.rs"
        ))
        .arg("-o")
        .arg(&output)
        .status()
        .expect("compile CLI probe");
    assert!(status.success(), "CLI probe compilation failed");
    output
}

fn vg_bin() -> &'static str {
    env!("CARGO_BIN_EXE_vaelguard")
}

fn run_cli(args: &[&str], envs: &[(&str, &str)], stdin_bytes: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(vg_bin());
    cmd.args(args);
    cmd.env_remove("VAELGUARD_SERVER");
    cmd.env_remove("VAELGUARD_API_KEY");
    cmd.env_remove("VAELGUARD_LOCAL_DB");
    cmd.env_remove("VAELGUARD_VAULT");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    if let Some(input) = stdin_bytes {
        cmd.stdin(Stdio::piped());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn vaelguard");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(input)
            .expect("write stdin");
        child.wait_with_output().expect("wait vaelguard")
    } else {
        cmd.output().expect("run vaelguard")
    }
}

fn assert_ok(out: &Output, ctx: &str) {
    assert!(
        out.status.success(),
        "{ctx} failed (status={}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn minimal_x509_pem() -> String {
    let der = [
        0x30, 0x0b, 0x30, 0x02, 0x05, 0x00, 0x30, 0x02, 0x05, 0x00, 0x03, 0x01, 0x00,
    ];
    let b64 = B64.encode(der);
    format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n")
}

fn spawn_locked_server(
    dir: &std::path::Path,
) -> (String, tokio::runtime::Runtime, tokio::task::JoinHandle<()>) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let (base_url, handle) = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let base_url = format!("http://127.0.0.1:{port}");
        let host = format!("127.0.0.1:{port}");

        let mut auth_key = [0u8; KEY_LEN];
        auth_key[0] = 0x77;

        let settings = Settings::new(dir.join("server.sqlite"))
            .with_key(auth_key)
            .with_admin("owner@example.com", "OwnerPassword#2026!")
            .with_allowed_hosts([host])
            .with_allowed_origins([base_url.clone()]);

        let router = app_with(settings).await.unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        (base_url, handle)
    });

    (base_url, rt, handle)
}

#[test]
fn local_single_file_multi_vault_lifecycle_and_run_scrubbing() {
    let dir = canonical_tempdir().unwrap();
    let db_path = dir.path().join("local-vault.sqlite");
    let db_str = db_path.to_str().unwrap();

    let keyfile_path = dir.path().join("usb.key");
    std::fs::write(&keyfile_path, [0x7Au8; 64]).unwrap();
    let kf_str = keyfile_path.to_str().unwrap();

    let pw = "correct-horse-battery-staple";
    let recovery_hex = "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3";

    let auth_envs = [
        ("VAELGUARD_TEST_PASS", pw),
        ("VAELGUARD_API_KEY", "should-be-scrubbed-in-child"),
    ];

    // 1. local init with 2FA (password + keyfile)
    let out = run_cli(
        &[
            "local",
            "init",
            "--db",
            db_str,
            "--label",
            "yubikey+pw",
            "--password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            kf_str,
            "--json",
        ],
        &auth_envs,
        None,
    );
    assert_ok(&out, "local init");
    let init_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(init_json["slot_label"], "yubikey+pw");

    // Wrong keyfile must fail unlock
    let bad_kf = dir.path().join("wrong.key");
    std::fs::write(&bad_kf, [0x00u8; 64]).unwrap();
    let bad_out = run_cli(
        &[
            "--local-db",
            db_str,
            "--password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            bad_kf.to_str().unwrap(),
            "vault",
            "list",
        ],
        &auth_envs,
        None,
    );
    assert!(!bad_out.status.success(), "wrong keyfile must fail");

    // Typo in --local-db path must fail without creating an empty SQLite file
    let typo_db = dir.path().join("does-not-exist.sqlite");
    let typo_out = run_cli(
        &[
            "--local-db",
            typo_db.to_str().unwrap(),
            "--password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            kf_str,
            "vault",
            "list",
        ],
        &auth_envs,
        None,
    );
    assert!(!typo_out.status.success(), "missing DB must fail");
    assert!(
        !typo_db.exists(),
        "missing --local-db must not silently create an empty file"
    );

    // 2. Multi-vault: create personal + work vaults
    let out = run_cli(
        &[
            "--local-db",
            db_str,
            "--password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            kf_str,
            "vault",
            "create",
            "personal",
            "--name",
            "Personal",
        ],
        &auth_envs,
        None,
    );
    assert_ok(&out, "vault create personal");

    let out = run_cli(
        &[
            "--local-db",
            db_str,
            "--password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            kf_str,
            "vault",
            "create",
            "work",
            "--name",
            "Work",
            "--kind",
            "shared",
        ],
        &auth_envs,
        None,
    );
    assert_ok(&out, "vault create work");

    // 3. Secret set (KV + opaque v1/v2), get, versions, reveal
    let out = run_cli(
        &[
            "--local-db",
            db_str,
            "--password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            kf_str,
            "--vault",
            "personal",
            "secret",
            "set",
            "db/prod",
            "--title",
            "Prod DB",
            "--kv",
            "username=DB_USER",
            "--kv",
            "password=DB_PASS",
        ],
        &[
            ("VAELGUARD_TEST_PASS", pw),
            ("DB_USER", "pg_app"),
            ("DB_PASS", "s3cr3t-pg-pass"),
        ],
        None,
    );
    assert_ok(&out, "secret set kv");

    let out = run_cli(
        &[
            "--local-db",
            db_str,
            "--password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            kf_str,
            "--vault",
            "personal",
            "secret",
            "get",
            "db/prod",
            "--json",
        ],
        &auth_envs,
        None,
    );
    assert_ok(&out, "secret get");
    let sec_get: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(sec_get["secret"]["path"], "db/prod");

    let out = run_cli(
        &[
            "--local-db",
            db_str,
            "--password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            kf_str,
            "--vault",
            "personal",
            "secret",
            "reveal",
            "db/prod",
            "--field",
            "password",
        ],
        &auth_envs,
        None,
    );
    assert_ok(&out, "secret reveal --field");
    assert_eq!(out.stdout, b"s3cr3t-pg-pass");

    // 4. Cert import / get
    let cert_file = dir.path().join("edge.pem");
    std::fs::write(&cert_file, minimal_x509_pem()).unwrap();
    let out = run_cli(
        &[
            "--local-db",
            db_str,
            "--password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            kf_str,
            "--vault",
            "work",
            "cert",
            "import",
            "tls/edge",
            "--file",
            cert_file.to_str().unwrap(),
            "--encoding",
            "x509_pem",
            "--subject",
            "CN=edge.example",
            "--issuer",
            "CN=root.example",
            "--serial",
            "01",
            "--not-before",
            "2026-01-01T00:00:00Z",
            "--not-after",
            "2027-01-01T00:00:00Z",
            "--json",
        ],
        &auth_envs,
        None,
    );
    assert_ok(&out, "cert import");

    let out = run_cli(
        &[
            "--local-db",
            db_str,
            "--password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            kf_str,
            "--vault",
            "work",
            "cert",
            "get",
            "tls/edge",
            "--json",
        ],
        &auth_envs,
        None,
    );
    assert_ok(&out, "cert get");
    let cert_get: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(cert_get["cert_meta"]["subject"], "CN=edge.example");

    // 5. Key import / get / link-key / revoke
    let ssh_seed_file = dir.path().join("deploy.key");
    std::fs::write(&ssh_seed_file, [0x22u8; 32]).unwrap();
    let out = run_cli(
        &[
            "--local-db",
            db_str,
            "--password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            kf_str,
            "--vault",
            "work",
            "key",
            "import",
            "ssh/deploy",
            "--file",
            ssh_seed_file.to_str().unwrap(),
            "--usage",
            "ssh_auth",
            "--algorithm",
            "ssh-ed25519",
            "--json",
        ],
        &auth_envs,
        None,
    );
    assert_ok(&out, "key import ssh");

    let out = run_cli(
        &[
            "--local-db",
            db_str,
            "--password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            kf_str,
            "--vault",
            "work",
            "key",
            "get",
            "ssh/deploy",
            "--json",
        ],
        &auth_envs,
        None,
    );
    assert_ok(&out, "key get");
    let key_get: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(key_get["key_meta"]["algorithm"], "ssh-ed25519");

    let out = run_cli(
        &[
            "--local-db",
            db_str,
            "--password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            kf_str,
            "--vault",
            "work",
            "cert",
            "link-key",
            "tls/edge",
            "ssh/deploy",
        ],
        &auth_envs,
        None,
    );
    assert_ok(&out, "cert link-key");

    let out = run_cli(
        &[
            "--local-db",
            db_str,
            "--password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            kf_str,
            "--vault",
            "work",
            "key",
            "revoke",
            "ssh/deploy",
        ],
        &auth_envs,
        None,
    );
    assert_ok(&out, "key revoke");

    let revoked_reveal = run_cli(
        &[
            "--local-db",
            db_str,
            "--password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            kf_str,
            "--vault",
            "work",
            "key",
            "reveal",
            "ssh/deploy",
        ],
        &auth_envs,
        None,
    );
    assert!(
        !revoked_reveal.status.success(),
        "revoked key must not reveal"
    );

    // 6. Login set / reveal (using unlock-password-env + password-env)
    let out = run_cli(
        &[
            "--local-db",
            db_str,
            "--unlock-password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            kf_str,
            "--vault",
            "personal",
            "login",
            "set",
            "github/work",
            "--username",
            "octocat",
            "--password-env",
            "LOGIN_ITEM_PW",
            "--url",
            "https://github.com",
            "--notes",
            "LOGIN_NOTES",
        ],
        &[
            ("VAELGUARD_TEST_PASS", pw),
            ("LOGIN_ITEM_PW", "gh-pw-99"),
            ("LOGIN_NOTES", "work acct"),
        ],
        None,
    );
    assert_ok(&out, "login set");

    let out = run_cli(
        &[
            "--local-db",
            db_str,
            "--password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            kf_str,
            "--vault",
            "personal",
            "login",
            "reveal",
            "github/work",
            "--json",
        ],
        &auth_envs,
        None,
    );
    assert_ok(&out, "login reveal");
    let login_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(login_json["username"], "octocat");
    assert_eq!(login_json["password"], "gh-pw-99");

    // 7. Note set / reveal
    let out = run_cli(
        &[
            "--local-db",
            db_str,
            "--password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            kf_str,
            "--vault",
            "work",
            "note",
            "set",
            "runbook/failover",
            "--body-stdin",
            "--tag",
            "ops",
        ],
        &auth_envs,
        Some(b"Promote replica first."),
    );
    assert_ok(&out, "note set");

    let out = run_cli(
        &[
            "--local-db",
            db_str,
            "--password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            kf_str,
            "--vault",
            "work",
            "note",
            "reveal",
            "runbook/failover",
        ],
        &auth_envs,
        None,
    );
    assert_ok(&out, "note reveal");
    assert_eq!(out.stdout, b"Promote replica first.");

    // 8. resolve vg://... (zero trailing garbage)
    let out = run_cli(
        &[
            "--local-db",
            db_str,
            "--password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            kf_str,
            "resolve",
            "vg://personal/secrets/db/prod#password",
        ],
        &auth_envs,
        None,
    );
    assert_ok(&out, "resolve vg://");
    assert_eq!(out.stdout, b"s3cr3t-pg-pass");

    // 9. local add-slot (recovery key), local list-slots, local revoke-slot
    let out = run_cli(
        &[
            "--password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            kf_str,
            "local",
            "add-slot",
            "--db",
            db_str,
            "--label",
            "paper-recovery",
            "--new-recovery-key-env",
            "RECOVERY_HEX",
            "--json",
        ],
        &[("VAELGUARD_TEST_PASS", pw), ("RECOVERY_HEX", recovery_hex)],
        None,
    );
    assert_ok(&out, "local add-slot");
    let rec_slot: Value = serde_json::from_slice(&out.stdout).unwrap();
    let rec_slot_id = rec_slot["id"].as_str().unwrap().to_owned();

    let out = run_cli(
        &["local", "list-slots", "--db", db_str, "--json"],
        &[],
        None,
    );
    assert_ok(&out, "local list-slots");
    let slots_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(slots_json.as_array().unwrap().len(), 2);

    // 10. local backup + unlock & reveal from backup file using recovery key!
    let backup_path = dir.path().join("backup-vault.sqlite");
    let backup_str = backup_path.to_str().unwrap();
    let out = run_cli(
        &[
            "--password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            kf_str,
            "local",
            "backup",
            "--db",
            db_str,
            "--out",
            backup_str,
        ],
        &auth_envs,
        None,
    );
    assert_ok(&out, "local backup");

    let out = run_cli(
        &[
            "--local-db",
            backup_str,
            "--recovery-key-env",
            "RECOVERY_HEX",
            "resolve",
            "vg://work/notes/runbook/failover",
        ],
        &[("RECOVERY_HEX", recovery_hex)],
        None,
    );
    assert_ok(&out, "resolve from backup via recovery key");
    assert_eq!(out.stdout, b"Promote replica first.");

    // Revoke recovery slot on primary DB; verify recovery slot no longer unlocks primary DB
    let out = run_cli(
        &[
            "--password-env",
            "VAELGUARD_TEST_PASS",
            "--keyfile",
            kf_str,
            "local",
            "revoke-slot",
            "--db",
            db_str,
            "--slot-id",
            &rec_slot_id,
        ],
        &auth_envs,
        None,
    );
    assert_ok(&out, "local revoke-slot");
    let revoked_unlock = run_cli(
        &[
            "--local-db",
            db_str,
            "--recovery-key-env",
            "RECOVERY_HEX",
            "vault",
            "list",
        ],
        &[("RECOVERY_HEX", recovery_hex)],
        None,
    );
    assert!(
        !revoked_unlock.status.success(),
        "revoked slot must not unlock"
    );

    // 11. local litestream-config (requires plain SQLite --litestream DB; VGDB1 is refused)
    let ls_db_path = dir.path().join("litestream-vault.sqlite");
    let ls_db_str = ls_db_path.to_str().unwrap();
    assert_ok(
        &run_cli(
            &[
                "--local-db",
                ls_db_str,
                "--litestream",
                "--password-env",
                "VAELGUARD_TEST_PASS",
                "local",
                "init",
            ],
            &auth_envs,
            None,
        ),
        "local init --litestream for litestream-config",
    );
    let out = run_cli(
        &[
            "local",
            "litestream-config",
            "--db",
            ls_db_str,
            "--replica",
            "s3://my-vault-bucket/replica",
        ],
        &[],
        None,
    );
    assert_ok(&out, "local litestream-config");
    let yaml = String::from_utf8(out.stdout).unwrap();
    assert!(yaml.contains("dbs:"));
    assert!(yaml.contains("s3://my-vault-bucket/replica"));

    let probe = build_probe(dir.path());
    let probe = probe.to_str().unwrap();

    // 12. vaelguard run --env ... -- sh -c ... (proves injection + VAELGUARD_*/VG_*/VGC_* & factor env scrubbing!)
    {
        let out = run_cli(
            &[
                "--local-db",
                db_str,
                "--password-env",
                "CUSTOM_UNLOCK_PASS",
                "--keyfile",
                kf_str,
                "run",
                "--env",
                "INJECTED_SECRET=vg://personal/secrets/db/prod#password",
                "--env",
                "INJECTED_USER=vg://personal/logins/github/work#username",
                "--",
                probe,
                "lifecycle",
            ],
            &[
                ("CUSTOM_UNLOCK_PASS", pw),
                ("VAELGUARD_TEST_PASS", pw),
                ("VAELGUARD_API_KEY", "leak-check-api-key"),
                ("VAELGUARD_LOCAL_DB", db_str),
                ("VG_SECRET", "leak-vg-upper"),
                ("vg_lower", "leak-vg-lower"),
                ("VGC_TOKEN", "vgc_leak_upper"),
                ("vgc_lower", "vgc_leak_lower"),
            ],
            None,
        );
        assert_ok(&out, "vaelguard run");
        assert_eq!(
        out.stdout,
        b"s3cr3t-pg-pass|octocat|SCRUBBED|SCRUBBED|SCRUBBED|SCRUBBED|SCRUBBED|SCRUBBED|SCRUBBED"
    );

        // Verify child non-zero exit code is forwarded cleanly
        let exit_out = run_cli(
            &[
                "--local-db",
                db_str,
                "--password-env",
                "VAELGUARD_TEST_PASS",
                "--keyfile",
                kf_str,
                "run",
                "--env",
                "INJECTED_SECRET=vg://personal/secrets/db/prod#password",
                "--",
                probe,
                "exit",
            ],
            &auth_envs,
            None,
        );
        assert_eq!(exit_out.status.code(), Some(42));
    }

    // Reject --env destinations that start with VAELGUARD_*/VG_*/VGC_* (case-insensitive) or match factor/token env vars.
    for bad_dest in [
        "VAELGUARD_API_KEY=vg://personal/secrets/db/prod#password",
        "vaelguard_secret=vg://personal/secrets/db/prod#password",
        "VG_SECRET=vg://personal/secrets/db/prod#password",
        "vg_secret=vg://personal/secrets/db/prod#password",
        "VGC_TOKEN=vg://personal/secrets/db/prod#password",
        "vgc_token=vg://personal/secrets/db/prod#password",
        "CUSTOM_UNLOCK_PASS=vg://personal/secrets/db/prod#password",
        "CUSTOM_REKEY_PASS=vg://personal/secrets/db/prod#password",
        "CUSTOM_AGENT_TOK=vg://personal/secrets/db/prod#password",
    ] {
        let rejected = run_cli(
            &[
                "--local-db",
                db_str,
                "--password-env",
                "CUSTOM_UNLOCK_PASS",
                "--unlock-password-env",
                "CUSTOM_REKEY_PASS",
                "--keyfile",
                kf_str,
                "run",
                "--token-env",
                "CUSTOM_AGENT_TOK",
                "--env",
                bad_dest,
                "--",
                probe,
                "precedence",
            ],
            &[
                ("CUSTOM_UNLOCK_PASS", pw),
                ("CUSTOM_REKEY_PASS", pw),
                ("CUSTOM_AGENT_TOK", "vgc_dummy"),
            ],
            None,
        );
        assert!(
            !rejected.status.success(),
            "expected rejection for scrubbed --env destination {bad_dest}"
        );
    }
}

#[test]
fn live_server_lifecycle_and_bidirectional_sync() {
    let dir = canonical_tempdir().unwrap();
    let (base_url, _rt, _handle) = spawn_locked_server(dir.path());
    let admin_pw = "OwnerPassword#2026!";
    let kek_hex = "3333333333333333333333333333333333333333333333333333333333333333";

    // 1. server health (unauthenticated, initially locked)
    let out = run_cli(
        &["--server", &base_url, "server", "health", "--json"],
        &[],
        None,
    );
    assert_ok(&out, "server health");
    let health: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(health["vault"], true);
    assert_eq!(health["locked"], true);

    // 2. server login --issue-api-key
    let out = run_cli(
        &[
            "--server",
            &base_url,
            "server",
            "login",
            "--email",
            "owner@example.com",
            "--password-env",
            "ADMIN_PW",
            "--issue-api-key",
            "cli-e2e-key",
            "--scopes",
            "vault:read,vault:reveal,vault:write,vault:delete,vault:admin,keys:manage",
            "--json",
        ],
        &[("ADMIN_PW", admin_pw)],
        None,
    );
    assert_ok(&out, "server login --issue-api-key");
    let login_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let api_key = login_json["issued_api_key"]["key"]
        .as_str()
        .expect("issued api key")
        .to_owned();

    let srv_envs = [
        ("VAELGUARD_SERVER", base_url.as_str()),
        ("VAELGUARD_API_KEY", api_key.as_str()),
    ];

    // 3. server status (locked) -> server unlock -> server status (unlocked)
    let out = run_cli(&["server", "status", "--json"], &srv_envs, None);
    assert_ok(&out, "server status before unlock");
    let st: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(st["locked"], true);

    let out = run_cli(
        &[
            "server",
            "unlock",
            "--kek-hex-env",
            "VAELGUARD_KEK_HEX",
            "--json",
        ],
        &[
            ("VAELGUARD_SERVER", base_url.as_str()),
            ("VAELGUARD_API_KEY", api_key.as_str()),
            ("VAELGUARD_KEK_HEX", kek_hex),
        ],
        None,
    );
    assert_ok(&out, "server unlock");
    let unlock_st: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(unlock_st["locked"], false);

    // 4. vault create
    let out = run_cli(
        &[
            "vault",
            "create",
            "team-shared",
            "--name",
            "Team Shared",
            "--kind",
            "shared",
            "--json",
        ],
        &srv_envs,
        None,
    );
    assert_ok(&out, "remote vault create");

    // 5. secret set v1 & v2, reveal --version 1 & --version 2
    let out = run_cli(
        &[
            "--vault",
            "team-shared",
            "secret",
            "set",
            "cloud/token",
            "--value-env",
            "SEC_VAL",
        ],
        &[
            ("VAELGUARD_SERVER", base_url.as_str()),
            ("VAELGUARD_API_KEY", api_key.as_str()),
            ("SEC_VAL", "remote-v1"),
        ],
        None,
    );
    assert_ok(&out, "remote secret set v1");

    let out = run_cli(
        &[
            "--vault",
            "team-shared",
            "secret",
            "set",
            "cloud/token",
            "--value-env",
            "SEC_VAL",
        ],
        &[
            ("VAELGUARD_SERVER", base_url.as_str()),
            ("VAELGUARD_API_KEY", api_key.as_str()),
            ("SEC_VAL", "remote-v2"),
        ],
        None,
    );
    assert_ok(&out, "remote secret set v2");

    let out = run_cli(
        &[
            "--vault",
            "team-shared",
            "secret",
            "reveal",
            "cloud/token",
            "--version",
            "1",
        ],
        &srv_envs,
        None,
    );
    assert_ok(&out, "remote secret reveal v1");
    assert_eq!(out.stdout, b"remote-v1");

    let out = run_cli(
        &[
            "--vault",
            "team-shared",
            "secret",
            "reveal",
            "cloud/token",
            "--version",
            "2",
        ],
        &srv_envs,
        None,
    );
    assert_ok(&out, "remote secret reveal v2");
    assert_eq!(out.stdout, b"remote-v2");

    // 6. cert import & key import on remote server
    let cert_file = dir.path().join("srv.pem");
    std::fs::write(&cert_file, minimal_x509_pem()).unwrap();
    let out = run_cli(
        &[
            "--vault",
            "team-shared",
            "cert",
            "import",
            "tls/srv",
            "--file",
            cert_file.to_str().unwrap(),
            "--subject",
            "CN=srv.example",
            "--issuer",
            "CN=ca.example",
            "--serial",
            "02",
            "--not-before",
            "2026-01-01T00:00:00Z",
            "--not-after",
            "2027-01-01T00:00:00Z",
        ],
        &srv_envs,
        None,
    );
    assert_ok(&out, "remote cert import");

    let tls_key_file = dir.path().join("srv-tls.key");
    std::fs::write(&tls_key_file, b"tls-private-key-material").unwrap();
    let out = run_cli(
        &[
            "--vault",
            "team-shared",
            "key",
            "import",
            "tls/srv-key",
            "--file",
            tls_key_file.to_str().unwrap(),
            "--usage",
            "tls_private",
            "--algorithm",
            "ecdsa-p256",
        ],
        &srv_envs,
        None,
    );
    assert_ok(&out, "remote key import");

    // 7. api-key list & role list
    let out = run_cli(&["api-key", "list", "--json"], &srv_envs, None);
    assert_ok(&out, "api-key list");
    let keys_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_ne!(keys_json["api_keys"].as_array().unwrap().len(), 0);

    let out = run_cli(&["role", "list", "--json"], &srv_envs, None);
    assert_ok(&out, "role list");
    let roles_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_ne!(roles_json["roles"].as_array().unwrap().len(), 0);

    // 8. Bidirectional sync between local 1-file SQLite and remote server!
    let local_db = dir.path().join("sync-local.sqlite");
    let local_str = local_db.to_str().unwrap();
    let local_pw = "sync-local-password-2026";

    let out = run_cli(
        &[
            "local",
            "init",
            "--db",
            local_str,
            "--password-env",
            "LOCAL_PW",
        ],
        &[("LOCAL_PW", local_pw)],
        None,
    );
    assert_ok(&out, "sync local init");

    let out = run_cli(
        &[
            "--local-db",
            local_str,
            "--password-env",
            "LOCAL_PW",
            "vault",
            "create",
            "team-shared",
            "--name",
            "Team Shared",
            "--kind",
            "shared",
        ],
        &[("LOCAL_PW", local_pw)],
        None,
    );
    assert_ok(&out, "sync local vault create");

    let out = run_cli(
        &[
            "--local-db",
            local_str,
            "--password-env",
            "LOCAL_PW",
            "--vault",
            "team-shared",
            "secret",
            "set",
            "laptop/key",
            "--value-env",
            "LAPTOP_VAL",
        ],
        &[("LOCAL_PW", local_pw), ("LAPTOP_VAL", "local-secret-v1")],
        None,
    );
    assert_ok(&out, "sync local secret set");

    let out = run_cli(
        &[
            "sync",
            "--local-db",
            local_str,
            "--password-env",
            "LOCAL_PW",
            "--local-vault",
            "team-shared",
            "--server",
            &base_url,
            "--remote-vault",
            "team-shared",
            "--json",
        ],
        &[
            ("LOCAL_PW", local_pw),
            ("VAELGUARD_API_KEY", api_key.as_str()),
        ],
        None,
    );
    assert_ok(&out, "cli sync");
    let sync_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(sync_json["pulled"], 3); // cloud/token, tls/srv, tls/srv-key
    assert_eq!(sync_json["pushed"], 1); // laptop/key
    assert_eq!(sync_json["conflicts"].as_array().unwrap().len(), 0);

    // Confirm remote has laptop/key and local has cloud/token!
    let out = run_cli(
        &["resolve", "vg://team-shared/secrets/laptop/key"],
        &srv_envs,
        None,
    );
    assert_ok(&out, "resolve pushed secret on remote");
    assert_eq!(out.stdout, b"local-secret-v1");

    let out = run_cli(
        &[
            "--local-db",
            local_str,
            "--password-env",
            "LOCAL_PW",
            "resolve",
            "vg://team-shared/secrets/cloud/token",
        ],
        &[("LOCAL_PW", local_pw)],
        None,
    );
    assert_ok(&out, "resolve pulled secret on local");
    assert_eq!(out.stdout, b"remote-v2");

    // 9. Remote CLI `version-restore` (`--server`) restores v1 on remote server.
    let out = run_cli(
        &[
            "--server",
            &base_url,
            "--vault",
            "team-shared",
            "secret",
            "version-restore",
            "cloud/token",
            "1",
            "--json",
        ],
        &[("VAELGUARD_API_KEY", api_key.as_str())],
        None,
    );
    assert_ok(&out, "remote secret version-restore");
    let restored_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(restored_json["current_version_num"], 3);
    let out = run_cli(
        &["resolve", "vg://team-shared/secrets/cloud/token"],
        &srv_envs,
        None,
    );
    assert_ok(&out, "resolve restored secret on remote");
    assert_eq!(out.stdout, b"remote-v1");
}

#[test]
fn cli_l4_5a_env_scrub_and_merge_file_safety() {
    let dir = canonical_tempdir().expect("tempdir");
    let xdg_cfg = dir.path().join("xdg-cfg");
    let xdg_data = dir.path().join("xdg-data");
    std::fs::create_dir_all(&xdg_cfg).expect("mkdir xdg_cfg");
    std::fs::create_dir_all(&xdg_data).expect("mkdir xdg_data");
    let home_str = dir.path().to_str().unwrap();
    let cfg_str = xdg_cfg.to_str().unwrap();
    let data_str = xdg_data.to_str().unwrap();

    let db_path = dir.path().join("run-scrub.vgdb");
    let other_db_path = dir.path().join("other.vgdb");
    let orphan_db_path = dir.path().join("orphan-init.vgdb");
    let db_str = db_path.to_str().unwrap();
    let other_str = other_db_path.to_str().unwrap();
    let orphan_str = orphan_db_path.to_str().unwrap();
    let pw = "cli-l4-5a-passphrase-2026";

    // 0. `vg init` with invalid label must fail without creating an orphan `.vgdb` file.
    let bad_init = run_cli(
        &["--password-env", "PW", "init", orphan_str, "--label", "   "],
        &[
            ("HOME", home_str),
            ("XDG_CONFIG_HOME", cfg_str),
            ("XDG_DATA_HOME", data_str),
            ("PW", pw),
        ],
        None,
    );
    assert!(!bad_init.status.success());
    assert!(
        !orphan_db_path.exists(),
        "failed vg init must not leave orphan .vgdb"
    );

    assert_ok(
        &run_cli(
            &[
                "--local-db",
                db_str,
                "--password-env",
                "PW",
                "init",
                db_str,
                "--label",
                "primary",
            ],
            &[
                ("HOME", home_str),
                ("XDG_CONFIG_HOME", cfg_str),
                ("XDG_DATA_HOME", data_str),
                ("PW", pw),
            ],
            None,
        ),
        "init db",
    );
    assert_ok(
        &run_cli(
            &[
                "--local-db",
                db_str,
                "--password-env",
                "PW",
                "secret",
                "set",
                "app/token",
                "--value-env",
                "TOK_VAL",
            ],
            &[
                ("HOME", home_str),
                ("XDG_CONFIG_HOME", cfg_str),
                ("XDG_DATA_HOME", data_str),
                ("PW", pw),
                ("TOK_VAL", "ok-secret"),
            ],
            None,
        ),
        "set secret",
    );

    let probe = build_probe(dir.path());
    let probe = probe.to_str().unwrap();

    // 1. Direct `vg exec` / `vg run` scrubs loader/interpreter/tool variables from child env.
    {
        let run_out = run_cli(
            &[
                "--local-db",
                db_str,
                "--password-env",
                "PW",
                "exec",
                "-B",
                "APP_TOK=vg://default/secrets/app/token",
                "--",
                probe,
                "dangerous",
            ],
            &[
                ("HOME", home_str),
                ("XDG_CONFIG_HOME", cfg_str),
                ("XDG_DATA_HOME", data_str),
                ("PW", pw),
                ("LD_PRELOAD", "/tmp/evil.so"),
                ("RUSTC_WORKSPACE_WRAPPER", "/tmp/evil-rustc"),
                ("PYTHONSTARTUP", "/tmp/evil.py"),
                ("NODE_OPTIONS", "--require /tmp/evil.js"),
                ("BASH_ENV", "/tmp/evil.sh"),
                ("GIT_SSH_COMMAND", "evil-ssh"),
            ],
            None,
        );
        assert_ok(&run_out, "vg exec scrubs dangerous inherited env");
        assert_eq!(
            run_out.stdout,
            b"ok-secret|SCRUBBED|SCRUBBED|SCRUBBED|SCRUBBED|SCRUBBED|SCRUBBED"
        );
    }

    // 2. Direct `vg exec` rejects blocked destination env vars.
    for bad_dest in [
        "LD_PRELOAD=vg://default/secrets/app/token",
        "RUSTC_WORKSPACE_WRAPPER=vg://default/secrets/app/token",
        "PYTHONSTARTUP=vg://default/secrets/app/token",
        "PATH=vg://default/secrets/app/token",
    ] {
        let rej = run_cli(
            &[
                "--local-db",
                db_str,
                "--password-env",
                "PW",
                "exec",
                "-B",
                bad_dest,
                "--",
                probe,
                "precedence",
            ],
            &[
                ("HOME", home_str),
                ("XDG_CONFIG_HOME", cfg_str),
                ("XDG_DATA_HOME", data_str),
                ("PW", pw),
            ],
            None,
        );
        assert!(
            !rej.status.success(),
            "expected blocked destination rejection for {bad_dest}"
        );
    }

    // 3. `vg merge` rejects symlinked source .vgdb and symlinked --other-keyfile.
    assert_ok(
        &run_cli(
            &[
                "--local-db",
                other_str,
                "--password-env",
                "PW",
                "local",
                "init",
                "--label",
                "other",
            ],
            &[
                ("HOME", home_str),
                ("XDG_CONFIG_HOME", cfg_str),
                ("XDG_DATA_HOME", data_str),
                ("PW", pw),
            ],
            None,
        ),
        "init other db",
    );
    #[cfg(unix)]
    {
        let sym_vgdb = dir.path().join("sym-other.vgdb");
        std::os::unix::fs::symlink(&other_db_path, &sym_vgdb).expect("symlink vgdb");
        let merge_sym_err = run_cli(
            &[
                "--local-db",
                db_str,
                "--password-env",
                "PW",
                "merge",
                sym_vgdb.to_str().unwrap(),
                "--other-password-env",
                "PW",
            ],
            &[
                ("HOME", home_str),
                ("XDG_CONFIG_HOME", cfg_str),
                ("XDG_DATA_HOME", data_str),
                ("PW", pw),
            ],
            None,
        );
        assert!(
            !merge_sym_err.status.success(),
            "vg merge must reject symlinked source .vgdb"
        );

        let real_kf = dir.path().join("real.key");
        std::fs::write(&real_kf, [0x11u8; 64]).expect("write key");
        let sym_kf = dir.path().join("sym.key");
        std::os::unix::fs::symlink(&real_kf, &sym_kf).expect("symlink key");
        let merge_kf_err = run_cli(
            &[
                "--local-db",
                db_str,
                "--password-env",
                "PW",
                "merge",
                other_str,
                "--other-password-env",
                "PW",
                "--other-keyfile",
                sym_kf.to_str().unwrap(),
            ],
            &[
                ("HOME", home_str),
                ("XDG_CONFIG_HOME", cfg_str),
                ("XDG_DATA_HOME", data_str),
                ("PW", pw),
            ],
            None,
        );
        assert!(
            !merge_kf_err.status.success(),
            "vg merge must reject symlinked --other-keyfile"
        );
    }
}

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
