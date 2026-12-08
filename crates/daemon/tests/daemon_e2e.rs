//! End-to-end integration tests for split-socket `vaelguard-daemon`.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use vaelguard_client::{ClipboardBackend, InMemoryClipboard, LocalVaultClient};
use vaelguard_core::{
    GrantEffect, KeyBytes, Payload, PayloadCodec, SecretBody, SecretBytes, SecretText,
};
use vaelguard_daemon::protocol::{AgentEnvBinding, PolicyUpsertInput};
use vaelguard_daemon::{
    DaemonClient, DaemonConfig, DaemonError, DaemonRequest, DaemonResponse, DaemonServer,
    FLAG_DAEMON_TOKEN, Opcode, WireFactorInput, agent_socket_path, daemon_token_path,
    human_socket_path,
};
use vaelguard_seal::{LocalFactorInput, LocalPasswordParams};

const TEST_PASS_PARAMS: LocalPasswordParams = LocalPasswordParams {
    mem_kib: 19_456,
    time: 1,
    parallelism: 1,
};

fn build_probe_binary(dir: &std::path::Path) -> PathBuf {
    let src_path = dir.join("probe.rs");
    let bin_path = dir.join(if cfg!(windows) {
        "db-probe.exe"
    } else {
        "db-probe"
    });
    std::fs::write(
        &src_path,
        r#"
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--sleep-ms") {
        let ms: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(100);
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
    if args.get(1).map(String::as_str) == Some("--wait-file") {
        let ready_path = args.get(2).expect("missing ready_path");
        let release_path = args.get(3).expect("missing release_path");
        std::fs::write(ready_path, b"ready").expect("write ready_path");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !std::path::Path::new(release_path).exists()
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    if args.get(1).map(String::as_str) == Some("--emit-bytes") {
        let n: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
        use std::io::Write;
        let chunk = vec![b'A'; n];
        std::io::stdout().write_all(&chunk).expect("write stdout");
        return;
    }
    let pass = std::env::var("DB_PASS").unwrap_or_default();
    let custom = std::env::var("TZ").unwrap_or_default();
    let ld = std::env::var("LD_PRELOAD").is_ok();
    let vg = std::env::var("VAELGUARD_DATA_DIR").is_ok();
    let leaked_tok = std::env::var("VGC_TOKEN").is_ok();
    let has_home = std::env::var("HOME").is_ok();
    println!("DB_PASS={pass}|TZ={custom}|LD={ld}|VG={vg}|TOK={leaked_tok}|HOME={has_home}");
}
"#,
    )
    .expect("write probe.rs");
    let rustc = option_env!("RUSTC").unwrap_or("rustc");
    let status = Command::new(rustc)
        .arg("--edition=2024")
        .arg(&src_path)
        .arg("-o")
        .arg(&bin_path)
        .status()
        .expect("invoke rustc for probe binary");
    assert!(status.success(), "rustc failed compiling probe binary");
    std::fs::canonicalize(&bin_path).expect("canonical probe path")
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn split_socket_daemon_multi_db_agent_exec_idle_lock_and_isolation() {
    let dir = canonical_tempdir().expect("tempdir");
    let runtime_dir = dir.path().join("run");
    let db1_path = dir.path().join("personal.vgdb");
    let db2_path = dir.path().join("work.vgdb");
    let probe_bin = build_probe_binary(dir.path());
    let probe_bin_str = probe_bin.to_str().expect("utf8 bin").to_owned();

    let pw1 = SecretBytes::from_slice(b"daemon-db-1-pass");
    let pw2 = SecretBytes::from_slice(b"daemon-db-2-pass");

    // Initialize two independent .vgdb files cleanly.
    let c1 = LocalVaultClient::init_vgdb(
        &db1_path,
        "slot1",
        &[LocalFactorInput::Password(&pw1)],
        TEST_PASS_PARAMS,
        false,
    )
    .await
    .expect("init db1");
    drop(c1);

    let c2 = LocalVaultClient::init_vgdb(
        &db2_path,
        "slot2",
        &[LocalFactorInput::Password(&pw2)],
        TEST_PASS_PARAMS,
        false,
    )
    .await
    .expect("init db2");
    drop(c2);

    // Start single-process split-socket daemon with in-memory clipboard backend.
    let clipboard_backend = Arc::new(InMemoryClipboard::new());
    let server = DaemonServer::start_with_clipboard(
        DaemonConfig {
            runtime_dir: runtime_dir.clone(),
            default_idle_lock_secs: 900,
            default_clipboard_ttl_secs: 30,
            require_fips: false,
        },
        clipboard_backend.clone(),
    )
    .expect("DaemonServer::start_with_clipboard");

    // Verify 0700 runtime dir + 0600 sockets/token + exclusive daemon.lock rejects 2nd daemon.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&runtime_dir)
                .expect("rt meta")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(daemon_token_path(&runtime_dir))
                .expect("tok meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(human_socket_path(&runtime_dir))
                .expect("hsock meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(agent_socket_path(&runtime_dir))
                .expect("asock meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    let dup_err = DaemonServer::start_with_clipboard(
        DaemonConfig {
            runtime_dir: runtime_dir.clone(),
            default_idle_lock_secs: 900,
            default_clipboard_ttl_secs: 30,
            require_fips: false,
        },
        clipboard_backend.clone(),
    )
    .expect_err("second daemon must fail with AlreadyRunning");
    assert!(matches!(dup_err, DaemonError::AlreadyRunning));

    // Negative check: daemon.sock MUST reject missing or invalid daemon.token.
    let mut bad_client_no_tok =
        DaemonClient::connect_human_with_token(&human_socket_path(&runtime_dir), None)
            .await
            .expect("connect without token");
    let err_no_tok = bad_client_no_tok
        .request(&DaemonRequest::Ping)
        .await
        .expect_err("missing daemon.token must be rejected");
    assert!(matches!(err_no_tok, DaemonError::Unauthorized(_)));

    let wrong_tok = KeyBytes::new([0xAA; 32]);
    let mut bad_client_wrong_tok =
        DaemonClient::connect_human_with_token(&human_socket_path(&runtime_dir), Some(wrong_tok))
            .await
            .expect("connect with wrong token");
    let err_wrong_tok = bad_client_wrong_tok
        .request(&DaemonRequest::Ping)
        .await
        .expect_err("wrong daemon.token must be rejected");
    assert!(matches!(err_wrong_tok, DaemonError::Unauthorized(_)));
    drop(bad_client_no_tok);
    drop(bad_client_wrong_tok);

    // Connect legitimate human client.
    let mut human = DaemonClient::connect_human(&runtime_dir)
        .await
        .expect("connect human");

    // Discover slots + Unlock both DBs simultaneously.
    match human
        .request(&DaemonRequest::DiscoverUnlockSlots {
            db_path: db1_path.clone(),
            litestream: false,
        })
        .await
        .expect("discover slots")
    {
        DaemonResponse::Slots(slots) => assert_eq!(slots.len(), 1),
        other => panic!("unexpected discover response: {other:?}"),
    }

    human
        .request(&DaemonRequest::UnlockDb {
            db_path: db1_path.clone(),
            slot_id: None,
            idle_ttl_secs: None,
            litestream: false,
            require_fips: false,
            factors: vec![WireFactorInput::Password(SecretBytes::from_slice(
                pw1.expose(),
            ))],
        })
        .await
        .expect("unlock db1");
    human
        .request(&DaemonRequest::UnlockDb {
            db_path: db2_path.clone(),
            slot_id: None,
            idle_ttl_secs: None,
            litestream: false,
            require_fips: false,
            factors: vec![WireFactorInput::Password(SecretBytes::from_slice(
                pw2.expose(),
            ))],
        })
        .await
        .expect("unlock db2");
    assert_eq!(server.unlocked_db_paths().await.len(), 2);

    // Store a secret in db1 via PutItem over daemon.sock.
    let secret_payload = PayloadCodec::encode(&Payload::Secret(SecretBody::Opaque(
        SecretBytes::from_slice(b"super-secret-pg-password"),
    )))
    .expect("encode payload");
    let created_item = match human
        .request(&DaemonRequest::PutSecret {
            db_path: db1_path.clone(),
            vault_slug: "default".to_owned(),
            secret_id: None,
            folder_id: None,
            path: "prod/postgres/pass".to_owned(),
            title: Some("Prod PG".to_owned()),
            tags: vec![],
            summary: None,
            icon_id: None,
            disabled: false,
            expires_at: None,
            payload_bytes: secret_payload,
            expected_row_version: None,
            key_meta: None,
            cert_meta: None,
        })
        .await
        .expect("PutItem")
    {
        DaemonResponse::PutSecretResult(it) => it,
        other => panic!("unexpected PutItem response: {other:?}"),
    };
    assert_eq!(created_item.path.as_str(), "prod/postgres/pass");

    // Second short-lived human client shares the exact unlocked session without unlocking again!
    {
        let mut human2 = DaemonClient::connect_human(&runtime_dir)
            .await
            .expect("connect human2");
        match human2
            .request(&DaemonRequest::Ping)
            .await
            .expect("ping human2")
        {
            DaemonResponse::Ping(st) => assert_eq!(st.unlocked_dbs.len(), 2),
            other => panic!("unexpected ping: {other:?}"),
        }
    }

    // Create a can_use-only (can_reveal=false) policy for probe_bin + issue vgc_* token.
    human
        .request(&DaemonRequest::PolicyUpsert {
            db_path: db1_path.clone(),
            vault_slug: "default".to_owned(),
            policy: PolicyUpsertInput {
                id: None,
                name: "probe-use-only".to_owned(),
                description: None,
                effect: GrantEffect::Allow,
                folder_id: None,
                include_subfolders: true,
                secret_id: None,
                path_pattern: Some("prod/postgres/*".to_owned()),
                tag_key: None,
                tag_value: None,
                allowed_fields: vec!["*".to_owned()],
                can_use: true,
                can_read_meta: true,
                can_reveal: false,
                can_write: false,
                allowed_commands: vec![probe_bin_str.clone()],
                priority: 10,
                disabled: false,
            },
        })
        .await
        .expect("PolicyUpsert");

    let policies = match human
        .request(&DaemonRequest::PolicyList {
            db_path: db1_path.clone(),
            vault_slug: "default".to_owned(),
            include_revoked: false,
        })
        .await
        .expect("PolicyList")
    {
        DaemonResponse::Policies(p) => p,
        other => panic!("unexpected PolicyList: {other:?}"),
    };
    assert_eq!(policies.len(), 1);
    let policy_id = policies[0].id;

    let raw_vgc_token = match human
        .request(&DaemonRequest::IssueAgentToken {
            db_path: db1_path.clone(),
            vault_slug: "default".to_owned(),
            label: "probe-runner".to_owned(),
            policy_ids: vec![policy_id],
            expires_at: None,
            max_uses: Some(10),
        })
        .await
        .expect("IssueAgentToken")
    {
        DaemonResponse::IssuedToken { raw_token, .. } => raw_token,
        other => panic!("unexpected IssueAgentToken: {other:?}"),
    };
    assert!(raw_vgc_token.as_str().starts_with("vgc_"));

    // ClipboardSet over daemon.sock sets InMemoryClipboard.
    human
        .request(&DaemonRequest::ClipboardSet {
            secret: SecretText::new("clipboard-daemon-secret"),
            ttl_secs: Some(30),
        })
        .await
        .expect("ClipboardSet");
    assert!(clipboard_backend.get_text().await.expect("cb").is_some());

    // Connect untrusted/agent client strictly to agent.sock!
    let mut agent = DaemonClient::connect_agent(&runtime_dir)
        .await
        .expect("connect agent.sock");

    // Security isolation: human/admin opcodes MUST be rejected on agent.sock!
    for forbidden_req in [
        DaemonRequest::Ping,
        DaemonRequest::LockAll,
        DaemonRequest::Shutdown,
        DaemonRequest::ClipboardClear,
        DaemonRequest::RevealSecret {
            db_path: db1_path.clone(),
            vault_slug: "default".to_owned(),
            secret_id: created_item.id,
            version_num: None,
        },
        DaemonRequest::LockDb {
            db_path: db1_path.clone(),
        },
    ] {
        let err = agent
            .request(&forbidden_req)
            .await
            .expect_err("human opcode on agent.sock must be Forbidden");
        assert!(matches!(err, DaemonError::Forbidden(_)));
    }
    // Even if an attacker sends FLAG_DAEMON_TOKEN over agent.sock, opcodes remain forbidden.
    let raw_ping = agent
        .send_raw_frame(
            Opcode::Ping as u16,
            FLAG_DAEMON_TOKEN,
            Some(server.daemon_token()),
            &[],
        )
        .await
        .expect("raw ping");
    let ping_err = DaemonClient::decode_raw_response(&raw_ping).expect_err("must still reject");
    assert!(matches!(ping_err, DaemonError::Forbidden(_)));

    // AgentReadMeta succeeds on agent.sock with can_read_meta=true.
    match agent
        .request(&DaemonRequest::AgentReadMeta {
            db_path: db1_path.clone(),
            vault_slug: "default".to_owned(),
            token: raw_vgc_token.clone(),
            vg_uri: "vg://default/secrets/prod/postgres/pass".to_owned(),
        })
        .await
        .expect("AgentReadMeta")
    {
        DaemonResponse::SecretDetail(detail) => {
            assert_eq!(detail.secret.path.as_str(), "prod/postgres/pass");
        }
        other => panic!("unexpected AgentReadMeta: {other:?}"),
    }

    // AgentReveal MUST FAIL when policy has can_reveal=false!
    let reveal_err = agent
        .request(&DaemonRequest::AgentReveal {
            db_path: db1_path.clone(),
            vault_slug: "default".to_owned(),
            token: raw_vgc_token.clone(),
            vg_uri: "vg://default/secrets/prod/postgres/pass".to_owned(),
        })
        .await
        .expect_err("AgentReveal must fail without can_reveal");
    assert!(matches!(reveal_err, DaemonError::Forbidden(_)));

    // Hardened AgentExec rejects banned env var LD_PRELOAD or VAELGUARD_*!
    let ld_err = agent
        .request(&DaemonRequest::AgentExec {
            db_path: db1_path.clone(),
            vault_slug: "default".to_owned(),
            token: raw_vgc_token.clone(),
            bindings: vec![AgentEnvBinding {
                env_var: "LD_PRELOAD".to_owned(),
                vg_uri: "vg://default/secrets/prod/postgres/pass".to_owned(),
            }],
            program: probe_bin_str.clone(),
            args: vec![],
            extra_env: vec![],
            cwd: None,
            timeout_secs: 10,
            require_fips: false,
        })
        .await
        .expect_err("LD_PRELOAD env binding must be blocked");
    assert!(matches!(
        ld_err,
        DaemonError::Forbidden(_) | DaemonError::InvalidInput(_)
    ));

    // Hardened AgentExec rejects shell wrapper /bin/sh even if not allowed!
    let sh_err = agent
        .request(&DaemonRequest::AgentExec {
            db_path: db1_path.clone(),
            vault_slug: "default".to_owned(),
            token: raw_vgc_token.clone(),
            bindings: vec![AgentEnvBinding {
                env_var: "DB_PASS".to_owned(),
                vg_uri: "vg://default/secrets/prod/postgres/pass".to_owned(),
            }],
            program: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), "env".to_owned()],
            extra_env: vec![],
            cwd: None,
            timeout_secs: 10,
            require_fips: false,
        })
        .await
        .expect_err("/bin/sh must be blocked");
    assert!(matches!(sh_err, DaemonError::Forbidden(_)));

    // Hardened AgentExec succeeds for canonical allowlisted probe_bin!
    // Injects DB_PASS and allows safe extra_env TZ, while clearing VAELGUARD_*/LD_*.
    let exec_out = match agent
        .request(&DaemonRequest::AgentExec {
            db_path: db1_path.clone(),
            vault_slug: "default".to_owned(),
            token: raw_vgc_token.clone(),
            bindings: vec![AgentEnvBinding {
                env_var: "DB_PASS".to_owned(),
                vg_uri: "vg://default/secrets/prod/postgres/pass".to_owned(),
            }],
            program: probe_bin_str.clone(),
            args: vec![],
            extra_env: vec![("TZ".to_owned(), "UTC".to_owned())],
            cwd: None,
            timeout_secs: 10,
            require_fips: false,
        })
        .await
        .expect("AgentExec probe_bin")
    {
        DaemonResponse::ExecOutput(out) => out,
        other => panic!("unexpected AgentExec response: {other:?}"),
    };
    assert_eq!(exec_out.exit_code, Some(0));
    let stdout = std::str::from_utf8(&exec_out.stdout).expect("utf8 stdout");
    assert!(stdout.contains("DB_PASS=super-secret-pg-password"));
    assert!(stdout.contains("TZ=UTC"));
    assert!(stdout.contains("LD=false|VG=false|TOK=false"));

    // Idle auto-lock reaper wipes db1 after TTL, clears clipboard, and logs `local.idle_lock`!
    server
        .set_unlocked_idle_ttl_for_test(&db1_path, Duration::from_millis(60))
        .await
        .expect("set short idle ttl");
    tokio::time::sleep(Duration::from_millis(160)).await;
    assert_eq!(server.unlocked_db_paths().await.len(), 1);
    assert!(
        clipboard_backend
            .get_text()
            .await
            .expect("cb cleared")
            .is_none()
    );

    // Confirm local.idle_lock audit entry was written in db1.
    let reopened =
        LocalVaultClient::unlock(&db1_path, None, &[LocalFactorInput::Password(&pw1)], false)
            .await
            .expect("reopen db1");
    let v1 = reopened.get_vault_by_slug("default").await.expect("v1");
    let audits = reopened.list_audit(0, 100).await.expect("list_audit");
    assert!(audits.iter().any(|a| a.action == "local.idle_lock"));
    let _ = v1;

    // Shutdown cleanly via Shutdown IPC and verify runtime socket/token files are unlinked!
    human
        .request(&DaemonRequest::Shutdown)
        .await
        .expect("Shutdown request");
    server.shutdown().await;
    #[cfg(unix)]
    {
        assert!(!human_socket_path(&runtime_dir).exists());
        assert!(!agent_socket_path(&runtime_dir).exists());
    }
    assert!(!daemon_token_path(&runtime_dir).exists());
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn l2_5_daemon_lock_release_env_hardening_binary_exec_output_and_key_wildcard_guard() {
    use vaelguard_core::api::KeyMetaInputDto;
    use vaelguard_core::{KeyBody, KeyBodyFormat, KeyUsage, KeyVisibility};

    let dir = canonical_tempdir().expect("tempdir");
    let runtime_dir = dir.path().join("run");
    let db_path = dir.path().join("vault.vgdb");
    let probe_bin = build_probe_binary(dir.path());
    let probe_bin_str = probe_bin.to_str().expect("utf8 bin").to_owned();
    let pw = SecretBytes::from_slice(b"daemon-l25-regress");

    let c = LocalVaultClient::init_vgdb(
        &db_path,
        "slot1",
        &[LocalFactorInput::Password(&pw)],
        TEST_PASS_PARAMS,
        false,
    )
    .await
    .expect("init db");
    drop(c);

    let clipboard_backend = Arc::new(InMemoryClipboard::new());
    let server = DaemonServer::start_with_clipboard(
        DaemonConfig {
            runtime_dir: runtime_dir.clone(),
            default_idle_lock_secs: 900,
            default_clipboard_ttl_secs: 30,
            require_fips: false,
        },
        clipboard_backend.clone(),
    )
    .expect("start daemon");

    let mut human = DaemonClient::connect_human(&runtime_dir)
        .await
        .expect("connect human");
    let mut human2 = DaemonClient::connect_human(&runtime_dir)
        .await
        .expect("connect human2");

    // 1. DiscoverUnlockSlots populates `factors` hints.
    match human
        .request(&DaemonRequest::DiscoverUnlockSlots {
            db_path: db_path.clone(),
            litestream: false,
        })
        .await
        .expect("discover")
    {
        DaemonResponse::Slots(slots) => {
            assert_eq!(slots.len(), 1);
            assert_eq!(slots[0].factors.len(), 1);
            assert_eq!(slots[0].factors[0].factor_idx, 0);
        }
        other => panic!("unexpected discover: {other:?}"),
    }

    human
        .request(&DaemonRequest::UnlockDb {
            db_path: db_path.clone(),
            slot_id: None,
            idle_ttl_secs: None,
            litestream: false,
            require_fips: false,
            factors: vec![WireFactorInput::Password(SecretBytes::from_slice(
                pw.expose(),
            ))],
        })
        .await
        .expect("unlock");

    // 2. Undefined frame flags bits MUST be rejected on both sockets.
    let bad_flag_frame = human
        .send_raw_frame(
            Opcode::Ping as u16,
            FLAG_DAEMON_TOKEN | 0x0002,
            Some(server.daemon_token()),
            &[],
        )
        .await
        .expect("send bad flags");
    assert!(matches!(
        DaemonClient::decode_raw_response(&bad_flag_frame).expect_err("undefined flags rejected"),
        DaemonError::Protocol(_)
    ));

    // 3. Create Secret + Private Key items, and test PutItem update propagating disabled/expires_at/icon_id.
    let secret_payload = PayloadCodec::encode(&Payload::Secret(SecretBody::Opaque(
        SecretBytes::from_slice(b"exec-secret-val"),
    )))
    .expect("encode secret");
    let created_sec = match human
        .request(&DaemonRequest::PutSecret {
            db_path: db_path.clone(),
            vault_slug: "default".to_owned(),
            secret_id: None,
            folder_id: None,
            path: "app/db_pass".to_owned(),
            title: Some("DB Pass".to_owned()),
            tags: vec![],
            summary: None,
            icon_id: None,
            disabled: false,
            expires_at: None,
            payload_bytes: SecretBytes::from_slice(secret_payload.expose()),
            expected_row_version: None,
            key_meta: None,
            cert_meta: None,
        })
        .await
        .expect("PutItem secret")
    {
        DaemonResponse::PutSecretResult(it) => it,
        other => panic!("unexpected PutItem: {other:?}"),
    };

    let exp_ts = vaelguard_core::floor_micros(
        vaelguard_core::Timestamp::now_utc() + Duration::from_hours(24),
    )
    .expect("exp_ts");
    let put_toggle = match human
        .request(&DaemonRequest::PutSecret {
            db_path: db_path.clone(),
            vault_slug: "default".to_owned(),
            secret_id: Some(created_sec.id),
            folder_id: None,
            path: "app/db_pass".to_owned(),
            title: Some("DB Pass".to_owned()),
            tags: vec![],
            summary: None,
            icon_id: Some("key".to_owned()),
            disabled: true,
            expires_at: Some(exp_ts),
            payload_bytes: SecretBytes::from_slice(secret_payload.expose()),
            expected_row_version: Some(created_sec.row_version),
            key_meta: None,
            cert_meta: None,
        })
        .await
        .expect("PutItem update disabled+icon")
    {
        DaemonResponse::PutSecretResult(it) => it,
        other => panic!("unexpected PutItem update: {other:?}"),
    };
    assert!(put_toggle.disabled);
    assert!(put_toggle.expires_at.is_some());
    {
        use vaelguard_core::VaultStore as _;
        let checker =
            LocalVaultClient::unlock(&db_path, None, &[LocalFactorInput::Password(&pw)], false)
                .await
                .expect("checker unlock");
        let v = checker.get_vault_by_slug("default").await.expect("v");
        let raw_it = checker
            .store()
            .get_secret(checker.tenant_id(), v.id, created_sec.id)
            .await
            .expect("raw get_secret");
        assert_eq!(raw_it.icon_id.as_deref(), Some("key"));
        assert!(raw_it.disabled);
        assert_eq!(raw_it.expires_at, Some(exp_ts));
    }

    // Re-enable for AgentExec tests.
    human
        .request(&DaemonRequest::PutSecret {
            db_path: db_path.clone(),
            vault_slug: "default".to_owned(),
            secret_id: Some(created_sec.id),
            folder_id: None,
            path: "app/db_pass".to_owned(),
            title: Some("DB Pass".to_owned()),
            tags: vec![],
            summary: None,
            icon_id: None,
            disabled: false,
            expires_at: None,
            payload_bytes: secret_payload,
            expected_row_version: Some(put_toggle.row_version),
            key_meta: None,
            cert_meta: None,
        })
        .await
        .expect("re-enable secret");

    // Create a private Key item.
    let key_payload = PayloadCodec::encode(&Payload::Key(KeyBody {
        key_usage: KeyUsage::Signing,
        visibility: KeyVisibility::Private,
        algorithm: "ed25519".to_owned(),
        format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(b"super-private-key-material")),
    }))
    .expect("encode key");
    human
        .request(&DaemonRequest::PutSecret {
            db_path: db_path.clone(),
            vault_slug: "default".to_owned(),
            secret_id: None,
            folder_id: None,
            path: "app/priv_key".to_owned(),
            title: Some("Priv Key".to_owned()),
            tags: vec![],
            summary: None,
            icon_id: None,
            disabled: false,
            expires_at: None,
            payload_bytes: key_payload,
            expected_row_version: None,
            key_meta: Some(KeyMetaInputDto {
                key_usage: KeyUsage::Signing,
                key_kind: None,
                visibility: KeyVisibility::Private,
                algorithm: "ed25519".to_owned(),
                fingerprint: "c".repeat(64),
                public_blob: None,
                comment: None,
            }),
            cert_meta: None,
        })
        .await
        .expect("PutItem private key");

    // Wildcard `"*"` policy MUST NOT allow extracting private Key material!
    human
        .request(&DaemonRequest::PolicyUpsert {
            db_path: db_path.clone(),
            vault_slug: "default".to_owned(),
            policy: PolicyUpsertInput {
                id: None,
                name: "wildcard-policy".to_owned(),
                description: None,
                effect: GrantEffect::Allow,
                folder_id: None,
                include_subfolders: true,
                secret_id: None,
                path_pattern: Some("app/**".to_owned()),
                tag_key: None,
                tag_value: None,
                allowed_fields: vec!["*".to_owned()],
                can_use: true,
                can_read_meta: true,
                can_reveal: true,
                can_write: false,
                allowed_commands: vec![probe_bin_str.clone()],
                priority: 10,
                disabled: false,
            },
        })
        .await
        .expect("PolicyUpsert wildcard");

    let policies = match human
        .request(&DaemonRequest::PolicyList {
            db_path: db_path.clone(),
            vault_slug: "default".to_owned(),
            include_revoked: false,
        })
        .await
        .expect("PolicyList")
    {
        DaemonResponse::Policies(p) => p,
        other => panic!("unexpected PolicyList: {other:?}"),
    };
    let wildcard_pid = policies[0].id;

    let wildcard_tok = match human
        .request(&DaemonRequest::IssueAgentToken {
            db_path: db_path.clone(),
            vault_slug: "default".to_owned(),
            label: "wildcard-runner".to_owned(),
            policy_ids: vec![wildcard_pid],
            expires_at: None,
            max_uses: Some(20),
        })
        .await
        .expect("IssueAgentToken")
    {
        DaemonResponse::IssuedToken { raw_token, .. } => raw_token,
        other => panic!("unexpected IssueAgentToken: {other:?}"),
    };

    let mut agent = DaemonClient::connect_agent(&runtime_dir)
        .await
        .expect("connect agent");

    // 4. Wildcard `"*"` denies private key extraction via BOTH AgentReveal AND AgentExec!
    let rev_key_err = agent
        .request(&DaemonRequest::AgentReveal {
            db_path: db_path.clone(),
            vault_slug: "default".to_owned(),
            token: wildcard_tok.clone(),
            vg_uri: "vg://default/keys/app/priv_key".to_owned(),
        })
        .await
        .expect_err("wildcard '*' must deny private key AgentReveal");
    assert!(matches!(rev_key_err, DaemonError::Forbidden(_)));

    let exec_key_err = agent
        .request(&DaemonRequest::AgentExec {
            db_path: db_path.clone(),
            vault_slug: "default".to_owned(),
            token: wildcard_tok.clone(),
            bindings: vec![AgentEnvBinding {
                env_var: "PRIV_KEY".to_owned(),
                vg_uri: "vg://default/keys/app/priv_key".to_owned(),
            }],
            program: probe_bin_str.clone(),
            args: vec![],
            extra_env: vec![],
            cwd: None,
            timeout_secs: 10,
            require_fips: false,
        })
        .await
        .expect_err("wildcard '*' must deny private key AgentExec");
    assert!(matches!(exec_key_err, DaemonError::Forbidden(_)));

    // 5. Reject HOME and VGC_* in bindings and extra_env, and reject binding colliding with TZ.
    for (bad_env, extra) in [
        ("HOME", vec![]),
        ("VGC_TOKEN", vec![]),
        ("TZ", vec![]),
        ("DB_PASS", vec![("HOME".to_owned(), "/tmp".to_owned())]),
        ("DB_PASS", vec![("VGC_FOO".to_owned(), "bar".to_owned())]),
    ] {
        let err = agent
            .request(&DaemonRequest::AgentExec {
                db_path: db_path.clone(),
                vault_slug: "default".to_owned(),
                token: wildcard_tok.clone(),
                bindings: vec![AgentEnvBinding {
                    env_var: bad_env.to_owned(),
                    vg_uri: "vg://default/secrets/app/db_pass".to_owned(),
                }],
                program: probe_bin_str.clone(),
                args: vec![],
                extra_env: extra,
                cwd: None,
                timeout_secs: 10,
                require_fips: false,
            })
            .await
            .expect_err("HOME/VGC_/TZ collision must be rejected");
        assert!(matches!(
            err,
            DaemonError::Forbidden(_) | DaemonError::InvalidInput(_)
        ));
    }

    // 6. Concurrent daemon.sock request succeeds while AgentExec child is blocked waiting on release file!
    let ready_path = dir.path().join("exec-ready");
    let release_path = dir.path().join("exec-release");
    let ready_arg = ready_path.to_str().expect("utf8 ready_path").to_owned();
    let release_arg = release_path.to_str().expect("utf8 release_path").to_owned();
    let db_path_c = db_path.clone();
    let tok_c = wildcard_tok.clone();
    let prog_c = probe_bin_str.clone();
    let rt_dir_c = runtime_dir.clone();
    let exec_fut = tokio::spawn(async move {
        let mut ag = DaemonClient::connect_agent(&rt_dir_c)
            .await
            .expect("agent2");
        ag.request(&DaemonRequest::AgentExec {
            db_path: db_path_c,
            vault_slug: "default".to_owned(),
            token: tok_c,
            bindings: vec![AgentEnvBinding {
                env_var: "DB_PASS".to_owned(),
                vg_uri: "vg://default/secrets/app/db_pass".to_owned(),
            }],
            program: prog_c,
            args: vec!["--wait-file".to_owned(), ready_arg, release_arg],
            extra_env: vec![],
            cwd: None,
            timeout_secs: 10,
            require_fips: false,
        })
        .await
    });
    let ready_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !ready_path.exists() {
        assert!(
            tokio::time::Instant::now() < ready_deadline,
            "timed out waiting for AgentExec child ready file at {}",
            ready_path.display()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        !exec_fut.is_finished(),
        "AgentExec finished before ListVaults check could run"
    );
    let list_res = tokio::time::timeout(
        Duration::from_secs(2),
        human2.request(&DaemonRequest::ListVaults {
            db_path: db_path.clone(),
        }),
    )
    .await
    .expect("concurrent ListVaults timed out; state.unlocked lock was held across AgentExec child")
    .expect("concurrent ListVaults while AgentExec waits must succeed");
    assert!(matches!(list_res, DaemonResponse::Vaults(_)));
    assert!(
        !exec_fut.is_finished(),
        "AgentExec finished before release file was written"
    );
    std::fs::write(&release_path, b"go").expect("write release_path");
    let exec_wait_res = exec_fut.await.expect("join").expect("exec wait ok");
    assert!(matches!(exec_wait_res, DaemonResponse::ExecOutput(_)));

    // 7. >64 KiB (90 KiB) binary AgentExecOutput framing roundtrip!
    let big_out = match agent
        .request(&DaemonRequest::AgentExec {
            db_path: db_path.clone(),
            vault_slug: "default".to_owned(),
            token: wildcard_tok.clone(),
            bindings: vec![AgentEnvBinding {
                env_var: "DB_PASS".to_owned(),
                vg_uri: "vg://default/secrets/app/db_pass".to_owned(),
            }],
            program: probe_bin_str.clone(),
            args: vec!["--emit-bytes".to_owned(), "90000".to_owned()],
            extra_env: vec![],
            cwd: None,
            timeout_secs: 10,
            require_fips: false,
        })
        .await
        .expect(">64 KiB AgentExecOutput must frame cleanly")
    {
        DaemonResponse::ExecOutput(out) => out,
        other => panic!("unexpected big_out: {other:?}"),
    };
    assert_eq!(big_out.exit_code, Some(0));
    assert_eq!(big_out.stdout.len(), 90_000);
    assert!(!big_out.truncated);
    assert!(format!("{big_out:?}").contains("[redacted]"));

    // 8. Unauthenticated agent.sock call must NOT refresh idle time, and idle expiry is checked on access.
    server
        .set_unlocked_idle_ttl_for_test(&db_path, Duration::from_millis(80))
        .await
        .expect("set short ttl");
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(35)).await;
        let bad = agent
            .request(&DaemonRequest::AgentReadMeta {
                db_path: db_path.clone(),
                vault_slug: "default".to_owned(),
                token: SecretText::new("vgc_InvalidPrefx_badsecret"),
                vg_uri: "vg://default/secrets/app/db_pass".to_owned(),
            })
            .await
            .expect_err("unauth agent call must fail");
        assert!(matches!(bad, DaemonError::Forbidden(_)));
    }
    let locked_err = human
        .request(&DaemonRequest::ListVaults {
            db_path: db_path.clone(),
        })
        .await
        .expect_err("idle expired DB must lock on access despite unauth agent calls");
    assert!(matches!(
        locked_err,
        DaemonError::Locked(_)
            | DaemonError::NotFound(_)
            | DaemonError::Client(vaelguard_client::ClientError::Locked)
    ));

    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn milestone_l4_5a_daemon_exec_hardening_regressions() {
    use vaelguard_core::{
        Id, KeyBody, KeyBodyFormat, KeyUsage, KeyVisibility, VaultAgentPolicy, floor_micros,
    };
    use vaelguard_daemon::exec::{
        execute_agent_reveal, prepare_agent_exec, validate_target_env_var,
    };

    assert!(matches!(
        validate_target_env_var("RUSTC_WORKSPACE_WRAPPER"),
        Err(DaemonError::Forbidden(_))
    ));

    let dir = canonical_tempdir().expect("tempdir");
    let probe_bin = build_probe_binary(dir.path());
    let probe_bin_str = probe_bin.to_str().expect("utf8").to_owned();
    let db_path = dir.path().join("exec-hardening.vgdb");
    let pw = SecretBytes::from_slice(b"daemon-l4-5a-pass-2026");

    let client = LocalVaultClient::init_vgdb(
        &db_path,
        "primary",
        &[LocalFactorInput::Password(&pw)],
        TEST_PASS_PARAMS,
        false,
    )
    .await
    .expect("init_vgdb");
    let vault = client
        .get_vault_by_slug("default")
        .await
        .expect("default vault");

    let _key_item = client
        .create_secret_payload(
            vault.id,
            None,
            "app/priv",
            Some("Priv"),
            vec![],
            None,
            None,
            false,
            None,
            Payload::Key(KeyBody {
                key_usage: KeyUsage::Signing,
                visibility: KeyVisibility::Private,
                algorithm: "ed25519".to_owned(),
                format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(
                    b"actual-private-key-material",
                )),
            }),
            None,
            None,
        )
        .await
        .expect("create private key");
    let now = floor_micros(vaelguard_core::Timestamp::now_utc()).expect("now");
    let pol_id = Id::now_v7();
    client
        .upsert_agent_policy(&VaultAgentPolicy {
            id: pol_id,
            tenant_id: client.tenant_id(),
            vault_id: vault.id,
            name: "wildcard".to_owned(),
            description: None,
            effect: GrantEffect::Allow,
            folder_id: None,
            include_subfolders: true,
            secret_id: None,
            path_pattern: Some("app/**".to_owned()),
            tag_key: None,
            tag_value: None,
            allowed_fields: vec!["*".to_owned()],
            can_use: true,
            can_read_meta: true,
            can_reveal: true,
            can_write: false,
            allowed_commands: vec![probe_bin_str.clone()],
            priority: 10,
            disabled: false,
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 1,
        })
        .await
        .expect("upsert policy");
    let (_tok_rec, raw_tok) = client
        .issue_agent_token(vault.id, "agent", &[pol_id], None, Some(10))
        .await
        .expect("issue token");

    let blocked_binding = prepare_agent_exec(
        &client,
        "default",
        &raw_tok,
        &[AgentEnvBinding {
            env_var: "RUSTC_WORKSPACE_WRAPPER".to_owned(),
            vg_uri: "vg://default/keys/app/priv".to_owned(),
        }],
        &probe_bin_str,
        &[],
        &[],
        None,
        10,
    )
    .await
    .expect_err("RUSTC_WORKSPACE_WRAPPER binding must be rejected");
    assert!(matches!(blocked_binding, DaemonError::Forbidden(_)));

    let exec_err = prepare_agent_exec(
        &client,
        "default",
        &raw_tok,
        &[AgentEnvBinding {
            env_var: "PRIV_KEY".to_owned(),
            vg_uri: "vg://default/keys/app/priv".to_owned(),
        }],
        &probe_bin_str,
        &[],
        &[],
        None,
        10,
    )
    .await
    .expect_err("wildcard '*' must deny Private key");
    assert!(matches!(exec_err, DaemonError::Forbidden(_)));

    let rev_err = execute_agent_reveal(&client, "default", &raw_tok, "vg://default/keys/app/priv")
        .await
        .expect_err("wildcard '*' reveal must deny Private key");
    assert!(matches!(rev_err, DaemonError::Forbidden(_)));
}

#[tokio::test]
async fn daemon_vgdb1_fips_mode_status_timeouts_and_env_hardening() {
    use vaelguard_client::{InitVgdbOptions, VgdbContainerMode};
    use vaelguard_core::{Id, VaultAgentPolicy, floor_micros};
    use vaelguard_daemon::exec::{validate_extra_env_pair, validate_target_env_var};

    let tmp = canonical_tempdir().expect("tempdir");
    let probe_bin = build_probe_binary(tmp.path());
    let probe_bin_str = probe_bin.to_str().unwrap().to_owned();

    let fips_db = tmp.path().join("fips-daemon.vgdb");
    let std_db = tmp.path().join("std-daemon.vgdb");
    let rt_fips = tmp.path().join("rt-fips");
    let rt_std = tmp.path().join("rt-std");

    let pw = SecretBytes::from_slice(b"daemon-fips-pw-0001");
    let factors = [LocalFactorInput::Password(&pw)];

    let mut c_fips = LocalVaultClient::init_vgdb_with_options(
        &fips_db,
        "slot1",
        &factors,
        TEST_PASS_PARAMS,
        InitVgdbOptions {
            container: VgdbContainerMode::Vgdb1Fips,
            ..InitVgdbOptions::default()
        },
    )
    .await
    .expect("init fips db");
    let vault = c_fips
        .get_vault_by_slug("default")
        .await
        .expect("get default vault");
    let _sec_item = c_fips
        .create_secret_payload(
            vault.id,
            None,
            "app/api_key",
            Some("API Key"),
            vec![],
            None,
            None,
            false,
            None,
            Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(
                b"fips-exec-token-xyz",
            ))),
            None,
            None,
        )
        .await
        .expect("create secret");
    let now = floor_micros(vaelguard_core::Timestamp::now_utc()).unwrap();
    let pol_id = Id::now_v7();
    c_fips
        .upsert_agent_policy(&VaultAgentPolicy {
            id: pol_id,
            tenant_id: c_fips.tenant_id(),
            vault_id: vault.id,
            name: "exec-ok".to_owned(),
            description: None,
            effect: GrantEffect::Allow,
            folder_id: None,
            include_subfolders: true,
            secret_id: None,
            path_pattern: Some("app/**".to_owned()),
            tag_key: None,
            tag_value: None,
            allowed_fields: vec!["*".to_owned()],
            can_use: true,
            can_read_meta: true,
            can_reveal: false,
            can_write: false,
            allowed_commands: vec![probe_bin_str.clone()],
            priority: 10,
            disabled: false,
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 1,
        })
        .await
        .expect("upsert policy");
    let (_tok_rec, agent_tok) = c_fips
        .issue_agent_token(vault.id, "ci", &[pol_id], None, Some(10))
        .await
        .expect("issue agent token");
    c_fips.lock();
    drop(c_fips);

    let c_std = LocalVaultClient::init(&std_db, "slot1", &factors, TEST_PASS_PARAMS, false)
        .await
        .expect("init std db");
    drop(c_std);

    // 1. Strict `--fips` (`require_fips: true`) daemon rejects non-FIPS discovery & unlock, allows FIPS VGDB1.
    let fips_server = DaemonServer::start_with_clipboard(
        DaemonConfig {
            runtime_dir: rt_fips.clone(),
            default_idle_lock_secs: 600,
            default_clipboard_ttl_secs: 30,
            require_fips: true,
        },
        Arc::new(InMemoryClipboard::new()),
    )
    .expect("start fips daemon");

    let mut human = DaemonClient::connect_human_with_timeout(&rt_fips, Duration::from_millis(500))
        .await
        .expect("connect_human_with_timeout");

    let disc_err = human
        .request_with_timeout(
            &DaemonRequest::DiscoverUnlockSlots {
                db_path: std_db.clone(),
                litestream: false,
            },
            Duration::from_millis(500),
        )
        .await
        .expect_err("FIPS daemon must reject non-FIPS discovery");
    assert!(matches!(disc_err, DaemonError::FipsDisallowed(_)));

    let unl_err = human
        .request(&DaemonRequest::UnlockDb {
            db_path: std_db.clone(),
            slot_id: None,
            idle_ttl_secs: None,
            litestream: false,
            require_fips: false,
            factors: vec![WireFactorInput::Password(SecretBytes::from_slice(
                pw.expose(),
            ))],
        })
        .await
        .expect_err("FIPS daemon must reject non-FIPS unlock");
    assert!(matches!(unl_err, DaemonError::FipsDisallowed(_)));

    human
        .request(&DaemonRequest::UnlockDb {
            db_path: fips_db.clone(),
            slot_id: None,
            idle_ttl_secs: None,
            litestream: false,
            require_fips: true,
            factors: vec![WireFactorInput::Password(SecretBytes::from_slice(
                pw.expose(),
            ))],
        })
        .await
        .expect("FIPS daemon unlocks FIPS VGDB1");

    match human
        .request_with_timeout(&DaemonRequest::Ping, Duration::from_millis(500))
        .await
        .expect("ping")
    {
        DaemonResponse::Ping(st) => {
            assert!(st.fips_only);
            assert_eq!(st.dbs.len(), 1);
            assert!(st.dbs[0].fips_mode);
            assert!(st.dbs[0].is_vgdb1);
        }
        other => panic!("unexpected ping: {other:?}"),
    }

    // AgentExec works against unlocked FIPS VGDB1.
    let mut agent = DaemonClient::connect_agent(&rt_fips)
        .await
        .expect("connect agent");
    match agent
        .request(&DaemonRequest::AgentExec {
            db_path: fips_db.clone(),
            vault_slug: "default".to_owned(),
            token: agent_tok,
            bindings: vec![AgentEnvBinding {
                env_var: "DB_PASS".to_owned(),
                vg_uri: "vg://default/secrets/app/api_key".to_owned(),
            }],
            program: probe_bin_str.clone(),
            args: vec![],
            extra_env: vec![("TZ".to_owned(), "UTC".to_owned())],
            cwd: None,
            timeout_secs: 10,
            require_fips: true,
        })
        .await
        .expect("agent exec")
    {
        DaemonResponse::ExecOutput(out) => {
            assert_eq!(out.exit_code, Some(0));
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(stdout.contains("DB_PASS=fips-exec-token-xyz"));
        }
        other => panic!("unexpected exec output: {other:?}"),
    }

    drop(agent);
    drop(human);
    fips_server.shutdown().await;

    // 2. Non-FIPS daemon enforces explicit `require_fips: true` on UnlockDb & switches clipboard cleanly.
    let std_server = DaemonServer::start_with_clipboard(
        DaemonConfig {
            runtime_dir: rt_std.clone(),
            default_idle_lock_secs: 600,
            default_clipboard_ttl_secs: 30,
            require_fips: false,
        },
        Arc::new(InMemoryClipboard::new()),
    )
    .expect("start std daemon");
    let mut std_human = DaemonClient::connect_human(&rt_std)
        .await
        .expect("connect std human");
    let req_err = std_human
        .request(&DaemonRequest::UnlockDb {
            db_path: std_db.clone(),
            slot_id: None,
            idle_ttl_secs: None,
            litestream: false,
            require_fips: true,
            factors: vec![WireFactorInput::Password(SecretBytes::from_slice(
                pw.expose(),
            ))],
        })
        .await
        .expect_err("UnlockDb(require_fips=true) must reject non-FIPS DB");
    assert!(matches!(req_err, DaemonError::FipsDisallowed(_)));

    // Unlock FIPS DB on standard daemon & verify clipboard set still succeeds cleanly.
    std_human
        .request(&DaemonRequest::UnlockDb {
            db_path: fips_db,
            slot_id: None,
            idle_ttl_secs: None,
            litestream: false,
            require_fips: false,
            factors: vec![WireFactorInput::Password(SecretBytes::from_slice(
                pw.expose(),
            ))],
        })
        .await
        .expect("unlock fips db on std daemon");
    std_human
        .request(&DaemonRequest::ClipboardSet {
            secret: SecretText::from_utf8(b"hmac-sha256-clip").unwrap(),
            ttl_secs: Some(15),
        })
        .await
        .expect("clipboard copy after FIPS unlock");

    // AgentExec with `require_fips: true` MUST be rejected with FipsDisallowed on a non-FIPS unlocked DB!
    std_human
        .request(&DaemonRequest::UnlockDb {
            db_path: std_db.clone(),
            slot_id: None,
            idle_ttl_secs: None,
            litestream: false,
            require_fips: false,
            factors: vec![WireFactorInput::Password(SecretBytes::from_slice(
                pw.expose(),
            ))],
        })
        .await
        .expect("unlock std db on std daemon");
    let fips_human_err = std_human
        .request(&DaemonRequest::AgentExec {
            db_path: std_db.clone(),
            vault_slug: "default".to_owned(),
            token: SecretText::new("vgc_unused_for_fips_precheck"),
            bindings: vec![AgentEnvBinding {
                env_var: "DB_PASS".to_owned(),
                vg_uri: "vg://default/secrets/app/api_key".to_owned(),
            }],
            program: probe_bin_str.clone(),
            args: vec![],
            extra_env: vec![],
            cwd: None,
            timeout_secs: 10,
            require_fips: true,
        })
        .await
        .expect_err("AgentExec(require_fips=true) on daemon.sock must reject non-FIPS DB");
    assert!(
        matches!(fips_human_err, DaemonError::FipsDisallowed(_)),
        "expected FipsDisallowed, got: {fips_human_err:?}"
    );

    let mut std_agent = DaemonClient::connect_agent(&rt_std)
        .await
        .expect("connect std agent");
    let fips_exec_err = std_agent
        .request(&DaemonRequest::AgentExec {
            db_path: std_db.clone(),
            vault_slug: "default".to_owned(),
            token: SecretText::new("vgc_unused_for_fips_precheck"),
            bindings: vec![AgentEnvBinding {
                env_var: "DB_PASS".to_owned(),
                vg_uri: "vg://default/secrets/app/api_key".to_owned(),
            }],
            program: probe_bin_str,
            args: vec![],
            extra_env: vec![],
            cwd: None,
            timeout_secs: 10,
            require_fips: true,
        })
        .await
        .expect_err("AgentExec(require_fips=true) on agent.sock must reject non-FIPS DB");
    assert!(
        matches!(fips_exec_err, DaemonError::Forbidden(_)),
        "expected Forbidden (collapsed from FipsDisallowed on agent.sock), got: {fips_exec_err:?}"
    );
    drop(std_agent);

    drop(std_human);
    std_server.shutdown().await;

    // 3. `request_with_timeout` MUST bound hangs cleanly instead of blocking for 320s.
    #[cfg(unix)]
    let (stall_sock, accept_task) = {
        let stall_sock = tmp.path().join("stall.sock");
        let stall_listener = tokio::net::UnixListener::bind(&stall_sock).expect("bind stall sock");
        let accept_task = tokio::spawn(async move {
            let (_stream, _) = stall_listener.accept().await.expect("accept");
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        (stall_sock, accept_task)
    };
    #[cfg(windows)]
    let (stall_sock, accept_task) = {
        let stall_sock = human_socket_path(&tmp.path().join("stall_rt"));
        let server = tokio::net::windows::named_pipe::ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(&stall_sock)
            .expect("create stall named pipe");
        let accept_task = tokio::spawn(async move {
            let _ = server.connect().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        (stall_sock, accept_task)
    };
    let mut stall_client = DaemonClient::connect_human_with_token_timeout(
        &stall_sock,
        None,
        Duration::from_millis(200),
    )
    .await
    .expect("connect to stall sock");
    let start = std::time::Instant::now();
    let timeout_err = stall_client
        .request_with_timeout(&DaemonRequest::Ping, Duration::from_millis(80))
        .await
        .expect_err("stalled server must hit request_with_timeout");
    assert!(matches!(timeout_err, DaemonError::Timeout(_)));
    assert!(start.elapsed() < Duration::from_secs(2));
    accept_task.abort();

    // 4. Hardened exec.rs env rejections.
    for blocked in [
        "__VAELGUARD_EXPORTED",
        "__VAELGUARD_CUSTOM",
        "BASH_FUNC_myfn",
        "FPATH",
        "DOTNET_STARTUP_HOOKS",
        "COR_PROFILER",
        "CORECLR_PROFILER",
        "SHELL",
        "PWD",
        "OLDPWD",
        "SHLVL",
    ] {
        assert!(
            matches!(
                validate_target_env_var(blocked),
                Err(DaemonError::Forbidden(_))
            ),
            "expected Forbidden for {blocked}"
        );
    }
    assert!(matches!(
        validate_extra_env_pair("TZ", ":/etc/passwd"),
        Err(DaemonError::Forbidden(_))
    ));
    assert!(matches!(
        validate_extra_env_pair("TZ", "/etc/localtime"),
        Err(DaemonError::Forbidden(_))
    ));
    assert!(matches!(
        validate_extra_env_pair("TZ", "../etc/localtime"),
        Err(DaemonError::Forbidden(_))
    ));
    assert!(matches!(
        validate_extra_env_pair("TZ", "America\\Chicago"),
        Err(DaemonError::Forbidden(_))
    ));
    assert!(matches!(
        validate_extra_env_pair("LANG", "C.UTF-8\nEVIL=1"),
        Err(DaemonError::InvalidInput(_))
    ));
    assert!(matches!(
        validate_extra_env_pair("LANG", "C\x7F"),
        Err(DaemonError::InvalidInput(_))
    ));
    assert!(matches!(
        validate_extra_env_pair("LANG", "C\u{0085}"),
        Err(DaemonError::InvalidInput(_))
    ));
    assert!(validate_extra_env_pair("TZ", "America/Chicago").is_ok());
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
