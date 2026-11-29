//! End-to-end integration tests for split-socket `vaelsguard-daemon`.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use tempfile::TempDir;
use vaelsguard_client::{ClipboardBackend, InMemoryClipboard, LocalVaultClient};
use vaelsguard_core::{
    GrantEffect, KeyBytes, Payload, PayloadCodec, SecretBody, SecretBytes, SecretText,
};
use vaelsguard_daemon::protocol::{AgentEnvBinding, PolicyUpsertInput};
use vaelsguard_daemon::{
    DaemonClient, DaemonConfig, DaemonError, DaemonRequest, DaemonResponse, DaemonServer,
    FLAG_DAEMON_TOKEN, Opcode, WireFactorInput, agent_socket_path, daemon_token_path,
    human_socket_path,
};
use vaelsguard_seal::{LocalFactorInput, LocalPasswordParams};

const TEST_PASS_PARAMS: LocalPasswordParams = LocalPasswordParams {
    mem_kib: 19_456,
    time: 1,
    parallelism: 1,
};

fn build_probe_binary(dir: &std::path::Path) -> PathBuf {
    let src_path = dir.join("probe.rs");
    let bin_path = dir.join("db-probe");
    std::fs::write(
        &src_path,
        r#"
fn main() {
    let pass = std::env::var("DB_PASS").unwrap_or_default();
    let custom = std::env::var("TZ").unwrap_or_default();
    let ld = std::env::var("LD_PRELOAD").is_ok();
    let vg = std::env::var("VAELSGUARD_DATA_DIR").is_ok();
    let leaked_tok = std::env::var("VGC_TOKEN").is_ok();
    println!("DB_PASS={pass}|TZ={custom}|LD={ld}|VG={vg}|TOK={leaked_tok}");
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
    let dir = TempDir::new().expect("tempdir");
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
        .request(&DaemonRequest::PutItem {
            db_path: db1_path.clone(),
            vault_slug: "default".to_owned(),
            item_id: None,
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
        DaemonResponse::PutItemResult(it) => it,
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
                item_id: None,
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
        DaemonRequest::RevealItem {
            db_path: db1_path.clone(),
            vault_slug: "default".to_owned(),
            item_id: created_item.id,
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
        DaemonResponse::ItemDetail(detail) => {
            assert_eq!(detail.item.path.as_str(), "prod/postgres/pass");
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

    // Hardened AgentExec rejects banned env var LD_PRELOAD or VAELSGUARD_*!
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
        })
        .await
        .expect_err("/bin/sh must be blocked");
    assert!(matches!(sh_err, DaemonError::Forbidden(_)));

    // Hardened AgentExec succeeds for canonical allowlisted probe_bin!
    // Injects DB_PASS and allows safe extra_env TZ, while clearing VAELSGUARD_*/LD_*.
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
    assert!(!human_socket_path(&runtime_dir).exists());
    assert!(!agent_socket_path(&runtime_dir).exists());
    assert!(!daemon_token_path(&runtime_dir).exists());
}
