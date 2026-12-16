//! End-to-end CLI tests for `vaelguard ssh-agent` against a live in-process
//! daemon (`DaemonServer`) and a live in-process Axum `vaelguard-server`.
//!
//! Covers leased local `.vgdb` sources (only `ssh` secrets are served —
//! never `login` secrets or top-level `vault_key` rows) and a remote
//! `ServerSealed` vault attached over `/api/v1`, including real Ed25519
//! signature verification of the ssh-agent wire response.
#![forbid(unsafe_code)]
#![cfg(unix)]
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines
)]

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::Value;
use tokio::net::TcpListener;
use vaelguard_client::{InMemoryClipboard, LocalVaultClient, RemoteClient};
use vaelguard_core::api::{
    CreateApiKeyRequestDto, CreateSecretDto, CreateVaultDto, WireSecretBytes,
};
use vaelguard_core::{KeyBodyFormat, KeyBytes, KeyKind, KeyUsage, SecretBytes, SecretText};
use vaelguard_daemon::{DaemonConfig, DaemonServer};
use vaelguard_seal::{LocalFactorInput, LocalPasswordParams};

const TEST_PASS_PARAMS: LocalPasswordParams = LocalPasswordParams {
    mem_kib: 19_456,
    time: 1,
    parallelism: 1,
};
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
const SSH_AGENT_FAILURE: u8 = 5;

fn vg_bin() -> &'static str {
    env!("CARGO_BIN_EXE_vaelguard")
}

fn run_cli(
    cfg_dir: &Path,
    data_dir: &Path,
    args: &[&str],
    envs: &[(&str, &str)],
    stdin_bytes: Option<&[u8]>,
) -> Output {
    let mut cmd = Command::new(vg_bin());
    cmd.args(args);
    cmd.env("VAELGUARD_CONFIG_DIR", cfg_dir);
    cmd.env("VAELGUARD_DATA_DIR", data_dir);
    cmd.env_remove("VAELGUARD_SERVER");
    cmd.env_remove("VAELGUARD_API_KEY");
    cmd.env_remove("VAELGUARD_LOCAL_DB");
    cmd.env_remove("VAELGUARD_VAULT");
    cmd.env_remove("VAELGUARD_RUNTIME_DIR");
    cmd.env_remove("VAELGUARD_FIPS");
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

/// Generate an OpenSSH Ed25519 private PEM + public line via the seal crate.
fn ssh_pair(tag: &str) -> (String, String) {
    let body =
        vaelguard_seal::generate_key(KeyKind::Ed25519, KeyUsage::Ssh, tag, false).expect("keygen");
    let KeyBodyFormat::Unified(material) = body.format else {
        panic!("expected unified ssh key material");
    };
    let pem = vaelguard_seal::encrypt_openssh_private_key_with_rounds(&material, None, 4, false)
        .expect("openssh pem")
        .to_string();
    let line = vaelguard_seal::derive_openssh_public_key_line(pem.as_bytes(), None, None, false)
        .expect("derive public line");
    (pem, line)
}

fn wire_blob_from_line(line: &str) -> Vec<u8> {
    let token = line
        .split_whitespace()
        .nth(1)
        .expect("public line blob token");
    B64.decode(token).expect("decode wire blob")
}

fn ssh_string(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + bytes.len());
    out.extend_from_slice(
        &u32::try_from(bytes.len())
            .expect("len fits u32")
            .to_be_bytes(),
    );
    out.extend_from_slice(bytes);
    out
}

fn read_ssh_string(payload: &[u8], pos: &mut usize) -> Vec<u8> {
    let len = usize::try_from(u32::from_be_bytes([
        payload[*pos],
        payload[*pos + 1],
        payload[*pos + 2],
        payload[*pos + 3],
    ]))
    .expect("ssh string len");
    *pos += 4;
    let out = payload[*pos..*pos + len].to_vec();
    *pos += len;
    out
}

/// Raw 32-byte Ed25519 public key extracted from an OpenSSH wire blob.
fn raw_pubkey_from_wire(wire: &[u8]) -> [u8; 32] {
    let mut pos = 0usize;
    let _alg = read_ssh_string(wire, &mut pos);
    let raw = read_ssh_string(wire, &mut pos);
    raw.try_into().expect("ed25519 raw pubkey")
}

fn agent_exchange(stream: &mut UnixStream, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(
        &u32::try_from(payload.len())
            .expect("len fits u32")
            .to_be_bytes(),
    );
    frame.extend_from_slice(payload);
    stream.write_all(&frame).expect("write ssh-agent frame");
    stream.flush().expect("flush ssh-agent frame");
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).expect("read ssh-agent len");
    let len = usize::try_from(u32::from_be_bytes(len_buf)).expect("len fits usize");
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).expect("read ssh-agent payload");
    buf
}

fn request_identities(stream: &mut UnixStream) -> Vec<(Vec<u8>, String)> {
    let payload = agent_exchange(stream, &[SSH_AGENTC_REQUEST_IDENTITIES]);
    assert_eq!(
        payload.first(),
        Some(&SSH_AGENT_IDENTITIES_ANSWER),
        "payload: {payload:?}"
    );
    let count = usize::try_from(u32::from_be_bytes([
        payload[1], payload[2], payload[3], payload[4],
    ]))
    .expect("count fits usize");
    let mut pos = 5usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let blob = read_ssh_string(&payload, &mut pos);
        let comment = String::from_utf8(read_ssh_string(&payload, &mut pos)).expect("comment");
        out.push((blob, comment));
    }
    assert_eq!(pos, payload.len(), "trailing bytes in identities answer");
    out
}

fn sign_request(stream: &mut UnixStream, wire: &[u8], data: &[u8]) -> Vec<u8> {
    let mut payload = vec![SSH_AGENTC_SIGN_REQUEST];
    payload.extend(ssh_string(wire));
    payload.extend(ssh_string(data));
    payload.extend_from_slice(&0u32.to_be_bytes());
    agent_exchange(stream, &payload)
}

/// Parse and cryptographically verify an Ed25519 `SSH_AGENT_SIGN_RESPONSE`.
fn verify_sign_response(payload: &[u8], wire: &[u8], data: &[u8]) {
    assert_eq!(
        payload.first(),
        Some(&SSH_AGENT_SIGN_RESPONSE),
        "expected sign response, got: {payload:?}"
    );
    let mut pos = 1usize;
    let sig_blob = read_ssh_string(payload, &mut pos);
    assert_eq!(pos, payload.len(), "trailing bytes in sign response");
    let mut inner = 0usize;
    let alg = String::from_utf8(read_ssh_string(&sig_blob, &mut inner)).expect("alg utf8");
    assert_eq!(alg, "ssh-ed25519");
    let raw = read_ssh_string(&sig_blob, &mut inner);
    assert_eq!(inner, sig_blob.len(), "trailing bytes in signature blob");
    assert_eq!(raw.len(), 64, "ed25519 signature must be 64 bytes");
    let verifying = ed25519_dalek::VerifyingKey::from_bytes(&raw_pubkey_from_wire(wire))
        .expect("verifying key");
    let sig = ed25519_dalek::Signature::from_bytes(
        &<[u8; 64]>::try_from(raw.as_slice()).expect("sig array"),
    );
    verifying
        .verify_strict(data, &sig)
        .expect("ssh-agent signature must verify strictly");
}

fn ssh_secret_create(key: &str, pem: &str) -> CreateSecretDto {
    CreateSecretDto {
        key: Some(key.to_owned()),
        create_missing_groups: true,
        secret_type: "ssh".to_owned(),
        value: Some(WireSecretBytes::new(SecretBytes::from_slice(
            pem.as_bytes(),
        ))),
        ..CreateSecretDto::default()
    }
}

#[test]
fn cli_ssh_agent_local_and_remote_e2e() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    let rt_dir = dir.path().join("rt");
    let db_path = dir.path().join("agent.vgdb");
    let pw_str = "cli-ssh-agent-passphrase-1";
    let pw = SecretBytes::from_slice(pw_str.as_bytes());

    let (local_pem, local_line) = ssh_pair("local@test");
    let local_wire = wire_blob_from_line(&local_line);
    let (remote_pem, remote_line) = ssh_pair("remote@test");
    let remote_wire = wire_blob_from_line(&remote_line);

    // Build a local .vgdb: one ssh secret, one login secret, and one
    // top-level vault_key (neither of the latter two may ever be served).
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(async {
        let client = LocalVaultClient::init_vgdb(
            &db_path,
            "slot1",
            &[LocalFactorInput::Password(&pw)],
            TEST_PASS_PARAMS,
            false,
        )
        .await
        .expect("init db");
        client
            .create_secret(ssh_secret_create("keys/ed", &local_pem))
            .await
            .expect("create local ssh secret");
        client
            .create_secret(CreateSecretDto {
                key: Some("app/login".to_owned()),
                create_missing_groups: true,
                secret_type: "login".to_owned(),
                value: Some(WireSecretBytes::new(SecretBytes::from_slice(
                    b"login-password-value",
                ))),
                ..CreateSecretDto::default()
            })
            .await
            .expect("create login secret");
        client
            .generate_and_store_key(
                "top-ssh-key",
                KeyKind::Ed25519,
                KeyUsage::Ssh,
                "top@vaelguard",
            )
            .await
            .expect("create top-level vault_key");
        drop(client);
    });

    // Start the split-socket daemon (ssh-agent enabled) in-process.
    let server = rt.block_on(async {
        DaemonServer::start_with_clipboard(
            DaemonConfig {
                runtime_dir: rt_dir.clone(),
                default_idle_lock_secs: 900,
                default_clipboard_ttl_secs: 30,
                require_fips: false,
                ssh_agent_enabled: true,
                ssh_agent_lease_ttl: Duration::from_mins(15),
            },
            Arc::new(InMemoryClipboard::new()),
        )
        .expect("start daemon")
    });
    let rt_str = rt_dir.to_str().unwrap();
    let db_str = db_path.to_str().unwrap();

    let cli = |args: &[&str]| -> Output {
        let mut full: Vec<&str> = vec!["--socket-dir", rt_str];
        full.extend_from_slice(args);
        run_cli(&cfg_dir, &data_dir, &full, &[("PW", pw_str)], None)
    };

    // Unlock the local .vgdb into the daemon via the CLI.
    let out = run_cli(
        &cfg_dir,
        &data_dir,
        &[
            "unlock",
            db_str,
            "--socket-dir",
            rt_str,
            "--password-env",
            "PW",
        ],
        &[("PW", pw_str)],
        None,
    );
    assert_ok(&out, "cli unlock into daemon");

    // `ssh-agent status` shows exactly the one local ssh identity.
    let out = cli(&["ssh-agent", "status", "--json"]);
    assert_ok(&out, "cli ssh-agent status");
    let status: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(status["enabled"], true);
    assert_eq!(status["local_identities"], 1);
    assert_eq!(status["remote_sessions"].as_array().unwrap().len(), 0);
    assert!(
        status["socket_path"]
            .as_str()
            .unwrap()
            .ends_with("ssh-agent.sock"),
        "socket path: {status}"
    );

    // `ssh-agent env` prints the POSIX export for SSH_AUTH_SOCK.
    let out = cli(&["ssh-agent", "env"]);
    assert_ok(&out, "cli ssh-agent env");
    let env_out = String::from_utf8(out.stdout).unwrap();
    assert!(
        env_out.starts_with("export SSH_AUTH_SOCK='") && env_out.contains("ssh-agent.sock"),
        "env output: {env_out}"
    );

    // `ssh-agent list` shows exactly the local ssh secret (not the login
    // secret and not the top-level vault_key).
    let out = cli(&["ssh-agent", "list", "--json"]);
    assert_ok(&out, "cli ssh-agent list (local)");
    let list: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(list.len(), 1, "list: {list:?}");
    assert_eq!(list[0]["algorithm"], "ssh-ed25519");
    assert_eq!(list[0]["key_bytes"], local_wire.len());
    assert!(
        list[0]["fingerprint"]
            .as_str()
            .unwrap()
            .starts_with("SHA256:"),
        "fingerprint: {list:?}"
    );

    // Direct OpenSSH wire protocol over ssh-agent.sock.
    let sock_path = rt_dir.join("ssh-agent.sock");
    let mut agent = UnixStream::connect(&sock_path).expect("connect ssh-agent.sock");
    agent
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set read timeout");
    let identities = request_identities(&mut agent);
    assert_eq!(identities.len(), 1, "identities: {identities:?}");
    assert_eq!(identities[0].0, local_wire);
    let data = b"local-cli-challenge";
    let payload = sign_request(&mut agent, &local_wire, data);
    verify_sign_response(&payload, &local_wire, data);

    // Revoking the lease drops identities to zero and fails signing closed.
    let out = cli(&["ssh-agent", "lease", "--ttl", "0"]);
    assert_ok(&out, "cli ssh-agent lease --ttl 0");
    let out = cli(&["ssh-agent", "status", "--json"]);
    assert_ok(&out, "cli ssh-agent status after lease revoke");
    let status: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(status["local_identities"], 0);
    let out = cli(&["ssh-agent", "list", "--json"]);
    assert_ok(&out, "cli ssh-agent list after lease revoke");
    let list: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(list.len(), 0);
    let payload = sign_request(&mut agent, &local_wire, b"challenge");
    assert_eq!(
        payload,
        vec![SSH_AGENT_FAILURE],
        "signing must fail closed after lease revoke"
    );

    // Refreshing the lease restores the local identity.
    let out = cli(&["ssh-agent", "lease", "--ttl", "900"]);
    assert_ok(&out, "cli ssh-agent lease --ttl 900");
    assert_eq!(request_identities(&mut agent).len(), 1);
    let data = b"local-cli-challenge-2";
    let payload = sign_request(&mut agent, &local_wire, data);
    verify_sign_response(&payload, &local_wire, data);

    // ------------------------------------------------------------------
    // Live in-process Axum vaelguard-server (ServerSealed vault).
    // ------------------------------------------------------------------
    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("server runtime");
    let (base_url, remote_vault_id, api_key) = server_rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let base_url = format!("http://127.0.0.1:{port}");
        let host = format!("127.0.0.1:{port}");
        let settings = vaelguard_server::Settings::new(dir.path().join("server.sqlite"))
            .with_instance_flavor(vaelguard_core::InstanceFlavor::Business)
            .with_key([0x77; 32])
            .with_admin("owner@example.com", "OwnerPassword#2026!")
            .with_initial_vault_kek(KeyBytes::new([62; 32]))
            .with_allowed_hosts([host])
            .with_allowed_origins([base_url.clone()]);
        let router = vaelguard_server::app_with(settings).await.unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let remote = RemoteClient::new(&base_url).unwrap();
        remote
            .sign_in("owner@example.com", &SecretText::new("OwnerPassword#2026!"))
            .await
            .unwrap();
        let issued = remote
            .create_api_key(&CreateApiKeyRequestDto {
                name: "cli ssh-agent e2e".into(),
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
        let api_key = issued.key.as_secret().clone();
        let vault = remote
            .create_vault(&CreateVaultDto {
                id: None,
                slug: "ssh-remote".into(),
                name: "SSH Remote".into(),
                description: None,
                vault_kind: Some(vaelguard_core::VaultKind::Shared),
                encryption_mode: None,
                current_inner_key_id: None,
                initial_slots: Vec::new(),
            })
            .await
            .unwrap();
        assert_eq!(
            vault.encryption_mode,
            vaelguard_core::EncryptionMode::ServerSealed,
            "remote vault must be ServerSealed"
        );
        remote
            .create_secret(vault.id, &ssh_secret_create("keys/remote-ed", &remote_pem))
            .await
            .unwrap();
        (base_url, vault.id, api_key)
    });

    // Attach the remote vault to the daemon ssh-agent via the CLI
    // (API key over stdin only, never as an argument).
    let vault_id_str = remote_vault_id.to_string();
    let mut stdin_key = api_key.as_str().as_bytes().to_vec();
    stdin_key.push(b'\n');
    let out = run_cli(
        &cfg_dir,
        &data_dir,
        &[
            "ssh-agent",
            "attach-remote",
            "--vault",
            &vault_id_str,
            "--url",
            &base_url,
            "--api-key-stdin",
            "--ttl",
            "300",
            "--socket-dir",
            rt_str,
        ],
        &[],
        Some(&stdin_key),
    );
    assert_ok(&out, "cli ssh-agent attach-remote");
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains(api_key.as_str()),
        "attach output must never echo the API key"
    );

    let out = cli(&["ssh-agent", "status", "--json"]);
    assert_ok(&out, "cli ssh-agent status after attach");
    let status: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(status["local_identities"], 1);
    let sessions = status["remote_sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1, "status: {status}");
    assert_eq!(sessions[0]["vault_id"], vault_id_str);
    assert_eq!(sessions[0]["base_url"], base_url);

    // `ssh-agent list` shows exactly the local + remote ssh secrets —
    // never the login secret or the top-level vault_key.
    let out = cli(&["ssh-agent", "list", "--json"]);
    assert_ok(&out, "cli ssh-agent list (local+remote)");
    let list: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(list.len(), 2, "list: {list:?}");
    let identities = request_identities(&mut agent);
    assert_eq!(identities.len(), 2, "identities: {identities:?}");
    let blobs: Vec<&Vec<u8>> = identities.iter().map(|(blob, _)| blob).collect();
    assert!(blobs.contains(&&local_wire), "local identity advertised");
    assert!(blobs.contains(&&remote_wire), "remote identity advertised");

    // Signing with the remote identity goes through the live server
    // ssh-sign endpoint and verifies cryptographically.
    let data = b"remote-cli-challenge";
    let payload = sign_request(&mut agent, &remote_wire, data);
    verify_sign_response(&payload, &remote_wire, data);

    // Detaching all remote sessions wipes the remote identity.
    let out = cli(&["ssh-agent", "detach-remote", "--all"]);
    assert_ok(&out, "cli ssh-agent detach-remote --all");
    let out = cli(&["ssh-agent", "status", "--json"]);
    assert_ok(&out, "cli ssh-agent status after detach");
    let status: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(status["remote_sessions"].as_array().unwrap().len(), 0);
    let identities = request_identities(&mut agent);
    assert_eq!(identities.len(), 1, "only the local identity remains");
    assert_eq!(identities[0].0, local_wire);
    let payload = sign_request(&mut agent, &remote_wire, b"challenge");
    assert_eq!(
        payload,
        vec![SSH_AGENT_FAILURE],
        "remote signing must fail closed after detach"
    );

    drop(agent);
    rt.block_on(server.shutdown());
    drop(server_rt);
}
