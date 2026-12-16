//! End-to-end tests for the dedicated Mark 2 OpenSSH `ssh-agent` socket.
//!
//! Covers leased local `.vgdb` sources (Ed25519 + ECDSA P-256 `ssh` secrets,
//! excluding `login` secrets and top-level `vault_key`) and remote server
//! sources over a mock `/api/v1` HTTP server (never whole-secret `reveal`).

#![forbid(unsafe_code)]
#![cfg(unix)]

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::Mutex as TokioMutex;
use vaelguard_client::{InMemoryClipboard, LocalVaultClient};
use vaelguard_core::api::{
    Base64Bytes, CreateSecretDto, ListSecretsResponseDto, SecretDetailDto, SecretFieldDto,
    SecretSummaryDto, SshSignResponseDto, VaultDto, WireSecretBytes,
};
use vaelguard_core::{
    EncryptionMode, FieldTypeHint, Id, KeyKind, KeyUsage, SecretBytes, SecretText, VaultKind,
};
use vaelguard_daemon::protocol::SecretWriteInput;
use vaelguard_daemon::{
    DaemonClient, DaemonConfig, DaemonError, DaemonRequest, DaemonResponse, DaemonServer,
    SSH_AGENT_FAILURE, SSH_AGENT_IDENTITIES_ANSWER, SSH_AGENT_SIGN_RESPONSE,
    SSH_AGENTC_REQUEST_IDENTITIES, SSH_AGENTC_SIGN_REQUEST, WireFactorInput, read_ssh_agent_frame,
    ssh_agent_socket_path, write_ssh_agent_frame,
};
use vaelguard_seal::{LocalFactorInput, LocalPasswordParams};

const TEST_PASS_PARAMS: LocalPasswordParams = LocalPasswordParams {
    mem_kib: 19_456,
    time: 1,
    parallelism: 1,
};
const FIXED_TS: &str = "2026-01-01T00:00:00.000000Z";

fn canonical_tempdir() -> std::io::Result<tempfile::TempDir> {
    tempfile::tempdir()
}

/// Generate an OpenSSH private PEM + public line for `kind` via the seal crate.
fn ssh_pair(kind: KeyKind) -> (String, String) {
    let body = vaelguard_seal::generate_key(kind, KeyUsage::Ssh, "test@vaelguard", false)
        .expect("generate ssh key");
    let vaelguard_core::KeyBodyFormat::Unified(material) = body.format else {
        panic!("expected unified ssh key");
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

fn sign_request_payload(key_blob: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
    let mut payload = vec![SSH_AGENTC_SIGN_REQUEST];
    payload.extend(ssh_string(key_blob));
    payload.extend(ssh_string(data));
    payload.extend_from_slice(&flags.to_be_bytes());
    payload
}

/// Send one framed ssh-agent payload and return the response payload.
async fn agent_exchange(stream: &mut UnixStream, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(
        &u32::try_from(payload.len())
            .expect("len fits u32")
            .to_be_bytes(),
    );
    frame.extend_from_slice(payload);
    write_ssh_agent_frame(stream, &frame)
        .await
        .expect("write ssh-agent frame");
    let response = read_ssh_agent_frame(stream)
        .await
        .expect("read ssh-agent frame");
    response.to_vec()
}

fn parse_identities_answer(payload: &[u8]) -> Vec<(Vec<u8>, String)> {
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
        let blob = read_ssh_string(payload, &mut pos);
        let comment_bytes = read_ssh_string(payload, &mut pos);
        out.push((
            blob,
            String::from_utf8(comment_bytes).expect("comment utf8"),
        ));
    }
    assert_eq!(pos, payload.len(), "trailing bytes in identities answer");
    out
}

/// Parse a `SSH_AGENT_SIGN_RESPONSE` into `(alg, raw_sig_or_blob)`.
fn parse_sign_response(payload: &[u8]) -> (String, Vec<u8>) {
    assert_eq!(
        payload.first(),
        Some(&SSH_AGENT_SIGN_RESPONSE),
        "payload: {payload:?}"
    );
    let mut pos = 1usize;
    let sig_blob = read_ssh_string(payload, &mut pos);
    assert_eq!(pos, payload.len(), "trailing bytes in sign response");
    let mut inner = 0usize;
    let alg = String::from_utf8(read_ssh_string(&sig_blob, &mut inner)).expect("alg utf8");
    let raw = read_ssh_string(&sig_blob, &mut inner);
    assert_eq!(inner, sig_blob.len(), "trailing bytes in signature blob");
    (alg, raw)
}

async fn request_identities(stream: &mut UnixStream) -> Vec<(Vec<u8>, String)> {
    let payload = agent_exchange(stream, &[SSH_AGENTC_REQUEST_IDENTITIES]).await;
    parse_identities_answer(&payload)
}

async fn assert_agent_failure(stream: &mut UnixStream, payload: &[u8], label: &str) {
    let response = agent_exchange(stream, payload).await;
    assert_eq!(
        response,
        vec![SSH_AGENT_FAILURE],
        "{label} must fail closed"
    );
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

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn local_vgdb_ssh_agent_e2e() {
    let dir = canonical_tempdir().expect("tempdir");
    let runtime_dir = dir.path().join("run");
    let db_path = dir.path().join("agent.vgdb");
    let pw = SecretBytes::from_slice(b"ssh-agent-e2e-password-1");

    let (ed_pem, ed_line) = ssh_pair(KeyKind::Ed25519);
    let (p256_pem, p256_line) = ssh_pair(KeyKind::EcP256);
    let ed_wire = wire_blob_from_line(&ed_line);
    let p256_wire = wire_blob_from_line(&p256_line);

    // Build a local .vgdb: Ed25519 ssh, P-256 ssh, a login secret, and a
    // top-level vault_key (KeyUsage::Ssh) that must NEVER be served.
    {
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
            .create_secret(ssh_secret_create("keys/ed", &ed_pem))
            .await
            .expect("create ed ssh secret");
        client
            .create_secret(ssh_secret_create("keys/p256", &p256_pem))
            .await
            .expect("create p256 ssh secret");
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
    }

    let server = DaemonServer::start_with_clipboard(
        DaemonConfig {
            runtime_dir: runtime_dir.clone(),
            default_idle_lock_secs: 900,
            default_clipboard_ttl_secs: 30,
            require_fips: false,
            ssh_agent_enabled: true,
            ssh_agent_lease_ttl: Duration::from_mins(15),
        },
        Arc::new(InMemoryClipboard::new()),
    )
    .expect("start daemon");

    // ssh-agent socket exists with 0600 permissions inside the 0700 runtime dir.
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(ssh_agent_socket_path(&runtime_dir))
                .expect("ssh sock meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    let mut human = DaemonClient::connect_human(&runtime_dir)
        .await
        .expect("connect human");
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
        .expect("unlock db");

    // Status over human.sock + redacted Debug for attach credentials.
    let attach_req = DaemonRequest::SshAgentAttachRemote {
        base_url: "http://127.0.0.1:1".to_owned(),
        vault_id: Id::now_v7(),
        api_key: Some(SecretText::new("super-secret-api-key-value")),
        lease_ttl_secs: 900,
    };
    let attach_dbg = format!("{attach_req:?}");
    assert!(
        attach_dbg.contains("[redacted]"),
        "attach debug must redact: {attach_dbg}"
    );
    assert!(!attach_dbg.contains("super-secret-api-key-value"));
    assert!(
        !attach_dbg.contains("127.0.0.1:1"),
        "attach debug must redact base_url: {attach_dbg}"
    );

    let status = human.ssh_agent_status().await.expect("ssh-agent status");
    assert!(status.enabled);
    assert_eq!(status.socket_path, ssh_agent_socket_path(&runtime_dir));
    assert_eq!(status.local_identities, 2);
    assert_eq!(status.remote_sessions.len(), 0);

    // agent.sock must deny every SshAgent* control opcode.
    {
        let mut agent = DaemonClient::connect_agent(&runtime_dir)
            .await
            .expect("connect agent.sock");
        for req in [
            DaemonRequest::SshAgentStatus,
            DaemonRequest::SshAgentAttachRemote {
                base_url: "http://127.0.0.1:9".to_owned(),
                vault_id: Id::now_v7(),
                api_key: None,
                lease_ttl_secs: 60,
            },
            DaemonRequest::SshAgentDetachRemote { vault_id: None },
            DaemonRequest::SshAgentSetLease {
                db_path: Some(db_path.clone()),
                lease_ttl_secs: 0,
            },
        ] {
            let err = agent
                .request(&req)
                .await
                .expect_err("agent.sock must deny SshAgent* control opcodes");
            assert!(
                matches!(err, DaemonError::Forbidden(_)),
                "expected Forbidden on agent.sock, got {err:?}"
            );
        }
    }

    // Direct ssh-agent connection.
    let mut agent_stream = vaelguard_daemon::connect_ssh_agent(&runtime_dir)
        .await
        .expect("connect ssh-agent.sock");

    // REQUEST_IDENTITIES: exactly the 2 ssh secrets (not login, not vault_key).
    let identities = request_identities(&mut agent_stream).await;
    assert_eq!(identities.len(), 2, "identities: {identities:?}");
    let blobs: Vec<&Vec<u8>> = identities.iter().map(|(blob, _)| blob).collect();
    assert!(blobs.contains(&&ed_wire), "ed identity advertised");
    assert!(blobs.contains(&&p256_wire), "p256 identity advertised");

    // SIGN ed25519: deterministic structure matches sign_ssh_message exactly.
    let ed_data = b"challenge-ed-123";
    let payload = agent_exchange(
        &mut agent_stream,
        &sign_request_payload(&ed_wire, ed_data, 0),
    )
    .await;
    let (alg, raw) = parse_sign_response(&payload);
    assert_eq!(alg, "ssh-ed25519");
    assert_eq!(raw.len(), 64);
    let direct_ed =
        vaelguard_seal::sign_ssh_message(ed_pem.as_bytes(), None, &ed_line, ed_data, false)
            .expect("direct ed sign");
    assert_eq!(direct_ed.signature.len(), 4 + alg.len() + 4 + 64);
    {
        let mut pos = 1usize;
        let sig_blob = read_ssh_string(&payload, &mut pos);
        assert_eq!(sig_blob, direct_ed.signature);
    }

    // SIGN ECDSA P-256: raw blob carries mpint r || mpint s.
    let p256_data = b"challenge-p256-456";
    let payload = agent_exchange(
        &mut agent_stream,
        &sign_request_payload(&p256_wire, p256_data, 0),
    )
    .await;
    let (alg, raw_blob) = parse_sign_response(&payload);
    assert_eq!(alg, "ecdsa-sha2-nistp256");
    {
        let mut pos = 0usize;
        let r = read_ssh_string(&raw_blob, &mut pos);
        let s = read_ssh_string(&raw_blob, &mut pos);
        assert_eq!(pos, raw_blob.len());
        assert!((1..=33).contains(&r.len()) && (1..=33).contains(&s.len()));
        assert!(r.iter().any(|b| *b != 0) && s.iter().any(|b| *b != 0));
    }

    // Fail-closed cases: key mutation/lock/forwarding/unknown, bad flags,
    // empty data, over-long data, unknown key blob.
    assert_agent_failure(&mut agent_stream, &[17, 0, 1, 2], "ADD_IDENTITY").await;
    assert_agent_failure(&mut agent_stream, &[18, 0, 1, 2], "REMOVE_IDENTITY").await;
    assert_agent_failure(&mut agent_stream, &[19], "REMOVE_ALL_IDENTITIES").await;
    assert_agent_failure(&mut agent_stream, &[22, 0, 0, 0, 0], "LOCK").await;
    assert_agent_failure(&mut agent_stream, &[23, 0, 0, 0, 0], "UNLOCK").await;
    {
        let mut ext = vec![27u8];
        ext.extend(ssh_string(b"session-bind@openssh.com"));
        ext.extend(ssh_string(b"forwarding-attempt"));
        assert_agent_failure(&mut agent_stream, &ext, "EXTENSION session-bind").await;
    }
    assert_agent_failure(&mut agent_stream, &[255, 9, 9], "unknown opcode 255").await;
    assert_agent_failure(
        &mut agent_stream,
        &sign_request_payload(&ed_wire, b"challenge", 1),
        "non-zero flags",
    )
    .await;
    assert_agent_failure(
        &mut agent_stream,
        &sign_request_payload(&ed_wire, b"", 0),
        "empty data",
    )
    .await;
    assert_agent_failure(
        &mut agent_stream,
        &sign_request_payload(&ed_wire, &vec![b'A'; 65_537], 0),
        "data over 64 KiB",
    )
    .await;
    assert_agent_failure(
        &mut agent_stream,
        &sign_request_payload(&[9u8; 16], b"challenge", 0),
        "unknown key_blob",
    )
    .await;

    // Duplicate public_key across two ssh secrets fails closed on SIGN.
    let dup_summary = match human
        .request(&DaemonRequest::PutSecret {
            db_path: db_path.clone(),
            vault_slug: "default".to_owned(),
            write: SecretWriteInput::Create(ssh_secret_create("keys/ed-dup", &ed_pem)),
        })
        .await
        .expect("create duplicate ssh secret")
    {
        DaemonResponse::PutSecretResult(summary) => summary,
        other => panic!("unexpected PutSecret response: {other:?}"),
    };
    let identities = request_identities(&mut agent_stream).await;
    assert_eq!(
        identities.len(),
        3,
        "duplicate identity is listed: {identities:?}"
    );
    assert_agent_failure(
        &mut agent_stream,
        &sign_request_payload(&ed_wire, b"challenge", 0),
        "duplicate public_key sign",
    )
    .await;
    human
        .request(&DaemonRequest::DeleteSecret {
            db_path: db_path.clone(),
            vault_slug: "default".to_owned(),
            secret_id: dup_summary.id,
            expected_row_version: dup_summary.row_version,
            purge: true,
        })
        .await
        .expect("purge duplicate ssh secret");
    assert_eq!(request_identities(&mut agent_stream).await.len(), 2);

    // Lease revocation (0) drops identities and fails signing; refresh restores.
    human
        .ssh_agent_set_lease(Some(db_path.clone()), 0)
        .await
        .expect("revoke lease");
    assert_eq!(request_identities(&mut agent_stream).await.len(), 0);
    assert_agent_failure(
        &mut agent_stream,
        &sign_request_payload(&ed_wire, b"challenge", 0),
        "sign after lease revoke",
    )
    .await;
    human
        .ssh_agent_set_lease(Some(db_path.clone()), 900)
        .await
        .expect("refresh lease");
    assert_eq!(request_identities(&mut agent_stream).await.len(), 2);

    // Elapsed short lease expiry also drops identities.
    human
        .ssh_agent_set_lease(Some(db_path.clone()), 1)
        .await
        .expect("set 1s lease");
    assert_eq!(request_identities(&mut agent_stream).await.len(), 2);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert_eq!(request_identities(&mut agent_stream).await.len(), 0);
    assert_agent_failure(
        &mut agent_stream,
        &sign_request_payload(&p256_wire, b"challenge", 0),
        "sign after lease expiry",
    )
    .await;
    human
        .ssh_agent_set_lease(Some(db_path.clone()), 900)
        .await
        .expect("restore lease");

    // LockDb drops the lease/identities; re-unlock re-grants it.
    human
        .request(&DaemonRequest::LockDb {
            db_path: db_path.clone(),
        })
        .await
        .expect("LockDb");
    assert_eq!(request_identities(&mut agent_stream).await.len(), 0);
    assert_agent_failure(
        &mut agent_stream,
        &sign_request_payload(&ed_wire, b"challenge", 0),
        "sign after LockDb",
    )
    .await;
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
        .expect("re-unlock db");
    assert_eq!(request_identities(&mut agent_stream).await.len(), 2);

    // LockAll drops everything again.
    human
        .request(&DaemonRequest::LockAll)
        .await
        .expect("LockAll");
    assert_eq!(request_identities(&mut agent_stream).await.len(), 0);

    drop(agent_stream);
    drop(human);
    server.shutdown().await;
    assert!(!ssh_agent_socket_path(&runtime_dir).exists());
}

// ---------------------------------------------------------------------------
// Remote mock /api/v1 server
// ---------------------------------------------------------------------------

struct MockRemoteState {
    vault_id: Id,
    e2ee_vault_id: Id,
    secret_id: Id,
    pem: String,
    line: String,
    paths: Arc<TokioMutex<Vec<String>>>,
}

fn mock_vault_dto(vault_id: Id, encryption_mode: EncryptionMode) -> VaultDto {
    VaultDto {
        id: vault_id,
        scope_id: Id::now_v7(),
        slug: "default".to_owned(),
        name: "Mock Vault".to_owned(),
        description: None,
        vault_kind: VaultKind::Personal,
        encryption_mode,
        current_inner_key_id: Id::now_v7(),
        current_outer_key_id: None,
        rekey_required: false,
        sync_seq: 0,
        created_at: FIXED_TS.to_owned(),
        updated_at: FIXED_TS.to_owned(),
        deleted_at: None,
        row_version: 1,
    }
}

fn remote_summary(state: &MockRemoteState) -> SecretSummaryDto {
    SecretSummaryDto {
        id: state.secret_id,
        vault_id: state.vault_id,
        group_id: None,
        leaf_key: "ed-key".to_owned(),
        key: "ed-key".to_owned(),
        secret_type: "ssh".to_owned(),
        template_revision: 1,
        url: None,
        url_origin: None,
        username: Some("deploy".to_owned()),
        icon_id: None,
        sort_order: 0,
        tags: Vec::new(),
        disabled: false,
        expires_at: None,
        deleted_at: None,
        created_at: FIXED_TS.to_owned(),
        updated_at: FIXED_TS.to_owned(),
        row_version: 1,
    }
}

async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
) -> Option<(String, String, Vec<u8>)> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(header_end) = find_subsequence(&buf, b"\r\n\r\n") {
            let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            let content_length = header_text
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.trim()
                        .eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            if buf.len() >= header_end + 4 + content_length {
                let text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                let mut parts = text.split_whitespace();
                let method = parts.next()?.to_owned();
                let path = parts.next()?.to_owned();
                let body = buf[header_end + 4..header_end + 4 + content_length].to_vec();
                return Some((method, path, body));
            }
        }
        if buf.len() > 1_048_576 {
            break;
        }
    }
    None
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

async fn write_http_json(stream: &mut tokio::net::TcpStream, status: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
}

async fn handle_mock_connection(mut stream: tokio::net::TcpStream, state: Arc<MockRemoteState>) {
    let Some((method, raw_path, body)) = read_http_request(&mut stream).await else {
        return;
    };
    state
        .paths
        .lock()
        .await
        .push(format!("{method} {raw_path}"));
    let path = raw_path.split('?').next().unwrap_or(&raw_path).to_owned();
    let vault_seg = format!("/api/v1/vaults/{}/secrets", state.vault_id);
    let secret_seg = format!("{vault_seg}/{}", state.secret_id);

    if method == "GET" && path == format!("/api/v1/vaults/{}", state.vault_id) {
        let dto = mock_vault_dto(state.vault_id, EncryptionMode::ServerSealed);
        let json = serde_json::to_vec(&dto).expect("encode vault");
        write_http_json(&mut stream, "200 OK", &json).await;
        return;
    }
    if method == "GET" && path == format!("/api/v1/vaults/{}", state.e2ee_vault_id) {
        let dto = mock_vault_dto(state.e2ee_vault_id, EncryptionMode::ClientE2eeDouble);
        let json = serde_json::to_vec(&dto).expect("encode e2ee vault");
        write_http_json(&mut stream, "200 OK", &json).await;
        return;
    }
    if method == "POST" && path == format!("{secret_seg}/ssh-sign") {
        let value: serde_json::Value =
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
        let data_b64 = value
            .get("data")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let data = B64.decode(data_b64).unwrap_or_default();
        match vaelguard_seal::sign_ssh_message(
            state.pem.as_bytes(),
            None,
            &state.line,
            &data,
            false,
        ) {
            Ok(output) => {
                let dto = SshSignResponseDto {
                    signature: Base64Bytes(output.signature),
                    public_key: Base64Bytes(output.public_key),
                };
                let json = serde_json::to_vec(&dto).expect("encode ssh-sign response");
                write_http_json(&mut stream, "200 OK", &json).await;
            }
            Err(_) => write_http_json(&mut stream, "400 Bad Request", b"{}").await,
        }
        return;
    }
    if method == "POST" && path == format!("{secret_seg}/fields/public_key/reveal") {
        let json = serde_json::json!({ "value": state.line }).to_string();
        write_http_json(&mut stream, "200 OK", json.as_bytes()).await;
        return;
    }
    if method == "GET" && path == secret_seg {
        let detail = SecretDetailDto {
            secret: remote_summary(&state),
            fields: vec![SecretFieldDto {
                name: "public_key".to_owned(),
                label: Some("Public Key".to_owned()),
                type_hint: FieldTypeHint::SshPublicKey,
                encrypted: false,
                ..SecretFieldDto::default()
            }],
            attachments: Vec::new(),
        };
        let json = serde_json::to_vec(&detail).expect("encode detail");
        write_http_json(&mut stream, "200 OK", &json).await;
        return;
    }
    if method == "GET" && path == vault_seg {
        let list = ListSecretsResponseDto {
            secrets: vec![remote_summary(&state)],
        };
        let json = serde_json::to_vec(&list).expect("encode list");
        write_http_json(&mut stream, "200 OK", &json).await;
        return;
    }
    write_http_json(&mut stream, "404 Not Found", b"{}").await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn remote_ssh_agent_e2e_via_mock_api() {
    let (pem, line) = ssh_pair(KeyKind::Ed25519);
    let wire = wire_blob_from_line(&line);
    let state = Arc::new(MockRemoteState {
        vault_id: Id::now_v7(),
        e2ee_vault_id: Id::now_v7(),
        secret_id: Id::now_v7(),
        pem: pem.clone(),
        line: line.clone(),
        paths: Arc::new(TokioMutex::new(Vec::new())),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let port = listener.local_addr().expect("local addr").port();
    let mock_state = Arc::clone(&state);
    let mock_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let conn_state = Arc::clone(&mock_state);
            tokio::spawn(handle_mock_connection(stream, conn_state));
        }
    });
    let base_url = format!("http://127.0.0.1:{port}");

    let dir = canonical_tempdir().expect("tempdir");
    let runtime_dir = dir.path().join("run-remote");
    let server = DaemonServer::start_with_clipboard(
        DaemonConfig {
            runtime_dir: runtime_dir.clone(),
            default_idle_lock_secs: 900,
            default_clipboard_ttl_secs: 30,
            require_fips: false,
            ssh_agent_enabled: true,
            ssh_agent_lease_ttl: Duration::from_mins(15),
        },
        Arc::new(InMemoryClipboard::new()),
    )
    .expect("start daemon");

    let mut human = DaemonClient::connect_human(&runtime_dir)
        .await
        .expect("connect human");

    // TTL 0 attach is rejected; valid attach succeeds.
    let ttl_err = human
        .request(&DaemonRequest::SshAgentAttachRemote {
            base_url: base_url.clone(),
            vault_id: state.vault_id,
            api_key: Some(SecretText::new("test-api-key-123")),
            lease_ttl_secs: 0,
        })
        .await
        .expect_err("attach with ttl 0 must fail");
    assert!(
        matches!(ttl_err, DaemonError::InvalidInput(_)),
        "got {ttl_err:?}"
    );

    // TTL above the 86400 bound is rejected outright (no silent clamp).
    let oversized_ttl_err = human
        .request(&DaemonRequest::SshAgentAttachRemote {
            base_url: base_url.clone(),
            vault_id: state.vault_id,
            api_key: None,
            lease_ttl_secs: 86_401,
        })
        .await
        .expect_err("attach with ttl > 86400 must fail");
    assert!(
        matches!(oversized_ttl_err, DaemonError::InvalidInput(_)),
        "got {oversized_ttl_err:?}"
    );

    // A ClientE2eeDouble vault must be rejected: the server prerequisite
    // check fetches the vault and refuses non-ServerSealed modes.
    let e2ee_err = human
        .ssh_agent_attach_remote(
            &base_url,
            state.e2ee_vault_id,
            Some(SecretText::new("test-api-key-123")),
            900,
        )
        .await
        .expect_err("attach of ClientE2eeDouble vault must be rejected");
    assert!(
        matches!(e2ee_err, DaemonError::InvalidInput(_)),
        "got {e2ee_err:?}"
    );
    assert_eq!(
        human
            .ssh_agent_status()
            .await
            .expect("status after e2ee rejection")
            .remote_sessions
            .len(),
        0
    );

    human
        .ssh_agent_attach_remote(
            &base_url,
            state.vault_id,
            Some(SecretText::new("test-api-key-123")),
            900,
        )
        .await
        .expect("attach remote");
    let status = human.ssh_agent_status().await.expect("status");
    assert!(status.enabled);
    assert_eq!(status.local_identities, 0);
    assert_eq!(status.remote_sessions.len(), 1);
    assert_eq!(status.remote_sessions[0].vault_id, state.vault_id);
    assert_eq!(status.remote_sessions[0].base_url, base_url);

    let mut agent_stream = vaelguard_daemon::connect_ssh_agent(&runtime_dir)
        .await
        .expect("connect ssh-agent.sock");
    let identities = request_identities(&mut agent_stream).await;
    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0].0, wire);

    // Signing goes through /ssh-sign and returns a valid wire response.
    let sign_data = b"remote-challenge-789";
    let payload = agent_exchange(
        &mut agent_stream,
        &sign_request_payload(&wire, sign_data, 0),
    )
    .await;
    let (alg, raw) = parse_sign_response(&payload);
    assert_eq!(alg, "ssh-ed25519");
    assert_eq!(raw.len(), 64);
    let direct = vaelguard_seal::sign_ssh_message(pem.as_bytes(), None, &line, sign_data, false)
        .expect("direct sign");
    {
        let mut pos = 1usize;
        assert_eq!(read_ssh_string(&payload, &mut pos), direct.signature);
    }

    // Paths: /ssh-sign hit; whole-secret /reveal NEVER called; no ~mount.
    {
        let paths = state.paths.lock().await;
        assert!(
            paths.iter().any(|p| p.contains("/ssh-sign")),
            "ssh-sign must be recorded: {paths:?}"
        );
        let whole_reveal = format!("/secrets/{}/reveal", state.secret_id);
        assert!(
            !paths.iter().any(|p| p.contains(&whole_reveal)),
            "whole-secret reveal must never be called: {paths:?}"
        );
        assert!(
            !paths.iter().any(|p| p.contains("/~")),
            "remote mount must never be used: {paths:?}"
        );
    }

    // Detach wipes the session: identities drop to 0 and signing fails closed.
    human
        .ssh_agent_detach_remote(Some(state.vault_id))
        .await
        .expect("detach remote");
    assert_eq!(request_identities(&mut agent_stream).await.len(), 0);
    assert_agent_failure(
        &mut agent_stream,
        &sign_request_payload(&wire, b"challenge", 0),
        "sign after detach",
    )
    .await;

    // Short lease expiry behaves the same.
    human
        .ssh_agent_attach_remote(&base_url, state.vault_id, None, 1)
        .await
        .expect("re-attach with 1s lease");
    assert_eq!(request_identities(&mut agent_stream).await.len(), 1);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert_eq!(request_identities(&mut agent_stream).await.len(), 0);
    assert_agent_failure(
        &mut agent_stream,
        &sign_request_payload(&wire, b"challenge", 0),
        "sign after remote lease expiry",
    )
    .await;
    let status = human.ssh_agent_status().await.expect("status after expiry");
    assert_eq!(status.remote_sessions.len(), 0);

    drop(agent_stream);
    drop(human);
    server.shutdown().await;
    mock_task.abort();

    // Final path audit after every operation.
    let paths = state.paths.lock().await;
    let whole_reveal = format!("/secrets/{}/reveal", state.secret_id);
    assert!(
        !paths.iter().any(|p| p.contains(&whole_reveal)),
        "paths: {paths:?}"
    );
}
