//! `vaelguard ssh-agent ...` — dedicated OpenSSH ssh-agent control commands.
//!
//! The daemon serves a strict OpenSSH `ssh-agent` socket (`ssh-agent.sock`)
//! alongside the human control channel (`daemon.sock`). `status`/`attach-remote`/
//! `detach-remote`/`lease` go over the human channel; `list` speaks the OpenSSH
//! wire protocol directly and only ever handles public key blobs.

use std::path::PathBuf;

use base64::Engine as _;
use clap::ArgMatches;
use serde::Serialize;
use vaelguard::error::CliError;
use vaelguard_core::Id;
#[cfg(unix)]
use vaelguard_daemon::ssh_agent_socket_path;
use vaelguard_daemon::{DaemonClient, SshAgentStatus};

use crate::commands::resolve_runtime_dir;
use crate::factors::{MAX_PASSWORD_STDIN_BYTES, read_env_secret_text, read_stdin_text};
use crate::output::emit;

#[derive(Serialize)]
struct SshAgentStatusOut {
    socket_path: String,
    enabled: bool,
    local_identities: usize,
    remote_sessions: Vec<RemoteSessionOut>,
}

#[derive(Serialize)]
struct RemoteSessionOut {
    vault_id: Id,
    base_url: String,
    expires_at_unix_secs: u64,
}

#[derive(Serialize)]
struct SshAgentIdentityOut {
    algorithm: String,
    comment: String,
    fingerprint: String,
    key_bytes: usize,
}

/// Handle `vaelguard ssh-agent <subcommand>`.
#[allow(clippy::too_many_lines)]
pub async fn handle(root: &ArgMatches, sub: &ArgMatches, json: bool) -> Result<(), CliError> {
    match sub.subcommand() {
        Some(("status", _)) => {
            let runtime_dir = resolve_runtime_dir(root)?;
            let mut client = DaemonClient::connect_human(&runtime_dir).await?;
            let status: SshAgentStatus = client.ssh_agent_status().await?;
            let out = SshAgentStatusOut {
                socket_path: status.socket_path.display().to_string(),
                enabled: status.enabled,
                local_identities: status.local_identities,
                remote_sessions: status
                    .remote_sessions
                    .iter()
                    .map(|s| RemoteSessionOut {
                        vault_id: s.vault_id,
                        base_url: s.base_url.clone(),
                        expires_at_unix_secs: s.expires_at_unix_secs,
                    })
                    .collect(),
            };
            emit(json, &out, |v| {
                println!(
                    "ssh-agent: enabled={} socket={} local_identities={}",
                    v.enabled, v.socket_path, v.local_identities
                );
                for s in &v.remote_sessions {
                    println!(
                        "  remote vault={} url={} expires_at_unix={}",
                        s.vault_id, s.base_url, s.expires_at_unix_secs
                    );
                }
            })
        }
        Some(("env", _)) => {
            #[cfg(not(unix))]
            {
                Err(CliError::Client(
                    vaelguard_client::ClientError::Unsupported(
                        "ssh-agent env requires Unix sockets",
                    ),
                ))
            }
            #[cfg(unix)]
            {
                let runtime_dir = resolve_runtime_dir(root)?;
                let path = ssh_agent_socket_path(&runtime_dir);
                let quoted = posix_single_quote(&path)?;
                println!("export SSH_AUTH_SOCK={quoted}");
                Ok(())
            }
        }
        Some(("list", _)) => handle_list(root, json).await,
        Some(("attach-remote", args)) => handle_attach_remote(root, args, json).await,
        Some(("detach-remote", args)) => {
            let vault_id = parse_optional_vault(args)?;
            let all = args.get_flag("all");
            if vault_id.is_some() == all {
                return Err(CliError::InvalidArgs(
                    "specify exactly one of --vault <id> or --all".to_owned(),
                ));
            }
            let runtime_dir = resolve_runtime_dir(root)?;
            let mut client = DaemonClient::connect_human(&runtime_dir).await?;
            client.ssh_agent_detach_remote(vault_id).await?;
            emit(json, &serde_json::json!({"detached": true}), |_| {
                if all {
                    println!("Detached all remote ssh-agent sessions");
                } else {
                    println!("Detached remote ssh-agent session for vault {vault_id:?}");
                }
            })
        }
        Some(("lease", args)) => {
            let ttl = args
                .get_one::<u64>("ttl")
                .copied()
                .ok_or_else(|| CliError::InvalidArgs("--ttl is required".to_owned()))?;
            if ttl > 86_400 {
                return Err(CliError::InvalidArgs(
                    "--ttl must be within 0..=86400 seconds".to_owned(),
                ));
            }
            let db_path: Option<PathBuf> =
                match args.get_one::<PathBuf>("db") {
                    Some(p) => Some(std::fs::canonicalize(p).map_err(|_| {
                        CliError::InvalidArgs("--db path does not exist".to_owned())
                    })?),
                    None => None,
                };
            let runtime_dir = resolve_runtime_dir(root)?;
            let mut client = DaemonClient::connect_human(&runtime_dir).await?;
            client.ssh_agent_set_lease(db_path, ttl).await?;
            emit(json, &serde_json::json!({"lease_ttl_secs": ttl}), |_| {
                if ttl == 0 {
                    println!("Revoked ssh-agent lease");
                } else {
                    println!("Set ssh-agent lease ttl={ttl}s");
                }
            })
        }
        _ => Err(CliError::InvalidArgs(
            "unknown ssh-agent subcommand".to_owned(),
        )),
    }
}

/// Quote `path` as a POSIX single-quoted shell token (`'...'` with `'\''` escapes).
#[allow(dead_code)]
fn posix_single_quote(path: &std::path::Path) -> Result<String, CliError> {
    let raw = path.to_str().ok_or_else(|| {
        CliError::InvalidArgs("ssh-agent socket path is not valid UTF-8".to_owned())
    })?;
    if raw
        .chars()
        .any(|c| c.is_control() || c == '\n' || c == '\r')
    {
        return Err(CliError::InvalidArgs(
            "ssh-agent socket path contains control characters".to_owned(),
        ));
    }
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for c in raw.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    Ok(out)
}

fn parse_optional_vault(args: &ArgMatches) -> Result<Option<Id>, CliError> {
    match args.get_one::<String>("vault") {
        Some(raw) => Ok(Some(Id::parse_str(raw).map_err(|_| {
            CliError::InvalidArgs("invalid --vault UUID".to_owned())
        })?)),
        None => Ok(None),
    }
}

async fn handle_attach_remote(
    root: &ArgMatches,
    args: &ArgMatches,
    json: bool,
) -> Result<(), CliError> {
    let vault_id = parse_optional_vault(args)?
        .ok_or_else(|| CliError::InvalidArgs("--vault <id> is required".to_owned()))?;
    let base_url = match args.get_one::<String>("url") {
        Some(u) => u.clone(),
        None => root.get_one::<String>("server").cloned().ok_or_else(|| {
            CliError::InvalidArgs("--url or --server (VAELGUARD_SERVER) is required".to_owned())
        })?,
    };
    let ttl = args.get_one::<u64>("ttl").copied().unwrap_or(900);
    if !(1..=86_400).contains(&ttl) {
        return Err(CliError::InvalidArgs(
            "--ttl must be within 1..=86400 seconds".to_owned(),
        ));
    }
    // The env-var name comes from the global --api-key / --api-key-env flag
    // (whose value is an env var NAME, never a raw key). A raw API key is
    // never accepted as a CLI argument value.
    let api_key_env = root.get_one::<String>("api-key");
    let api_key_stdin = args.get_flag("api-key-stdin");
    if usize::from(api_key_env.is_some()) + usize::from(api_key_stdin) != 1 {
        return Err(CliError::InvalidArgs(
            "specify exactly one of --api-key-env <VAR> (global) or --api-key-stdin (raw API keys are never accepted as arguments)"
                .to_owned(),
        ));
    }
    let api_key = if let Some(var) = api_key_env {
        read_env_secret_text(var)?
    } else {
        read_stdin_text(true, MAX_PASSWORD_STDIN_BYTES)?
    };
    let runtime_dir = resolve_runtime_dir(root)?;
    let mut client = DaemonClient::connect_human(&runtime_dir).await?;
    client
        .ssh_agent_attach_remote(&base_url, vault_id, Some(api_key), ttl)
        .await?;
    // Never echo the API key or base URL credentials back.
    emit(
        json,
        &serde_json::json!({"attached": true, "vault_id": vault_id, "ttl_secs": ttl}),
        |_| println!("Attached remote vault {vault_id} to ssh-agent (ttl={ttl}s)"),
    )
}

#[cfg(unix)]
async fn handle_list(root: &ArgMatches, json: bool) -> Result<(), CliError> {
    use tokio::io::AsyncWriteExt as _;

    let runtime_dir = resolve_runtime_dir(root)?;
    // `vaelguard_daemon::connect_ssh_agent` is the Unix-only free helper.
    let mut stream = vaelguard_daemon::client::connect_ssh_agent(&runtime_dir).await?;

    // SSH_AGENTC_REQUEST_IDENTITIES (11) with no body, framed as
    // uint32be length || payload.
    let mut frame = Vec::with_capacity(5);
    frame.extend_from_slice(&1u32.to_be_bytes());
    frame.push(vaelguard_daemon::SSH_AGENTC_REQUEST_IDENTITIES);
    stream.write_all(&frame).await.map_err(|_| {
        CliError::Daemon(vaelguard_daemon::DaemonError::Io(
            "failed writing ssh-agent request",
        ))
    })?;
    stream.flush().await.map_err(|_| {
        CliError::Daemon(vaelguard_daemon::DaemonError::Io(
            "failed flushing ssh-agent request",
        ))
    })?;

    let payload = vaelguard_daemon::read_ssh_agent_frame(&mut stream).await?;
    let identities = parse_identities_answer(&payload)?;
    emit(json, &identities, |list| {
        if list.is_empty() {
            println!("No ssh-agent identities.");
        }
        for id in list {
            println!(
                "{}\t{}\t{} ({} bytes)",
                id.algorithm, id.fingerprint, id.comment, id.key_bytes
            );
        }
    })
}

#[cfg(not(unix))]
async fn handle_list(_root: &ArgMatches, _json: bool) -> Result<(), CliError> {
    Err(CliError::Client(
        vaelguard_client::ClientError::Unsupported("ssh-agent list requires Unix sockets"),
    ))
}

/// Parse an `SSH_AGENT_IDENTITIES_ANSWER` payload (bounded; public blobs only).
fn parse_identities_answer(payload: &[u8]) -> Result<Vec<SshAgentIdentityOut>, CliError> {
    let err = || CliError::InvalidArgs("malformed ssh-agent identities answer".to_owned());
    if payload.len() < 5 || payload[0] != vaelguard_daemon::SSH_AGENT_IDENTITIES_ANSWER {
        return Err(err());
    }
    let count = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]) as usize;
    if count > vaelguard_daemon::MAX_SSH_AGENT_IDENTITIES {
        return Err(err());
    }
    let mut pos = 5usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let blob = read_ssh_string(payload, &mut pos).ok_or_else(err)?;
        if blob.is_empty() || blob.len() > vaelguard_daemon::MAX_SSH_AGENT_KEY_BLOB_BYTES {
            return Err(err());
        }
        let comment_bytes = read_ssh_string(payload, &mut pos).ok_or_else(err)?;
        let comment = String::from_utf8_lossy(comment_bytes).into_owned();
        let algorithm = ssh_blob_algorithm(blob);
        out.push(SshAgentIdentityOut {
            algorithm,
            comment,
            fingerprint: ssh_fingerprint(blob),
            key_bytes: blob.len(),
        });
    }
    if pos != payload.len() {
        return Err(err());
    }
    Ok(out)
}

fn read_ssh_string<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    if buf.len().saturating_sub(*pos) < 4 {
        return None;
    }
    let len = u32::from_be_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]) as usize;
    *pos += 4;
    if buf.len().saturating_sub(*pos) < len {
        return None;
    }
    let slice = &buf[*pos..*pos + len];
    *pos += len;
    Some(slice)
}

fn ssh_blob_algorithm(blob: &[u8]) -> String {
    let mut pos = 0usize;
    match read_ssh_string(blob, &mut pos) {
        Some(alg) => String::from_utf8_lossy(alg).into_owned(),
        None => "unknown".to_owned(),
    }
}

/// OpenSSH fingerprint: `SHA256:` + base64(SHA-256(blob)) without padding.
fn ssh_fingerprint(blob: &[u8]) -> String {
    let digest = sha256(blob);
    let encoded = base64::engine::general_purpose::STANDARD.encode(digest);
    format!("SHA256:{}", encoded.trim_end_matches('='))
}

/// Minimal SHA-256 (FIPS 180-4) used only for public-key fingerprints.
#[allow(clippy::unreadable_literal, clippy::many_single_char_names)]
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{posix_single_quote, sha256, ssh_fingerprint};

    #[test]
    fn sha256_matches_known_vectors() {
        let empty = sha256(b"");
        assert_eq!(
            hex::encode(empty),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let abc = sha256(b"abc");
        assert_eq!(
            hex::encode(abc),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(ssh_fingerprint(b"abc").starts_with("SHA256:"));
    }

    #[test]
    fn posix_quote_escapes_single_quotes() {
        let quoted = posix_single_quote(std::path::Path::new("/tmp/a'b.sock")).expect("quote");
        assert_eq!(quoted, "'/tmp/a'\\''b.sock'");
    }
}
