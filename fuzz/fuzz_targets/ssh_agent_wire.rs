//! Fuzz OpenSSH `ssh-agent` wire decoding/encoding: frame caps, strict
//! `SIGN_REQUEST` shape, `Unsupported` mapping, and redacted `Debug`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelguard_daemon::ssh_agent::{
    MAX_SSH_AGENT_FRAME_BYTES, MAX_SSH_AGENT_IDENTITIES, MAX_SSH_AGENT_KEY_BLOB_BYTES,
    SSH_AGENT_FAILURE, SSH_AGENT_IDENTITIES_ANSWER, SSH_AGENT_SIGN_RESPONSE,
    SSH_AGENTC_SIGN_REQUEST, SshAgentIdentityEntry, SshAgentRequest, SshAgentResponse,
    decode_ssh_agent_request,
};
use vaelguard_seal::MAX_SSH_SIGN_DATA_BYTES;

fn push_ssh_string(out: &mut Vec<u8>, bytes: &[u8]) {
    if let Ok(len) = u32::try_from(bytes.len()) {
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(bytes);
    }
}

fuzz_target!(|data: &[u8]| {
    // Decode path: must never panic; successful decodes obey every bound.
    if let Ok(req) = decode_ssh_agent_request(data) {
        match &req {
            SshAgentRequest::RequestIdentities => {
                assert_eq!(data, &[11u8]);
            }
            SshAgentRequest::SignRequest {
                key_blob,
                data: sign_data,
                flags,
            } => {
                assert_eq!(data.first(), Some(&SSH_AGENTC_SIGN_REQUEST));
                assert!(!key_blob.is_empty() && key_blob.len() <= MAX_SSH_AGENT_KEY_BLOB_BYTES);
                assert!(!sign_data.is_empty() && sign_data.len() <= MAX_SSH_SIGN_DATA_BYTES);
                assert!(format!("{req:?}").contains("[redacted]"));
                // Round-trip through the exact wire encoding.
                let mut payload = vec![SSH_AGENTC_SIGN_REQUEST];
                push_ssh_string(&mut payload, key_blob);
                push_ssh_string(&mut payload, sign_data);
                payload.extend_from_slice(&flags.to_be_bytes());
                assert_eq!(decode_ssh_agent_request(&payload).ok(), Some(req.clone()));
            }
            SshAgentRequest::Unsupported { opcode } => {
                assert_eq!(data.first(), Some(opcode));
                // Unsupported always answers SSH_AGENT_FAILURE.
                let frame = SshAgentResponse::Failure
                    .encode_ssh_agent_response()
                    .expect("failure frame encodes");
                assert_eq!(frame, vec![0, 0, 0, 1, SSH_AGENT_FAILURE]);
            }
        }
    }

    // Encode path: derived responses obey frame cap and bound checks.
    let failure = SshAgentResponse::Failure.encode_ssh_agent_response();
    assert!(matches!(failure, Ok(ref f) if f.len() == 5));

    let sig_response = SshAgentResponse::SignResponse {
        sig_blob: data.to_vec(),
    };
    assert!(format!("{sig_response:?}").contains("[redacted]"));
    match sig_response.encode_ssh_agent_response() {
        Ok(frame) => {
            assert!(!data.is_empty() && data.len() <= MAX_SSH_AGENT_KEY_BLOB_BYTES);
            assert!(frame.len() <= MAX_SSH_AGENT_FRAME_BYTES + 4);
            assert_eq!(frame[4], SSH_AGENT_SIGN_RESPONSE);
            let declared =
                usize::try_from(u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]))
                    .expect("declared len fits usize");
            assert_eq!(declared + 4, frame.len());
        }
        Err(_) => {
            assert!(data.is_empty() || data.len() > MAX_SSH_AGENT_KEY_BLOB_BYTES);
        }
    }

    let entry = SshAgentIdentityEntry {
        key_blob: data
            .iter()
            .copied()
            .take(MAX_SSH_AGENT_KEY_BLOB_BYTES)
            .collect(),
        comment: String::from_utf8_lossy(data).into_owned(),
    };
    let answer = SshAgentResponse::IdentitiesAnswer(vec![entry]);
    match answer.encode_ssh_agent_response() {
        Ok(frame) => {
            assert!(frame.len() <= MAX_SSH_AGENT_FRAME_BYTES + 4);
            assert_eq!(frame[4], SSH_AGENT_IDENTITIES_ANSWER);
        }
        Err(_) => {
            // Only acceptable when the derived entry/frame violates a bound.
            assert!(answer_debug_exceeds_bound(&answer));
        }
    }

    let too_many = SshAgentResponse::IdentitiesAnswer(vec![
        SshAgentIdentityEntry {
            key_blob: vec![1u8],
            comment: String::new(),
        };
        MAX_SSH_AGENT_IDENTITIES + 1
    ]);
    assert!(too_many.encode_ssh_agent_response().is_err());
});

fn answer_debug_exceeds_bound(answer: &SshAgentResponse) -> bool {
    match answer {
        SshAgentResponse::IdentitiesAnswer(entries) => {
            let payload_len = entries.iter().fold(5usize, |acc, entry| {
                acc.saturating_add(8)
                    .saturating_add(entry.key_blob.len())
                    .saturating_add(entry.comment.len())
            });
            entries.iter().any(|entry| {
                entry.key_blob.is_empty() || entry.key_blob.len() > MAX_SSH_AGENT_KEY_BLOB_BYTES
            }) || payload_len > MAX_SSH_AGENT_FRAME_BYTES
        }
        _ => false,
    }
}
