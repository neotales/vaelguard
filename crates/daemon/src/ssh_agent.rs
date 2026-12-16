//! Bounded, zero-panic OpenSSH `ssh-agent` wire protocol (`draft-miller-ssh-agent`).
//!
//! Frames are `uint32_be payload_len || payload`, where the payload starts with a
//! single type byte. This module never extracts private key material: key-add,
//! key-remove, locking, smartcard, and forwarding-extension opcodes are decoded as
//! [`SshAgentRequest::Unsupported`] and always answered with `SSH_AGENT_FAILURE`.

use std::fmt;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::error::DaemonError;

/// Maximum accepted `ssh-agent` frame payload length (256 KiB).
pub const MAX_SSH_AGENT_FRAME_BYTES: usize = 256 * 1024;
/// Maximum number of identities returned in one `SSH_AGENT_IDENTITIES_ANSWER`.
pub const MAX_SSH_AGENT_IDENTITIES: usize = 256;
/// Maximum accepted SSH wire public/signature blob length inside a sign request/response.
pub const MAX_SSH_AGENT_KEY_BLOB_BYTES: usize = 16_384;

/// `SSH_AGENT_FAILURE` response opcode.
pub const SSH_AGENT_FAILURE: u8 = 5;
/// `SSH_AGENT_SUCCESS` response opcode (never emitted by this agent).
pub const SSH_AGENT_SUCCESS: u8 = 6;
/// `SSH_AGENTC_REQUEST_IDENTITIES` request opcode.
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
/// `SSH_AGENT_IDENTITIES_ANSWER` response opcode.
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
/// `SSH_AGENTC_SIGN_REQUEST` request opcode.
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
/// `SSH_AGENT_SIGN_RESPONSE` response opcode.
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
/// `SSH_AGENTC_EXTENSION` request opcode (forwarding extensions are refused).
pub const SSH_AGENTC_EXTENSION: u8 = 27;

/// One decoded client request to the dedicated `ssh-agent` socket.
#[derive(Clone, PartialEq, Eq)]
pub enum SshAgentRequest {
    /// `SSH_AGENTC_REQUEST_IDENTITIES` with no trailing bytes.
    RequestIdentities,
    /// `SSH_AGENTC_SIGN_REQUEST`: `string key_blob || string data || uint32 flags`.
    SignRequest {
        /// Requested SSH wire public key blob.
        key_blob: Vec<u8>,
        /// Bounded data to sign.
        data: Vec<u8>,
        /// Signature flags; only `0` is accepted by the server handler.
        flags: u32,
    },
    /// Any other opcode (add/remove identity, lock/unlock, smartcard,
    /// `session-bind@openssh.com` forwarding, unknown, response opcodes).
    /// Always answered with `SSH_AGENT_FAILURE`.
    Unsupported {
        /// Raw opcode byte.
        opcode: u8,
    },
}

impl fmt::Debug for SshAgentRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RequestIdentities => f.write_str("SshAgentRequest::RequestIdentities"),
            Self::SignRequest {
                key_blob,
                data,
                flags,
            } => f
                .debug_struct("SshAgentRequest::SignRequest")
                .field("key_blob_len", &key_blob.len())
                .field("key_blob", &"[redacted]")
                .field("data_len", &data.len())
                .field("data", &"[redacted]")
                .field("flags", flags)
                .finish(),
            Self::Unsupported { opcode } => f
                .debug_struct("SshAgentRequest::Unsupported")
                .field("opcode", opcode)
                .finish(),
        }
    }
}

/// One identity advertised in an `SSH_AGENT_IDENTITIES_ANSWER`.
#[derive(Clone, PartialEq, Eq)]
pub struct SshAgentIdentityEntry {
    /// SSH wire public key blob (`string alg || ...`).
    pub key_blob: Vec<u8>,
    /// Public-key comment (may be empty).
    pub comment: String,
}

impl fmt::Debug for SshAgentIdentityEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshAgentIdentityEntry")
            .field("key_blob_len", &self.key_blob.len())
            .field("key_blob", &"[redacted]")
            .field("comment", &self.comment)
            .finish()
    }
}

/// One encoded server response to an `ssh-agent` client.
#[derive(Clone, PartialEq, Eq)]
pub enum SshAgentResponse {
    /// `SSH_AGENT_FAILURE` (single type byte, no body).
    Failure,
    /// `SSH_AGENT_IDENTITIES_ANSWER`: `byte 12 || uint32 count || (string blob || string comment)*`.
    IdentitiesAnswer(Vec<SshAgentIdentityEntry>),
    /// `SSH_AGENT_SIGN_RESPONSE`: `byte 14 || string signature_blob`, where
    /// `signature_blob` is `string alg_name || string raw_sig`
    /// ([`vaelguard_seal::SshSignatureOutput::signature`]).
    SignResponse {
        /// Inner signature blob (`string alg_name || string raw_sig`).
        sig_blob: Vec<u8>,
    },
}

impl fmt::Debug for SshAgentResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failure => f.write_str("SshAgentResponse::Failure"),
            Self::IdentitiesAnswer(entries) => f
                .debug_struct("SshAgentResponse::IdentitiesAnswer")
                .field("count", &entries.len())
                .field("entries", &"[redacted]")
                .finish(),
            Self::SignResponse { sig_blob } => f
                .debug_struct("SshAgentResponse::SignResponse")
                .field("sig_blob_len", &sig_blob.len())
                .field("sig_blob", &"[redacted]")
                .finish(),
        }
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], DaemonError> {
        if self.remaining() < n {
            return Err(DaemonError::Protocol("ssh-agent payload truncated"));
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    fn read_u32_be(&mut self) -> Result<u32, DaemonError> {
        let b: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| DaemonError::Protocol("ssh-agent u32 truncated"))?;
        Ok(u32::from_be_bytes(b))
    }

    fn read_string(&mut self, max: usize) -> Result<&'a [u8], DaemonError> {
        let len = usize::try_from(self.read_u32_be()?)
            .map_err(|_| DaemonError::Protocol("ssh-agent string length overflow"))?;
        if len > max {
            return Err(DaemonError::Protocol("ssh-agent string exceeds bound"));
        }
        self.take(len)
    }

    fn finish(&self) -> Result<(), DaemonError> {
        if self.remaining() != 0 {
            return Err(DaemonError::Protocol("ssh-agent trailing bytes"));
        }
        Ok(())
    }
}

/// Decode one `ssh-agent` request payload (type byte + body, without the
/// 4-byte length prefix).
///
/// Strictly rejects trailing bytes on `RequestIdentities` and `SignRequest`,
/// empty/over-long `key_blob` (max [`MAX_SSH_AGENT_KEY_BLOB_BYTES`]), and
/// empty/over-long `data` (max `vaelguard_seal::MAX_SSH_SIGN_DATA_BYTES`).
/// Every other opcode — including add/remove identity (`17`/`18`/`19`),
/// lock/unlock (`22`/`23`), smartcard (`20`/`21`), the
/// `session-bind@openssh.com` forwarding extension (`27`), and unknown
/// opcodes — maps to [`SshAgentRequest::Unsupported`].
///
/// # Errors
/// Returns [`DaemonError::Protocol`] on empty/malformed payloads or bound violations.
pub fn decode_ssh_agent_request(payload: &[u8]) -> Result<SshAgentRequest, DaemonError> {
    if payload.is_empty() {
        return Err(DaemonError::Protocol("ssh-agent payload is empty"));
    }
    if payload.len() > MAX_SSH_AGENT_FRAME_BYTES {
        return Err(DaemonError::Protocol(
            "ssh-agent payload exceeds frame bound",
        ));
    }
    let opcode = payload[0];
    match opcode {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            if payload.len() != 1 {
                return Err(DaemonError::Protocol(
                    "trailing bytes in REQUEST_IDENTITIES",
                ));
            }
            Ok(SshAgentRequest::RequestIdentities)
        }
        SSH_AGENTC_SIGN_REQUEST => {
            let mut cur = Cursor::new(&payload[1..]);
            let key_blob = cur.read_string(MAX_SSH_AGENT_KEY_BLOB_BYTES)?;
            if key_blob.is_empty() {
                return Err(DaemonError::Protocol("empty key_blob in SIGN_REQUEST"));
            }
            let data = cur.read_string(vaelguard_seal::MAX_SSH_SIGN_DATA_BYTES)?;
            if data.is_empty() {
                return Err(DaemonError::Protocol("empty data in SIGN_REQUEST"));
            }
            let flags = cur.read_u32_be()?;
            cur.finish()?;
            Ok(SshAgentRequest::SignRequest {
                key_blob: key_blob.to_vec(),
                data: data.to_vec(),
                flags,
            })
        }
        other => Ok(SshAgentRequest::Unsupported { opcode: other }),
    }
}

fn push_ssh_string(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), DaemonError> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| DaemonError::Protocol("ssh-agent string exceeds u32"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

impl SshAgentResponse {
    /// Encode this response as a complete frame: 4-byte big-endian length
    /// prefix + type byte + SSH wire body.
    ///
    /// # Errors
    /// Returns [`DaemonError::Protocol`] if the identity count exceeds
    /// [`MAX_SSH_AGENT_IDENTITIES`], a blob is empty/over-long, or the frame
    /// would exceed [`MAX_SSH_AGENT_FRAME_BYTES`].
    pub fn encode_ssh_agent_response(&self) -> Result<Vec<u8>, DaemonError> {
        let mut payload: Vec<u8> = Vec::new();
        match self {
            Self::Failure => {
                payload.push(SSH_AGENT_FAILURE);
            }
            Self::IdentitiesAnswer(entries) => {
                if entries.len() > MAX_SSH_AGENT_IDENTITIES {
                    return Err(DaemonError::Protocol(
                        "ssh-agent identity count exceeds bound",
                    ));
                }
                payload.push(SSH_AGENT_IDENTITIES_ANSWER);
                let count = u32::try_from(entries.len())
                    .map_err(|_| DaemonError::Protocol("ssh-agent identity count overflow"))?;
                payload.extend_from_slice(&count.to_be_bytes());
                for entry in entries {
                    if entry.key_blob.is_empty()
                        || entry.key_blob.len() > MAX_SSH_AGENT_KEY_BLOB_BYTES
                    {
                        return Err(DaemonError::Protocol("ssh-agent key_blob out of bounds"));
                    }
                    push_ssh_string(&mut payload, &entry.key_blob)?;
                    push_ssh_string(&mut payload, entry.comment.as_bytes())?;
                }
            }
            Self::SignResponse { sig_blob } => {
                if sig_blob.is_empty() || sig_blob.len() > MAX_SSH_AGENT_KEY_BLOB_BYTES {
                    return Err(DaemonError::Protocol("ssh-agent sig_blob out of bounds"));
                }
                payload.push(SSH_AGENT_SIGN_RESPONSE);
                push_ssh_string(&mut payload, sig_blob)?;
            }
        }
        if payload.is_empty() || payload.len() > MAX_SSH_AGENT_FRAME_BYTES {
            return Err(DaemonError::Protocol("ssh-agent frame exceeds bound"));
        }
        let len = u32::try_from(payload.len())
            .map_err(|_| DaemonError::Protocol("ssh-agent frame length overflow"))?;
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(&payload);
        Ok(frame)
    }
}

/// Read one framed `ssh-agent` payload (4-byte BE length prefix + payload),
/// rejecting zero-length and over-[`MAX_SSH_AGENT_FRAME_BYTES`] lengths
/// before allocation. Returns the payload without the length prefix.
///
/// # Errors
/// Returns [`DaemonError::Protocol`] on invalid length or
/// [`DaemonError::Io`] on EOF/stream failure.
pub async fn read_ssh_agent_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Zeroizing<Vec<u8>>, DaemonError> {
    let mut prefix = Zeroizing::new([0u8; 4]);
    reader
        .read_exact(&mut *prefix)
        .await
        .map_err(|_| DaemonError::Io("failed reading ssh-agent frame prefix"))?;
    let payload_len = usize::try_from(u32::from_be_bytes(*prefix))
        .map_err(|_| DaemonError::Protocol("ssh-agent frame length overflow"))?;
    if payload_len == 0 || payload_len > MAX_SSH_AGENT_FRAME_BYTES {
        return Err(DaemonError::Protocol(
            "ssh-agent frame length out of bounds",
        ));
    }
    let mut payload = Zeroizing::new(vec![0u8; payload_len]);
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|_| DaemonError::Io("failed reading ssh-agent frame payload"))?;
    Ok(payload)
}

/// Write one complete `ssh-agent` frame (as produced by
/// [`SshAgentResponse::encode_ssh_agent_response`], i.e. including the
/// 4-byte BE length prefix) to an async stream and flush.
///
/// # Errors
/// Returns [`DaemonError::Protocol`] on malformed/over-long frames or
/// [`DaemonError::Io`] on stream write/flush failure.
pub async fn write_ssh_agent_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &[u8],
) -> Result<(), DaemonError> {
    if frame.len() < 5 {
        return Err(DaemonError::Protocol("ssh-agent frame too short"));
    }
    let declared = usize::try_from(u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]))
        .map_err(|_| DaemonError::Protocol("ssh-agent frame length overflow"))?;
    if declared == 0 || declared > MAX_SSH_AGENT_FRAME_BYTES || declared + 4 != frame.len() {
        return Err(DaemonError::Protocol("ssh-agent frame length mismatch"));
    }
    writer
        .write_all(frame)
        .await
        .map_err(|_| DaemonError::Io("failed writing ssh-agent frame"))?;
    writer
        .flush()
        .await
        .map_err(|_| DaemonError::Io("failed flushing ssh-agent frame"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ssh_string(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(u32::try_from(bytes.len()).unwrap()).to_be_bytes());
        out.extend_from_slice(bytes);
        out
    }

    #[test]
    fn decode_request_identities_strict() {
        assert_eq!(
            decode_ssh_agent_request(&[SSH_AGENTC_REQUEST_IDENTITIES]).unwrap(),
            SshAgentRequest::RequestIdentities
        );
        assert!(decode_ssh_agent_request(&[SSH_AGENTC_REQUEST_IDENTITIES, 0]).is_err());
        assert!(decode_ssh_agent_request(&[]).is_err());
    }

    #[test]
    fn decode_rejects_oversized_payload_before_dispatch() {
        let oversized = vec![255u8; MAX_SSH_AGENT_FRAME_BYTES + 1];
        assert!(decode_ssh_agent_request(&oversized).is_err());
    }

    #[test]
    fn decode_sign_request_strict_and_unsupported() {
        let mut payload = vec![SSH_AGENTC_SIGN_REQUEST];
        payload.extend(ssh_string(b"blob"));
        payload.extend(ssh_string(b"data-to-sign"));
        payload.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(
            decode_ssh_agent_request(&payload).unwrap(),
            SshAgentRequest::SignRequest {
                key_blob: b"blob".to_vec(),
                data: b"data-to-sign".to_vec(),
                flags: 0,
            }
        );
        payload.push(1);
        assert!(
            decode_ssh_agent_request(&payload).is_err(),
            "trailing bytes"
        );

        for opcode in [17u8, 18, 19, 20, 21, 22, 23, SSH_AGENTC_EXTENSION, 255] {
            assert_eq!(
                decode_ssh_agent_request(&[opcode, 1, 2, 3]).unwrap(),
                SshAgentRequest::Unsupported { opcode }
            );
        }
    }

    #[test]
    fn encode_responses_and_redacted_debug() {
        let failure = SshAgentResponse::Failure
            .encode_ssh_agent_response()
            .unwrap();
        assert_eq!(failure, vec![0, 0, 0, 1, SSH_AGENT_FAILURE]);

        let answer = SshAgentResponse::IdentitiesAnswer(vec![SshAgentIdentityEntry {
            key_blob: b"blob".to_vec(),
            comment: "c@h".to_owned(),
        }])
        .encode_ssh_agent_response()
        .unwrap();
        assert_eq!(
            u32::from_be_bytes([answer[0], answer[1], answer[2], answer[3]]),
            20
        );
        assert_eq!(answer[4], SSH_AGENT_IDENTITIES_ANSWER);

        let sign_resp = SshAgentResponse::SignResponse {
            sig_blob: b"inner".to_vec(),
        };
        let sig = sign_resp.encode_ssh_agent_response().unwrap();
        assert_eq!(sig[4], SSH_AGENT_SIGN_RESPONSE);
        assert!(format!("{sign_resp:?}").contains("[redacted]"));
    }
}
