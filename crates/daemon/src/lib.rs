//! Split-socket local Vaelguard daemon (`daemon.sock` + `agent.sock`) and IPC SDK.

#![forbid(unsafe_code)]

pub mod client;
pub mod error;
pub mod exec;
pub mod protocol;
pub mod server;
pub mod ssh_agent;

pub use client::DaemonClient;
#[cfg(unix)]
pub use client::connect_ssh_agent;
pub use error::DaemonError;
pub use protocol::{
    AgentExecOutput, AgentPolicyDto, BorrowedFrame, DaemonRequest, DaemonResponse, DiscoverSlotDto,
    ErrorBody, FLAG_DAEMON_TOKEN, FRAME_PREFIX_LEN, FactorHintDto, MAX_EXEC_COMBINED_OUTPUT_BYTES,
    MAX_FRAME_PAYLOAD_BYTES, MIN_FRAME_PAYLOAD_BYTES, Opcode, OwnedFrame, PingStatus,
    PolicyUpsertInput, SecretWriteInput, SshAgentRemoteSessionDto, SshAgentStatus, UnlockedDbDto,
    VGDA1_MAGIC, WireFactorInput, decode_frame, decode_request, encode_frame, read_frame,
    write_frame,
};
pub use server::{
    DEFAULT_SSH_AGENT_LEASE_TTL_SECS, DaemonConfig, DaemonServer, MAX_SSH_AGENT_LEASE_TTL_SECS,
    agent_socket_path, daemon_token_path, default_runtime_dir, human_socket_path,
    ssh_agent_socket_path,
};
pub use ssh_agent::{
    MAX_SSH_AGENT_FRAME_BYTES, MAX_SSH_AGENT_IDENTITIES, MAX_SSH_AGENT_KEY_BLOB_BYTES,
    SSH_AGENT_FAILURE, SSH_AGENT_IDENTITIES_ANSWER, SSH_AGENT_SIGN_RESPONSE, SSH_AGENT_SUCCESS,
    SSH_AGENTC_EXTENSION, SSH_AGENTC_REQUEST_IDENTITIES, SSH_AGENTC_SIGN_REQUEST,
    SshAgentIdentityEntry, SshAgentRequest, SshAgentResponse, decode_ssh_agent_request,
    read_ssh_agent_frame, write_ssh_agent_frame,
};
