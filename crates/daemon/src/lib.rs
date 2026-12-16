//! Split-socket local Vaelguard daemon (`daemon.sock` + `agent.sock`) and IPC SDK.

#![forbid(unsafe_code)]

pub mod client;
pub mod error;
pub mod exec;
pub mod protocol;
pub mod server;

pub use client::DaemonClient;
pub use error::DaemonError;
pub use protocol::{
    AgentExecOutput, AgentPolicyDto, BorrowedFrame, DaemonRequest, DaemonResponse, DiscoverSlotDto,
    ErrorBody, FLAG_DAEMON_TOKEN, FRAME_PREFIX_LEN, FactorHintDto, MAX_EXEC_COMBINED_OUTPUT_BYTES,
    MAX_FRAME_PAYLOAD_BYTES, MIN_FRAME_PAYLOAD_BYTES, Opcode, OwnedFrame, PingStatus,
    PolicyUpsertInput, SecretWriteInput, UnlockedDbDto, VGDA1_MAGIC, WireFactorInput, decode_frame,
    decode_request, encode_frame, read_frame, write_frame,
};
pub use server::{
    DaemonConfig, DaemonServer, agent_socket_path, daemon_token_path, default_runtime_dir,
    human_socket_path,
};
