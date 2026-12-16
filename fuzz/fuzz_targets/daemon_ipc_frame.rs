//! Fuzz `VGDA1` IPC framing, request/response codecs, binary factor/exec decoding, and redacted `Debug` invariants.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelguard_daemon::{DaemonRequest, DaemonResponse, decode_frame, decode_request};

fuzz_target!(|data: &[u8]| {
    if let Ok(frame) = decode_frame(data) {
        let frame_dbg = format!("{frame:?}");
        assert!(frame_dbg.contains("[redacted]"));
        if let Ok(req) = decode_request(frame.opcode, frame.body) {
            assert_eq!(req.opcode() as u16, frame.opcode);
            if matches!(
                req,
                DaemonRequest::UnlockDb { .. }
                    | DaemonRequest::PutSecret { .. }
                    | DaemonRequest::ClipboardSet { .. }
                    | DaemonRequest::AgentExec { .. }
                    | DaemonRequest::AgentReadMeta { .. }
                    | DaemonRequest::AgentReveal { .. }
                    | DaemonRequest::SshAgentAttachRemote { .. }
            ) {
                assert!(format!("{req:?}").contains("[redacted]"));
            }
            let _ = req.encode_body();
        }
        if let Ok(resp) = DaemonResponse::decode_body(frame.body) {
            if matches!(
                resp,
                DaemonResponse::RevealedSecret(_)
                    | DaemonResponse::Otp { .. }
                    | DaemonResponse::IssuedToken { .. }
                    | DaemonResponse::ExecOutput(_)
                    | DaemonResponse::AgentSecret(_)
            ) {
                assert!(format!("{resp:?}").contains("[redacted]"));
            }
            let _ = resp.encode_body();
        }
    }

    if data.len() >= 2 {
        let opcode = u16::from_le_bytes([data[0], data[1]]);
        let _ = decode_request(opcode, &data[2..]);
    }
    if let Ok(resp) = DaemonResponse::decode_body(data) {
        let _ = resp.encode_body();
    }
});
