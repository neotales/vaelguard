//! Shared library exports for `vaelguard` CLI and its `cargo-fuzz` targets.

#![forbid(unsafe_code)]

pub mod cli;
mod cli_v2;
pub mod error;
pub mod fs_safe;
pub mod inject;
pub mod key_import;
pub mod pki_input;
