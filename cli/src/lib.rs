//! Shared library exports for `vaelguard` CLI and its `cargo-fuzz` targets.

#![forbid(unsafe_code)]

pub mod cli;
pub mod error;
pub mod fs_safe;
pub mod inject;
pub mod key_import;
