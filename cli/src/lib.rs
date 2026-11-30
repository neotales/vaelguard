//! Shared library exports for `vaelsguard` CLI and its `cargo-fuzz` targets.

#![forbid(unsafe_code)]

pub mod cli;
pub mod error;
pub mod fs_safe;
pub mod key_import;
