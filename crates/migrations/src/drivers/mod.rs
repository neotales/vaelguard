//! Optional dialect-specific migration execution drivers.
//!
//! Mark 2 is clean-slate: the former defense-in-depth trigger files that
//! referenced deleted pre-Mark-2 tables are gone; all invariants live in
//! portable `CHECK`/`UNIQUE`/foreign-key constraints rendered from Rust
//! blueprints.

#[cfg(feature = "postgres")]
pub mod postgres;
#[cfg(feature = "sqlite")]
pub mod sqlite;
