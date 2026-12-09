//! Optional dialect-specific migration execution and defense-in-depth triggers.

#[cfg(feature = "postgres")]
pub mod postgres;
#[cfg(feature = "sqlite")]
pub mod sqlite;

#[cfg(feature = "postgres")]
mod postgres_triggers;
#[cfg(feature = "sqlite")]
mod sqlite_triggers;
