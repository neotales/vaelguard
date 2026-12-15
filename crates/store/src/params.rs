//! Sanitized `neotales-dbapi` parameter builders, row extractors, and error mapping.
//!
//! Mark 2 timestamps are stored as signed 64-bit UTC Unix **microseconds** (`I64`), so
//! `ts_p`/`read_ts` bind/read integers rather than RFC 3339 text. Canonical UTF-8
//! addresses, names, and tags (`VarBinary` columns) bind through [`varbinary`] /
//! [`opt_varbinary`] as raw bytes for exact bytewise equality across every dialect.

#![allow(clippy::missing_panics_doc)]

use neotales_dbapi::{DbError, DbType, ErrorKind, Parameter, Row, Value};
use vaelguard_core::{Id, StoreError, Timestamp, timestamp_to_unix_micros};

/// Non-null slot identifier for an optional parent/group (see [`vaelguard_core::slot_for_optional`]).
pub use vaelguard_core::{ROOT_UUID, slot_for_optional};

/// Map driver-neutral [`DbError`] to sanitized [`StoreError`] without retaining driver strings.
#[must_use]
pub fn map_db_error(err: DbError) -> StoreError {
    match err.kind() {
        ErrorKind::Constraint => StoreError::Conflict,
        ErrorKind::NoRows => StoreError::NotFound,
        ErrorKind::InvalidArgument => StoreError::Invalid,
        ErrorKind::Unsupported => StoreError::Unsupported,
        _ => StoreError::Store,
    }
}

/// Bind a non-null UTF-8 text parameter.
#[must_use]
pub fn text(value: &str) -> Parameter {
    Parameter::new(DbType::Text, Value::Text(value.to_owned())).expect("text parameter")
}

/// Bind an optional UTF-8 text parameter.
#[must_use]
pub fn opt_text(value: Option<&str>) -> Parameter {
    value.map_or_else(
        || Parameter::new(DbType::Text, Value::Null(DbType::Text)).expect("null text"),
        text,
    )
}

/// Bind a non-null binary parameter.
#[must_use]
pub fn bytes(value: &[u8]) -> Parameter {
    Parameter::new(DbType::Bytes, Value::Bytes(value.to_vec())).expect("bytes parameter")
}

/// Bind an optional binary parameter.
#[must_use]
pub fn opt_bytes(value: Option<&[u8]>) -> Parameter {
    value.map_or_else(
        || Parameter::new(DbType::Bytes, Value::Null(DbType::Bytes)).expect("null bytes"),
        bytes,
    )
}

/// Bind a canonical UTF-8 `VarBinary` value as raw bytes for exact bytewise equality.
///
/// Used for group `slug` / `full_prefix`, secret `leaf_key`, custom `field_key`,
/// `tag_key` / `tag_value`, `url_origin`, and attachment/cert/key `name` columns.
#[must_use]
pub fn varbinary(value: &str) -> Parameter {
    bytes(value.as_bytes())
}

/// Bind an optional canonical UTF-8 `VarBinary` value (nullable address/tag/name column).
#[must_use]
pub fn opt_varbinary(value: Option<&str>) -> Parameter {
    opt_bytes(value.map(str::as_bytes))
}

/// Bind a 16-byte `UUIDv7` [`Id`] parameter.
#[must_use]
pub fn id(value: Id) -> Parameter {
    bytes(value.as_bytes())
}

/// Bind an optional 16-byte `UUIDv7` [`Id`] parameter.
#[must_use]
pub fn opt_id(value: Option<Id>) -> Parameter {
    value.map_or_else(
        || Parameter::new(DbType::Bytes, Value::Null(DbType::Bytes)).expect("null id"),
        id,
    )
}

/// Bind a signed 64-bit integer parameter.
#[must_use]
pub fn i64_p(value: i64) -> Parameter {
    Parameter::new(DbType::I64, Value::I64(value)).expect("i64 parameter")
}

/// Bind an unsigned 64-bit integer parameter (`<= i64::MAX`).
///
/// # Errors
/// Returns [`StoreError::Invalid`] if `value > i64::MAX`.
pub fn u64_p(value: u64) -> Result<Parameter, StoreError> {
    let signed = i64::try_from(value).map_err(|_| StoreError::Invalid)?;
    Ok(i64_p(signed))
}

/// Bind an optional unsigned 32-bit integer parameter as `BIGINT`/`INTEGER`.
#[must_use]
pub fn opt_u32_p(value: Option<u32>) -> Parameter {
    value.map_or_else(
        || Parameter::new(DbType::I64, Value::Null(DbType::I64)).expect("null i64"),
        |v| i64_p(i64::from(v)),
    )
}

/// Bind a boolean flag as `0`/`1` `BIGINT`/`INTEGER`.
#[must_use]
pub fn bool_p(value: bool) -> Parameter {
    i64_p(i64::from(value))
}

/// Bind a UTC microsecond-floored [`Timestamp`] as signed Unix microseconds.
///
/// # Errors
/// Returns [`StoreError`] if the timestamp is outside the `i64` microsecond range.
pub fn ts_p(value: Timestamp) -> Result<Parameter, StoreError> {
    Ok(i64_p(timestamp_to_unix_micros(value)?))
}

/// Bind an optional [`Timestamp`] as signed Unix microseconds.
///
/// # Errors
/// Returns [`StoreError`] if a present timestamp is out of `i64` microsecond range.
pub fn opt_ts_p(value: Option<Timestamp>) -> Result<Parameter, StoreError> {
    match value {
        Some(ts) => ts_p(ts),
        None => Ok(Parameter::new(DbType::I64, Value::Null(DbType::I64)).expect("null ts")),
    }
}

/// Decode a signed 64-bit Unix-microsecond column into [`Timestamp`].
///
/// # Errors
/// Returns [`StoreError::Corrupt`] if the value is out of the representable range.
fn timestamp_from_unix_micros(micros: i64) -> Result<Timestamp, StoreError> {
    let nanos = i128::from(micros) * 1_000;
    time::OffsetDateTime::from_unix_timestamp_nanos(nanos).map_err(|_| StoreError::Corrupt)
}

/// Decode a required 16-byte [`Id`] column.
///
/// # Errors
/// Returns [`StoreError::Corrupt`] if the byte slice is not 16 bytes.
pub fn read_id(row: &Row, col: &str) -> Result<Id, StoreError> {
    let raw: Vec<u8> = row.read(col).map_err(map_db_error)?;
    Id::from_slice(&raw).map_err(|_| StoreError::Corrupt)
}

/// Decode an optional 16-byte [`Id`] column.
///
/// # Errors
/// Returns [`StoreError::Corrupt`] if a present byte slice is not 16 bytes.
pub fn read_opt_id(row: &Row, col: &str) -> Result<Option<Id>, StoreError> {
    let raw: Option<Vec<u8>> = row.read(col).map_err(map_db_error)?;
    raw.map_or(Ok(None), |b| {
        Id::from_slice(&b)
            .map(Some)
            .map_err(|_| StoreError::Corrupt)
    })
}

/// Decode a required signed 64-bit Unix-microsecond timestamp column.
///
/// # Errors
/// Returns [`StoreError::Corrupt`] on decode or out-of-range failure.
pub fn read_ts(row: &Row, col: &str) -> Result<Timestamp, StoreError> {
    let micros: i64 = row.read(col).map_err(map_db_error)?;
    timestamp_from_unix_micros(micros)
}

/// Decode an optional signed 64-bit Unix-microsecond timestamp column.
///
/// # Errors
/// Returns [`StoreError::Corrupt`] on decode or out-of-range failure.
pub fn read_opt_ts(row: &Row, col: &str) -> Result<Option<Timestamp>, StoreError> {
    let micros: Option<i64> = row.read(col).map_err(map_db_error)?;
    micros.map(timestamp_from_unix_micros).transpose()
}

/// Decode a required non-negative `u64` integer column.
///
/// # Errors
/// Returns [`StoreError::Corrupt`] if negative.
pub fn read_u64(row: &Row, col: &str) -> Result<u64, StoreError> {
    let val: i64 = row.read(col).map_err(map_db_error)?;
    u64::try_from(val).map_err(|_| StoreError::Corrupt)
}

/// Decode a required `u32` integer column.
///
/// # Errors
/// Returns [`StoreError::Corrupt`] if out of range.
pub fn read_u32(row: &Row, col: &str) -> Result<u32, StoreError> {
    let val: i64 = row.read(col).map_err(map_db_error)?;
    u32::try_from(val).map_err(|_| StoreError::Corrupt)
}

/// Decode an optional `u32` integer column.
///
/// # Errors
/// Returns [`StoreError::Corrupt`] if a present value is out of range.
pub fn read_opt_u32(row: &Row, col: &str) -> Result<Option<u32>, StoreError> {
    let val: Option<i64> = row.read(col).map_err(map_db_error)?;
    val.map_or(Ok(None), |v| {
        u32::try_from(v).map(Some).map_err(|_| StoreError::Corrupt)
    })
}

/// Decode an optional `u64` integer column.
///
/// # Errors
/// Returns [`StoreError::Corrupt`] if a present value is out of range.
pub fn read_opt_u64(row: &Row, col: &str) -> Result<Option<u64>, StoreError> {
    let val: Option<i64> = row.read(col).map_err(map_db_error)?;
    val.map_or(Ok(None), |v| {
        u64::try_from(v).map(Some).map_err(|_| StoreError::Corrupt)
    })
}

/// Decode a required signed `i64` integer column.
///
/// # Errors
/// Returns [`StoreError`] on driver decode failure.
pub fn read_i64(row: &Row, col: &str) -> Result<i64, StoreError> {
    row.read(col).map_err(map_db_error)
}

/// Decode an optional signed `i64` integer column.
///
/// # Errors
/// Returns [`StoreError`] on driver decode failure.
pub fn read_opt_i64(row: &Row, col: &str) -> Result<Option<i64>, StoreError> {
    row.read(col).map_err(map_db_error)
}

/// Decode a required `0`/`1` boolean column.
///
/// # Errors
/// Returns [`StoreError::Corrupt`] if the value is outside `{0, 1}`.
pub fn read_bool(row: &Row, col: &str) -> Result<bool, StoreError> {
    let val: i64 = row.read(col).map_err(map_db_error)?;
    match val {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(StoreError::Corrupt),
    }
}

/// Decode a required `VarBinary` canonical UTF-8 value column (address/tag/name).
///
/// # Errors
/// Returns [`StoreError::Corrupt`] if the bytes are not valid UTF-8.
pub fn read_varbinary(row: &Row, col: &str) -> Result<String, StoreError> {
    let raw: Vec<u8> = row.read(col).map_err(map_db_error)?;
    String::from_utf8(raw).map_err(|_| StoreError::Corrupt)
}

/// Decode an optional `VarBinary` canonical UTF-8 value column (nullable address/tag/name).
///
/// # Errors
/// Returns [`StoreError::Corrupt`] if a present value is not valid UTF-8.
pub fn read_opt_varbinary(row: &Row, col: &str) -> Result<Option<String>, StoreError> {
    let raw: Option<Vec<u8>> = row.read(col).map_err(map_db_error)?;
    raw.map(String::from_utf8)
        .transpose()
        .map_err(|_| StoreError::Corrupt)
}

/// Decode a required 32-byte digest/HMAC column.
///
/// # Errors
/// Returns [`StoreError::Corrupt`] if the byte slice is not 32 bytes.
pub fn read_bytes32(row: &Row, col: &str) -> Result<[u8; 32], StoreError> {
    let raw: Vec<u8> = row.read(col).map_err(map_db_error)?;
    raw.try_into().map_err(|_| StoreError::Corrupt)
}
