//! Sanitized `neotales-dbapi` parameter builders, row extractors, and error mapping.

#![allow(clippy::missing_panics_doc)]

use neotales_dbapi::{DbError, DbType, ErrorKind, Parameter, Row, Value};
use vaelguard_core::{Id, StoreError, Timestamp, format_rfc3339_micros, parse_rfc3339_micros};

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

/// Bind a UTC microsecond-floored RFC 3339 [`Timestamp`] text parameter.
///
/// # Errors
/// Returns [`StoreError`] if timestamp formatting fails.
pub fn ts_p(value: Timestamp) -> Result<Parameter, StoreError> {
    Ok(text(&format_rfc3339_micros(value)?))
}

/// Bind an optional [`Timestamp`] text parameter.
///
/// # Errors
/// Returns [`StoreError`] if timestamp formatting fails.
pub fn opt_ts_p(value: Option<Timestamp>) -> Result<Parameter, StoreError> {
    match value {
        Some(ts) => ts_p(ts),
        None => Ok(Parameter::new(DbType::Text, Value::Null(DbType::Text)).expect("null ts")),
    }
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

/// Decode a required RFC 3339 microsecond timestamp column.
///
/// # Errors
/// Returns [`StoreError`] on decode or parse failure.
pub fn read_ts(row: &Row, col: &str) -> Result<Timestamp, StoreError> {
    let raw: String = row.read(col).map_err(map_db_error)?;
    parse_rfc3339_micros(&raw)
}

/// Decode an optional RFC 3339 microsecond timestamp column.
///
/// # Errors
/// Returns [`StoreError`] on decode or parse failure.
pub fn read_opt_ts(row: &Row, col: &str) -> Result<Option<Timestamp>, StoreError> {
    let raw: Option<String> = row.read(col).map_err(map_db_error)?;
    raw.map_or(Ok(None), |s| parse_rfc3339_micros(&s).map(Some))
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

/// Decode a required 32-byte digest/HMAC column.
///
/// # Errors
/// Returns [`StoreError::Corrupt`] if the byte slice is not 32 bytes.
pub fn read_bytes32(row: &Row, col: &str) -> Result<[u8; 32], StoreError> {
    let raw: Vec<u8> = row.read(col).map_err(map_db_error)?;
    raw.try_into().map_err(|_| StoreError::Corrupt)
}
