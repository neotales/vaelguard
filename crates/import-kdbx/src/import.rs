//! KDBX load path. See [`crate::import_bytes`].

use std::io::Cursor;

use neotales_keepass::KdbxReadLimits;

use crate::map::{self, KdbxBundle};
use crate::{KdbxCredentialsInput, KdbxImportError, map_kdbx_error, to_kdbx_credentials};

pub(crate) fn import_bytes(
    bytes: &[u8],
    creds: &KdbxCredentialsInput,
    limits: &KdbxReadLimits,
) -> Result<KdbxBundle, KdbxImportError> {
    limits.validate().map_err(map_kdbx_error)?;
    let input_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if input_len > limits.max_input_bytes {
        return Err(KdbxImportError::Limits);
    }
    let mut credentials = to_kdbx_credentials(creds)?;
    let database = neotales_keepass::KdbxFile::load(Cursor::new(bytes), &mut credentials, limits)
        .map_err(map_kdbx_error)?;
    map::bundle_from_database(&database, limits)
}
