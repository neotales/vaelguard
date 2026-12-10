//! KDBX 4.1 writer. See [`crate::export_bytes`].

use std::io::Cursor;

use neotales_keepass::{KdbxFile, KdbxWriteOptions};

use crate::map::{self, KdbxBundle};
use crate::{
    KdbxCredentialsInput, KdbxImportError, map_kdbx_error, server_limits, to_kdbx_credentials,
};

pub(crate) fn export_bytes(
    bundle: &KdbxBundle,
    creds: &KdbxCredentialsInput,
) -> Result<Vec<u8>, KdbxImportError> {
    let limits = server_limits();
    let database = map::database_from_bundle(bundle, &limits)?;
    let mut credentials = to_kdbx_credentials(creds)?;
    let mut output = Vec::new();
    KdbxFile::save(
        &database,
        Cursor::new(&mut output),
        &mut credentials,
        KdbxWriteOptions::recommended(),
        &limits,
    )
    .map_err(map_kdbx_error)?;
    if u64::try_from(output.len()).unwrap_or(u64::MAX) > limits.max_input_bytes {
        return Err(KdbxImportError::Limits);
    }
    Ok(output)
}
