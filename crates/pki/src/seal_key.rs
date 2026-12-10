use crate::{KeyBytes, PkiError};
use vaelguard_core::Id;
use vaelguard_seal::{
    ContextAad, HeaderExt, KeyKind, KeyMaterial, OpenLimits, SealConfig, VgEnvelope,
};
/// Seal a CA private key using tenant/CA/purpose-bound AAD.
///
/// # Errors
/// Returns [`PkiError::Seal`] if AAD construction or encryption fails.
pub fn seal_ca_key(
    key: &KeyBytes,
    kek: &vaelguard_core::KeyBytes,
    tenant_id: Id,
    ca_id: Id,
    purpose: &str,
    fips_mode: bool,
) -> Result<Vec<u8>, PkiError> {
    let aad = ContextAad::pki_ca_key(tenant_id, ca_id, purpose).map_err(|_| PkiError::Seal)?;
    VgEnvelope::seal(
        &if fips_mode {
            SealConfig::symmetric_fips()
        } else {
            SealConfig::symmetric_default()
        },
        KeyMaterial::Symmetric(kek),
        &HeaderExt::default(),
        &aad,
        key.as_bytes(),
    )
    .map_err(|_| PkiError::Seal)
}
/// Authenticate and open a tenant/CA/purpose-bound sealed CA key.
///
/// # Errors
/// Returns [`PkiError::Seal`] for malformed envelopes, wrong keys, or mismatched AAD.
pub fn open_ca_key(
    envelope: &[u8],
    kek: &vaelguard_core::KeyBytes,
    tenant_id: Id,
    ca_id: Id,
    purpose: &str,
) -> Result<KeyBytes, PkiError> {
    let aad = ContextAad::pki_ca_key(tenant_id, ca_id, purpose).map_err(|_| PkiError::Seal)?;
    let (_, bytes) = VgEnvelope::open(
        KeyMaterial::Symmetric(kek),
        KeyKind::SymmetricKey,
        &OpenLimits::standard(),
        &aad,
        envelope,
    )
    .map_err(|_| PkiError::Seal)?;
    Ok(KeyBytes(zeroize::Zeroizing::new(bytes.expose().to_vec())))
}
