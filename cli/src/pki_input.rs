//! Bounded public CSR identity extraction; the server verifies the CSR and role policy.
#![forbid(unsafe_code)]

use crate::error::CliError;
use x509_parser::{
    extensions::{GeneralName, ParsedExtension},
    prelude::{FromDer as _, X509CertificationRequest},
};

/// Public identity requested by an X.509 CSR.
#[derive(Debug, PartialEq, Eq)]
pub struct CsrIdentity {
    /// UTF-8 common name.
    pub common_name: String,
    /// Requested DNS subject alternative names.
    pub sans: Vec<String>,
}

/// Extract identity from one bounded DER or PEM CSR without accepting unsupported SAN types.
///
/// # Errors
/// Rejects oversized, malformed, trailing, ambiguous, or unsupported identities.
pub fn csr_identity(bytes: &[u8]) -> Result<CsrIdentity, CliError> {
    let invalid =
        || CliError::InvalidArgs("CSR must contain one common name and DNS SANs only".into());
    if bytes.len() > 65_536 {
        return Err(invalid());
    }
    let mut decoded = zeroize::Zeroizing::new(vec![0; bytes.len()]);
    let der = if bytes.trim_ascii_start().starts_with(b"-----BEGIN") {
        let (label, der) =
            pem_rfc7468::decode(bytes.trim_ascii(), &mut decoded).map_err(|_| invalid())?;
        if label != "CERTIFICATE REQUEST" {
            return Err(invalid());
        }
        der
    } else {
        bytes
    };
    let (rest, csr) = X509CertificationRequest::from_der(der).map_err(|_| invalid())?;
    if !rest.is_empty() {
        return Err(invalid());
    }
    let mut names = csr.certification_request_info.subject.iter_common_name();
    let common_name = names
        .next()
        .ok_or_else(invalid)?
        .as_str()
        .map_err(|_| invalid())?
        .to_owned();
    if names.next().is_some() || common_name.is_empty() {
        return Err(invalid());
    }
    let mut sans = Vec::new();
    let mut seen = false;
    for extension in csr.requested_extensions().into_iter().flatten() {
        if let ParsedExtension::SubjectAlternativeName(extension) = extension {
            if seen {
                return Err(invalid());
            }
            seen = true;
            for name in &extension.general_names {
                let GeneralName::DNSName(name) = name else {
                    return Err(invalid());
                };
                sans.push((*name).into());
            }
        }
    }
    Ok(CsrIdentity { common_name, sans })
}
