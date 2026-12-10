use crate::PkiError;
use rcgen::{PublicKeyData, SigningKey};
use sha2::{Digest, Sha256};
use yasna::{DERWriter, Tag, models::ObjectIdentifier};

const MAX_CRL: usize = 1_048_576;

/// Revoked certificate serial and timestamp metadata.
#[derive(Debug, Clone)]
pub struct RevokedEntry {
    /// Positive unsigned serial, at most 20 octets.
    pub serial: Vec<u8>,
    /// Time of revocation.
    pub revoked_at: time::OffsetDateTime,
    /// RFC 5280 reason code (0–6 or 8–10).
    pub reason: Option<u8>,
}
/// Verified CRL metadata.
#[derive(Debug, Clone)]
pub struct ParsedCrl {
    /// Monotonic issuer-local CRL sequence number.
    pub crl_number: u64,
    /// CRL issuance time.
    pub this_update: time::OffsetDateTime,
    /// Required next publication time.
    pub next_update: time::OffsetDateTime,
    /// Revoked certificates.
    pub revoked: Vec<RevokedEntry>,
}
/// Certificate revocation status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertStatus {
    /// Known issued certificate absent from a current CRL.
    Good,
    /// Certificate appears on the CRL.
    Revoked {
        /// Time of revocation.
        revoked_at: time::OffsetDateTime,
        /// Optional RFC 5280 reason.
        reason: Option<u8>,
    },
    /// Unknown serial or stale/not-yet-valid CRL.
    Unknown,
}

impl ParsedCrl {
    /// Look up a serial; only the caller's issuance index can establish that it is known.
    #[must_use]
    pub fn status(
        &self,
        serial: &[u8],
        known_issued: bool,
        now: time::OffsetDateTime,
    ) -> CertStatus {
        if let Some(entry) = self
            .revoked
            .iter()
            .find(|r| normalized(&r.serial) == normalized(serial))
        {
            return CertStatus::Revoked {
                revoked_at: entry.revoked_at,
                reason: entry.reason,
            };
        }
        if known_issued && now >= self.this_update && now < self.next_update {
            CertStatus::Good
        } else {
            CertStatus::Unknown
        }
    }
}

fn normalized(s: &[u8]) -> &[u8] {
    &s[s.iter().position(|b| *b != 0).unwrap_or(s.len())..]
}

fn reason(value: u8) -> Result<(), PkiError> {
    if matches!(value, 0..=6 | 8..=10) {
        Ok(())
    } else {
        Err(PkiError::InvalidInput)
    }
}

fn write_time(writer: DERWriter<'_>, dt: time::OffsetDateTime) {
    let dt = dt.to_offset(time::UtcOffset::UTC);
    let dt = dt - time::Duration::nanoseconds(i64::from(dt.nanosecond()));
    // Callers validate years before reaching yasna's infallible constructors.
    if dt.year() < 2050 {
        writer.write_utctime(&yasna::models::UTCTime::from_datetime(dt));
    } else {
        writer.write_generalized_time(&yasna::models::GeneralizedTime::from_datetime(dt));
    }
}

fn valid_time(dt: time::OffsetDateTime) -> bool {
    (1950..=9999).contains(&dt.to_offset(time::UtcOffset::UTC).year())
}

fn extension(writer: DERWriter<'_>, oid: &[u64], value: &[u8]) {
    writer.write_sequence(|w| {
        w.next().write_oid(&ObjectIdentifier::from_slice(oid));
        w.next().write_bytes(value);
    });
}

fn encode_revoked(
    entries: &[RevokedEntry],
    this_update: time::OffsetDateTime,
) -> Result<Vec<u8>, PkiError> {
    if entries.len() > MAX_CRL / 32 {
        return Err(PkiError::Oversized);
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut encoded = Vec::new();
    for e in entries {
        if e.serial.is_empty()
            || e.serial.len() > 20
            || normalized(&e.serial).is_empty()
            || e.revoked_at.unix_timestamp() > this_update.unix_timestamp()
            || !seen.insert(normalized(&e.serial).to_vec())
            || !valid_time(e.revoked_at)
        {
            return Err(PkiError::InvalidInput);
        }
        if let Some(code) = e.reason {
            reason(code)?;
        }
        let der = yasna::construct_der(|w| {
            w.write_sequence(|w| {
                w.next().write_bigint_bytes(normalized(&e.serial), true);
                write_time(w.next(), e.revoked_at);
                if let Some(code) = e.reason.filter(|c| *c != 0) {
                    w.next().write_sequence(|w| {
                        extension(
                            w.next(),
                            &[2, 5, 29, 21],
                            &yasna::construct_der(|w| w.write_enum(i64::from(code))),
                        );
                    });
                }
            });
        });
        encoded.extend_from_slice(&der);
        if encoded.len() > MAX_CRL - 4096 {
            return Err(PkiError::Oversized);
        }
    }
    Ok(encoded)
}

/// Encode and sign an RFC 5280 v2 CRL including AKI and `CRLNumber`.
///
/// # Errors
/// Rejects invalid CA material, intervals, serials, reasons, duplicates, or output over 1 MiB.
/// This entry point uses standard algorithm policy; FIPS callers must use [`build_crl_with_fips`].
pub fn build_crl(
    ca_cert_der: &[u8],
    ca_key_pkcs8: &[u8],
    crl_seq: u64,
    this_update: time::OffsetDateTime,
    next_update: time::OffsetDateTime,
    revoked_entries: &[RevokedEntry],
) -> Result<Vec<u8>, PkiError> {
    build_crl_with_fips(
        ca_cert_der,
        ca_key_pkcs8,
        crl_seq,
        this_update,
        next_update,
        revoked_entries,
        false,
    )
}

/// Encode a complete issuer-wide CRL using the process's explicit FIPS algorithm policy.
///
/// # Errors
/// Has the same validation as [`build_crl`], and rejects Ed25519 in FIPS mode.
pub fn build_crl_with_fips(
    ca_cert_der: &[u8],
    ca_key_pkcs8: &[u8],
    crl_seq: u64,
    this_update: time::OffsetDateTime,
    next_update: time::OffsetDateTime,
    revoked_entries: &[RevokedEntry],
    fips_mode: bool,
) -> Result<Vec<u8>, PkiError> {
    let this_update = this_update
        .replace_nanosecond(0)
        .map_err(|_| PkiError::InvalidInput)?;
    let next_update = next_update
        .replace_nanosecond(0)
        .map_err(|_| PkiError::InvalidInput)?;
    if crl_seq == 0
        || next_update <= this_update
        || !valid_time(this_update)
        || !valid_time(next_update)
    {
        return Err(PkiError::InvalidInput);
    }
    let signer = crate::ca::issuer(ca_cert_der, ca_key_pkcs8, fips_mode, true)?;
    let ca = crate::ca::certificate(ca_cert_der)?;
    let alg = yasna::construct_der(|w| {
        w.write_sequence(|w| {
            let oid: &[u64] = match signer.key().alg() {
                crate::CaAlgorithm::Ed25519 => &[1, 3, 101, 112],
                crate::CaAlgorithm::EcP256 => &[1, 2, 840, 10045, 4, 3, 2],
            };
            w.next().write_oid(&ObjectIdentifier::from_slice(oid));
        });
    });
    let revoked_der = encode_revoked(revoked_entries, this_update)?;
    let ski = ca
        .extensions()
        .iter()
        .find_map(|ext| match ext.parsed_extension() {
            x509_parser::extensions::ParsedExtension::SubjectKeyIdentifier(ski) => Some(ski.0),
            _ => None,
        });
    let aki = ski.map_or_else(
        || Sha256::digest(signer.key().der_bytes())[..20].to_vec(),
        <[u8]>::to_vec,
    );
    let tbs = yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next().write_u8(1); // v2
            w.next().write_der(&alg);
            // Preserve the exact RDN grouping, attribute types, and string encodings.
            w.next().write_der(ca.subject().as_raw());
            write_time(w.next(), this_update);
            write_time(w.next(), next_update);
            if !revoked_der.is_empty() {
                w.next()
                    .write_sequence(|w| w.next().write_der(&revoked_der));
            }
            w.next().write_tagged(Tag::context(0), |w| {
                w.write_sequence(|w| {
                    let aki = yasna::construct_der(|w| {
                        w.write_sequence(|w| {
                            w.next()
                                .write_tagged_implicit(Tag::context(0), |w| w.write_bytes(&aki));
                        });
                    });
                    extension(w.next(), &[2, 5, 29, 35], &aki);
                    let number = yasna::construct_der(|w| w.write_u64(crl_seq));
                    extension(w.next(), &[2, 5, 29, 20], &number);
                });
            });
        });
    });
    let signature = signer.key().sign(&tbs).map_err(|_| PkiError::Crypto)?;
    let der = yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next().write_der(&tbs);
            w.next().write_der(&alg);
            w.next().write_bitvec_bytes(&signature, signature.len() * 8);
        });
    });
    if der.len() > MAX_CRL {
        return Err(PkiError::Oversized);
    }
    parse_and_verify_crl(&der, ca_cert_der)?;
    Ok(der)
}

/// Parse a bounded DER v2 CRL and verify its signature against the trusted CA.
///
/// Verification authenticates metadata, but does not assert freshness; use `status` with a clock.
///
/// # Errors
/// Rejects malformed, oversized, trailing, non-v2, tampered, or wrong-issuer CRLs.
pub fn parse_and_verify_crl(crl_der: &[u8], ca_cert_der: &[u8]) -> Result<ParsedCrl, PkiError> {
    if crl_der.len() > MAX_CRL {
        return Err(PkiError::Oversized);
    }
    let (rest, crl) =
        x509_parser::parse_x509_crl(crl_der).map_err(|_| PkiError::InvalidCertificate)?;
    if !rest.is_empty() || crl.version() != Some(x509_parser::prelude::X509Version::V2) {
        return Err(PkiError::InvalidCertificate);
    }
    if crl.signature_algorithm != crl.tbs_cert_list.signature
        || crl.signature_value.unused_bits != 0
    {
        return Err(PkiError::InvalidCertificate);
    }
    // This status API supports only complete, direct, issuer-wide CRLs, never delta/scoped CRLs.
    let mut ext_oids = std::collections::BTreeSet::new();
    for ext in crl.extensions() {
        if !ext_oids.insert(ext.oid.as_bytes().to_vec())
            || ext.critical
            || !matches!(
                ext.parsed_extension(),
                x509_parser::extensions::ParsedExtension::AuthorityKeyIdentifier(_)
                    | x509_parser::extensions::ParsedExtension::CRLNumber(_)
            )
        {
            return Err(PkiError::InvalidCertificate);
        }
    }
    let ca = crate::ca::certificate(ca_cert_der)?;
    if crl.issuer() != ca.subject()
        || !ca
            .basic_constraints()
            .map_err(|_| PkiError::InvalidCertificate)?
            .is_some_and(|v| v.value.ca)
        || !ca
            .key_usage()
            .map_err(|_| PkiError::InvalidCertificate)?
            .is_some_and(|v| v.value.crl_sign())
    {
        return Err(PkiError::PolicyDenied);
    }
    crl.verify_signature(ca.public_key())
        .map_err(|_| PkiError::InvalidSignature)?;
    let number = crl
        .crl_number()
        .ok_or(PkiError::InvalidCertificate)?
        .to_bytes_be();
    if number.len() > 8 {
        return Err(PkiError::InvalidCertificate);
    }
    let crl_number = number.iter().fold(0_u64, |n, b| (n << 8) | u64::from(*b));
    let this_update = crl.last_update().to_datetime();
    let next_update = crl
        .next_update()
        .ok_or(PkiError::InvalidCertificate)?
        .to_datetime();
    if crl_number == 0 || next_update <= this_update {
        return Err(PkiError::InvalidCertificate);
    }
    let mut seen = std::collections::BTreeSet::new();
    let revoked = crl
        .iter_revoked_certificates()
        .map(|r| {
            let serial = normalized(r.raw_serial()).to_vec();
            let revoked_at = r.revocation_date.to_datetime();
            if serial.is_empty()
                || serial.len() > 20
                || r.raw_serial()[0] & 0x80 != 0
                || revoked_at > this_update
                || !seen.insert(serial.clone())
            {
                return Err(PkiError::InvalidCertificate);
            }
            r.extensions_map()
                .map_err(|_| PkiError::InvalidCertificate)?;
            if r.extensions().iter().any(|ext| {
                ext.critical
                    || !matches!(
                        ext.parsed_extension(),
                        x509_parser::extensions::ParsedExtension::ReasonCode(_)
                            | x509_parser::extensions::ParsedExtension::InvalidityDate(_)
                    )
            }) {
                return Err(PkiError::InvalidCertificate);
            }
            let code = r.reason_code().map(|(_, c)| c.0);
            if let Some(code) = code {
                reason(code)?;
            }
            Ok(RevokedEntry {
                serial,
                revoked_at,
                reason: code,
            })
        })
        .collect::<Result<Vec<_>, PkiError>>()?;
    Ok(ParsedCrl {
        crl_number,
        this_update,
        next_update,
        revoked,
    })
}

/// Encode public DER CRL bytes as line-wrapped PEM.
#[must_use]
pub fn crl_der_to_pem(der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN X509 CRL-----\n");
    for line in b64.as_bytes().chunks(64) {
        // Base64 is always ASCII.
        pem.extend(line.iter().map(|b| char::from(*b)));
        pem.push('\n');
    }
    pem.push_str("-----END X509 CRL-----\n");
    pem
}

/// Compatibility alias for [`crl_der_to_pem`].
#[must_use]
pub fn crl_to_pem(der: &[u8]) -> String {
    crl_der_to_pem(der)
}
