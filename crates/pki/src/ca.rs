use crate::crypto::{Key, check_algorithm};
use crate::{
    CaAlgorithm, CaSpec, GeneratedCa, IssueRequest, IssuedCert, PkiError, PkiRolePolicy,
    domain_allowed,
};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyUsagePurpose, PublicKeyData,
};
use time::{Duration, OffsetDateTime};

pub(crate) fn certificate(
    der: &[u8],
) -> Result<x509_parser::certificate::X509Certificate<'_>, PkiError> {
    if der.len() > 65_536 {
        return Err(PkiError::Oversized);
    }
    let (rest, cert) =
        x509_parser::parse_x509_certificate(der).map_err(|_| PkiError::InvalidCertificate)?;
    if !rest.is_empty() {
        return Err(PkiError::InvalidCertificate);
    }
    cert.extensions_map()
        .map_err(|_| PkiError::InvalidCertificate)?;
    Ok(cert)
}

pub(crate) fn issuer(
    der: &[u8],
    pkcs8: &[u8],
    fips: bool,
    crl: bool,
) -> Result<rcgen::Issuer<'static, Key>, PkiError> {
    let cert = certificate(der)?;
    if !cert
        .basic_constraints()
        .map_err(|_| PkiError::InvalidCertificate)?
        .is_some_and(|bc| bc.value.ca)
    {
        return Err(PkiError::PolicyDenied);
    }
    let ku = cert.key_usage().map_err(|_| PkiError::InvalidCertificate)?;
    if !ku.is_some_and(|ku| {
        if crl {
            ku.value.crl_sign()
        } else {
            ku.value.key_cert_sign()
        }
    }) {
        return Err(PkiError::PolicyDenied);
    }
    let key = Key::load(pkcs8, fips)?;
    if key.subject_public_key_info() != cert.public_key().raw {
        return Err(PkiError::InvalidKey);
    }
    rcgen::Issuer::from_ca_cert_der(&der.into(), key).map_err(|_| PkiError::InvalidCertificate)
}

fn serial() -> Result<rcgen::SerialNumber, PkiError> {
    let mut bytes = [0_u8; 16];
    loop {
        getrandom::fill(&mut bytes).map_err(|_| PkiError::Crypto)?;
        bytes[0] &= 0x7f;
        if bytes[0] != 0 {
            return Ok(bytes.to_vec().into());
        }
    }
}

fn params(name: &str) -> Result<CertificateParams, PkiError> {
    if name.is_empty() || name.len() > 253 || name.chars().any(char::is_control) {
        return Err(PkiError::InvalidInput);
    }
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    p.distinguished_name = dn;
    p.serial_number = Some(serial()?);
    let now = OffsetDateTime::now_utc();
    p.not_before = now - Duration::minutes(5);
    p.not_after = now + Duration::days(3650);
    Ok(p)
}

fn ca_params(spec: &CaSpec) -> Result<CertificateParams, PkiError> {
    let mut p = params(&spec.common_name)?;
    p.is_ca = IsCa::Ca(spec.path_len.map_or(
        BasicConstraints::Unconstrained,
        BasicConstraints::Constrained,
    ));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    Ok(p)
}

/// Create a self-signed CA with a random positive 128-bit serial.
///
/// # Errors
/// Rejects invalid subjects, forbidden algorithms, or entropy/signing failures.
pub fn create_root_ca(spec: &CaSpec, fips_mode: bool) -> Result<GeneratedCa, PkiError> {
    let key = Key::generate(spec.algorithm, fips_mode)?;
    let cert = ca_params(spec)?
        .self_signed(&key)
        .map_err(|_| PkiError::Crypto)?;
    Ok(GeneratedCa {
        certificate_pem: cert.pem(),
        certificate_der: cert.der().to_vec(),
        private_key_pkcs8: key.export()?,
    })
}

/// Create an intermediate with parent-bounded validity and a strictly narrower constrained path.
///
/// A constrained parent requires a finite, smaller child limit; an unconstrained
/// parent may issue either a constrained or unconstrained intermediate.
///
/// # Errors
/// Rejects non-CA parents, mismatched keys, exhausted paths, or forbidden algorithms.
pub fn create_intermediate_ca(
    parent_cert_der: &[u8],
    parent_key_pkcs8: &[u8],
    spec: &CaSpec,
    fips_mode: bool,
) -> Result<GeneratedCa, PkiError> {
    let parent = certificate(parent_cert_der)?;
    let bc = parent
        .basic_constraints()
        .map_err(|_| PkiError::InvalidCertificate)?
        .ok_or(PkiError::PolicyDenied)?
        .value;
    if let Some(limit) = bc.path_len_constraint
        && (limit == 0 || spec.path_len.is_none_or(|n| u32::from(n) >= limit))
    {
        return Err(PkiError::PolicyDenied);
    }
    let signer = issuer(parent_cert_der, parent_key_pkcs8, fips_mode, false)?;
    let key = Key::generate(spec.algorithm, fips_mode)?;
    let mut p = ca_params(spec)?;
    bound_validity(&mut p, &parent)?;
    let cert = p.signed_by(&key, &signer).map_err(|_| PkiError::Crypto)?;
    verify_chain(cert.der(), parent_cert_der)?;
    Ok(GeneratedCa {
        certificate_pem: cert.pem(),
        certificate_der: cert.der().to_vec(),
        private_key_pkcs8: key.export()?,
    })
}

fn bound_validity(
    p: &mut CertificateParams,
    ca: &x509_parser::certificate::X509Certificate<'_>,
) -> Result<(), PkiError> {
    p.not_before = p.not_before.max(ca.validity().not_before.to_datetime());
    p.not_after = p.not_after.min(ca.validity().not_after.to_datetime());
    if p.not_after <= OffsetDateTime::now_utc() || p.not_after <= p.not_before {
        return Err(PkiError::PolicyDenied);
    }
    Ok(())
}

fn leaf_params(
    p: &mut CertificateParams,
    role: &PkiRolePolicy,
    ttl: u64,
    ca: &[u8],
) -> Result<(), PkiError> {
    p.is_ca = IsCa::ExplicitNoCa;
    p.serial_number = Some(serial()?);
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages.clear();
    if role.server_flag {
        p.extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
    }
    if role.client_flag {
        p.extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
    }
    let now = OffsetDateTime::now_utc();
    p.not_before = now;
    p.not_after = now + Duration::seconds(i64::try_from(ttl).map_err(|_| PkiError::PolicyDenied)?);
    bound_validity(p, &certificate(ca)?)
}

/// Generate a subject key and a CA-signed, role-constrained leaf.
///
/// # Errors
/// Rejects policy violations, invalid CA material, or signing failures.
pub fn issue_leaf_cert(
    ca_cert_der: &[u8],
    ca_key_pkcs8: &[u8],
    role: &PkiRolePolicy,
    req: &IssueRequest,
    fips_mode: bool,
) -> Result<IssuedCert, PkiError> {
    check_role(role, req)?;
    let algorithm = role
        .algorithms
        .iter()
        .copied()
        .find(|a| !fips_mode || *a == CaAlgorithm::EcP256)
        .ok_or(PkiError::PolicyDenied)?;
    let key = Key::generate(algorithm, fips_mode)?;
    let signer = issuer(ca_cert_der, ca_key_pkcs8, fips_mode, false)?;
    let mut p = params(&req.common_name)?;
    p.subject_alt_names = req
        .sans
        .iter()
        .map(|s| {
            s.clone()
                .try_into()
                .map(rcgen::SanType::DnsName)
                .map_err(|_| PkiError::InvalidInput)
        })
        .collect::<Result<_, _>>()?;
    leaf_params(&mut p, role, req.ttl_secs, ca_cert_der)?;
    let cert = p.signed_by(&key, &signer).map_err(|_| PkiError::Crypto)?;
    verify_chain(cert.der(), ca_cert_der)?;
    Ok(IssuedCert {
        certificate_der: cert.der().to_vec(),
        certificate_pem: cert.pem(),
        private_key_pkcs8: Some(key.export()?),
    })
}

/// Parse and verify a bounded PKCS#10 CSR, then sign its subject and SPKI.
///
/// CSR names must match the request exactly; requested privileges are replaced by role privileges.
///
/// # Errors
/// Rejects malformed or incorrectly signed CSRs, CA requests, or policy violations.
pub fn sign_csr(
    ca_cert_der: &[u8],
    ca_key_pkcs8: &[u8],
    role: &PkiRolePolicy,
    csr_der_or_pem: &[u8],
    req: &IssueRequest,
    fips_mode: bool,
) -> Result<IssuedCert, PkiError> {
    let mut csr = parse_csr(csr_der_or_pem, fips_mode)?;
    check_role(role, req)?;
    let alg = if csr.public_key.algorithm() == &rcgen::PKCS_ED25519 {
        CaAlgorithm::Ed25519
    } else if csr.public_key.algorithm() == &rcgen::PKCS_ECDSA_P256_SHA256 {
        CaAlgorithm::EcP256
    } else {
        return Err(PkiError::UnsupportedAlgorithm);
    };
    check_algorithm(alg, fips_mode)?;
    if !role.algorithms.contains(&alg) || matches!(csr.params.is_ca, IsCa::Ca(_)) {
        return Err(PkiError::PolicyDenied);
    }
    let common_name = match csr.params.distinguished_name.get(&DnType::CommonName) {
        Some(rcgen::DnValue::Utf8String(s)) => s.as_str(),
        Some(rcgen::DnValue::PrintableString(s)) => s.as_str(),
        Some(rcgen::DnValue::Ia5String(s)) => s.as_str(),
        _ => return Err(PkiError::PolicyDenied),
    };
    if common_name != req.common_name {
        return Err(PkiError::PolicyDenied);
    }
    let names = csr
        .params
        .subject_alt_names
        .iter()
        .map(|san| match san {
            rcgen::SanType::DnsName(n) => Ok(n.as_str().to_owned()),
            _ => Err(PkiError::PolicyDenied),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut requested = req.sans.clone();
    let mut actual = names;
    requested.sort();
    actual.sort();
    if requested != actual {
        return Err(PkiError::PolicyDenied);
    }
    leaf_params(&mut csr.params, role, req.ttl_secs, ca_cert_der)?;
    let signer = issuer(ca_cert_der, ca_key_pkcs8, fips_mode, false)?;
    let cert = csr.signed_by(&signer).map_err(|_| PkiError::Crypto)?;
    verify_chain(cert.der(), ca_cert_der)?;
    Ok(IssuedCert {
        certificate_der: cert.der().to_vec(),
        certificate_pem: cert.pem(),
        private_key_pkcs8: None,
    })
}

/// Validate the bounded CSR parser independently of any CA or role.
///
/// # Errors
/// Rejects oversized, malformed, trailing, or incorrectly signed requests.
pub fn validate_csr(bytes: &[u8]) -> Result<(), PkiError> {
    parse_csr(bytes, false).map(|_| ())
}

fn parse_csr(bytes: &[u8], fips: bool) -> Result<rcgen::CertificateSigningRequestParams, PkiError> {
    use x509_parser::prelude::FromDer;
    if bytes.len() > 65_536 {
        return Err(PkiError::Oversized);
    }
    let decoded;
    let der = if bytes.iter().copied().find(|b| !b.is_ascii_whitespace()) == Some(b'-') {
        let pem = std::str::from_utf8(bytes).map_err(|_| PkiError::InvalidCsr)?;
        decoded = neotales_x509::pem::decode(pem, "CERTIFICATE REQUEST")
            .map_err(|_| PkiError::InvalidCsr)?;
        rustls_pki_types::CertificateSigningRequestDer::from(decoded.as_slice())
    } else {
        bytes.into()
    };
    let (rest, parsed) =
        x509_parser::certification_request::X509CertificationRequest::from_der(&der)
            .map_err(|_| PkiError::InvalidCsr)?;
    if !rest.is_empty() {
        return Err(PkiError::InvalidCsr);
    }
    if fips
        && (parsed.signature_algorithm.algorithm.to_id_string() != "1.2.840.10045.4.3.2"
            || parsed
                .certification_request_info
                .subject_pki
                .algorithm
                .algorithm
                .to_id_string()
                != "1.2.840.10045.2.1")
    {
        return Err(PkiError::UnsupportedAlgorithm);
    }
    if fips
        && parsed
            .certification_request_info
            .subject_pki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.as_oid().ok())
            .is_none_or(|oid| oid.to_id_string() != "1.2.840.10045.3.1.7")
    {
        return Err(PkiError::UnsupportedAlgorithm);
    }
    if parsed.certification_request_info.version != x509_parser::prelude::X509Version::V1 {
        return Err(PkiError::InvalidCsr);
    }
    let mut attributes = std::collections::BTreeSet::new();
    if parsed
        .certification_request_info
        .iter_attributes()
        .any(|attr| !attributes.insert(attr.oid.as_bytes().to_vec()))
    {
        return Err(PkiError::InvalidCsr);
    }
    // rcgen's request model has one value per DN OID; reject lossy duplicate attributes.
    let mut subject_oids = std::collections::BTreeSet::new();
    if parsed
        .certification_request_info
        .subject
        .iter_attributes()
        .any(|attr| !subject_oids.insert(attr.attr_type().as_bytes().to_vec()))
    {
        return Err(PkiError::InvalidCsr);
    }
    for attr in parsed.certification_request_info.iter_attributes() {
        if let x509_parser::cri_attributes::ParsedCriAttribute::ExtensionRequest(request) =
            attr.parsed_attribute()
        {
            let mut oids = std::collections::BTreeSet::new();
            for ext in &request.extensions {
                if !oids.insert(ext.oid.as_bytes().to_vec())
                    || matches!(ext.parsed_extension(),
                        x509_parser::extensions::ParsedExtension::BasicConstraints(bc) if bc.ca)
                {
                    return Err(PkiError::InvalidCsr);
                }
            }
        }
    }
    rcgen::CertificateSigningRequestParams::from_der(&der).map_err(|_| PkiError::InvalidCsr)
}

fn check_role(role: &PkiRolePolicy, req: &IssueRequest) -> Result<(), PkiError> {
    role.validate()?;
    if req.ttl_secs == 0
        || req.ttl_secs > role.max_ttl_secs
        || req.sans.len() > 64
        || !domain_allowed(&req.common_name, &role.allowed_domains, role.allow_any_name)
        || req
            .sans
            .iter()
            .any(|s| !domain_allowed(s, &role.allowed_domains, role.allow_any_name))
    {
        return Err(PkiError::PolicyDenied);
    }
    Ok(())
}

pub(crate) fn verify_chain(der: &[u8], ca: &[u8]) -> Result<(), PkiError> {
    let cert = certificate(der)?;
    let parent = certificate(ca)?;
    if cert.issuer() != parent.subject() {
        return Err(PkiError::InvalidCertificate);
    }
    cert.verify_signature(Some(parent.public_key()))
        .map_err(|_| PkiError::InvalidSignature)
}
