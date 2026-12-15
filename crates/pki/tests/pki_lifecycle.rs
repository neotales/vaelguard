//! Real-key lifecycle and fail-closed tests for both supported algorithms.
use neotales_x509::ssh_cert::{self, CertificateType};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, PublicKeyData};
use time::{Duration, OffsetDateTime};
use vaelguard_core::Id;
use vaelguard_pki::*;

const ALGORITHMS: [CaAlgorithm; 2] = [CaAlgorithm::Ed25519, CaAlgorithm::EcP256];

fn spec(algorithm: CaAlgorithm, path_len: Option<u8>) -> CaSpec {
    CaSpec {
        common_name: "Test CA".into(),
        path_len,
        algorithm,
    }
}

fn role() -> PkiRolePolicy {
    PkiRolePolicy {
        ttl_secs: 3600,
        max_ttl_secs: 7200,
        allowed_domains: vec!["example.com".into()],
        allow_any_name: false,
        server_flag: true,
        client_flag: true,
        algorithms: ALGORITHMS.to_vec(),
    }
}

fn request() -> IssueRequest {
    IssueRequest {
        common_name: "api.example.com".into(),
        sans: vec!["api.example.com".into(), "www.example.com".into()],
        ttl_secs: 3600,
    }
}

fn parse(der: &[u8]) -> x509_parser::certificate::X509Certificate<'_> {
    let (rest, cert) = x509_parser::parse_x509_certificate(der).unwrap();
    assert_eq!(rest, b"");
    cert
}

fn chain(der: &[u8], ca: &[u8]) {
    let cert = parse(der);
    let parent = parse(ca);
    assert_eq!(cert.issuer(), parent.subject());
    cert.verify_signature(Some(parent.public_key())).unwrap();
}

#[test]
fn root_intermediate_leaf_lifecycle_both_algorithms() {
    for alg in ALGORITHMS {
        let root = create_root_ca(&spec(alg, Some(2)), false).unwrap();
        let root_cert = parse(&root.certificate_der);
        let bc = root_cert.basic_constraints().unwrap().unwrap();
        assert!(bc.value.ca);
        assert_eq!(bc.value.path_len_constraint, Some(2));
        let ku = root_cert.key_usage().unwrap().unwrap();
        assert!(ku.value.key_cert_sign() && ku.value.crl_sign());
        let serial = root_cert.raw_serial();
        assert_eq!(serial.len(), 16);
        assert_eq!(serial[0] & 0x80, 0);
        assert!(serial.iter().any(|b| *b != 0));
        chain(&root.certificate_der, &root.certificate_der);
        assert!(
            root.certificate_pem
                .starts_with("-----BEGIN CERTIFICATE-----")
        );
        let intermediate = create_intermediate_ca(
            &root.certificate_der,
            root.private_key_pkcs8.as_bytes(),
            &spec(alg, Some(1)),
            false,
        )
        .unwrap();
        chain(&intermediate.certificate_der, &root.certificate_der);
        let mut policy = role();
        policy.algorithms = vec![alg];
        let leaf = issue_leaf_cert(
            &intermediate.certificate_der,
            intermediate.private_key_pkcs8.as_bytes(),
            &policy,
            &request(),
            false,
        )
        .unwrap();
        chain(&leaf.certificate_der, &intermediate.certificate_der);
        let cert = parse(&leaf.certificate_der);
        assert!(
            cert.validity().not_after.timestamp() - cert.validity().not_before.timestamp() <= 3600
        );
        assert!(!cert.basic_constraints().unwrap().unwrap().value.ca);
        let ku = cert.key_usage().unwrap().unwrap();
        assert!(ku.value.digital_signature());
        assert!(!ku.value.key_cert_sign());
        let eku = cert.extended_key_usage().unwrap().unwrap();
        assert!(eku.value.server_auth && eku.value.client_auth);
        assert_eq!(
            cert.subject_alternative_name()
                .unwrap()
                .unwrap()
                .value
                .general_names
                .len(),
            2
        );
        assert!(
            cert.validity().not_after.timestamp() <= root_cert.validity().not_after.timestamp()
        );
        assert!(
            cert.validity().not_after.timestamp()
                <= OffsetDateTime::now_utc().unix_timestamp() + 3600
        );
        let key = KeyPair::try_from(leaf.private_key_pkcs8.as_ref().unwrap().as_bytes()).unwrap();
        assert_eq!(key.subject_public_key_info(), cert.public_key().raw);
    }
}

#[test]
fn intermediate_path_length_non_ca_and_key_mismatch_rejections() {
    for alg in ALGORITHMS {
        for limit in [0, 1, 2] {
            let parent = create_root_ca(&spec(alg, Some(limit)), false).unwrap();
            for child in [Some(limit), Some(limit + 1), None] {
                assert!(
                    create_intermediate_ca(
                        &parent.certificate_der,
                        parent.private_key_pkcs8.as_bytes(),
                        &spec(alg, child),
                        false,
                    )
                    .is_err()
                );
            }
        }
        let root = create_root_ca(&spec(alg, None), false).unwrap();
        let other = create_root_ca(&spec(alg, None), false).unwrap();
        assert!(
            create_intermediate_ca(
                &root.certificate_der,
                other.private_key_pkcs8.as_bytes(),
                &spec(alg, Some(0)),
                false,
            )
            .is_err()
        );
        let leaf = issue_leaf_cert(
            &root.certificate_der,
            root.private_key_pkcs8.as_bytes(),
            &role(),
            &request(),
            false,
        )
        .unwrap();
        assert!(
            create_intermediate_ca(
                &leaf.certificate_der,
                leaf.private_key_pkcs8.as_ref().unwrap().as_bytes(),
                &spec(alg, Some(0)),
                false,
            )
            .is_err()
        );
        // Parent and child algorithms need not match.
        let other_alg = if alg == CaAlgorithm::Ed25519 {
            CaAlgorithm::EcP256
        } else {
            CaAlgorithm::Ed25519
        };
        let child = create_intermediate_ca(
            &root.certificate_der,
            root.private_key_pkcs8.as_bytes(),
            &spec(other_alg, Some(0)),
            false,
        )
        .unwrap();
        chain(&child.certificate_der, &root.certificate_der);
    }
}

#[test]
fn dns_suffix_lifetime_algorithm_and_eku_constraints() {
    let ca = create_root_ca(&spec(CaAlgorithm::EcP256, None), false).unwrap();
    let issue = |p: &PkiRolePolicy, r: &IssueRequest| {
        issue_leaf_cert(
            &ca.certificate_der,
            ca.private_key_pkcs8.as_bytes(),
            p,
            r,
            false,
        )
    };
    for name in [
        "badexample.com",
        "example.com.attacker.test",
        ".example.com",
        "*.example.com",
        "example.com.",
        "api..example.com",
        "127.0.0.1",
    ] {
        let mut req = request();
        req.common_name = name.into();
        assert!(issue(&role(), &req).is_err(), "{name}");
        req = request();
        req.sans = vec![name.into()];
        assert!(issue(&role(), &req).is_err(), "{name}");
    }
    for name in ["example.com", "nested.api.example.com", "API.EXAMPLE.COM"] {
        let mut req = request();
        req.common_name = name.into();
        assert!(issue(&role(), &req).is_ok());
    }
    for ttl in [0, 7201, u64::MAX] {
        let mut req = request();
        req.ttl_secs = ttl;
        assert!(issue(&role(), &req).is_err());
    }
    let mut policy = role();
    policy.max_ttl_secs = 31_536_001;
    assert!(policy.validate().is_err());
    policy = role();
    policy.ttl_secs = policy.max_ttl_secs + 1;
    assert!(policy.validate().is_err());
    policy = role();
    policy.algorithms.clear();
    assert!(issue(&policy, &request()).is_err());
    policy = role();
    policy.allowed_domains = vec![".*".into()];
    assert!(policy.validate().is_err());
    policy = role();
    policy.allow_any_name = true;
    policy.server_flag = false;
    policy.client_flag = false;
    let cert = issue(&policy, &request()).unwrap();
    assert!(
        parse(&cert.certificate_der)
            .extended_key_usage()
            .unwrap()
            .is_none()
    );
}

fn csr(alg: CaAlgorithm, ca: bool) -> (KeyPair, rcgen::CertificateSigningRequest) {
    let key = KeyPair::generate_for(match alg {
        CaAlgorithm::Ed25519 => &rcgen::PKCS_ED25519,
        CaAlgorithm::EcP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
    })
    .unwrap();
    let mut params = CertificateParams::new(request().sans).unwrap();
    params
        .distinguished_name
        .push(DnType::CommonName, request().common_name);
    params.is_ca = if ca {
        IsCa::Ca(BasicConstraints::Constrained(0))
    } else {
        IsCa::ExplicitNoCa
    };
    let csr = params.serialize_request(&key).unwrap();
    (key, csr)
}

#[test]
fn external_csr_der_and_pem_roundtrip_and_rejections() {
    for alg in ALGORITHMS {
        let ca = create_root_ca(&spec(alg, None), false).unwrap();
        let (external, csr) = csr(alg, false);
        let sign = |bytes: &[u8], p: &PkiRolePolicy, r: &IssueRequest| {
            sign_csr(
                &ca.certificate_der,
                ca.private_key_pkcs8.as_bytes(),
                p,
                bytes,
                r,
                false,
            )
        };
        for bytes in [csr.der().to_vec(), csr.pem().unwrap().into_bytes()] {
            let signed = sign(&bytes, &role(), &request()).unwrap();
            assert!(signed.private_key_pkcs8.is_none());
            assert_eq!(
                parse(&signed.certificate_der).public_key().raw,
                external.subject_public_key_info()
            );
            chain(&signed.certificate_der, &ca.certificate_der);
        }
        let mut tampered = csr.der().to_vec();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(sign(&tampered, &role(), &request()).is_err());
        let (_, ca_request) = self::csr(alg, true);
        assert!(sign(ca_request.der(), &role(), &request()).is_err());
        let mut wrong = request();
        wrong.common_name = "different.example.com".into();
        assert!(sign(csr.der(), &role(), &wrong).is_err());
        wrong = request();
        wrong.sans.clear();
        assert!(sign(csr.der(), &role(), &wrong).is_err());
        let mut denied = role();
        denied.algorithms = vec![if alg == CaAlgorithm::Ed25519 {
            CaAlgorithm::EcP256
        } else {
            CaAlgorithm::Ed25519
        }];
        assert!(sign(csr.der(), &denied, &request()).is_err());
        let mut trailing = csr.der().to_vec();
        trailing.push(0);
        assert!(validate_csr(&trailing).is_err());
        assert!(validate_csr(&vec![0; 65_537]).is_err());
    }
}

#[test]
fn fips_algorithm_gates_for_every_issuance_path() {
    assert!(create_root_ca(&spec(CaAlgorithm::Ed25519, None), true).is_err());
    assert!(create_ssh_ca(CaAlgorithm::Ed25519, true).is_err());
    let ca = create_root_ca(&spec(CaAlgorithm::EcP256, Some(2)), true).unwrap();
    assert!(
        create_intermediate_ca(
            &ca.certificate_der,
            ca.private_key_pkcs8.as_bytes(),
            &spec(CaAlgorithm::Ed25519, Some(0)),
            true
        )
        .is_err()
    );
    let mut p = role();
    p.algorithms = vec![CaAlgorithm::Ed25519];
    assert!(
        issue_leaf_cert(
            &ca.certificate_der,
            ca.private_key_pkcs8.as_bytes(),
            &p,
            &request(),
            true
        )
        .is_err()
    );
    let (_, forbidden) = csr(CaAlgorithm::Ed25519, false);
    assert!(
        sign_csr(
            &ca.certificate_der,
            ca.private_key_pkcs8.as_bytes(),
            &role(),
            forbidden.der(),
            &request(),
            true
        )
        .is_err()
    );
    let (_, approved) = csr(CaAlgorithm::EcP256, false);
    let cert = sign_csr(
        &ca.certificate_der,
        ca.private_key_pkcs8.as_bytes(),
        &role(),
        approved.der(),
        &request(),
        true,
    )
    .unwrap();
    chain(&cert.certificate_der, &ca.certificate_der);
    let ed = create_root_ca(&spec(CaAlgorithm::Ed25519, Some(2)), false).unwrap();
    assert!(
        create_intermediate_ca(
            &ed.certificate_der,
            ed.private_key_pkcs8.as_bytes(),
            &spec(CaAlgorithm::EcP256, Some(0)),
            true
        )
        .is_err()
    );
}

#[test]
fn crl_roundtrip_signatures_status_and_limits() {
    let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    for alg in ALGORITHMS {
        let ca = create_root_ca(&spec(alg, None), false).unwrap();
        let wrong = create_root_ca(&spec(alg, None), false).unwrap();
        let entries = [
            RevokedEntry {
                serial: vec![0x80, 1],
                revoked_at: now - Duration::hours(1),
                reason: Some(1),
            },
            RevokedEntry {
                serial: vec![2],
                revoked_at: now,
                reason: None,
            },
        ];
        let der = build_crl(
            &ca.certificate_der,
            ca.private_key_pkcs8.as_bytes(),
            42,
            now,
            now + Duration::days(1),
            &entries,
        )
        .unwrap();
        let verified = parse_and_verify_crl(&der, &ca.certificate_der).unwrap();
        assert_eq!(verified.crl_number, 42);
        assert_eq!(verified.revoked.len(), 2);
        assert_eq!(verified.this_update, now);
        assert_eq!(verified.next_update, now + Duration::days(1));
        assert_eq!(
            verified.status(&[0, 0x80, 1], false, now),
            CertStatus::Revoked {
                revoked_at: entries[0].revoked_at,
                reason: Some(1)
            }
        );
        assert_eq!(verified.status(&[3], true, now), CertStatus::Good);
        assert_eq!(verified.status(&[3], false, now), CertStatus::Unknown);
        assert_eq!(
            verified.status(&[3], true, now + Duration::days(2)),
            CertStatus::Unknown
        );
        let (_, parsed) = x509_parser::parse_x509_crl(&der).unwrap();
        assert_eq!(
            parsed.issuer().as_raw(),
            parse(&ca.certificate_der).subject().as_raw()
        );
        parsed
            .verify_signature(parse(&ca.certificate_der).public_key())
            .unwrap();
        assert!(crl_der_to_pem(&der).starts_with("-----BEGIN X509 CRL-----\n"));
        assert!(parse_and_verify_crl(&der, &wrong.certificate_der).is_err());
        let mut tampered = der.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(parse_and_verify_crl(&tampered, &ca.certificate_der).is_err());
        let mut trailing = der;
        trailing.push(0);
        assert!(parse_and_verify_crl(&trailing, &ca.certificate_der).is_err());
        assert!(
            build_crl(
                &ca.certificate_der,
                ca.private_key_pkcs8.as_bytes(),
                1,
                now,
                now,
                &[]
            )
            .is_err()
        );
        let empty = build_crl(
            &ca.certificate_der,
            ca.private_key_pkcs8.as_bytes(),
            43,
            now,
            now + Duration::days(1),
            &[],
        )
        .unwrap();
        assert!(
            parse_and_verify_crl(&empty, &ca.certificate_der)
                .unwrap()
                .revoked
                .is_empty()
        );
    }
    assert!(parse_and_verify_crl(&vec![0; 1_048_577], &[]).is_err());
}

#[test]
fn crl_reason_codes_roundtrip() {
    let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    for alg in ALGORITHMS {
        let ca = create_root_ca(&spec(alg, None), false).unwrap();
        for reason in [0, 1, 2, 3, 4, 5, 6, 8, 9, 10] {
            let entry = RevokedEntry {
                serial: vec![3],
                revoked_at: now,
                reason: Some(reason),
            };
            let der = build_crl(
                &ca.certificate_der,
                ca.private_key_pkcs8.as_bytes(),
                44,
                now,
                now + Duration::days(1),
                &[entry],
            )
            .unwrap();
            let parsed = parse_and_verify_crl(&der, &ca.certificate_der).unwrap();
            assert_eq!(
                parsed.revoked[0].reason,
                if reason == 0 { None } else { Some(reason) }
            );
        }
    }
}

#[test]
fn crl_rejects_scoped_lists_and_enforces_explicit_fips_policy() {
    let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    for alg in ALGORITHMS {
        let ca = create_root_ca(&spec(alg, None), false).unwrap();
        let fips = build_crl_with_fips(
            &ca.certificate_der,
            ca.private_key_pkcs8.as_bytes(),
            1,
            now,
            now + Duration::hours(1),
            &[],
            true,
        );
        assert_eq!(fips.is_ok(), alg == CaAlgorithm::EcP256);
        let key = KeyPair::try_from(ca.private_key_pkcs8.as_bytes()).unwrap();
        let issuer =
            rcgen::Issuer::from_ca_cert_der(&ca.certificate_der.as_slice().into(), key).unwrap();
        let scoped = rcgen::CertificateRevocationListParams {
            this_update: now,
            next_update: now + Duration::hours(1),
            crl_number: 2.into(),
            issuing_distribution_point: Some(rcgen::CrlIssuingDistributionPoint {
                distribution_point: rcgen::CrlDistributionPoint {
                    uris: vec!["https://ca.example.com/partial.crl".into()],
                },
                scope: Some(rcgen::CrlScope::UserCertsOnly),
            }),
            revoked_certs: vec![],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&issuer)
        .unwrap();
        let (_, parsed) = x509_parser::parse_x509_crl(scoped.der()).unwrap();
        // An authentic partial CRL cannot establish Good for absent serials.
        parsed
            .verify_signature(parse(&ca.certificate_der).public_key())
            .unwrap();
        assert!(parse_and_verify_crl(scoped.der(), &ca.certificate_der).is_err());
    }
}

fn ssh_role(cert_type: SshCertType) -> SshRolePolicy {
    SshRolePolicy {
        cert_type,
        ttl_secs: 600,
        max_ttl_secs: 1200,
        allowed_principals: vec!["alice".into(), "bob".into()],
        allowed_extensions: vec![
            "permit-pty".into(),
            "permit-user-rc".into(),
            "permit-port-forwarding".into(),
        ],
        force_command: (cert_type == SshCertType::User).then(|| "/usr/bin/true".into()),
        source_address: (cert_type == SshCertType::User)
            .then(|| "192.0.2.0/24,2001:db8::/32".into()),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn ssh_user_host_both_subject_and_ca_algorithms_self_verify() {
    for ca_alg in ALGORITHMS {
        let ca = create_ssh_ca(ca_alg, false).unwrap();
        validate_ssh_public_key(ca.public_key_line.as_bytes()).unwrap();
        for subject_alg in ALGORITHMS {
            let subject = create_ssh_ca(subject_alg, false).unwrap();
            for cert_type in [SshCertType::User, SshCertType::Host] {
                let role = ssh_role(cert_type);
                let req = SshSignRequest {
                    public_key: subject.public_key_line.as_bytes().to_vec(),
                    principals: vec!["alice".into()],
                    ttl_secs: 10_000,
                };
                let signed = sign_ssh_certificate(
                    ca.private_key_pkcs8.as_bytes(),
                    ca_alg,
                    &role,
                    &req,
                    7,
                    1000,
                    false,
                )
                .unwrap();
                let expected = match cert_type {
                    SshCertType::User => CertificateType::User,
                    SshCertType::Host => CertificateType::Host,
                };
                let parsed = ssh_cert::parse_certificate(&signed.blob).unwrap();
                assert_eq!(parsed.principals(), &["alice"]);
                assert_eq!(parsed.subject_public_key_blob(), subject.public_key);
                assert_eq!(parsed.valid_after(), 1000);
                assert_eq!(parsed.valid_before(), 1600);
                if cert_type == SshCertType::User {
                    assert_eq!(parsed.force_command(), Some(b"/usr/bin/true".as_slice()));
                    assert_eq!(
                        parsed.source_address(),
                        Some(b"192.0.2.0/24,2001:db8::/32".as_slice())
                    );
                } else {
                    assert_eq!(parsed.force_command(), None);
                    assert_eq!(parsed.source_address(), None);
                }
                assert_eq!(parsed.extensions().len(), 3);
                ssh_cert::verify_certificate_with_policy(
                    &signed.blob,
                    &ssh_cert::VerificationPolicy::new(&ca.public_key, expected, "alice", 1001)
                        .allow_force_command_for_caller_enforcement(true)
                        .client_ip("192.0.2.1".parse().unwrap()),
                )
                .unwrap();
                assert!(
                    ssh_cert::verify_certificate(
                        &signed.blob,
                        expected,
                        "bob",
                        1001,
                        &["force-command", "source-address"],
                        &ca.public_key
                    )
                    .is_err()
                );
                assert!(
                    ssh_cert::verify_certificate(
                        &signed.blob,
                        expected,
                        "alice",
                        1600,
                        &["force-command", "source-address"],
                        &ca.public_key
                    )
                    .is_err()
                );
                let without_critical_options = ssh_cert::verify_certificate(
                    &signed.blob,
                    expected,
                    "alice",
                    1001,
                    &[],
                    &ca.public_key,
                );
                if cert_type == SshCertType::User {
                    assert!(without_critical_options.is_err());
                } else {
                    without_critical_options.unwrap();
                }
                let mut narrowed = req.clone();
                narrowed.ttl_secs = 1;
                let signed = sign_ssh_certificate(
                    ca.private_key_pkcs8.as_bytes(),
                    ca_alg,
                    &role,
                    &narrowed,
                    8,
                    1000,
                    false,
                )
                .unwrap();
                assert_eq!(
                    ssh_cert::parse_certificate(&signed.blob)
                        .unwrap()
                        .valid_before(),
                    1001
                );
            }
        }
    }
}

#[test]
fn ssh_policy_and_parser_fail_closed() {
    let ca = create_ssh_ca(CaAlgorithm::EcP256, true).unwrap();
    let req = SshSignRequest {
        public_key: ca.public_key.clone(),
        principals: vec!["alice".into()],
        ttl_secs: 600,
    };
    let sign = |p: &SshRolePolicy, r: &SshSignRequest, fips| {
        sign_ssh_certificate(
            ca.private_key_pkcs8.as_bytes(),
            ca.algorithm,
            p,
            r,
            1,
            1000,
            fips,
        )
    };
    assert!(sign(&ssh_role(SshCertType::User), &req, true).is_ok());
    for principals in [
        vec![],
        vec!["mallory".into()],
        vec!["alice".into(), "alice".into()],
    ] {
        let mut r = req.clone();
        r.principals = principals;
        assert!(sign(&ssh_role(SshCertType::User), &r, false).is_err());
    }
    let mut r = req.clone();
    r.ttl_secs = 0;
    assert!(sign(&ssh_role(SshCertType::User), &r, false).is_err());
    let mut role = ssh_role(SshCertType::User);
    role.max_ttl_secs = 86_401;
    assert!(role.validate().is_err());
    role.cert_type = SshCertType::Host;
    role.force_command = None;
    role.source_address = None;
    assert!(role.validate().is_ok());
    role.max_ttl_secs = 604_801;
    assert!(role.validate().is_err());
    role = ssh_role(SshCertType::User);
    role.allowed_extensions.push("unknown-extension".into());
    assert!(sign(&role, &req, false).is_err());
    role = ssh_role(SshCertType::User);
    role.source_address = Some("192.0.2.0/33".into());
    assert!(sign(&role, &req, false).is_err());
    for source in ["192.0.2.1/24", "192.0.2.0/+24"] {
        role.source_address = Some(source.into());
        assert!(role.validate().is_err(), "accepted invalid CIDR {source}");
    }
    let ed = create_ssh_ca(CaAlgorithm::Ed25519, false).unwrap();
    r = req.clone();
    r.public_key = ed.public_key;
    assert!(sign(&ssh_role(SshCertType::User), &r, true).is_err());
    let mut trailing = ca.public_key;
    trailing.push(0);
    assert!(validate_ssh_public_key(&trailing).is_err());
    assert!(validate_ssh_public_key(&vec![0; 16_385]).is_err());
}

fn take_string<'a>(data: &mut &'a [u8]) -> &'a [u8] {
    let n = usize::try_from(u32::from_be_bytes(data[..4].try_into().unwrap())).unwrap();
    let value = &data[4..4 + n];
    *data = &data[4 + n..];
    value
}

#[test]
fn krl_binary_fields_and_ca_scoped_serial_list() {
    for alg in ALGORITHMS {
        let ca = create_ssh_ca(alg, false).unwrap();
        let krl = build_ssh_krl(8, 1000, &ca.public_key, &[99, 1, 5]).unwrap();
        assert_eq!(&krl[..8], b"SSHKRL\n\0");
        assert_eq!(u32::from_be_bytes(krl[8..12].try_into().unwrap()), 1);
        assert_eq!(u64::from_be_bytes(krl[12..20].try_into().unwrap()), 8);
        assert_eq!(u64::from_be_bytes(krl[20..28].try_into().unwrap()), 1000);
        assert_eq!(&krl[28..36], &[0; 8]);
        let mut rest = &krl[36..];
        assert_eq!(take_string(&mut rest), b"");
        assert_eq!(take_string(&mut rest), b"");
        assert_eq!(rest[0], 1);
        rest = &rest[1..];
        let mut section = take_string(&mut rest);
        assert_eq!(rest, b"");
        assert_eq!(take_string(&mut section), ca.public_key);
        assert_eq!(take_string(&mut section), b"");
        assert_eq!(section[0], 0x20);
        section = &section[1..];
        let serials = take_string(&mut section);
        assert_eq!(section, b"");
        assert_eq!(
            serials,
            [1_u64, 5, 99]
                .into_iter()
                .flat_map(u64::to_be_bytes)
                .collect::<Vec<_>>()
        );
        assert!(build_ssh_krl(1, 1000, &ca.public_key, &[1, 1]).is_err());
    }
}

#[test]
fn seal_standard_fips_context_binding_and_all_secret_debugs() {
    let tenant = Id::now_v7();
    let ca_id = Id::now_v7();
    let kek = vaelguard_core::KeyBytes::new([42; 32]);
    let ca = create_root_ca(&spec(CaAlgorithm::EcP256, None), false).unwrap();
    for fips in [false, true] {
        let sealed = seal_ca_key(&ca.private_key_pkcs8, &kek, tenant, ca_id, "x509", fips).unwrap();
        let header = vaelguard_seal::parse_header(
            &sealed,
            vaelguard_seal::KeyKind::SymmetricKey,
            &vaelguard_seal::OpenLimits::standard(),
        )
        .unwrap();
        assert_eq!(
            header.cipher_id,
            if fips {
                vaelguard_seal::CipherId::Aes256Gcm
            } else {
                vaelguard_seal::CipherId::XChaCha20Poly1305
            }
        );
        let opened = open_ca_key(&sealed, &kek, tenant, ca_id, "x509").unwrap();
        assert_eq!(opened.as_bytes(), ca.private_key_pkcs8.as_bytes());
        assert!(open_ca_key(&sealed, &kek, tenant, Id::now_v7(), "x509").is_err());
        assert!(open_ca_key(&sealed, &kek, Id::now_v7(), ca_id, "x509").is_err());
        assert!(open_ca_key(&sealed, &kek, tenant, ca_id, "ssh").is_err());
    }
    let leaf = issue_leaf_cert(
        &ca.certificate_der,
        ca.private_key_pkcs8.as_bytes(),
        &role(),
        &request(),
        false,
    )
    .unwrap();
    let ssh = create_ssh_ca(CaAlgorithm::EcP256, true).unwrap();
    for debug in [
        format!("{ca:?}"),
        format!("{leaf:?}"),
        format!("{ssh:?}"),
        format!("{:?}", ca.private_key_pkcs8),
    ] {
        assert!(debug.contains("[redacted]"));
        assert!(!debug.contains("PRIVATE KEY"));
        assert!(!debug.contains(&format!("{:?}", ca.private_key_pkcs8.as_bytes())));
    }
}

#[test]
fn bounded_parsers_reject_truncation_without_panicking() {
    let (_, csr) = csr(CaAlgorithm::EcP256, false);
    let ssh = create_ssh_ca(CaAlgorithm::EcP256, false).unwrap();
    for end in 0..csr.der().len() {
        assert!(validate_csr(&csr.der()[..end]).is_err());
    }
    for end in 0..ssh.public_key.len() {
        assert!(validate_ssh_public_key(&ssh.public_key[..end]).is_err());
    }
}
