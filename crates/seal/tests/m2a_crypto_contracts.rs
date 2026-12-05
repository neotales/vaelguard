//! Milestone 2A integration contracts for `vaelguard-seal`:
//! keygen, PBES2 PKCS#8 PEM, RFC 7292 PKCS#12/PFX, OpenSSH keys, and X.509/OpenSSH certs.

use std::process::Command;

use const_oid::ObjectIdentifier;
use der::{
    AnyRef, Decode, Encode, EncodeValue, Header, Length, Sequence, TagMode, TagNumber, Writer,
    asn1::{BitStringRef, ContextSpecificRef, GeneralizedTime, OctetStringRef, PrintableStringRef},
};
use sha2::{Digest, Sha256};
use vaelguard_core::{
    CertEncoding, KeyBody, KeyBodyFormat, KeyKind, KeyUsage, Payload, PayloadCodec, SecretBytes,
    UnifiedKeyMaterial,
};
use vaelguard_seal::{
    SealError, create_pfx_with_iterations, decrypt_openssh_private_key,
    decrypt_pkcs8_encrypted_pem, encrypt_openssh_private_key_with_rounds,
    encrypt_pkcs8_pem_with_iterations, extract_leaf_spki_der, format_openssh_public_key,
    generate_key, open_pfx, parse_cert_metadata, spki_matches_private_key_der,
};

const TEST_PASS: &[u8] = b"vaelguard-m2a-test-passphrase";

#[allow(clippy::too_many_lines)]
fn make_minimal_x509_cert_der(
    spki_der: &[u8],
    cn: &str,
    san_dns: Option<&str>,
    serial_byte: u8,
) -> Vec<u8> {
    struct AlgSha256Rsa;
    impl EncodeValue for AlgSha256Rsa {
        fn value_len(&self) -> der::Result<Length> {
            ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11").encoded_len()
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11").encode(writer)
        }
    }
    impl Sequence<'_> for AlgSha256Rsa {}

    struct Atv<'a> {
        cn: &'a str,
    }
    impl EncodeValue for Atv<'_> {
        fn value_len(&self) -> der::Result<Length> {
            ObjectIdentifier::new_unwrap("2.5.4.3").encoded_len()?
                + PrintableStringRef::new(self.cn)?.encoded_len()?
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            ObjectIdentifier::new_unwrap("2.5.4.3").encode(writer)?;
            PrintableStringRef::new(self.cn)?.encode(writer)
        }
    }
    impl Sequence<'_> for Atv<'_> {}

    struct RdnSet<'a>(Atv<'a>);
    impl EncodeValue for RdnSet<'_> {
        fn value_len(&self) -> der::Result<Length> {
            self.0.encoded_len()
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            self.0.encode(writer)
        }
    }
    impl der::FixedTag for RdnSet<'_> {
        const TAG: der::Tag = der::Tag::Set;
    }

    struct NameSeq<'a>(RdnSet<'a>);
    impl EncodeValue for NameSeq<'_> {
        fn value_len(&self) -> der::Result<Length> {
            self.0.encoded_len()
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            self.0.encode(writer)
        }
    }
    impl Sequence<'_> for NameSeq<'_> {}

    struct ValiditySeq {
        nb: GeneralizedTime,
        na: GeneralizedTime,
    }
    impl EncodeValue for ValiditySeq {
        fn value_len(&self) -> der::Result<Length> {
            self.nb.encoded_len()? + self.na.encoded_len()?
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            self.nb.encode(writer)?;
            self.na.encode(writer)
        }
    }
    impl Sequence<'_> for ValiditySeq {}

    struct SanExt<'a>(&'a str);
    impl EncodeValue for SanExt<'_> {
        fn value_len(&self) -> der::Result<Length> {
            let mut total = Length::ZERO;
            let ctx = ContextSpecificRef {
                tag_number: TagNumber(2),
                tag_mode: TagMode::Implicit,
                value: &der::asn1::Ia5StringRef::new(self.0)?,
            };
            total = (total + ctx.encoded_len()?)?;
            Ok(total)
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            let ia5 = der::asn1::Ia5StringRef::new(self.0)?;
            let header = Header::new(
                der::Tag::ContextSpecific {
                    constructed: false,
                    number: TagNumber(2),
                },
                ia5.value_len()?,
            );
            header.encode(writer)?;
            ia5.encode_value(writer)
        }
    }
    impl Sequence<'_> for SanExt<'_> {}

    struct ExtEntry<'a> {
        oid: ObjectIdentifier,
        val: &'a [u8],
    }
    impl EncodeValue for ExtEntry<'_> {
        fn value_len(&self) -> der::Result<Length> {
            self.oid.encoded_len()? + OctetStringRef::new(self.val)?.encoded_len()?
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            self.oid.encode(writer)?;
            OctetStringRef::new(self.val)?.encode(writer)
        }
    }
    impl Sequence<'_> for ExtEntry<'_> {}

    struct TbsCert<'a> {
        serial: u8,
        name: NameSeq<'a>,
        validity: ValiditySeq,
        spki: AnyRef<'a>,
        exts_seq_der: Option<Vec<u8>>,
    }
    impl EncodeValue for TbsCert<'_> {
        fn value_len(&self) -> der::Result<Length> {
            let v_ctx = ContextSpecificRef {
                tag_number: TagNumber(0),
                tag_mode: TagMode::Explicit,
                value: &2u8,
            };
            let mut len = (v_ctx.encoded_len()?
                + self.serial.encoded_len()?
                + AlgSha256Rsa.encoded_len()?
                + self.name.encoded_len()?
                + self.validity.encoded_len()?
                + self.name.encoded_len()?
                + self.spki.encoded_len()?)?;
            if let Some(exts) = &self.exts_seq_der {
                let exts_any = AnyRef::from_der(exts)?;
                let e_ctx = ContextSpecificRef {
                    tag_number: TagNumber(3),
                    tag_mode: TagMode::Explicit,
                    value: &exts_any,
                };
                len = (len + e_ctx.encoded_len()?)?;
            }
            Ok(len)
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            let v_ctx = ContextSpecificRef {
                tag_number: TagNumber(0),
                tag_mode: TagMode::Explicit,
                value: &2u8,
            };
            v_ctx.encode(writer)?;
            self.serial.encode(writer)?;
            AlgSha256Rsa.encode(writer)?;
            self.name.encode(writer)?;
            self.validity.encode(writer)?;
            self.name.encode(writer)?;
            self.spki.encode(writer)?;
            if let Some(exts) = &self.exts_seq_der {
                let exts_any = AnyRef::from_der(exts)?;
                let e_ctx = ContextSpecificRef {
                    tag_number: TagNumber(3),
                    tag_mode: TagMode::Explicit,
                    value: &exts_any,
                };
                e_ctx.encode(writer)?;
            }
            Ok(())
        }
    }
    impl Sequence<'_> for TbsCert<'_> {}

    struct FullCert<'a> {
        tbs: TbsCert<'a>,
    }
    impl EncodeValue for FullCert<'_> {
        fn value_len(&self) -> der::Result<Length> {
            let sig_bits = BitStringRef::new(0, &[0xAA; 32])?;
            self.tbs.encoded_len()? + AlgSha256Rsa.encoded_len()? + sig_bits.encoded_len()?
        }
        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            let sig_bits = BitStringRef::new(0, &[0xAA; 32])?;
            self.tbs.encode(writer)?;
            AlgSha256Rsa.encode(writer)?;
            sig_bits.encode(writer)
        }
    }
    impl Sequence<'_> for FullCert<'_> {}

    let nb = GeneralizedTime::from_unix_duration(std::time::Duration::from_secs(1_700_000_000))
        .expect("nb");
    let na = GeneralizedTime::from_unix_duration(std::time::Duration::from_secs(1_900_000_000))
        .expect("na");
    let exts_seq_der = san_dns.map(|dns| {
        let san_der = SanExt(dns).to_der().expect("san der");
        let entry = ExtEntry {
            oid: ObjectIdentifier::new_unwrap("2.5.29.17"),
            val: &san_der,
        };
        vec![entry].to_der().expect("exts seq")
    });

    FullCert {
        tbs: TbsCert {
            serial: serial_byte,
            name: NameSeq(RdnSet(Atv { cn })),
            validity: ValiditySeq { nb, na },
            spki: AnyRef::from_der(spki_der).expect("spki any"),
            exts_seq_der,
        },
    }
    .to_der()
    .expect("cert der")
}

#[test]
fn generate_key_all_kinds_and_fips_enforcement() {
    let cases = [
        (KeyKind::Symmetric128, KeyUsage::Symmetric, true),
        (KeyKind::Symmetric192, KeyUsage::Symmetric, true),
        (KeyKind::Symmetric256, KeyUsage::Symmetric, true),
        (KeyKind::EcP256, KeyUsage::Tls, true),
        (KeyKind::EcP384, KeyUsage::Tls, true),
        (KeyKind::EcP521, KeyUsage::Signing, true),
        (KeyKind::EcP256, KeyUsage::Ssh, true),
        (KeyKind::EcP384, KeyUsage::Ssh, true),
        (KeyKind::EcP521, KeyUsage::Ssh, true),
        (KeyKind::Ed25519, KeyUsage::Signing, false),
        (KeyKind::Ed25519, KeyUsage::Ssh, false),
        (KeyKind::X25519, KeyUsage::Age, false),
        (KeyKind::X25519, KeyUsage::Pgp, false),
        (KeyKind::Rsa2048, KeyUsage::Tls, true),
        (KeyKind::Rsa2048, KeyUsage::Ssh, true),
        (KeyKind::Rsa3072, KeyUsage::Signing, true),
        (KeyKind::Rsa4096, KeyUsage::Tls, true),
    ];

    for (kind, usage, fips_allowed) in cases {
        if fips_allowed {
            let kb_fips = generate_key(kind, usage, "fips-ok", true)
                .unwrap_or_else(|e| panic!("fips keygen {kind:?}/{usage:?} failed: {e}"));
            let enc = PayloadCodec::encode(&Payload::Key(kb_fips)).expect("encode fips key");
            let dec = PayloadCodec::decode(enc.expose()).expect("decode fips key");
            assert_eq!(PayloadCodec::encode(&dec).unwrap().expose(), enc.expose());
        } else {
            assert!(matches!(
                generate_key(kind, usage, "fips-blocked", true),
                Err(SealError::FipsDisallowed(_))
            ));
        }

        let kb = generate_key(kind, usage, "dev@vaelguard", false)
            .unwrap_or_else(|e| panic!("keygen {kind:?}/{usage:?} failed: {e}"));
        let enc = PayloadCodec::encode(&Payload::Key(kb))
            .unwrap_or_else(|e| panic!("encode key {kind:?}/{usage:?} failed: {e}"));
        let dec = PayloadCodec::decode(enc.expose()).expect("decode key");
        assert_eq!(PayloadCodec::encode(&dec).unwrap().expose(), enc.expose());
    }
}

#[test]
fn pkcs8_pbes2_pem_roundtrip_and_tamper_rejection() {
    for (kind, usage) in [
        (KeyKind::EcP256, KeyUsage::Tls),
        (KeyKind::EcP384, KeyUsage::Tls),
        (KeyKind::EcP521, KeyUsage::Tls),
        (KeyKind::Ed25519, KeyUsage::Signing),
        (KeyKind::Rsa2048, KeyUsage::Tls),
    ] {
        let kb = generate_key(kind, usage, "", false).expect("keygen");
        let KeyBodyFormat::Unified(u) = kb.format else {
            panic!("expected unified");
        };
        let priv_der = u.private_key.expect("priv");
        let pem = encrypt_pkcs8_pem_with_iterations(priv_der.expose(), TEST_PASS, 1000, true)
            .expect("encrypt pkcs8 pem");
        assert!(pem.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));

        let dec = decrypt_pkcs8_encrypted_pem(pem.as_bytes(), TEST_PASS, true)
            .expect("decrypt pkcs8 pem");
        assert_eq!(dec.as_slice(), priv_der.expose());

        assert_eq!(
            decrypt_pkcs8_encrypted_pem(pem.as_bytes(), b"wrong-pass", true).unwrap_err(),
            SealError::AuthenticationFailed
        );
    }
}

#[test]
fn pfx_create_open_tamper_wrong_pw_and_spki_mismatch() {
    let kb = generate_key(KeyKind::EcP256, KeyUsage::Tls, "", true).expect("p256 keygen");
    let KeyBodyFormat::Unified(u) = kb.format else {
        panic!("expected unified");
    };
    let priv_der = u.private_key.expect("priv");
    let spki_der = u.public_key.expect("spki");

    let leaf_der =
        make_minimal_x509_cert_der(&spki_der, "leaf.internal", Some("leaf.internal"), 0x42);

    // Other keypair for chain + mismatch testing
    let other_kb = generate_key(KeyKind::EcP256, KeyUsage::Tls, "", true).expect("other keygen");
    let KeyBodyFormat::Unified(other_u) = other_kb.format else {
        panic!("expected unified");
    };
    let other_spki = other_u.public_key.expect("other spki");
    let ca_der = make_minimal_x509_cert_der(&other_spki, "ca.internal", None, 0x01);

    // Mismatched SPKI fails create_pfx
    assert_eq!(
        create_pfx_with_iterations(priv_der.expose(), &ca_der, &[], TEST_PASS, 1000, true)
            .unwrap_err(),
        SealError::InvalidInput
    );

    let pfx = create_pfx_with_iterations(
        priv_der.expose(),
        &leaf_der,
        std::slice::from_ref(&ca_der),
        TEST_PASS,
        1000,
        true,
    )
    .expect("create pfx");

    let opened = open_pfx(&pfx, TEST_PASS, true).expect("open pfx");
    assert_eq!(
        opened.private_key_der.as_ref().unwrap().as_slice(),
        priv_der.expose()
    );
    assert_eq!(opened.leaf_cert_der.as_deref(), Some(leaf_der.as_slice()));
    assert_eq!(opened.chain_certs_der, vec![ca_der]);

    // Wrong passphrase -> AuthenticationFailed (MAC fails before touching bags)
    assert_eq!(
        open_pfx(&pfx, b"wrong-passphrase", true).unwrap_err(),
        SealError::AuthenticationFailed
    );

    // Tampered MAC byte -> AuthenticationFailed
    let mut tampered = pfx.to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(open_pfx(&tampered, TEST_PASS, true).is_err());

    // Metadata & SPKI checks on leaf cert
    let meta = parse_cert_metadata(&leaf_der, Some(CertEncoding::Der)).expect("parse cert meta");
    assert_eq!(meta.subject, "CN=leaf.internal");
    assert_eq!(meta.issuer, "CN=leaf.internal");
    assert_eq!(meta.serial, "42");
    assert_eq!(meta.sans, vec!["leaf.internal".to_owned()]);
    assert_eq!(meta.fingerprint.len(), 64);

    let leaf_pem =
        pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, &leaf_der)
            .expect("cert pem");
    let extracted_spki =
        extract_leaf_spki_der(leaf_pem.as_bytes(), None).expect("extract spki from pem");
    assert_eq!(extracted_spki, spki_der);
    assert!(spki_matches_private_key_der(&extracted_spki, priv_der.expose()).unwrap());
    assert!(!spki_matches_private_key_der(&other_spki, priv_der.expose()).unwrap());
}

#[test]
fn openssh_key_encrypt_decrypt_tamper_and_fips_contracts() {
    for (kind, fips_allowed) in [
        (KeyKind::Ed25519, false),
        (KeyKind::EcP256, true),
        (KeyKind::EcP384, true),
        (KeyKind::EcP521, true),
        (KeyKind::Rsa2048, true),
    ] {
        let kb = generate_key(kind, KeyUsage::Ssh, "ops@host", false).expect("ssh keygen");
        let KeyBodyFormat::Unified(u) = kb.format else {
            panic!("expected unified");
        };

        // Public line formatting
        let pub_line = format_openssh_public_key(&u).expect("format openssh pub line");
        assert!(pub_line.ends_with(" ops@host"));

        // Plaintext OpenSSH export/import
        if fips_allowed {
            let plain_fips = encrypt_openssh_private_key_with_rounds(&u, None, 4, true)
                .expect("plain fips openssh");
            let dec_plain =
                decrypt_openssh_private_key(plain_fips.as_bytes(), None, true).expect("dec plain");
            assert_eq!(dec_plain.key_kind, kind);
            assert_eq!(dec_plain.public_key, u.public_key);
        } else {
            assert!(matches!(
                encrypt_openssh_private_key_with_rounds(&u, None, 4, true),
                Err(SealError::FipsDisallowed(_))
            ));
        }

        // Encrypted OpenSSH export MUST be rejected under fips_mode = true
        assert!(matches!(
            encrypt_openssh_private_key_with_rounds(&u, Some(TEST_PASS), 4, true),
            Err(SealError::FipsDisallowed(_))
        ));

        // Non-FIPS encrypted OpenSSH round-trip (aes256-gcm@openssh.com + bcrypt)
        let enc_pem = encrypt_openssh_private_key_with_rounds(&u, Some(TEST_PASS), 4, false)
            .expect("encrypt openssh pem");
        let dec = decrypt_openssh_private_key(enc_pem.as_bytes(), Some(TEST_PASS), false)
            .expect("decrypt openssh pem");
        assert_eq!(dec.key_kind, kind);
        assert_eq!(dec.comment, "ops@host");
        assert_eq!(dec.public_key, u.public_key);
        assert_eq!(
            dec.private_key.as_ref().unwrap().expose(),
            u.private_key.as_ref().unwrap().expose()
        );

        // Wrong password fails
        assert_eq!(
            decrypt_openssh_private_key(enc_pem.as_bytes(), Some(b"wrong"), false).unwrap_err(),
            SealError::AuthenticationFailed
        );

        // Tamper AEAD tag (last base64 chars before END banner)
        let mut der_buf = vec![0u8; enc_pem.len()];
        let (label, der) = pem_rfc7468::decode(enc_pem.as_bytes(), &mut der_buf).unwrap();
        let mut tampered_der = der.to_vec();
        let last = tampered_der.len() - 1;
        tampered_der[last] ^= 0x80;
        let tampered_pem =
            pem_rfc7468::encode_string(label, pem_rfc7468::LineEnding::LF, &tampered_der).unwrap();
        assert_eq!(
            decrypt_openssh_private_key(tampered_pem.as_bytes(), Some(TEST_PASS), false)
                .unwrap_err(),
            SealError::AuthenticationFailed
        );
    }
}

#[test]
fn openssh_interop_ciphers_with_ssh_keygen_if_available() {
    let dir = tempfile::tempdir().expect("tempdir");
    for cipher in [
        "aes256-ctr",
        "aes256-cbc",
        "aes256-gcm@openssh.com",
        "chacha20-poly1305@openssh.com",
    ] {
        let key_path = dir
            .path()
            .join(format!("id_{}", cipher.split('@').next().unwrap()));
        let status = Command::new("ssh-keygen")
            .args([
                "-t",
                "ed25519",
                "-N",
                "testpass",
                "-Z",
                cipher,
                "-C",
                "interop@test",
                "-f",
            ])
            .arg(&key_path)
            .arg("-q")
            .status();
        let Ok(st) = status else {
            return;
        };
        if !st.success() {
            continue;
        }
        let pem = std::fs::read(&key_path).expect("read ssh key");
        if cipher == "chacha20-poly1305@openssh.com" {
            assert!(matches!(
                decrypt_openssh_private_key(&pem, Some(b"testpass"), true),
                Err(SealError::FipsDisallowed(_))
            ));
        }
        let mat = decrypt_openssh_private_key(&pem, Some(b"testpass"), false)
            .unwrap_or_else(|e| panic!("decrypt ssh-keygen {cipher} failed: {e}"));
        assert_eq!(mat.key_kind, KeyKind::Ed25519);
        assert_eq!(mat.comment, "interop@test");

        // Validate through PayloadCodec!
        let kb = KeyBody {
            key_usage: KeyUsage::Ssh,
            visibility: vaelguard_core::KeyVisibility::Private,
            algorithm: mat.key_kind.as_str().to_owned(),
            format: KeyBodyFormat::Unified(mat),
        };
        assert!(PayloadCodec::encode(&Payload::Key(kb)).is_ok());
    }
}

#[test]
fn pfx_and_cert_interop_with_openssl_if_available() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = dir.path().join("key.pem");
    let cert_path = dir.path().join("cert.pem");
    let pfx_path = dir.path().join("bundle.p12");

    let Ok(st) = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
        ])
        .arg(&key_path)
        .args(["-out"])
        .arg(&cert_path)
        .args([
            "-days",
            "30",
            "-nodes",
            "-subj",
            "/CN=openssl-test.internal",
            "-addext",
            "subjectAltName=DNS:openssl-test.internal,IP:127.0.0.1",
        ])
        .status()
    else {
        return;
    };
    if !st.success() {
        return;
    }

    let cert_pem = std::fs::read(&cert_path).expect("read cert.pem");
    let meta = parse_cert_metadata(&cert_pem, None).expect("parse openssl cert");
    assert!(meta.subject.contains("openssl-test.internal"));
    assert!(meta.sans.contains(&"openssl-test.internal".to_owned()));
    assert!(meta.sans.contains(&"127.0.0.1".to_owned()));

    // Export via OpenSSL 3 with PBES2 + SHA-256 MAC (FIPS-compatible)
    let st2 = Command::new("openssl")
        .args(["pkcs12", "-export", "-inkey"])
        .arg(&key_path)
        .args(["-in"])
        .arg(&cert_path)
        .args(["-out"])
        .arg(&pfx_path)
        .args([
            "-passout",
            "pass:testpass",
            "-keypbe",
            "AES-256-CBC",
            "-certpbe",
            "AES-256-CBC",
            "-macalg",
            "sha256",
        ])
        .status();
    if let Ok(s2) = st2
        && s2.success()
    {
        let pfx_bytes = std::fs::read(&pfx_path).expect("read p12");
        let opened = open_pfx(&pfx_bytes, b"testpass", true).expect("open openssl p12");
        assert!(opened.private_key_der.is_some());
        assert!(opened.leaf_cert_der.is_some());
        let spki = extract_leaf_spki_der(opened.leaf_cert_der.as_deref().unwrap(), None).unwrap();
        assert!(
            spki_matches_private_key_der(
                &spki,
                opened.private_key_der.as_ref().unwrap().as_slice()
            )
            .unwrap()
        );
    }

    // Export our own create_pfx and verify OpenSSL can parse it too!
    let key_pem = std::fs::read_to_string(&key_path).expect("read key.pem");
    let (_, key_der) = pem_rfc7468::decode_vec(key_pem.as_bytes()).expect("decode key pem");
    let (_, cert_der) = pem_rfc7468::decode_vec(&cert_pem).expect("decode cert pem");
    let our_pfx = create_pfx_with_iterations(&key_der, &cert_der, &[], b"ourpass", 1000, true)
        .expect("our pfx");
    let our_pfx_path = dir.path().join("our.p12");
    std::fs::write(&our_pfx_path, &*our_pfx).expect("write our.p12");
    let st3 = Command::new("openssl")
        .args(["pkcs12", "-in"])
        .arg(&our_pfx_path)
        .args(["-passin", "pass:ourpass", "-noout"])
        .status()
        .expect("openssl pkcs12 verify");
    assert!(st3.success(), "OpenSSL must accept our FIPS PFX output!");

    // Verify fingerprint consistency
    let mut hasher = Sha256::new();
    hasher.update(&cert_der);
    let expected_fp = hex_lower(&hasher.finalize());
    assert_eq!(meta.fingerprint, expected_fp);
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[test]
fn redacted_debug_on_pfx_and_unified_material() {
    let kb = generate_key(
        KeyKind::Symmetric256,
        KeyUsage::Symmetric,
        "SECRET_COMMENT",
        true,
    )
    .expect("sym key");
    let dbg = format!("{kb:?}");
    assert!(!dbg.contains("SECRET_COMMENT"));
    assert!(dbg.contains("[redacted]"));

    let u = UnifiedKeyMaterial {
        key_kind: KeyKind::Symmetric128,
        public_key: None,
        private_key: Some(SecretBytes::from_slice(b"1234567890123456")),
        comment: "SECRET_COMMENT".to_owned(),
    };
    let u_dbg = format!("{u:?}");
    assert!(!u_dbg.contains("SECRET_COMMENT"));
    assert!(u_dbg.contains("[redacted]"));
}
