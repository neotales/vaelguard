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
    CertEncoding, KeyBody, KeyBodyFormat, KeyKind, KeyUsage, SecretBytes, UnifiedKeyMaterial,
    Vgpm2Codec, Vgpm2Payload,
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
            let enc = Vgpm2Codec::encode(&Vgpm2Payload::Key(kb_fips)).expect("encode fips key");
            let dec = Vgpm2Codec::decode(enc.expose()).expect("decode fips key");
            let Vgpm2Payload::Key(decoded_key) = dec else {
                panic!("expected key payload");
            };
            assert_eq!(
                Vgpm2Codec::encode(&Vgpm2Payload::Key(decoded_key))
                    .unwrap()
                    .expose(),
                enc.expose()
            );
        } else {
            assert!(matches!(
                generate_key(kind, usage, "fips-blocked", true),
                Err(SealError::FipsDisallowed(_))
            ));
        }

        let kb = generate_key(kind, usage, "dev@vaelguard", false)
            .unwrap_or_else(|e| panic!("keygen {kind:?}/{usage:?} failed: {e}"));
        let enc = Vgpm2Codec::encode(&Vgpm2Payload::Key(kb))
            .unwrap_or_else(|e| panic!("encode key {kind:?}/{usage:?} failed: {e}"));
        let dec = Vgpm2Codec::decode(enc.expose()).expect("decode key");
        let Vgpm2Payload::Key(decoded_key) = dec else {
            panic!("expected key payload");
        };
        assert_eq!(
            Vgpm2Codec::encode(&Vgpm2Payload::Key(decoded_key))
                .unwrap()
                .expose(),
            enc.expose()
        );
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
        let fips = kind.is_fips_allowed();
        if !fips {
            assert!(matches!(
                encrypt_pkcs8_pem_with_iterations(priv_der.expose(), TEST_PASS, 1000, true),
                Err(SealError::FipsDisallowed(_))
            ));
        }
        let pem = encrypt_pkcs8_pem_with_iterations(priv_der.expose(), TEST_PASS, 1000, fips)
            .expect("encrypt pkcs8 pem");
        assert!(pem.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));

        let dec = decrypt_pkcs8_encrypted_pem(pem.as_bytes(), TEST_PASS, fips)
            .expect("decrypt pkcs8 pem");
        assert_eq!(dec.as_slice(), priv_der.expose());

        if !fips {
            assert!(matches!(
                decrypt_pkcs8_encrypted_pem(pem.as_bytes(), TEST_PASS, true),
                Err(SealError::FipsDisallowed(_))
            ));
        }

        assert_eq!(
            decrypt_pkcs8_encrypted_pem(pem.as_bytes(), b"wrong-pass", fips).unwrap_err(),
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
    let dir = canonical_tempdir().expect("tempdir");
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

        // Validate through Vgpm2Codec!
        let kb = KeyBody {
            key_usage: KeyUsage::Ssh,
            visibility: vaelguard_core::KeyVisibility::Private,
            algorithm: mat.key_kind.as_str().to_owned(),
            format: KeyBodyFormat::Unified(mat),
        };
        assert!(Vgpm2Codec::encode(&Vgpm2Payload::Key(kb)).is_ok());
    }
}

#[test]
fn pfx_and_cert_interop_with_openssl_if_available() {
    let dir = canonical_tempdir().expect("tempdir");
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

fn encode_der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = body.len();
    if len < 128 {
        #[allow(clippy::cast_possible_truncation)]
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        #[allow(clippy::cast_possible_truncation)]
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        #[allow(clippy::cast_possible_truncation)]
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x83);
        let b = u32::try_from(len).expect("len fits u32").to_be_bytes();
        out.extend_from_slice(&b[1..4]);
    }
    out.extend_from_slice(body);
    out
}

fn encode_der_uint_positive(val: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(val.len() + 1);
    if val.is_empty() || (val[0] & 0x80) != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(val);
    encode_der_tlv(0x02, &body)
}

fn make_synthetic_rsa_pkcs8_der(modulus_bytes: usize) -> Vec<u8> {
    let mut modulus = vec![0x01; modulus_bytes];
    modulus[0] = 0x81;
    let e = [0x01, 0x00, 0x01];
    let zero = [0x00];
    let half = (modulus_bytes / 2).max(16);
    let prime = vec![0x81; half];

    let mut rsa_inner = Vec::new();
    rsa_inner.extend_from_slice(&encode_der_tlv(0x02, &zero)); // version = 0
    rsa_inner.extend_from_slice(&encode_der_uint_positive(&modulus)); // n
    rsa_inner.extend_from_slice(&encode_der_uint_positive(&e)); // e
    rsa_inner.extend_from_slice(&encode_der_uint_positive(&modulus)); // d
    rsa_inner.extend_from_slice(&encode_der_uint_positive(&prime)); // p
    rsa_inner.extend_from_slice(&encode_der_uint_positive(&prime)); // q
    rsa_inner.extend_from_slice(&encode_der_uint_positive(&prime)); // dp
    rsa_inner.extend_from_slice(&encode_der_uint_positive(&prime)); // dq
    rsa_inner.extend_from_slice(&encode_der_uint_positive(&prime)); // qi
    let rsa_priv_der = encode_der_tlv(0x30, &rsa_inner);

    // AlgorithmIdentifier: rsaEncryption (1.2.840.113549.1.1.1) + NULL
    let rsa_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1")
        .to_der()
        .expect("oid der");
    let mut alg_inner = Vec::new();
    alg_inner.extend_from_slice(&rsa_oid);
    alg_inner.extend_from_slice(&[0x05, 0x00]); // NULL
    let alg_der = encode_der_tlv(0x30, &alg_inner);

    let mut pki_inner = Vec::new();
    pki_inner.extend_from_slice(&encode_der_tlv(0x02, &zero));
    pki_inner.extend_from_slice(&alg_der);
    pki_inner.extend_from_slice(&encode_der_tlv(0x04, &rsa_priv_der));
    encode_der_tlv(0x30, &pki_inner)
}

fn make_synthetic_rsa_spki_der(modulus_bytes: usize) -> Vec<u8> {
    let mut modulus = vec![0x01; modulus_bytes];
    modulus[0] = 0x81;
    let e = [0x01, 0x00, 0x01];
    let mut rsa_pub_inner = Vec::new();
    rsa_pub_inner.extend_from_slice(&encode_der_uint_positive(&modulus));
    rsa_pub_inner.extend_from_slice(&encode_der_uint_positive(&e));
    let rsa_pub_der = encode_der_tlv(0x30, &rsa_pub_inner);

    let rsa_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1")
        .to_der()
        .expect("oid der");
    let mut alg_inner = Vec::new();
    alg_inner.extend_from_slice(&rsa_oid);
    alg_inner.extend_from_slice(&[0x05, 0x00]);
    let alg_der = encode_der_tlv(0x30, &alg_inner);

    let mut bit_string_body = Vec::with_capacity(1 + rsa_pub_der.len());
    bit_string_body.push(0x00); // unused_bits = 0
    bit_string_body.extend_from_slice(&rsa_pub_der);

    let mut spki_inner = Vec::new();
    spki_inner.extend_from_slice(&alg_der);
    spki_inner.extend_from_slice(&encode_der_tlv(0x03, &bit_string_body));
    encode_der_tlv(0x30, &spki_inner)
}

fn make_ed25519_pkcs8_with_seed(seed_bytes: &[u8]) -> Vec<u8> {
    let oid = ObjectIdentifier::new_unwrap("1.3.101.112")
        .to_der()
        .expect("ed25519 oid");
    let alg_der = encode_der_tlv(0x30, &oid);
    let inner_oct = encode_der_tlv(0x04, seed_bytes);
    let outer_oct = encode_der_tlv(0x04, &inner_oct);
    let mut pki_inner = Vec::new();
    pki_inner.extend_from_slice(&encode_der_tlv(0x02, &[0x00]));
    pki_inner.extend_from_slice(&alg_der);
    pki_inner.extend_from_slice(&outer_oct);
    encode_der_tlv(0x30, &pki_inner)
}

fn build_signed_pfx_from_auth_safe_items(
    content_infos_der: Vec<Vec<u8>>,
    passphrase: &[u8],
    mac_iterations: u32,
) -> Vec<u8> {
    use hmac::{Hmac, KeyInit, Mac};

    let mut seq_body = Vec::new();
    for ci in content_infos_der {
        seq_body.extend_from_slice(&ci);
    }
    let auth_safe_bytes = encode_der_tlv(0x30, &seq_body);
    let auth_safe_octets = encode_der_tlv(0x04, &auth_safe_bytes);
    let oid_data = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1")
        .to_der()
        .expect("pkcs7-data oid");
    let mut auth_safe_ci_body = Vec::new();
    auth_safe_ci_body.extend_from_slice(&oid_data);
    auth_safe_ci_body.extend_from_slice(&encode_der_tlv(0xA0, &auth_safe_octets));
    let auth_safe_ci = encode_der_tlv(0x30, &auth_safe_ci_body);

    let salt = [0x11u8; 16];
    // Encode BMP password
    let text = String::from_utf8_lossy(passphrase);
    let mut bmp_pass = Vec::with_capacity(text.len() * 2 + 2);
    for unit in text.encode_utf16() {
        bmp_pass.extend_from_slice(&unit.to_be_bytes());
    }
    bmp_pass.extend_from_slice(&[0x00, 0x00]);

    // RFC 7292 Appendix B.2 SHA-256 MAC key (u=32, v=64, ID=3)
    let (u, v) = (32usize, 64usize);
    let diversifier = vec![3u8; v];
    let s_len = salt.len().div_ceil(v) * v;
    let p_len = bmp_pass.len().div_ceil(v) * v;
    let mut i_buf = Vec::with_capacity(s_len + p_len);
    for idx in 0..s_len {
        i_buf.push(salt[idx % salt.len()]);
    }
    for idx in 0..p_len {
        i_buf.push(bmp_pass[idx % bmp_pass.len()]);
    }
    let mut a = {
        let mut h = Sha256::new();
        h.update(&diversifier);
        h.update(&i_buf);
        h.finalize().to_vec()
    };
    for _ in 1..mac_iterations {
        a = Sha256::digest(&a).to_vec();
    }
    let mac_key = &a[..u];
    let mut hmac = <Hmac<Sha256> as KeyInit>::new_from_slice(mac_key).expect("hmac key");
    hmac.update(&auth_safe_bytes);
    let mac_digest = hmac.finalize().into_bytes();

    // DigestInfo
    let oid_sha256 = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1")
        .to_der()
        .expect("sha256 oid");
    let mut sha256_alg_body = Vec::new();
    sha256_alg_body.extend_from_slice(&oid_sha256);
    sha256_alg_body.extend_from_slice(&[0x05, 0x00]);
    let sha256_alg = encode_der_tlv(0x30, &sha256_alg_body);

    let mut digest_info_body = Vec::new();
    digest_info_body.extend_from_slice(&sha256_alg);
    digest_info_body.extend_from_slice(&encode_der_tlv(0x04, &mac_digest));
    let digest_info = encode_der_tlv(0x30, &digest_info_body);

    let mut mac_data_body = Vec::new();
    mac_data_body.extend_from_slice(&digest_info);
    mac_data_body.extend_from_slice(&encode_der_tlv(0x04, &salt));
    mac_data_body.extend_from_slice(&mac_iterations.to_der().expect("iter der"));
    let mac_data = encode_der_tlv(0x30, &mac_data_body);

    let mut pfx_body = Vec::new();
    pfx_body.extend_from_slice(&encode_der_tlv(0x02, &[0x03]));
    pfx_body.extend_from_slice(&auth_safe_ci);
    pfx_body.extend_from_slice(&mac_data);
    encode_der_tlv(0x30, &pfx_body)
}

#[test]
fn fips_enforcement_pkcs8_and_pfx_import_export() {
    use vaelguard_seal::{decrypt_pkcs8_encrypted_der, validate_pkcs8_fips};

    // Valid FIPS keys pass validate_pkcs8_fips
    for (kind, usage) in [
        (KeyKind::EcP256, KeyUsage::Tls),
        (KeyKind::EcP384, KeyUsage::Tls),
        (KeyKind::EcP521, KeyUsage::Signing),
        (KeyKind::Rsa2048, KeyUsage::Tls),
    ] {
        let kb = generate_key(kind, usage, "", true).expect("fips keygen");
        let KeyBodyFormat::Unified(u) = kb.format else {
            panic!("expected unified");
        };
        let priv_der = u.private_key.expect("priv");
        validate_pkcs8_fips(priv_der.expose()).expect("fips key passes validate_pkcs8_fips");
    }

    // Ed25519 and X25519 rejected on validate_pkcs8_fips, PKCS#8 export/import, and PFX export/import
    for (kind, usage) in [
        (KeyKind::Ed25519, KeyUsage::Signing),
        (KeyKind::X25519, KeyUsage::Pgp),
    ] {
        let kb = generate_key(kind, usage, "", false).expect("non-fips keygen");
        let KeyBodyFormat::Unified(u) = kb.format else {
            panic!("expected unified");
        };
        let priv_der = u.private_key.expect("priv");
        let spki_der = u.public_key.expect("spki");

        assert!(matches!(
            validate_pkcs8_fips(priv_der.expose()),
            Err(SealError::FipsDisallowed(_))
        ));
        assert!(matches!(
            encrypt_pkcs8_pem_with_iterations(priv_der.expose(), TEST_PASS, 100, true),
            Err(SealError::FipsDisallowed(_))
        ));

        let pem_non_fips =
            encrypt_pkcs8_pem_with_iterations(priv_der.expose(), TEST_PASS, 100, false)
                .expect("non-fips encrypt");
        assert!(matches!(
            decrypt_pkcs8_encrypted_pem(pem_non_fips.as_bytes(), TEST_PASS, true),
            Err(SealError::FipsDisallowed(_))
        ));
        let mut der_buf = vec![0u8; pem_non_fips.len()];
        let (_, epki_der) =
            pem_rfc7468::decode(pem_non_fips.as_bytes(), &mut der_buf).expect("pem decode");
        assert!(matches!(
            decrypt_pkcs8_encrypted_der(epki_der, TEST_PASS, true),
            Err(SealError::FipsDisallowed(_))
        ));

        let cert_der = make_minimal_x509_cert_der(&spki_der, "nonfips.internal", None, 0x07);
        assert!(matches!(
            create_pfx_with_iterations(priv_der.expose(), &cert_der, &[], TEST_PASS, 100, true),
            Err(SealError::FipsDisallowed(_))
        ));

        let pfx_non_fips =
            create_pfx_with_iterations(priv_der.expose(), &cert_der, &[], TEST_PASS, 100, false)
                .expect("non-fips create_pfx");
        assert!(matches!(
            open_pfx(&pfx_non_fips, TEST_PASS, true),
            Err(SealError::FipsDisallowed(_))
        ));
        assert!(open_pfx(&pfx_non_fips, TEST_PASS, false).is_ok());
    }
}

#[test]
fn fips_enforcement_unencrypted_keybag_rsa1024_and_unknown_oid() {
    use vaelguard_seal::validate_pkcs8_fips;

    // Unencrypted PKCS12 KeyBag (OID 1.2.840.113549.1.12.10.1.1) with Ed25519 is rejected in FIPS mode
    let kb = generate_key(KeyKind::Ed25519, KeyUsage::Signing, "", false).expect("ed25519 keygen");
    let KeyBodyFormat::Unified(u) = kb.format else {
        panic!("expected unified");
    };
    let priv_der = u.private_key.expect("priv");
    let oid_key_bag = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.1")
        .to_der()
        .expect("key bag oid");
    let mut bag_body = Vec::new();
    bag_body.extend_from_slice(&oid_key_bag);
    bag_body.extend_from_slice(&encode_der_tlv(0xA0, priv_der.expose()));
    let key_bag = encode_der_tlv(0x30, &bag_body);
    let safe_contents = encode_der_tlv(0x30, &key_bag);
    let safe_octets = encode_der_tlv(0x04, &safe_contents);
    let oid_data = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1")
        .to_der()
        .expect("data oid");
    let mut ci_body = Vec::new();
    ci_body.extend_from_slice(&oid_data);
    ci_body.extend_from_slice(&encode_der_tlv(0xA0, &safe_octets));
    let ci = encode_der_tlv(0x30, &ci_body);
    let pfx_unencrypted_bag = build_signed_pfx_from_auth_safe_items(vec![ci], TEST_PASS, 100);
    assert!(matches!(
        open_pfx(&pfx_unencrypted_bag, TEST_PASS, true),
        Err(SealError::FipsDisallowed(_))
    ));
    assert!(open_pfx(&pfx_unencrypted_bag, TEST_PASS, false).is_ok());

    // RSA-1024 rejected by validate_pkcs8_fips and PKCS#8 export/import
    let rsa1024_der = make_synthetic_rsa_pkcs8_der(128);
    assert!(matches!(
        validate_pkcs8_fips(&rsa1024_der),
        Err(SealError::FipsDisallowed(_))
    ));
    assert!(matches!(
        encrypt_pkcs8_pem_with_iterations(&rsa1024_der, TEST_PASS, 100, true),
        Err(SealError::FipsDisallowed(_))
    ));
    let rsa1024_pem = encrypt_pkcs8_pem_with_iterations(&rsa1024_der, TEST_PASS, 100, false)
        .expect("non-fips rsa1024 encrypt");
    assert!(matches!(
        decrypt_pkcs8_encrypted_pem(rsa1024_pem.as_bytes(), TEST_PASS, true),
        Err(SealError::FipsDisallowed(_))
    ));

    // Unknown OID rejected by validate_pkcs8_fips
    let unknown_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.99")
        .to_der()
        .expect("oid");
    let alg_der = encode_der_tlv(0x30, &unknown_oid);
    let mut pki_inner = Vec::new();
    pki_inner.extend_from_slice(&encode_der_tlv(0x02, &[0x00]));
    pki_inner.extend_from_slice(&alg_der);
    pki_inner.extend_from_slice(&encode_der_tlv(0x04, &[0x01, 0x02]));
    let unknown_pki = encode_der_tlv(0x30, &pki_inner);
    assert!(matches!(
        validate_pkcs8_fips(&unknown_pki),
        Err(SealError::FipsDisallowed(_))
    ));
}

fn make_pbes2_alg_der_for_test(iters: u32) -> Vec<u8> {
    let oid_pbes2 = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.13")
        .to_der()
        .expect("pbes2");
    let oid_pbkdf2 = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.12")
        .to_der()
        .expect("pbkdf2");
    let oid_hmac_sha256 = ObjectIdentifier::new_unwrap("1.2.840.113549.2.9")
        .to_der()
        .expect("hmac-sha256");
    let oid_aes256_cbc = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.42")
        .to_der()
        .expect("aes256-cbc");

    let mut prf_body = Vec::new();
    prf_body.extend_from_slice(&oid_hmac_sha256);
    prf_body.extend_from_slice(&[0x05, 0x00]);
    let prf_seq = encode_der_tlv(0x30, &prf_body);

    let mut pbkdf2_params = Vec::new();
    pbkdf2_params.extend_from_slice(&encode_der_tlv(0x04, &[0x22; 16]));
    pbkdf2_params.extend_from_slice(&iters.to_der().expect("iter"));
    pbkdf2_params.extend_from_slice(&prf_seq);
    let pbkdf2_params_seq = encode_der_tlv(0x30, &pbkdf2_params);

    let mut kdf_seq = Vec::new();
    kdf_seq.extend_from_slice(&oid_pbkdf2);
    kdf_seq.extend_from_slice(&pbkdf2_params_seq);
    let kdf_alg = encode_der_tlv(0x30, &kdf_seq);

    let mut scheme_seq = Vec::new();
    scheme_seq.extend_from_slice(&oid_aes256_cbc);
    scheme_seq.extend_from_slice(&encode_der_tlv(0x04, &[0x33; 16]));
    let scheme_alg = encode_der_tlv(0x30, &scheme_seq);

    let mut pbes2_params = Vec::new();
    pbes2_params.extend_from_slice(&kdf_alg);
    pbes2_params.extend_from_slice(&scheme_alg);
    let pbes2_params_seq = encode_der_tlv(0x30, &pbes2_params);

    let mut pbes2_alg = Vec::new();
    pbes2_alg.extend_from_slice(&oid_pbes2);
    pbes2_alg.extend_from_slice(&pbes2_params_seq);
    encode_der_tlv(0x30, &pbes2_alg)
}

#[test]
fn pfx_rejects_excessive_content_info_and_cumulative_pbkdf2_budget() {
    use aes::{
        Aes256,
        cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7},
    };

    // 1. > MAX_SAFE_BAGS (33) empty ContentInfo items -> Oversized before processing bags
    let oid_data = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1")
        .to_der()
        .expect("data oid");
    let empty_safe = encode_der_tlv(0x30, &[]);
    let empty_octets = encode_der_tlv(0x04, &empty_safe);
    let mut ci_body = Vec::new();
    ci_body.extend_from_slice(&oid_data);
    ci_body.extend_from_slice(&encode_der_tlv(0xA0, &empty_octets));
    let empty_ci = encode_der_tlv(0x30, &ci_body);

    let many_cis = vec![empty_ci; 33];
    let oversized_ci_pfx = build_signed_pfx_from_auth_safe_items(many_cis, TEST_PASS, 100);
    assert_eq!(
        open_pfx(&oversized_ci_pfx, TEST_PASS, true).unwrap_err(),
        SealError::Oversized
    );

    // 2. Cumulative PBKDF2 budget across EncryptedData + EncryptedData / ShroudedKeyBag exceeds
    //    MAX_PBKDF2_ITERATIONS (5_000_000): 1 + 5_000_000 = 5_000_001 > 5_000_000.
    let mut k1 = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(TEST_PASS, &[0x22; 16], 1, &mut k1);
    let ct1 = cbc::Encryptor::<Aes256>::new((&k1).into(), (&[0x33; 16]).into())
        .encrypt_padded_vec::<Pkcs7>(&empty_safe);

    let oid_enc_data = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.6")
        .to_der()
        .expect("encData oid");
    let make_enc_data_ci_with_ct = |iters: u32, ct: &[u8]| -> Vec<u8> {
        let alg_seq = make_pbes2_alg_der_for_test(iters);
        let mut eci_body = Vec::new();
        eci_body.extend_from_slice(&oid_data);
        eci_body.extend_from_slice(&alg_seq);
        eci_body.extend_from_slice(&encode_der_tlv(0x80, ct));
        let eci_seq = encode_der_tlv(0x30, &eci_body);

        let mut enc_data_body = Vec::new();
        enc_data_body.extend_from_slice(&encode_der_tlv(0x02, &[0x00]));
        enc_data_body.extend_from_slice(&eci_seq);
        let enc_data_seq = encode_der_tlv(0x30, &enc_data_body);

        let mut ci_b = Vec::new();
        ci_b.extend_from_slice(&oid_enc_data);
        ci_b.extend_from_slice(&encode_der_tlv(0xA0, &enc_data_seq));
        encode_der_tlv(0x30, &ci_b)
    };

    let ci_first = make_enc_data_ci_with_ct(1, &ct1);
    let ci_second = make_enc_data_ci_with_ct(5_000_000, &[0x55; 16]);
    let budget_pfx =
        build_signed_pfx_from_auth_safe_items(vec![ci_first.clone(), ci_second], TEST_PASS, 100);
    assert_eq!(
        open_pfx(&budget_pfx, TEST_PASS, true).unwrap_err(),
        SealError::Oversized
    );

    // 3. Cumulative PBKDF2 budget also spans EncryptedData (1 iter) -> ShroudedKeyBag (5_000_000 iters)
    let oid_shrouded_bag = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.2")
        .to_der()
        .expect("shrouded bag oid");
    let mut epki_body = Vec::new();
    epki_body.extend_from_slice(&make_pbes2_alg_der_for_test(5_000_000));
    epki_body.extend_from_slice(&encode_der_tlv(0x04, &[0x55; 16]));
    let epki_der = encode_der_tlv(0x30, &epki_body);
    let mut bag_body = Vec::new();
    bag_body.extend_from_slice(&oid_shrouded_bag);
    bag_body.extend_from_slice(&encode_der_tlv(0xA0, &epki_der));
    let shrouded_bag = encode_der_tlv(0x30, &bag_body);
    let safe_contents = encode_der_tlv(0x30, &shrouded_bag);
    let safe_octets = encode_der_tlv(0x04, &safe_contents);
    let mut key_ci_body = Vec::new();
    key_ci_body.extend_from_slice(&oid_data);
    key_ci_body.extend_from_slice(&encode_der_tlv(0xA0, &safe_octets));
    let key_ci = encode_der_tlv(0x30, &key_ci_body);

    let budget_shrouded_pfx =
        build_signed_pfx_from_auth_safe_items(vec![ci_first, key_ci], TEST_PASS, 100);
    assert_eq!(
        open_pfx(&budget_shrouded_pfx, TEST_PASS, true).unwrap_err(),
        SealError::Oversized
    );
}

#[test]
fn oversized_rsa_modulus_pre_rejected_without_dos() {
    use base64::{Engine as _, engine::general_purpose::STANDARD as B64};

    // 1. Oversized RSA PKCS#8 (16,384-bit modulus = 2048 bytes) rejected in spki_matches_private_key_der,
    //    Vgpm2Codec::encode, and encrypt_openssh_private_key_with_rounds before RsaPrivateKey construction.
    let big_priv_der = make_synthetic_rsa_pkcs8_der(2048);
    let big_spki_der = make_synthetic_rsa_spki_der(2048);

    assert_eq!(
        spki_matches_private_key_der(&big_spki_der, &big_priv_der).unwrap_err(),
        SealError::Corrupt
    );

    let bad_unified = KeyBody {
        key_usage: KeyUsage::Tls,
        visibility: vaelguard_core::KeyVisibility::Private,
        algorithm: KeyKind::Rsa4096.as_str().to_owned(),
        format: KeyBodyFormat::Unified(UnifiedKeyMaterial {
            key_kind: KeyKind::Rsa4096,
            public_key: Some(big_spki_der.clone()),
            private_key: Some(SecretBytes::from_slice(&big_priv_der)),
            comment: String::new(),
        }),
    };
    assert!(Vgpm2Codec::encode(&Vgpm2Payload::Key(bad_unified)).is_err());

    let bad_ssh_mat = UnifiedKeyMaterial {
        key_kind: KeyKind::Rsa4096,
        public_key: Some(big_spki_der),
        private_key: Some(SecretBytes::from_slice(&big_priv_der)),
        comment: String::new(),
    };
    assert!(encrypt_openssh_private_key_with_rounds(&bad_ssh_mat, None, 4, true).is_err());
    assert!(format_openssh_public_key(&bad_ssh_mat).is_err());

    // 2. Oversized OpenSSH ssh-rsa private key (16,384-bit modulus) rejected before RsaPrivateKey::from_components
    let push_str = |buf: &mut Vec<u8>, s: &[u8]| {
        #[allow(clippy::cast_possible_truncation)]
        buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
        buf.extend_from_slice(s);
    };
    let big_n = vec![0x01; 2048];
    let big_prime = vec![0x01; 1024];
    let mut pub_blob = Vec::new();
    push_str(&mut pub_blob, b"ssh-rsa");
    push_str(&mut pub_blob, &[0x01, 0x00, 0x01]);
    push_str(&mut pub_blob, &big_n);

    let mut priv_sec = Vec::new();
    priv_sec.extend_from_slice(&[0x12, 0x34, 0x56, 0x78]);
    priv_sec.extend_from_slice(&[0x12, 0x34, 0x56, 0x78]);
    push_str(&mut priv_sec, b"ssh-rsa");
    push_str(&mut priv_sec, &big_n);
    push_str(&mut priv_sec, &[0x01, 0x00, 0x01]);
    push_str(&mut priv_sec, &big_n);
    push_str(&mut priv_sec, &big_prime);
    push_str(&mut priv_sec, &big_prime);
    push_str(&mut priv_sec, &big_prime);
    push_str(&mut priv_sec, b"oversized");
    while !priv_sec.len().is_multiple_of(8) {
        let pad = (priv_sec.len() % 8) + 1;
        #[allow(clippy::cast_possible_truncation)]
        priv_sec.push(pad as u8);
    }
    let mut wire = Vec::from(*b"openssh-key-v1\0");
    push_str(&mut wire, b"none");
    push_str(&mut wire, b"none");
    push_str(&mut wire, b"");
    wire.extend_from_slice(&1u32.to_be_bytes());
    push_str(&mut wire, &pub_blob);
    push_str(&mut wire, &priv_sec);
    let b64 = B64.encode(&wire);
    let pem =
        format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{b64}\n-----END OPENSSH PRIVATE KEY-----\n");
    assert_eq!(
        decrypt_openssh_private_key(pem.as_bytes(), None, false).unwrap_err(),
        SealError::UnsupportedFormat
    );
}

#[test]
fn ed25519_pkcs8_malformed_seed_length_returns_err_without_panic() {
    for bad_len in [0usize, 16, 31, 33, 64] {
        let bad_pkcs8 = make_ed25519_pkcs8_with_seed(&vec![0xAA; bad_len]);
        let mat = UnifiedKeyMaterial {
            key_kind: KeyKind::Ed25519,
            public_key: None,
            private_key: Some(SecretBytes::from_slice(&bad_pkcs8)),
            comment: "bad-seed".to_owned(),
        };
        assert_eq!(
            encrypt_openssh_private_key_with_rounds(&mat, None, 4, false).unwrap_err(),
            SealError::Corrupt
        );
    }
}

#[test]
fn openssh_comment_injection_wire_validation_and_rsa_kind_mismatch() {
    let kb = generate_key(KeyKind::EcP256, KeyUsage::Ssh, "ok@host", true).expect("p256 keygen");
    let KeyBodyFormat::Unified(mut u) = kb.format else {
        panic!("expected unified");
    };

    // Control characters (LF, CR, NUL) in comment rejected by format_openssh_public_key
    for bad_comment in ["user@host\nssh-ed25519 AAAA", "user@host\r", "user@host\0"] {
        u.comment = bad_comment.to_owned();
        assert_eq!(
            format_openssh_public_key(&u).unwrap_err(),
            SealError::InvalidInput
        );
    }
    u.comment = "ok@host".to_owned();

    // Malformed SSH wire blob with trailing garbage rejected
    let mut bad_pub = u.public_key.clone().expect("pub");
    bad_pub.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0xFF]);
    u.public_key = Some(bad_pub);
    assert_eq!(
        format_openssh_public_key(&u).unwrap_err(),
        SealError::Corrupt
    );

    // RSA-1024 PKCS#8 passed under KeyKind::Rsa2048 rejected by encrypt_openssh_private_key_with_rounds
    let rsa1024_der = make_synthetic_rsa_pkcs8_der(128);
    let rsa_mismatch = UnifiedKeyMaterial {
        key_kind: KeyKind::Rsa2048,
        public_key: None,
        private_key: Some(SecretBytes::from_slice(&rsa1024_der)),
        comment: String::new(),
    };
    assert!(matches!(
        encrypt_openssh_private_key_with_rounds(&rsa_mismatch, None, 4, true),
        Err(SealError::FipsDisallowed(_))
    ));
    assert_eq!(
        encrypt_openssh_private_key_with_rounds(&rsa_mismatch, None, 4, false).unwrap_err(),
        SealError::InvalidInput
    );
}

#[test]
fn encode_pkcs8_plain_pem_enforces_fips_and_openssh_pub_to_spki_checks_oid() {
    use vaelguard_seal::{encode_pkcs8_plain_pem, openssh_pub_to_spki};

    let into_unified = |kb: KeyBody| match kb.format {
        KeyBodyFormat::Unified(u) => u,
        other => panic!("expected Unified KeyBodyFormat, got {other:?}"),
    };

    // Ed25519, X25519, and RSA-1024 must be rejected by encode_pkcs8_plain_pem when fips_mode == true.
    for (kind, usage) in [
        (KeyKind::Ed25519, KeyUsage::Ssh),
        (KeyKind::X25519, KeyUsage::Pgp),
    ] {
        let u = into_unified(generate_key(kind, usage, "", false).expect("non-fips keygen"));
        let der = u.private_key.as_ref().unwrap().expose();
        assert!(matches!(
            encode_pkcs8_plain_pem(der, true),
            Err(SealError::FipsDisallowed(_))
        ));
        assert!(encode_pkcs8_plain_pem(der, false).is_ok());
    }
    let rsa1024_der = make_synthetic_rsa_pkcs8_der(128);
    assert!(matches!(
        encode_pkcs8_plain_pem(&rsa1024_der, true),
        Err(SealError::FipsDisallowed(_))
    ));
    assert!(encode_pkcs8_plain_pem(&rsa1024_der, false).is_ok());

    // FIPS P-256 succeeds when fips_mode == true.
    let p256_u =
        into_unified(generate_key(KeyKind::EcP256, KeyUsage::Tls, "", true).expect("p256"));
    let p256_der = p256_u.private_key.as_ref().unwrap().expose();
    let p256_pem = encode_pkcs8_plain_pem(p256_der, true).expect("fips p256 plain pem");
    assert!(p256_pem.contains("-----BEGIN PRIVATE KEY-----"));

    // openssh_pub_to_spki rejects mismatched SPKI curve OID.
    let p256_spki = p256_u.public_key.as_deref().unwrap();
    assert_eq!(
        openssh_pub_to_spki(KeyKind::EcP384, p256_spki).unwrap_err(),
        SealError::Corrupt
    );
    assert_eq!(
        openssh_pub_to_spki(KeyKind::EcP256, p256_spki).expect("matching p256 spki"),
        p256_spki
    );
}

// On macOS, /var is a system symlink; keep the TempDir alive while using its real root.
fn canonical_tempdir() -> std::io::Result<tempfile::TempDir> {
    #[cfg(target_os = "macos")]
    {
        tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)
    }
    #[cfg(not(target_os = "macos"))]
    {
        tempfile::tempdir()
    }
}
