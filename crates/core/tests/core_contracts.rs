//! Integration contract tests for the Mark 2 `vaelguard-core` surface.

use vaelguard_core::{
    AgentPolicyMatcher, FieldStorage, FieldTypeHint, FieldValueRule, Id, KeyBytes, PatchField,
    PrincipalKeyBackupBody, ROOT_UUID, SecretAddressWrite, SecretBytes, SecretFieldUpdateDto,
    SecretKey, SecretTemplateManifest, StoreError, TemplateDto, TemplateError, UpdateCertDto,
    UpdateSecretDto, VaultSecretTag, VgAuthority, VgSelector, VgUri, Vgpm2Codec, Vgpm2Payload,
    WireSecretText, WrappedDekBody, WrappedLocalMkBody, builtin_templates, resolve_selector,
    slot_for_optional, validate_field_value, validate_icon_id, validate_plaintext_url,
    validate_template_manifest, vgpm2_tag,
};

#[test]
fn mark2_uri_contracts() {
    for raw in [
        "vg://vault/key",
        "vg://~mount/key",
        "vg://vault/key#field",
        "vg://vault/key#attachment:blob",
    ] {
        let uri = VgUri::parse(raw).unwrap();
        assert_eq!(VgUri::parse(uri.as_str()).unwrap(), uri);
    }
    let encoded = VgUri::parse("vg://vault/a%20b#field").unwrap();
    assert_eq!(encoded.to_string(), "vg://vault/a%20b#field");
    let unicode = VgUri::parse("vg://vault/caf%C3%A9").unwrap();
    assert_eq!(unicode.to_string(), "vg://vault/caf%C3%A9");
    assert!(VgUri::parse("vg://vault/e%CC%81").is_err());
    assert!(VgUri::parse(&format!("vg://vault/{}", "x".repeat(4096))).is_err());
    assert_eq!(
        VgUri::parse("vg://user@vault/key").unwrap_err(),
        vaelguard_core::UriError::InvalidSlug
    );
    assert_eq!(
        validate_plaintext_url("https://user:pw@example.test/x"),
        Err(vaelguard_core::UriError::InvalidOrigin)
    );
    assert_eq!(
        validate_plaintext_url("HTTPS://EXAMPLE.TEST:443/x")
            .unwrap()
            .unwrap()
            .as_str(),
        "https://example.test"
    );
}

#[test]
fn vgpm2_tags_and_frame_rejection_contracts() {
    let payloads = [
        Vgpm2Payload::Value(SecretBytes::from_slice(b"value")),
        Vgpm2Payload::Notes(vaelguard_core::SecretText::new("notes")),
        Vgpm2Payload::Field(vaelguard_core::SecretText::new("field")),
        Vgpm2Payload::Certificate(vaelguard_core::CertificateBody {
            encoding: vaelguard_core::CertEncoding::Der,
            leaf: vec![
                0x30, 0x09, 0x30, 0x01, 0x00, 0x30, 0x01, 0x00, 0x03, 0x01, 0x00,
            ],
            chain: vec![],
        }),
        Vgpm2Payload::Key(vaelguard_core::KeyBody {
            key_usage: vaelguard_core::KeyUsage::Symmetric,
            visibility: vaelguard_core::KeyVisibility::Private,
            algorithm: "aes256".into(),
            format: vaelguard_core::KeyBodyFormat::GenericRaw(SecretBytes::from_slice(&[7; 32])),
        }),
    ];
    for (i, payload) in payloads.iter().enumerate() {
        let tag = u8::try_from(i + 1).unwrap();
        assert_eq!(payload.tag(), tag);
        let encoded = Vgpm2Codec::encode(payload).unwrap();
        assert_eq!(encoded.expose()[6], tag);
        assert_eq!(Vgpm2Codec::decode(encoded.expose()).unwrap().tag(), tag);
        assert_eq!(
            Vgpm2Codec::decode_expected(encoded.expose(), tag)
                .unwrap()
                .tag(),
            tag
        );
    }
    assert_eq!(vgpm2_tag::VALUE, 1);
    for old_version in 1..=3 {
        assert!(Vgpm2Codec::decode(&[old_version, 0, 0]).is_err());
    }
    let frame = Vgpm2Codec::encode(&payloads[0]).unwrap();
    assert!(Vgpm2Codec::decode(&frame.expose()[..7]).is_err());
    let mut trailing = frame.expose().to_vec();
    trailing.push(0);
    assert!(Vgpm2Codec::decode(&trailing).is_err());
    assert!(Vgpm2Codec::decode_expected(frame.expose(), vgpm2_tag::NOTES).is_err());
    let mut oversized = vaelguard_core::VGPM2_MAGIC.to_vec();
    oversized.extend_from_slice(&[vaelguard_core::VGPM2_VERSION, vgpm2_tag::VALUE]);
    oversized.extend_from_slice(&65_537u32.to_le_bytes());
    assert!(Vgpm2Codec::decode(&oversized).is_err());
    let local = WrappedLocalMkBody {
        local_mk: vaelguard_core::KeyBytes::new([1; 32]),
    };
    assert_eq!(
        WrappedLocalMkBody::decode(local.encode().expose())
            .unwrap()
            .local_mk,
        local.local_mk
    );
    let dek = WrappedDekBody {
        dek: vaelguard_core::KeyBytes::new([3; 32]),
    };
    assert_eq!(
        WrappedDekBody::decode(dek.encode().expose()).unwrap().dek,
        dek.dek
    );
    let backup = PrincipalKeyBackupBody {
        identity_sk: vaelguard_core::KeyBytes::new([4; 32]),
        encryption_sk: vaelguard_core::KeyBytes::new([5; 32]),
    };
    assert_eq!(
        PrincipalKeyBackupBody::decode(backup.encode().expose())
            .unwrap()
            .identity_sk,
        backup.identity_sk
    );
    assert!(WrappedDekBody::decode(&[0; 31]).is_err());
    assert!(PrincipalKeyBackupBody::decode(&[0; 65]).is_err());
    // Borrowed encode_key round-trips without constructing a by-value key copy.
    let mk = KeyBytes::new([9; 32]);
    let encoded_mk = WrappedLocalMkBody::encode_key(&mk).unwrap();
    assert_eq!(
        WrappedLocalMkBody::decode(encoded_mk.expose())
            .unwrap()
            .local_mk,
        mk
    );
    assert_eq!(mk.expose(), &[9u8; 32]);
}

#[test]
fn template_catalog_validation_and_selectors() {
    let builtins = builtin_templates();
    assert_eq!(builtins.len(), 9);
    for template in &builtins {
        validate_template_manifest(template).unwrap();
    }
    let mut custom = builtins[0].clone();
    custom.secret_type = "custom_0123456789abcdef0123456789abcdef".into();
    custom.owner_scope_id = Some(Id::now_v7());
    validate_template_manifest(&custom).unwrap();
    assert_eq!(
        resolve_selector(
            &builtins[0],
            Some(&VgSelector::parse("value").unwrap()),
            &[]
        )
        .unwrap(),
        vaelguard_core::CanonicalSelector::Value
    );
    assert_eq!(
        resolve_selector(
            &builtins[0],
            Some(&VgSelector::parse("password").unwrap()),
            &[]
        )
        .unwrap(),
        vaelguard_core::CanonicalSelector::Value
    );
    assert_eq!(
        validate_field_value(FieldTypeHint::Date, "2024-02-29", false),
        Ok(())
    );
    assert!(validate_field_value(FieldTypeHint::Date, "2023-02-29", false).is_err());
    assert_eq!(
        validate_field_value(FieldTypeHint::Number, "001.20", false),
        Ok(())
    );
    assert!(validate_field_value(FieldTypeHint::Number, "1e3", false).is_err());
    let mandatory = custom
        .fields
        .iter_mut()
        .find(|field| field.type_hint.must_be_sealed())
        .unwrap();
    mandatory.storage = FieldStorage::Plain;
    assert_eq!(
        validate_template_manifest(&custom),
        Err(TemplateError::MandatorySealed)
    );
}

#[test]
fn core_domain_security_contracts() {
    assert_eq!(ROOT_UUID, Id::nil());
    assert_eq!(slot_for_optional(None), ROOT_UUID);
    assert_ne!(slot_for_optional(Some(Id::now_v7())), ROOT_UUID);
    assert!(VaultSecretTag::parse_pair("env=prod").is_ok());
    assert!(VaultSecretTag::parse_pair("bare").is_err());
    let _address = SecretAddressWrite::ByKey {
        key: SecretKey::parse("secret").unwrap(),
        create_missing_groups: false,
    };
    assert!(AgentPolicyMatcher::matches_path(
        "a/**",
        &SecretKey::parse("a/b").unwrap()
    ));
    assert_eq!(validate_icon_id("lock"), Ok(()));
    assert!(validate_icon_id("../bad").is_err());
    assert!(!format!("{:?}", SecretBytes::from_slice(b"private-value")).contains("private-value"));
    assert!(!format!("{:?}", StoreError::Invalid).contains("private-value"));
    let _authority = VgAuthority::parse("vault").unwrap();
}

#[test]
fn mark2_patch_dto_and_template_rule_contracts() {
    // Tri-state PatchField: omitted = Unchanged, null = Clear, value = Set.
    let omitted: UpdateSecretDto = serde_json::from_str(r#"{"expected_row_version":1}"#).unwrap();
    assert_eq!(omitted.url, PatchField::Unchanged);
    assert_eq!(omitted.username, PatchField::Unchanged);
    assert_eq!(omitted.icon_id, PatchField::Unchanged);
    assert_eq!(omitted.expires_at, PatchField::Unchanged);
    assert_eq!(omitted.notes, PatchField::Unchanged);
    assert!(omitted.fields.is_none());

    let cleared: UpdateSecretDto =
        serde_json::from_str(r#"{"expected_row_version":1,"url":null,"notes":null}"#).unwrap();
    assert_eq!(cleared.url, PatchField::Clear);
    assert_eq!(cleared.notes, PatchField::Clear);

    let set: UpdateSecretDto = serde_json::from_str(
        r#"{"expected_row_version":1,"url":"https://example.com","username":"alice"}"#,
    )
    .unwrap();
    assert_eq!(set.url, PatchField::Set("https://example.com".to_owned()));
    assert_eq!(
        set.url.clone().resolve(None),
        Some("https://example.com".to_owned())
    );

    // Serializing an unchanged patch omits the nullable fields entirely.
    let json = serde_json::to_string(&omitted).unwrap();
    assert!(!json.contains("\"url\""));
    assert!(!json.contains("\"notes\""));

    // Unrevealed sealed fields can be explicitly kept.
    let keep = SecretFieldUpdateDto::keep("exp");
    assert!(keep.is_keep());
    assert_eq!(keep.field_key(), "exp");
    let kept: UpdateSecretDto = serde_json::from_str(
        r#"{"expected_row_version":1,"fields":[{"action":"keep","field":{"field_key":"exp"}}]}"#,
    )
    .unwrap();
    assert_eq!(kept.fields.expect("fields").len(), 1);

    // Omitting cert chain in a partial PATCH leaves it unchanged (None), not empty.
    let cert: UpdateCertDto =
        serde_json::from_str(r#"{"expected_row_version":1,"name":"leaf"}"#).unwrap();
    assert_eq!(cert.chain, None);
    let cert_json = serde_json::to_string(&cert).unwrap();
    assert!(!cert_json.contains("\"chain\""));

    // WireSecretText::into_inner moves without cloning.
    let wire = WireSecretText::from_str_slice("moved-secret");
    assert_eq!(wire.into_inner().as_str(), "moved-secret");

    // Template value_rule survives the DTO projection round-trip.
    let builtins = builtin_templates();
    for template in &builtins {
        let dto = TemplateDto::from_manifest(template);
        let manifest: SecretTemplateManifest = dto.to_manifest().unwrap();
        assert_eq!(&manifest, template);
    }
    let card = builtins
        .iter()
        .find(|m| m.secret_type == "credit_card")
        .unwrap();
    let dto = TemplateDto::from_manifest(card);
    let exp_dto = dto.fields.iter().find(|f| f.field_key == "exp").unwrap();
    assert_eq!(exp_dto.value_rule, Some(FieldValueRule::DateMonthOnly));
    let database = builtins
        .iter()
        .find(|m| m.secret_type == "database")
        .unwrap();
    let dto = TemplateDto::from_manifest(database);
    let port_dto = dto.fields.iter().find(|f| f.field_key == "port").unwrap();
    assert_eq!(
        port_dto.value_rule,
        Some(FieldValueRule::IntegerRange {
            min: 1,
            max: 65_535
        })
    );
}
