//! End-to-end integration tests for the Mark 2 rich local (`.vgdb`) client SDK.

#![forbid(unsafe_code)]
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines
)]

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum as _;
use neotales_age::AgeKey;
use sha1::{Digest as _, Sha1};
use vaelguard_client::{
    AgeExportTarget, AgeImportIdentity, ClipboardBackend, ClipboardDigestMode, DbProfile,
    InMemoryClipboard, InitVgdbOptions, LocalSecretMetadataPatch, LocalVaultClient, MergeStrategy,
    ProviderUnlockInputs, TimedClipboard, VaelguardConfig, VgdbContainerMode, build_conflict_path,
    build_vga2_archive_from_vault, check_password_offline, decode_vga2_archive, decrypt_age_bytes,
    encode_vga2_archive, export_vault_age, generate_litestream_config, import_vault_age,
    list_unlock_slot_hints, load_config, merge_vga2_archive, merge_vgdb, parse_config_json,
    save_config, unlock_with_required_providers,
};
use vaelguard_core::api::{
    CreateGroupDto, CreateSecretDto, SecretFieldDto, SecretTagDto, UpdateGroupDto, UpdateSecretDto,
    WireSecretBytes, WireSecretText,
};
use vaelguard_core::{
    AgentCapability, FieldTypeHint, GrantEffect, Id, LocalFactorKind, PatchField,
    SecretAddressWrite, SecretBytes, SecretKey, SecretText, Timestamp, VaultAgentPolicy, VgUri,
    builtin_templates, floor_micros,
};
use vaelguard_seal::{LocalFactorInput, LocalPasswordParams};

const TEST_PASS_PARAMS: LocalPasswordParams = LocalPasswordParams {
    mem_kib: 19_456,
    time: 1,
    parallelism: 1,
};

const TOTP_URI: &str = "otpauth://totp/Issuer:alice?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Issuer&algorithm=SHA256&digits=6&period=30";
const HOTP_URI_7: &str = "otpauth://hotp/Issuer:alice?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&algorithm=SHA256&digits=6&counter=7";

fn make_1x1_png(rgba: [u8; 4]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }
    fn adler32(data: &[u8]) -> u32 {
        let mut s1 = 1u32;
        let mut s2 = 0u32;
        for &b in data {
            s1 = (s1 + u32::from(b)) % 65_521;
            s2 = (s2 + s1) % 65_521;
        }
        (s2 << 16) | s1
    }
    fn push_chunk(out: &mut Vec<u8>, tag: [u8; 4], data: &[u8]) {
        let len_u32 = u32::try_from(data.len()).expect("png chunk len");
        out.extend_from_slice(&len_u32.to_be_bytes());
        out.extend_from_slice(&tag);
        out.extend_from_slice(data);
        let mut crc_in = Vec::with_capacity(4 + data.len());
        crc_in.extend_from_slice(&tag);
        crc_in.extend_from_slice(data);
        out.extend_from_slice(&crc32(&crc_in).to_be_bytes());
    }

    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&1u32.to_be_bytes());
    ihdr.extend_from_slice(&1u32.to_be_bytes());
    ihdr.push(8);
    ihdr.push(6);
    ihdr.push(0);
    ihdr.push(0);
    ihdr.push(0);
    push_chunk(&mut png, *b"IHDR", &ihdr);

    let raw_scanline = [0u8, rgba[0], rgba[1], rgba[2], rgba[3]];
    let mut zlib = Vec::new();
    zlib.push(0x78);
    zlib.push(0x01);
    zlib.push(0x01);
    let len = u16::try_from(raw_scanline.len()).expect("scanline u16");
    zlib.extend_from_slice(&len.to_le_bytes());
    zlib.extend_from_slice(&(!len).to_le_bytes());
    zlib.extend_from_slice(&raw_scanline);
    zlib.extend_from_slice(&adler32(&raw_scanline).to_be_bytes());
    push_chunk(&mut png, *b"IDAT", &zlib);
    push_chunk(&mut png, *b"IEND", &[]);
    png
}

async fn init_plain(path: &Path, label: &str, pass: &SecretBytes) -> LocalVaultClient {
    LocalVaultClient::init_vgdb_with_options(
        path,
        label,
        &[LocalFactorInput::Password(pass)],
        TEST_PASS_PARAMS,
        InitVgdbOptions {
            container: VgdbContainerMode::PlainSqlite,
            ..InitVgdbOptions::default()
        },
    )
    .await
    .expect("init plain sqlite")
}

async fn init_default(path: &Path, label: &str, pass: &SecretBytes) -> LocalVaultClient {
    LocalVaultClient::init_vgdb(
        path,
        label,
        &[LocalFactorInput::Password(pass)],
        TEST_PASS_PARAMS,
        false,
    )
    .await
    .expect("init vgdb1 default")
}

fn field(name: &str, hint: FieldTypeHint, encrypted: bool, value: &str) -> SecretFieldDto {
    SecretFieldDto {
        name: name.to_owned(),
        label: Some(name.to_owned()),
        type_hint: hint,
        encrypted,
        sort_order: 0,
        value: Some(WireSecretText::from_str_slice(value)),
        ..SecretFieldDto::default()
    }
}

fn login_by_key(key: &str, password: &[u8]) -> CreateSecretDto {
    CreateSecretDto {
        key: Some(key.to_owned()),
        create_missing_groups: true,
        value: Some(WireSecretBytes::new(SecretBytes::from_slice(password))),
        username: Some("alice".to_owned()),
        url: Some("https://example.com/login".to_owned()),
        ..CreateSecretDto::default()
    }
}

fn hotp_counter(text: &str) -> u64 {
    text.split("counter=")
        .nth(1)
        .and_then(|rest| rest.split('&').next())
        .and_then(|num| num.parse::<u64>().ok())
        .expect("hotp uri must carry a counter")
}

fn revealed_field<'a>(revealed: &'a vaelguard_client::RevealedLocalSecret, key: &str) -> &'a str {
    revealed
        .fields
        .iter()
        .find(|f| f.field_key == key)
        .map_or_else(
            || panic!("field {key} must be present in revealed secret"),
            |f| f.value.as_str(),
        )
}

#[tokio::test]
async fn rich_local_vgdb_crud_tags_icons_attachments_custom_fields_otp_passkeys_policies() {
    let dir = canonical_tempdir().expect("tempdir");
    let db_path = dir.path().join("rich.vgdb");
    let pass = SecretBytes::from_slice(b"correct horse battery staple");
    let client = init_plain(&db_path, "primary-pass", &pass).await;

    // 1. Nested groups: create, witness prefix cascade on move, reorder, icon.
    let root_grp = client
        .create_group(CreateGroupDto {
            id: None,
            parent_id: None,
            name: "work".to_owned(),
            slug: None,
            icon_id: None,
            sort_order: 0,
        })
        .await
        .expect("create root group");
    let child_grp = client
        .create_group(CreateGroupDto {
            id: None,
            parent_id: Some(root_grp.id),
            name: "prod".to_owned(),
            slug: None,
            icon_id: None,
            sort_order: 0,
        })
        .await
        .expect("create child group");
    let other_grp = client
        .create_group(CreateGroupDto {
            id: None,
            parent_id: None,
            name: "staging".to_owned(),
            slug: None,
            icon_id: None,
            sort_order: 1,
        })
        .await
        .expect("create staging group");
    let empty_grp = client
        .create_group(CreateGroupDto {
            id: None,
            parent_id: None,
            name: "temp".to_owned(),
            slug: None,
            icon_id: None,
            sort_order: 2,
        })
        .await
        .expect("create temp group");
    assert_eq!(child_grp.full_prefix.as_str(), "work/prod");

    // Custom icon upsert + list + group icon set.
    let png_bytes = make_1x1_png([0x10, 0x80, 0xF0, 0xFF]);
    let icon = client
        .upsert_custom_icon(&png_bytes)
        .await
        .expect("upsert custom icon");
    let icons = client.list_icons().await.expect("list icons");
    assert!(icons.iter().any(|i| i.id == icon.id));
    let child_named = client
        .update_group(
            child_grp.id,
            UpdateGroupDto {
                expected_row_version: child_grp.row_version,
                name: Some("prod".to_owned()),
                ..UpdateGroupDto::default()
            },
        )
        .await
        .expect("update group (name only)");
    let child_with_icon = client
        .set_group_icon(child_grp.id, Some(&icon.id), child_named.row_version)
        .await
        .expect("set group icon");
    assert_eq!(child_with_icon.icon_id.as_deref(), Some(icon.id.as_str()));

    // 2. Login secret under the child group with TOTP + HOTP sealed fields.
    let login_dto = CreateSecretDto {
        group_id: Some(child_grp.id),
        leaf_key: Some("db".to_owned()),
        value: Some(WireSecretBytes::new(SecretBytes::from_slice(
            b"s3cr3t-db-pw",
        ))),
        notes: Some(WireSecretText::from_str_slice("rotate monthly")),
        username: Some("db_admin".to_owned()),
        url: Some("https://db.internal".to_owned()),
        icon_id: Some(icon.id.clone()),
        fields: vec![
            field("totp", FieldTypeHint::Totp, true, TOTP_URI),
            field("hotp", FieldTypeHint::Hotp, true, HOTP_URI_7),
        ],
        tags: vec![SecretTagDto {
            key: "env".to_owned(),
            value: "prod".to_owned(),
        }],
        ..CreateSecretDto::default()
    };
    let item = client.create_secret(login_dto).await.expect("create login");
    assert_eq!(item.icon_id.as_deref(), Some(icon.id.as_str()));
    let by_key = client
        .get_secret_by_key(&SecretKey::parse("work/prod/db").expect("secret key"))
        .await
        .expect("get by key before move");
    assert_eq!(by_key.id, item.id);

    // Move child group; prefixes cascade without resealing secrets.
    let child_now = client.get_group(child_grp.id).await.expect("refetch child");
    client
        .move_group(child_grp.id, Some(other_grp.id), child_now.row_version)
        .await
        .expect("move child group");
    let groups = client.list_groups().await.expect("list groups");
    let moved = groups.iter().find(|g| g.id == child_grp.id).expect("child");
    assert_eq!(moved.parent_id, Some(other_grp.id));
    assert_eq!(moved.full_prefix.as_str(), "staging/prod");
    let by_prefix = client
        .get_group_by_prefix(&vaelguard_core::GroupPrefix::parse("staging/prod").expect("prefix"))
        .await
        .expect("get group by prefix");
    assert_eq!(by_prefix.id, child_grp.id);
    let by_key_after = client
        .get_secret_by_key(&SecretKey::parse("staging/prod/db").expect("secret key"))
        .await
        .expect("get by key after prefix cascade");
    assert_eq!(by_key_after.id, item.id);

    // Reorder root siblings, then delete the empty temp group.
    let root_ids: Vec<Id> = groups
        .iter()
        .filter(|g| g.parent_id.is_none())
        .map(|g| g.id)
        .collect();
    let mut reordered = root_ids.clone();
    reordered.reverse();
    client
        .reorder_groups(None, &reordered)
        .await
        .expect("reorder root groups");
    let temp_now = client.get_group(empty_grp.id).await.expect("refetch temp");
    client
        .delete_group(empty_grp.id, temp_now.row_version)
        .await
        .expect("delete empty group");

    // 3. Plain + sealed extra fields via put_secret_field.
    client
        .put_secret_field(
            item.id,
            field("region", FieldTypeHint::Text, false, "us-central-1"),
        )
        .await
        .expect("put plain field");
    client
        .put_secret_field(
            item.id,
            field("api_token", FieldTypeHint::Secret, true, "hidden-val"),
        )
        .await
        .expect("put sealed field");
    let fields = client
        .list_secret_fields(item.id)
        .await
        .expect("list fields");
    assert!(fields.iter().any(|f| f.field_key.as_str() == "region"));
    assert!(fields.iter().any(|f| f.field_key.as_str() == "api_token"));
    let region = client
        .get_secret_field(item.id, "region")
        .await
        .expect("get region field");
    let region_id = region.field_id;
    client
        .delete_secret_field(item.id, region_id)
        .await
        .expect("delete region field");
    assert!(
        client
            .list_secret_fields(item.id)
            .await
            .expect("list fields after delete")
            .iter()
            .all(|f| f.field_key.as_str() != "region")
    );

    // 4. Tags: strict k=v, bare rejected, find by tag.
    client
        .set_secret_tags(item.id, &["env=prod".to_owned(), "team=core".to_owned()])
        .await
        .expect("set tags");
    let tags = client.list_secret_tags(item.id).await.expect("list tags");
    assert_eq!(tags.len(), 2);
    let matched = client
        .find_secret_ids_by_tag("env", Some("prod"))
        .await
        .expect("find by tag");
    assert!(matched.contains(&item.id));
    let bare = client
        .set_secret_tags(item.id, &["bare".to_owned()])
        .await
        .expect_err("bare tag must be rejected");
    let _ = bare;
    // Restore the good tag set (failed call must not have clobbered).
    client
        .set_secret_tags(item.id, &["env=prod".to_owned(), "team=core".to_owned()])
        .await
        .expect("restore tags after bare rejection");

    // 5. TOTP deterministic at fixed timestamp; HOTP advances twice.
    let totp = client
        .compute_secret_totp(item.id, 1_700_000_010)
        .await
        .expect("compute totp");
    assert_eq!(totp.code.as_str().len(), 6);
    assert!(totp.code.as_str().bytes().all(|b| b.is_ascii_digit()));
    let totp_again = client
        .compute_secret_totp(item.id, 1_700_000_010)
        .await
        .expect("compute totp again");
    assert_eq!(totp.code.as_str(), totp_again.code.as_str());
    let expected_secret: Vec<u8> = b"Hello!\xde\xad\xbe\xefHello!\xde\xad\xbe\xef".to_vec();
    let expected = vaelguard_seal::compute_totp_fips(
        vaelguard_seal::OtpAlgorithm::Sha256,
        &SecretBytes::from_slice(&expected_secret),
        1_700_000_010,
        30,
        6,
        false,
    )
    .expect("seal totp");
    assert_eq!(totp.code.as_str(), expected.code.as_str());

    let secret_v0 = item.row_version;
    let hotp1 = client
        .compute_and_advance_secret_hotp(item.id)
        .await
        .expect("advance hotp 1");
    let hotp2 = client
        .compute_and_advance_secret_hotp(item.id)
        .await
        .expect("advance hotp 2");
    assert_ne!(hotp1.as_str(), hotp2.as_str());
    assert_eq!(hotp1.as_str().len(), 6);
    let revealed = client
        .reveal_secret(item.id)
        .await
        .expect("reveal after hotp");
    assert_eq!(hotp_counter(revealed_field(&revealed, "hotp")), 9);

    // 6. Attachment put/reveal/delete.
    let large_payload = (0..512u32).map(|i| (i % 251) as u8).collect::<Vec<u8>>();
    let att_meta = client
        .put_secret_attachment(
            item.id,
            "client_p12",
            Some("client.p12".to_owned()),
            Some("application/x-pkcs12".to_owned()),
            0,
            &large_payload,
        )
        .await
        .expect("put attachment");
    let att_plain = client
        .reveal_secret_attachment(item.id, att_meta.attachment_id)
        .await
        .expect("reveal attachment");
    assert_eq!(att_plain.expose(), large_payload.as_slice());
    // Delete now: the version restore in section 9 predates this attachment.
    client
        .delete_secret_attachment(item.id, att_meta.attachment_id)
        .await
        .expect("delete attachment");
    assert_eq!(
        client
            .list_secret_attachments(item.id)
            .await
            .expect("list after delete")
            .len(),
        0
    );
    let current = client.get_secret(item.id).await.expect("refetch secret");
    let _ = current;

    // 7. SSH secret (PEM via seal), credit card, custom-template secret.
    let ssh_body = vaelguard_seal::generate_key(
        vaelguard_core::KeyKind::Ed25519,
        vaelguard_core::KeyUsage::Ssh,
        "t@h",
        false,
    )
    .expect("generate ssh key");
    let vaelguard_core::KeyBodyFormat::Unified(material) = ssh_body.format else {
        panic!("expected unified key material");
    };
    let pem = vaelguard_seal::encrypt_openssh_private_key_with_rounds(&material, None, 4, false)
        .expect("openssh pem")
        .to_string();
    let ssh_item = client
        .create_secret(CreateSecretDto {
            key: Some("staging/prod/ssh-host".to_owned()),
            create_missing_groups: true,
            secret_type: "ssh".to_owned(),
            value: Some(WireSecretBytes::new(SecretBytes::from_slice(
                pem.as_bytes(),
            ))),
            username: Some("deploy".to_owned()),
            fields: vec![field("host", FieldTypeHint::Text, false, "edge.internal")],
            ..CreateSecretDto::default()
        })
        .await
        .expect("create ssh secret");
    let identities = client
        .list_ssh_secret_identities()
        .await
        .expect("list ssh identities");
    assert!(
        identities
            .iter()
            .any(|i| i.secret_id == ssh_item.id && i.public_key_line.starts_with("ssh-ed25519 ")),
        "ssh identity must be listed with derived public key"
    );
    let sig = client
        .sign_ssh_secret(ssh_item.id, b"sign-me")
        .await
        .expect("sign with ssh secret");
    assert_eq!(sig.algorithm, "ssh-ed25519");

    let card = client
        .create_secret(CreateSecretDto {
            key: Some("cards/personal".to_owned()),
            create_missing_groups: true,
            secret_type: "credit_card".to_owned(),
            value: Some(WireSecretBytes::new(SecretBytes::from_slice(
                b"4111111111111111",
            ))),
            fields: vec![
                field("cvv", FieldTypeHint::Secret, true, "123"),
                field("exp", FieldTypeHint::Date, true, "2030-12"),
            ],
            ..CreateSecretDto::default()
        })
        .await
        .expect("create credit card");
    let card_revealed = client.reveal_secret(card.id).await.expect("reveal card");
    assert_eq!(card_revealed.value.expose(), b"4111111111111111");
    assert_eq!(revealed_field(&card_revealed, "cvv"), "123");
    assert_eq!(revealed_field(&card_revealed, "exp"), "2030-12");

    // Custom template: clone builtin login, retitle, publish rev 2, create secret.
    let mut manifest = builtin_templates()
        .into_iter()
        .find(|m| m.secret_type == "login")
        .expect("builtin login template");
    manifest.secret_type = "custom_00000000000000000000000000000001".to_owned();
    manifest.revision = 2;
    manifest.owner_scope_id = Some(client.scope_id());
    manifest.display_name = "Custom Login".to_owned();
    if let Some(f) = manifest
        .fields
        .iter_mut()
        .find(|f| f.field_key.as_str() == "password")
    {
        f.label = "Custom Password".to_owned();
    }
    client
        .publish_template(&manifest)
        .await
        .expect("publish custom template");
    let custom_item = client
        .create_secret(CreateSecretDto {
            key: Some("custom/widget".to_owned()),
            create_missing_groups: true,
            secret_type: manifest.secret_type.clone(),
            template_revision: 2,
            value: Some(WireSecretBytes::new(SecretBytes::from_slice(b"custom-pw"))),
            ..CreateSecretDto::default()
        })
        .await
        .expect("create custom-template secret");
    assert_eq!(custom_item.secret_type, manifest.secret_type);

    // 8. Passkey field + blind rp lookup.
    client
        .put_secret_field(
            item.id,
            field(
                "passkey",
                FieldTypeHint::Passkey,
                true,
                r#"{"rp_id":"example.com","alg":"ES256","credential_id":"abc"}"#,
            ),
        )
        .await
        .expect("put passkey field");
    let pk_hits = client
        .list_passkeys_by_rp("example.com")
        .await
        .expect("list passkeys by rp");
    assert!(pk_hits.iter().any(|s| s.id == item.id));

    // 9. Update secret -> versions, reveal old, restore; HOTP counter must not rewind.
    let pre_update = client
        .get_secret(item.id)
        .await
        .expect("refetch before update");
    let pre_value = client
        .reveal_secret(item.id)
        .await
        .expect("reveal before update");
    assert_eq!(hotp_counter(revealed_field(&pre_value, "hotp")), 9);
    let updated = client
        .update_secret(
            item.id,
            UpdateSecretDto {
                expected_row_version: pre_update.row_version,
                value: Some(WireSecretBytes::new(SecretBytes::from_slice(b"rotated-pw"))),
                notes: PatchField::Set(WireSecretText::from_str_slice("rotated notes")),
                ..UpdateSecretDto::default()
            },
        )
        .await
        .expect("update secret value");
    assert!(updated.row_version > pre_update.row_version);
    let versions = client
        .list_secret_versions(item.id)
        .await
        .expect("list versions");
    assert!(versions.iter().any(|v| v.row_version == secret_v0));
    let old_revealed = client
        .reveal_secret_version(item.id, secret_v0)
        .await
        .expect("reveal old version");
    assert_eq!(old_revealed.value.expose(), b"s3cr3t-db-pw");
    let current_now = client.get_secret(item.id).await.expect("refetch");
    client
        .restore_secret_version(item.id, secret_v0, current_now.row_version)
        .await
        .expect("restore old version");
    let restored = client
        .reveal_secret(item.id)
        .await
        .expect("reveal restored");
    assert_eq!(restored.value.expose(), b"s3cr3t-db-pw");
    assert_eq!(
        hotp_counter(revealed_field(&restored, "hotp")),
        9,
        "HOTP counter must never rewind on snapshot restore"
    );

    // Metadata-only rename/move does not bump value.
    let restored_now = client.get_secret(item.id).await.expect("refetch restored");
    client
        .update_secret_metadata(
            item.id,
            LocalSecretMetadataPatch {
                address: Some(SecretAddressWrite::ByKey {
                    key: SecretKey::parse("staging/prod/db-renamed").expect("key"),
                    create_missing_groups: true,
                }),
                ..LocalSecretMetadataPatch::default()
            },
            restored_now.row_version,
        )
        .await
        .expect("metadata rename");
    let renamed = client
        .get_secret_by_key(&SecretKey::parse("staging/prod/db-renamed").expect("key"))
        .await
        .expect("get renamed");
    assert_eq!(renamed.id, item.id);
    let resolved = client
        .resolve_vg_uri(&VgUri::parse("vg://default/staging/prod/db-renamed#value").expect("uri"))
        .await
        .expect("resolve vg uri");
    assert_eq!(resolved.expose(), b"s3cr3t-db-pw");

    // Trash/restore/purge a throwaway secret.
    let throwaway = client
        .create_secret(login_by_key("scratch/throwaway", b"x"))
        .await
        .expect("create throwaway");
    client
        .trash_secret(throwaway.id, throwaway.row_version)
        .await
        .expect("trash");
    let trashed_now = client
        .get_secret(throwaway.id)
        .await
        .expect("refetch trashed");
    client
        .restore_secret(throwaway.id, trashed_now.row_version)
        .await
        .expect("restore trashed");
    let restored_throwaway = client
        .get_secret(throwaway.id)
        .await
        .expect("refetch restored");
    client
        .purge_secret(throwaway.id, restored_throwaway.row_version)
        .await
        .expect("purge");

    // 10. Clear icons, delete icon (attachment already deleted in section 6).
    assert_eq!(
        client
            .list_secret_attachments(item.id)
            .await
            .expect("list attachments after delete")
            .len(),
        0
    );
    let cur = client
        .get_secret(item.id)
        .await
        .expect("refetch for icon clear");
    client
        .set_secret_icon(item.id, None, cur.row_version)
        .await
        .expect("clear secret icon");
    let grp_now = client.get_group(child_grp.id).await.expect("refetch group");
    client
        .set_group_icon(child_grp.id, None, grp_now.row_version)
        .await
        .expect("clear group icon");
    client.delete_icon(&icon.id).await.expect("delete icon");

    // 11. Agent policy + token consume + precheck + revoke then consume fails.
    let pid = Id::now_v7();
    let now = floor_micros(Timestamp::now_utc()).expect("now micros");
    let policy = VaultAgentPolicy {
        scope_id: client.scope_id(),
        vault_id: client.vault_id(),
        id: pid,
        name: "allow-db".to_owned(),
        description: None,
        effect: GrantEffect::Allow,
        group_id: None,
        include_subgroups: true,
        secret_id: Some(item.id),
        path_pattern: None,
        tag_key: None,
        tag_value: None,
        allowed_fields: vec!["value".to_owned()],
        can_use: true,
        can_read_meta: true,
        can_reveal: true,
        can_write: false,
        allowed_commands: vec!["/usr/bin/true".to_owned()],
        priority: 10,
        disabled: false,
        created_at: now,
        updated_at: now,
        revoked_at: None,
        row_version: 1,
    };
    client
        .upsert_agent_policy(&policy)
        .await
        .expect("upsert policy");
    let policies = client
        .list_agent_policies(false)
        .await
        .expect("list policies");
    assert!(policies.iter().any(|p| p.id == pid));
    let (tok, raw_tok) = client
        .issue_agent_token("ci-runner", &[pid], None, Some(3))
        .await
        .expect("issue token");
    assert!(raw_tok.as_str().starts_with("vgc_"));
    client
        .verify_agent_token_precheck(&raw_tok)
        .await
        .expect("token precheck");
    client
        .verify_and_consume_agent_token(
            item.id,
            &raw_tok,
            AgentCapability::ReadSecret,
            Some("value"),
            None,
        )
        .await
        .expect("consume token");
    let agent_resolved = client
        .resolve_vg_uri_for_agent(
            &VgUri::parse("vg://default/staging/prod/db-renamed#value").expect("uri"),
            &raw_tok,
            None,
        )
        .await
        .expect("agent resolve");
    assert_eq!(agent_resolved.expose(), b"s3cr3t-db-pw");

    let tokens = client.list_agent_tokens(false).await.expect("list tokens");
    let tok_row = tokens
        .iter()
        .find(|t| t.id == tok.id)
        .expect("token row")
        .row_version;
    client
        .revoke_agent_token(tok.id, tok_row)
        .await
        .expect("revoke token");
    let denied = client
        .verify_and_consume_agent_token(
            item.id,
            &raw_tok,
            AgentCapability::ReadSecret,
            Some("value"),
            None,
        )
        .await
        .expect_err("consume after revoke must fail");
    assert!(
        matches!(denied, vaelguard_client::ClientError::Forbidden),
        "got {denied:?}"
    );
    let pol_row = client
        .list_agent_policies(true)
        .await
        .expect("list policies incl revoked")
        .iter()
        .find(|p| p.id == pid)
        .expect("policy row")
        .row_version;
    client
        .revoke_agent_policy(pid, pol_row)
        .await
        .expect("revoke policy");
}

#[tokio::test]
async fn config_json_validation_atomic_save_and_permissions() {
    let dir = canonical_tempdir().expect("tempdir");
    let cfg_path = dir.path().join("vaelguard").join("config.json");

    let mut cfg = VaelguardConfig {
        active_db: Some("personal".to_owned()),
        active_vault: Some("default".to_owned()),
        daemon_socket_dir: None,
        clipboard_ttl_secs: 45,
        idle_lock_secs: 600,
        ..VaelguardConfig::default()
    };
    cfg.databases.insert(
        "personal".to_owned(),
        DbProfile {
            path: dir.path().join("personal.vgdb"),
            default_vault: Some("default".to_owned()),
            litestream: false,
        },
    );

    save_config(&cfg_path, &cfg).expect("save_config");
    let loaded = load_config(&cfg_path).expect("load_config");
    assert_eq!(loaded, cfg);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file_mode = std::fs::metadata(&cfg_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        let dir_mode = std::fs::metadata(cfg_path.parent().expect("parent"))
            .expect("dir meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);
        assert_eq!(dir_mode, 0o700);
    }

    assert!(parse_config_json(br#"{"clipboard_ttl_secs": 1000}"#).is_err());
    assert!(parse_config_json(br#"{"active_db": "missing_alias"}"#).is_err());
    assert!(parse_config_json(b"{}\0").is_err());
}

#[tokio::test]
async fn hardware_and_keyring_providers_two_phase_unlock_and_anti_collapse_guard() {
    let dir = canonical_tempdir().expect("tempdir");
    let db_path = dir.path().join("hardware.vgdb");
    let pass = SecretBytes::from_slice(b"hw-slot-passphrase");

    let client = init_default(&db_path, "pw-only", &pass).await;
    let _secret = client
        .create_secret(login_by_key("notes/hw", b"hardware unlocked"))
        .await
        .expect("create note");
    drop(client);

    // Phase 1: discovery without passphrase.
    let hints = list_unlock_slot_hints(&db_path, false)
        .await
        .expect("list hints");
    assert_eq!(hints.len(), 1);
    assert!(
        hints[0]
            .factors
            .iter()
            .any(|f| f.kind == LocalFactorKind::Password),
        "password-only slot must advertise a Password factor"
    );

    // Phase 2: password-only unlock succeeds with Password required...
    let inputs = ProviderUnlockInputs {
        password: Some(&pass),
        ..ProviderUnlockInputs::default()
    };
    let unlocked = unlock_with_required_providers(
        &db_path,
        None,
        &inputs,
        &[LocalFactorKind::Password],
        false,
    )
    .await
    .expect("unlock with required password");
    assert_eq!(unlocked.list_secrets(false).await.expect("list").len(), 1);
    drop(unlocked);

    // ...but requiring FIDO2 as well must fail (anti-collapse: no silent 1FA fallback).
    let denied = unlock_with_required_providers(
        &db_path,
        None,
        &inputs,
        &[LocalFactorKind::Password, LocalFactorKind::Fido2HmacSecret],
        false,
    )
    .await
    .expect_err("requiring FIDO2 on a password-only slot must fail");
    assert!(
        matches!(denied, vaelguard_client::ClientError::AuthFailed),
        "got {denied:?}"
    );

    // Software FIDO2 provider sanity (deterministic PRF, salt-sensitive).
    let fido =
        vaelguard_client::SoftwareFido2Provider::new(vaelguard_core::KeyBytes::new([0x77; 32]));
    let salt = [0x9Au8; 32];
    let prf1 = vaelguard_client::Fido2PrfProvider::evaluate_prf(&fido, b"cred-a", &salt)
        .await
        .expect("prf 1");
    let prf2 = vaelguard_client::Fido2PrfProvider::evaluate_prf(&fido, b"cred-a", &salt)
        .await
        .expect("prf 2");
    assert_eq!(prf1.expose(), prf2.expose());
    assert_eq!(prf1.expose().len(), 32);
}

#[tokio::test]
async fn age_export_import_x25519_ssh_and_passphrase_roundtrip() {
    let dir = canonical_tempdir().expect("tempdir");
    let src_path = dir.path().join("src.vgdb");
    let pass = SecretBytes::from_slice(b"archive-pass-1");
    let src = init_plain(&src_path, "p", &pass).await;

    let png = make_1x1_png([0xFF, 0x20, 0x20, 0xFF]);
    let icon = src.upsert_custom_icon(&png).await.expect("icon");
    let secret = src
        .create_secret(CreateSecretDto {
            key: Some("infra/edge/login".to_owned()),
            create_missing_groups: true,
            value: Some(WireSecretBytes::new(SecretBytes::from_slice(b"edge-pw"))),
            username: Some("edge".to_owned()),
            icon_id: Some(icon.id.clone()),
            tags: vec![SecretTagDto {
                key: "tier".to_owned(),
                value: "edge".to_owned(),
            }],
            ..CreateSecretDto::default()
        })
        .await
        .expect("create src secret");
    src.put_secret_attachment(
        secret.id,
        "id_pub",
        Some("id_ed25519.pub".to_owned()),
        Some("text/plain".to_owned()),
        0,
        b"ssh-ed25519 AAAAC3 test@vaelguard",
    )
    .await
    .expect("put attachment");

    // SSH fixture: PEM + derived public line from seal.
    let ssh_body = vaelguard_seal::generate_key(
        vaelguard_core::KeyKind::Ed25519,
        vaelguard_core::KeyUsage::Ssh,
        "t@h",
        false,
    )
    .expect("ssh keygen");
    let vaelguard_core::KeyBodyFormat::Unified(material) = ssh_body.format else {
        panic!("expected unified key material");
    };
    let ssh_pem =
        vaelguard_seal::encrypt_openssh_private_key_with_rounds(&material, None, 4, false)
            .expect("ssh pem")
            .to_string();
    let ssh_pub =
        vaelguard_seal::derive_openssh_public_key_line(ssh_pem.as_bytes(), None, None, false)
            .expect("derive ssh public line");

    // 1. X25519 armored roundtrip (classic key, not hybrid PQ).
    let x25519_id = AgeKey::generate_x25519().expect("generate age x25519 key");
    let x_out = dir.path().join("vault-x25519.vga.age");
    export_vault_age(
        &src,
        &x_out,
        &AgeExportTarget::X25519Recipients(vec![x25519_id.public_key.clone()]),
        true,
    )
    .await
    .expect("export x25519");
    let raw_exported = std::fs::read(&x_out).expect("read age file");
    assert!(raw_exported.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----"));

    // 2. SSH recipient roundtrip.
    let ssh_out = dir.path().join("vault-ssh.vga");
    export_vault_age(
        &src,
        &ssh_out,
        &AgeExportTarget::SshRecipients(vec![ssh_pub.clone()]),
        false,
    )
    .await
    .expect("export ssh");

    // 3. Passphrase roundtrip.
    let age_pass = SecretText::new("portable-age-passphrase");
    let pw_out = dir.path().join("vault-pass.vga.age");
    export_vault_age(
        &src,
        &pw_out,
        &AgeExportTarget::Passphrase(age_pass.clone()),
        true,
    )
    .await
    .expect("export passphrase");

    for (idx, (path, identity)) in [
        (
            &x_out,
            AgeImportIdentity::X25519Identity(SecretText::new(&x25519_id.private_key)),
        ),
        (
            &ssh_out,
            AgeImportIdentity::SshIdentityText(SecretText::new(&ssh_pem)),
        ),
        (&pw_out, AgeImportIdentity::Passphrase(age_pass.clone())),
    ]
    .into_iter()
    .enumerate()
    {
        let target_db = dir.path().join(format!("import_{idx}.vgdb"));
        let dst = init_plain(&target_db, "p", &pass).await;
        let report = import_vault_age(&dst, path, &identity, MergeStrategy::KeepBoth)
            .await
            .expect("import_vault_age");
        assert!(report.created >= 1, "import {idx} must create the secret");

        let imported = dst
            .get_secret_by_key(&SecretKey::parse("infra/edge/login").expect("key"))
            .await
            .expect("imported secret by key");
        let revealed = dst
            .reveal_secret(imported.id)
            .await
            .expect("reveal imported");
        assert_eq!(revealed.value.expose(), b"edge-pw");
        let tags = dst
            .list_secret_tags(imported.id)
            .await
            .expect("imported tags");
        assert!(
            tags.iter()
                .any(|t| t.tag_key == "tier" && t.tag_value == "edge")
        );
        let atts = dst
            .list_secret_attachments(imported.id)
            .await
            .expect("imported attachments");
        assert_eq!(atts.len(), 1);
        let att_data = dst
            .reveal_secret_attachment(imported.id, atts[0].attachment_id)
            .await
            .expect("imported attachment payload");
        assert_eq!(att_data.expose(), b"ssh-ed25519 AAAAC3 test@vaelguard");
        assert!(
            !dst.list_icons().await.expect("icons").is_empty(),
            "custom icon must roundtrip (merge remaps the icon id)"
        );
        let _ = &icon;
    }

    // High scrypt work factor must be rejected.
    let crafted =
        b"age-encryption.org/v1\n-> scrypt AAAAAAAAAAAAAAAAAAAAAA 25\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n";
    let err = decrypt_age_bytes(
        crafted,
        &AgeImportIdentity::Passphrase(SecretText::new("pw")),
    )
    .expect_err("must reject work factor > 20");
    assert!(
        matches!(err, vaelguard_client::ClientError::Age(_)),
        "got {err:?}"
    );

    // VGA2 encode/decode roundtrip + legacy VGA1 magic rejection.
    let archive = build_vga2_archive_from_vault(&src)
        .await
        .expect("build vga2");
    let encoded = encode_vga2_archive(&archive).expect("encode vga2");
    let decoded = decode_vga2_archive(&encoded).expect("decode vga2");
    assert_eq!(decoded.secrets.len(), archive.secrets.len());
    let err =
        decode_vga2_archive(b"VGA1\0.....................").expect_err("VGA1 must be rejected");
    assert!(
        matches!(err, vaelguard_client::ClientError::Decode),
        "got {err:?}"
    );
    let mut mutated = (*encoded).clone();
    mutated[0..4].copy_from_slice(b"VGA1");
    let err2 = decode_vga2_archive(&mutated).expect_err("mutated VGA1 magic must be rejected");
    assert!(
        matches!(err2, vaelguard_client::ClientError::Decode),
        "got {err2:?}"
    );
}

#[tokio::test]
async fn merge_vgdb_all_strategies_monotonic_revocation_hotp_and_utf8_conflict_path() {
    let dir = canonical_tempdir().expect("tempdir");
    let pass = SecretBytes::from_slice(b"merge-pw-123456");

    // Unicode-safe conflict key builder (carried over from the Mark 1 suite):
    // nine 100-byte `é` segments (each within the 128-byte segment cap).
    let seg = "é".repeat(50);
    let long_utf8 = vec![seg; 9].join("/");
    let conflict = build_conflict_path(&long_utf8, 1_700_000_000, &HashSet::new())
        .expect("utf8-safe conflict path");
    assert!(conflict.len() <= 1024);
    assert!(SecretKey::parse(&conflict).is_ok());

    for strategy in [
        MergeStrategy::KeepBoth,
        MergeStrategy::PreferNewer,
        MergeStrategy::PreferLocal,
        MergeStrategy::PreferIncoming,
    ] {
        let local_db = dir.path().join(format!("local_{strategy:?}.vgdb"));
        let incoming_db = dir.path().join(format!("incoming_{strategy:?}.vgdb"));
        let local = init_plain(&local_db, "p", &pass).await;
        let incoming = init_plain(&incoming_db, "p", &pass).await;

        let mut local_login = login_by_key("shared/login", b"local-pw");
        local_login.fields = vec![field(
            "hotp",
            FieldTypeHint::Hotp,
            true,
            "otpauth://hotp/Issuer:alice?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&algorithm=SHA256&digits=6&counter=3",
        )];
        local
            .create_secret(local_login)
            .await
            .expect("create local login");

        // Unicode leaf on local (conflict-copy witness for KeepBoth).
        local
            .create_secret(login_by_key("shared/café", b"local-cafe"))
            .await
            .expect("create local unicode secret");

        tokio::time::sleep(Duration::from_millis(10)).await;
        let mut incoming_login = login_by_key("shared/login", b"incoming-pw");
        incoming_login.fields = vec![field(
            "hotp",
            FieldTypeHint::Hotp,
            true,
            "otpauth://hotp/Issuer:alice?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&algorithm=SHA256&digits=6&counter=12",
        )];
        incoming
            .create_secret(incoming_login)
            .await
            .expect("create incoming login");
        incoming
            .create_secret(login_by_key("shared/café", b"incoming-cafe"))
            .await
            .expect("create incoming unicode secret");

        let report = merge_vgdb(&local, &incoming, strategy)
            .await
            .expect("merge_vgdb");

        let primary = local
            .get_secret_by_key(&SecretKey::parse("shared/login").expect("key"))
            .await
            .expect("primary login after merge");
        let revealed = local
            .reveal_secret(primary.id)
            .await
            .expect("reveal primary");
        // Monotonic HOTP: counter is max(3, 12) under every strategy.
        assert_eq!(
            hotp_counter(revealed_field(&revealed, "hotp")),
            12,
            "strategy {strategy:?}"
        );
        match strategy {
            MergeStrategy::PreferIncoming | MergeStrategy::PreferNewer => {
                assert_eq!(
                    revealed.value.expose(),
                    b"incoming-pw",
                    "strategy {strategy:?}"
                );
            }
            MergeStrategy::KeepBoth | MergeStrategy::PreferLocal => {
                assert_eq!(
                    revealed.value.expose(),
                    b"local-pw",
                    "strategy {strategy:?}"
                );
            }
        }

        if strategy == MergeStrategy::KeepBoth {
            assert!(
                !report.conflicts.is_empty(),
                "KeepBoth must preserve a conflict copy"
            );
            let groups = local.list_groups().await.expect("list groups");
            let prefix_of = |gid: Option<Id>| {
                gid.and_then(|g| {
                    groups
                        .iter()
                        .find(|x| x.id == g)
                        .map(|x| x.full_prefix.clone())
                })
            };
            let keys: Vec<String> = local
                .list_secrets(false)
                .await
                .expect("list merged")
                .iter()
                .map(|s| {
                    s.key(prefix_of(s.group_id).as_ref())
                        .expect("secret key")
                        .as_str()
                        .to_owned()
                })
                .collect();
            assert!(
                keys.iter()
                    .any(|k| k.contains("-conflict-") && k.contains("café")),
                "unicode conflict copy must exist, keys: {keys:?}"
            );
        }

        let audits = local.list_audit(0, 200).await.expect("list audit");
        assert!(audits.iter().any(|a| a.action == "vault.merge"));
    }

    // merge_vga2_archive from a built archive into a fresh destination.
    let dst_db = dir.path().join("merge_archive_dst.vgdb");
    let src_db = dir.path().join("merge_archive_src.vgdb");
    let dst = init_plain(&dst_db, "p", &pass).await;
    let src = init_plain(&src_db, "p", &pass).await;
    src.create_secret(login_by_key("from/archive", b"archive-pw"))
        .await
        .expect("create archive src secret");
    let archive = build_vga2_archive_from_vault(&src)
        .await
        .expect("build archive");
    let encoded = encode_vga2_archive(&archive).expect("encode archive");
    let decoded = decode_vga2_archive(&encoded).expect("decode archive");
    merge_vga2_archive(&dst, &decoded, MergeStrategy::KeepBoth)
        .await
        .expect("merge_vga2_archive");
    let merged = dst
        .get_secret_by_key(&SecretKey::parse("from/archive").expect("key"))
        .await
        .expect("merged archive secret");
    let revealed = dst.reveal_secret(merged.id).await.expect("reveal merged");
    assert_eq!(revealed.value.expose(), b"archive-pw");
}

#[tokio::test]
async fn timed_clipboard_ttl_refuses_to_clobber_newer_text_and_clears_on_demand() {
    let backend = Arc::new(InMemoryClipboard::new());
    let cb = TimedClipboard::new(backend.clone()).expect("TimedClipboard::new");

    cb.set_secret(&SecretText::new("secret-one"), Duration::from_millis(40))
        .await
        .expect("set_secret 1");
    assert_eq!(
        backend
            .get_text()
            .await
            .expect("get")
            .expect("some")
            .as_str(),
        "secret-one"
    );
    tokio::time::sleep(Duration::from_millis(90)).await;
    assert!(backend.get_text().await.expect("get after ttl").is_none());

    cb.set_secret(&SecretText::new("secret-two"), Duration::from_millis(50))
        .await
        .expect("set_secret 2");
    backend
        .set_secret_text(&SecretText::new("user-copied-elsewhere"))
        .await
        .expect("user overwrite");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        backend
            .get_text()
            .await
            .expect("get")
            .expect("user text preserved")
            .as_str(),
        "user-copied-elsewhere"
    );

    cb.set_secret(&SecretText::new("secret-three"), Duration::from_secs(60))
        .await
        .expect("set_secret 3");
    cb.clear_now().await.expect("clear_now");
    assert!(backend.get_text().await.expect("cleared").is_none());
}

#[tokio::test]
async fn hibp_offline_breach_check_returns_count() {
    let pw = SecretBytes::from_slice(b"correct-horse-hibp-probe");
    let digest = Sha1::digest(pw.expose());
    let mut hex_upper = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex_upper, "{b:02X}");
    }

    let dir = canonical_tempdir().expect("tempdir");
    let hashlist = dir.path().join("hibp.txt");
    std::fs::write(&hashlist, format!("{hex_upper}:42\n")).expect("write hashlist");
    let hit = check_password_offline(&pw, &hashlist).expect("offline hit");
    assert!(hit.compromised);
    assert_eq!(hit.count, 42);

    let miss = check_password_offline(&SecretBytes::from_slice(b"never-seen-pw-999"), &hashlist)
        .expect("offline miss");
    assert!(!miss.compromised);
    assert_eq!(miss.count, 0);
}

#[tokio::test]
async fn l2_5_regression_non_0700_export_atomic_revoked_merge_hotp_snapshot_and_folder_cycle() {
    let dir = canonical_tempdir().expect("tempdir");
    let pass = SecretBytes::from_slice(b"l25-regress-pass");

    // 1. Export into a non-0700 directory (0755) must NOT chmod the parent dir.
    let export_dir = dir.path().join("public_exports");
    std::fs::create_dir(&export_dir).expect("create export_dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&export_dir, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 0755");
    }

    let src_db = dir.path().join("src.vgdb");
    let src = init_plain(&src_db, "pw", &pass).await;
    let mut hotp_login = login_by_key("otp/shared", b"new-pw");
    hotp_login.fields = vec![field(
        "hotp",
        FieldTypeHint::Hotp,
        true,
        "otpauth://hotp/Issuer:alice?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&algorithm=SHA256&digits=6&counter=20",
    )];
    let hotp_item = src
        .create_secret(hotp_login)
        .await
        .expect("create hotp login");
    let snap_v0 = hotp_item.row_version;

    let export_file = export_dir.join("vault.vga.age");
    let age_pass = SecretText::new("export-pass-123");
    export_vault_age(
        &src,
        &export_file,
        &AgeExportTarget::Passphrase(age_pass.clone()),
        true,
    )
    .await
    .expect("export into 0755 dir");
    assert!(export_file.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(&export_dir)
            .expect("export_dir meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            dir_mode, 0o755,
            "export_vault_age must not chmod parent dir"
        );
        let file_mode = std::fs::metadata(&export_file)
            .expect("export_file meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);
    }

    // 2. Group move cycle rejected.
    let grp_a = src
        .create_group(CreateGroupDto {
            id: None,
            parent_id: None,
            name: "cycle-a".to_owned(),
            slug: None,
            icon_id: None,
            sort_order: 0,
        })
        .await
        .expect("create cycle-a");
    let grp_b = src
        .create_group(CreateGroupDto {
            id: None,
            parent_id: Some(grp_a.id),
            name: "cycle-b".to_owned(),
            slug: None,
            icon_id: None,
            sort_order: 0,
        })
        .await
        .expect("create cycle-b");
    let cycle = src
        .move_group(grp_a.id, Some(grp_b.id), grp_a.row_version)
        .await
        .expect_err("moving a group under its own descendant must fail");
    let _ = cycle;

    // 3. HOTP snapshot restore never rewinds the counter.
    src.compute_and_advance_secret_hotp(hotp_item.id)
        .await
        .expect("advance 1");
    src.compute_and_advance_secret_hotp(hotp_item.id)
        .await
        .expect("advance 2");
    let before = src
        .reveal_secret(hotp_item.id)
        .await
        .expect("reveal before restore");
    assert_eq!(hotp_counter(revealed_field(&before, "hotp")), 22);
    let cur = src.get_secret(hotp_item.id).await.expect("refetch");
    src.restore_secret_version(hotp_item.id, snap_v0, cur.row_version)
        .await
        .expect("restore earliest snapshot");
    let after = src
        .reveal_secret(hotp_item.id)
        .await
        .expect("reveal after restore");
    assert_eq!(
        hotp_counter(revealed_field(&after, "hotp")),
        22,
        "snapshot restore must not rewind HOTP counter"
    );

    // 4. Legacy VGA1 magic rejected by the VGA2 decoder.
    let err = decode_vga2_archive(b"VGA1\0.....................").expect_err("VGA1 must fail");
    assert!(
        matches!(err, vaelguard_client::ClientError::Decode),
        "got {err:?}"
    );

    // 5. Importing the exported archive into a fresh dst works (PreferIncoming).
    let dst_db = dir.path().join("dst.vgdb");
    let dst = init_plain(&dst_db, "pw", &pass).await;
    import_vault_age(
        &dst,
        &export_file,
        &AgeImportIdentity::Passphrase(age_pass),
        MergeStrategy::PreferIncoming,
    )
    .await
    .expect("import exported archive");
    let imported = dst
        .get_secret_by_key(&SecretKey::parse("otp/shared").expect("key"))
        .await
        .expect("imported hotp secret");
    let revealed = dst
        .reveal_secret(imported.id)
        .await
        .expect("reveal imported");
    // The archive was exported before the source advances (counter 20 at export).
    assert_eq!(hotp_counter(revealed_field(&revealed, "hotp")), 20);
}

#[tokio::test]
async fn milestone_l4_5a_client_hardening_regressions() {
    // 1. Clipboard digest mode is always HmacSha256, even after requesting Blake3.
    let backend = Arc::new(InMemoryClipboard::new());
    let cb = TimedClipboard::new(backend).expect("timed clipboard");
    assert_eq!(cb.digest_mode().await, ClipboardDigestMode::HmacSha256);
    cb.set_digest_mode(ClipboardDigestMode::Blake3).await;
    assert_eq!(
        cb.digest_mode().await,
        ClipboardDigestMode::HmacSha256,
        "digest mode must stay HmacSha256 (mixed-mode leases are refused)"
    );

    let dir = canonical_tempdir().expect("tempdir");
    let pass = SecretBytes::from_slice(b"l4-5a-strong-passphrase-2026");

    // 2. VGDB1 backup_to refuses an existing destination.
    let db_path = dir.path().join("hardening.vgdb");
    let client = init_default(&db_path, "pw-only", &pass).await;
    client
        .create_secret(login_by_key("notes/hardening", b"x"))
        .await
        .expect("create secret");
    let dest = dir.path().join("backup.vgdb");
    std::fs::write(&dest, b"pre-existing").expect("pre-create dest");
    let err = client
        .backup_to(&dest)
        .await
        .expect_err("backup_to must refuse existing dest");
    let _ = err;

    // 3. generate_litestream_config on a corrupt (.vgdb-magic, truncated) file errs.
    let corrupt = dir.path().join("corrupt.vgdb");
    let mut bytes = b"VGDB1\0".to_vec();
    bytes.extend_from_slice(b"garbage-garbage");
    std::fs::write(&corrupt, &bytes).expect("write corrupt file");
    let err = generate_litestream_config(&corrupt, "s3://bucket/prefix")
        .expect_err("corrupt container must fail litestream config generation");
    let _ = err;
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
