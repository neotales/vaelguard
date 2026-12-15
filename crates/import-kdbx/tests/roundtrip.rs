//! Round-trip, rejection, redaction, and in-memory edit coverage.
//!
//! Argon2id exports are serialized so an 8 GiB machine does not run two KDFs at once.

#![allow(clippy::assigning_clones)]

use std::sync::{Mutex, MutexGuard};

use vaelguard_import_kdbx::{
    KdbxAttachment, KdbxBundle, KdbxCredentialsInput, KdbxCustomField, KdbxEntry, KdbxFieldValue,
    KdbxImportError, KdbxItemKind, KdbxOtp, KdbxOtpAlgorithm, KdbxOtpKind, REDACTED, SecretBytes,
    SecretText, export_bytes, import_bytes, server_limits,
};

const MASTER: &[u8] = b"test-master-password";
const KEYFILE: &[u8] = b"test-keyfile-material-not-32-bytes";
const PASSWORD: &[u8] = b"roundtrip-password-secret";
const NOTES: &str = "roundtrip-notes-secret";
const CUSTOM: &str = "roundtrip-custom-secret";
const ATTACHMENT: &[u8] = b"roundtrip-attachment-secret";
const PEM_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\npem-key-payload-do-not-leak\n-----END OPENSSH PRIVATE KEY-----\n";
const PEM_CERT: &str =
    "-----BEGIN CERTIFICATE-----\npem-cert-payload-do-not-leak\n-----END CERTIFICATE-----\n";
const OTP_SECRET: &str = "JBSWY3DPEHPK3PXP";
const OTP_URI: &str = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30";

fn kdf_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn id(tag: u8) -> [u8; 16] {
    let mut bytes = [0x42; 16];
    bytes[0] = tag;
    bytes
}

fn assert_no_secrets(shown: &str) {
    for secret in [
        "test-master-password",
        "test-keyfile-material-not-32-bytes",
        "roundtrip-password-secret",
        "roundtrip-notes-secret",
        "roundtrip-custom-secret",
        "roundtrip-attachment-secret",
        "pem-key-payload-do-not-leak",
        "pem-cert-payload-do-not-leak",
        OTP_SECRET,
        OTP_URI,
    ] {
        assert!(!shown.contains(secret), "leaked {secret} in {shown}");
    }
}

fn assert_redacted(shown: &str) {
    assert!(shown.contains(REDACTED), "{shown}");
    assert_no_secrets(shown);
}

fn sample_bundle() -> KdbxBundle {
    let mut bundle = KdbxBundle::new("Ops");
    bundle.ensure_group("Archive").expect("group");

    let mut login = KdbxEntry::new("db");
    login.id = id(1);
    login.username = "ada".to_owned();
    login.password = Some(SecretBytes::from_slice(PASSWORD));
    login.url = "https://db.example".to_owned();
    login.notes = Some(SecretText::new("login-notes-are-not-the-note-entry"));
    login.tags = vec!["prod".to_owned(), "db".to_owned()];
    login.expires_unix = Some(1_700_000_000);
    login.otp = Some(KdbxOtp {
        kind: KdbxOtpKind::Totp,
        algorithm: KdbxOtpAlgorithm::Sha1,
        digits: 6,
        period: Some(30),
        counter: None,
        account: "Example:alice".to_owned(),
        issuer: Some("Example".to_owned()),
        uri: SecretText::new(OTP_URI),
    });
    login.custom_fields.push(KdbxCustomField {
        key: "token".to_owned(),
        value: KdbxFieldValue::Text(SecretText::new(CUSTOM)),
    });
    login.attachments.push(KdbxAttachment {
        name: "note.txt".to_owned(),
        bytes: SecretBytes::from_slice(ATTACHMENT),
    });
    bundle.upsert("Work/Infra/db", login).expect("login");

    let mut note = KdbxEntry::new("パスワード");
    note.id = id(2);
    note.notes = Some(SecretText::new(NOTES));
    bundle.upsert("Work/Infra/パスワード", note).expect("note");

    let mut secret = KdbxEntry::new("scratch");
    secret.id = id(3);
    secret.custom_fields.push(KdbxCustomField {
        key: "blob".to_owned(),
        value: KdbxFieldValue::Text(SecretText::new(CUSTOM)),
    });
    bundle.upsert("Personal/scratch", secret).expect("secret");

    let mut key = KdbxEntry::new("deploy");
    key.id = id(4);
    key.attachments.push(KdbxAttachment {
        name: "id_ed25519".to_owned(),
        bytes: SecretBytes::from_slice(PEM_KEY.as_bytes()),
    });
    bundle.upsert("Keys/deploy", key).expect("key");

    let mut cert = KdbxEntry::new("leaf");
    cert.id = id(5);
    cert.attachments.push(KdbxAttachment {
        name: "leaf.pem".to_owned(),
        bytes: SecretBytes::from_slice(PEM_CERT.as_bytes()),
    });
    bundle.upsert("Certs/leaf", cert).expect("cert");
    bundle
}

#[test]
fn export_rejects_expiry_outside_kdbx_timestamp_range() {
    let _guard = kdf_lock();
    let mut bundle = KdbxBundle::new("expiry");
    let mut entry = KdbxEntry::new("invalid-expiry");
    entry.expires_unix = Some(i64::MAX);
    bundle.upsert("invalid-expiry", entry).expect("entry");

    assert_eq!(
        export_bytes(&bundle, &KdbxCredentialsInput::password_only(MASTER)),
        Err(KdbxImportError::Malformed)
    );
}

fn assert_kdbx4(bytes: &[u8]) {
    assert!(bytes.len() > 12);
    assert_eq!(&bytes[..4], &0x9aa2_d903_u32.to_le_bytes());
    assert_eq!(&bytes[4..8], &0xb54b_fb67_u32.to_le_bytes());
    let version = u32::from_le_bytes(bytes[8..12].try_into().expect("version"));
    assert_eq!(version >> 16, 4);
}

fn entry<'a>(bundle: &'a KdbxBundle, path: &str) -> &'a KdbxEntry {
    bundle
        .get(path)
        .unwrap_or_else(|error| panic!("{path}: {error}"))
}

#[test]
fn server_limits_are_bounded_and_valid() {
    let limits = server_limits();
    assert!(limits.validate().is_ok());
    assert_eq!(limits.max_input_bytes, 8 * 1024 * 1024);
    assert_eq!(limits.max_decompressed_bytes, 8 * 1024 * 1024);
    assert!(limits.max_argon2_memory_kib <= 65_536);
    assert!(limits.max_argon2_time <= 8);
    assert!(limits.max_xml_depth <= 32);
    assert!(limits.max_binary_bytes <= 8 * 1024 * 1024);
}

#[test]
fn constructed_debug_is_redacted() {
    let creds = KdbxCredentialsInput::with_keyfile(MASTER, KEYFILE);
    assert_redacted(&format!("{creds:?}"));
    let bundle = sample_bundle();
    assert_redacted(&format!("{bundle:?}"));
    assert_redacted(&format!("{:?}", entry(&bundle, "Work/Infra/db")));
    let listed = format!("{:?}", bundle.list());
    assert_no_secrets(&listed);
    assert!(!listed.contains("roundtrip-password-secret"));
}

#[test]
fn kind_inference_does_not_guess() {
    let bundle = sample_bundle();
    assert_eq!(entry(&bundle, "Work/Infra/db").kind(), KdbxItemKind::Login);
    assert_eq!(
        entry(&bundle, "Work/Infra/パスワード").kind(),
        KdbxItemKind::Note
    );
    assert_eq!(
        entry(&bundle, "Personal/scratch").kind(),
        KdbxItemKind::Secret
    );
    assert_eq!(entry(&bundle, "Keys/deploy").kind(), KdbxItemKind::Key);
    assert_eq!(
        entry(&bundle, "Certs/leaf").kind(),
        KdbxItemKind::Certificate
    );

    let mut plain = KdbxEntry::new("csr");
    plain.attachments.push(KdbxAttachment {
        name: "req.pem".to_owned(),
        bytes: SecretBytes::from_slice(b"-----BEGIN CERTIFICATE REQUEST-----\nnope\n"),
    });
    assert_eq!(plain.kind(), KdbxItemKind::Secret);
}

#[test]
fn path_traversal_is_rejected() {
    let bundle = KdbxBundle::new("Ops");
    for path in [
        "",
        "/Work",
        "Work/",
        ".",
        "..",
        "Work/../db",
        "Work//db",
        "a/\u{0}/b",
    ] {
        assert_eq!(
            bundle.get(path).unwrap_err(),
            KdbxImportError::Invalid,
            "{path}"
        );
    }
}

#[test]
fn error_display_is_a_closed_category() {
    for error in [
        KdbxImportError::Malformed,
        KdbxImportError::Unsupported,
        KdbxImportError::Limits,
        KdbxImportError::Crypto,
        KdbxImportError::Cancelled,
        KdbxImportError::NotFound,
        KdbxImportError::Invalid,
    ] {
        let shown = error.to_string();
        assert_eq!(shown, format!("{error:?}"));
        assert_no_secrets(&shown);
        assert!(!shown.contains(REDACTED));
        assert!(!shown.contains(' '));
    }
}

#[test]
fn oversized_input_and_bad_limits_fail_closed() {
    let creds = KdbxCredentialsInput::password_only(MASTER);
    let mut limits = server_limits();
    limits.max_input_bytes = 8;
    let error = import_bytes(&[0_u8; 32], &creds, &limits).unwrap_err();
    assert_eq!(error, KdbxImportError::Limits);
    assert_eq!(error.to_string(), "Limits");

    limits.max_input_bytes = 0;
    let error = import_bytes(b"x", &creds, &limits).unwrap_err();
    assert_eq!(error, KdbxImportError::Invalid);

    let error = import_bytes(
        b"not-a-kdbx",
        &KdbxCredentialsInput::new(None, None),
        &server_limits(),
    )
    .unwrap_err();
    assert_eq!(error, KdbxImportError::Invalid);
}

#[test]
fn password_round_trip_preserves_tree_and_rejects_bad_input() {
    let _guard = kdf_lock();
    let bundle = sample_bundle();
    let creds = KdbxCredentialsInput::password_only(MASTER);
    let bytes = export_bytes(&bundle, &creds).expect("export");
    assert_kdbx4(&bytes);

    let loaded = import_bytes(&bytes, &creds, &server_limits()).expect("import");
    assert_redacted(&format!("{loaded:?}"));
    assert_eq!(loaded.name, "Ops");
    assert!(
        loaded
            .root()
            .groups
            .iter()
            .any(|group| group.name == "Archive")
    );
    assert_loaded(&loaded);

    let wrong = KdbxCredentialsInput::password_only(b"wrong-master-password");
    let error = import_bytes(&bytes, &wrong, &server_limits()).unwrap_err();
    assert_eq!(error, KdbxImportError::Crypto);
    assert_eq!(error.to_string(), "Crypto");
    assert_no_secrets(&error.to_string());

    let mut corrupted = bytes.clone();
    let index = corrupted.len() / 2;
    corrupted[index] ^= 0xff;
    let error = import_bytes(&corrupted, &creds, &server_limits()).unwrap_err();
    assert!(matches!(
        error,
        KdbxImportError::Crypto | KdbxImportError::Malformed | KdbxImportError::Unsupported
    ));
    assert_no_secrets(&format!("{error} {error:?}"));
}

#[test]
fn password_and_keyfile_round_trip() {
    let _guard = kdf_lock();
    let mut bundle = KdbxBundle::new("Keyfile");
    let mut entry = KdbxEntry::new("café");
    entry.id = id(9);
    entry.username = "ada".to_owned();
    entry.password = Some(SecretBytes::from_slice(PASSWORD));
    entry.notes = Some(SecretText::new(NOTES));
    bundle.upsert("Nest/café", entry).expect("upsert");

    let creds = KdbxCredentialsInput::with_keyfile(MASTER, KEYFILE);
    assert_redacted(&format!("{creds:?}"));
    let bytes = export_bytes(&bundle, &creds).expect("export");
    assert_kdbx4(&bytes);
    let loaded = import_bytes(&bytes, &creds, &server_limits()).expect("import");
    let item = entry_by_title(&loaded, "café");
    assert_eq!(
        item.password_text(),
        Some(std::str::from_utf8(PASSWORD).unwrap())
    );
    assert_eq!(item.notes.as_ref().map(SecretText::as_str), Some(NOTES));
    assert_redacted(&format!("{item:?}"));

    let password_only = KdbxCredentialsInput::password_only(MASTER);
    let error = import_bytes(&bytes, &password_only, &server_limits()).unwrap_err();
    assert_eq!(error, KdbxImportError::Crypto);
}

#[test]
fn upsert_remove_and_reexport() {
    let _guard = kdf_lock();
    let creds = KdbxCredentialsInput::password_only(MASTER);
    let mut bundle = sample_bundle();
    bundle.remove("Personal/scratch").expect("remove");
    let mut added = KdbxEntry::new("rotated");
    added.id = id(7);
    added.username = "ada".to_owned();
    added.password = Some(SecretBytes::from_slice(b"rotated-password-secret"));
    added.url = "https://rotated.example".to_owned();
    bundle.upsert("Work/Infra/rotated", added).expect("add");

    let bytes = export_bytes(&bundle, &creds).expect("export");
    let loaded = import_bytes(&bytes, &creds, &server_limits()).expect("import");
    assert!(loaded.get("Personal/scratch").is_err());
    let rotated = entry(&loaded, "Work/Infra/rotated");
    assert_eq!(rotated.password_text(), Some("rotated-password-secret"));
    assert_eq!(rotated.kind(), KdbxItemKind::Login);
    assert_eq!(entry(&loaded, "Work/Infra/db").id, id(1));
    assert_redacted(&format!("{loaded:?}"));
    assert_redacted(&format!("{rotated:?}"));
    assert!(!format!("{rotated:?}").contains("rotated-password-secret"));
}

fn assert_loaded(bundle: &KdbxBundle) {
    let login = entry(bundle, "Work/Infra/db");
    assert_eq!(login.id, id(1));
    assert_eq!(login.username, "ada");
    assert_eq!(login.url, "https://db.example");
    assert_eq!(
        login.password_text(),
        Some(std::str::from_utf8(PASSWORD).unwrap())
    );
    assert_eq!(login.tags, ["prod", "db"]);
    assert_eq!(login.expires_unix, Some(1_700_000_000));
    assert_eq!(login.kind(), KdbxItemKind::Login);
    let otp = login.otp.as_ref().expect("otp");
    assert_eq!(otp.kind, KdbxOtpKind::Totp);
    assert_eq!(otp.digits, 6);
    assert_eq!(otp.period, Some(30));
    assert_eq!(otp.issuer.as_deref(), Some("Example"));
    assert!(otp.uri.as_str().contains(OTP_SECRET));
    assert_eq!(
        login
            .custom_fields
            .iter()
            .find(|field| field.key == "token")
            .map(|field| field.value.as_text()),
        Some(Some(CUSTOM))
    );
    assert_eq!(login.attachments[0].name, "note.txt");
    assert_eq!(login.attachments[0].bytes.expose(), ATTACHMENT);
    assert_redacted(&format!("{login:?}"));

    let note_path = bundle
        .list()
        .into_iter()
        .find(|item| item.title == "パスワード")
        .expect("utf-8 title")
        .path;
    let note = entry(bundle, &note_path);
    assert_eq!(note.notes.as_ref().map(SecretText::as_str), Some(NOTES));
    assert_eq!(note.kind(), KdbxItemKind::Note);

    assert_eq!(
        entry(bundle, "Personal/scratch").kind(),
        KdbxItemKind::Secret
    );
    assert_eq!(entry(bundle, "Keys/deploy").kind(), KdbxItemKind::Key);
    assert_eq!(
        entry(bundle, "Keys/deploy").attachments[0].bytes.expose(),
        PEM_KEY.as_bytes()
    );
    assert_eq!(
        entry(bundle, "Certs/leaf").kind(),
        KdbxItemKind::Certificate
    );

    let meta = bundle.list();
    let login_meta = meta
        .iter()
        .find(|item| item.path == "Work/Infra/db")
        .expect("meta");
    assert!(login_meta.has_password);
    assert!(login_meta.has_otp);
    assert_eq!(login_meta.custom_field_keys, ["token"]);
    assert_eq!(login_meta.attachment_names, ["note.txt"]);
    assert_no_secrets(&format!("{login_meta:?}"));
    assert!(!format!("{meta:?}").contains("roundtrip-password-secret"));
}

fn entry_by_title<'a>(bundle: &'a KdbxBundle, title: &str) -> &'a KdbxEntry {
    let path = bundle
        .list()
        .into_iter()
        .find(|item| item.title == title)
        .unwrap_or_else(|| panic!("missing {title}"))
        .path;
    entry(bundle, &path)
}
