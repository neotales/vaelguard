//! Bounds and redaction checks; no network or real cloud credentials.
use vaelguard_remote::kdbx_store::{KdbxRemoteStore, KdbxSnapshot, KdbxStorage};
use vaelguard_remote::object_store::{MemoryObjectStore, ObjectStore, validate_url};
use vaelguard_remote::{
    CanonicalSelector, Id, KdbxAttachment, KdbxBundle, KdbxCredentialsInput, KdbxCustomField,
    KdbxEntry, KdbxFieldValue, MAX_OBJECT_BYTES, MAX_VALUE_BYTES, MemoryRemoteStore, MountSlug,
    ROOT_UUID, RemoteError, RemoteKind, RemoteSelectorCapabilities, RemoteStore, SecretBytes,
    SecretKey, StoreError, VgSelector, VgUri, export_bytes, validate_mark2_key, validate_path,
};
use zeroize::Zeroizing;

#[tokio::test]
async fn metadata_never_contains_values_and_storage_bounds_hold() {
    let remote = MemoryRemoteStore::default();
    remote
        .write(
            RemoteKind::Secret,
            "group/entry",
            Zeroizing::new("non-secret-fixture".into()),
        )
        .await
        .unwrap();
    let meta = remote
        .get_meta(RemoteKind::Secret, "group/entry")
        .await
        .unwrap();
    assert!(!format!("{meta:?}").contains("non-secret-fixture"));
    assert_eq!(
        remote
            .reveal(RemoteKind::Secret, "group/entry")
            .await
            .unwrap()
            .as_str(),
        "non-secret-fixture"
    );
    assert_eq!(
        remote
            .write(
                RemoteKind::Secret,
                "big",
                Zeroizing::new("x".repeat(MAX_VALUE_BYTES + 1))
            )
            .await,
        Err(RemoteError::Invalid)
    );
    let objects = MemoryObjectStore::default();
    assert_eq!(
        objects
            .put("big", Zeroizing::new(vec![0; MAX_OBJECT_BYTES + 1]))
            .await,
        Err(RemoteError::Invalid)
    );
    objects
        .put("fixture", Zeroizing::new(vec![1; 1024]))
        .await
        .unwrap();
    assert_eq!(objects.get("fixture").await.unwrap().len(), 1024);
    objects.delete("fixture").await.unwrap();
    assert_eq!(objects.get("fixture").await, Err(RemoteError::NotFound));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn mark2_selector_capabilities_fail_closed_for_flat_stores() {
    let remote = MemoryRemoteStore::default();
    remote
        .write(
            RemoteKind::Secret,
            "group/entry",
            Zeroizing::new("flat-fixture".into()),
        )
        .await
        .unwrap();
    let scope_id = Id::now_v7();
    let key = SecretKey::parse("group/entry").expect("key");
    let caps = remote.selector_capabilities();
    assert_eq!(caps, RemoteSelectorCapabilities::external_value_only());
    assert!(remote.supports_selector(&VgSelector::parse("value").expect("selector")));
    assert!(remote.supports_selector(&VgSelector::parse("password").expect("selector")));
    // Canonicalization for a primary-value-only store: None/#value/#password
    // -> Value; everything else -> Unsupported (before any provider call).
    assert_eq!(
        remote.canonicalize_selector(None).expect("none"),
        CanonicalSelector::Value
    );
    for field in ["value", "password"] {
        let selector = VgSelector::parse(field).expect("selector");
        assert_eq!(
            remote.canonicalize_selector(Some(&selector)).expect(field),
            CanonicalSelector::Value,
            "{field}"
        );
    }
    for field in ["username", "url", "notes", "token"] {
        let selector = VgSelector::parse(field).expect("selector");
        assert_eq!(
            remote.canonicalize_selector(Some(&selector)),
            Err(RemoteError::Unsupported),
            "{field}"
        );
    }
    for field in ["username", "url", "notes", "token"] {
        let selector = VgSelector::parse(field).expect("selector");
        assert!(!remote.supports_selector(&selector), "{field}");
        assert_eq!(
            remote
                .reveal_selector(RemoteKind::Secret, scope_id, &key, Some(&selector))
                .await,
            Err(RemoteError::Unsupported),
            "{field}"
        );
    }
    let attachment = VgSelector::parse("attachment:note.txt").expect("selector");
    assert_eq!(
        remote.canonicalize_selector(Some(&attachment)),
        Err(RemoteError::Unsupported)
    );
    assert!(!remote.supports_selector(&attachment));
    assert_eq!(
        remote
            .reveal_selector(RemoteKind::Secret, scope_id, &key, Some(&attachment))
            .await,
        Err(RemoteError::Unsupported)
    );
    // Primary value (no selector and #password) still resolves.
    assert_eq!(
        remote
            .reveal_selector(RemoteKind::Secret, scope_id, &key, None)
            .await
            .expect("value")
            .as_slice(),
        b"flat-fixture"
    );
    assert_eq!(
        remote
            .reveal_selector(
                RemoteKind::Secret,
                scope_id,
                &key,
                Some(&VgSelector::parse("password").expect("selector")),
            )
            .await
            .expect("password alias")
            .as_slice(),
        b"flat-fixture"
    );
    // The reserved root scope fails closed; metadata carries the Mark 2 key.
    assert_eq!(
        validate_mark2_key(ROOT_UUID, &key),
        Err(RemoteError::Invalid)
    );
    assert_eq!(
        remote
            .reveal_selector(RemoteKind::Secret, ROOT_UUID, &key, None)
            .await,
        Err(RemoteError::Invalid)
    );
    let meta = remote
        .get_meta_key(RemoteKind::Secret, scope_id, &key)
        .await
        .expect("meta");
    assert_eq!(meta.key, Some(key));
    assert_eq!(meta.secret_type, None);
    assert_eq!(meta.tags, [] as [String; 0]);
    // KDBX capability set advertises the full selector surface.
    let kdbx_caps = RemoteSelectorCapabilities::kdbx_full();
    for field in ["value", "username", "url", "notes", "anything"] {
        let selector = VgSelector::parse(field).expect("selector");
        assert!(kdbx_caps.supports(Some(&selector)), "{field}");
        assert!(kdbx_caps.check(Some(&selector)).is_ok(), "{field}");
    }
    assert!(kdbx_caps.supports(Some(&attachment)));
}

#[test]
fn mark2_mount_uri_and_error_mapping() {
    let uri = VgUri::parse("vg://~team-shared/prod/api/key#password").expect("mount uri");
    assert!(uri.authority().is_mount());
    assert_eq!(uri.authority().slug(), "team-shared");
    assert_eq!(
        uri.authority().slug(),
        MountSlug::parse("team-shared").expect("slug").as_str()
    );
    assert_eq!(
        RemoteError::Unsupported.to_store_error(),
        StoreError::Unsupported
    );
    assert_eq!(
        StoreError::from(RemoteError::Unsupported),
        StoreError::Unsupported
    );
    assert_eq!(
        RemoteError::from(StoreError::Unsupported),
        RemoteError::Unsupported
    );
    assert_eq!(
        RemoteError::from_store_error(StoreError::NotFound),
        RemoteError::NotFound
    );
    assert_eq!(
        StoreError::from(RemoteError::Unavailable),
        StoreError::Store
    );
}

#[test]
fn outbound_and_path_validation_fail_closed() {
    for raw in [
        "http://example.test",
        "http://127.0.0.1",
        "https://user:password@example.test",
        "https://example.test?token=value",
        "https://example.test/#fragment",
    ] {
        assert!(validate_url(raw, false).is_err());
    }
    assert!(validate_url("http://127.0.0.1:1234", true).is_ok());
    assert!(validate_url("http://localhost:1234", true).is_err());
    for path in [
        "", "/entry", "entry/", "a/../b", "a?b", "a#b", "a\0b", "a%2fb", "a\\b",
    ] {
        assert!(validate_path(path).is_err());
    }
}

#[test]
fn remote_error_is_std_error_with_static_display() {
    fn assert_error<T: std::error::Error>(_: &T) {}
    for error in [
        RemoteError::NotFound,
        RemoteError::Invalid,
        RemoteError::Unavailable,
        RemoteError::Conflict,
        RemoteError::Locked,
        RemoteError::Unsupported,
    ] {
        assert_error(&error);
        let boxed: Box<dyn std::error::Error> = Box::new(error);
        assert_ne!(boxed.to_string(), "");
    }
    // Display carries only the static category, never provider detail.
    assert_eq!(
        RemoteError::Unavailable.to_string(),
        "remote provider unavailable"
    );
}

#[test]
fn secretkey_backed_paths_up_to_1024_bytes_validate() {
    // 257-byte SecretKey (128-byte segments plus the separator).
    let path_257 = format!("{}/{}", "a".repeat(128), "b".repeat(128));
    assert_eq!(path_257.len(), 257);
    assert!(SecretKey::parse(&path_257).is_ok());
    assert!(validate_path(&path_257).is_ok(), "257-byte SecretKey path");
    // Exactly 1024 bytes: eight 120-byte groups plus a 56-byte leaf.
    let groups: Vec<String> = (0..8)
        .map(|depth| {
            char::from(b'a' + u8::try_from(depth).expect("depth"))
                .to_string()
                .repeat(120)
        })
        .collect();
    let path_1024 = format!("{}/{}", groups.join("/"), "z".repeat(56));
    assert_eq!(path_1024.len(), 1024);
    assert!(SecretKey::parse(&path_1024).is_ok());
    assert!(
        validate_path(&path_1024).is_ok(),
        "1024-byte SecretKey path"
    );
    // 1025 bytes exceeds both the SecretKey bound and the legacy bound.
    let path_1025 = format!("{}/{}", groups.join("/"), "z".repeat(57));
    assert_eq!(path_1025.len(), 1025);
    assert!(SecretKey::parse(&path_1025).is_err());
    assert!(validate_path(&path_1025).is_err(), "1025-byte path");
    // Percent-encoded KDBX spellings of SecretKey paths validate too,
    // while encoded traversal still fails closed.
    assert!(validate_path("prod/my%20caf%C3%A9%20entry").is_ok());
    assert!(validate_path("a%2Fb").is_err());
    assert!(validate_path("%2E%2E/escape").is_err());
}

#[tokio::test]
async fn memory_prefix_matching_is_delimited() {
    let remote = MemoryRemoteStore::default();
    for path in ["prod", "prod/db", "production/db"] {
        remote
            .write(
                RemoteKind::Secret,
                path,
                Zeroizing::new("fixture-value".into()),
            )
            .await
            .expect("write fixture");
    }
    let listed = remote
        .list_items(RemoteKind::Secret, "prod", 500)
        .await
        .expect("list prod prefix");
    let paths: Vec<&str> = listed.iter().map(|item| item.path.as_str()).collect();
    assert_eq!(paths, vec!["prod", "prod/db"], "prefix must be delimited");
    // A 257..=1024-byte SecretKey path round-trips through the memory store.
    let long_groups: Vec<String> = (0..8)
        .map(|depth| {
            char::from(b'a' + u8::try_from(depth).expect("depth"))
                .to_string()
                .repeat(120)
        })
        .collect();
    let long_path = format!("{}/{}", long_groups.join("/"), "z".repeat(56));
    remote
        .write(
            RemoteKind::Secret,
            &long_path,
            Zeroizing::new("long-value".into()),
        )
        .await
        .expect("write 1024-byte SecretKey path");
    let meta = remote
        .get_meta(RemoteKind::Secret, &long_path)
        .await
        .expect("meta for long path");
    assert_eq!(meta.path.len(), 1024);
}

struct MemoryKdbxStorage {
    bytes: std::sync::Mutex<Zeroizing<Vec<u8>>>,
}

#[async_trait::async_trait]
impl KdbxStorage for MemoryKdbxStorage {
    async fn load(&self) -> Result<KdbxSnapshot, RemoteError> {
        Ok(KdbxSnapshot {
            bytes: self.bytes.lock().expect("lock").clone(),
            credentials: KdbxCredentialsInput::password_only(b"kdbx-list-fixture-password"),
            version: 0,
            guard: None,
        })
    }

    async fn save(
        &self,
        _snapshot: KdbxSnapshot,
        bytes: Zeroizing<Vec<u8>>,
    ) -> Result<(), RemoteError> {
        *self.bytes.lock().expect("lock") = bytes;
        Ok(())
    }
}

struct CanonStorage {
    bytes: std::sync::Mutex<Zeroizing<Vec<u8>>>,
}

#[async_trait::async_trait]
impl KdbxStorage for CanonStorage {
    async fn load(&self) -> Result<KdbxSnapshot, RemoteError> {
        Ok(KdbxSnapshot {
            bytes: self.bytes.lock().expect("lock").clone(),
            credentials: KdbxCredentialsInput::password_only(b"kdbx-canon-fixture-password"),
            version: 0,
            guard: None,
        })
    }
    async fn save(
        &self,
        _snapshot: KdbxSnapshot,
        bytes: Zeroizing<Vec<u8>>,
    ) -> Result<(), RemoteError> {
        *self.bytes.lock().expect("lock") = bytes;
        Ok(())
    }
}

#[tokio::test]
async fn kdbx_listing_keeps_spaced_and_non_ascii_entries() {
    let mut bundle = KdbxBundle::new("list-fixture");
    for (path, title) in [
        ("prod/my db", "my db"),
        ("prod/café entry", "café entry"),
        ("production/db", "db"),
    ] {
        let mut entry = KdbxEntry::new(title);
        entry.id = *Id::now_v7().as_bytes();
        entry.password = Some(SecretBytes::from_slice(b"fixture-password"));
        bundle
            .upsert(path, entry)
            .unwrap_or_else(|error| panic!("upsert {path:?}: {error:?}"));
    }
    let exported = export_bytes(
        &bundle,
        &KdbxCredentialsInput::password_only(b"kdbx-list-fixture-password"),
    )
    .expect("export fixture bundle");
    let store = KdbxRemoteStore::new(std::sync::Arc::new(MemoryKdbxStorage {
        bytes: std::sync::Mutex::new(Zeroizing::new(exported)),
    }));

    let all = store
        .list_items(RemoteKind::Secret, "", 500)
        .await
        .expect("list all kdbx entries");
    let all_paths: Vec<&str> = all.iter().map(|item| item.path.as_str()).collect();
    assert!(
        all_paths.contains(&"prod/my%20db"),
        "spaced entry must list, got {all_paths:?}"
    );
    assert!(
        all_paths.contains(&"prod/caf%C3%A9%20entry"),
        "non-ASCII entry must list, got {all_paths:?}"
    );
    assert!(all_paths.contains(&"production/db"));

    // Delimited prefix: "prod" must not match "production/db", in either
    // the decoded or the percent-encoded spelling of the prefix.
    for prefix in ["prod", "prod/my db", "prod/my%20db", "prod/café entry"] {
        let listed = store
            .list_items(RemoteKind::Secret, prefix, 500)
            .await
            .unwrap_or_else(|_| panic!("list prefix {prefix}"));
        let paths: Vec<&str> = listed.iter().map(|item| item.path.as_str()).collect();
        assert!(
            !paths.contains(&"production/db"),
            "prefix {prefix} leaked production/db: {paths:?}"
        );
        assert!(!paths.is_empty(), "prefix {prefix} matched nothing");
    }
    let prod_only = store
        .list_items(RemoteKind::Secret, "prod", 500)
        .await
        .expect("list prod prefix");
    assert_eq!(
        prod_only.len(),
        2,
        "prod prefix must yield exactly its subtree"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn kdbx_canonical_selectors_fail_closed_on_ambiguous_aliases() {
    let mut entry = KdbxEntry::new("db");
    entry.id = *Id::now_v7().as_bytes();
    entry.username = "ada".to_owned();
    entry.url = "https://db.example".to_owned();
    entry.password = Some(SecretBytes::from_slice(b"fixture-password"));
    entry.notes = Some(vaelguard_remote::SecretText::new("fixture-notes"));
    entry.custom_fields.push(KdbxCustomField::new(
        "token",
        KdbxFieldValue::Text(vaelguard_remote::SecretText::new("fixture-token")),
    ));
    entry.attachments.push(KdbxAttachment {
        name: "note.txt".to_owned(),
        bytes: SecretBytes::from_slice(b"fixture-attachment"),
    });
    let mut bundle = KdbxBundle::new("canon-fixture");
    bundle.upsert("prod/db", entry).expect("upsert entry");
    let exported = export_bytes(
        &bundle,
        &KdbxCredentialsInput::password_only(b"kdbx-canon-fixture-password"),
    )
    .expect("export fixture bundle");
    let store = KdbxRemoteStore::new(std::sync::Arc::new(CanonStorage {
        bytes: std::sync::Mutex::new(Zeroizing::new(exported)),
    }));
    let scope_id = Id::now_v7();
    let key = SecretKey::parse("prod/db").expect("key");

    // Canonical mapping is deterministic and fail-closed.
    assert_eq!(
        store.canonicalize_selector(None).expect("none"),
        CanonicalSelector::Value
    );
    for (raw, expected) in [
        ("value", CanonicalSelector::Value),
        ("username", CanonicalSelector::Username),
        ("url", CanonicalSelector::Url),
        ("notes", CanonicalSelector::Notes),
    ] {
        let selector = VgSelector::parse(raw).expect("selector");
        assert_eq!(
            store.canonicalize_selector(Some(&selector)).expect(raw),
            expected,
            "{raw}"
        );
    }
    for alias in [
        "password",
        "private_key",
        "key",
        "number",
        "account",
        "csv",
        "pass",
        "user",
    ] {
        let selector = VgSelector::parse(alias).expect("selector");
        assert_eq!(
            store.canonicalize_selector(Some(&selector)),
            Err(RemoteError::Unsupported),
            "{alias}"
        );
        assert_eq!(
            store
                .reveal_selector(RemoteKind::Secret, scope_id, &key, Some(&selector))
                .await,
            Err(RemoteError::Unsupported),
            "{alias} must fail closed before decryption"
        );
    }

    // Canonical targets resolve strictly, with no alias fallback.
    for (raw, expected) in [
        ("value", &b"fixture-password"[..]),
        ("username", b"ada".as_slice()),
        ("url", b"https://db.example".as_slice()),
        ("notes", b"fixture-notes".as_slice()),
        ("token", b"fixture-token".as_slice()),
        ("attachment:note.txt", b"fixture-attachment".as_slice()),
    ] {
        let selector = VgSelector::parse(raw).expect("selector");
        assert_eq!(
            store
                .reveal_selector(RemoteKind::Secret, scope_id, &key, Some(&selector))
                .await
                .expect(raw)
                .as_slice(),
            expected,
            "{raw}"
        );
    }
    assert_eq!(
        store
            .reveal_selector(RemoteKind::Secret, scope_id, &key, None)
            .await
            .expect("none")
            .as_slice(),
        b"fixture-password"
    );
}
