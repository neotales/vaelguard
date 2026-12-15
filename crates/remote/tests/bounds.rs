//! Bounds and redaction checks; no network or real cloud credentials.
use vaelguard_remote::object_store::{MemoryObjectStore, ObjectStore, validate_url};
use vaelguard_remote::{
    Id, MAX_OBJECT_BYTES, MAX_VALUE_BYTES, MemoryRemoteStore, MountSlug, ROOT_UUID, RemoteError,
    RemoteKind, RemoteSelectorCapabilities, RemoteStore, SecretKey, StoreError, VgSelector, VgUri,
    validate_mark2_key, validate_path,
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
