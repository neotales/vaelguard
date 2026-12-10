//! Bounds and redaction checks; no network or real cloud credentials.
use vaelguard_remote::object_store::{MemoryObjectStore, ObjectStore, validate_url};
use vaelguard_remote::{
    MAX_OBJECT_BYTES, MAX_VALUE_BYTES, MemoryRemoteStore, RemoteError, RemoteKind, RemoteStore,
    validate_path,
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
