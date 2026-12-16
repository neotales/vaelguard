//! Provider metadata must never issue a value read.
use neotales_vaults::{Capability, Client, Driver, GetOptions, Metadata, Response, SecretValue};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use vaelguard_remote::{
    CanonicalSelector, Id, NeotalesVaultsRemote, RemoteError, RemoteKind, RemoteStore, SecretKey,
    VgSelector,
};

struct MetadataDriver(Arc<AtomicUsize>);
impl Driver for MetadataDriver {
    fn supports(&self, capability: Capability) -> bool {
        matches!(capability, Capability::GetSecret | Capability::ListSecrets)
    }
    fn list_secrets(&self, vault: &str) -> neotales_vaults::Result<Vec<String>> {
        assert_eq!(vault, "mount");
        Ok(vec!["entry".into()])
    }
    fn get_secret(
        &self,
        _vault: &str,
        path: &str,
        _options: &GetOptions,
    ) -> neotales_vaults::Result<Response<SecretValue>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        if path == "broken" {
            return Err(neotales_vaults::Error::new(
                neotales_vaults::ErrorKind::Provider,
                "diagnostic-not-for-the-client",
            ));
        }
        Ok(Response {
            value: SecretValue::new(b"public-test-fixture".to_vec()),
            metadata: Metadata::default(),
        })
    }
}
#[tokio::test]
async fn metadata_uses_list_only_and_provider_diagnostics_are_collapsed() {
    let reads = Arc::new(AtomicUsize::new(0));
    let remote =
        NeotalesVaultsRemote::new("mount".into(), Client::new(MetadataDriver(reads.clone())));
    assert_eq!(
        remote
            .get_meta(RemoteKind::Secret, "entry")
            .await
            .unwrap()
            .path,
        "entry"
    );
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    assert_eq!(
        remote
            .reveal(RemoteKind::Secret, "entry")
            .await
            .unwrap()
            .as_str(),
        "public-test-fixture"
    );
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(
        remote.reveal(RemoteKind::Secret, "broken").await,
        Err(RemoteError::Unavailable)
    );
}

struct PrefixDriver;

impl Driver for PrefixDriver {
    fn supports(&self, capability: Capability) -> bool {
        matches!(capability, Capability::ListSecrets)
    }
    fn list_secrets(&self, _vault: &str) -> neotales_vaults::Result<Vec<String>> {
        Ok(vec![
            "prod".into(),
            "prod/db".into(),
            "production/db".into(),
        ])
    }
    fn get_secret(
        &self,
        _vault: &str,
        _path: &str,
        _options: &GetOptions,
    ) -> neotales_vaults::Result<Response<SecretValue>> {
        Ok(Response {
            value: SecretValue::new(b"public-test-fixture".to_vec()),
            metadata: Metadata::default(),
        })
    }
}

#[tokio::test]
async fn external_listing_prefix_is_delimited() {
    let remote = NeotalesVaultsRemote::new("mount".into(), Client::new(PrefixDriver));
    let listed = remote
        .list_items(RemoteKind::Secret, "prod", 500)
        .await
        .expect("list prod prefix");
    let paths: Vec<&str> = listed.iter().map(|item| item.path.as_str()).collect();
    assert_eq!(paths, vec!["prod", "prod/db"]);
}

#[tokio::test]
async fn external_adapter_fails_closed_on_unsupported_selectors() {
    let reads = Arc::new(AtomicUsize::new(0));
    let remote =
        NeotalesVaultsRemote::new("mount".into(), Client::new(MetadataDriver(reads.clone())));
    assert_eq!(remote.mount_slug().expect("slug").as_str(), "mount");
    let scope_id = Id::now_v7();
    let key = SecretKey::parse("entry").expect("key");
    // Field/attachment selectors are unsupported for flat external
    // adapters and must not reach the provider at all.
    for field in ["username", "url", "notes", "token", "attachment:note.txt"] {
        let selector = VgSelector::parse(field).expect("selector");
        assert_eq!(
            remote.canonicalize_selector(Some(&selector)),
            Err(RemoteError::Unsupported),
            "{field}"
        );
        assert!(!remote.supports_selector(&selector), "{field}");
        assert_eq!(
            remote
                .reveal_selector(RemoteKind::Secret, scope_id, &key, Some(&selector))
                .await,
            Err(RemoteError::Unsupported),
            "{field}"
        );
    }
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    // The primary value and its #password alias still resolve.
    assert_eq!(
        remote.canonicalize_selector(None).expect("none"),
        CanonicalSelector::Value
    );
    let password = VgSelector::parse("password").expect("selector");
    assert_eq!(
        remote
            .canonicalize_selector(Some(&password))
            .expect("password"),
        CanonicalSelector::Value
    );
    assert!(remote.supports_selector(&password));
    assert_eq!(
        remote
            .reveal_selector(RemoteKind::Secret, scope_id, &key, Some(&password))
            .await
            .expect("password alias")
            .as_slice(),
        b"public-test-fixture"
    );
    assert_eq!(reads.load(Ordering::SeqCst), 1);
}
