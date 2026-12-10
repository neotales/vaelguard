//! Provider metadata must never issue a value read.
use neotales_vaults::{Capability, Client, Driver, GetOptions, Metadata, Response, SecretValue};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use vaelguard_remote::{NeotalesVaultsRemote, RemoteError, RemoteKind, RemoteStore};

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
