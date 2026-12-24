//! Restart from the durable state left after every individual write, move
//! and delete, including the last mutation before a successful return.
#![cfg(feature = "file-storage")]

use async_trait::async_trait;
use certmagic::storage::{self, KeyInfo, LockGuard, Locker};
use certmagic::{
    Account, AcmeIssuer, Cache, CertStore, CertificateResource, Config, ConfigOptions, FileStorage,
    KeyValueCertStore, Result, Storage, StorageKeys, make_certificate,
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

const NAME: &str = "migration.example.test";
const EMAIL: &str = "operator@example.test";
const ARCHIVE: &str = "compromised/old.key";

// Pause *after* a durable mutation. Dropping the future here, unlike returning
// a storage error, prevents compensated writes from rolling back the prefix.
#[derive(Debug)]
struct Interrupt {
    disk: Arc<FileStorage>,
    remaining: AtomicUsize,
    reached: Notify,
}

impl Interrupt {
    fn at(dir: &tempfile::TempDir, step: usize) -> Arc<Self> {
        Arc::new(Self {
            disk: FileStorage::new(dir.path()),
            remaining: AtomicUsize::new(step),
            reached: Notify::new(),
        })
    }

    async fn checkpoint(&self) -> Result<()> {
        if self.remaining.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.reached.notify_one();
            std::future::pending().await
        } else {
            Ok(())
        }
    }

    async fn interrupted<T>(&self, operation: impl Future<Output = Result<T>>) -> bool {
        tokio::select! {
            result = operation => {
                result.unwrap();
                false
            }
            () = self.reached.notified() => true,
        }
    }
}

#[async_trait]
impl Locker for Interrupt {
    async fn lock(&self, ct: &CancellationToken, name: &str) -> Result<LockGuard> {
        self.disk.lock(ct, name).await
    }
    async fn unlock(&self, name: &str) -> Result<()> {
        self.disk.unlock(name).await
    }
}

#[async_trait]
impl Storage for Interrupt {
    async fn store(&self, key: &str, bytes: &[u8]) -> Result<()> {
        self.disk.store(key, bytes).await?;
        self.checkpoint().await
    }
    async fn delete(&self, key: &str) -> Result<()> {
        self.disk.delete(key).await?;
        self.checkpoint().await
    }
    async fn move_key(&self, from: &str, to: &str) -> Result<()> {
        self.disk.move_key(from, to).await?;
        self.checkpoint().await
    }
    async fn load(&self, key: &str) -> Result<Vec<u8>> {
        self.disk.load(key).await
    }
    async fn exists(&self, key: &str) -> Result<bool> {
        self.disk.exists(key).await
    }
    async fn list(&self, prefix: &str, recursive: bool) -> Result<Vec<String>> {
        self.disk.list(prefix, recursive).await
    }
    async fn stat(&self, key: &str) -> Result<KeyInfo> {
        self.disk.stat(key).await
    }
}

fn manager(storage: Arc<dyn Storage>) -> Arc<Config> {
    Config::new(
        Cache::new_without_maintenance(Default::default()).unwrap(),
        ConfigOptions {
            storage: Some(storage),
            issuers: vec![Arc::new(AcmeIssuer::default().with_email(EMAIL))],
            ..Default::default()
        },
    )
    .unwrap()
}

fn resource() -> CertificateResource {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec![NAME.into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    CertificateResource {
        sans: vec![NAME.into()],
        certificate_pem: cert.pem().into_bytes(),
        private_key_pem: key.serialize_pem().into_bytes(),
        issuer_data: Some(serde_json::json!({"serial": 12})),
    }
}

async fn seed_legacy(
    storage: &dyn Storage,
    issuer: &str,
    resource: &CertificateResource,
) -> Result<()> {
    let keys = StorageKeys::new(issuer, NAME);
    storage.store(&keys.cert, &resource.certificate_pem).await?;
    storage.store(&keys.key, &resource.private_key_pem).await?;
    storage
        .store(&keys.meta, &serde_json::to_vec(resource).unwrap())
        .await?;
    Ok(())
}

fn assert_matches(resource: &CertificateResource, expected: &CertificateResource) {
    make_certificate(&resource.certificate_pem, &resource.private_key_pem).unwrap();
    assert_eq!(resource.certificate_pem, expected.certificate_pem);
    assert!(resource.private_key_pem == expected.private_key_pem);
    assert_eq!(resource.issuer_data, expected.issuer_data);
    assert_eq!(resource.sans, expected.sans);
}

#[tokio::test]
async fn every_legacy_account_and_certificate_migration_step_is_restartable() -> Result<()> {
    let issuer = AcmeIssuer::default();
    let old = issuer.legacy_issuer_key();
    let new = issuer.issuer_key();
    let legacy_key = storage::account_private_key(&old, EMAIL);
    let registration = storage::account_registration(&old, EMAIL);
    let account = Account::new_es256(&[]).unwrap();
    let pem = certmagic::pem::encode("PRIVATE KEY", account.key.pkcs8_der());
    let cert = resource();
    let parsed = make_certificate(&cert.certificate_pem, &cert.private_key_pem).unwrap();
    let ari_key = |issuer: &str| {
        format!(
            "ari/{}/{}.json",
            certmagic::crypto::sha256_hex(issuer.as_bytes()),
            parsed.leaf_hash()
        )
    };
    let ari = serde_json::to_vec(&serde_json::json!({
        "version": 1, "issuer": old, "leaf": parsed.leaf_hash(),
        "expires": rcgen::CertificateParams::default().not_after.unix_timestamp_nanos().to_string(),
        "refresh_after": "1000", "window": {"start":"10", "end":"20", "selected":"15"}
    }))
    .unwrap();
    let ct = CancellationToken::new();
    let domains = [NAME.into()];

    for step in 1..=32 {
        let dir = tempfile::tempdir().unwrap();
        let storage = Interrupt::at(&dir, step);
        storage.disk.store(&legacy_key, &pem).await?;
        storage
            .disk
            .store(
                &registration,
                br#"{"contacts":[],"status":"valid","tos":true}"#,
            )
            .await?;
        storage.disk.store(&ari_key(&old), &ari).await?;
        seed_legacy(storage.disk.as_ref(), &old, &cert).await?;
        let config = manager(storage.clone());
        if !storage
            .interrupted(config.migrate_legacy_acme(&ct, &domains))
            .await
        {
            assert!(step > 12);
            return Ok(());
        }
        drop(config);
        drop(storage);

        let disk = FileStorage::new(dir.path());
        let config = manager(disk.clone());
        let store = config.cert_store();
        // A source may be retired only after the destination is complete.
        if store.load(&old, NAME).await?.is_none() {
            assert_matches(&store.load(&new, NAME).await?.unwrap(), &cert);
        }
        config
            .migrate_legacy_acme(&ct, &domains)
            .await
            .unwrap_or_else(|e| panic!("step {step}: {e}"));
        assert_matches(&store.load(&new, NAME).await?.unwrap(), &cert);
        assert!(!store.has(&old, NAME).await?);
        for path in [
            &legacy_key,
            &registration,
            &StorageKeys::new(&old, NAME).key,
        ] {
            assert!(!disk.exists(path).await?);
        }
        let accounts = disk.list("acme/account-snapshots", true).await?;
        assert_eq!(accounts.len(), 1);
        let snapshot: serde_json::Value =
            serde_json::from_slice(&disk.load(&accounts[0]).await?).unwrap();
        assert!(snapshot["key"].as_str().unwrap().as_bytes() == pem);
        assert_eq!(snapshot["email"], EMAIL);
        assert_eq!(snapshot["status"], "valid");
        assert_eq!(snapshot["tos"], true);
        assert!(!disk.exists(&ari_key(&old)).await?);
        let schedule: serde_json::Value =
            serde_json::from_slice(&disk.load(&ari_key(&new)).await?).unwrap();
        assert_eq!(schedule["issuer"], new);
        assert_eq!(schedule["window"]["selected"], "15");
        assert_eq!(config.load_cert_resource_any_issuer(NAME).await?.0, new);
    }
    panic!("migration exceeded the checkpoint limit");
}

#[tokio::test]
async fn completed_receipts_verify_without_replaying_retirement() -> Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let disk = FileStorage::new(dir.path());
    let config = manager(disk.clone());
    let new = AcmeIssuer::default().issuer_key();
    let cert = resource();
    let ct = CancellationToken::new();
    let domains = [NAME.into()];
    config.cert_store().save("old", NAME, &cert).await?;
    config
        .migrate_issuer_storage(&ct, "old", &new, &domains)
        .await?;
    let stop = Interrupt::at(&dir, 1);
    assert!(
        !stop
            .interrupted(manager(stop.clone()).migrate_issuer_storage(&ct, "old", &new, &domains))
            .await
    );
    config.cert_store().save("old", NAME, &cert).await?;
    assert!(
        config
            .migrate_issuer_storage(&ct, "old", &new, &domains)
            .await
            .is_err()
    );
    assert_matches(
        &config.cert_store().load("old", NAME).await?.unwrap(),
        &cert,
    );
    Ok(())
}

#[tokio::test]
async fn mismatched_legacy_pair_is_never_published_or_retired() -> Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let disk = FileStorage::new(dir.path());
    let mut invalid = resource();
    invalid.private_key_pem = resource().private_key_pem;
    seed_legacy(disk.as_ref(), "old", &invalid).await?;
    let config = manager(disk.clone());
    let new = AcmeIssuer::default().issuer_key();
    let result = config
        .migrate_issuer_storage(&CancellationToken::new(), "old", &new, &[NAME.into()])
        .await;
    assert!(matches!(result, Err(certmagic::Error::Certificate(_))));
    assert!(!config.cert_store().has(&new, NAME).await?);
    let keys = StorageKeys::new("old", NAME);
    assert!(disk.load(&keys.key).await? == invalid.private_key_pem);
    assert_eq!(disk.load(&keys.cert).await?, invalid.certificate_pem);
    Ok(())
}

#[tokio::test]
async fn conflicting_destination_preserves_source_even_with_a_pending_receipt() -> Result<()> {
    let new = AcmeIssuer::default().issuer_key();
    let original = resource();
    let other = resource();
    for pending in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let disk = FileStorage::new(dir.path());
        let config = manager(disk.clone());
        let store = config.cert_store();
        store.save("old", NAME, &original).await?;
        let ct = CancellationToken::new();
        let domains = [NAME.into()];
        if pending {
            // Five destination fields precede the pending receipt.
            store.save(&new, NAME, &original).await?;
            let stop = Interrupt::at(&dir, 6);
            assert!(
                stop.interrupted(
                    manager(stop.clone()).migrate_issuer_storage(&ct, "old", &new, &domains)
                )
                .await
            );
            assert_eq!(disk.list("migration-receipts", true).await?.len(), 1);
        }
        store.save(&new, NAME, &other).await?;
        assert!(
            config
                .migrate_issuer_storage(&ct, "old", &new, &domains)
                .await
                .is_err()
        );
        assert_matches(&store.load("old", NAME).await?.unwrap(), &original);
        assert_matches(&store.load(&new, NAME).await?.unwrap(), &other);
    }
    Ok(())
}

#[tokio::test]
async fn interrupted_legacy_upgrade_never_exposes_a_mixed_pair() -> Result<()> {
    let old = resource();
    let new = resource();
    for step in 1..=12 {
        let dir = tempfile::tempdir().unwrap();
        let storage = Interrupt::at(&dir, step);
        seed_legacy(storage.disk.as_ref(), "issuer", &old).await?;
        let first = KeyValueCertStore::new(storage.clone());
        if !storage.interrupted(first.save("issuer", NAME, &new)).await {
            assert!(step > 5);
            return Ok(());
        }
        let store = KeyValueCertStore::new(FileStorage::new(dir.path()));
        if let Ok(Some(visible)) = store.load("issuer", NAME).await {
            assert_matches(
                &visible,
                if visible.certificate_pem == old.certificate_pem {
                    &old
                } else {
                    &new
                },
            );
        } else {
            let public = store.load_for_recovery("issuer", NAME).await?.unwrap();
            assert!(public.private_key_pem.is_empty());
            assert_eq!(public.certificate_pem, old.certificate_pem);
        }
        store.save("issuer", NAME, &new).await?;
        assert_matches(&store.load("issuer", NAME).await?.unwrap(), &new);
    }
    panic!("snapshot publication exceeded the checkpoint limit");
}

#[tokio::test]
async fn interrupted_key_retirement_resumes_without_reviving_the_old_key() -> Result<()> {
    let original = resource();
    for step in 1..=8 {
        let dir = tempfile::tempdir().unwrap();
        let storage = Interrupt::at(&dir, step);
        seed_legacy(storage.disk.as_ref(), "issuer", &original).await?;
        let first = KeyValueCertStore::new(storage.clone());
        if !storage
            .interrupted(first.move_private_key("issuer", NAME, ARCHIVE))
            .await
        {
            assert!(step > 2);
            return Ok(());
        }
        let disk = FileStorage::new(dir.path());
        let store = KeyValueCertStore::new(disk.clone());
        if disk.exists(ARCHIVE).await? {
            assert!(store.load("issuer", NAME).await.is_err());
            disk.store("other.key", b"unrelated").await?;
            assert!(
                store
                    .move_private_key("issuer", NAME, "other.key")
                    .await
                    .is_err()
            );
            assert_eq!(disk.load("other.key").await?, b"unrelated");
        }
        store
            .move_private_key("issuer", NAME, ARCHIVE)
            .await
            .unwrap_or_else(|e| panic!("step {step}: {e}"));
        assert!(disk.load(ARCHIVE).await? == original.private_key_pem);
        assert!(!disk.exists(&StorageKeys::new("issuer", NAME).key).await?);
        assert!(store.load("issuer", NAME).await.is_err());
        let public = store.load_for_recovery("issuer", NAME).await?.unwrap();
        assert!(public.private_key_pem.is_empty());
        assert_eq!(public.certificate_pem, original.certificate_pem);
    }
    panic!("key retirement exceeded the checkpoint limit");
}

#[cfg(feature = "remote-cert-store")]
#[tokio::test]
async fn interrupted_remote_retirement_keeps_public_identity_until_the_last_delete() -> Result<()> {
    use certmagic::{ImmutableBlobStore, RemoteCertStore};

    #[derive(Clone, Debug)]
    struct Blobs(Arc<FileStorage>);
    #[async_trait]
    impl ImmutableBlobStore for Blobs {
        fn kind(&self) -> &'static str {
            "fixture"
        }
        fn max_blob_size(&self) -> usize {
            65536
        }
        async fn create(&self, key: &str, bytes: &[u8]) -> Result<bool> {
            if self.0.exists(key).await? {
                return Ok(false);
            }
            self.0.store(key, bytes).await?;
            Ok(true)
        }
        async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
            self.0.load(key).await.map(Some)
        }
    }
    let original = resource();
    for step in 1..=3 {
        let dir = tempfile::tempdir().unwrap();
        let storage = Interrupt::at(&dir, step);
        let blobs = Blobs(storage.disk.clone());
        let manager =
            |disk: Arc<dyn Storage>| RemoteCertStore::new(blobs.clone(), disk, "test").unwrap();
        manager(storage.disk.clone())
            .save("old", NAME, &original)
            .await?;
        let guard = storage.lock(&CancellationToken::new(), "retire").await?;
        assert!(
            storage
                .interrupted(manager(storage.clone()).remove_with_lock("old", NAME, &guard))
                .await
        );
        drop(guard);
        let store = manager(FileStorage::new(dir.path()));
        if step < 3 {
            assert!(store.load("old", NAME).await.is_err());
            let public = store.load_for_recovery("old", NAME).await?.unwrap();
            assert!(public.private_key_pem.is_empty());
            assert_eq!(public.certificate_pem, original.certificate_pem);
        }
        let guard = storage.lock(&CancellationToken::new(), "retire").await?;
        store.remove_with_lock("old", NAME, &guard).await?;
        assert!(store.load("old", NAME).await?.is_none());
    }
    Ok(())
}
