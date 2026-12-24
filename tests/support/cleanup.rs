//! Exercise a real backend while returning one deliberately stale read to the cleaner.
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use async_trait::async_trait;
use certmagic::{
    CertificateResource, CleanStorageOptions, KeyInfo, KeyValue, LockGuard, Locker, Result,
    Storage, StorageKeys,
    storage::{LAST_CLEAN_KEY, clean_storage},
    store_certificate,
};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

#[derive(Debug)]
struct PausedRead {
    backend: Arc<dyn Storage>,
    target: String,
    seen: AtomicBool,
    loaded: Notify,
    resume: Notify,
}

#[async_trait]
impl Locker for PausedRead {
    async fn lock(&self, ct: &CancellationToken, key: &str) -> Result<LockGuard> {
        self.backend.lock(ct, key).await
    }
    async fn unlock(&self, key: &str) -> Result<()> {
        self.backend.unlock(key).await
    }
}

#[async_trait]
impl Storage for PausedRead {
    async fn load(&self, key: &str) -> Result<Vec<u8>> {
        let bytes = self.backend.load(key).await?;
        if key.ends_with(&self.target) && !self.seen.swap(true, Ordering::SeqCst) {
            self.loaded.notify_one();
            self.resume.notified().await;
        }
        Ok(bytes)
    }
    async fn store(&self, key: &str, bytes: &[u8]) -> Result<()> {
        self.backend.store(key, bytes).await
    }
    async fn delete(&self, key: &str) -> Result<()> {
        self.backend.delete(key).await
    }
    async fn delete_with_lock(&self, key: &str, guard: &LockGuard) -> Result<()> {
        self.backend.delete_with_lock(key, guard).await
    }
    async fn delete_if_unchanged(
        &self,
        values: &[KeyValue<'_>],
        guard: &LockGuard,
    ) -> Result<bool> {
        if self.target == "fail-delete" {
            return Err(
                certmagic::error::StorageError::Other("injected cleanup failure".into()).into(),
            );
        }
        self.backend.delete_if_unchanged(values, guard).await
    }
    fn validate_write_guard(&self, guard: &LockGuard) -> Result<()> {
        self.backend.validate_write_guard(guard)
    }
    async fn store_tx_with_lock(&self, values: &[KeyValue<'_>], guard: &LockGuard) -> Result<()> {
        self.backend.store_tx_with_lock(values, guard).await
    }
    async fn exists(&self, key: &str) -> Result<bool> {
        self.backend.exists(key).await
    }
    async fn list(&self, prefix: &str, recursive: bool) -> Result<Vec<String>> {
        self.backend.list(prefix, recursive).await
    }
    async fn stat(&self, key: &str) -> Result<KeyInfo> {
        self.backend.stat(key).await
    }
}

fn credential(domain: &str, expired: bool) -> CertificateResource {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec![domain.to_owned()]).unwrap();
    if expired {
        params.not_after = time::OffsetDateTime::now_utc() - time::Duration::days(1);
    }
    CertificateResource {
        sans: vec![domain.to_owned()],
        certificate_pem: params.self_signed(&key).unwrap().pem().into_bytes(),
        private_key_pem: key.serialize_pem().into_bytes(),
        issuer_data: None,
    }
}

// The cleaner only inspects the nextUpdate field. This fixture is never
// served or submitted as proof of certificate status.
fn staple(next: time::OffsetDateTime) -> Vec<u8> {
    use certmagic::ocsp::asn1::{
        context_explicit, enumerated, generalized_time, null, octet_string, oid_from_dotted, seq,
    };
    let this_update = generalized_time(next - time::Duration::days(2));
    let single = seq(&[
        &seq(&[]),
        &null(),
        &this_update,
        &context_explicit(0, &generalized_time(next)),
    ]);
    let basic = seq(&[&seq(&[&null(), &this_update, &seq(&[&single])])]);
    let response = seq(&[
        &oid_from_dotted("1.3.6.1.5.5.7.48.1.1"),
        &octet_string(&basic),
    ]);
    seq(&[&enumerated(0), &context_explicit(0, &response)])
}

pub async fn run(backend: Arc<dyn Storage>) {
    let now = time::OffsetDateTime::now_utc();
    let stale = staple(now - time::Duration::days(1));
    let replacement = staple(now + time::Duration::days(1));
    assert!(certmagic::ocsp::next_update_from_response(&stale).unwrap() < now);
    assert!(certmagic::ocsp::next_update_from_response(&replacement).unwrap() > now);
    for target in ["snapshot.json", ".crt", "ocsp/staple"] {
        let is_ocsp = target.starts_with("ocsp/");
        let domain = if target == ".crt" {
            "legacy.test"
        } else {
            "snapshot.test"
        };
        let keys = StorageKeys::new("test", domain);
        let old = credential(domain, true);
        if is_ocsp {
            backend.store(target, &stale).await.unwrap();
        } else if target == ".crt" {
            backend
                .store(&keys.cert, &old.certificate_pem)
                .await
                .unwrap();
            backend
                .store(&keys.key, &old.private_key_pem)
                .await
                .unwrap();
            backend
                .store(&keys.meta, &serde_json::to_vec(&old).unwrap())
                .await
                .unwrap();
        } else {
            store_certificate(backend.as_ref(), "test", &old)
                .await
                .unwrap();
        }
        let pause = Arc::new(PausedRead {
            backend: backend.clone(),
            target: if target == ".crt" {
                keys.cert.clone()
            } else {
                target.into()
            },
            seen: AtomicBool::new(false),
            loaded: Notify::new(),
            resume: Notify::new(),
        });
        let storage: Arc<dyn Storage> = pause.clone();
        let ct = CancellationToken::new();
        let opts = CleanStorageOptions {
            expired_certs: !is_ocsp,
            ocsp_staples: is_ocsp,
            ..Default::default()
        };
        let mut cleanup = std::pin::pin!(clean_storage(&ct, &storage, &opts));
        tokio::select! {
            () = pause.loaded.notified() => {}
            result = &mut cleanup => panic!("did not inspect {target}: {result:?}"),
        }
        let fresh = credential(domain, false);
        if is_ocsp {
            backend.store(target, &replacement).await.unwrap();
        } else {
            store_certificate(backend.as_ref(), "test", &fresh)
                .await
                .unwrap();
        }
        pause.resume.notify_one();
        cleanup.await.unwrap();
        if is_ocsp {
            assert_eq!(backend.load(target).await.unwrap(), replacement);
        } else {
            let current = certmagic::load_certificate(backend.as_ref(), "test", domain)
                .await
                .unwrap();
            assert_eq!(current.certificate_pem, fresh.certificate_pem);
            assert!(current.private_key_pem == fresh.private_key_pem);
            assert_eq!(
                backend.load(&keys.cert).await.unwrap(),
                fresh.certificate_pem
            );
            assert!(backend.load(&keys.key).await.unwrap() == fresh.private_key_pem);
        }
        assert!(backend.exists(LAST_CLEAN_KEY).await.unwrap());
    }

    // A failed deletion must not throttle the next cleanup, even within
    // the same wall-clock second as the previous successful sweep.
    let failed: Arc<dyn Storage> = Arc::new(PausedRead {
        backend: backend.clone(),
        target: "fail-delete".into(),
        seen: AtomicBool::new(true),
        loaded: Notify::new(),
        resume: Notify::new(),
    });
    let opts = CleanStorageOptions {
        ocsp_staples: true,
        instance_id: Some("failure-test".into()),
        ..Default::default()
    };
    let ct = CancellationToken::new();
    backend.store("ocsp/staple", &stale).await.unwrap();
    let previous = backend.load(LAST_CLEAN_KEY).await.unwrap();
    assert!(clean_storage(&ct, &failed, &opts).await.is_err());
    assert_eq!(backend.load(LAST_CLEAN_KEY).await.unwrap(), previous);
    assert_eq!(backend.load("ocsp/staple").await.unwrap(), stale);
    clean_storage(&ct, &backend, &opts).await.unwrap();
    assert!(!backend.exists("ocsp/staple").await.unwrap());

    let expired = credential("expired.test", true);
    let keys = StorageKeys::new("test", "expired.test");
    let sibling = "certificates/test/expired.test/keep";
    backend.store(sibling, b"unrelated").await.unwrap();
    backend
        .store(&keys.cert, &expired.certificate_pem)
        .await
        .unwrap();
    backend
        .store(&keys.key, &expired.private_key_pem)
        .await
        .unwrap();
    backend
        .store(&keys.meta, &serde_json::to_vec(&expired).unwrap())
        .await
        .unwrap();
    clean_storage(
        &ct,
        &backend,
        &CleanStorageOptions {
            expired_certs: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    for key in [keys.cert, keys.meta, keys.key] {
        assert!(!backend.exists(&key).await.unwrap());
    }
    assert_eq!(backend.load(sibling).await.unwrap(), b"unrelated");
}
