//! Typed event system.
//!
//! Lifecycle events become variants of [`EventKind`] with typed payloads.
//! `cert_obtaining` remains abortable: an `Err` from the callback cancels the
//! obtain; all other events treat callback errors as non-fatal (logged).

use std::sync::Arc;

use futures::future::BoxFuture;
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::cache::Cache;
use crate::error::Result;

/// Non-abortable maintenance outcomes from [`Cache::subscribe_maintenance_events`].
///
/// These fixed reason codes carry no identifiers, issuer metadata, URLs,
/// credentials or error strings. They are separate from [`EventKind`] so
/// existing lifecycle callbacks and exhaustive matches stay compatible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MaintenanceEvent {
    /// Renewal could not start and will be reconsidered on a later sweep.
    RenewalDeferred,
    /// Renewal or its preflight checks failed.
    RenewalFailed,
    /// A previously failing renewal succeeded.
    RenewalRecovered,
    /// The ARI job could not be admitted.
    AriDeferred,
    /// The issuer failed to supply renewal information or timed out.
    AriRefreshFailed,
    /// The shared ARI record could not be persisted.
    AriPersistenceFailed,
    /// An ARI retry or shared window restored the renewal schedule.
    AriRecovered,
    /// The OCSP job could not be admitted.
    OcspDeferred,
    /// Staple refresh failed or timed out.
    OcspRefreshFailed,
    /// A fresh good staple replaced a previously stalled or failing one.
    OcspRecovered,
    /// Local quarantine succeeded but recording the revocation failed.
    RevocationPersistenceFailed,
}

impl MaintenanceEvent {
    /// Stable wire value and low-cardinality tracing field.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::RenewalDeferred => "renewal_deferred",
            Self::RenewalFailed => "renewal_failed",
            Self::RenewalRecovered => "renewal_recovered",
            Self::AriDeferred => "ari_deferred",
            Self::AriRefreshFailed => "ari_refresh_failed",
            Self::AriPersistenceFailed => "ari_persistence_failed",
            Self::AriRecovered => "ari_recovered",
            Self::OcspDeferred => "ocsp_deferred",
            Self::OcspRefreshFailed => "ocsp_refresh_failed",
            Self::OcspRecovered => "ocsp_recovered",
            Self::RevocationPersistenceFailed => "revocation_persistence_failed",
        }
    }
}

impl Serialize for MaintenanceEvent {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.code())
    }
}

impl Cache {
    /// Subscribe to future maintenance outcomes on this cache.
    ///
    /// The first subscription creates a 128-event broadcast buffer. Slow
    /// receivers get [`tokio::sync::broadcast::error::RecvError::Lagged`]
    /// without delaying certificate work. The channel closes when the cache
    /// is dropped. Each event is also traced at debug level on the
    /// `certmagic::maintenance` target with its `code` field.
    pub fn subscribe_maintenance_events(
        &self,
    ) -> tokio::sync::broadcast::Receiver<MaintenanceEvent> {
        self.maintenance_events
            .get_or_init(|| tokio::sync::broadcast::channel(128).0)
            .subscribe()
    }

    pub(crate) fn emit_maintenance(&self, event: MaintenanceEvent) {
        tracing::debug!(target: "certmagic::maintenance", code = event.code(), "certificate maintenance");
        if let Some(tx) = self.maintenance_events.get() {
            let _ = tx.send(event);
        }
    }
}

/// Canonical event-name strings, kept for log/observability parity with the
/// typed [`EventKind`] variants above.
pub mod names {
    /// Emitted when an obtain/renew begins. Returning `Err` aborts it.
    pub const CERT_OBTAINING: &str = "cert_obtaining";
    /// Emitted after a successful obtain/renew (non-abortable).
    pub const CERT_OBTAINED: &str = "cert_obtained";
    /// Emitted after a successful renewal.
    pub const CERT_RENEWED: &str = "cert_renewed";
    /// Emitted after a successful revocation.
    pub const CERT_REVOKED: &str = "cert_revoked";
    /// Emitted when all issuers failed.
    pub const CERT_FAILED: &str = "cert_failed";
    /// Emitted at the top of `GetCertificateWithContext`; a callback error aborts the handshake.
    pub const TLS_GET_CERTIFICATE: &str = "tls_get_certificate";
    /// Emitted when OCSP reveals a revoked certificate.
    pub const CERT_OCSP_REVOKED: &str = "cert_ocsp_revoked";
    /// Emitted when a managed certificate is loaded into the cache.
    pub const CACHED_MANAGED_CERT: &str = "cached_managed_cert";
}

/// Context handed to event callbacks.
#[derive(Debug, Clone)]
pub struct EventContext {
    /// Cancellation scope of the operation that emitted the event.
    pub ct: CancellationToken,
}

/// A typed event with its payload.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum EventKind {
    /// An obtain/renew is starting. Aborting the callback cancels it.
    CertObtaining(CertObtainingData),
    /// An obtain/renew finished successfully (non-abortable).
    CertObtained(CertObtainedData),
    /// A managed certificate was renewed.
    CertRenewed(CertRenewedData),
    /// A managed certificate was revoked.
    CertRevoked(CertRevokedData),
    /// All issuers failed for an obtain/renew attempt.
    CertFailed(CertFailedData),
    /// A TLS handshake requested a certificate (callback error aborts the
    /// handshake).
    TlsGetCertificate(TlsGetCertificateData),
    /// OCSP reported a revoked certificate.
    CertOcspRevoked(CertOcspRevokedData),
    /// A managed certificate was loaded into the cache.
    CachedManagedCert(CachedManagedCertData),
}

impl EventKind {
    /// The canonical event name for this kind.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::CertObtaining(_) => names::CERT_OBTAINING,
            Self::CertObtained(_) => names::CERT_OBTAINED,
            Self::CertRenewed(_) => names::CERT_RENEWED,
            Self::CertRevoked(_) => names::CERT_REVOKED,
            Self::CertFailed(_) => names::CERT_FAILED,
            Self::TlsGetCertificate(_) => names::TLS_GET_CERTIFICATE,
            Self::CertOcspRevoked(_) => names::CERT_OCSP_REVOKED,
            Self::CachedManagedCert(_) => names::CACHED_MANAGED_CERT,
        }
    }

    /// Whether an `Err` from the callback should abort the ongoing operation.
    #[must_use]
    pub fn is_abortable(&self) -> bool {
        matches!(self, Self::CertObtaining(_) | Self::TlsGetCertificate(_))
    }
}

/// Payload for `cert_obtaining`.
#[derive(Debug, Clone, Serialize)]
pub struct CertObtainingData {
    /// The certificate identifier (domain name).
    pub identifier: String,
    /// `true` when this is a renewal rather than a first obtain.
    pub renewal: bool,
    /// `true` when the renewal was forced (e.g. revocation).
    pub forced: bool,
    /// Remaining lifetime of the current certificate, if any.
    pub remaining: Option<std::time::Duration>,
    /// Issuer key that is about to be used, if selected yet.
    pub issuer: Option<String>,
}

/// Payload for `cert_obtained`.
#[derive(Debug, Clone, Serialize)]
pub struct CertObtainedData {
    /// The certificate identifier.
    pub identifier: String,
    /// `true` when this was a renewal.
    pub renewal: bool,
    /// Storage keys written (certificate / key / meta / OCSP), when saved.
    /// Storage path of the certificate (when saved).
    pub storage_path: Option<String>,
    /// Storage path of the private key (when saved).
    pub private_key_path: Option<String>,
    /// Storage path of the metadata JSON (when saved).
    pub metadata_path: Option<String>,
    /// The CSR used (PEM), when known.
    pub csr_pem: Option<String>,
}

/// Payload for `cert_renewed`.
#[derive(Debug, Clone, Serialize)]
pub struct CertRenewedData {
    /// The certificate identifier.
    pub identifier: String,
    /// Whether renewal was forced, for example after OCSP revocation.
    pub forced: bool,
    /// Issuer key that produced the replacement certificate.
    pub issuer: String,
}

/// Payload for `cert_revoked`.
#[derive(Debug, Clone, Serialize)]
pub struct CertRevokedData {
    /// The certificate identifier.
    pub identifier: String,
    /// Issuer key that accepted the revocation request.
    pub issuer: String,
    /// RFC 5280 revocation reason code.
    pub reason: u8,
}

/// Payload for `cert_failed`.
#[derive(Debug, Clone, Serialize)]
pub struct CertFailedData {
    /// The certificate identifier.
    pub identifier: String,
    /// The issuer keys that were tried.
    pub issuers: Vec<String>,
    /// Human-readable error.
    pub error: String,
}

/// Payload for `tls_get_certificate` (serialized ClientHello snapshot).
#[derive(Debug, Clone, Serialize)]
pub struct TlsGetCertificateData {
    /// The SNI server name, if present.
    pub server_name: Option<String>,
    /// Remote peer address, if known.
    pub remote_addr: Option<String>,
    /// ALPN protocols offered.
    pub alpn: Vec<String>,
}

/// Payload for `cert_ocsp_revoked`.
#[derive(Debug, Clone, Serialize)]
pub struct CertOcspRevokedData {
    /// Subject names of the revoked certificate.
    pub subjects: Vec<String>,
    /// The certificate chain hash.
    pub certificate_hash: String,
    /// Revocation reason code from the OCSP response, if given.
    pub reason: Option<i64>,
    /// When the certificate was revoked, if known.
    pub revoked_at: Option<time::OffsetDateTime>,
}

/// Payload for `cached_managed_cert`.
#[derive(Debug, Clone, Serialize)]
pub struct CachedManagedCertData {
    /// Subject names loaded.
    pub subjects: Vec<String>,
    /// The storage issuer key the certificate was loaded under.
    pub issuer_key: String,
}

/// Async event callback.
pub type OnEventFn = Arc<
    dyn Fn(EventContext, EventKind) -> BoxFuture<'static, crate::error::Result<()>> + Send + Sync,
>;

/// Subscription filter — return `false` to skip
/// invoking the callback for an event entirely.
pub type ShouldEmitFn = Arc<dyn Fn(&EventKind) -> bool + Send + Sync>;

/// Emit an event to `on_event` if configured and not filtered by `should_emit`.
///
/// Abortable events propagate the callback error; others log-and-swallow,
/// (`cert_obtained` errors cannot abort).
pub(crate) async fn emit(
    on_event: Option<&OnEventFn>,
    should_emit: Option<&ShouldEmitFn>,
    ct: &CancellationToken,
    event: EventKind,
) -> Result<()> {
    let Some(on_event) = on_event else {
        return Ok(());
    };
    if let Some(filter) = should_emit
        && !filter(&event)
    {
        return Ok(());
    }
    let abortable = event.is_abortable();
    match on_event(EventContext { ct: ct.clone() }, event).await {
        Ok(()) => Ok(()),
        Err(err) if abortable => Err(err),
        Err(_) => {
            tracing::warn!("event callback error (non-abortable event)");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maintenance_events_are_lazy_bounded_and_cache_local() {
        use tokio::sync::broadcast::error::TryRecvError;

        let cache = Cache::new_without_maintenance(Default::default()).unwrap();
        let other = Cache::new_without_maintenance(Default::default()).unwrap();
        cache.emit_maintenance(MaintenanceEvent::RenewalFailed);
        assert!(cache.maintenance_events.get().is_none());
        let mut slow = cache.subscribe_maintenance_events();
        let mut fast = cache.subscribe_maintenance_events();
        let mut isolated = other.subscribe_maintenance_events();
        for _ in 0..129 {
            cache.emit_maintenance(MaintenanceEvent::RenewalDeferred);
            assert_eq!(fast.try_recv(), Ok(MaintenanceEvent::RenewalDeferred));
        }
        assert_eq!(slow.try_recv(), Err(TryRecvError::Lagged(1)));
        assert_eq!(isolated.try_recv(), Err(TryRecvError::Empty));
        drop(cache);
        assert_eq!(fast.try_recv(), Err(TryRecvError::Closed));
    }

    #[cfg(feature = "file-storage")]
    #[tokio::test]
    async fn maintenance_events_and_tracing_redact_provider_failures_and_report_recovery() {
        use crate::certificate::{Certificate, RenewalInfo};
        use crate::issuer::{Csr, IssuedCertificate, Issuer};
        use crate::{Config, ConfigOptions, Error, FileStorage};
        use std::sync::{
            Mutex,
            atomic::{AtomicBool, Ordering},
        };
        use tracing::{
            Event, Metadata, Subscriber,
            span::{Attributes, Id, Record},
        };

        const SECRET: &str = "https://provider.invalid/?api_key=dummy-token -----BEGIN PRIVATE KEY----- challenge body: test-only";

        #[derive(Debug, Default)]
        struct Provider(AtomicBool);

        #[async_trait::async_trait]
        impl Issuer for Provider {
            fn issuer_key(&self) -> String {
                SECRET.into()
            }
            fn as_any(&self) -> &dyn std::any::Any {
                self
            }
            async fn issue(
                &self,
                _: &CancellationToken,
                _: &Csr,
                _: u32,
            ) -> Result<IssuedCertificate> {
                Err(Error::Internal(SECRET.into()))
            }
            async fn get_renewal_info(
                &self,
                _: &CancellationToken,
                _: &Certificate,
            ) -> Result<RenewalInfo> {
                if !self.0.fetch_xor(true, Ordering::SeqCst) {
                    return Err(Error::Internal(SECRET.into()));
                }
                let start = time::OffsetDateTime::now_utc() + time::Duration::days(1);
                Ok(RenewalInfo::from_suggested_window(
                    start,
                    start + time::Duration::days(1),
                ))
            }
        }

        struct Logs(Arc<Mutex<String>>);
        impl Subscriber for Logs {
            fn enabled(&self, metadata: &Metadata<'_>) -> bool {
                metadata.target().starts_with("certmagic")
            }
            fn new_span(&self, _: &Attributes<'_>) -> Id {
                Id::from_u64(1)
            }
            fn record(&self, _: &Id, _: &Record<'_>) {}
            fn record_follows_from(&self, _: &Id, _: &Id) {}
            fn enter(&self, _: &Id) {}
            fn exit(&self, _: &Id) {}
            fn event(&self, event: &Event<'_>) {
                use std::fmt::Write;
                let mut logs = self.0.lock().unwrap();
                event.record(
                    &mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                        writeln!(logs, "{}={value:?}", field.name()).unwrap();
                    },
                );
            }
        }

        let output = Arc::new(Mutex::new(String::new()));
        // Parallel tests may register the same callsite on threads without
        // a subscriber. Keep tracing's interest cache in multi-dispatch mode.
        let _silent = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let _guard = tracing::subscriber::set_default(Logs(Arc::clone(&output)));
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::new_without_maintenance(Default::default()).unwrap();
        let config = Config::new(
            Arc::clone(&cache),
            ConfigOptions {
                storage: Some(FileStorage::new(dir.path())),
                issuers: vec![Arc::new(Provider::default())],
                ..Default::default()
            },
        )
        .unwrap();
        let mut events = cache.subscribe_maintenance_events();
        let key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["maintenance.example.test".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let mut cert =
            crate::make_certificate(leaf.pem().as_bytes(), key.serialize_pem().as_bytes()).unwrap();
        cert.managed = true;
        cert.issuer_key = SECRET.into();
        cache.cache_certificate(cert.clone());
        let hash = cert.hash();
        assert!(
            cache
                .ari_jobs
                .submit(hash, || Box::pin(std::future::pending()))
                .unwrap()
        );
        config.schedule_ari_refresh(&cert);
        cache.ari_jobs.cancel(hash).await;
        assert_eq!(events.try_recv(), Ok(MaintenanceEvent::AriDeferred));
        for expected in [
            MaintenanceEvent::AriRefreshFailed,
            MaintenanceEvent::AriRecovered,
            // The same transition must hold when an older window survives.
            MaintenanceEvent::AriRefreshFailed,
            MaintenanceEvent::AriRecovered,
        ] {
            cache.update_metadata(hash, |cached| {
                if let Some(ari) = &mut cached.ari {
                    ari.refresh_after = time::OffsetDateTime::UNIX_EPOCH;
                }
                if cached.ari_retry_at.is_some() {
                    cached.ari_retry_at = Some(time::OffsetDateTime::UNIX_EPOCH);
                }
            });
            config.schedule_ari_refresh(&cert);
            cache.ari_jobs.wait(hash).await;
            let event = events.try_recv().unwrap();
            assert_eq!(event, expected);
            assert_eq!(serde_json::to_value(event).unwrap(), expected.code());
            assert!(events.is_empty());
        }
        let mut restored = cert.clone();
        crate::ari::restore(&config.ground_truth_storage(), &mut restored)
            .await
            .unwrap();
        assert!(restored.ari_retry_at.is_none());
        assert_eq!(
            restored.ari_refresh_after(),
            cache.get_by_hash(hash).unwrap().ari_refresh_after()
        );
        // Exercise the generic job manager error path with arbitrary user text.
        cache
            .renew_jobs
            .submit(SECRET, || {
                Box::pin(async { Err(Error::Internal(SECRET.into())) })
            })
            .unwrap();
        cache.renew_jobs.wait(SECRET).await;
        cache.stop_and_wait().await;
        let logs = output.lock().unwrap();
        for code in [
            "ari_deferred",
            "ari_refresh_failed",
            "ari_recovered",
            "background job failed",
        ] {
            assert!(logs.contains(code), "missing log field {code}");
        }
        for text in [
            "provider.invalid",
            "dummy-token",
            "PRIVATE KEY",
            "challenge body",
            "test-only",
        ] {
            assert!(!logs.contains(text), "unexpected sensitive log field");
        }
    }

    #[test]
    fn event_names_match_go() {
        let e = EventKind::CertObtaining(CertObtainingData {
            identifier: "example.com".into(),
            renewal: false,
            forced: false,
            remaining: None,
            issuer: None,
        });
        assert_eq!(e.name(), "cert_obtaining");
        assert!(e.is_abortable());

        let e = EventKind::CertObtained(CertObtainedData {
            identifier: "example.com".into(),
            renewal: false,
            storage_path: None,
            private_key_path: None,
            metadata_path: None,
            csr_pem: None,
        });
        assert_eq!(e.name(), "cert_obtained");
        assert!(!e.is_abortable());

        let renewed = EventKind::CertRenewed(CertRenewedData {
            identifier: "example.com".into(),
            forced: false,
            issuer: "acme".into(),
        });
        assert_eq!(renewed.name(), "cert_renewed");

        let revoked = EventKind::CertRevoked(CertRevokedData {
            identifier: "example.com".into(),
            issuer: "acme".into(),
            reason: 4,
        });
        assert_eq!(revoked.name(), "cert_revoked");
    }

    #[tokio::test]
    async fn non_abortable_errors_are_swallowed() {
        let on_event: OnEventFn = Arc::new(|_ctx, _event| {
            Box::pin(async { Err(crate::error::Error::Internal("callback boom".into())) })
        });
        let event = EventKind::CertObtained(CertObtainedData {
            identifier: "x".into(),
            renewal: false,
            storage_path: None,
            private_key_path: None,
            metadata_path: None,
            csr_pem: None,
        });
        let ct = CancellationToken::new();
        // Must be Ok: cert_obtained errors do not abort.
        assert!(super::emit(Some(&on_event), None, &ct, event).await.is_ok());
    }

    #[tokio::test]
    async fn abortable_errors_propagate() {
        let on_event: OnEventFn = Arc::new(|_ctx, _event| {
            Box::pin(async { Err(crate::error::Error::Internal("vetoed".into())) })
        });
        let event = EventKind::CertObtaining(CertObtainingData {
            identifier: "x".into(),
            renewal: false,
            forced: false,
            remaining: None,
            issuer: None,
        });
        let ct = CancellationToken::new();
        assert!(
            super::emit(Some(&on_event), None, &ct, event)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn filter_skips_callback() {
        let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let c2 = Arc::clone(&called);
        let on_event: OnEventFn = Arc::new(move |_ctx, _event| {
            let c = Arc::clone(&c2);
            Box::pin(async move {
                c.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })
        });
        let should_emit: ShouldEmitFn = Arc::new(|_e| false);
        let event = EventKind::CertObtained(CertObtainedData {
            identifier: "x".into(),
            renewal: false,
            storage_path: None,
            private_key_path: None,
            metadata_path: None,
            csr_pem: None,
        });
        let ct = CancellationToken::new();
        super::emit(Some(&on_event), Some(&should_emit), &ct, event)
            .await
            .unwrap();
        assert!(!called.load(std::sync::atomic::Ordering::SeqCst));
    }
}
