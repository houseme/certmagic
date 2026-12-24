# Changelog

All notable changes to this project will be documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- Resume interrupted credential migrations and private-key archival after
  verifying the destination. Preserve recreated sources and existing archives.
- Compare observed data before cleaning legacy credentials, OCSP, ARI and
  revocation records. Custom backends must implement `delete_if_unchanged`
  to remove these records safely.
- Recognize the RFC 6960 BasicOCSPResponse identifier during verification
  and cleanup. Reject malformed UTC dates before slicing the input.
- Prioritize waiting leaves under load and expose bounded maintenance events
  through `Cache::subscribe_maintenance_events`.
- Add reproducible sweep benchmarks, pinned Valkey and Dragonfly fixtures,
  and validated manual evidence reports. Use ZeroSSL REST's named revocation
  reasons and require confirmation of successful revocation.

- Schedule ARI refreshes independently of the selected renewal time. Respect
  backoff and policy changes, restore shared windows on cold renewal and
  reject late updates from an earlier issuer.
- Keep overlapping managed certificates separate when renewing by storage
  resource name. Return revocation lookup errors before requesting a new
  certificate.
- Skip OCSP subdirectories during cleanup and report read or deletion failures
  before recording a successful sweep.
- Reduce repeated cache scans and credential copies during maintenance.
- Refresh Tokio, thiserror and AWS SDK dependencies. Run dependency audits
  without the previous RSA exception. The offline evidence validator now uses
  Rust and the locked Cargo dependencies.

- Remove the `ring` Cargo feature. Enable `aws-lc-rs` explicitly when disabling
  default features. TLS-ALPN-01 continues to use P-256 challenge certificates
  with rcgen 0.14.12 and later.

### Certon 0.4 incremental integration

Source baseline is [certon 88f1ab3](https://github.com/salvo-rs/certon/tree/88f1ab3e3d4ef9752abe0a2014e25ab7c0044ecd).

- Add `BoundTlsListener`, `TlsListenerLimits`, and `listen_bounded`, with owned
  handshake workers, bounded concurrency and total handshake deadlines.
- Add `client_identity` and `client_config_with_roots` for explicit mTLS server
  trust, valid sibling selection and durable revocation checks on warm caches.
- Persist revocation intent by DER leaf under `revocations/`, quarantine alternate
  chains and late cache publications, and expose `refresh_revocations`. CA failure
  retains the intent. Cluster-wide enforcement requires upgraded readers.
- Apply maintenance interval changes while running, preserving unchanged timer
  phases, and enforce cache capacity reductions immediately.
- Add bounded job admission, total retry budgets, permanent HTTP error
  classification, and asynchronous key generation with a shared CPU budget.
- Isolate badNonce replay nonces, require HTTPS for ACME endpoints, prevent
  redirect downgrade, bound streamed responses, and redact private endpoint URLs.
- Filter TLS candidates by current validity and offered signature schemes. Drop
  expired or unverified OCSP staples, select unique CertIDs in batched responses,
  and propagate verified revocation across alternate chains.
- Accept documented ZeroSSL EAB integer success flags, pool provider connections,
  and add `with_validation_email` with eligibility and confirmation checks.
  Empty recipient configuration uses the existing provider-default flow.
- Integrate initial ARI fetching, Retry-After refresh scheduling, deduplication,
  cancellation and failure backoff. Preserve selected times for unchanged windows
  and carry ARI decisions through authoritative renewal checks.
- Cover these paths with regression tests, real TLS/mTLS handshakes and local
  ACME, Redis and etcd integration tests.

- Persist issuer/leaf-bound ARI history, shared selected times and refresh
  backoff, with expiry-based retention and explicit namespace migration.
- Preserve all DNS/IP SANs and the original resource key during renewal,
  persist issuer selection, validate fallback results before saving, and retain
  public recovery context after compromised-key archival.
- Prepare Must-Staple certificates before publication with verified AIA issuer
  discovery, single-flight fetching, deadlines and failure cooldown. Keep working
  cache entries when preparation fails and recheck validity at publication.
- Schedule OCSP independently through a bounded deadline index and job pool.
  Retain quarantined metadata for recovery and apply per-leaf renewal backoff.
- Add job wait/cancel/shutdown, cleanup-before-completion semantics and execution
  permit release during retry sleeps. Background issuance populates the cache
  through the full managed pipeline and consumes on-demand admission once.
- Publish complete credential snapshots and deletion receipts. Bind ACME account
  identity to the full directory URL and configured email. Add restartable,
  verified migration helpers for legacy accounts and issuer namespaces.
- Retain FileStorage write ownership across async cancellation until the
  dispatched commit finishes, and fence etcd deletion/retirement operations.
- Make challenge cleanup owner-specific, bound HTTP/TLS listener workers,
  validate DNS SOA discovery and cache TTLs, support reverse-IP TLS-ALPN names,
  retry orderNotReady on the existing order and verify alternate chain identity.

See the README's unreleased upgrade guidance before opening existing storage
with the new account and credential layouts.

## [0.2.0] - 2026-10-11

Add shared storage and remote certificate backends, guarded multi-node
publication, cache/coordination performance improvements, and lifecycle fixes.
See the README upgrade notes for FileStorage coordination and custom-backend
requirements when migrating from 0.1.0.

### Added

- Build the published API documentation with all optional backends enabled on
  docs.rs and validate the full API documentation in the stable Linux CI lane.

- Add optional `remote-cert-store` with immutable, content-addressed complete
  certificate blobs, bounded encoding and coordinated reference publication.
  Guarded publication and private-key archival preserve the originating etcd
  coordinator's fencing; interrupted uploads never trigger unsafe blob cleanup.
- Add optional `s3-cert-store` with conditional object creation, bounded streamed
  reads, caller-configured SDK clients and explicit missing-bucket/error handling.
- Add optional `vault-cert-store` for Vault KV v2 with CAS-zero writes, immutable
  version checks, HTTPS/token/namespace support and deleted-version detection.
- Add optional `secrets-manager-cert-store` with one immutable binary secret per
  blob, pinned version IDs, optional KMS encryption and a 64 KiB encoded limit.
- Add protocol/failure-path tests, owned MinIO/Vault/LocalStack integration lanes,
  explicit etcd-backed configuration examples and optional-provider CI coverage.
  Document reference-only archival, retained historical blobs and cleanup limits.

- Add focused guarded-group benchmarks and publish ABBA samples, same-key
  controls, review findings and verification boundaries.
- Add explicit exact-value existence checks and non-overwriting exact-key moves.
  Custom storage backends without move support fail before mutating either key.
- Add optional `etcd-storage` using etcd-client 0.21 with namespaced binary
  records, paginated revision snapshots, renewable leases, multi-endpoint
  connections, password authentication and TLS/mutual TLS.
- Add three-node etcd fault/recovery and mutual-TLS integration tests, an explicit
  example, feature-matrix coverage and an isolated CI lane. Etcd builds require protoc.
- Add backend-owned write-fence contexts, guarded storage transactions and
  private-key moves, and guarded CertStore publication with fail-closed defaults.
- Add default-preserving `Storage::canonical_key` so decorators can share cache
  identity and coordination across backend aliases without rewriting opaque keys.
- Extend architecture-refactor benchmarks with cached reads, untracked guard
  release and independent delayed writes; publish ABBA samples, drift exclusions
  and the measured pure-memory write tradeoff.
- Add optional `redis-storage` with isolated namespaces, binary values,
  server-side timestamps, prefix SCAN operations, reconnecting Tokio connections
  and ownership-checked leases with automatic renewal.
- Add `LockGuard::release_and_wait` and advisory `is_valid` lease health;
  network backends can acknowledge release and fall back to cleanup on cancellation.
- Add real Redis integration tests, an opt-in example and a dedicated CI lane.
- Expose `LockGuard::new` for external storage/locking backends, including builds
  without file-storage; document token-safe release and network lease recovery.
- Add a dependency-free release benchmark for certificate lookup, local-cache
  updates and simulated remote certificate-resource reads.

### Changed

- Update Tokio to 1.53.2, tokio-util to 0.7.20, etcd-client to 0.21.0,
  RSA to 0.10.0-rc.19 and serde_json to 1.0.152; align the S3 SDK
  requirement with the locked 1.152.0 release and refresh transitive dependencies.

- Simplify remote certificate publication to direct typed references on the
  originating coordinator, removing synthetic certificate resources and the
  forwarding Storage decorator. Preserve v1 paths, object bytes, snapshots,
  guarded writes, archive isolation and bounded rollback backups.
- Stream certificate base64 into the bounded wire writer and borrow encoded
  fields when reading blobs, avoiding payload-sized intermediate strings.
- Add a v1 compatibility fixture and release ABBA microbenchmarks for remote
  reference reads, presence checks and idempotent guarded publication.

- Update the cargo-deny license allowlist with additional SPDX identifiers and
  remove the Unicode-DFS-2016 entry.
- Coordinate LocalCache grouped reads, existence checks, writes and moves through
  canonical sorted key gates; reserve the exclusive global barrier for prefix deletion.
- Share certificate-resource write preparation and backend move implementations
  between guarded and legacy entry points.
- Use etcd transactions for complete-resource reads and existence snapshots.
- Route Config issuance, renewal and compromised-key archival through guarded
  operations, checking destination compatibility before contacting an issuer.
- Read complete certificate resources through bulk storage hooks that preserve
  backend snapshot boundaries; generic backends retain concurrent reads/existence
  checks and LocalCache delegates complete-resource reads together.
- Consolidate certificate entries and their SAN index under one read/write state
  lock; sample managed eviction candidates without cloning every cached hash.
- Isolate lock lifecycle code and unify its shutdown registry. Untracked guards
  no longer allocate registry IDs or acquire the process-wide registry on Drop.
- Require manual `track_lock` registrations to be explicitly paired with
  `untrack_lock`; unrelated guard drops no longer remove them by name.
- Replace LocalCache's global I/O serialization with reusable per-key gates,
  coalesced cache fills and a prefix-delete barrier; cache hits bypass slow I/O.
- Share Redis backend configuration/connection ownership across leases and model
  pending, held, uncertain and released ownership as mutually exclusive states.
- Update resolved Quinn dependencies to `quinn-proto 0.11.19` and
  `quinn-udp 0.5.16` after refreshing the dependency lockfile.
- Update the transitive `yoke-derive` dependency to 0.8.4.
- FileStorage's lock protocol requires all cooperating instances to upgrade
  together and a filesystem supporting OS file locks. Keep locks/*.guard
  sidecars while instances run; see the README for lease/fencing and
  cross-file crash-atomicity limitations.
- The HTTP/1.1 convenience wrapper accepts Content-Length bodies up to 1 MiB
  with a 30-second request-read deadline; transfer encodings such as chunked
  are explicitly rejected.
- Clarify that RSA generation is opt-in and all-features tests enable all
  features together rather than covering every feature combination.

- Reduce repeated name normalization, wildcard allocations, lock acquisitions
  and certificate clones in cache lookup and duplicate insertion.
- Make LocalCache exact-key invalidation constant-time with amortized FIFO
  cleanup, preserving bounded bookkeeping and existing eviction behavior.
- Read certificate/key/metadata and existence checks concurrently in the generic
  key-value certificate store while retaining incomplete-resource detection.

### Fixed

- Preserve explicit DNS resolver ports for UDP and TCP propagation checks,
  accept IPv4/IPv6 addresses and socket addresses, and reject invalid resolver
  entries before lookup.

- Build the isolated MinIO test image from a fixed official source commit,
  replacing the unavailable community image that prevented CI service tests
  and package verification from running.

- Redact malformed certificate metadata from decoding errors and reject remote
  metadata nesting that cannot be decoded before uploading or publishing it.

- Replace the deprecated atomic fetch_update call with try_update, preserving
  lock-release ordering while keeping strict stable/nightly lint checks compatible.
- Include in-flight backend attempts in try-lock timeouts and reject overflowing
  timeout durations without panicking.
- Preserve source descendants and canonical self aliases when moving private
  keys, and refuse to overwrite an existing archive destination.
- Count only terminal certificate/key/metadata values when checking resource
  presence; prefixes alone no longer masquerade as a complete certificate.
- Report etcd archive/source conflicts separately from ownership loss without
  cancelling an otherwise valid lease; both checks remain in one transaction.
- Reject expired/replaced etcd owners in the same transaction as certificate
  publication or private-key archival, closing the local lease-check/write race.
- Invalidate etcd ownership when a pending renewal is cancelled, preventing a
  delayed keep-alive response from falsely extending a subsequent local deadline.
- Use stored SANs when removing or replacing certificates, preventing stale
  caller snapshots from leaving index entries that hide later certificates.
- Serialize acknowledged release waiters while retaining cancellation fallback
  and allowing another waiter to retry a cancelled acknowledgement.
- Keep FileStorage/Redis path aliases coherent through LocalCache updates and
  prefix deletion, using one shared path validation and normalization policy.
- Serialize Redis renewal and release operations; late renewal responses cannot
  restore expired or releasing ownership. Retain failed releases for explicit
  retry while their acquisition remains alive.
- Distinguish queued background release requests from acknowledged completion,
  so explicit release waiters cannot report success before the backend confirms.
- Track automatic lock ownership by acquisition identity and callback, preventing
  old or cross-backend same-name guards from untracking/releasing a newer holder.
  Cancelled shutdown cleanup retains a Drop fallback for pending releases.
- Stop certificate issuance/renewal retries and publication at lease-health
  checkpoints after a backend reports ownership loss; this does not replace fencing.
- Release single-flight waiters when leaders are cancelled or panic, and allow
  waiting callers to retry without leaking registry entries.
- Respect cancellation before rate-limit admission and prevent missed shutdown
  notifications.
- Serialize FileStorage metadata operations with permanent OS-locked sidecars
  and holder identities, preventing obsolete heartbeats/releases and competing
  stale takeovers from affecting a new holder.
- Preserve extended leases, reject already-cancelled lock acquisitions, and keep
  try_lock nonblocking when another process is updating metadata.
- Create private storage files with owner-only permissions, clean failed temporary
  writes, and preserve existing destinations when atomic replacement fails.
- Enforce LocalCache capacity and FIFO eviction, invalidate deleted prefixes,
  and coordinate cache fills with writes/deletes so stale reads cannot replace
  newer cached values.
- Bound ACME order polling and DNS propagation by their total timeout, including
  in-flight checks, DNS lookups and polling intervals.
- Retain cleanup ownership for successfully presented ACME challenges across
  cancellation, with best-effort cleanup while the Tokio runtime is alive.
- Prevent certificate-cache lock inversion and reclaim empty SAN index entries.
- Break configuration/cache ownership cycles and avoid retaining caches in
  maintenance observers; continue renewing expired managed certificates.
- Ignore late ARI/OCSP metadata updates for certificates already replaced or
  removed from the cache.
- Preserve loaded certificates' issuer identities, isolate concurrent storage
  health probes, and reject non-finite renewal ratios.
- Reject mismatched certificate/private-key pairs at load time and reuse parsed
  signing keys; make test issuers sign the actual CSR public key.
- Honor custom certificate selectors, retain TLS-ALPN challenge signing keys
  through async acceptance, and negotiate the challenge protocol.
- Propagate OCSP staples into rustls, including updates/removal, verify persisted
  responses, and retain their original freshness timestamps.
- Encode the Must-Staple CSR extension as the required DER sequence.
- Reject ambiguous HTTP body framing, oversized headers and response-header
  injection; bound request reads and reject unsupported transfer encodings.
- Advertise only HTTP/1.1 in the convenience wrapper and drop both listeners
  when its serving future fails or is cancelled.

### Security

- Redact ACME private keys, EAB HMAC secrets, certificate private keys, issuer
  metadata and ZeroSSL builder API keys from Debug output.

## [0.1.0] - 2026-09-29

Initial feature release: automatic TLS certificate acquisition, renewal,
maintenance, ACME protocol support, Certon-compatible APIs, and deterministic
local/external validation lanes.

### Added

#### ACME and certificate lifecycle

- Self-developed ACME v2 client: directory discovery, replay-nonce pooling,
  JWS/JWK/EAB account management, order/challenge/finalization polling,
  revocation, ARI renewal information, RFC 7807 problem mapping, and
  transparent `badNonce` retry.
- Configurable issuers with profiles, validity windows, TOS callbacks, HTTP
  proxies, trusted roots, custom resolvers, distributed-solver controls,
  alternate-chain selection, `NewAccountFunc`, and ZeroSSL REST support.
- Certificate cache with SAN/wildcard indexing, single-flight coordination,
  managed-only eviction, tag merging, private-key reuse, unmanaged loading,
  mTLS client credentials, and lifecycle events.
- Automatic renewal and OCSP maintenance with explicit start/stop lifecycle,
  panic restart, retry budgets, OCSP freshness handling, delegated responder
  verification, revoked-certificate renewal, and cache maintenance callbacks.

#### Challenge solvers and TLS

- HTTP-01 with a reference-counted listener, strict token/host validation,
  framework-neutral handlers, distributed challenge-token storage, and an
  explicit blind-solving fallback.
- TLS-ALPN-01 with RFC 8737 `acmeIdentifier` certificates, handshake
  short-circuiting, registry lookup, and distributed regeneration fallback.
- DNS-01 with pluggable `DnsProvider`, authoritative zone discovery, direct
  TXT verification, recursive resolver selection, cancellation-aware
  propagation polling, and injectable fake resolvers for offline tests.
- Three rustls integration paths: synchronous cache resolver, asynchronous
  `LazyConfigAcceptor`, and background on-demand remediation.
- Framework-neutral HTTPS redirect helpers, one-call starters, host-header
  hardening, and Certon-compatible `listen_acceptor` helpers.

#### Storage, crypto, and compatibility APIs

- `Storage`/`Locker` traits, atomic `FileStorage`, heartbeat lockfiles, stale
  takeover, transactional writes, checked path construction, and distributed
  lock cleanup.
- Independent `CertStore`/`KeyValueCertStore` for certificate and private-key
  resources, separate from account/lock/OCSP storage.
- Selectable `ring` and `aws-lc-rs` providers, matching X.509 verification
  backends, P-521, RSA 2048/4096/8192 support, PEM/CSR codecs, and stable
  chain hashing. RSA is opt-in.
- Certon-shaped root APIs: `CertManager`, builders, `CertResolver`,
  `MaintenanceConfig`, `RenewalWindow`, `http`, `http_handler`, solver aliases,
  ARI DTO conversions, and compatibility compile tests.
- ZeroSSL issuer, local read-through/write-through cache, typed policy objects,
  cache lifecycle APIs, rate limiting, job management, single-flight, and an
  injectable clock.

### Changed

- Provider selection is explicit and mutually selectable; runtime modules such
  as storage, HTTP-01, DNS-01, OCSP, ZeroSSL, and local-cache remain independent
  feature flags.
- `ConfigBuilder` binds storage, policy, and maintenance settings before
  starting builder-owned cache maintenance; caller-owned shared caches retain
  their lifecycle.
- ARI wire responses preserve `suggestedWindow`, `explanationURL`, and
  `retryAfter`, while native renewal state remains separately validated and
  jittered.

### Fixed

- Corrected ARI `certID` construction to use the leaf AKI key identifier and
  serial, and threaded it through renewal `newOrder.replaces`.
- Reused already-valid ACME authorizations instead of retriggering challenges.
- Fixed RSA key generation under rand_core 0.10 and moved to
  `rsa 0.10.0-rc.18`.
- Hardened cache-only resolver behavior, SNI normalization, TLS challenge
  precedence, FileStorage path handling, lock stale-time arithmetic, and
  maintenance shutdown races.
- Preserved API-key secrecy in ZeroSSL errors and validated external endpoint
  inputs before any network request.

### Security

- Default builds do not enable RSA. `RUSTSEC-2023-0071` remains an explicit,
  documented audit exception because RustCrypto has not published a fixed
  release for the opt-in RSA path.
- CI uses locked dependencies, protected external-validation environments,
  `persist-credentials: false`, ShellCheck, dependency review, weekly RustSec
  scans, and redacted evidence-record validation.

### Validation and CI

- Unit, compatibility, all-feature, provider-matrix, API mock, loopback
  HTTP-01/TLS-ALPN-01, DNS fake-resolver, and ZeroSSL REST mock tests.
- Pinned Pebble/challtestsrv lanes for DNS-01, HTTP-01, and TLS-ALPN-01.
- Offline validation, shell smoke tests, external contract checks, evidence
  schema validation, and a manual workflow for operator-approved ZeroSSL or
  public multi-node checks.
- Examples, doctests, package verification, stable/nightly test lanes, and
  ShellCheck coverage.

### Documentation

- Go-to-Rust architecture and translation plans.
- Complete API mapping and deviation records.
- Bilingual README files and external-validation evidence procedures.

[Unreleased]: https://github.com/houseme/certmagic/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/houseme/certmagic/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/houseme/certmagic/releases/tag/v0.1.0
