# Certmagic roadmap

The next release focuses on reliable renewal across restarts, issuer changes
and shared storage. The priorities below describe work in order of urgency.
They carry no release date or version commitment.

## Completed since the review of `95ab006`

| Area | Behavior covered by regression tests | Evidence |
| --- | --- | --- |
| ACME Renewal Information (ARI) | A due refresh can run before the selected renewal time. Both the issuer timer and local backoff apply. Disabling ARI retires stale timers. | [Cache scheduling](src/cache.rs), [maintenance](src/maintain.rs) and [policy tests](src/config.rs) |
| Multi-node renewal | A cold renewal restores the issuer and leaf's saved window. A failed refresh preserves a peer's window. A late response cannot update a different issuer's copy of the same chain. | [ARI persistence](src/ari.rs), [refresh jobs](src/handshake.rs) and [orchestration tests](src/config.rs) |
| Certificate replacement | Reload uses the original storage resource name. Renewing a single name preserves a separate multi-SAN certificate covering that name. | [Lifecycle tests](tests/lifecycle_completion.rs) |
| Revocation | A failed revocation lookup stops normal and forced renewal before calling the issuer. Explicit key-compromise recovery still retires the affected key. | [Renewal and recovery](src/config.rs) |
| OCSP cleanup | The cleaner skips subdirectories, propagates storage errors and records completion only after processing the staples. | [Storage tests](src/storage/mod.rs) |
| Validation | The Rust evidence validator checks the existing v1 template offline. Dependency audits include the optional RSA dependency without an advisory exception. | [Validator](examples/validate_external_evidence.rs), [CI](.github/workflows/ci.yml) and [audit](.github/workflows/audit.yml) |

Maintenance now prunes retry state in one pass over the managed cache and
clones credentials only after a renewal claim succeeds. Quantifying the effect
on latency and memory remains part of the benchmark work below.

## P0 · Release checks

- [ ] **Exercise interrupted storage upgrades.** In [migration](src/migration.rs)
  and [snapshot storage](src/cert_store/snapshot.rs), interrupt each publication
  and retirement step, restart with the same resource names, and retry. Verify
  the destination certificate and key match. A conflicting destination must
  preserve the source, and a retired key must stay unavailable.
- [ ] **Test concurrent cleanup and renewal.** Pause cleanup after listing,
  replace an expired certificate or stale OCSP response, then resume. Verify
  the new generation survives and a failed cleanup leaves the completion
  timestamp unchanged. Cover FileStorage, Redis and fenced etcd writes.
- [ ] **Confirm platform and feature compatibility.** Run the [CI matrix](.github/workflows/ci.yml)
  on Linux, macOS and Windows. Require default, minimal provider and all-feature
  builds, all three Pebble challenges, isolated backend tests and a verified
  crate archive. Follow the [upgrade guide](README.md#upgrading-to-the-unreleased-lifecycle-integration)
  when testing existing installations.

## P1 · Maintenance under load

- [ ] **Exercise simultaneous deadlines.** Fill the bounded renewal queue with
  more than 72 distinct leaves, mix in OCSP and ARI work, then cancel one job
  and change the interval. Verify each due leaf eventually runs, one issuer
  and leaf pair has at most one active renewal, and shutdown drains the jobs.
- [ ] **Measure sweep cost.** Extend the [cache benchmarks](benches/README.md)
  with 1,000 and 10,000 managed entries, idle and saturated retry tables,
  and concurrent TLS lookups. Record sweep duration, allocations and lookup
  p99. Use the same lockfile and workload for A1, B1, B2 and A2. Repeat the
  run if absolute baseline drift exceeds 10%.
- [ ] **Expose actionable maintenance outcomes.** Extend [events](src/events.rs)
  with bounded reason codes for refresh failure, deferred work and recovery.
  Check that logs omit private keys, credentials, challenge bodies and
  provider URLs. Review downstream exhaustive matches before changing public enums.

## P2 · Provider coverage

- [ ] **Validate additional Redis-compatible servers.** Run the
  [Redis suite](tests/redis_storage.rs) against pinned Valkey and Dragonfly
  releases. Record lease, restart, authentication and prefix behavior for
  each version before documenting support.
- [ ] **Collect external provider evidence.** Use the
  [manual workflow](.github/workflows/external-validation.yml) with a disposable
  domain and explicit operator approval. Record issuance, renewal, cleanup and
  any skipped operations in the [redacted template](tests/fixtures/external-evidence-v1.json).
  Keep provider evidence separate from Pebble and emulator results.

## Reproduce the local checks

Use stable Rust and install `protoc` for the etcd feature. The
[testing guide](README.md#testing) lists the additional service prerequisites.

```sh
cargo fetch --locked
cargo fmt --all --check
cargo test --locked
cargo test --locked --no-default-features --features aws-lc-rs
cargo test --locked --all-features
cargo test --locked --offline --example validate_external_evidence
./tests/external-validation-smoke.sh
cargo clippy --locked --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --all-features --no-deps
cargo audit --file Cargo.lock --deny warnings
cargo deny check
```
