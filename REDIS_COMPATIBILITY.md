# Redis-compatible storage checks

The [storage suite](tests/redis_storage.rs) exercises the same `RedisStorage`
adapter with the locked `redis` 1.8.5 client against one fresh service per test.
These results cover single servers and the exact configurations below. They
do not establish TLS, ACL user, cluster, replication or failover behavior.

## Results

| Service | Lease exclusion, renewal and owner checks | Password authentication and error redaction | Prefix isolation, SCAN and exact moves | Restart after SAVE | Restart without SAVE | Passed |
| --- | --- | --- | --- | --- | --- | --- |
| Redis 8.12.2, AOF with `appendfsync always` | Pass | Pass | Pass | Pass | Pass | 22/22 |
| Valkey 8.1.5 Alpine, AOF with `appendfsync always` | Pass | Pass | Pass | Pass | Pass | 22/22 |
| Dragonfly 1.36.0, local snapshots | Pass | Pass | Pass | Pass | **Fail** | 21/22 |

The 2026-12-24 run included the `local-cache` feature and verified that
concurrent cleanup preserved replacement credentials and OCSP data on all
three services.

Both restart tests verify that the stored key has no expiry, terminate the
server with SIGKILL, start it again with the same data directory and read the
key through a new client. Only `records_survive_explicit_save_and_restart`
requests a synchronous checkpoint first.

**Dragonfly 1.36.0 lost the acknowledged write without a checkpoint.** The
strict `records_survive_redis_restart_and_have_no_expiry` test returned
`StorageError::NotFound` after restart. This configuration does not meet the
crash recovery requirement for authoritative certificate or account storage.
The full Dragonfly run intentionally retains that failing assertion.

The negative authentication test configures a password before connecting with
a different one. An unprotected Dragonfly instance accepted an unsolicited
`AUTH` in the initial run, so an open service cannot establish that incorrect
credentials are rejected.

## Reproduce

The default fixture uses a local `redis-server` binary. Set
`CERTMAGIC_REDIS_SERVER` for a different local executable. Only the two
explicit provider selections use Docker. Pull the pinned images once, then
the tests use `--pull=never`, verify the reported server version, bind an
ephemeral loopback port and remove the container and anonymous volumes on
drop. Run serially to limit simultaneous containers and timing interference.

```sh
docker pull valkey/valkey@sha256:918228e4ff7da6b3a4213cb18067f6e09d9f0503d0a08868699ba227cff71861
docker pull docker.dragonflydb.io/dragonflydb/dragonfly@sha256:af221b68138afb0b0238401c335493cfc2b060d577c5d6c018ddf6a29d3119f9

CERTMAGIC_REDIS_PROVIDER=redis cargo test --locked --features redis-storage,local-cache \
  --test redis_storage -- --include-ignored --test-threads=1
CERTMAGIC_REDIS_PROVIDER=valkey cargo test --locked --features redis-storage,local-cache \
  --test redis_storage -- --include-ignored --test-threads=1
CERTMAGIC_REDIS_PROVIDER=dragonfly cargo test --locked --features redis-storage,local-cache \
  --test redis_storage -- --include-ignored --test-threads=1
```

The fixture accepts no external Redis endpoint. The tests change authentication
settings, suspend clients and terminate their own service. Do not point them at
an existing deployment.
