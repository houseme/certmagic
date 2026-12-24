# External validation

The [manual workflow](.github/workflows/external-validation.yml) runs one
approved check against a disposable domain. Keep its report separate from
Pebble, local emulators and ordinary CI results.

## Before dispatch

Configure required reviewers on the GitHub environment `external-validation`.
Use a trusted revision, short-lived credentials, a disposable account and a
cleanup plan. The REST lane can consume CA quota. Confirm the selected lane
and domain with the operator before checking `confirm` in the dispatch form.

| Lane | Required inputs | Scope of a successful check |
| --- | --- | --- |
| `zerossl-rest` | `domain`, `ZEROSSL_API_KEY` | Fresh issuance, operator email validation, download, revocation and temporary storage removal |
| `zerossl-acme` | `domain`, `ZEROSSL_API_KEY`, `CERTMAGIC_EXTERNAL_EMAIL`, HTTP inputs below | Contract preflight only. The provider run remains `not-run` |
| `public-http-01` | `CERTMAGIC_PUBLIC_HTTP01_URL`, `CERTMAGIC_PUBLIC_HTTP01_EXPECTED` | A previously published HTTP challenge response matches the expected body |
| `distributed-http-01` | `CERTMAGIC_DISTRIBUTED_HTTP01_URLS`, `CERTMAGIC_PUBLIC_HTTP01_EXPECTED` | At least two distinct space-separated URLs returned the expected body |
| `public-tls-alpn-01` | `public_tlsalpn_host`, optional `public_tlsalpn_port` | The endpoint negotiated `acme-tls/1` |

Put uppercase inputs in environment secrets. Move the old
`public_http01_url` and `distributed_http01_urls` dispatch inputs to those
secrets because their paths may include challenge tokens. Use the optional
domain and TLS host fields only for non-secret names. When omitted, the
workflow reads `CERTMAGIC_EXTERNAL_DOMAIN` and `CERTMAGIC_PUBLIC_TLSALPN_HOST`
from environment secrets. The port defaults to the environment variable
`CERTMAGIC_PUBLIC_TLSALPN_PORT` or 443.

The TLS route check offers only `acme-tls/1` and requires an exact negotiated
protocol match. Run it during an active challenge. It uses `openssl` with a
20-second `timeout` and distinguishes a failed connection from an absent ALPN
match. It does not request a certificate or validate a challenge extension.

## Evidence and cleanup

The job summary contains a redacted v1 record. The first observation is
the outcome, followed by issuance and renewal statuses. No lane performs
renewal. Routing checks measure endpoint behavior only. DNS propagation,
CA-side challenge validation and OCSP still need independent evidence.

The REST lane uses the [ZeroSSL revocation endpoint](https://zerossl.com/documentation/api/revoke-certificate/)
with the reason `Unspecified`. The adapter accepts the documented numeric
success flag and its boolean equivalent. An absent flag leaves revocation
unconfirmed. For direct REST callers, the other supported reasons are key
compromise, affiliation change, supersession and cessation of operation.

An invalid contract produces a failed job and a `blocked` record. A missing
report, failed issuance or unknown cleanup requires checking provider state
before retrying. A failed request can leave an order or a certificate at the
CA. Revoke any remaining disposable certificate and remove temporary data.
Keep hostnames, credentials and order identifiers outside public logs.

## Offline checks

Prime Cargo's cache once with `cargo fetch --locked`. The commands below
read only local files. Save the JSON from the job summary as `report.json`
outside the repository.

```sh
./tests/external-validation.sh --print-evidence-template
./tests/external-validation.sh --validate-evidence tests/fixtures/external-evidence-v1.json
./tests/external-validation.sh --validate-run /path/to/report.json
```

`--validate-evidence` accepts the blank v1 template and legacy operator
records. `--validate-run` checks the exact generated report, including
chronology, operation outcomes and cleanup. Failed and skipped runs can
produce consistent reports. Neither command authenticates the origin of
a report. Check the approved run and the recorded statuses before using it.
