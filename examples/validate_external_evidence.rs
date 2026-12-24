//! Offline validator for redacted certmagic.external-evidence/v1 records.
//! Never print input values or parser diagnostics that might contain secrets.

use regex::Regex;
use serde::Deserialize;
use serde::de::{Deserializer, MapAccess, Visitor, value::MapAccessDeserializer};
use serde_json::{Value, json};
use std::{fmt, fs, process::ExitCode, sync::LazyLock};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

// Derived structs also accept positional arrays. Require named objects at
// every level while retaining Serde's duplicate and unknown field checks.
fn object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    struct Object<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object")
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }
    d.deserialize_map(Object(std::marker::PhantomData))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    schema: String,
    #[serde(deserialize_with = "object")]
    run: Run,
    #[serde(deserialize_with = "object")]
    subject: Subject,
    #[serde(deserialize_with = "object")]
    contract: Contract,
    #[serde(deserialize_with = "object")]
    evidence: Evidence,
    #[serde(deserialize_with = "object")]
    cleanup: Cleanup,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Run {
    capability: String,
    status: String,
    started_at_utc: String,
    finished_at_utc: String,
    repository_revision: String,
    runner: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Subject {
    provider: String,
    endpoint_class: String,
    domain: String,
    node_count: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Contract {
    confirmation: String,
    credential_source: String,
    challenge_url: String,
    expected_body: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    order_id: String,
    certificate_id: String,
    observations: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cleanup {
    certificate_revoked: String,
    temporary_storage_removed: String,
    cleanup_status: String,
    notes: String,
}

fn safe_text(text: &str) -> bool {
    static SENSITIVE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?i)-----begin|private\s+key|api[_ -]?key\s*[:=]|",
            r"eab[_ -]?(key|hmac|secret)\s*[:=]|authorization\s*:\s*bearer|",
            r"password\s*[:=]|key\s+authorization\s*[:=]|challenge\s+body\s*[:=]|",
            r"i_understand_external_network|://|@|\.well-known/acme-challenge/|",
            r"(access[_ -]?)?(token|secret)\s*[:=]|",
            r"localhost|\.(local|internal|lan)\b|::1|\b(f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):|",
            r"\b(169\.254|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7]))\.\d{1,3}\.\d{1,3}|",
            r"(10|127)\.(\d{1,3}\.){2}\d{1,3}|",
            r"(192\.168|172\.(1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}",
        ))
        .expect("valid redaction pattern")
    });
    !text.trim().is_empty() && !text.chars().any(char::is_control) && !SENSITIVE.is_match(text)
}

fn validate(bytes: &[u8]) -> Result<(), &'static str> {
    let mut parser = serde_json::Deserializer::from_slice(bytes);
    let record: Record = object(&mut parser).map_err(|_| "invalid evidence schema")?;
    parser.end().map_err(|_| "trailing data")?;
    let Record {
        schema,
        run,
        subject,
        contract,
        evidence,
        cleanup,
    } = record;
    if schema != "certmagic.external-evidence/v1" {
        return Err("unsupported evidence version");
    }
    if !matches!(
        run.capability.as_str(),
        "zerossl-rest"
            | "zerossl-acme"
            | "public-http-01"
            | "public-tls-alpn-01"
            | "distributed-http-01"
            | "dns-01"
            | "ocsp"
            | "<zerossl-rest|zerossl-acme|public-http-01|public-tls-alpn-01|distributed-http-01|dns-01|ocsp>"
    ) {
        return Err("unsupported capability");
    }
    for status in [run.status, cleanup.cleanup_status] {
        if !matches!(
            status.as_str(),
            "pass" | "fail" | "not-run" | "<pass|fail|not-run>"
        ) {
            return Err("unsupported status");
        }
    }
    for stamp in [run.started_at_utc, run.finished_at_utc] {
        if stamp != "<RFC3339>" && OffsetDateTime::parse(&stamp, &Rfc3339).is_err() {
            return Err("invalid RFC3339 timestamp");
        }
    }
    if !subject.node_count.is_null()
        && !subject.node_count.is_u64()
        && subject.node_count != "<integer or null>"
    {
        return Err("invalid subject.node_count");
    }
    if contract.expected_body != "not recorded" {
        return Err("contract.expected_body must remain redacted");
    }
    if contract.confirmation != "not recorded"
        || contract.credential_source != "environment or secret manager; value not recorded"
        || !matches!(
            contract.challenge_url.as_str(),
            "<keep outside repository logs>" | "not recorded"
        )
    {
        return Err("contract must remain redacted");
    }
    for value in [
        cleanup.certificate_revoked,
        cleanup.temporary_storage_removed,
    ] {
        if !matches!(
            value.as_str(),
            "yes" | "no" | "not-applicable" | "unknown" | "<yes|no|not-applicable|unknown>"
        ) {
            return Err("unsupported cleanup value");
        }
    }
    let fields = [
        run.repository_revision,
        run.runner,
        subject.provider,
        subject.endpoint_class,
        subject.domain,
        evidence.order_id,
        evidence.certificate_id,
    ];
    if !fields
        .iter()
        .chain(&evidence.observations)
        .all(|text| safe_text(text))
        || (cleanup.notes
            != "<no API keys, private keys, tokens, challenge bodies, or internal addresses>"
            && !safe_text(&cleanup.notes))
    {
        return Err("invalid or unredacted evidence text");
    }
    Ok(())
}

// The manual runner only supplies a lane, a bounded outcome, UTC times and
// a commit ID. Never copy operator input, command output or diagnostics.
fn render(
    lane: &str,
    outcome: &str,
    start: &str,
    end: &str,
    revision: &str,
) -> Result<Value, &'static str> {
    let timestamp =
        |time: &str| OffsetDateTime::parse(time, &Rfc3339).map_err(|_| "invalid timestamp");
    if !start.ends_with('Z') || !end.ends_with('Z') || timestamp(start)? > timestamp(end)? {
        return Err("invalid UTC interval");
    }
    if !matches!(revision.len(), 40 | 64) || !revision.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid repository revision");
    }
    let provider = match lane {
        "zerossl-rest" | "zerossl-acme" => "ZeroSSL",
        "public-http-01" | "public-tls-alpn-01" | "distributed-http-01" => "operator endpoint",
        _ => return Err("unsupported lane"),
    };
    let (status, issuance, revoked, removed, cleanup) = match (lane, outcome) {
        (_, "blocked") | ("zerossl-acme", "preflight") => (
            "not-run",
            "not-run",
            "not-applicable",
            "not-applicable",
            "not-run",
        ),
        ("zerossl-rest", "issuance-failed") => ("fail", "fail", "unknown", "unknown", "not-run"),
        ("zerossl-rest", "revocation-failed") => ("fail", "pass", "unknown", "unknown", "fail"),
        ("zerossl-rest", "removal-failed") => ("fail", "pass", "yes", "unknown", "fail"),
        ("zerossl-rest", "completed") => ("pass", "pass", "yes", "yes", "pass"),
        ("public-tls-alpn-01", "connection-failed" | "alpn-not-negotiated") => (
            "fail",
            "not-run",
            "not-applicable",
            "not-applicable",
            "not-run",
        ),
        ("public-http-01" | "public-tls-alpn-01" | "distributed-http-01", "passed" | "failed") => (
            if outcome == "passed" { "pass" } else { "fail" },
            "not-run",
            "not-applicable",
            "not-applicable",
            "not-run",
        ),
        _ => return Err("outcome does not match lane"),
    };
    Ok(json!({
        "schema": "certmagic.external-evidence/v1",
        "run": {
            "capability": lane, "status": status, "started_at_utc": start, "finished_at_utc": end,
            "repository_revision": revision, "runner": "manual",
        },
        "subject": {
            "provider": provider, "endpoint_class": "disposable non-production",
            "domain": "not recorded", "node_count": null,
        },
        "contract": {
            "confirmation": "not recorded", "challenge_url": "not recorded",
            "credential_source": "environment or secret manager; value not recorded",
            "expected_body": "not recorded",
        },
        "evidence": {
            "order_id": "not recorded", "certificate_id": "not recorded",
            "observations": [outcome, format!("issuance={issuance}"), "renewal=not-run"],
        },
        "cleanup": {
            "certificate_revoked": revoked, "temporary_storage_removed": removed,
            "cleanup_status": cleanup, "notes": "not recorded",
        },
    }))
}

// Schema checks accept the v1 template and free-form operator records.
// A workflow report must additionally match the exact, redacted profile.
fn validate_run(bytes: &[u8]) -> Result<(), &'static str> {
    validate(bytes)?;
    let record: Value = serde_json::from_slice(bytes).map_err(|_| "invalid report")?;
    let run = &record["run"];
    let expected = render(
        run["capability"].as_str().unwrap_or_default(),
        record["evidence"]["observations"][0]
            .as_str()
            .unwrap_or_default(),
        run["started_at_utc"].as_str().unwrap_or_default(),
        run["finished_at_utc"].as_str().unwrap_or_default(),
        run["repository_revision"].as_str().unwrap_or_default(),
    )?;
    if expected != record {
        return Err("inconsistent or unredacted workflow report");
    }
    Ok(())
}

fn main() -> ExitCode {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let result = match args.as_slice() {
        [path] => fs::read(path)
            .map_err(|_| "cannot read record")
            .and_then(|data| validate(&data))
            .map(|_| println!("external evidence validation passed (v1 schema only)")),
        [flag, path] if flag == "--validate-run" => fs::read(path)
            .map_err(|_| "cannot read record")
            .and_then(|data| validate_run(&data))
            .map(|_| println!("redacted workflow report is consistent")),
        [flag, lane, outcome, start, end, revision] if flag == "--render" => render(
            &lane.to_string_lossy(),
            &outcome.to_string_lossy(),
            &start.to_string_lossy(),
            &end.to_string_lossy(),
            &revision.to_string_lossy(),
        )
        .map(|data| println!("{data:#}")),
        _ => {
            eprintln!(
                "usage: validate_external_evidence [--validate-run] RECORD.json | --render LANE OUTCOME START END REVISION"
            );
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("external evidence validation failed: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEMPLATE: &str = include_str!("../tests/fixtures/external-evidence-v1.json");

    #[test]
    fn accepts_the_template_and_filled_fields() {
        validate(TEMPLATE.as_bytes()).unwrap();
        let filled = TEMPLATE
            .replace("<RFC3339>", "2026-12-20T12:30:00Z")
            .replace("\"<integer or null>\"", "2")
            .replace("<pass|fail|not-run>", "pass");
        validate(filled.as_bytes()).unwrap();
    }

    #[test]
    fn rejects_duplicate_unknown_missing_and_mistyped_fields() {
        for invalid in [
            TEMPLATE.replace("\"runner\":", "\"runner\":\"ok\",\"runner\":"),
            TEMPLATE.replace("\"subject\":", "\"other\":{},\"subject\":"),
            TEMPLATE.replace("\"node_count\":", "\"count\":"),
            TEMPLATE.replace("\"<integer or null>\"", "false"),
            TEMPLATE.replace("\"<integer or null>\"", "-1"),
            TEMPLATE.replace("<RFC3339>", "2026-12-20T12:30:00"),
            TEMPLATE.replace("<pass|fail|not-run>", "ok"),
            format!("{TEMPLATE} {{}}"),
        ] {
            assert!(validate(invalid.as_bytes()).is_err());
        }
    }

    #[test]
    fn rejects_sensitive_observations_without_echoing_them() {
        for value in [
            "API_KEY=test-only",
            "access_token=test-only",
            "https://example.org/.well-known/acme-challenge/test-only",
            "ops@example.org",
            "169.254.3.2",
            "fd01::23",
            "gateway.internal",
            "I_UNDERSTAND_EXTERNAL_NETWORK",
            "private key",
            "challenge body: test-only",
            "Authorization: Bearer test-only",
            "http://192.168.0.2",
            "127.0.0.2",
            "line\\nfeed",
        ] {
            let invalid = TEMPLATE.replace("<short, non-secret observation>", value);
            let message = validate(invalid.as_bytes()).unwrap_err();
            assert!(!message.contains(value));
        }
    }

    #[test]
    fn completed_record_rejects_templates_and_inconsistent_outcomes() {
        assert!(validate_run(TEMPLATE.as_bytes()).is_err());
        let run = sample("zerossl-rest", "completed");
        validate_run(&run).unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&run).unwrap();
        for (field, invalid) in [
            ("/run/finished_at_utc", "2026-12-20T12:00:00Z"),
            ("/run/status", "fail"),
            ("/subject/domain", "public.example.com"),
            ("/evidence/observations/2", "renewal=pass"),
            ("/cleanup/certificate_revoked", "unknown"),
        ] {
            let entry = value.pointer_mut(field).unwrap();
            let old = std::mem::replace(entry, invalid.into());
            assert!(validate_run(&serde_json::to_vec(&value).unwrap()).is_err());
            *value.pointer_mut(field).unwrap() = old;
        }
    }

    fn sample(lane: &str, outcome: &str) -> Vec<u8> {
        serde_json::to_vec(
            &render(
                lane,
                outcome,
                "2026-12-20T12:30:00Z",
                "2026-12-20T12:31:00Z",
                &"a".repeat(40),
            )
            .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn distinguishes_preflight_routing_issuance_and_incomplete_cleanup() {
        for (lane, outcome, status, issued, cleanup) in [
            (
                "public-tls-alpn-01",
                "connection-failed",
                "fail",
                "not-run",
                "not-run",
            ),
            (
                "public-tls-alpn-01",
                "alpn-not-negotiated",
                "fail",
                "not-run",
                "not-run",
            ),
            ("zerossl-acme", "preflight", "not-run", "not-run", "not-run"),
            ("public-http-01", "passed", "pass", "not-run", "not-run"),
            (
                "distributed-http-01",
                "failed",
                "fail",
                "not-run",
                "not-run",
            ),
            (
                "public-tls-alpn-01",
                "blocked",
                "not-run",
                "not-run",
                "not-run",
            ),
            ("zerossl-rest", "issuance-failed", "fail", "fail", "not-run"),
            ("zerossl-rest", "revocation-failed", "fail", "pass", "fail"),
            ("zerossl-rest", "removal-failed", "fail", "pass", "fail"),
            ("zerossl-rest", "completed", "pass", "pass", "pass"),
        ] {
            let data = sample(lane, outcome);
            validate_run(&data).unwrap();
            let value: serde_json::Value = serde_json::from_slice(&data).unwrap();
            assert_eq!(value["run"]["status"], status);
            assert_eq!(
                value["evidence"]["observations"][1],
                format!("issuance={issued}")
            );
            assert_eq!(value["evidence"]["observations"][2], "renewal=not-run");
            assert_eq!(value["cleanup"]["cleanup_status"], cleanup);
        }
        for lane in ["zerossl-acme", "public-http-01", "dns-01", "ocsp"] {
            assert!(
                render(
                    lane,
                    "completed",
                    "2026-12-20T12:30:00Z",
                    "2026-12-20T12:31:00Z",
                    &"a".repeat(40)
                )
                .is_err()
            );
        }
    }
}
