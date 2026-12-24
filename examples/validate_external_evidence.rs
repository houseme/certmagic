//! Offline validator for redacted certmagic.external-evidence/v1 records.
//! Never print input values or parser diagnostics that might contain secrets.

use regex::Regex;
use serde::Deserialize;
use serde::de::{Deserializer, MapAccess, Visitor, value::MapAccessDeserializer};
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
            r"certmagic_external_confirm\s*=\s*i_understand_external_network|",
            r"localhost|::1|(10|127)\.(\d{1,3}\.){2}\d{1,3}|",
            r"(192\.168|172\.(1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}",
        ))
        .expect("valid redaction pattern")
    });
    !text.is_empty() && !text.chars().any(char::is_control) && !SENSITIVE.is_match(text)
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

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let (Some(path), None) = (args.next(), args.next()) else {
        eprintln!("usage: validate_external_evidence RECORD.json");
        return ExitCode::from(2);
    };
    match fs::read(&path)
        .map_err(|_| "cannot read record")
        .and_then(|data| validate(&data))
    {
        Ok(()) => {
            println!(
                "external evidence validation passed: {}",
                std::path::Path::new(&path).display()
            );
            ExitCode::SUCCESS
        }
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
}
