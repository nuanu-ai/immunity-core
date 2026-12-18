//! The contract's types are what its schema gives. The schema in `contract/immunity/v1/` is the
//! source; `contract/src/immunity.v1.rs`, in the crate `immunity-contract`, is generated from it and
//! committed, so that building the program or the crate needs no generator. This test generates
//! it again, with `protox` in place of `protoc` and `prost-build`, and fails when the committed
//! file differs.
//!
//! To regenerate after changing the schema: `IMMUNITY_WRITE_CONTRACT=1 cargo test --test contract`.

mod common;

use immunity_contract::v1;
use prost_types::field_descriptor_proto::{Label, Type};
use std::path::Path;

/// The schema's files, relative to `contract/`.
const SCHEMA: [&str; 12] = [
    "immunity/v1/common.proto",
    "immunity/v1/event.proto",
    "immunity/v1/verdict.proto",
    "immunity/v1/known.proto",
    "immunity/v1/matches.proto",
    "immunity/v1/findings.proto",
    "immunity/v1/owner.proto",
    "immunity/v1/vulnerabilities.proto",
    "immunity/v1/status.proto",
    "immunity/v1/rules.proto",
    "immunity/v1/service.proto",
    "immunity/v1/history.proto",
];
/// The generated file, relative to the repository.
const GENERATED: &str = "contract/src/immunity.v1.rs";

/// What heads the generated file, before what prost-build writes.
const HEADER: &str =
    "// @generated from contract/immunity/v1/*.proto by prost-build, with the serde attributes that
// tests/contract.rs gives it. Do not edit: the test `the_committed_types_are_what_the_schema_gives`
// generates it again and fails when this file differs. To regenerate:
// IMMUNITY_WRITE_CONTRACT=1 cargo test --test contract
";

/// An enum's name as the prefix of its values: `FindingState` is `FINDING_STATE`.
fn screaming(name: &str) -> String {
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() && i > 0 {
            out.push('_');
        }
        out.push(c.to_ascii_uppercase());
    }
    out
}

/// The generated Rust for the schema as it stands.
fn generate() -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fds = protox::compile(SCHEMA, [root.join("contract")]).expect("the schema compiles");
    let mut config = prost_build::Config::new();
    // Every message and enum derives serde; a message's missing field takes its default, as a
    // missing field does in protobuf.
    config.message_attribute(".", "#[derive(serde::Serialize, serde::Deserialize)]");
    config.message_attribute(".", "#[serde(default)]");
    config.enum_attribute(".", "#[derive(serde::Serialize, serde::Deserialize)]");
    for file in &fds.file {
        let package = format!(".{}", file.package());
        for e in &file.enum_type {
            // A value is named in the schema with its enum's name as a prefix, as protobuf's
            // style asks; in JSON it is the rest of the name in lower case, the store's word.
            let prefix = format!("{}_", screaming(e.name()));
            for v in &e.value {
                let word = v.name().strip_prefix(&prefix).unwrap_or_else(|| {
                    panic!(
                        "{}: a value of {} must begin with {prefix}",
                        v.name(),
                        e.name()
                    )
                });
                config.field_attribute(
                    format!("{package}.{}.{}", e.name(), v.name()),
                    format!("#[serde(rename = \"{}\")]", word.to_lowercase()),
                );
            }
        }
        for m in &file.message_type {
            assert!(
                m.nested_type.is_empty() && m.enum_type.is_empty(),
                "{}: the generator configures top-level messages and enums",
                m.name()
            );
            // A one-of prints as an object with one key, the name of its case that is set:
            // `{"program_start": {...}}`. prost keeps it as an enum in a field of its own name,
            // which serde flattens into the message. A case it does not know reads as none. A
            // proto3 `optional` field is a one-of of its own in the descriptor and is left as it
            // is.
            for (i, o) in m.oneof_decl.iter().enumerate() {
                let cases: Vec<_> = m
                    .field
                    .iter()
                    .filter(|f| f.oneof_index == Some(i as i32) && !f.proto3_optional())
                    .collect();
                if cases.is_empty() {
                    continue;
                }
                assert!(
                    cases.iter().all(|f| f.r#type() == Type::Message),
                    "{}.{}: a case of a one-of is a message, so it needs no JSON helper",
                    m.name(),
                    o.name()
                );
                let path = format!("{package}.{}.{}", m.name(), o.name());
                // A path with a leading dot also matches every case of the one-of, as a prefix;
                // without it, it matches the one-of's own field and nothing below it.
                config.field_attribute(&path[1..], "#[serde(flatten)]");
                config.enum_attribute(&path, "#[serde(rename_all = \"snake_case\")]");
            }
            for f in m.field.iter().filter(|f| f.r#type() == Type::Enum) {
                // An enum field is an i32 in prost; it prints as its value's name, with the
                // functions at the root of `immunity-contract`.
                let rust = f.type_name().rsplit('.').next().unwrap();
                let (ser, de) = if f.proto3_optional() {
                    ("optional_enum_name", "optional_enum_from_name")
                } else if f.label() == Label::Repeated {
                    ("repeated_enum_name", "repeated_enum_from_name")
                } else {
                    ("enum_name", "enum_from_name")
                };
                config.field_attribute(
                    format!("{package}.{}.{}", m.name(), f.name()),
                    format!(
                        "#[serde(serialize_with = \"crate::{ser}::<{rust}, _>\", \
                         deserialize_with = \"crate::{de}::<{rust}, _>\")]"
                    ),
                );
            }
        }
    }
    let out = common::Scratch::new("contract");
    config.out_dir(&out.0);
    config
        .compile_fds(fds)
        .expect("prost-build generates the types");
    let code = std::fs::read_to_string(out.join("immunity.v1.rs")).unwrap();
    format!("{HEADER}{code}")
}

/// The contract's promise that its types cannot drift from its schema: the committed file is
/// exactly what the schema gives.
#[test]
fn the_committed_types_are_what_the_schema_gives() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(GENERATED);
    let fresh = generate();
    if std::env::var_os("IMMUNITY_WRITE_CONTRACT").is_some() {
        std::fs::write(&path, &fresh).unwrap();
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == fresh,
        "{GENERATED} is not what the schema gives; regenerate it: IMMUNITY_WRITE_CONTRACT=1 cargo test --test contract"
    );
}

/// An enum in the JSON is the name of its value and never a number: a number that names no
/// value is refused, not printed.
#[test]
fn an_enum_prints_as_its_name_and_never_as_a_number() {
    let known = v1::Known {
        presence: v1::Presence::Held as i32,
        ..Default::default()
    };
    let json = serde_json::to_value(&known).unwrap();
    assert_eq!(json["presence"], "held");
    let unnamed = v1::Known {
        presence: 99,
        ..Default::default()
    };
    assert!(serde_json::to_string(&unnamed).is_err());
    // A repeated one is a list of names, and a word this build does not know reads back as
    // unspecified.
    let status = v1::Status {
        headline_because: vec![v1::HeadlineBecause::Watcher as i32],
        ..Default::default()
    };
    assert_eq!(
        serde_json::to_value(&status).unwrap()["headline_because"],
        serde_json::json!(["watcher"])
    );
    let read: v1::Status =
        serde_json::from_str(r#"{"headline_because": ["watcher", "added_later"]}"#).unwrap();
    assert_eq!(
        read.headline_because,
        [v1::HeadlineBecause::Watcher as i32, 0]
    );
    let unnamed = v1::Status {
        headline_because: vec![99],
        ..Default::default()
    };
    assert!(serde_json::to_string(&unnamed).is_err());
}

/// A reader built before reason 7 (`HEADLINE_BECAUSE_EVALUATOR`) was added still reads `in_part`
/// with a reason it cannot name, in both JSON and binary protobuf, and never calm.
#[test]
fn a_reader_that_does_not_know_reason_seven_still_reads_in_part() {
    use prost::Message;
    let status = v1::Status {
        format: 1,
        headline: v1::Headline::InPart as i32,
        headline_because: vec![v1::HeadlineBecause::Evaluator as i32],
        event_level: Some(v1::EventLevel {
            state: v1::CollectorState::Running as i32,
            evaluator_state: Some(v1::EvaluatorState::Behind as i32),
            evaluator_behind: Some(v1::BehindReason::StoreHeld as i32),
            ..Default::default()
        }),
        ..Default::default()
    };
    let json = serde_json::to_value(&status).unwrap();
    assert_eq!(json["headline"], "in_part");
    assert_eq!(json["headline_because"], serde_json::json!(["evaluator"]));
    assert_eq!(json["event_level"]["evaluator_state"], "behind");
    assert_eq!(json["event_level"]["evaluator_behind"], "store_held");
    assert_eq!(
        json["event_level"]["evaluator_reason_text"],
        serde_json::Value::Null
    );
    // An older JSON reader meets an unknown reason word (`added_later` stands in for `"evaluator"`
    // on a build before 1.53.0): it decodes `in_part` with `unspecified` (0), never empty.
    let older_json = serde_json::to_string(&status)
        .unwrap()
        .replace("\"evaluator\"", "\"added_later\"");
    let read_json: v1::Status = serde_json::from_str(&older_json).unwrap();
    assert_eq!(read_json.headline, v1::Headline::InPart as i32);
    assert_eq!(
        read_json.headline_because,
        [v1::HeadlineBecause::Unspecified as i32]
    );
    // In binary protobuf, a reason number the reader does not know stays in `headline_because`
    // beside `in_part`, never dropped.
    let mut future = status.clone();
    future.headline_because = vec![99];
    let read_proto = v1::Status::decode(future.encode_to_vec().as_slice()).unwrap();
    assert_eq!(read_proto.headline, v1::Headline::InPart as i32);
    assert_eq!(read_proto.headline_because, [99]);
}

/// A failure is never taken for an answer: `Failure` has no `format` and only numbers no answer
/// uses, so read as any answer of the contract, in binary or in JSON, it reads as format 0, which
/// a reader stops at.
#[test]
fn a_failure_read_as_any_answer_reads_format_zero() {
    use prost::Message;
    let failure = v1::Failure {
        operation: "project".to_string(),
        ok: false,
        errors: vec![v1::Error {
            code: "several_programs".to_string(),
            message: "invented".to_string(),
            example: Some("immunity project <id> --json".to_string()),
            detail_text: Some("invented detail".to_string()),
            ids_text: vec!["checkout:machine:mac/dev/Shop".to_string()],
            outcome: Some("store_busy".to_string()),
            cause: Some("access_denied".to_string()),
            recovery: Some("retry".to_string()),
        }],
    };
    let binary = failure.encode_to_vec();
    let json = serde_json::to_string(&failure).unwrap();
    macro_rules! reads_format_zero {
        ($($answer:ty),*) => {$(
            let decoded = <$answer>::decode(binary.as_slice()).unwrap();
            assert_eq!(decoded.format, 0, "{}", stringify!($answer));
            let parsed: $answer = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed.format, 0, "{}", stringify!($answer));
        )*};
    }
    reads_format_zero!(
        v1::Known,
        v1::Matches,
        v1::Findings,
        v1::Finding,
        v1::VerdictRecorded,
        v1::Status,
        v1::Rules,
        v1::Replay,
        v1::Vulnerabilities,
        v1::Vulnerability,
        v1::Statements,
        v1::StatementMade,
        v1::Sample,
        v1::Service,
        v1::Reset,
        v1::History
    );
    assert_eq!(v1::Failure::decode(binary.as_slice()).unwrap(), failure);
}

/// Unknown is never zero and never false, in the schema itself: in a message that names what it
/// could not compute, a count or a boolean is `optional`, or sits in a message of its own that is
/// absent, so that one not computed cannot be read as a counted 0 or a `false`, in binary or in
/// JSON. Only what every answer knows whatever the store holds is plain: its format, when it was
/// made, and whether the run lock is held.
#[test]
fn beside_not_computed_a_count_or_a_boolean_is_optional_or_in_a_message_of_its_own() {
    const ALWAYS_KNOWN: [&str; 3] = ["format", "answered_at", "running"];
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fds = protox::compile(SCHEMA, [root.join("contract")]).expect("the schema compiles");
    let required = ["Status", "Rules", "Vulnerabilities", "Vulnerability"];
    let mut seen = std::collections::BTreeSet::new();
    for m in fds.file.iter().flat_map(|f| &f.message_type) {
        if !m.field.iter().any(|f| f.name() == "not_computed") {
            continue;
        }
        seen.insert(m.name());
        for f in &m.field {
            let scalar = !matches!(
                f.r#type(),
                Type::Message | Type::String | Type::Bytes | Type::Enum
            );
            if scalar && f.label() != Label::Repeated && !ALWAYS_KNOWN.contains(&f.name()) {
                assert!(
                    f.proto3_optional(),
                    "{}.{} sits beside not_computed and is neither optional nor in a message of its own",
                    m.name(),
                    f.name()
                );
            }
        }
    }
    for name in required {
        assert!(seen.contains(name), "{name} has no not_computed field");
    }
}
