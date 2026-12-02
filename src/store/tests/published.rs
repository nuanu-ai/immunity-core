//! Promises about the stores of published formats, kept in `tests/stores` as SQLite's text dump
//! of a store of each, with the findings it lists beside it.

use super::*;

/// The time the findings beside the fixture of format 11 were listed at, 2026-10-07T10:00:00Z.
const FORMAT_11_LISTED_AT: i64 = 1_791_367_200;

/// The fixture of format 11, the format release 0.4.0 carries.
pub(super) const FORMAT_11: &str = include_str!("../../../tests/stores/format-11.sql");

/// What `immunity findings --json` printed on it at `FORMAT_11_LISTED_AT`.
const FORMAT_11_FINDINGS: &str = include_str!("../../../tests/stores/format-11.findings.json");

/// A store at `path` made from `dump` with the SQLite this build bundles, in write-ahead mode,
/// which a dump does not keep.
pub(super) fn loaded(dump: &str, path: &Path) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(dump).unwrap();
    let mode: String = conn
        .pragma_update_and_check(None, "journal_mode", "wal", |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
}

#[test]
fn the_fixture_of_format_11_loads_into_a_store_this_build_opens_and_lists_the_findings_beside_it() {
    let dir = crate::common::Scratch::new("format-11");
    let path = dir.join("store.db");
    loaded(FORMAT_11, &path);
    let conn = open(&path).unwrap();
    let listed = crate::finding_answer::list(&conn, FORMAT_11_LISTED_AT).unwrap();
    let beside: serde_json::Value = serde_json::from_str(FORMAT_11_FINDINGS).unwrap();
    assert_eq!(serde_json::to_value(&listed).unwrap(), beside);
}

#[test]
fn every_published_format_has_its_fixture_and_the_fixture_its_published_shape() {
    // A release made without its format's fixture, or a fixture of another shape than the hash
    // its format is migrated from, fails here.
    for (format, hashed) in migrate::PUBLISHED {
        let dump = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("tests/stores/format-{format}.sql"));
        let dump = std::fs::read_to_string(&dump).unwrap_or_else(|e| panic!("{format}: {e}"));
        let dir = crate::common::Scratch::new("published");
        let path = dir.join("store.db");
        loaded(&dump, &path);
        let conn = Connection::open(&path).unwrap();
        assert_eq!(migrate::hash(&shape(&conn).unwrap()), *hashed, "{format}");
    }
}

#[test]
fn what_the_release_showed_as_needing_a_look_this_build_shows_after_migrating() {
    // No false calm across an update: every finding the release listed, with its state and its
    // levels, is listed after the store is migrated, the open and urgent ones among them.
    let dir = crate::common::Scratch::new("format-11-migrated");
    let path = dir.join("store.db");
    loaded(FORMAT_11, &path);
    drop(opened(&path, &super::migration::plan_12(super::migration::TO_12)).unwrap());
    let conn = Connection::open(&path).unwrap();
    let listed = crate::finding_answer::list(&conn, FORMAT_11_LISTED_AT).unwrap();
    let after = serde_json::to_value(&listed).unwrap();
    let beside: serde_json::Value = serde_json::from_str(FORMAT_11_FINDINGS).unwrap();
    let headers = |v: &serde_json::Value| -> Vec<serde_json::Value> {
        let findings = v["findings"].as_array().unwrap();
        findings.iter().map(|f| f["finding"].clone()).collect()
    };
    let (before, after) = (headers(&beside), headers(&after));
    assert!(before.iter().any(|f| f["urgent"] == true), "{before:?}");
    for finding in &before {
        assert!(after.contains(finding), "{finding}");
    }
}
