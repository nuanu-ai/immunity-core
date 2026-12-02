//! Promises about the stores of published formats, kept in `tests/stores` as SQLite's text dump
//! of a store of each, with the findings it lists beside it.

use super::*;

/// The time the findings beside the fixture of format 11 were listed at, 2026-10-07T10:00:00Z.
const FORMAT_11_LISTED_AT: i64 = 1_791_367_200;

/// A store at `path` made from `dump` with the SQLite this build bundles, in write-ahead mode,
/// which a dump does not keep.
fn loaded(dump: &str, path: &Path) {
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
    loaded(include_str!("../../../tests/stores/format-11.sql"), &path);
    let conn = open(&path).unwrap();
    let listed = crate::finding_answer::list(&conn, FORMAT_11_LISTED_AT).unwrap();
    let beside: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/stores/format-11.findings.json"
    ))
    .unwrap();
    assert_eq!(serde_json::to_value(&listed).unwrap(), beside);
}
