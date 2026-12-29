//! Promises about the stores of published formats, kept in `tests/stores` as SQLite's text dump
//! of a store of each, with the findings it lists beside it.

use super::*;
use rusqlite::types::Value;
use std::collections::{BTreeMap, BTreeSet};

/// One row of a table, keyed by column name.
pub(super) type Row = BTreeMap<String, Value>;
/// A table's column names and sorted rows.
type Table = (BTreeSet<String>, Vec<Row>);
/// Every table of a store, with its columns and rows.
type Snapshot = BTreeMap<String, Table>;

/// One difference a migration step from format 11 is allowed to make to the fixture: a table, a
/// column and what becomes of the old values (or a table added or removed). Any row or value that
/// differs without an entry here fails the test.
#[allow(dead_code)] // Variants wait for the first real step that needs them.
#[derive(Clone)]
pub(super) enum Difference {
    /// A column added to `table`, with the value each existing row takes from its old row.
    AddColumn(&'static str, &'static str, fn(&Row) -> Value),
    /// The rows of `rule_line` with a word in `not_judged` gone and counted by it in columns added
    /// to `event_total`, and the column gone.
    CountNotJudged,
    /// A column removed from `table`.
    DropColumn(&'static str, &'static str),
    /// Values of `column` in `table` replaced by the function of each old row.
    ChangeColumn(&'static str, &'static str, fn(&Row) -> Value),
    /// A new table added by the step, with its columns and rows derived from the old snapshot.
    AddTable(
        &'static str,
        &'static [&'static str],
        fn(&Snapshot) -> Vec<Row>,
    ),
    /// A table removed by the step.
    DropTable(&'static str),
    /// A table replaced in place, with its new columns and rows derived from its old ones.
    ReplaceTable(
        &'static str,
        &'static [&'static str],
        fn(&Table) -> Vec<Row>,
    ),
}

/// How format 13's migration step turns format 12's single-row `event_files` into one row per
/// file kind.
pub(super) fn event_files_12_to_13(old: &Table) -> Vec<Row> {
    let mut out = Vec::new();
    for row in &old.1 {
        let collected = row.get("collected").cloned().unwrap();
        let why = row.get("why").cloned().unwrap();
        let last_create = row.get("last_create").cloned().unwrap();
        let last_rename = row.get("last_rename").cloned().unwrap();
        let rare_why = match (&collected, &why) {
            (Value::Integer(0), Value::Text(w)) if w != crate::events::STARTS_ONLY => {
                Value::Text(w.clone())
            }
            _ => Value::Text(crate::events::KIND_NOT_COLLECTED.to_string()),
        };
        for (kind, col, w, seq) in [
            ("create", collected.clone(), why.clone(), last_create),
            ("rename", collected, why, last_rename),
            (
                "deleteextattr",
                Value::Integer(0),
                rare_why.clone(),
                Value::Null,
            ),
            (
                "gatekeeper_user_override",
                Value::Integer(0),
                rare_why,
                Value::Null,
            ),
        ] {
            let mut r = Row::new();
            r.insert("kind".to_string(), Value::Text(kind.to_string()));
            r.insert("collected".to_string(), col);
            r.insert("why".to_string(), w);
            r.insert("last_seq".to_string(), seq);
            out.push(r);
        }
    }
    out
}

/// Each difference a step from format 11 to this build's format is allowed to make to the
/// fixture's tables, columns and values.
const FORMAT_11_ALLOWED: &[Difference] = &[
    Difference::AddColumn("rule_line", "responsible_program", |_| Value::Null),
    Difference::AddColumn("rule_evidence", "responsible_program", |_| Value::Null),
    Difference::ReplaceTable(
        "event_files",
        &["kind", "collected", "why", "last_seq"],
        event_files_12_to_13,
    ),
    Difference::AddColumn("rule_file_evidence", "attribute", |_| Value::Null),
    Difference::AddColumn("event_level", "last_run", |_| Value::Null),
];

/// Each difference a step from format 12 to this build's format is allowed to make to the
/// fixture's tables, columns and values.
const FORMAT_12_ALLOWED: &[Difference] = &[
    Difference::ReplaceTable(
        "event_files",
        &["kind", "collected", "why", "last_seq"],
        event_files_12_to_13,
    ),
    Difference::AddColumn("rule_file_evidence", "attribute", |_| Value::Null),
    Difference::AddColumn("event_level", "last_run", |_| Value::Null),
];

/// Each difference a step from format 13 to this build's format is allowed to make to the
/// fixture's tables, columns and values.
const FORMAT_13_ALLOWED: &[Difference] =
    &[Difference::AddColumn("event_level", "last_run", |_| {
        Value::Null
    })];

/// Each difference the step from format 16 to format 17 is allowed to make, of a store of any older
/// format too.
const TO_17: &[Difference] = &[
    Difference::AddColumn("event_count", "forks_lost", |_| Value::Integer(0)),
    Difference::AddColumn("event_total", "forks_lost", |_| Value::Integer(0)),
    Difference::AddColumn("event_total", "parents_forked", |_| Value::Integer(0)),
    Difference::AddColumn("rule_line", "parent_pid", |_| Value::Null),
    Difference::AddColumn("rule_line", "parent_pid_version", |_| Value::Null),
    Difference::AddColumn("event_files", "passed", |_| Value::Integer(0)),
    Difference::AddColumn("event_marks", "passed", |_| Value::Integer(0)),
];

/// Each difference the step from format 17 to format 18 is allowed to make, of a store of any older
/// format too.
pub(super) const TO_18: &[Difference] = &[Difference::CountNotJudged];

/// Each difference the step from format 18 to format 19 is allowed to make, of a store of any older
/// format too.
pub(super) const TO_19: &[Difference] = &[
    Difference::AddColumn("event_count", "ended_at_bound", |_| Value::Integer(0)),
    Difference::AddColumn("event_total", "ended_at_bound", |_| Value::Integer(0)),
];

fn sort_rows(rows: &mut [Row]) {
    rows.sort_by_cached_key(|row| format!("{row:?}"));
}

/// Every table of `conn` and `sqlite_sequence`, with their column names and sorted rows.
fn snapshot(conn: &Connection) -> Snapshot {
    let mut tables = super::migration::columns(conn);
    tables.insert(
        "sqlite_sequence".to_string(),
        vec!["name".to_string(), "seq".to_string()],
    );
    tables
        .into_iter()
        .map(|(table, names)| {
            let sql = format!("SELECT {} FROM {table}", names.join(", "));
            let mut got: Vec<Row> = conn
                .prepare(&sql)
                .unwrap()
                .query_map([], |r| {
                    let mut row = Row::new();
                    for (i, col) in names.iter().enumerate() {
                        row.insert(col.clone(), r.get(i)?);
                    }
                    Ok(row)
                })
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            sort_rows(&mut got);
            (table, (names.into_iter().collect(), got))
        })
        .collect()
}

fn apply(snap: &mut Snapshot, allowed: &[Difference]) {
    for diff in allowed {
        match diff {
            Difference::AddColumn(table, col, value) => {
                let (cols, rows) = snap
                    .get_mut(*table)
                    .unwrap_or_else(|| panic!("no table {table}"));
                assert!(cols.insert((*col).to_string()), "{table}.{col} exists");
                for row in rows {
                    let v = value(row);
                    row.insert((*col).to_string(), v);
                }
            }
            Difference::CountNotJudged => {
                let (cols, rows) = snap.get_mut("rule_line").unwrap();
                assert!(cols.remove("not_judged"));
                let mut words = Vec::new();
                rows.retain_mut(|row| match row.remove("not_judged") {
                    Some(Value::Text(word)) => {
                        words.push(word);
                        false
                    }
                    _ => true,
                });
                let (cols, rows) = snap.get_mut("event_total").unwrap();
                for why in ["parent", "effective_parent", "signer", "connection"] {
                    let n = words.iter().filter(|w| **w == format!("{why}_not_known"));
                    let n = Value::Integer(n.count() as i64);
                    let col = format!("not_judged_{why}");
                    for row in rows.iter_mut() {
                        row.insert(col.clone(), n.clone());
                    }
                    assert!(cols.insert(col));
                }
            }
            Difference::DropColumn(table, col) => {
                let (cols, rows) = snap
                    .get_mut(*table)
                    .unwrap_or_else(|| panic!("no table {table}"));
                assert!(cols.remove(*col), "{table}.{col} absent");
                for row in rows {
                    row.remove(*col);
                }
            }
            Difference::ChangeColumn(table, col, map) => {
                let (cols, rows) = snap
                    .get_mut(*table)
                    .unwrap_or_else(|| panic!("no table {table}"));
                assert!(cols.contains(*col), "{table}.{col} absent");
                for row in rows {
                    let v = map(row);
                    row.insert((*col).to_string(), v);
                }
            }
            Difference::AddTable(table, cols, rows) => {
                assert!(!snap.contains_key(*table), "table {table} exists");
                let built = rows(snap);
                let cols: BTreeSet<String> = cols.iter().map(|c| (*c).to_string()).collect();
                snap.insert((*table).to_string(), (cols, built));
            }
            Difference::DropTable(table) => {
                assert!(snap.remove(*table).is_some(), "no table {table}");
            }
            Difference::ReplaceTable(table, cols, rows) => {
                let old = snap
                    .get(*table)
                    .unwrap_or_else(|| panic!("no table {table}"));
                let built = rows(old);
                let cols: BTreeSet<String> = cols.iter().map(|c| (*c).to_string()).collect();
                snap.insert((*table).to_string(), (cols, built));
            }
        }
    }
    for (_, rows) in snap.values_mut() {
        sort_rows(rows);
    }
}

/// Opens the store at `path` (of format `from`) with `plan` and checks that every table, column
/// and row matches what `path` held before, with only the differences `allowed` states (plus,
/// when `plan` migrates to a newer format, `meta.format_version`, the `migrated` journal entry,
/// `journal`'s counter in `sqlite_sequence`, and newly seeded vocabulary rows).
pub(super) fn assert_carried(path: &Path, from: u32, plan: &migrate::Plan, allowed: &[Difference]) {
    let (mut expected, migrated) = {
        let conn = Connection::open(path).unwrap();
        let migrated =
            plan.version > from || plan.draft_step(from, &shape(&conn).unwrap()).is_some();
        (snapshot(&conn), migrated)
    };
    drop(read_only(path, plan, false).unwrap());
    let after = snapshot(&Connection::open(path).unwrap());
    apply(&mut expected, allowed);

    if migrated {
        // `meta.format_version` moves from `from` to `plan.version`; every other meta row stays.
        let (_, meta_rows) = expected.get_mut("meta").unwrap();
        for row in meta_rows.iter_mut() {
            if row.get("key") == Some(&Value::Text("format_version".to_string())) {
                row.insert("value".to_string(), Value::Text(plan.version.to_string()));
            }
        }
        sort_rows(meta_rows);
        // The `migrated` journal entry advances `journal`'s rowid counter by one.
        let (_, seq_rows) = expected.get_mut("sqlite_sequence").unwrap();
        for row in seq_rows.iter_mut() {
            if row.get("name") == Some(&Value::Text("journal".to_string()))
                && let Some(Value::Integer(n)) = row.get("seq")
            {
                row.insert("seq".to_string(), Value::Integer(n + 1));
            }
        }
        sort_rows(seq_rows);
    }

    let expected_tables: Vec<&String> = expected.keys().collect();
    let after_tables: Vec<&String> = after.keys().collect();
    assert_eq!(after_tables, expected_tables, "tables differ");

    // Vocabulary that a fresh store seeds, only needed when a migration ran `seed`.
    let fresh_vocab = migrated.then(|| {
        let fresh = crate::common::Scratch::new("carried-vocab");
        let other = fresh.join("store.db");
        drop(open_or_make(&other).unwrap());
        snapshot(&Connection::open(&other).unwrap())
    });

    for (table, (exp_cols, exp_rows)) in &expected {
        let (got_cols, got_rows) = &after[table];
        assert_eq!(got_cols, exp_cols, "columns differ in {table}");
        if migrated && table == "journal" {
            let mut extra = Vec::new();
            let mut kept = Vec::new();
            for row in got_rows {
                if exp_rows.contains(row) {
                    kept.push(row.clone());
                } else {
                    extra.push(row);
                }
            }
            assert_eq!(&kept, exp_rows, "journal lost or altered an old row");
            assert_eq!(
                extra.len(),
                1,
                "expected one migrated journal row: {extra:?}"
            );
            let added = extra[0];
            assert_eq!(added.get("entry"), Some(&Value::Text("migrated".into())));
            assert_eq!(added.get("run_id"), Some(&Value::Text("migration".into())));
            assert_eq!(
                added.get("text"),
                Some(&Value::Text(format!(
                    "from format {from} to format {}",
                    plan.version
                )))
            );
            continue;
        }
        if migrated && super::migration::VOCABULARY_TABLES.contains(&table.as_str()) {
            let (_, seeded) = &fresh_vocab.as_ref().unwrap()[table];
            let mut kept = Vec::new();
            for row in got_rows {
                if exp_rows.contains(row) {
                    kept.push(row.clone());
                } else {
                    assert!(
                        seeded.contains(row),
                        "unexpected row added to vocabulary {table}: {row:?}"
                    );
                }
            }
            assert_eq!(&kept, exp_rows, "vocabulary {table} lost or altered a row");
            continue;
        }
        assert_eq!(got_rows, exp_rows, "rows differ in {table}");
    }
}

/// The time the findings beside the fixtures were listed at, 2026-10-07T10:00:00Z.
const FORMAT_11_LISTED_AT: i64 = 1_791_367_200;

/// The fixture of format 11, the format release 0.4.0 carries.
pub(super) const FORMAT_11: &str = include_str!("../../../tests/stores/format-11.sql");

/// What `immunity findings --json` printed on it at `FORMAT_11_LISTED_AT`.
const FORMAT_11_FINDINGS: &str = include_str!("../../../tests/stores/format-11.findings.json");

/// The fixture of format 12, the format release 0.4.2 (`1be8208`) carries.
pub(super) const FORMAT_12: &str = include_str!("../../../tests/stores/format-12.sql");

/// What `immunity findings --json` printed on it at `FORMAT_11_LISTED_AT`.
const FORMAT_12_FINDINGS: &str = include_str!("../../../tests/stores/format-12.findings.json");

/// The fixture of format 13.
pub(super) const FORMAT_13: &str = include_str!("../../../tests/stores/format-13.sql");

/// What `immunity findings --json` printed on it at `FORMAT_11_LISTED_AT`.
const FORMAT_13_FINDINGS: &str = include_str!("../../../tests/stores/format-13.findings.json");

/// The fixture of format 14.
pub(super) const FORMAT_14: &str = include_str!("../../../tests/stores/format-14.sql");

/// What `immunity findings --json` printed on it at `FORMAT_11_LISTED_AT`.
const FORMAT_14_FINDINGS: &str = include_str!("../../../tests/stores/format-14.findings.json");

/// The fixture of format 15.
pub(super) const FORMAT_15: &str = include_str!("../../../tests/stores/format-15.sql");

/// What `immunity findings --json` printed on it at `FORMAT_11_LISTED_AT`.
const FORMAT_15_FINDINGS: &str = include_str!("../../../tests/stores/format-15.findings.json");

/// The fixture of format 16.
pub(super) const FORMAT_16: &str = include_str!("../../../tests/stores/format-16.sql");

/// What `immunity findings --json` printed on it at `FORMAT_11_LISTED_AT`.
const FORMAT_16_FINDINGS: &str = include_str!("../../../tests/stores/format-16.findings.json");

/// The fixture of format 17.
pub(super) const FORMAT_17: &str = include_str!("../../../tests/stores/format-17.sql");

/// The fixture of format 18.
pub(super) const FORMAT_18: &str = include_str!("../../../tests/stores/format-18.sql");

/// The draft of format 12 that packages carried before `143f2b5` added `journal_entry_seq`: the
/// fixture of format 12 without that index. The draft and the release differ in nothing else,
/// and the test of the registered shapes holds this store to the hash the draft's builds made.
pub(super) fn format_12_draft() -> String {
    let index = "CREATE INDEX journal_entry_seq ON journal (entry, seq);\n";
    assert_eq!(FORMAT_12.matches(index).count(), 1);
    FORMAT_12.replace(index, "")
}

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

/// The findings of the store as the files beside the fixtures give them, written before
/// `ListedFinding` had `tool`.
fn listed_before_tool(conn: &Connection) -> crate::contract::v1::Findings {
    let mut listed = crate::finding_answer::list(conn, FORMAT_11_LISTED_AT).unwrap();
    for f in &mut listed.findings {
        f.tool = None;
    }
    listed
}

#[test]
fn migrating_format_11_preserves_every_finding_the_release_listed() {
    let dir = crate::common::Scratch::new("format-11");
    let path = dir.join("store.db");
    loaded(FORMAT_11, &path);
    let conn = open(&path).unwrap();
    let mut listed = listed_before_tool(&conn);
    // Fields added to `ListedFinding` after 0.4.0 wrote the fixture beside it.
    for f in &mut listed.findings {
        f.project_text = None;
        f.no_longer_found = None;
        f.no_longer_found_at = None;
    }
    let mut beside: crate::contract::v1::Findings =
        serde_json::from_str(FORMAT_11_FINDINGS).unwrap();
    assert!(beside.findings.iter().any(|f| {
        f.finding
            .as_ref()
            .is_some_and(|f| f.urgent && f.state() == crate::contract::v1::FindingState::Open)
    }));
    // Opening migrated format 11 to format 12, which appended the one `migrated` journal entry.
    beside.journal_seq += 1;
    assert_eq!(listed, beside);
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
    for (format, hashed, _) in migrate::DRAFTS {
        assert_eq!(
            *format, 12,
            "a draft of another format needs its own store here"
        );
        let dir = crate::common::Scratch::new("published-draft");
        let path = dir.join("store.db");
        loaded(&format_12_draft(), &path);
        let conn = Connection::open(&path).unwrap();
        assert_eq!(migrate::hash(&shape(&conn).unwrap()), *hashed, "draft");
    }
}

#[test]
fn the_fixture_of_format_11_keeps_every_row_of_every_table_under_this_build_s_plan() {
    let dir = crate::common::Scratch::new("format-11-real-plan");
    let path = dir.join("store.db");
    loaded(FORMAT_11, &path);
    assert_carried(
        &path,
        11,
        &migrate::this(),
        &[FORMAT_11_ALLOWED, TO_17, TO_18, TO_19].concat(),
    );
}

#[test]
fn the_fixture_of_format_12_migrates_to_format_19_keeps_every_row_and_lists_its_findings() {
    let dir = crate::common::Scratch::new("format-12");
    let path = dir.join("store.db");
    loaded(FORMAT_12, &path);
    let registered = migrate::PUBLISHED
        .iter()
        .find_map(|(f, h)| (*f == 12).then_some(*h))
        .unwrap();
    let conn = Connection::open(&path).unwrap();
    assert_eq!(migrate::hash(&shape(&conn).unwrap()), registered);
    drop(conn);

    assert_carried(
        &path,
        12,
        &migrate::this(),
        &[FORMAT_12_ALLOWED, TO_17, TO_18, TO_19].concat(),
    );
    let conn = open(&path).unwrap();
    let listed = listed_before_tool(&conn);
    let mut beside: crate::contract::v1::Findings =
        serde_json::from_str(FORMAT_12_FINDINGS).unwrap();
    beside.journal_seq += 1;
    assert_eq!(listed, beside);
}

#[test]
fn a_format_12_store_migrated_to_format_13_carries_its_file_state_and_never_claims_the_new_kinds() {
    let read_files = |conn: &Connection| -> Vec<(String, i64, Option<String>, Option<i64>)> {
        conn.prepare("SELECT kind, collected, why, last_seq FROM event_files ORDER BY kind")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };

    // Earlier collector (`collected = 1` in format 12): `create` and `rename` stay collected with
    // their sequence numbers, while `deleteextattr` and `gatekeeper_user_override` are not claimed.
    let dir = crate::common::Scratch::new("format-12-earlier-collector");
    let path = dir.join("store.db");
    loaded(FORMAT_12, &path);
    let conn = open(&path).unwrap();
    assert_eq!(
        read_files(&conn),
        vec![
            ("create".into(), 1, None, Some(2)),
            (
                "deleteextattr".into(),
                0,
                Some(crate::events::KIND_NOT_COLLECTED.into()),
                None
            ),
            (
                "gatekeeper_user_override".into(),
                0,
                Some(crate::events::KIND_NOT_COLLECTED.into()),
                None
            ),
            ("rename".into(), 1, None, None),
        ]
    );
    drop(conn);

    // Starts-only collector (`collected = 0, why = STARTS_ONLY`): `create` and `rename` keep
    // `STARTS_ONLY` and the two new kinds get `KIND_NOT_COLLECTED`.
    let dir = crate::common::Scratch::new("format-12-starts-only");
    let path = dir.join("store.db");
    loaded(FORMAT_12, &path);
    writer(&path)
        .unwrap()
        .execute(
            "UPDATE event_files SET collected = 0, why = ?1, last_create = NULL, last_rename = 7",
            [crate::events::STARTS_ONLY],
        )
        .unwrap();
    let conn = open(&path).unwrap();
    assert_eq!(
        read_files(&conn),
        vec![
            (
                "create".into(),
                0,
                Some(crate::events::STARTS_ONLY.into()),
                None
            ),
            (
                "deleteextattr".into(),
                0,
                Some(crate::events::KIND_NOT_COLLECTED.into()),
                None
            ),
            (
                "gatekeeper_user_override".into(),
                0,
                Some(crate::events::KIND_NOT_COLLECTED.into()),
                None
            ),
            (
                "rename".into(),
                0,
                Some(crate::events::STARTS_ONLY.into()),
                Some(7)
            ),
        ]
    );
    drop(conn);

    // Replaced daemon (`collected = 0, why = REPLACED`): all four kinds carry `REPLACED`.
    let dir = crate::common::Scratch::new("format-12-replaced");
    let path = dir.join("store.db");
    loaded(FORMAT_12, &path);
    writer(&path)
        .unwrap()
        .execute(
            "UPDATE event_files SET collected = 0, why = ?1",
            [crate::events::REPLACED],
        )
        .unwrap();
    let conn = open(&path).unwrap();
    assert_eq!(
        read_files(&conn),
        vec![
            (
                "create".into(),
                0,
                Some(crate::events::REPLACED.into()),
                Some(2)
            ),
            (
                "deleteextattr".into(),
                0,
                Some(crate::events::REPLACED.into()),
                None
            ),
            (
                "gatekeeper_user_override".into(),
                0,
                Some(crate::events::REPLACED.into()),
                None
            ),
            (
                "rename".into(),
                0,
                Some(crate::events::REPLACED.into()),
                None
            ),
        ]
    );
}

#[test]
fn the_fixture_of_format_12_draft_migrates_to_format_19_keeps_every_row_and_lists_its_findings() {
    let dir = crate::common::Scratch::new("format-12-draft");
    let path = dir.join("store.db");
    loaded(&format_12_draft(), &path);
    assert_carried(
        &path,
        12,
        &migrate::this(),
        &[FORMAT_12_ALLOWED, TO_17, TO_18, TO_19].concat(),
    );

    let conn = open(&path).unwrap();
    assert_eq!(differs(expected(), &shape(&conn).unwrap()), None);
    let listed = listed_before_tool(&conn);
    let mut beside: crate::contract::v1::Findings =
        serde_json::from_str(FORMAT_12_FINDINGS).unwrap();
    beside.journal_seq += 1;
    assert_eq!(listed, beside);
}

#[test]
fn the_fixture_of_format_13_migrates_to_format_19_keeps_every_row_held_numbers_and_unknown_run() {
    let dir = crate::common::Scratch::new("format-13");
    let path = dir.join("store.db");
    loaded(FORMAT_13, &path);
    let registered = migrate::PUBLISHED
        .iter()
        .find_map(|(f, h)| (*f == 13).then_some(*h))
        .unwrap();
    let conn = Connection::open(&path).unwrap();
    assert_eq!(migrate::hash(&shape(&conn).unwrap()), registered);
    drop(conn);

    assert_carried(
        &path,
        13,
        &migrate::this(),
        &[FORMAT_13_ALLOWED, TO_17, TO_18, TO_19].concat(),
    );
    let conn = open(&path).unwrap();
    let (last_seq, last_run): (Option<i64>, Option<i64>) = conn
        .query_row(
            "SELECT last_seq, last_run FROM event_level WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(last_seq, Some(1));
    assert_eq!(last_run, None);
    let file_seqs: Vec<(String, Option<i64>)> = conn
        .prepare("SELECT kind, last_seq FROM event_files ORDER BY kind")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        file_seqs,
        vec![
            ("create".into(), Some(2)),
            ("deleteextattr".into(), Some(5)),
            ("gatekeeper_user_override".into(), Some(1)),
            ("rename".into(), None),
        ]
    );
    let listed = listed_before_tool(&conn);
    let mut beside: crate::contract::v1::Findings =
        serde_json::from_str(FORMAT_13_FINDINGS).unwrap();
    beside.journal_seq += 1;
    assert_eq!(listed, beside);
}

#[test]
fn the_fixture_of_format_14_migrates_to_format_19_keeps_every_row_and_lists_its_findings() {
    let dir = crate::common::Scratch::new("format-14");
    let path = dir.join("store.db");
    loaded(FORMAT_14, &path);
    assert_carried(&path, 14, &migrate::this(), &[TO_17, TO_18, TO_19].concat());
    let conn = open(&path).unwrap();
    let last_run: Option<i64> = conn
        .query_row("SELECT last_run FROM event_level WHERE id = 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(last_run, Some(20261007084500));
    let listed = listed_before_tool(&conn);
    let mut beside: crate::contract::v1::Findings =
        serde_json::from_str(FORMAT_14_FINDINGS).unwrap();
    beside.journal_seq += 1;
    assert_eq!(listed, beside);
}

#[test]
fn the_fixture_of_format_15_migrates_to_format_19_keeps_every_row_and_lists_its_findings() {
    let dir = crate::common::Scratch::new("format-15");
    let path = dir.join("store.db");
    loaded(FORMAT_15, &path);
    assert_carried(&path, 15, &migrate::this(), &[TO_17, TO_18, TO_19].concat());
    let conn = open(&path).unwrap();
    let listed = listed_before_tool(&conn);
    let mut beside: crate::contract::v1::Findings =
        serde_json::from_str(FORMAT_15_FINDINGS).unwrap();
    beside.journal_seq += 1;
    assert_eq!(listed, beside);
}

#[test]
fn the_fixture_of_format_16_migrates_to_format_19_keeps_every_row_and_lists_its_findings() {
    let dir = crate::common::Scratch::new("format-16");
    let path = dir.join("store.db");
    loaded(FORMAT_16, &path);
    assert_carried(&path, 16, &migrate::this(), &[TO_17, TO_18, TO_19].concat());
    let conn = open(&path).unwrap();
    let listed = crate::finding_answer::list(&conn, FORMAT_11_LISTED_AT).unwrap();
    let mut beside: crate::contract::v1::Findings =
        serde_json::from_str(FORMAT_16_FINDINGS).unwrap();
    beside.journal_seq += 1;
    assert_eq!(listed, beside);
}

#[test]
fn the_fixture_of_format_17_migrates_to_format_19_keeps_every_row_and_lists_its_findings() {
    let dir = crate::common::Scratch::new("format-17");
    let path = dir.join("store.db");
    loaded(FORMAT_17, &path);
    assert_carried(&path, 17, &migrate::this(), &[TO_18, TO_19].concat());
    let conn = open(&path).unwrap();
    let listed = crate::finding_answer::list(&conn, FORMAT_11_LISTED_AT).unwrap();
    let mut beside: crate::contract::v1::Findings = serde_json::from_str(include_str!(
        "../../../tests/stores/format-17.findings.json"
    ))
    .unwrap();
    beside.journal_seq += 1;
    assert_eq!(listed, beside);
}

#[test]
fn the_fixture_of_format_18_migrates_to_format_19_keeps_every_row_and_lists_its_findings() {
    let dir = crate::common::Scratch::new("format-18");
    let path = dir.join("store.db");
    loaded(FORMAT_18, &path);
    assert_carried(&path, 18, &migrate::this(), TO_19);
    let conn = open(&path).unwrap();
    let listed = crate::finding_answer::list(&conn, FORMAT_11_LISTED_AT).unwrap();
    let mut beside: crate::contract::v1::Findings = serde_json::from_str(include_str!(
        "../../../tests/stores/format-18.findings.json"
    ))
    .unwrap();
    beside.journal_seq += 1;
    assert_eq!(listed, beside);
}

#[test]
fn the_fixture_of_format_19_opens_with_no_change_and_lists_its_findings() {
    let dir = crate::common::Scratch::new("format-19");
    let path = dir.join("store.db");
    loaded(include_str!("../../../tests/stores/format-19.sql"), &path);
    assert_carried(&path, 19, &migrate::this(), &[]);
    let conn = open(&path).unwrap();
    let listed = crate::finding_answer::list(&conn, FORMAT_11_LISTED_AT).unwrap();
    let beside: crate::contract::v1::Findings = serde_json::from_str(include_str!(
        "../../../tests/stores/format-19.findings.json"
    ))
    .unwrap();
    assert_eq!(listed, beside);
}

/// The numbers of the matches, the largest number given, the largest that went, and the totals of
/// pairs not judged by why, `None` for a store that counted nothing.
type Record = (Vec<i64>, i64, i64, Option<[i64; 4]>);

fn record_of(conn: &Connection) -> Record {
    let one = |sql: &str| conn.query_row(sql, [], |r| r.get(0)).unwrap();
    let matches = (conn
        .prepare("SELECT seq FROM rule_line ORDER BY seq")
        .unwrap())
    .query_map([], |r| r.get(0))
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap();
    let totals = conn.query_row(
        "SELECT not_judged_parent, not_judged_effective_parent, not_judged_signer,
                not_judged_connection FROM event_total",
        [],
        |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?]),
    );
    (
        matches,
        one("SELECT seq FROM sqlite_sequence WHERE name = 'rule_line'"),
        one("SELECT removed_seq FROM event_level"),
        totals.optional().unwrap(),
    )
}

#[test]
fn a_store_of_format_17_keeps_its_matches_numbers_and_counts_each_pair_not_judged_by_why() {
    let migrated = |before: &str| {
        let dir = crate::common::Scratch::new("format-17-not-judged");
        let path = dir.join("store.db");
        loaded(FORMAT_17, &path);
        writer(&path).unwrap().execute_batch(before).unwrap();
        record_of(&open(&path).unwrap())
    };
    assert_eq!(migrated(""), (vec![12, 18], 23, 5, Some([16, 0, 0, 0])));
    // Each reason goes to its own total, whether or not this build ships the rule.
    let of_each = migrated(
        "UPDATE rule_line SET not_judged = 'effective_parent_not_known' WHERE seq IN (6, 7);
         UPDATE rule_line SET not_judged = 'signer_not_known' WHERE seq IN (8, 9, 10);
         UPDATE rule_line SET not_judged = 'connection_not_known', rule = 'elastic:not-shipped'
             WHERE seq = 11",
    );
    assert_eq!(of_each, (vec![12, 18], 23, 5, Some([10, 2, 3, 1])));
    // A store that counted nothing stays without a row, unless it holds pairs to count.
    let none = migrated("DELETE FROM event_total; DELETE FROM rule_line WHERE not_judged NOT NULL");
    assert_eq!(none, (vec![12, 18], 23, 5, None));
    let rows_alone = migrated("DELETE FROM event_total");
    assert_eq!(rows_alone, (vec![12, 18], 23, 5, Some([16, 0, 0, 0])));
}

/// Which numberings had passed an unreadable line waiting for a gap was not kept before format 17,
/// so none is carried: a loss read after the update is counted.
#[test]
fn an_unreadable_line_waiting_from_before_format_17_hides_no_loss_after_it() {
    let dir = crate::common::Scratch::new("format-16-marks");
    let path = dir.join("store.db");
    loaded(FORMAT_16, &path);
    let conn = Connection::open(&path).unwrap();
    conn.execute("UPDATE event_marks SET pending = 3", [])
        .unwrap();
    drop(conn);
    let pending: i64 = (open(&path).unwrap())
        .query_row("SELECT pending FROM event_marks", [], |r| r.get(0))
        .unwrap();
    assert_eq!(pending, 0);
}
