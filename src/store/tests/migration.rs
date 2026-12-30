//! Promises of the migration of a store in place (`migrate`). The real steps in `STEPS` bring a
//! store of format 11 through formats 12 to 18 to format 19. The extra step `to_20` here exists
//! only in these tests: it brings format 19 to an invented format 20, with a column added to a
//! table that ends without a table constraint (`event_cap`), one added to a table that ends with
//! one (`threat`), and `event_file`, an AUTOINCREMENT table another table refers to, made again
//! with a column `ADD COLUMN` cannot add.

use super::*;
use migrate::{DRAFTS, PUBLISHED, Plan, STEPS, Step, hash, remake};
use std::collections::BTreeMap;

/// The changes invented format 20 makes to format 19's source, each a text found once in it.
const CHANGES_20: [(&str, &str); 3] = [
    (
        "    why   TEXT      -- the program's words, NULL when it was read\n);",
        "    why   TEXT,     -- the program's words, NULL when it was read\n    noted TEXT\n);",
    ),
    (
        "the list, UTC seconds\n    gone_run      TEXT,\n    PRIMARY KEY",
        "the list, UTC seconds\n    gone_run      TEXT,\n    noted         TEXT,\n    PRIMARY KEY",
    ),
    (
        "    gone   INTEGER NOT NULL   -- it left the folder and was charged then; a note for it is \
         not counted\n);",
        "    gone   INTEGER NOT NULL,  -- it left the folder and was charged then; a note for it is \
         not counted\n    seen   INTEGER NOT NULL\n);",
    ),
];

/// The source of the invented format 20.
fn schema_20() -> String {
    CHANGES_20.iter().fold(schema(), |made, (old, new)| {
        assert_eq!(made.matches(old).count(), 1, "{old}");
        made.replacen(old, new, 1)
    })
}

/// The shape a store of invented format 20 has, made from its source as `expected` is.
fn shape_20() -> &'static Shape {
    static SHAPE: std::sync::OnceLock<Shape> = std::sync::OnceLock::new();
    SHAPE.get_or_init(|| {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(&schema_20()).unwrap();
        shape(&conn).unwrap()
    })
}

/// The statement that makes `table` in `source`, up to its closing `)`.
fn create_of(source: &str, table: &str) -> String {
    let start = source.find(&format!("CREATE TABLE {table} (")).unwrap();
    let end = start + source[start..].find("\n);").unwrap();
    source[start..=end + 1].to_string()
}

/// The real step from format 11 to format 12.
fn real_to_12(tx: &Transaction) -> rusqlite::Result<()> {
    STEPS.iter().find(|(f, _)| *f == 11).unwrap().1(tx)
}

/// The real step from format 12 to format 13.
fn real_to_13(tx: &Transaction) -> rusqlite::Result<()> {
    STEPS.iter().find(|(f, _)| *f == 12).unwrap().1(tx)
}

/// The real step from format 13 to format 14.
fn real_to_14(tx: &Transaction) -> rusqlite::Result<()> {
    STEPS.iter().find(|(f, _)| *f == 13).unwrap().1(tx)
}

/// The real step from format 14 to format 15.
fn real_to_15(tx: &Transaction) -> rusqlite::Result<()> {
    STEPS.iter().find(|(f, _)| *f == 14).unwrap().1(tx)
}

/// The real step from format 15 to format 16.
fn real_to_16(tx: &Transaction) -> rusqlite::Result<()> {
    STEPS.iter().find(|(f, _)| *f == 15).unwrap().1(tx)
}

/// The real step from format 16 to format 17.
fn real_to_17(tx: &Transaction) -> rusqlite::Result<()> {
    STEPS.iter().find(|(f, _)| *f == 16).unwrap().1(tx)
}

/// The real step from format 17 to format 18.
fn real_to_18(tx: &Transaction) -> rusqlite::Result<()> {
    STEPS.iter().find(|(f, _)| *f == 17).unwrap().1(tx)
}

/// The real step from format 18 to format 19.
fn real_to_19(tx: &Transaction) -> rusqlite::Result<()> {
    STEPS.iter().find(|(f, _)| *f == 18).unwrap().1(tx)
}

/// The invented step from format 19 to 20.
fn to_20(tx: &Transaction) -> rusqlite::Result<()> {
    tx.execute_batch(
        "ALTER TABLE event_cap ADD COLUMN noted TEXT;
         ALTER TABLE threat ADD COLUMN noted TEXT;",
    )?;
    let kept = "id, name, inode, head_len, head, offset, ended, gone";
    remake(
        tx,
        "event_file",
        &create_of(&schema_20(), "event_file"),
        &format!("{kept}, seen"),
        &format!("{kept}, 0"),
        "",
    )
}

const TO_20: &[(u32, Step)] = &[
    (11, real_to_12),
    (12, real_to_13),
    (13, real_to_14),
    (14, real_to_15),
    (15, real_to_16),
    (16, real_to_17),
    (17, real_to_18),
    (18, real_to_19),
    (19, to_20),
];

/// A build of format 19 with `steps`.
fn plan_19(steps: &'static [(u32, Step)]) -> Plan<'static> {
    Plan {
        steps,
        ..migrate::this()
    }
}

/// A build of invented format 20 with `steps`.
fn plan_20(steps: &'static [(u32, Step)]) -> Plan<'static> {
    Plan {
        version: 20,
        shape: shape_20(),
        published: PUBLISHED,
        drafts: DRAFTS,
        steps,
    }
}

/// A store loaded from `dump`, with its `-wal` and `-shm` beside it as a writer leaves them.
fn store_from(dump: &str) -> (crate::common::Scratch, std::path::PathBuf) {
    // Tests side by side can ask for a folder in the same tick of the clock.
    static MADE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let made = MADE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = crate::common::Scratch::new(&format!("migrate-{made}"));
    let path = dir.join("store.db");
    super::published::loaded(dump, &path);
    // With its `-wal` and `-shm` beside it, as the release's writers keep them.
    let conn = writer(&path).unwrap();
    conn.query_row("PRAGMA journal_mode", [], |_| Ok(()))
        .unwrap();
    drop(conn);
    (dir, path)
}

/// A store of format 11 as release 0.4.0 made it: its fixture (`published::FORMAT_11`), with
/// rows of every class a migration carries, among them two statements about a machine, nine
/// findings, two verdicts, the journal, a threat, the event level's record and its cap, and
/// counters of `event_file` (6), `event_count` (3) and `rule_line` (27) above their largest row.
pub(crate) fn store_11() -> (crate::common::Scratch, std::path::PathBuf) {
    store_from(super::published::FORMAT_11)
}

/// A store of format 12 as release 0.4.2 made it: its fixture (`published::FORMAT_12`).
fn store_12() -> (crate::common::Scratch, std::path::PathBuf) {
    store_from(super::published::FORMAT_12)
}

/// A store of format 13: its fixture (`published::FORMAT_13`).
fn store_13() -> (crate::common::Scratch, std::path::PathBuf) {
    store_from(super::published::FORMAT_13)
}

/// A store of format 17 made at `path`: its fixture (`published::FORMAT_17`).
pub(crate) fn store_17_at(path: &Path) {
    super::published::loaded(super::published::FORMAT_17, path);
}

/// A store of the pre-release draft of format 12 (`published::format_12_draft`), as commit
/// `038a537` made it.
fn store_12_draft() -> (crate::common::Scratch, std::path::PathBuf) {
    store_from(&super::published::format_12_draft())
}

/// Each table's columns.
pub(super) fn columns(conn: &Connection) -> BTreeMap<String, Vec<String>> {
    let tables: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    tables
        .into_iter()
        .map(|table| {
            let names = conn
                .prepare("SELECT name FROM pragma_table_info(?1)")
                .unwrap()
                .query_map([&table], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            (table, names)
        })
        .collect()
}

/// Every row of each table of `of`, in the columns `of` names, sorted.
fn rows(conn: &Connection, of: &BTreeMap<String, Vec<String>>) -> BTreeMap<String, Vec<String>> {
    of.iter()
        .map(|(table, names)| {
            let sql = format!("SELECT {} FROM {table}", names.join(", "));
            let mut got: Vec<String> = conn
                .prepare(&sql)
                .unwrap()
                .query_map([], |r| {
                    let row: Vec<rusqlite::types::Value> = (0..names.len())
                        .map(|i| r.get(i))
                        .collect::<Result<_, _>>()?;
                    Ok(format!("{row:?}"))
                })
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            got.sort();
            (table.clone(), got)
        })
        .collect()
}

pub(crate) fn format_of(path: &Path) -> String {
    Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT value FROM meta WHERE key = 'format_version'",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

/// The `migrated` entries of the journal, by their text.
fn migrations(path: &Path) -> Vec<String> {
    Connection::open(path)
        .unwrap()
        .prepare("SELECT text FROM journal WHERE entry = 'migrated' ORDER BY seq")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// What a store holds as a failed migration must leave it: its schema's text and every row.
fn content(path: &Path) -> (Vec<String>, BTreeMap<String, Vec<String>>) {
    let conn = Connection::open(path).unwrap();
    let mut schema: Vec<String> = conn
        .prepare("SELECT type || ' ' || name || ' ' || IFNULL(sql, '') FROM sqlite_master")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    schema.sort();
    let rows = rows(&conn, &columns(&conn));
    (schema, rows)
}

#[test]
fn one_format_number_is_one_schema() {
    // This build's format is on the list with this build's schema: a change of shape raises the
    // format and brings its hash, its step and its sample store, in the same change. A schema
    // changed under its number fails here, and so does a new number that is not on the list.
    let ours: u32 = FORMAT_VERSION.parse().unwrap();
    let published: BTreeMap<u32, &str> = PUBLISHED.iter().copied().collect();
    assert_eq!(
        published.get(&ours).copied(),
        Some(hash(expected()).as_str()),
        "format {ours} is not on PUBLISHED with this schema"
    );
    // And every format from the oldest published one to the one before this build's has its step.
    let oldest = *published.keys().next().unwrap();
    for from in oldest..ours {
        assert!(STEPS.iter().any(|(f, _)| *f == from), "no step from {from}");
    }
}

#[test]
fn a_new_store_holds_no_row_its_opening_does_not_seed() {
    // A migration applies the seeds an opening applies; a row the schema itself inserted would
    // reach a new store and never a migrated one.
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(&schema()).unwrap();
    for table in columns(&conn).keys() {
        let n: i64 = conn
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0, "{table}");
    }
}

/// The tables of vocabulary, which every open seeds and a migration seeds as it does: a row is
/// added to them, never taken away.
pub(super) const VOCABULARY_TABLES: [&str; 6] = [
    "entity_type",
    "predicate",
    "basis_kind",
    "coverage_kind",
    "unread_how",
    "journal_entry",
];

#[test]
fn a_store_of_each_published_format_migrates_to_the_schema_of_a_fresh_store() {
    let fresh = crate::common::Scratch::new("migrate-fresh");
    let other = fresh.join("store.db");
    drop(open_or_make(&other).unwrap());
    let other = Connection::open(&other).unwrap();
    let mut vocabulary = columns(&other);
    vocabulary.retain(|t, _| VOCABULARY_TABLES.contains(&t.as_str()));
    let expected_vocab = rows(&other, &vocabulary);

    for (from, (_dir, path)) in [
        (11, store_11()),
        (12, store_12()),
        (13, store_13()),
        (14, store_from(super::published::FORMAT_14)),
        (15, store_from(super::published::FORMAT_15)),
        (16, store_from(super::published::FORMAT_16)),
        (17, store_from(super::published::FORMAT_17)),
        (18, store_from(super::published::FORMAT_18)),
    ] {
        drop(open(&path).unwrap());
        let conn = Connection::open(&path).unwrap();
        assert_eq!(differs(expected(), &shape(&conn).unwrap()), None, "{from}");
        assert_eq!(format_of(&path), "19", "{from}");
        // A second open changes nothing: no second migration entry, identical content and schema.
        let after_first = content(&path);
        drop(open(&path).unwrap());
        assert_eq!(content(&path), after_first, "{from}");
        // The sample of format 15 came through a migration itself, whose entry it holds.
        assert_eq!(
            migrations(&path).last(),
            Some(&format!("from format {from} to format 19"))
        );
        // As the bundled SQLite keeps it, the column `ADD COLUMN` added to a table without a table
        // constraint stands after the comment of the last column before it, which the comparison
        // takes out.
        let event_level: String = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE name = 'event_level'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            from >= 14 || event_level.ends_with(", last_run INTEGER)"),
            "{from}: {event_level}"
        );
        // The vocabulary is the one a store this build opens holds.
        assert_eq!(rows(&conn, &vocabulary), expected_vocab, "{from}");
    }
}

#[test]
fn building_the_indexes_marks_progress_during_the_step_from_format_14() {
    let (_dir, path) = store_from(super::published::FORMAT_14);
    fn observed(tx: &Transaction) -> rusqlite::Result<()> {
        tx.execute_batch(
            "WITH RECURSIVE n (i) AS (VALUES (1) UNION ALL SELECT i + 1 FROM n WHERE i < 4096)
             INSERT INTO coverage (reader, run_id, observed_at, scope, kind, completeness)
             SELECT reader, run_id, i, scope, kind, 'full' FROM (SELECT * FROM coverage LIMIT 1), n;",
        )?;
        let marks = crate::progress::handle().unwrap();
        let before = marks.count();
        real_to_15(tx)?;
        assert!(marks.count() > before + 2);
        assert_eq!(marks.place(), crate::progress::Place::Statement);
        Ok(())
    }
    let marks = crate::progress::Handle::new();
    crate::progress::set(&marks);
    read_only(
        &path,
        &plan_19(&[
            (14, observed),
            (15, real_to_16),
            (16, real_to_17),
            (17, real_to_18),
            (18, real_to_19),
        ]),
        false,
    )
    .unwrap();
    crate::progress::clear(&marks);
}

#[test]
fn a_migration_keeps_every_answer_statement_verdict_finding_and_journal_entry() {
    use super::published::{Difference, TO_18, TO_19, assert_carried, event_files_12_to_13};
    use rusqlite::types::Value;
    let (_dir, path) = store_11();
    {
        let conn = Connection::open(&path).unwrap();
        let before = rows(&conn, &columns(&conn));
        assert!(before["owner_statement"].len() == 2 && before["verdict"].len() == 2);
        assert!(before["finding"].len() == 9 && before["event_file"].len() == 3);
    }
    let allowed = [
        Difference::AddColumn("rule_line", "responsible_program", |_| Value::Null),
        Difference::AddColumn("rule_evidence", "responsible_program", |_| Value::Null),
        Difference::ReplaceTable(
            "event_files",
            &["kind", "collected", "why", "last_seq"],
            event_files_12_to_13,
        ),
        Difference::AddColumn("rule_file_evidence", "attribute", |_| Value::Null),
        Difference::AddColumn("event_level", "last_run", |_| Value::Null),
        Difference::AddColumn("event_count", "forks_lost", |_| Value::Integer(0)),
        Difference::AddColumn("event_total", "forks_lost", |_| Value::Integer(0)),
        Difference::AddColumn("event_total", "parents_forked", |_| Value::Integer(0)),
        Difference::AddColumn("rule_line", "parent_pid", |_| Value::Null),
        Difference::AddColumn("rule_line", "parent_pid_version", |_| Value::Null),
        Difference::AddColumn("event_files", "passed", |_| Value::Integer(0)),
        Difference::AddColumn("event_marks", "passed", |_| Value::Integer(0)),
    ];
    let to_20 = [
        Difference::AddColumn("event_cap", "noted", |_| Value::Null),
        Difference::AddColumn("threat", "noted", |_| Value::Null),
        Difference::AddColumn("event_file", "seen", |_| Value::Integer(0)),
    ];
    let allowed = [&allowed[..], TO_18, TO_19, &to_20].concat();
    assert_carried(&path, 11, &plan_20(TO_20), &allowed);
}

#[test]
fn a_remade_table_never_gives_a_number_again() {
    // `event_file` gave 6 and holds 3 rows below it: a file read after the migration is 7, never
    // a number given before, and a table all of whose rows went keeps its counter too.
    for emptied in [false, true] {
        let (_dir, path) = store_11();
        if emptied {
            Connection::open(&path)
                .unwrap()
                .execute_batch(
                    "DELETE FROM rule_step; DELETE FROM rule_line; DELETE FROM event_file;",
                )
                .unwrap();
        }
        drop(opened(&path, &plan_20(TO_20)).unwrap());
        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO event_file (name, inode, head_len, head, offset, ended, gone, seen)
             VALUES ('d.log', 14, 64, 'dd', 0, 0, 0, 0)",
            [],
        )
        .unwrap();
        assert_eq!(conn.last_insert_rowid(), 7, "emptied: {emptied}");
    }
    // And if a remake writes rows with ids above the old counter, `sqlite_sequence` rises to
    // that largest rowid, so deleting the highest row never lets SQLite give its number again.
    let (_dir, path) = store_11();
    let mut conn = writer(&path).unwrap();
    conn.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA legacy_alter_table = ON;")
        .unwrap();
    let tx = conn.transaction().unwrap();
    tx.execute_batch("DELETE FROM rule_step; DELETE FROM rule_line;")
        .unwrap();
    let kept = "id, name, inode, head_len, head, offset, ended, gone";
    let shifted = "id + 10, name, inode, head_len, head, offset, ended, gone";
    remake(
        &tx,
        "event_file",
        &create_of(&schema_20(), "event_file"),
        &format!("{kept}, seen"),
        &format!("{shifted}, 0"),
        "",
    )
    .unwrap();
    tx.commit().unwrap();
    let max_id: i64 = conn
        .query_row("SELECT MAX(id) FROM event_file", [], |r| r.get(0))
        .unwrap();
    let seq: i64 = conn
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = 'event_file'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(max_id > 6 && seq == max_id, "{seq} vs {max_id}");
    conn.execute("DELETE FROM event_file WHERE id = ?1", [max_id])
        .unwrap();
    conn.execute(
        "INSERT INTO event_file (name, inode, head_len, head, offset, ended, gone, seen)
         VALUES ('e.log', 15, 64, 'ee', 0, 0, 0, 0)",
        [],
    )
    .unwrap();
    assert_eq!(conn.last_insert_rowid(), max_id + 1);
}

#[test]
fn a_table_made_again_by_the_helper_has_its_source_s_exact_text_and_keeps_its_rows() {
    // Every table of format 11 made again from its own text, with its indexes and triggers, by
    // the helper: the store is then exactly format 11's, every row and every reference kept,
    // a view on it included.
    let (_dir, path) = store_11();
    let (made, before): (Vec<(String, String, String)>, _) = {
        let conn = Connection::open(&path).unwrap();
        let made = conn
            .prepare(
                "SELECT t.name, t.sql, IFNULL((SELECT group_concat(o.sql, ';') FROM sqlite_master o
                  WHERE o.tbl_name = t.name AND o.type IN ('index', 'trigger')
                    AND o.sql IS NOT NULL), '')
                 FROM sqlite_master t WHERE t.type = 'table' AND t.name NOT LIKE 'sqlite_%'",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        (made, content(&path))
    };
    assert!(made.len() > 40);
    let mut conn = writer(&path).unwrap();
    conn.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA legacy_alter_table = ON;")
        .unwrap();
    let tx = conn.transaction().unwrap();
    let all = columns(&tx);
    for (table, create, after) in &made {
        let names = all[table].join(", ");
        remake(&tx, table, create, &names, &names, after).unwrap();
    }
    let broken: Option<String> = tx
        .query_row("PRAGMA foreign_key_check", [], |r| r.get(0))
        .optional()
        .unwrap();
    assert_eq!(broken, None);
    tx.commit().unwrap();
    drop(conn);
    assert_eq!(content(&path), before);
    drop(open(&path).unwrap());
}

#[test]
fn a_store_whose_schema_is_not_its_published_formats_is_refused_as_damaged_and_left_as_it_is() {
    // A step turns only the shape it was written for into the next; a store of format 11 with
    // any other is refused before any step, as it is, never made right by a step.
    let plan = migrate::this();
    for damage in [
        "CREATE TABLE extra (a TEXT)",
        "ALTER TABLE rule_line ADD COLUMN responsible_program TEXT",
        "DELETE FROM meta WHERE key = 'store_id'",
    ] {
        let (_dir, path) = store_11();
        writer(&path)
            .unwrap()
            .execute_batch(&format!("PRAGMA foreign_keys = OFF; {damage}"))
            .unwrap();
        let note = reset_note(Code::Damaged);
        let said = refused_by(&path, &plan, Code::Damaged, &["is damaged", &note]);
        // In the check's own words, as every other damaged store is refused.
        let damaged = format!("the store at {} is damaged: ", path.display());
        assert!(said.starts_with(&damaged), "{said}");
        assert_eq!(format_of(&path), "11");
    }
}

/// A step that runs after `real_to_19` and then fails.
fn to_20_failing(tx: &Transaction) -> rusqlite::Result<()> {
    tx.execute_batch("INSERT INTO event_cap (id, bytes) VALUES (2, 1); SELECT * FROM nowhere")
}

/// `real_to_14`, leaving a column too many.
fn to_14_beyond(tx: &Transaction) -> rusqlite::Result<()> {
    real_to_14(tx).unwrap();
    tx.execute_batch("ALTER TABLE threat ADD COLUMN beyond TEXT")
        .unwrap();
    Ok(())
}

/// `real_to_14`, leaving a row of the record that names a log file that is not there.
fn to_14_broken(tx: &Transaction) -> rusqlite::Result<()> {
    real_to_14(tx).unwrap();
    tx.execute_batch(
        "INSERT INTO rule_line (file, offset, line, rule) VALUES (999, 0, 'abc', 'invented-rule')",
    )
    .unwrap();
    Ok(())
}

/// `real_to_14`, with a temporary trigger that keeps `meta.format_version` from changing.
fn to_14_keeps_format(tx: &Transaction) -> rusqlite::Result<()> {
    real_to_14(tx)?;
    tx.execute_batch(
        "CREATE TEMP TRIGGER keep_format BEFORE UPDATE ON meta
         WHEN OLD.key = 'format_version'
         BEGIN SELECT RAISE(IGNORE); END;",
    )
}

#[test]
fn a_failing_step_leaves_the_stores_content_and_schema_as_they_were() {
    // The steps from 11 to 20 run in one transaction: the last fails, and the earlier ones, which
    // succeeded, are rolled back with it.
    static STEPS_20: &[(u32, Step)] = &[
        (11, real_to_12),
        (12, real_to_13),
        (13, real_to_14),
        (14, real_to_15),
        (15, real_to_16),
        (16, real_to_17),
        (17, real_to_18),
        (18, real_to_19),
        (19, to_20_failing),
    ];
    let plan = plan_20(STEPS_20);
    let (_dir, path) = store_11();
    let before = content(&path);
    let failed = opened(&path, &plan).err().map(Outcome::from).unwrap();
    assert_eq!(failed.code, Code::Failed, "{failed}");
    let said = failed.to_string();
    assert!(
        said.contains("from format 11 to format 20 failed") && said.contains("left as it was"),
        "{said}"
    );
    assert!(
        !said.to_lowercase().contains("move") && !said.to_lowercase().contains("aside"),
        "{said}"
    );
    assert_eq!(content(&path), before);

    fn to_12_corrupt(_tx: &Transaction) -> rusqlite::Result<()> {
        Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
            None,
        ))
    }
    static CORRUPT: &[(u32, Step)] = &[(11, to_12_corrupt)];
    let (_dir, path) = store_11();
    let corrupt = opened(&path, &plan_19(CORRUPT))
        .err()
        .map(Outcome::from)
        .unwrap();
    assert_eq!(corrupt.code, Code::Damaged);
    assert_eq!(corrupt.cause, Some(crate::outcome::Cause::SqliteCorrupt));
}

#[test]
fn a_migration_that_does_not_end_in_this_formats_schema_is_not_committed() {
    // Neither a schema that is not the format's nor a row that names one that is not there.
    static BEYOND: &[(u32, Step)] = &[
        (13, to_14_beyond),
        (14, real_to_15),
        (15, real_to_16),
        (16, real_to_17),
        (17, real_to_18),
        (18, real_to_19),
    ];
    static BROKEN: &[(u32, Step)] = &[
        (13, to_14_broken),
        (14, real_to_15),
        (15, real_to_16),
        (16, real_to_17),
        (17, real_to_18),
        (18, real_to_19),
    ];
    for (steps, objects) in [
        (BEYOND, &["threat"][..]),
        (BROKEN, &["rule_line", "event_file"][..]),
    ] {
        let (_dir, path) = store_13();
        let before = content(&path);
        let failed = opened(&path, &plan_19(steps))
            .err()
            .map(Outcome::from)
            .unwrap();
        assert_eq!(failed.code, Code::Failed, "{failed}");
        for object in objects {
            assert!(failed.detail.contains(object), "{failed}");
        }
        assert_eq!(content(&path), before);
    }
}

#[test]
fn a_migration_whose_step_keeps_the_formats_number_from_being_written_is_rolled_back() {
    static KEEPS_FORMAT: &[(u32, Step)] = &[
        (13, to_14_keeps_format),
        (14, real_to_15),
        (15, real_to_16),
        (16, real_to_17),
        (17, real_to_18),
        (18, real_to_19),
    ];
    let (_dir, path) = store_13();
    let before = as_left(&path);
    let failed = opened(&path, &plan_19(KEEPS_FORMAT))
        .err()
        .map(Outcome::from)
        .unwrap();
    assert_eq!(failed.code, Code::Failed, "{failed}");
    let said = failed.to_string();
    assert!(said.contains("did not end in format 19's schema"), "{said}");
    assert!(said.contains("it names format 13"), "{said}");
    assert!(as_left(&path) == before);
}

#[test]
fn two_commands_meeting_an_old_store_at_once_migrate_it_once() {
    // The format is read again under the run lock: the second finds the store migrated.
    let plan = migrate::this();
    let (_dir, path) = store_11();
    migrate::run(&path, 11, &plan).unwrap();
    migrate::run(&path, 11, &plan).unwrap();
    assert_eq!(migrations(&path).len(), 1);
    let (_dir, path) = store_11();
    let both = std::sync::Barrier::new(2);
    std::thread::scope(|s| {
        let opens: Vec<_> = (0..2)
            .map(|_| {
                s.spawn(|| {
                    both.wait();
                    opened(&path, &plan).map(drop).map_err(Outcome::from)
                })
            })
            .collect();
        for open in opens {
            open.join().unwrap().unwrap();
        }
    });
    assert_eq!(migrations(&path).len(), 1);
}

/// Runs a migration step only if the store's folder is already locked.
fn under_run_lock(tx: &Transaction, step: Step) -> rusqlite::Result<()> {
    let file: String = tx.query_row(
        "SELECT file FROM pragma_database_list WHERE name = 'main'",
        [],
        |r| r.get(0),
    )?;
    let folder = std::fs::File::open(Path::new(&file).parent().unwrap()).unwrap();
    match folder.try_lock() {
        Err(std::fs::TryLockError::WouldBlock) => step(tx),
        _ => Err(rusqlite::Error::InvalidQuery),
    }
}

#[test]
fn the_run_lock_is_held_for_the_whole_migration() {
    // A check or a short write of the release before takes the run lock first, so it cannot
    // enter.
    static STEPS: &[(u32, Step)] = &[
        (11, |tx| under_run_lock(tx, real_to_12)),
        (12, |tx| under_run_lock(tx, real_to_13)),
        (13, |tx| under_run_lock(tx, real_to_14)),
        (14, |tx| under_run_lock(tx, real_to_15)),
        (15, |tx| under_run_lock(tx, real_to_16)),
        (16, |tx| under_run_lock(tx, real_to_17)),
        (17, |tx| under_run_lock(tx, real_to_18)),
        (18, |tx| under_run_lock(tx, real_to_19)),
    ];
    let (_dir, path) = store_11();
    drop(opened(&path, &plan_19(STEPS)).unwrap());
    assert_eq!(format_of(&path), "19");
}

#[test]
fn a_read_command_on_a_published_older_store_answers_and_in_a_read_only_folder_says_not_writable() {
    let plan = migrate::this();
    let (_dir, path) = store_11();
    let read: i64 = {
        let conn = read_only(&path, &plan, true).unwrap();
        conn.query_row("SELECT COUNT(*) FROM finding", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!((read, format_of(&path).as_str()), (9, "19"));
    // In a folder this process cannot write, nothing is changed and the answer says why.
    let (_dir, path) = store_11();
    refused_in_read_only_folder(&path, &plan, 11);
}

fn refused_in_read_only_folder(path: &Path, plan: &Plan, from: u32) {
    super::wal::shut(path);
    let before = as_left(path);
    let unchanged = |outcome: Result<(), Outcome>| {
        let refused = outcome.unwrap_err();
        assert_eq!(refused.code, Code::NotWritable, "{refused}");
        let said = refused.to_string();
        assert!(
            said.contains(&format!(
                "is of format {from}, which this version migrates to format {}",
                plan.version
            )),
            "{said}"
        );
        assert!(said.contains("Nothing was changed"), "{said}");
        assert!(as_left(path) == before, "{refused}");
    };
    unchanged(read_only(path, plan, false).map(drop));
    unchanged(read_only(path, plan, true).map(drop));
    unchanged(lock_run_waiting_with(path, LOCK_WAIT, plan).map(drop));
}

#[test]
fn a_store_of_this_format_takes_no_lock_writes_nothing_and_answers_read_commands_while_a_check_holds_the_run_lock()
 {
    let (_dir, path) = store_11();
    drop(open(&path).unwrap());
    let plan = migrate::this();
    let held = lock_run(&path).unwrap().unwrap();
    let before = as_left(&path);
    // The lock is held past every wait for it: a reading that took it would be refused.
    let count = read_with(&path, &plan, |c| {
        Ok(c.query_row("SELECT COUNT(*) FROM finding", [], |r| r.get::<_, i64>(0))?)
    })
    .unwrap();
    assert_eq!(count, 9);
    assert!(as_left(&path) == before);
    ready(&path, &plan).unwrap();
    assert!(as_left(&path) == before);
    drop(held);
    // In a read-only folder, checking a store already of this format still succeeds and writes nothing.
    super::wal::shut(&path);
    let before = as_left(&path);
    ready(&path, &plan).unwrap();
    assert!(as_left(&path) == before);
}

#[test]
fn a_store_replaced_with_an_older_format_after_migration_is_refused_as_moved() {
    // If another process puts an older-format store back at the path between the migration and
    // the reopen, `checked` refuses it as `moved` instead of returning it unmigrated or looping.
    let (_dir, path) = store_11();
    let (_other_dir, replacement) = store_11();
    let calls = std::cell::Cell::new(0usize);
    let err = checked(&path, &migrate::this(), || {
        let n = calls.get();
        calls.set(n + 1);
        if n == 1 {
            for f in beside(&path) {
                let _ = std::fs::remove_file(f);
            }
            std::fs::copy(&replacement, &path)?;
        }
        Ok(Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?)
    })
    .err()
    .map(Outcome::from)
    .unwrap();
    assert_eq!(calls.get(), 2);
    assert_eq!(err.code, Code::Moved, "{err}");
    let said = err.to_string();
    assert!(
        said.contains("is of format 11 again after it was migrated"),
        "{said}"
    );
}

#[test]
fn no_store_of_a_published_format_is_ever_answered_older_format_or_unknown_format() {
    // The responder moves a store answered `older_format` or `unknown_format` aside; a store
    // of a format a release carried, or a registered pre-release draft, is migrated or read, never
    // that.
    for plan in [migrate::this(), plan_20(TO_20)] {
        for (format, _) in plan.published {
            let dump = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("tests/stores/format-{format}.sql"));
            let dump = std::fs::read_to_string(&dump).unwrap();
            for (way, opens) in WAYS {
                let (_dir, path) = store_from(&dump);
                if let Err(e) = opens(&path, &plan) {
                    assert!(
                        !matches!(e.code, Code::OlderFormat | Code::UnknownFormat),
                        "{format} {way}: {e}"
                    );
                }
                assert_eq!(format_of(&path), plan.version.to_string(), "{format} {way}");
            }
        }
        for (way, opens) in WAYS {
            let (_dir, path) = store_12_draft();
            opens(&path, &plan).unwrap_or_else(|e| panic!("draft-12 {way}: {e}"));
            assert_eq!(format_of(&path), plan.version.to_string(), "draft-12 {way}");
        }
    }
}

#[test]
fn a_store_of_the_format_12_draft_migrates_in_place_once_and_two_commands_meeting_it_migrate_it_once()
 {
    let plan = migrate::this();
    let (_dir, path) = store_12_draft();
    drop(open(&path).unwrap());
    let conn = Connection::open(&path).unwrap();
    assert_eq!(differs(expected(), &shape(&conn).unwrap()), None);
    assert_eq!(format_of(&path), "19");
    let after_first = content(&path);
    drop(open(&path).unwrap());
    assert_eq!(content(&path), after_first);
    assert_eq!(migrations(&path), ["from format 12 to format 19"]);

    // Calling `migrate::run` again or opening from two threads at once migrates it once.
    let (_dir, path) = store_12_draft();
    migrate::run(&path, 12, &plan).unwrap();
    migrate::run(&path, 12, &plan).unwrap();
    assert_eq!(migrations(&path).len(), 1);
    let (_dir, path) = store_12_draft();
    let both = std::sync::Barrier::new(2);
    std::thread::scope(|s| {
        let opens: Vec<_> = (0..2)
            .map(|_| {
                s.spawn(|| {
                    both.wait();
                    opened(&path, &plan).map(drop).map_err(Outcome::from)
                })
            })
            .collect();
        for open in opens {
            open.join().unwrap().unwrap();
        }
    });
    assert_eq!(migrations(&path).len(), 1);
}

#[test]
fn a_format_12_draft_with_any_other_difference_is_refused_as_damaged_and_unchanged_on_disk() {
    // Only the exact registered draft shape in WAL mode with a valid store id is migrated.
    // Every other difference is refused with today's words and leaves the file byte for byte.
    for (damage, expected_reason) in [
        (
            "CREATE TABLE extra (a TEXT)",
            "its schema is not format 12's",
        ),
        (
            "ALTER TABLE threat ADD COLUMN extra TEXT",
            "its schema is not format 12's",
        ),
        (
            "PRAGMA journal_mode = delete",
            "it is in the journal mode \"delete\", not in write-ahead mode",
        ),
        (
            "UPDATE meta SET value = 'not-an-id' WHERE key = 'store_id'",
            "it has no id of the form Immunity Core gives one",
        ),
        (
            "DROP INDEX assertion_reading",
            "its schema is not format 12's",
        ),
    ] {
        let (_dir, path) = store_12_draft();
        writer(&path)
            .unwrap()
            .execute_batch(&format!("PRAGMA foreign_keys = OFF; {damage}"))
            .unwrap();
        let note = reset_note(Code::Damaged);
        let said = refused(
            &path,
            Code::Damaged,
            &["is damaged", expected_reason, &note],
        );
        let damaged = format!("the store at {} is damaged: ", path.display());
        assert!(said.starts_with(&damaged), "{damage}: {said}");
        assert_eq!(format_of(&path), "12");
    }
}

#[test]
fn a_format_12_draft_in_a_read_only_folder_is_refused_as_not_writable_and_unchanged() {
    let (_dir, path) = store_12_draft();
    refused_in_read_only_folder(&path, &migrate::this(), 12);
}

#[test]
fn journal_lookups_by_entry_and_run_do_not_scan_unrelated_history() {
    let fresh_dir = crate::common::Scratch::new("journal-indexes-fresh");
    let fresh_path = fresh_dir.join("store.db");
    let fresh = open_or_make(&fresh_path).unwrap();

    let (_migrated_dir, migrated_path) = store_11();
    let migrated = open(&migrated_path).unwrap();

    let (_draft_dir, draft_path) = store_12_draft();
    let migrated_draft = open(&draft_path).unwrap();

    for (label, path, conn) in [
        ("fresh", &fresh_path, fresh),
        ("migrated", &migrated_path, migrated),
        ("migrated-draft", &draft_path, migrated_draft),
    ] {
        conn.execute_batch(
            "INSERT INTO feed_reading (source, run_id, at, outcome, entries)
             VALUES ('cisa-kev', 'chosen', 1, 'read', 1);
             INSERT INTO journal (at, run_id, entry, reader)
             VALUES (1, 'chosen', 'run_started', NULL),
                    (1, 'chosen', 'threat_added', 'cisa-kev');",
        )
        .unwrap();

        let connect =
            || Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let by_entry = || {
            steps::counted(|| {
                let run = latest_run(&connect()).unwrap().unwrap();
                assert_eq!(run.id, "chosen");
            })
            .1
        };
        let by_run = || {
            steps::counted(|| {
                let result = crate::threats::catalogue(&connect()).unwrap();
                assert!(matches!(
                    result,
                    Some(crate::threats::Catalogue::Read { new: 1, .. })
                ));
            })
            .1
        };
        let first_entry = by_entry();
        let first_run = by_run();
        assert!(first_entry > 0 && first_run > 0, "{label}");

        // Other entries buried the last start and share the catalogue's entry kind.
        conn.execute_batch(
            "WITH RECURSIVE n (i) AS (VALUES (1) UNION ALL SELECT i + 1 FROM n WHERE i < 4096)
             INSERT INTO journal (at, run_id, entry, reader)
             SELECT i, 'other-' || i, 'threat_added', 'cisa-kev' FROM n;",
        )
        .unwrap();
        let later_entry = by_entry();
        let later_run = by_run();
        assert!(
            later_entry <= first_entry + 100,
            "{label}: by entry {first_entry} -> {later_entry}"
        );
        assert!(
            later_run <= first_run + 100,
            "{label}: by run {first_run} -> {later_run}"
        );

        // The summary reads changes across all runs. journaled checks the actual statement
        // for a temporary sort on each store, including both migrated ones.
        journal_note(&conn, 3, "chosen", "changed", "").unwrap();
        let run = latest_run(&conn).unwrap().unwrap();
        crate::status::summary(&conn, run, path.parent().unwrap(), 3).unwrap();
    }
}
