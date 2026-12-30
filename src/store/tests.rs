use super::facts::{LIVE_CHECKOUTS, free_pages, worth_giving_back};
use super::*;
use std::collections::BTreeSet;

mod checkouts;
pub(crate) mod migration;
mod published;
mod reset;
mod unread;
mod wal;

#[test]
fn the_schema_holds_no_quoted_text_that_the_comparison_would_change() {
    // `normal` takes out `--` comments, makes blank space one and takes it out before `,`
    // and `)` and after `(`. A quoted string or name holding `--`, a line break, a run of
    // blank space or blank space beside those would be changed by it, and two schemas that
    // differ there would compare equal. Read as SQLite reads quotes.
    let sql = schema();
    let mut chars = sql.chars().peekable();
    let mut quoted: Option<(char, String)> = None;
    while let Some(c) = chars.next() {
        match &mut quoted {
            Some((q, text)) if c == *q && chars.peek() != Some(q) => {
                assert!(
                    !text.contains("--")
                        && !text.contains("  ")
                        && !text.contains(['\n', '\t', '\r'])
                        && ![" ,", " )", "( "].iter().any(|s| text.contains(s)),
                    "{text:?}"
                );
                quoted = None;
            }
            Some((q, text)) => {
                if c == *q {
                    chars.next();
                }
                text.push(c);
            }
            None if c == '-' && chars.peek() == Some(&'-') => {
                for c in chars.by_ref() {
                    if c == '\n' {
                        break;
                    }
                }
            }
            None if c == '\'' || c == '"' => quoted = Some((c, String::new())),
            None => {}
        }
    }
    assert!(quoted.is_none());
}

#[test]
fn a_store_made_from_empty_is_accepted_by_its_own_check_and_compares_equal() {
    let dir = crate::common::Scratch::new("made-equal");
    let path = dir.join("store.db");
    drop(open_or_make(&path).unwrap());
    let conn = open_read_only(&path).unwrap();
    assert_eq!(differs(expected(), &shape(&conn).unwrap()), None);
    assert!(is_id(&id(&conn).unwrap()));
    // Made once: a second open finds it and makes nothing.
    let first = std::fs::read(&path).unwrap();
    drop(open_or_make(&path).unwrap());
    assert_eq!(
        id(&open_read_only(&path).unwrap()).unwrap(),
        id(&conn).unwrap()
    );
    assert_eq!(std::fs::read(&path).unwrap().len(), first.len());
    // Nothing of the making is left beside it, and its `-wal` and `-shm` are there.
    let (names, _) = as_left(&path);
    let names: Vec<_> = names.iter().map(|n| n.to_str().unwrap()).collect();
    assert_eq!(names, ["store.db", "store.db-shm", "store.db-wal"]);
}

#[test]
fn a_store_whose_schema_differs_only_in_comments_and_layout_is_accepted() {
    // A comment or the layout of the schema's source is not a change of format: a store
    // made by a build whose source said the same in other lines is still a store of it. So is
    // blank space before `,` and `)` and after `(`, where `ADD COLUMN` writes and omits it.
    let dir = crate::common::Scratch::new("layout");
    let path = dir.join("store.db");
    drop(open_or_make(&path).unwrap());
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "PRAGMA writable_schema = ON;
             UPDATE sqlite_master SET sql = 'CREATE TABLE   meta (key TEXT PRIMARY KEY , -- a note
                value TEXT NOT NULL)' WHERE name = 'meta';",
        )
        .unwrap();
    let conn = open(&path).unwrap();
    let sql: String = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name = 'meta'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        sql.contains("note\n") && sql.contains("TABLE   meta (key"),
        "{sql}"
    );
}

#[test]
fn a_store_made_while_a_file_came_to_the_path_leaves_that_file_as_it_is() {
    // Another command can put its store at the path between the look and the link: the
    // link then finds it, and the store made here is dropped, not put in its place.
    let dir = crate::common::Scratch::new("raced");
    let path = dir.join("store.db");
    std::fs::write(&path, b"another command's store").unwrap();
    make(&path).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"another command's store");
    let beside: Vec<_> = std::fs::read_dir(&*dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(beside, [std::ffi::OsString::from("store.db")]);
}

#[test]
fn a_store_that_holds_a_table_sqlite_made_beyond_the_format_is_refused() {
    // SQLite's own objects are compared too: `ANALYZE` adds `sqlite_stat1`, which changes
    // how every query of the store is planned.
    let dir = crate::common::Scratch::new("analyzed");
    let path = dir.join("store.db");
    drop(open_or_make(&path).unwrap());
    Connection::open(&path)
        .unwrap()
        .execute_batch("ANALYZE")
        .unwrap();
    let said = open(&path).err().unwrap().to_string();
    assert!(said.contains("it holds a table sqlite_stat1"), "{said}");
}

/// A store made from empty and then changed by `sql`, as something other than Immunity Core
/// would change it, with its `-wal` and `-shm` beside it as a writer leaves them.
fn changed(sql: &str) -> (crate::common::Scratch, std::path::PathBuf) {
    let dir = crate::common::Scratch::new("changed");
    let path = dir.join("store.db");
    drop(open_or_make(&path).unwrap());
    writer(&path)
        .unwrap()
        .execute_batch(&format!("PRAGMA foreign_keys = OFF; {sql}"))
        .unwrap();
    (dir, path)
}

/// The names in the folder of `path`, and the bytes of the store's file and of its `-wal`.
fn as_left(path: &Path) -> (BTreeSet<std::ffi::OsString>, [Option<Vec<u8>>; 2]) {
    let names: BTreeSet<_> = std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    let [wal, _] = beside(path);
    let bytes = [path, &wal].map(|f| match std::fs::read(f) {
        Ok(bytes) => Some(bytes),
        Err(err)
            if err.kind() == std::io::ErrorKind::NotFound
                && !names.contains(f.file_name().unwrap()) =>
        {
            None
        }
        Err(err) => panic!("{}: {err}", f.display()),
    });
    (names, bytes)
}

/// Every way a command opens a store, to write, to read, in one read access and to make one
/// where no file is, refuses the file at `path` in the same words, saying each of `said`, and
/// leaves it and its `-wal` byte for byte as they were, with nothing made or taken away
/// beside them, under the outcome `code`. The words.
fn refused(path: &Path, code: Code, said: &[&str]) -> String {
    refused_by(path, &migrate::this(), code, said)
}

/// Every way a command opens or locks a store, as a build of `plan` does it.
type Opens = fn(&Path, &migrate::Plan) -> Result<(), Outcome>;
const WAYS: [(&str, Opens); 5] = [
    ("open", |p, plan| {
        opened(p, plan).map(drop).map_err(Outcome::from)
    }),
    ("open_read_only", |p, plan| {
        read_only(p, plan, false).map(drop)
    }),
    ("read", |p, plan| read_only(p, plan, true).map(drop)),
    ("open_or_make", |p, plan| {
        make_if_absent(p).map_err(Outcome::from)?;
        opened(p, plan).map(drop).map_err(Outcome::from)
    }),
    ("lock_run", |p, plan| {
        lock_run_waiting_with(p, LOCK_WAIT, plan).map(drop)
    }),
];

/// `refused`, by a build of `plan`.
fn refused_by(path: &Path, plan: &migrate::Plan, code: Code, said: &[&str]) -> String {
    let before = as_left(path);
    assert!(before.1[0].is_some(), "missing store at {}", path.display());
    let words: Vec<String> = WAYS
        .iter()
        .map(|(way, opened)| {
            let refusal = opened(path, plan).err().unwrap_or_else(|| panic!("{way}"));
            assert_eq!(refusal.code, code, "{way}: {refusal}");
            let words = refusal.to_string();
            for s in said {
                assert!(words.contains(s), "{way}: {words}");
            }
            assert!(
                as_left(path) == before,
                "{way}: the store or its files changed"
            );
            words
        })
        .collect();
    assert!(words.iter().all(|w| *w == words[0]), "{words:#?}");
    words[0].clone()
}

#[test]
fn a_store_with_a_changed_schema_or_a_missing_id_fails_the_check() {
    // A store of this format holds exactly the schema this build makes, and its id; none is
    // made again, empty, in a store that lost it.
    for damage in [
        "ALTER TABLE threat DROP COLUMN vendor",
        "ALTER TABLE finding ADD COLUMN extra TEXT",
        "CREATE TABLE extra (a TEXT)",
        "DROP INDEX journal_run",
        "DROP INDEX journal_run; CREATE INDEX journal_run ON journal (run_id)",
        // The same columns, without the reference a row of it must keep.
        "ALTER TABLE coverage_lack RENAME TO old;
         CREATE TABLE coverage_lack (coverage INTEGER NOT NULL, what TEXT NOT NULL, name TEXT);
         DROP TABLE old;
         CREATE INDEX coverage_lack_of ON coverage_lack (coverage);",
        // A trigger of the format's name that no longer keeps the journal from shrinking.
        "DROP TRIGGER journal_no_delete;
         CREATE TRIGGER journal_no_delete BEFORE DELETE ON journal BEGIN SELECT 1; END;",
        "DELETE FROM meta WHERE key = 'store_id'",
    ] {
        let (_dir, path) = changed(damage);
        let note = reset_note(Code::Damaged);
        refused(&path, Code::Damaged, &["is damaged", &note]);
    }
}

#[test]
fn a_store_without_any_one_table_of_its_schema_fails_the_check() {
    // Driven by the schema itself, so a table added later is covered. Without `meta` the
    // store names no format; without any other table it is damaged.
    let tables: Vec<&str> = expected()
        .keys()
        .filter_map(|object| object.strip_prefix("table "))
        .filter(|name| !name.starts_with("sqlite_"))
        .collect();
    assert!(tables.contains(&"meta") && tables.contains(&"finding") && tables.contains(&"threat"));
    for table in tables {
        let (_dir, path) = changed(&format!("DROP TABLE {table}"));
        let (code, said) = match table {
            "meta" => (Code::UnknownFormat, "does not name exactly one format"),
            _ => (Code::Damaged, "is damaged"),
        };
        let note = reset_note(code);
        refused(&path, code, &[said, &note]);
    }
}

#[test]
fn a_store_whose_table_differs_only_in_a_check_a_unique_without_rowid_a_collation_or_autoincrement_fails_the_check()
 {
    // The comparison is of each object's text as SQLite keeps it, so what lives only there is
    // compared too. Each table is made again with the one difference and its rows.
    for (table, made) in [
        // Without the CHECK that a threat gone has a run that saw it go.
        (
            "threat",
            "CREATE TABLE threat (source TEXT NOT NULL, id TEXT NOT NULL, vendor TEXT NOT NULL,
             product TEXT NOT NULL, name TEXT NOT NULL, date_added TEXT NOT NULL,
             first_run TEXT NOT NULL, first_seen_at INTEGER NOT NULL, gone_at INTEGER,
             gone_run TEXT, PRIMARY KEY (source, id))",
        ),
        // Without the UNIQUE of a basis' strength.
        (
            "basis_kind",
            "CREATE TABLE basis_kind (name TEXT PRIMARY KEY, strength INTEGER NOT NULL)",
        ),
        (
            "raw_input",
            "CREATE TABLE raw_input (reader TEXT NOT NULL, input TEXT NOT NULL,
             path TEXT NOT NULL, run_id TEXT NOT NULL, PRIMARY KEY (reader, input)) WITHOUT ROWID",
        ),
        (
            "coverage_kind",
            "CREATE TABLE coverage_kind (name TEXT COLLATE NOCASE PRIMARY KEY)",
        ),
        (
            "feed_reading",
            "CREATE TABLE feed_reading (id INTEGER PRIMARY KEY AUTOINCREMENT,
             source TEXT NOT NULL, run_id TEXT NOT NULL, at INTEGER NOT NULL,
             outcome TEXT NOT NULL CHECK (outcome IN ('read', 'unchanged', 'failed')),
             reason TEXT, etag TEXT, sha256 TEXT, raw_path TEXT, entries INTEGER,
             CHECK ((outcome = 'failed') = (reason IS NOT NULL)))",
        ),
    ] {
        let (_dir, path) = changed(&format!(
            "PRAGMA legacy_alter_table = ON;
             ALTER TABLE {table} RENAME TO old_{table};
             {made};
             INSERT INTO {table} SELECT * FROM old_{table};
             DROP TABLE old_{table};"
        ));
        let note = reset_note(Code::Damaged);
        refused(&path, Code::Damaged, &["is damaged", &note]);
    }
}

#[test]
fn a_store_whose_id_or_format_has_another_form_fails_the_check() {
    let no_id = (Code::Damaged, "it has no id of the form");
    let unknown = (
        Code::UnknownFormat,
        "names a format this version does not know",
    );
    for (damage, (code, said)) in [
        ("UPDATE meta SET value = ' ' WHERE key = 'store_id'", no_id),
        ("UPDATE meta SET value = 'x' WHERE key = 'store_id'", no_id),
        (
            "UPDATE meta SET value = upper(value) || '' WHERE key = 'store_id'",
            no_id,
        ),
        (
            "UPDATE meta SET value = substr(value, 2) WHERE key = 'store_id'",
            no_id,
        ),
        // Two rows of the format, in a `meta` made again without its key: the one that names
        // a newer format is not taken for the store's.
        (
            "ALTER TABLE meta RENAME TO old_meta;
             CREATE TABLE meta (key TEXT, value TEXT NOT NULL);
             INSERT INTO meta SELECT * FROM old_meta;
             DROP TABLE old_meta;
             INSERT INTO meta VALUES ('format_version', '11');",
            (Code::UnknownFormat, "does not name exactly one format"),
        ),
        (
            "UPDATE meta SET value = '07' WHERE key = 'format_version'",
            unknown,
        ),
        (
            "UPDATE meta SET value = ' 7' WHERE key = 'format_version'",
            unknown,
        ),
    ] {
        let (_dir, path) = changed(damage);
        let note = reset_note(code);
        refused(&path, code, &[said, &note]);
    }
}

#[test]
fn a_store_of_another_format_fails_the_check_and_an_older_or_a_newer_one_is_told_as_another_build_s()
 {
    // An older or a newer format is the outcome every command words once for a person
    // (`text::error`); a format that is no number is shown as the check words it.
    let older_note = reset_note(Code::OlderFormat);
    let unknown_note = reset_note(Code::UnknownFormat);
    for (version, code, said, what_to_do) in [
        (
            "10",
            Code::OlderFormat,
            "is from an older format (10)",
            older_note.as_str(),
        ),
        (
            "5",
            Code::OlderFormat,
            "is from an older format (5)",
            older_note.as_str(),
        ),
        (
            "20",
            Code::NewerFormat,
            "is from a newer format (20)",
            "Use the version of Immunity Core that made it",
        ),
        (
            "six",
            Code::UnknownFormat,
            "names a format this version does not know",
            unknown_note.as_str(),
        ),
    ] {
        let (_dir, path) = changed(&format!(
            "UPDATE meta SET value = '{version}' WHERE key = 'format_version'"
        ));
        refused(&path, code, &[said, what_to_do]);
    }
}

#[test]
fn a_file_that_exists_is_never_given_a_schema_and_fails_the_check() {
    // A store is made only where no file was. A store whose objects were taken out of
    // `sqlite_master` keeps its pages; a 0-byte file and a file that is not SQLite hold
    // nothing of a store. Each is refused as it is, and none is made a store under a new id.
    let (_dir, path) = changed("PRAGMA writable_schema = ON; DELETE FROM sqlite_master;");
    refused(
        &path,
        Code::NotAStore,
        &[
            "is an SQLite file that holds no tables, not a store",
            NOT_A_STORE,
        ],
    );
    // The store's files go with it.
    for file in beside(&path) {
        std::fs::remove_file(file).unwrap();
    }
    std::fs::write(&path, b"").unwrap();
    refused(
        &path,
        Code::NotAStore,
        &["is an empty file, not a store", NOT_A_STORE],
    );
    std::fs::write(&path, b"invented notes, not a database\n").unwrap();
    refused(
        &path,
        Code::NotAStore,
        &["is not a store: it is not an SQLite file", NOT_A_STORE],
    );
}

#[test]
fn a_time_more_than_a_few_minutes_ahead_of_the_clock_has_no_age_and_a_little_ahead_is_now() {
    // Two clocks differ by seconds; a reading dated later than that is not fresh forever.
    let now = 2_000_000_000;
    assert_eq!(age(now - 90, now), Some(90));
    assert_eq!(age(now + 60, now), Some(0));
    assert_eq!(age(now + AHEAD_ALLOWED, now), Some(0));
    assert_eq!(age(now + AHEAD_ALLOWED + 1, now), None);
}

// --- Folding the history of readings, on invented stores. ---

const MAC: &str = "machine:mac";
const PROFILES: &str = "shell profiles of zsh and bash";
const BREW: &str = "brew packages";

/// What a reading said: its completeness, and its reason and cause when not full.
#[derive(Clone, Copy)]
struct Said {
    completeness: &'static str,
    reason: Option<&'static str>,
    cause: Option<Cause>,
    lack: Option<&'static str>,
}

const FULL: Said = Said {
    completeness: "full",
    reason: None,
    cause: None,
    lack: None,
};

fn failed(reason: &'static str) -> Said {
    Said {
        completeness: "none",
        reason: Some(reason),
        cause: Some(Cause::Failed),
        lack: None,
    }
}

fn partial(reason: &'static str) -> Said {
    Said {
        completeness: "partial",
        reason: Some(reason),
        cause: Some(Cause::NotGiven),
        lack: None,
    }
}

/// An invented store and the runs made on it, one a minute.
struct Kept {
    dir: std::path::PathBuf,
    conn: Connection,
    runs: i64,
    /// Seconds the clock is off by for the next run's readings, as a clock set back is.
    skew: i64,
}

impl Kept {
    fn new(tag: &str) -> Kept {
        let dir = std::env::temp_dir().join(format!(
            "immunity-fold-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let conn = open_or_make(&dir.join("store.db")).unwrap();
        Kept {
            dir,
            conn,
            runs: 0,
            skew: 0,
        }
    }

    /// One run that writes these readings, `(reader, scope, kind, said)`: a full run with
    /// its start and end in the journal, or a watcher's reading with neither.
    fn run(&mut self, full: bool, readings: &[(&str, &str, &str, Said)]) -> String {
        self.run_of(if full { "" } else { WATCH_RUN }, readings)
    }

    /// The same, of a run whose id begins with `prefix`: a full run where it is empty, and one
    /// with no entry in the journal otherwise.
    fn run_of(&mut self, prefix: &str, readings: &[(&str, &str, &str, Said)]) -> String {
        self.runs += 1;
        let at = 1_900_000_000 + self.runs * 60;
        let full = prefix.is_empty();
        let run_id = format!("{prefix}{at}-000000000");
        if full {
            journal_note(&self.conn, at, &run_id, "run_started", "").unwrap();
        }
        let tx = self.conn.transaction().unwrap();
        for (reader, scope, kind, said) in readings {
            put_entity(&tx, scope).unwrap();
            let r = Reading {
                reader,
                scope,
                kind,
                run_id: &run_id,
                at: at + self.skew,
                observed_at: at + self.skew,
            };
            let gap = Gap {
                cause: said.cause,
                lacks: said
                    .lack
                    .map(|l| vec![Lack::new(l, None)])
                    .unwrap_or_default(),
                ..Gap::default()
            };
            put_coverage(&tx, &r, said.completeness, said.reason, &gap).unwrap();
        }
        tx.commit().unwrap();
        if full {
            journal_note(&self.conn, at, &run_id, "run_finished", "").unwrap();
        }
        run_id
    }

    fn fold(&self) -> usize {
        fold(&self.conn).unwrap()
    }

    fn rows(&self) -> i64 {
        self.conn
            .query_row("SELECT COUNT(*) FROM coverage", [], |r| r.get(0))
            .unwrap()
    }

    /// The readings of one reader, scope and kind, oldest first: completeness, reason, run
    /// and time.
    fn history(&self, scope: &str, kind: &str) -> Vec<(String, Option<String>, String, i64)> {
        self.conn
            .prepare(
                "SELECT completeness, reason, run_id, observed_at FROM coverage
                 WHERE scope = ?1 AND kind = ?2 ORDER BY id",
            )
            .unwrap()
            .query_map(params![scope, kind], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        crate::common::remove(&self.dir);
    }
}

/// A deterministic sequence of readings for a history, so that a failing case can be read
/// again: each step a number below `n`.
fn steps(seed: u64, count: usize, n: u64) -> Vec<u64> {
    let mut x = seed;
    (0..count)
        .map(|_| {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (x >> 33) % n
        })
        .collect()
}

#[test]
fn unchanged_readings_beyond_the_runs_kept_whole_add_no_rows() {
    // The bound itself: a Mac read every hour for a year holds no more readings than one
    // read for a day, once nothing changes.
    let mut k = Kept::new("bound");
    let readings = [
        ("brew", MAC, BREW, FULL),
        ("watched-places", MAC, PROFILES, FULL),
        ("tailnet", MAC, "tailnet peers", failed("switched off")),
    ];
    let mut after = Vec::new();
    for i in 0..(RUNS_KEPT + 40) {
        k.run(true, &readings);
        // Watchers' readings between the runs, of the watched places alone.
        if i % 3 == 0 {
            k.run(false, &readings[1..2]);
        }
        k.fold();
        after.push(k.rows());
    }
    // A watcher's reading comes every third run, and among the runs kept whole it is folded
    // between two checks that say the same, so the count repeats every three runs and never
    // grows.
    let late = &after[after.len() - 30..];
    assert!(late.windows(4).all(|w| w[0] == w[3]), "{after:?}");
    // Each reading of the runs kept whole, and the first and the last of what is older.
    let most = *late.iter().max().unwrap();
    assert!(most <= 3 * (RUNS_KEPT + 2) + (RUNS_KEPT / 3 + 3), "{most}");
}

#[test]
fn a_failure_ends_a_run_of_unchanged_readings_and_a_reading_after_it_starts_a_new_one() {
    let mut k = Kept::new("failure");
    let mut said = Vec::new();
    said.extend([FULL; 5]);
    said.extend([failed("permission denied"); 4]);
    said.push(failed("no such file"));
    said.extend([FULL; 5]);
    for s in &said {
        k.run(true, &[("watched-places", MAC, PROFILES, *s)]);
    }
    for _ in 0..RUNS_KEPT {
        k.run(true, &[("brew", MAC, BREW, FULL)]);
    }
    assert!(k.fold() > 0);
    let kept: Vec<(String, Option<String>)> = k
        .history(MAC, PROFILES)
        .into_iter()
        .map(|(c, r, _, _)| (c, r))
        .collect();
    let full = ("full".to_string(), None);
    let denied = ("none".to_string(), Some("permission denied".to_string()));
    let missing = ("none".to_string(), Some("no such file".to_string()));
    assert_eq!(
        kept,
        vec![
            full.clone(),
            full.clone(),
            denied.clone(),
            denied,
            missing,
            full.clone(),
            full
        ]
    );
}

#[test]
fn a_change_of_completeness_reason_or_cause_ends_a_run_of_unchanged_readings() {
    let mut k = Kept::new("reason");
    let lacking = Said {
        lack: Some("software of a package manager this version does not read"),
        ..partial("one")
    };
    // Each run differs from the one before it in one of these alone.
    let none = Said {
        completeness: "none",
        ..partial("one")
    };
    for s in [partial("one"); 3]
        .into_iter()
        .chain([none; 3])
        .chain([failed("one"); 3])
        .chain([failed("two"); 3])
        .chain([lacking; 3])
    {
        k.run(true, &[("brew", MAC, BREW, s)]);
    }
    for _ in 0..RUNS_KEPT {
        k.run(true, &[("watched-places", MAC, PROFILES, FULL)]);
    }
    assert_eq!(k.fold(), 5);
    let left: Vec<_> = k.history(MAC, BREW).into_iter().map(|h| h.3).collect();
    let at = |run: i64| 1_900_000_000 + run * 60;
    assert_eq!(
        left,
        [1, 3, 4, 6, 7, 9, 10, 12, 13, 15].map(at),
        "the first and the last of each run"
    );
    // What has no reader goes with the readings taken out, and stays with those kept, the
    // latest among them.
    let lacks: i64 = k
        .conn
        .query_row(
            "SELECT COUNT(*) FROM coverage_lack l JOIN coverage c ON c.id = l.coverage
             WHERE c.kind = ?1",
            [BREW],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(lacks, 2);
}

#[test]
fn folding_never_turns_a_failed_or_partial_reading_into_a_full_one_nor_moves_a_time() {
    // Over invented histories: what each reading said, in order and with consecutive
    // repeats taken as one, is the same before and after; so are the first and the last
    // time of each repeat.
    let said = [FULL, failed("a"), failed("b"), partial("c")];
    for seed in 1..40 {
        let mut k = Kept::new("histories");
        // Long runs of one outcome, as on a real Mac, and now and then a clock set back
        // by up to three runs.
        for step in steps(seed, 60, 12) {
            let s = said[(step / 3).min(3) as usize];
            k.skew = if step % 4 == 0 {
                -(step as i64 * 15)
            } else {
                0
            };
            k.run(true, &[("watched-places", MAC, PROFILES, s)]);
        }
        k.skew = 0;
        for _ in 0..RUNS_KEPT {
            k.run(true, &[("brew", MAC, BREW, FULL)]);
        }
        // A run of repeats ends where what was said changes, or where the time goes back.
        let runs = |h: Vec<(String, Option<String>, String, i64)>| {
            let mut out: Vec<(String, Option<String>, i64, i64)> = Vec::new();
            for (c, r, _, at) in h {
                match out.last_mut() {
                    Some(last) if last.0 == c && last.1 == r && at >= last.3 => last.3 = at,
                    _ => out.push((c, r, at, at)),
                }
            }
            out
        };
        let before = runs(k.history(MAC, PROFILES));
        k.fold();
        let after = k.history(MAC, PROFILES);
        assert!(after.len() <= 2 * before.len(), "seed {seed}");
        assert_eq!(runs(after), before, "seed {seed}");
    }
}

#[test]
fn every_answer_the_store_gives_about_coverage_is_the_same_after_folding() {
    // The latest reading of each reader, scope and kind is the freshness every answer
    // uses: when it was taken, when it was last full, since when it fails, whether a
    // place was read before. A stale or uncovered answer stays so, a fresh one stays fresh.
    let mut k = Kept::new("answers");
    let server = "machine:web-1";
    let visit = crate::servers::VISIT;
    let mut first = None;
    for i in 0..(RUNS_KEPT + 30) {
        let visited = match i {
            0..10 => FULL,
            10..14 => failed("timed out"),
            14..16 => failed("refused"),
            _ => failed("timed out"),
        };
        let shell = if i < 12 { FULL } else { partial("one file") };
        let run = k.run(
            true,
            &[
                (crate::servers::READER, server, visit, visited),
                ("watched-places", MAC, PROFILES, shell),
                ("resolver", MAC, "machines under several names", FULL),
            ],
        );
        first.get_or_insert(run);
        // A watcher's passes among the runs kept whole: as the check read, then in full for a
        // while, one of them with an entry in the journal.
        if i >= 30 {
            for n in 0..6 {
                let said = if n < 3 { shell } else { FULL };
                let pass = k.run(false, &[("watched-places", MAC, PROFILES, said)]);
                if (i, n) == (40, 4) {
                    journal_note(&k.conn, 1, &pass, "added", "").unwrap();
                }
            }
        }
    }
    let answers = |k: &Kept| {
        let c = &k.conn;
        let readings = crate::store::latest_coverage(c).unwrap();
        let read = scopes_read(&readings, crate::servers::READER);
        let problems = crate::covered::problems(c, &readings).unwrap();
        // What each run listed read, and whether it was the first to.
        let groups = machine_groups(c).unwrap();
        let runs: Vec<_> = listed_runs(c)
            .unwrap()
            .into_iter()
            .map(|run| {
                let t = crate::status::totals(c, &run, &groups, &readings, &[]).unwrap();
                let before = read_before_run(c, "watched-places", &run).unwrap();
                let read = (t.partial, t.none, t.machines_unread, t.not_repeated);
                (run, read, before)
            })
            .collect();
        let latest: Vec<_> = readings
            .into_iter()
            .map(|l| {
                (
                    l.reader,
                    l.scope,
                    l.kind,
                    l.completeness,
                    l.reason,
                    l.at,
                    l.last_full,
                    l.cause,
                )
            })
            .collect();
        let unreached: Vec<_> = problems
            .unreached
            .iter()
            .map(|u| (u.scope.clone(), u.since, u.reason.clone()))
            .collect();
        let run = "the next run";
        (
            latest,
            unreached,
            read_before(c, "watched-places", MAC, PROFILES, run).unwrap(),
            read_full_before(c, "watched-places", MAC, PROFILES, run).unwrap(),
            read_full_before(c, crate::servers::READER, server, visit, run).unwrap(),
            read,
            c.query_row(&format!("{LATEST} SELECT COUNT(*) FROM latest"), [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap(),
            // The run that first read each place, which the journal's baselines go by.
            c.query_row(
                "SELECT run_id FROM coverage WHERE reader = 'watched-places'
                   AND completeness != 'none' ORDER BY id LIMIT 1",
                [],
                |r| r.get::<_, String>(0),
            )
            .unwrap(),
            runs,
        )
    };
    let before = answers(&k);
    assert!(k.fold() > 0);
    assert_eq!(answers(&k), before);
    // Since when the server fails is the first failure after the last full visit.
    assert_eq!(before.1[0].1, 1_900_000_000 + 11 * 60);
    assert_eq!(before.7, first.unwrap());
}

/// The runs whose readings of the watched places the fold leaves, by their number, when each of
/// `said` is one run: a full check, or a watcher's pass with no entry in the journal.
fn left_of(tag: &str, said: &[(bool, Said)]) -> Vec<i64> {
    let mut k = Kept::new(tag);
    for (full, s) in said {
        k.run(*full, &[("watched-places", MAC, PROFILES, *s)]);
    }
    k.fold();
    let left = k.history(MAC, PROFILES);
    left.iter().map(|h| (h.3 - 1_900_000_000) / 60).collect()
}

#[test]
fn a_watchers_unchanged_passes_among_the_runs_kept_whole_leave_the_first_and_the_last_that_say_it()
{
    let (check, pass) = (true, false);
    // The checks around them say the same: theirs are the first and the last.
    let mut said = [(pass, FULL); 7];
    (said[0].0, said[6].0) = (check, check);
    assert_eq!(left_of("passes-same", &said), [1, 7]);
    // The checks say otherwise: the passes keep since when and until when they said it.
    (said[0].1, said[6].1) = (partial("one file"), partial("one file"));
    assert_eq!(left_of("passes-other", &said), [1, 2, 6, 7]);
    // The latest reading stays, a watcher's too.
    assert_eq!(left_of("passes-latest", &said[..6]), [1, 2, 6]);
}

#[test]
fn a_watchers_pass_that_reads_otherwise_among_the_runs_kept_whole_stays_with_those_beside_it() {
    let other_cause = Said {
        cause: Some(Cause::NotGiven),
        ..failed("one")
    };
    for (n, other) in [partial("one"), failed("two"), other_cause, FULL]
        .into_iter()
        .enumerate()
    {
        let mut said = [(false, failed("one")); 9];
        said[0].0 = true;
        said[4].1 = other;
        let left = left_of(&format!("passes-differ-{n}"), &said);
        assert_eq!(left, [1, 4, 5, 6, 9], "{n}");
    }
}

#[test]
fn a_watchers_pass_dated_before_the_one_before_it_moves_no_time_among_the_runs_kept_whole() {
    let mut k = Kept::new("passes-time");
    let reading = [("watched-places", MAC, PROFILES, FULL)];
    k.run(true, &reading);
    for i in 0..8 {
        // The clock is set back by an hour from the fifth pass on.
        k.skew = if i < 4 { 0 } else { -3600 };
        k.run(false, &reading);
    }
    k.fold();
    let left: Vec<i64> = (k.history(MAC, PROFILES).iter())
        .map(|h| (h.3 - 1_900_000_000) / 60)
        .collect();
    assert_eq!(left, [1, 5, 6 - 60, 9 - 60]);
}

#[test]
fn a_watchers_pass_with_an_entry_in_the_journal_keeps_every_reading_among_the_runs_kept_whole() {
    let mut k = Kept::new("passes-journaled");
    let readings = [
        ("watched-places", MAC, PROFILES, FULL),
        ("watched-places", MAC, "cron tables", FULL),
    ];
    k.run(true, &readings);
    let passes: Vec<String> = (0..5).map(|_| k.run(false, &readings)).collect();
    journal_note(&k.conn, 1, &passes[2], "added", "").unwrap();
    let last = k.run(true, &readings);
    assert_eq!(k.fold(), 8);
    for kind in [PROFILES, "cron tables"] {
        let runs: Vec<String> = (k.history(MAC, kind).into_iter()).map(|h| h.2).collect();
        assert_eq!(runs[1..], [passes[2].clone(), last.clone()]);
    }
}

#[test]
fn a_run_not_in_the_journal_that_is_no_watchers_keeps_every_reading_among_the_runs_kept_whole() {
    let mut k = Kept::new("passes-of-another");
    let reading = [("watched-places", MAC, PROFILES, FULL)];
    let mut kept = vec![k.run(true, &reading)];
    for _ in 0..3 {
        k.run(false, &reading);
        kept.push(k.run_of(SAMPLE_RUN, &reading));
        k.run(false, &reading);
    }
    kept.push(k.run(true, &reading));
    assert_eq!(k.fold(), 6);
    let left: Vec<String> = (k.history(MAC, PROFILES).into_iter())
        .map(|h| h.2)
        .collect();
    assert_eq!(left, kept);
}

#[test]
fn readings_of_two_readers_of_one_place_are_folded_each_in_its_own_history() {
    // Freshness is told per reader, scope and kind: one reader's readings never end a run
    // of another's, nor stand for its first or its latest.
    let mut k = Kept::new("readers");
    for _ in 0..6 {
        k.run(
            true,
            &[("brew", MAC, BREW, FULL), ("another", MAC, BREW, FULL)],
        );
    }
    for _ in 0..RUNS_KEPT {
        k.run(true, &[("watched-places", MAC, PROFILES, FULL)]);
    }
    assert_eq!(k.fold(), 8);
    let each: Vec<(String, i64, i64)> = k
        .conn
        .prepare(
            "SELECT reader, MIN(observed_at), MAX(observed_at) FROM coverage
             WHERE kind = ?1 GROUP BY reader ORDER BY reader",
        )
        .unwrap()
        .query_map([BREW], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let at = |run: i64| 1_900_000_000 + run * 60;
    assert_eq!(
        each,
        [
            ("another".to_string(), at(1), at(6)),
            ("brew".to_string(), at(1), at(6))
        ]
    );
}

#[test]
fn a_reading_written_after_a_run_never_makes_the_runs_reading_not_the_first() {
    // The status reports the latest full check; a watcher or a later check that read after
    // it has not read before it.
    let mut k = Kept::new("before-run-later");
    let check = k.run(true, &[("watched-places", MAC, PROFILES, FULL)]);
    let watcher = k.run(false, &[("watched-places", MAC, PROFILES, FULL)]);
    let next = k.run(true, &[("watched-places", MAC, PROFILES, FULL)]);
    let before = |run: &str| read_before_run(&k.conn, "watched-places", run).unwrap();
    assert!(!before(&check));
    assert!(before(&watcher));
    assert!(before(&next));
    // The same of a run that read other things only: its place is its own first row.
    let mut k = Kept::new("before-run-later-other");
    let check = k.run(true, &[("brew", MAC, BREW, FULL)]);
    k.run(false, &[("watched-places", MAC, PROFILES, FULL)]);
    assert!(!read_before_run(&k.conn, "watched-places", &check).unwrap());
}

#[test]
fn an_earlier_reading_of_the_reader_of_any_completeness_and_kind_is_a_reading_before() {
    // A reader that tried and read nothing has still read, as the baseline counts it.
    for (full, said) in [
        (true, FULL),
        (true, partial("one file")),
        (true, failed("not readable")),
        (false, failed("not readable")),
    ] {
        let mut k = Kept::new("before-run-any");
        k.run(full, &[("watched-places", MAC, BREW, said)]);
        let run = k.run(true, &[("watched-places", MAC, PROFILES, FULL)]);
        assert!(
            read_before_run(&k.conn, "watched-places", &run).unwrap(),
            "{}",
            said.completeness
        );
    }
}

#[test]
fn another_readers_earlier_readings_are_no_reading_before_of_this_one() {
    let mut k = Kept::new("before-run-other");
    k.run(true, &[("brew", MAC, BREW, FULL)]);
    let run = k.run(
        true,
        &[
            ("brew", MAC, BREW, FULL),
            ("watched-places", MAC, PROFILES, FULL),
        ],
    );
    assert!(!read_before_run(&k.conn, "watched-places", &run).unwrap());
    assert!(read_before_run(&k.conn, "brew", &run).unwrap());
}

#[test]
fn a_run_that_wrote_no_row_has_every_reading_of_the_reader_before_it() {
    // Where the run has no place in the order of rows, no reading is taken for its first.
    let mut k = Kept::new("before-run-none");
    assert!(!read_before_run(&k.conn, "watched-places", "a run that wrote nothing").unwrap());
    k.run(false, &[("watched-places", MAC, PROFILES, FULL)]);
    assert!(read_before_run(&k.conn, "watched-places", "a run that wrote nothing").unwrap());
    assert!(!read_before_run(&k.conn, "brew", "a run that wrote nothing").unwrap());
}

#[test]
fn folding_never_makes_a_later_runs_reading_the_first() {
    // The fold keeps the first reading of each reader, scope and kind, and a run whose rows
    // it took out wrote no row it could be placed by.
    let mut k = Kept::new("before-run-folded");
    let runs: Vec<String> = (0..(RUNS_KEPT + 4))
        .map(|_| k.run(true, &[("watched-places", MAC, PROFILES, FULL)]))
        .collect();
    let answers = |k: &Kept| -> Vec<bool> {
        runs.iter()
            .map(|r| read_before_run(&k.conn, "watched-places", r).unwrap())
            .collect()
    };
    let before = answers(&k);
    assert!(k.fold() > 0);
    assert_eq!(answers(&k), before);
    assert_eq!(before.iter().filter(|b| !**b).count(), 1);
    assert!(!before[0]);
}

#[test]
fn folding_never_lowers_a_time_an_answer_reads_when_times_go_back() {
    // A server's reading is dated by its sweep, and any reading by a clock that can go
    // back: times need not grow with the row id. A reading dated before the one before it
    // starts a run of its own, so the latest and the earliest time of each are kept.
    let mut k = Kept::new("time");
    let server = "machine:web-1";
    for t in [100, 300, 200, 210, 220] {
        k.runs += 1;
        let run_id = format!("{}-000000000", 1_900_000_000 + k.runs * 60);
        journal_note(&k.conn, t, &run_id, "run_started", "").unwrap();
        let tx = k.conn.transaction().unwrap();
        put_entity(&tx, server).unwrap();
        let r = Reading {
            reader: crate::servers::READER,
            scope: server,
            kind: "system packages",
            run_id: &run_id,
            at: t,
            observed_at: t,
        };
        put_coverage(&tx, &r, "full", None, &Gap::default()).unwrap();
        tx.commit().unwrap();
        journal_note(&k.conn, t, &run_id, "run_finished", "").unwrap();
    }
    for _ in 0..RUNS_KEPT {
        k.run(true, &[("brew", MAC, BREW, FULL)]);
    }
    // The owner said the server was retired at 150: the reading at 300 contradicts it.
    let tx = k.conn.transaction().unwrap();
    crate::owner::say(
        &tx,
        server,
        &[server.to_string()],
        "retired",
        "moved",
        Via::Command,
        150,
        "owner-1",
    )
    .unwrap();
    tx.commit().unwrap();
    let answers = |k: &Kept| {
        let last_full = crate::store::latest_coverage(&k.conn)
            .unwrap()
            .into_iter()
            .find(|l| l.scope == server)
            .unwrap()
            .last_full;
        let seen = crate::owner::standing(&k.conn).unwrap()[0].contradiction();
        (last_full, seen)
    };
    let before = answers(&k);
    assert_eq!(before.0, Some(300));
    assert_eq!(k.fold(), 1);
    assert_eq!(answers(&k), before);
    let left: Vec<i64> = k
        .history(server, "system packages")
        .into_iter()
        .map(|h| h.3)
        .collect();
    assert_eq!(left, [100, 300, 200, 220]);
}

#[test]
fn a_fold_beside_a_reader_that_holds_the_store_folds_and_the_reader_keeps_what_it_read() {
    let mut k = Kept::new("busy");
    for _ in 0..(RUNS_KEPT + 5) {
        k.run(true, &[("brew", MAC, BREW, FULL)]);
    }
    let rows = k.rows();
    let reader = Connection::open(k.dir.join("store.db")).unwrap();
    let held = reader.unchecked_transaction().unwrap();
    let count = |c: &Connection| -> i64 {
        c.query_row("SELECT COUNT(*) FROM coverage", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(count(&held), rows);
    tidy(&k.conn);
    assert_eq!((k.rows(), count(&held)), (rows - 3, rows));
}

#[test]
fn only_a_file_a_quarter_or_more_free_is_rewritten() {
    // Rewriting the file takes as long as the store is large and shuts readers out
    // meanwhile: the few pages a run frees in the ordinary way stay free for the next run.
    assert!(!worth_giving_back(0, 0));
    assert!(!worth_giving_back(0, 100));
    assert!(!worth_giving_back(24, 100));
    assert!(worth_giving_back(25, 100));
    assert!(worth_giving_back(57_000, 57_861));
}

#[test]
fn a_run_that_leaves_little_free_keeps_its_free_pages_for_the_rows_written_next() {
    let mut k = Kept::new("free-little");
    let scopes: Vec<String> = (0..40).map(|i| format!("machine:m{i}")).collect();
    let readings: Vec<(&str, &str, &str, Said)> = scopes
        .iter()
        .map(|s| ("brew", s.as_str(), BREW, FULL))
        .collect();
    for _ in 0..RUNS_KEPT {
        k.run(true, &readings);
    }
    // A few pages freed, as by the readings an ordinary run folds.
    k.conn
        .execute_batch(
            "CREATE TABLE spare (v TEXT);
             WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100)
             INSERT INTO spare SELECT hex(randomblob(100)) FROM n;
             DROP TABLE spare;",
        )
        .unwrap();
    let (free, pages) = free_pages(&k.conn).unwrap();
    assert!(
        free > 0 && !worth_giving_back(free, pages),
        "{free} of {pages}"
    );
    tidy(&k.conn);
    assert_eq!(free_pages(&k.conn).unwrap(), (free, pages));
}

#[test]
fn space_given_back_beside_a_reader_reaches_the_file_by_a_later_run() {
    // The vacuum after a fold goes through beside a reader, and the reader's older state
    // keeps the checkpoint from copying it into the file. The next run folds almost
    // nothing, and its checkpoint cuts the file.
    let mut k = Kept::new("free-later");
    let scopes: Vec<String> = (0..40).map(|i| format!("machine:m{i}")).collect();
    let readings: Vec<(&str, &str, &str, Said)> = scopes
        .iter()
        .map(|s| ("brew", s.as_str(), BREW, FULL))
        .collect();
    for _ in 0..(RUNS_KEPT + 200) {
        k.run(true, &readings);
    }
    let path = k.dir.join("store.db");
    let size = || std::fs::metadata(&path).unwrap().len();
    k.fold();
    // Include the fold's last pages even when they are still in the WAL.
    k.conn
        .execute_batch("PRAGMA wal_checkpoint(PASSIVE)")
        .unwrap();
    let before = size();
    let reader = Connection::open(&path).unwrap();
    reader
        .execute_batch("BEGIN; SELECT COUNT(*) FROM coverage;")
        .unwrap();
    tidy(&k.conn);
    assert_eq!(size(), before);
    reader.execute_batch("COMMIT").unwrap();
    drop(reader);
    k.run(true, &readings);
    tidy(&k.conn);
    assert!(size() * 3 < before, "{} bytes of {before}", size());
}

#[test]
fn the_runs_kept_whole_and_the_latest_finished_keep_every_reading_they_made() {
    // The fold keeps every reading of these runs, and `immunity status` asks what the latest
    // finished one read: a run in the middle of unchanged readings still read them, and is
    // never shown as having read nothing or everything.
    let mut k = Kept::new("window");
    let readings = [
        ("brew", MAC, BREW, failed("no output")),
        ("watched-places", MAC, PROFILES, FULL),
    ];
    let mut runs = Vec::new();
    for _ in 0..(RUNS_KEPT + 10) {
        runs.push(k.run(true, &readings));
    }
    // Runs that died before they finished, after the latest one that finished.
    let finished = runs.last().unwrap().clone();
    for _ in 0..(RUNS_KEPT + 5) {
        k.runs += 1;
        let at = 1_900_000_000 + k.runs * 60;
        let run_id = format!("{at}-000000000");
        journal_note(&k.conn, at, &run_id, "run_started", "").unwrap();
        let tx = k.conn.transaction().unwrap();
        for (reader, scope, kind, said) in &readings {
            let r = Reading {
                reader,
                scope,
                kind,
                run_id: &run_id,
                at,
                observed_at: at,
            };
            put_coverage(
                &tx,
                &r,
                said.completeness,
                said.reason,
                &Gap::when(said.cause),
            )
            .unwrap();
        }
        tx.commit().unwrap();
        runs.push(run_id);
    }
    let per_run = |k: &Kept, run: &str| {
        let groups = machine_groups(&k.conn).unwrap();
        let latest = crate::store::latest_coverage(&k.conn).unwrap();
        let t = crate::status::totals(&k.conn, run, &groups, &latest, &[]).unwrap();
        (t.partial, t.none, t.machines_unread, t.not_repeated)
    };
    let kept: Vec<&String> = runs[runs.len() - RUNS_KEPT as usize..]
        .iter()
        .chain([&finished])
        .collect();
    let before: Vec<_> = kept.iter().map(|r| per_run(&k, r)).collect();
    assert!(k.fold() > 0);
    let after: Vec<_> = kept.iter().map(|r| per_run(&k, r)).collect();
    assert_eq!(after, before);
    assert!(before.iter().all(|t| t.1 == 1), "{before:?}");
}

#[test]
fn a_place_read_before_and_not_in_a_run_is_not_repeated_unless_what_holds_it_is_gone() {
    // `located_on` decides it: a checkout whose only one was retracted is gone; one with a
    // live one again is not, nor is a machine, which has none.
    let mut k = Kept::new("not-repeated");
    let (gone, back) = ("checkout:machine:mac/gone", "checkout:machine:mac/back");
    let read = |scope| {
        (
            crate::lockfiles::READER,
            scope,
            crate::lockfiles::KIND,
            FULL,
        )
    };
    let server = (
        crate::servers::READER,
        "machine:web-1",
        crate::servers::PACKAGES,
        FULL,
    );
    k.run(true, &[read(gone), read(back), server]);
    for (layer, subject) in [("retracted", gone), ("retracted", back), ("live", back)] {
        k.conn
            .execute(
                "INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind,
                                        source_ref, basis, observed_at, run_id, retracted_at)
                 VALUES (?1, ?2, 'located_on', ?3, 'checkouts', ?2, ?4, '', ?5, 1, 'r1',
                         CASE WHEN ?1 = 'retracted' THEN 2 END)",
                params![
                    layer,
                    subject,
                    MAC,
                    crate::lockfiles::KIND,
                    crate::lockfiles::BASIS
                ],
            )
            .unwrap();
    }
    let run = k.run(true, &[("watched-places", MAC, PROFILES, FULL)]);
    let groups = machine_groups(&k.conn).unwrap();
    let latest = crate::store::latest_coverage(&k.conn).unwrap();
    assert_eq!(
        crate::status::totals(&k.conn, &run, &groups, &latest, &[])
            .unwrap()
            .not_repeated,
        2
    );
}

#[test]
fn a_machine_that_a_live_fact_only_points_at_is_known() {
    let mut k = Kept::new("pointed-at");
    let (far, checkout) = ("machine:far", "checkout:machine:far/work");
    let tx = k.conn.transaction().unwrap();
    put_entity(&tx, far).unwrap();
    put_entity(&tx, checkout).unwrap();
    tx.execute(
        "INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind,
                                source_ref, basis, observed_at, run_id)
         VALUES ('live', ?1, 'located_on', ?2, 'checkouts', ?1, ?3, '', ?4, 1, 'r1')",
        params![
            checkout,
            far,
            crate::lockfiles::KIND,
            crate::lockfiles::BASIS
        ],
    )
    .unwrap();
    assert_eq!(machine_groups(&tx).unwrap(), [[far]]);
}

#[test]
fn nothing_is_folded_before_any_run_journaled_nor_from_the_runs_kept_whole() {
    let mut k = Kept::new("young");
    for _ in 0..5 {
        k.run(false, &[("watched-places", MAC, PROFILES, FULL)]);
    }
    assert_eq!((k.fold(), k.rows()), (0, 5));
    for _ in 0..RUNS_KEPT {
        k.run(true, &[("watched-places", MAC, PROFILES, FULL)]);
    }
    // The watcher's readings before the first run are older than every run kept whole.
    assert_eq!(k.fold(), 3);
    assert_eq!(k.fold(), 0);
}

#[test]
fn a_store_kept_whole_by_an_earlier_build_is_folded_and_its_file_gives_the_space_back() {
    let mut k = Kept::new("earlier");
    let readings: Vec<(&str, String, &str, Said)> = (0..40)
        .map(|i| {
            (
                "watched-places",
                format!("file:mac/f{i}"),
                crate::watched::CONTENT,
                FULL,
            )
        })
        .collect();
    let readings: Vec<(&str, &str, &str, Said)> = readings
        .iter()
        .map(|(r, s, kind, said)| (*r, s.as_str(), *kind, *said))
        .collect();
    for _ in 0..(RUNS_KEPT + 200) {
        k.run(true, &readings);
    }
    let path = k.dir.join("store.db");
    let size = || std::fs::metadata(&path).unwrap().len();
    let before = size();
    tidy(&k.conn);
    assert!(size() * 3 < before, "{} then {before}", size());
    assert_eq!(k.rows(), 40 * (RUNS_KEPT + 2));
}

#[test]
fn a_store_held_by_another_process_when_a_read_access_reads_is_store_busy_exit_4() {
    // In write-ahead mode only a connection that holds the file itself, as SQLite's
    // exclusive locking mode does, keeps a reader out; whichever read meets it, the error
    // is told by the one mapping.
    let dir = crate::common::Scratch::new("read-busy");
    let path = dir.join("store.db");
    drop(open_or_make(&path).unwrap());
    let holder = Connection::open(&path).unwrap();
    holder
        .execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE")
        .unwrap();
    let refused = read(&path, |c| Ok(id(c)?)).unwrap_err();
    assert_eq!(
        (refused.code, refused.exit()),
        (Code::StoreBusy, 4),
        "{refused}"
    );
}

#[test]
fn a_pipe_or_a_link_to_a_device_in_place_of_a_lock_file_is_an_error_and_never_holds_a_status() {
    let dir = crate::common::Scratch::new("store-held-refused");
    let [pipe, zero, ..] = crate::open::tests::refusals(&dir);
    for path in [pipe, zero] {
        let held = crate::open::tests::within(move || held(&path).is_err());
        assert_eq!(held, Some(true));
    }
}

#[test]
fn connections_keep_temp_tables_in_memory_a_writer_syncs_every_commit_and_readers_size_their_cache()
{
    // What a command said it recorded is on disk when it answers: a writer keeps SQLite's
    // FULL (2), which syncs the log at every commit.
    let dir = crate::common::Scratch::new("store-pragmas");
    let path = dir.join("store.db");
    let w = open_or_make(&path).unwrap();
    let pragma = |c: &Connection, p: &str| c.query_row(p, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(pragma(&w, "PRAGMA temp_store"), 2);
    assert_eq!(pragma(&w, "PRAGMA synchronous"), 2);
    // And the copy of the log into the file waits for the drive, so a power cut leaves a
    // store that opens.
    assert_eq!(pragma(&w, "PRAGMA checkpoint_fullfsync"), 1);
    drop(w);
    let r = open_read_only(&path).unwrap();
    assert_eq!(pragma(&r, "PRAGMA cache_size"), -65536);
    assert_eq!(pragma(&r, "PRAGMA temp_store"), 2);
    drop(r);
    let (cache, temp) = read(&path, |c| {
        Ok((
            pragma(c, "PRAGMA cache_size"),
            pragma(c, "PRAGMA temp_store"),
        ))
    })
    .unwrap();
    assert_eq!((cache, temp), (-65536, 2));
}

#[test]
fn checkouts_counts_only_live_checkout_entities() {
    let dir = crate::common::Scratch::new("store-checkouts");
    let conn = open_or_make(&dir.join("store.db")).unwrap();
    assert_eq!(checkouts(&conn).unwrap(), 0);
    let tx = conn.unchecked_transaction().unwrap();
    for id in [
        "machine:mac",
        "checkout:machine:mac/a",
        "checkout:machine:mac/b",
        "checkout:machine:mac/gone",
        "file:machine:mac/.zshrc",
    ] {
        put_entity(&tx, id).unwrap();
    }
    tx.execute(
        "INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind,
                                source_ref, basis, observed_at, run_id, retracted_at)
         VALUES ('live', 'checkout:machine:mac/a', 'located_on', 'machine:mac',
                 'checkouts', 'machine:mac', 'checkouts under the home folder',
                 's', 'observed', 1, 'r1', NULL),
                ('live', 'checkout:machine:mac/b', 'located_on', 'machine:mac',
                 'checkouts', 'machine:mac', 'checkouts under the home folder',
                 's', 'observed', 1, 'r1', NULL),
                ('retracted', 'checkout:machine:mac/gone', 'located_on', 'machine:mac',
                 'checkouts', 'machine:mac', 'checkouts under the home folder',
                 's', 'observed', 1, 'r1', 2),
                ('live', 'file:machine:mac/.zshrc', 'located_on', 'machine:mac',
                 'watched-places', 'machine:mac', 'shell profiles of zsh and bash',
                 's', 'observed', 1, 'r1', NULL)",
        [],
    )
    .unwrap();
    tx.commit().unwrap();
    assert_eq!(checkouts(&conn).unwrap(), 2);
}

#[test]
fn a_store_learns_the_name_of_every_reading_of_what_runs_by_itself_and_no_other() {
    // A kind missing here fails the reading that writes it; one more would be a kind no reading
    // writes, as of a way that is only looked for and not read.
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(&schema()).unwrap();
    conn.execute_batch(schema::AUTORUN_NAMES).unwrap();
    let names = |sql: &str| -> BTreeSet<String> {
        let mut stmt = conn.prepare(sql).unwrap();
        let rows = stmt.query_map([], |r| r.get(0)).unwrap();
        rows.map(Result::unwrap).collect()
    };
    let points = crate::autorun::POINTS.iter().filter(|p| p.read_here());
    let mut read: BTreeSet<String> = points.map(|p| p.kind()).collect();
    read.insert(crate::autorun::PRESENT_KIND.to_string());
    read.insert(crate::autorun::HOME_OTHERS_KIND.to_string());
    read.extend(crate::watched::kinds().iter().map(|k| k.1.to_string()));
    assert_eq!(names("SELECT name FROM coverage_kind"), read);
    let holds = BTreeSet::from([crate::autorun::HOLDS.to_string()]);
    assert_eq!(names("SELECT name FROM predicate"), holds);
}
