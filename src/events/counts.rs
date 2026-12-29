//! What a reading leaves in the store: where each file was read up to, the counts and totals,
//! the level's state and its coverage.

use super::arrivals::{Arrival, Arrivals, Lacked, Quiet, names};
use super::evaluate::{FORK_AT, Pending, START_AT};
use super::fields::MARKS;
use super::level::{KindCollected, Since, spared_from, tally_since};
use super::reader::{FileAt, Found, Left};
use super::{
    BEGUN, DAY, FAILED, FAILING, FileKinds, HOUR, KEEP, KEEP_MATCHES, KIND, KIND_FILES,
    NOT_INSTALLED, PAUSED, READER, REFUSED, RUNNING,
};
use crate::event_log::files::NotCollected;
use crate::event_log::{CONNECTION_AT, FILE_KINDS, FORK};
use crate::sigma::unknown::Why;
use crate::store::{Cause, Gap, Reading};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::collections::{BTreeMap, BTreeSet};

/// What a reading read.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Tally {
    pub starts: i64,
    pub lost: i64,
    pub unknown_gaps: i64,
    pub unreadable: i64,
    pub other: i64,
    pub removed_cap: i64,
    pub removed_unread: i64,
    /// Forks missing from their own numbering, one more each time that number fell, or that did not
    /// say who forked whom.
    pub forks_lost: i64,
    /// Times the filter ended a run because eslogger held more than its bound. No loss of its own:
    /// the new run that follows is counted in `unknown_gaps`.
    pub ended_at_bound: i64,
}

impl Tally {
    /// Nothing the log held was lost, unreadable or deleted before it was read: every start
    /// it held was read, and so judged by the rules. The same test as full coverage.
    pub fn whole(&self) -> bool {
        self.gaps().is_empty()
    }

    /// What was lost, unreadable or deleted before it was read, each with its count, in
    /// coverage's words. A file the size cap deleted after this reader read it to its end lost
    /// nothing a rule judges: it shortens only what can be read again (`event_gone`), so
    /// `removed_cap` is not a gap. One the cap deleted before that is in `removed_unread`.
    fn gaps(&self) -> Vec<String> {
        let mut said = Vec::new();
        if self.lost > 0 {
            said.push(format!(
                "program starts missing from the numbering: {}",
                self.lost
            ));
        }
        if self.unknown_gaps > 0 {
            said.push(format!(
                "times eslogger started again, each a loss of unknown size: {}",
                self.unknown_gaps
            ));
        }
        if self.unreadable > 0 {
            said.push(format!("lines that could not be read: {}", self.unreadable));
        }
        if self.removed_unread > 0 {
            said.push(format!(
                "log files deleted before this reader read them to their end: {}",
                self.removed_unread
            ));
        }
        if self.forks_lost > 0 {
            said.push(format!(
                "forks missing from the numbering or not made out: {}",
                self.forks_lost
            ));
        }
        said
    }

    /// Every start the log held was read, whatever forks were lost.
    pub(crate) fn starts_whole(&self) -> bool {
        self.lost + self.unknown_gaps == 0 && self.shared_whole()
    }

    /// Nothing the log held was unreadable or deleted before it was read, whatever its kind:
    /// what file events share with program starts.
    pub(super) fn shared_whole(&self) -> bool {
        self.unreadable + self.removed_unread == 0
    }
}

/// What a reading read of file events. Lines that could not be read at all, and hours deleted,
/// are counted once in `Tally` and judge both kinds.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FileTally {
    pub files: i64,
    pub lost: i64,
    pub unknown_gaps: i64,
    pub unreadable: i64,
}

impl FileTally {
    /// What was lost or could not be made out of file events, each with its count, in
    /// coverage's words.
    pub(super) fn gaps(&self) -> Vec<String> {
        let mut said = Vec::new();
        if self.lost > 0 {
            said.push(format!(
                "file events missing from the numbering: {}",
                self.lost
            ));
        }
        if self.unknown_gaps > 0 {
            said.push(format!(
                "times the numbering of file events started again, each a loss of unknown size: {}",
                self.unknown_gaps
            ));
        }
        if self.unreadable > 0 {
            said.push(format!(
                "file events that could not be made out: {}",
                self.unreadable
            ));
        }
        said
    }
}

/// Writes how far each log file was read, from `stored` to `now`: a file that left, or that is
/// another file under its name (`FileAt::goes_on`), goes with its rows (`remove_file`), and
/// each other file's place moves on. Returns the ids of the files read, by name.
pub(super) fn put_files(
    tx: &Transaction,
    stored: &BTreeMap<String, FileAt>,
    now: &BTreeMap<String, FileAt>,
    gone: &BTreeSet<String>,
) -> rusqlite::Result<BTreeMap<String, i64>> {
    // Whether it is the same file was decided against the file itself, as it was listed and read
    // (`relist`, `FileAt::goes_on`): a file taken for another one is in `gone`.
    for name in stored.keys() {
        if gone.contains(name) || !now.contains_key(name) {
            remove_file(tx, name)?;
        }
    }
    let mut ids = BTreeMap::new();
    for (name, at) in now {
        let updated = tx.execute(
            "UPDATE event_file SET head_len = ?2, head = ?3, offset = ?4, ended = ?5, gone = ?6
             WHERE name = ?1",
            params![
                name,
                at.head_len as i64,
                at.head,
                at.offset as i64,
                at.ended,
                at.gone
            ],
        )?;
        if updated == 0 {
            tx.execute(
                "INSERT INTO event_file (name, inode, head_len, head, offset, ended, gone)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    name,
                    at.inode as i64,
                    at.head_len as i64,
                    at.head,
                    at.offset as i64,
                    at.ended,
                    at.gone
                ],
            )?;
        }
        let id: i64 = tx.query_row("SELECT id FROM event_file WHERE name = ?1", [name], |r| {
            r.get(0)
        })?;
        ids.insert(name.clone(), id);
    }
    Ok(ids)
}

/// Takes a log file's row out of the store, with every row of the record on its lines, and keeps
/// the largest number of a row of the record that ever went (`event_level.removed_seq`), so that
/// a caller of `immunity matches` whose place is before it is told rows are gone. The one way a
/// row of the record goes.
fn remove_file(tx: &Transaction, name: &str) -> rusqlite::Result<()> {
    let max_seq: i64 = tx.query_row(
        "SELECT COALESCE(MAX(r.seq), 0) FROM rule_line r JOIN event_file f ON f.id = r.file
         WHERE f.name = ?1",
        [name],
        |r| r.get(0),
    )?;
    tx.execute(
        "UPDATE event_level SET removed_seq = MAX(removed_seq, ?1)",
        [max_seq],
    )?;
    tx.execute(
        "DELETE FROM rule_step WHERE seq IN (SELECT r.seq FROM rule_line r JOIN event_file f
             ON f.id = r.file WHERE f.name = ?1)",
        [name],
    )?;
    tx.execute(
        "DELETE FROM rule_line WHERE file IN (SELECT id FROM event_file WHERE name = ?1)",
        [name],
    )?;
    tx.execute("DELETE FROM event_file WHERE name = ?1", [name])?;
    Ok(())
}

/// Matches read in a file that left, or became another file, before they were written
/// (`Matched::drop_file`): they are given a number of the record that no row holds, and it is kept
/// as the largest that went, so a caller of `immunity matches` whose place is before it is told
/// matches are gone. `sqlite_sequence` is SQLite's own count of `rule_line`'s numbers, which it
/// lets a program raise; a number raised there is never given to a row.
/// Returns that number.
pub(super) fn give_gone(tx: &Transaction) -> rusqlite::Result<i64> {
    tx.execute(
        "INSERT INTO sqlite_sequence (name, seq) SELECT 'rule_line', 0
         WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'rule_line')",
        [],
    )?;
    tx.execute(
        "UPDATE sqlite_sequence SET seq = seq + 1 WHERE name = 'rule_line'",
        [],
    )?;
    tx.execute(
        "UPDATE event_level SET removed_seq =
             (SELECT seq FROM sqlite_sequence WHERE name = 'rule_line')",
        [],
    )?;
    tx.query_row(
        "SELECT seq FROM sqlite_sequence WHERE name = 'rule_line'",
        [],
        |r| r.get(0),
    )
}

/// The span of a row of `event_count`, in seconds: what one reader reads in ten seconds is added
/// to one row, so a day holds at most 8,640 rows and as many more as full checks started, where
/// the watcher before the evaluator wrote two rows every ten seconds. The status and the pages
/// read the rows by time (`Since`), and an answer of `immunity matches` reads `event_total`.
const COUNT_EVERY: i64 = 10;

/// The counts `event_total` keeps, by their columns: each of `Tally`, of `FileTally` and the events
/// judged in a shadow of the sequences (the first `COUNTS`, which `event_count` keeps under the
/// same names), for each of `MARKS` the writes in which some judged line did not give it, and the
/// program starts whose parent was found each way (`parents::Found::ALL`), and the pairs of an event
/// and a rule that could not judge it, by why (`unknown::Why::ALL`).
pub const TOTALS: usize = 28;
pub(super) const COUNTS: usize = 14;
/// Where in `TOTAL_COLUMNS` the events judged in a shadow stand, the lost forks and the ends of the
/// filter at its bound.
pub(super) const SHADOWED: usize = 11;
const FORKS_LOST: usize = 12;
const ENDED_AT_BOUND: usize = 13;
pub(super) const TOTAL_COLUMNS: [&str; TOTALS] = [
    "starts",
    "lost",
    "unknown_gaps",
    "unreadable",
    "other",
    "removed_cap",
    "removed_unread",
    "files",
    "files_lost",
    "files_unknown_gaps",
    "files_unreadable",
    "seq_shadowed",
    "forks_lost",
    "ended_at_bound",
    "lacked_0",
    "lacked_1",
    "lacked_2",
    "lacked_3",
    "lacked_4",
    "parents_own_start",
    "parents_launchd",
    "parents_image_at_fork",
    "parents_not_found",
    "parents_forked",
    "not_judged_parent",
    "not_judged_effective_parent",
    "not_judged_signer",
    "not_judged_connection",
];

/// Adds what one write read to the row of `event_count` of its ten seconds (`COUNT_EVERY`), the
/// latest row, unless a full check started since that row was begun: then a new row is begun,
/// which carries where the journal stood, so the check's start orders it whatever the clock
/// (`Since::Check`). The row bears the time of its latest write: a loss added to it is in every
/// window of time that holds the second it was read, and stays in one at most nine seconds longer
/// than it alone would, which says less is covered, never more (`Since::At`). And raises the
/// running totals (`event_total`). Nothing read writes nothing.
pub(super) fn put_counts(
    tx: &Transaction,
    now: i64,
    (t, f, shadowed, lacked, parents, not_judged): (
        &Tally,
        &FileTally,
        i64,
        &Lacked,
        &Parents,
        &[i64; Why::ALL.len()],
    ),
) -> rusqlite::Result<()> {
    let n = [
        t.starts,
        t.lost,
        t.unknown_gaps,
        t.unreadable,
        t.other,
        t.removed_cap,
        t.removed_unread,
        f.files,
        f.lost,
        f.unknown_gaps,
        f.unreadable,
        shadowed,
        t.forks_lost,
        t.ended_at_bound,
    ];
    // A mark of `lacked` and a pair not judged come only with a line judged, which is a start or a
    // file event counted.
    if n.iter().all(|c| *c == 0) {
        return Ok(());
    }
    // Each count is the parameter after `now`, in the order of `TOTAL_COLUMNS`.
    let columns = &TOTAL_COLUMNS[..COUNTS];
    let add: Vec<String> = (columns.iter().enumerate())
        .map(|(i, c)| format!("{c} = {c} + ?{}", i + 2))
        .collect();
    let every_at = COUNTS + 2;
    let added = tx.execute(
        &format!(
            "UPDATE event_count SET {}, at = MAX(at, ?1)
             WHERE id = (SELECT MAX(id) FROM event_count) AND at / ?{every_at} = ?1 / ?{every_at}
               AND NOT EXISTS (SELECT 1 FROM journal j
                               WHERE j.entry = 'run_started' AND j.seq > event_count.journal_seq)",
            add.join(", ")
        ),
        rusqlite::params_from_iter([now].into_iter().chain(n).chain([COUNT_EVERY])),
    )?;
    if added == 0 {
        let values: Vec<String> = (2..=COUNTS + 1).map(|i| format!("?{i}")).collect();
        tx.execute(
            &format!(
                "INSERT INTO event_count (journal_seq, at, {})
                 VALUES ((SELECT COALESCE(MAX(seq), 0) FROM journal), ?1, {})",
                columns.join(", "),
                values.join(", ")
            ),
            rusqlite::params_from_iter([now].into_iter().chain(n)),
        )?;
    }
    let raise: Vec<String> = TOTAL_COLUMNS
        .iter()
        .enumerate()
        .map(|(i, c)| format!("{c} = {c} + ?{}", i + 1))
        .collect();
    tx.execute(
        &format!(
            "INSERT INTO event_total VALUES (1{}) ON CONFLICT (id) DO NOTHING",
            ", 0".repeat(TOTALS)
        ),
        [],
    )?;
    let by = (n.into_iter())
        .chain(lacked.0.map(i64::from))
        .chain(parents.0)
        .chain(*not_judged);
    tx.execute(
        &format!("UPDATE event_total SET {}", raise.join(", ")),
        rusqlite::params_from_iter(by),
    )?;
    Ok(())
}

/// The first `COUNTS` of `TOTAL_COLUMNS`, in that order, as what they count.
pub(super) fn tallies(n: &[i64]) -> (Tally, FileTally) {
    (
        Tally {
            starts: n[0],
            lost: n[1],
            unknown_gaps: n[2],
            unreadable: n[3],
            other: n[4],
            removed_cap: n[5],
            removed_unread: n[6],
            forks_lost: n[FORKS_LOST],
            ended_at_bound: n[ENDED_AT_BOUND],
        },
        FileTally {
            files: n[7],
            lost: n[8],
            unknown_gaps: n[9],
            unreadable: n[10],
        },
    )
}

/// The running totals of every count since the store was made (`event_total`), in the order of
/// `TOTAL_COLUMNS`: all 0 before any line was read.
pub fn totals(conn: &Connection) -> rusqlite::Result<[i64; TOTALS]> {
    let row = conn
        .query_row(
            &format!(
                "SELECT {} FROM event_total WHERE id = 1",
                TOTAL_COLUMNS.join(", ")
            ),
            [],
            |r| {
                let mut n = [0; TOTALS];
                for (i, v) in n.iter_mut().enumerate() {
                    *v = r.get(i)?;
                }
                Ok(n)
            },
        )
        .optional()?;
    Ok(row.unwrap_or([0; TOTALS]))
}

/// What the lines counted between two sets of totals held, the later less the earlier.
pub fn counted_between(earlier: &[i64; TOTALS], later: &[i64; TOTALS]) -> Counted {
    let d: Vec<i64> = later.iter().zip(earlier).map(|(l, e)| l - e).collect();
    let (tally, file_tally) = tallies(&d);
    Counted {
        tally,
        file_tally,
        shadowed: d[SHADOWED],
        lacked: Lacked(std::array::from_fn(|i| d[COUNTS + i] > 0)),
        parents: Parents(std::array::from_fn(|i| d[COUNTS + MARKS.len() + i])),
        not_judged: std::array::from_fn(|i| d[TOTALS - Why::ALL.len() + i]),
    }
}

/// The pairs of an event and a rule not judged since the store was made, by why (`Why::ALL`).
#[cfg(test)]
pub(crate) fn not_judged(conn: &Connection) -> [i64; Why::ALL.len()] {
    counted_between(&[0; TOTALS], &totals(conn).unwrap()).not_judged
}

/// What the lines counted between two places held: the counts, the events judged in a shadow of
/// the sequences, what some judged line did not give, how the parents of the program starts were
/// found, and the pairs of an event and a rule that could not judge it, by why (`Why::ALL`).
pub struct Counted {
    pub tally: Tally,
    pub file_tally: FileTally,
    pub shadowed: i64,
    pub lacked: Lacked,
    pub parents: Parents,
    pub not_judged: [i64; Why::ALL.len()],
}

/// How many program starts had their parent found each way, in the order of
/// `parents::Found::ALL`: together, every start read.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Parents(pub [i64; crate::parents::Found::ALL.len()]);

impl Parents {
    pub(super) fn count(&mut self, found: crate::parents::Found) {
        let at = crate::parents::Found::ALL.iter().position(|f| *f == found);
        self.0[at.expect("every way is in ALL")] += 1;
    }
}

/// The conclusion of a reading: old counts deleted, and the coverage of program starts and of
/// file events, one row each in place of the one before, as samples keep theirs. `silent_after`
/// is the limit the reading judged by (`events::silent_after`).
pub(super) fn conclude_level(
    tx: &Transaction,
    machine: &str,
    run_id: &str,
    now: i64,
    found: &Found,
    collects: Result<(), &NotCollected>,
    silent_after: i64,
) -> rusqlite::Result<()> {
    // A count since the latest finished full check, or since the start of a check that has not
    // finished, stays, so a clock stepped forward never takes a loss out of `lost_since_check`;
    // with no check started, two days are kept.
    let spared = spared_from(tx)?.unwrap_or(i64::MAX);
    tx.execute(
        "DELETE FROM event_count WHERE at < ?1 AND journal_seq < ?2",
        [now - KEEP, spared],
    )?;
    tx.execute(
        "DELETE FROM rule_match WHERE hour < ?1",
        [(now - KEEP_MATCHES) / HOUR],
    )?;
    let state = state(tx)?.unwrap_or_default();
    let (completeness, reason, cause): (&str, Option<String>, Option<Cause>) = match found {
        Found::NotInstalled => (
            "none",
            Some("the event level is not installed".to_string()),
            Some(Cause::NotGiven),
        ),
        Found::Failed(why, _) => ("none", Some(why.clone()), Some(Cause::Failed)),
        _ if state == NOT_INSTALLED => (
            "none",
            Some("the event level is not installed".to_string()),
            Some(Cause::NotGiven),
        ),
        _ if state == PAUSED => (
            "none",
            Some("the event level is paused and its log is kept".to_string()),
            Some(Cause::NotGiven),
        ),
        _ => covered(
            &state,
            &tally_since(tx, Since::At(now - DAY))?.0,
            silent_after,
        ),
    };
    let gap = match found {
        Found::Failed(_, errno) => Gap::failed(*errno),
        _ => Gap::when(cause),
    };
    tx.execute(
        "DELETE FROM coverage WHERE reader = ?1 AND scope = ?2 AND kind IN (?3, ?4)",
        params![READER, machine, KIND, KIND_FILES],
    )?;
    let reading = Reading {
        reader: READER,
        scope: machine,
        kind: KIND,
        run_id,
        at: now,
        observed_at: now,
    };
    crate::store::put_coverage(tx, &reading, completeness, reason.as_deref(), &gap)?;
    // File events have coverage of their own while the level runs; otherwise the level's
    // state says why nothing is recorded, once.
    if matches!(found, Found::Read) && state == RUNNING {
        let last_day = tally_since(tx, Since::At(now - DAY))?;
        let (completeness, reason, cause) = files_covered(collects, &last_day.0, &last_day.1);
        // What the collector records could not be read: as the system said, with its number.
        let gap = match collects {
            Err(n) if n.cause == Cause::Failed => Gap::failed(n.errno),
            _ => Gap::when(cause),
        };
        let files = Reading {
            kind: KIND_FILES,
            ..reading
        };
        crate::store::put_coverage(tx, &files, completeness, reason.as_deref(), &gap)?;
    }
    Ok(())
}

/// The level's state as the latest conclusion left it, without reading anything else; `None`
/// before any.
pub fn state(conn: &Connection) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT state FROM event_level WHERE id = 1 AND state <> ?1",
        [BEGUN],
        |r| r.get(0),
    )
    .optional()
}

/// Whether the store holds the level's row: a conclusion, or a first pass under way (`put_part`).
pub(super) fn begun(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row("SELECT EXISTS (SELECT 1 FROM event_level)", [], |r| {
        r.get(0)
    })
}

/// Whether the store's first pass over the log is under way, by this reader or by one before it:
/// part of it may be written (`put_part`), or a reading failed, and no conclusion on a log that
/// was read stands. Which file the collector writes is then chosen among all of them, as the pass
/// would have chosen it in one reading (`Reader::look`).
pub(super) fn first_pass(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM event_level WHERE written IS NULL AND state IN (?1, ?2))",
        [BEGUN, FAILED],
        |r| r.get(0),
    )
}

/// The numbering, the filter run, the message version and the last note of a deletion counted, as
/// the level's row keeps them.
pub(super) type Numbers<'a> = (Option<i64>, Option<i64>, Option<i64>, Option<&'a str>);

/// Moves on what the level's row keeps of how far the log was read, in a write that concludes
/// nothing: a conclusion there stays as it is, and with no row one is made that says a first pass
/// is under way (`BEGUN`).
pub(super) fn put_part(
    tx: &Transaction,
    now: i64,
    (last_seq, last_run, version, counted): Numbers,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO event_level (id, read_at, state, last_seq, last_run, version, counted)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT (id) DO UPDATE SET last_seq = excluded.last_seq,
             last_run = excluded.last_run, version = COALESCE(excluded.version, version),
             counted = excluded.counted",
        params![now, BEGUN, last_seq, last_run, version, counted],
    )?;
    Ok(())
}

/// What the pages show of the level that moves with every program start read, and nothing
/// that moves with the clock alone: the state, the latest start read, what the collector said,
/// why a reading failed, and whether file events are collected. File events alone, many a
/// second, do not move it: the pages say their count as made, and the live file says it now.
/// Readings that took nothing leave it as it was.
pub fn basis(conn: &Connection) -> rusqlite::Result<String> {
    // What the collector said, read cut as every reader reads it: this goes into a page's file.
    let level = conn
        .query_row(
            "SELECT state, last_seq, said_by, said, reason FROM event_level
             WHERE id = 1 AND state <> ?1",
            [BEGUN],
            |r| {
                Ok(format!(
                    "{:?}",
                    (
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<i64>>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<String>>(3)?
                            .map(|s| crate::secrets::Kept::Said.read(&s).store()),
                        r.get::<_, Option<String>>(4)?,
                    )
                ))
            },
        )
        .optional()?;
    let Some(level) = level else {
        return Ok(String::new());
    };
    let kinds = collected(conn)?.0;
    let mask: FileKinds = kinds
        .iter()
        .enumerate()
        .filter(|(_, k)| k.collected)
        .fold(0, |m, (i, _)| m | (1 << i));
    Ok(match mask {
        0 => level,
        m => format!("{level} files:{m}"),
    })
}

/// Whether each kind in `FILE_KINDS` is counted as collected, and why not, as the latest reading
/// left it; read only once the level has been read, with the tables the reading made.
pub(super) fn collected(
    conn: &Connection,
) -> rusqlite::Result<([KindCollected; FILE_KINDS.len()], KindCollected)> {
    let mut out: ([KindCollected; FILE_KINDS.len()], KindCollected) = Default::default();
    let mut stmt = conn.prepare("SELECT kind, collected, why FROM event_files")?;
    for row in stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, bool>(1)?,
            r.get::<_, Option<String>>(2)?,
        ))
    })? {
        let (kind, collected, why) = row?;
        if let Some(k) = FILE_KINDS.iter().position(|f| *f == kind) {
            out.0[k] = KindCollected { collected, why };
        } else if kind == FORK {
            out.1 = KindCollected { collected, why };
        }
    }
    Ok(out)
}

/// The coverage of file events while the level runs: none while the collector installed here
/// is not established to record them, with why; else full unless a file event was lost or
/// could not be made out, or a line could not be read or an hour was deleted before it was
/// read, over the last day, which is partial with the cause `covered` gives.
fn files_covered(
    collects: Result<(), &NotCollected>,
    t: &Tally,
    f: &FileTally,
) -> (&'static str, Option<String>, Option<Cause>) {
    if let Err(n) = collects {
        return ("none", Some(n.reason()), Some(n.cause));
    }
    let mut said = f.gaps();
    if !t.shared_whole() {
        said.extend(
            Tally {
                unreadable: t.unreadable,
                removed_unread: t.removed_unread,
                ..Tally::default()
            }
            .gaps(),
        );
    }
    over_the_day(said)
}

/// Full when nothing was lost over the last day, else partial with what was, `not_given`.
fn over_the_day(gaps: Vec<String>) -> (&'static str, Option<String>, Option<Cause>) {
    if gaps.is_empty() {
        return ("full", None, None);
    }
    (
        "partial",
        Some(format!("over the last day, {}", gaps.join("; "))),
        Some(Cause::NotGiven),
    )
}

/// The coverage of a log that was read. Running, it is full unless something was lost,
/// could not be read or was deleted before it was read over the last day `t`, the span the
/// log keeps, which makes it partial with the counts; refused, failing or silent, no program
/// start is being recorded, and the state says why: silent, after `silent_after` seconds of
/// awake time.
///
/// A partial day names the cause `not_given`, a line that could not be read too: the log was
/// read, and what it holds there is no message. Never `failed`, which would hold this Mac in
/// part for the whole day the row speaks of; a loss of any kind holds it from when it was read
/// until a full check that began after it finishes (`Level::lost_since_check`).
fn covered(
    state: &str,
    t: &Tally,
    silent_after: i64,
) -> (&'static str, Option<String>, Option<Cause>) {
    match state {
        RUNNING => over_the_day(t.gaps()),
        REFUSED => (
            "none",
            Some("macOS refuses eslogger Full Disk Access, so no event is recorded".into()),
            Some(Cause::NotGiven),
        ),
        FAILING => (
            "none",
            Some(
                "the event level printed an error after its last line, so no event is recorded"
                    .into(),
            ),
            Some(Cause::NotGiven),
        ),
        _ => (
            "none",
            Some(format!(
                "nothing has been written to the event level's log while the Mac was awake for more than {}",
                match silent_after % 60 {
                    0 => crate::figures::counted(silent_after / 60, "minute", "minutes"),
                    _ => crate::figures::counted(silent_after, "second", "seconds"),
                }
            )),
            Some(Cause::NotGiven),
        ),
    }
}

/// The level's row: the state, when the log was last written to, who said what, the last
/// sequence number, filter run and message version read, and the last note of a deletion counted.
pub(super) fn put_level(
    tx: &Transaction,
    now: i64,
    state: &str,
    written: Option<i64>,
    (said_by, said): (Option<&str>, Option<&str>),
    (last_seq, last_run, version, counted): Numbers,
) -> rusqlite::Result<()> {
    // What the collector printed is text from a source, which can quote a command line: kept cut.
    let said = said.map(|s| crate::secrets::Text::source(s).store());
    tx.execute(
        "INSERT INTO event_level (id, read_at, state, written, said_by, said, reason, last_seq,
                                  last_run, version, counted)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, ?8, ?9)
         ON CONFLICT (id) DO UPDATE SET read_at = excluded.read_at, state = excluded.state,
             written = excluded.written, said_by = excluded.said_by, said = excluded.said,
             reason = NULL, last_seq = excluded.last_seq, last_run = excluded.last_run,
             version = COALESCE(excluded.version, version), counted = excluded.counted",
        params![
            now, state, written, said_by, said, last_seq, last_run, version, counted
        ],
    )?;
    Ok(())
}

/// The level's row of a reading that failed at `now`, with why: nothing the collector said
/// stands beside it.
pub(super) fn put_failed(tx: &Transaction, now: i64, why: &str) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO event_level (id, read_at, state, reason) VALUES (1, ?1, ?2, ?3)
         ON CONFLICT (id) DO UPDATE SET read_at = excluded.read_at, state = excluded.state,
             said_by = NULL, said = NULL, reason = excluded.reason",
        params![now, FAILED, why],
    )?;
    Ok(())
}

/// The cap of the log as this reading found it in the tidy job's launch daemon, whatever else the
/// reading came to.
pub(super) fn put_cap(tx: &Transaction, cap: &Result<u64, String>) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO event_cap (id, bytes, why) VALUES (1, ?1, ?2)
         ON CONFLICT (id) DO UPDATE SET bytes = excluded.bytes, why = excluded.why",
        params![cap.as_ref().ok().map(|b| *b as i64), cap.as_ref().err()],
    )?;
    Ok(())
}

/// The names `event_arrival` gives a kind of event.
fn kind_name(kind: crate::sigma::Kind) -> &'static str {
    match kind {
        crate::sigma::Kind::Process => "program_start",
        crate::sigma::Kind::File => "file_event",
        // No line of a connection keeps one of them.
        crate::sigma::Kind::Connection => "connection",
    }
}

/// What the lines read say of each of `KEEPS`, one row for each of `MARKS` that a line spoke of.
pub(super) fn put_arrivals(tx: &Transaction, arrivals: &Arrivals) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM event_arrival", [])?;
    for ((a, quiet), (kind, keep, _)) in arrivals.0.iter().zip(&arrivals.1).zip(MARKS) {
        let (kept, filled, stopped) = match a {
            Arrival::Unknown => continue,
            Arrival::NotKept => (false, None, None),
            Arrival::Kept(filled) => (true, *filled, None),
            Arrival::NoLonger(since) => (true, None, Some(*since)),
        };
        tx.execute(
            "INSERT INTO event_arrival (kind, keep, kept, filled, stopped, quiet, quiet_from)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                kind_name(kind),
                names(keep)[0],
                kept,
                filled,
                stopped,
                quiet.lines as i64,
                quiet.from
            ],
        )?;
    }
    Ok(())
}

/// What the lines read say of each of `KEEPS`, as the latest reading left it; nothing is known
/// before any reading. A run no build stores, as long as the bound of its mark or
/// longer, is told as no longer arriving, since its first line: a store is a file a program
/// running as the user can rewrite, and what it says never makes calm.
pub fn arrivals(conn: &Connection) -> rusqlite::Result<Arrivals> {
    let mut arrivals = Arrivals::default();
    let mut stmt = conn.prepare(
        "SELECT kind, keep, kept, filled, stopped, quiet, quiet_from FROM event_arrival",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            (r.get::<_, String>(0)?, r.get::<_, String>(1)?),
            r.get::<_, bool>(2)?,
            (r.get::<_, Option<i64>>(3)?, r.get::<_, Option<i64>>(4)?),
            r.get::<_, i64>(5)?.max(0) as u64,
            r.get::<_, i64>(6)?,
        ))
    })?;
    for row in rows {
        let ((kind, keep), kept, (filled, stopped), lines, from) = row?;
        let at = MARKS
            .iter()
            .position(|(k, m, _)| kind_name(*k) == kind && names(*m) == [keep.as_str()]);
        if let Some(i) = at {
            let quiet = Quiet { lines, from };
            arrivals.0[i] = match (kept, stopped, filled) {
                (false, _, _) => Arrival::NotKept,
                (true, Some(since), _) => Arrival::NoLonger(since),
                (true, None, Some(_)) if lines >= MARKS[i].2 => Arrival::NoLonger(quiet.from),
                (true, None, Some(since)) => {
                    arrivals.1[i] = quiet;
                    Arrival::Kept(Some(since))
                }
                (true, None, None) => Arrival::Kept(None),
            };
        }
    }
    Ok(arrivals)
}

/// Where the last reading left off, as the store holds it.
pub(super) fn left(tx: &Connection) -> rusqlite::Result<Left> {
    let files = tx
        .prepare("SELECT name, id, inode, head_len, head, offset, ended, gone FROM event_file")?
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                FileAt {
                    id: r.get(1)?,
                    inode: r.get::<_, i64>(2)? as u64,
                    head_len: r.get::<_, i64>(3)? as u64,
                    head: r.get(4)?,
                    offset: r.get::<_, i64>(5)? as u64,
                    ended: r.get(6)?,
                    gone: r.get(7)?,
                },
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let row: Option<(Option<i64>, Option<i64>, Option<String>)> = tx
        .query_row(
            "SELECT last_seq, last_run, counted FROM event_level WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let mut file_seq = [None; FILE_KINDS.len()];
    let mut fork_seq = None;
    let mut pending = Pending::default();
    let mut stmt = tx.prepare("SELECT kind, last_seq, passed FROM event_files")?;
    for row in stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<i64>>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })? {
        let (kind, s, passed) = row?;
        if let Some(k) = FILE_KINDS.iter().position(|f| *f == kind) {
            file_seq[k] = s.map(|s| s as u64);
            pending.passed[k] = passed as u64;
        } else if kind == FORK {
            fork_seq = s.map(|s| s as u64);
            pending.passed[FORK_AT] = passed as u64;
        }
    }
    let connected = collected(tx)?.0[CONNECTION_AT].clone();
    let marks: Option<(i64, i64)> = tx
        .query_row(
            "SELECT pending, passed FROM event_marks WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((count, passed)) = marks {
        (pending.count, pending.passed[START_AT]) = (count as u64, passed as u64);
    }
    Ok(Left {
        files,
        last_seq: row.as_ref().and_then(|r| r.0).map(|s| s as u64),
        file_seq,
        fork_seq,
        connected,
        last_run: row.as_ref().and_then(|r| r.1).map(|r| r as u64),
        counted: row.and_then(|r| r.2),
        arrivals: arrivals(tx)?,
        pending,
    })
}
