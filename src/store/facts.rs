//! Facts, readings, the journal and the history a check keeps.

use super::{Cause, Event, Gap, LIVE_PARTS, Latest, Reading, Statement, this_machine};
use crate::resolver;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::collections::BTreeSet;

const INSERT_ENTITY: &str = "INSERT OR IGNORE INTO entity (id, type) VALUES (?1, ?2)";

/// The entity type is the part of the id before the first colon.
fn entity(insert: &mut rusqlite::Statement, id: &str) -> rusqlite::Result<()> {
    let entity_type = id.split(':').next().unwrap_or(id);
    insert.execute(params![id, entity_type])?;
    Ok(())
}

pub fn put_entity(tx: &Transaction, id: &str) -> rusqlite::Result<()> {
    entity(&mut tx.prepare(INSERT_ENTITY)?, id)
}

/// Write the reading's drafts in order. Even a large lockfile needs only three
/// statements, prepared once for this reading.
pub fn put_drafts(
    tx: &Transaction,
    r: &Reading,
    rows: &[(&str, &Statement)],
) -> rusqlite::Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut entities = tx.prepare(INSERT_ENTITY)?;
    let mut kind = tx.prepare("SELECT object_kind = 'entity' FROM predicate WHERE name = ?1")?;
    let mut insert = tx.prepare(
        "INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind,
                                source_ref, basis, observed_at, run_id)
         VALUES ('draft', ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )?;
    for &(basis, s) in rows {
        entity(&mut entities, &s.subject)?;
        let points_at_entity: bool = kind.query_row([s.predicate], |row| row.get(0))?;
        if points_at_entity {
            entity(&mut entities, &s.object)?;
        }
        insert.execute(params![
            s.subject,
            s.predicate,
            s.object,
            r.reader,
            r.scope,
            r.kind,
            s.source_ref,
            basis,
            r.observed_at,
            r.run_id
        ])?;
        // These statements can be too short for the connection's progress handler.
        crate::progress::mark(crate::progress::Place::Row);
    }
    Ok(())
}

/// Writes one reading's coverage, with why it is incomplete, what this build has no reader for
/// in it and what it did not read. A full reading has no cause and no row of what it did not
/// read. An incomplete one without a cause is a mistake in a reader: it is read back as `failed`,
/// because unknown is never calm. An incomplete one has a row for each thing it did not read, and
/// where none of them has its cause, as for a reader that names no unit, a row with no unit that
/// has it, so that its cause is always the worst of its rows.
pub fn put_coverage(
    tx: &Transaction,
    r: &Reading,
    completeness: &str,
    reason: Option<&str>,
    gap: &Gap,
) -> rusqlite::Result<()> {
    debug_assert_eq!(
        completeness == "full",
        gap.cause.is_none(),
        "{} {} {completeness}",
        r.reader,
        r.kind
    );
    // An incomplete reading without a cause is read back as failed.
    let cause = gap.cause.map(Cause::literal);
    tx.execute(
        "INSERT INTO coverage (reader, run_id, observed_at, scope, kind, completeness, reason,
                               cause)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            r.reader,
            r.run_id,
            r.observed_at,
            r.scope,
            r.kind,
            completeness,
            reason,
            cause
        ],
    )?;
    let id = tx.last_insert_rowid();
    for lack in &gap.lacks {
        tx.execute(
            "INSERT INTO coverage_lack (coverage, what, name) VALUES (?1, ?2, ?3)",
            params![id, lack.what, lack.name],
        )?;
    }
    if gap.cause.is_none() {
        return Ok(());
    }
    for n in gap.rows() {
        let (path, part) = n
            .unit
            .as_ref()
            .map_or((None, ""), |u| (Some(&u.path), u.part.as_str()));
        tx.execute(
            "INSERT INTO coverage_unread (coverage, path, part, cause, how, errno, said)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![id, path, part, n.cause.literal(), n.how, n.errno, n.said],
        )?;
    }
    Ok(())
}

// --- Folding the history of readings. ---

/// How many of the latest runs the fold keeps whole, each with every reading it made.
pub const RUNS_KEPT: i64 = 20;

/// How the run id of a watcher's reading begins; it writes no `run_started` or `run_finished`.
pub const WATCH_RUN: &str = "watch-";
/// How the run id of a sample begins.
pub const SAMPLE_RUN: &str = "sample-";
/// How often a full check starts, in seconds.
pub const CHECK_EVERY: i64 = 60 * 60;

/// The runs the fold keeps whole, by their id, newest first: the last `RUNS_KEPT` the journal
/// holds. A run is what the journal says started as one, a watcher's reading or a sample; an
/// answer, a statement or a verdict is not a run, whatever its id. The fold keeps every reading
/// of each of them (`kept_from`).
pub fn listed_runs(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    conn.prepare(
        "SELECT run_id FROM journal WHERE entry NOT IN ('owner_said', 'owner_withdrew')
         GROUP BY run_id
         HAVING MAX(entry = 'run_started') OR run_id LIKE ?2 OR run_id LIKE ?3
         ORDER BY MAX(seq) DESC LIMIT ?1",
    )?
    .query_map(
        params![RUNS_KEPT, format!("{WATCH_RUN}%"), format!("{SAMPLE_RUN}%")],
        |r| r.get(0),
    )?
    .collect()
}

/// Where the history of readings the fold thins ends: the first row of the runs any page or
/// answer asks about by their id, the listed runs (`listed_runs`) and the latest finished run,
/// which `immunity status` reports on. From there on only the rows of a watcher's pass the
/// journal does not know are folded (`FOLDED`). Rows are written with ids that grow, and runs
/// never overlap, so a row with a smaller id was written before every one of those runs. A
/// reader that keeps one row per reading, the event level and the samples, takes its row out and
/// writes it again: a reading of one row, which no fold touches. `None` while no such run wrote
/// a reading.
fn kept_from(conn: &Connection) -> rusqlite::Result<Option<i64>> {
    let finished: Option<String> = conn
        .query_row(
            "SELECT run_id FROM journal WHERE entry = 'run_finished' ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let mut first = conn.prepare("SELECT MIN(id) FROM coverage WHERE run_id = ?1")?;
    let mut from = None;
    for run in listed_runs(conn)?.into_iter().chain(finished) {
        let id: Option<i64> = first.query_row([run], |r| r.get(0))?;
        from = from.into_iter().chain(id).min();
    }
    Ok(from)
}

/// The readings that lie between the first and the last of a run of unchanged readings of one
/// reader, scope and kind, of two sorts: those older than `kept_from`, ?1, a run ending there,
/// and from there on those of a watcher's pass, ?2, with no entry in the journal. Such a pass
/// changed no fact and raised nothing, so nothing asks about it by its id. Its neighbours may be
/// of any run, on either side of `kept_from`. Unchanged is the same completeness, reason and
/// cause, one after another, with times that do not go back. A reading that differs in any of them,
/// a failure or a loss of sight among them, ends the run, and so does one dated before the
/// reading before it, as a server's reading dated by its sweep or one made after the clock
/// went back: the next starts a run of its own. What is left of a run is its first reading,
/// which says since when, and its last, which says until when, and so every earliest and
/// latest time of a reading is kept. What a reading names as having no reader is not part of
/// what it said here: only the latest reading's is ever asked for.
const FOLDED: &str = "
INSERT INTO temp.folded (id)
SELECT id FROM (
    SELECT id, completeness, reason, cause, observed_at AS t,
           LAG(completeness) OVER w AS c0, LAG(reason) OVER w AS r0, LAG(cause) OVER w AS k0,
           LAG(observed_at) OVER w AS t0,
           LEAD(completeness) OVER w AS c1, LEAD(reason) OVER w AS r1, LEAD(cause) OVER w AS k1,
           LEAD(observed_at) OVER w AS t1, LEAD(id) OVER w AS next, run_id
    FROM coverage
    WINDOW w AS (PARTITION BY reader, scope, kind ORDER BY id)
) r
WHERE c0 IS completeness AND r0 IS reason AND k0 IS cause AND t0 <= t
  AND c1 IS completeness AND r1 IS reason AND k1 IS cause AND t <= t1
  AND (next < ?1
       OR id >= ?1 AND run_id LIKE ?2
          AND NOT EXISTS (SELECT 1 FROM journal j WHERE j.run_id = r.run_id))
";

/// Whether `free` pages of the file's `pages` are a quarter of it or more: then the space goes
/// back to the file, whichever run freed it. Fewer free pages are left for the rows written
/// next, as SQLite keeps them.
pub(super) fn worth_giving_back(free: i64, pages: i64) -> bool {
    free > 0 && free * 4 >= pages
}

/// The free pages of the store's file and all its pages, as SQLite counts them.
pub(super) fn free_pages(conn: &Connection) -> rusqlite::Result<(i64, i64)> {
    let free = conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
    let pages = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
    Ok((free, pages))
}

/// How many readings one transaction of `fold` takes out. Each commit lets the automatic
/// checkpoint copy into the file what the fold wrote so far, so the `-wal` grows by one such
/// transaction and not by the whole fold.
const FOLD_AT_ONCE: i64 = 10_000;

/// Folds the history of readings older than the runs kept whole, and a watcher's unchanged
/// readings among them (`FOLDED`), outside any transaction of the caller's, in transactions of
/// `FOLD_AT_ONCE` readings, so that a reading unchanged for a year is two rows and not one per
/// run. A fold cut short leaves only readings that lay between two of the same kept, and the
/// next one goes on. Nothing a finding or an answer rests on is a coverage row, and the latest
/// reading of each reader, scope and kind is never taken out. Returns how many readings were
/// taken out.
pub fn fold(conn: &Connection) -> rusqlite::Result<usize> {
    let Some(kept_from) = kept_from(conn)? else {
        return Ok(0);
    };
    conn.execute_batch(
        "DROP TABLE IF EXISTS temp.folded;
         CREATE TEMP TABLE folded (id INTEGER PRIMARY KEY);",
    )?;
    conn.execute(FOLDED, params![kept_from, format!("{WATCH_RUN}%")])?;
    let mut removed = 0;
    loop {
        let tx = conn.unchecked_transaction()?;
        let next = "SELECT id FROM temp.folded ORDER BY id LIMIT ?1";
        tx.execute(
            &format!("DELETE FROM coverage_lack WHERE coverage IN ({next})"),
            [FOLD_AT_ONCE],
        )?;
        removed += tx.execute(
            &format!("DELETE FROM coverage WHERE id IN ({next})"),
            [FOLD_AT_ONCE],
        )?;
        let done = tx.execute(
            &format!("DELETE FROM temp.folded WHERE id IN ({next})"),
            [FOLD_AT_ONCE],
        )?;
        tx.commit()?;
        if done == 0 {
            break;
        }
    }
    conn.execute_batch("DROP TABLE temp.folded")?;
    Ok(removed)
}

/// Gives the file back the space of what was taken out of it, outside any transaction. SQLite
/// keeps freed pages for the rows written next, so the file does not grow again by them; this
/// is for when much was freed (`worth_giving_back`).
pub fn give_back(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch("VACUUM")
}

/// What follows a full run's commit, still under the run lock: the fold, and where a quarter of
/// the file or more is free pages, the space given back. It is housekeeping and never changes
/// what the run did, so it returns nothing: a fold or a vacuum that fails is left as it is. The
/// next run folds what is left, and gives back the space still free, whichever run freed it.
///
/// What a vacuum wrote is in the `-wal` until a checkpoint copies it into the file, and only
/// then is the file cut to its new size. So a passive checkpoint ends it, which never waits: a
/// reader that holds an older state keeps it from going all the way, and the next run's goes on.
pub fn tidy(conn: &Connection) {
    let _ = fold(conn);
    if free_pages(conn).is_ok_and(|(free, pages)| worth_giving_back(free, pages)) {
        let _ = give_back(conn);
    }
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE)");
}

// --- End of folding. ---

/// The ids that begin with `<parent>/`, as a range: from `<parent>/` up to, not including,
/// `<parent>0`, `0` being the character after `/`. A query on a range of `subject` reads it
/// through `assertion_subject`; `substr` or `LIKE` on the id cannot, and reads every live fact
/// through `assertion_reading`, seconds on a store of years. Text is compared byte by byte, and
/// UTF-8 keeps the order of bytes, so the range holds exactly the ids that begin with
/// `<parent>/`, whatever characters `parent` or the rest of an id hold. Returns both bounds.
fn ids_under(parent: &str) -> (String, String) {
    (format!("{parent}/"), format!("{parent}0"))
}

pub(super) const LIVE_CHECKOUTS: &str = "SELECT DISTINCT subject FROM assertion
    WHERE +layer = 'live' AND predicate = 'located_on' AND subject >= ?1 AND subject < ?2
      AND (?3 IS NULL OR run_id != ?3)";

/// The checkouts the store holds live on `machine`, by their paths as ids name them, sorted;
/// with `not_of`, only those a run other than that one placed. The `+` keeps SQLite on the range
/// of `assertion_subject` (`ids_under`), off the index by layer.
pub fn live_checkouts(
    conn: &Connection,
    machine: &str,
    not_of: Option<&str>,
) -> rusqlite::Result<BTreeSet<String>> {
    let (prefix, upper) = ids_under(&format!("checkout:{machine}"));
    conn.prepare(LIVE_CHECKOUTS)?
        .query_map(params![prefix, upper, not_of], |r| r.get::<_, String>(0))?
        .map(|id| id.map(|id| id[prefix.len()..].to_string()))
        .collect()
}

/// How many projects the store holds.
pub fn checkouts(conn: &Connection) -> rusqlite::Result<i64> {
    // Every checkout id begins with `checkout:`, up to `;`, the character after `:`: a range of
    // `assertion_subject`, where `LIKE` reads every live fact (`machines_known`).
    conn.query_row(
        "SELECT COUNT(DISTINCT subject) FROM assertion
         WHERE +layer = 'live' AND predicate = 'located_on'
           AND subject >= 'checkout:' AND subject < 'checkout;'",
        [],
        |row| row.get(0),
    )
}

/// How many components the store holds, each once: everything in force that is part of a thing.
/// Without `INDEXED BY`, here and in `dependencies`, SQLite takes every live fact through
/// `assertion_reading` and a temporary tree, since it has no counts of rows to compare by.
pub fn components(conn: &Connection) -> rusqlite::Result<i64> {
    let sql = format!(
        "SELECT COUNT(DISTINCT subject) FROM assertion INDEXED BY assertion_live_part
         WHERE {LIVE_PARTS}"
    );
    conn.query_row(&sql, [], |row| row.get(0))
}

/// How many packages the projects on `machine` declare. A component's id holds the id of what it
/// is part of, and only the reader of lockfiles gives a checkout parts, each in the reading of
/// that checkout (`lockfiles::read`), so they are the range of ids inside the machine's checkouts.
pub fn dependencies(conn: &Connection, machine: &str) -> rusqlite::Result<i64> {
    let (from, to) = ids_under(&format!("component:checkout:{machine}"));
    let sql = format!(
        "SELECT COUNT(DISTINCT subject) FROM assertion INDEXED BY assertion_live_part
         WHERE {LIVE_PARTS} AND subject >= ?1 AND subject < ?2"
    );
    conn.query_row(&sql, [from, to], |row| row.get(0))
}

/// The ids of machines the store knows now: something live names them, or a reading
/// covered them. An entity whose every trace was retracted is no longer known.
fn machines_known(conn: &Connection) -> rusqlite::Result<BTreeSet<String>> {
    let column = |sql: &str| -> rusqlite::Result<BTreeSet<String>> {
        conn.prepare(sql)?.query_map([], |r| r.get(0))?.collect()
    };
    // Ask coverage_scope about each machine, including readings now gone from the status.
    let entities = column(
        "SELECT id FROM entity WHERE type = 'machine' AND id >= 'machine:' AND id < 'machine;'",
    )?;
    let mut named = column(
        "SELECT id FROM entity WHERE id >= 'machine:' AND id < 'machine;'
           AND EXISTS (SELECT 1 FROM coverage WHERE scope = entity.id)",
    )?;
    named.extend(column(
        "SELECT DISTINCT subject FROM assertion
         WHERE +layer = 'live' AND subject >= 'machine:' AND subject < 'machine;'",
    )?);
    // There is no index by object. Only a machine still missing can need that pass.
    if !entities.is_subset(&named) {
        named.extend(column(
            "SELECT DISTINCT object FROM assertion WHERE layer = 'live' AND object LIKE 'machine:%'",
        )?);
    }
    Ok(entities.intersection(&named).cloned().collect())
}

/// The machines the store knows, as groups of entities the resolver found to be one
/// machine. Each group and the list are sorted.
pub fn machine_groups(conn: &Connection) -> rusqlite::Result<Vec<Vec<String>>> {
    let links: Vec<(String, String)> = conn
        .prepare(
            // `same_as` links a machine to a machine, so its subjects are the range of ids of
            // that type in `assertion_subject`; without the range every live fact is read.
            "SELECT subject, object FROM assertion WHERE +layer = 'live' AND predicate = 'same_as'
               AND subject >= 'machine:' AND subject < 'machine;'",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(resolver::groups(machines_known(conn)?, &links))
}

/// Whether a machine, as a group of entities, is another user's device and nothing more.
pub fn only_someone_elses(group: &[String], devices: &BTreeSet<String>) -> bool {
    group.iter().all(|m| devices.contains(m))
}

/// Live `known_as` assertions, which the resolver works from.
pub fn live_known_as(conn: &Connection) -> rusqlite::Result<Vec<resolver::Known>> {
    conn.prepare(
        "SELECT subject, object, basis, reader FROM assertion
         WHERE layer = 'live' AND predicate = 'known_as' ORDER BY subject, object",
    )?
    .query_map([], |r| {
        Ok(resolver::Known {
            entity: r.get(0)?,
            value: r.get(1)?,
            basis: r.get(2)?,
            reader: r.get(3)?,
        })
    })?
    .collect()
}

/// The subjects one reader makes live assertions about.
pub fn live_subjects(conn: &Connection, reader: &str) -> rusqlite::Result<BTreeSet<String>> {
    conn.prepare("SELECT DISTINCT subject FROM assertion WHERE layer = 'live' AND reader = ?1")?
        .query_map([reader], |r| r.get(0))?
        .collect()
}

/// Scopes where the latest reading of some kind by this reader read something.
pub fn scopes_read(latest: &[Latest], reader: &str) -> BTreeSet<String> {
    latest
        .iter()
        .filter(|r| r.reader == reader && r.completeness != "none")
        .map(|r| r.scope.clone())
        .collect()
}

/// Whether a reading of this kind by this reader in an earlier run than `run_id` read
/// something in this scope.
pub fn read_before(
    conn: &Connection,
    reader: &str,
    scope: &str,
    kind: &str,
    run_id: &str,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM coverage WHERE reader = ?1 AND scope = ?2 AND kind = ?3
                          AND completeness != 'none' AND run_id != ?4)",
        params![reader, scope, kind, run_id],
        |r| r.get(0),
    )
}

/// What the journal says of a difference found where nobody could have known what was there
/// before: in the first reading of its kind (`baseline.rs`). It is recorded, and it is not a
/// change.
pub const FIRST_READING: &str = "first reading of its place";
/// What the journal says of a difference found in a place read for the first time after the
/// store's first check: it is recorded, it is not a change, and it is told once.
pub const READ_FIRST: &str = "read for the first time";

/// Whether a reading of this kind by this reader in an earlier run than `run_id` read this
/// scope in full.
pub fn read_full_before(
    conn: &Connection,
    reader: &str,
    scope: &str,
    kind: &str,
    run_id: &str,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM coverage WHERE reader = ?1 AND scope = ?2 AND kind = ?3
                          AND completeness = 'full' AND run_id != ?4)",
        params![reader, scope, kind, run_id],
        |r| r.get(0),
    )
}

/// Whether this reader made a reading before the run `run_id`, of any scope, kind and
/// completeness, `none` included: a reader that tried and read nothing has still read. Before
/// means earlier in the order rows are written in: a row of the reader counts when its id is
/// lower than that of the first row the run wrote, of any reader, so a row that a later run or a
/// watcher wrote never counts. Runs and watchers write their rows under the run lock, one after
/// another, so no other run's row lies between the run's first and last row. Only rows the store
/// still holds are seen: a reader that replaces its rows, as the sample and the event level do,
/// is not asked about here.
///
/// A run that wrote no row at all has no place in that order. Then every reading of the reader
/// counts as before it, so that a reading written after the run is never taken for its first.
///
/// The reader's first row is looked up kind by kind, one step in the index on reader and kind
/// for each kind the store knows, so the answer costs the same however many readings came after.
pub fn read_before_run(conn: &Connection, reader: &str, run_id: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "WITH start AS (SELECT MIN(id) AS id FROM coverage WHERE run_id = ?2),
              first AS (SELECT MIN((SELECT MIN(c.id) FROM coverage c
                                    WHERE c.reader = ?1 AND c.kind = k.name)) AS id
                        FROM coverage_kind k)
         SELECT first.id IS NOT NULL AND (start.id IS NULL OR first.id < start.id)
         FROM start, first",
        params![reader, run_id],
        |r| r.get(0),
    )
}

/// Whether this reader ever made a reading.
pub fn read_any(conn: &Connection, reader: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM coverage WHERE reader = ?1)",
        [reader],
        |r| r.get(0),
    )
}

/// How long a check or a reading stays fresh from when the check started or the reading was
/// observed: the service starts a full check every hour, and ends one that makes no progress for
/// 30 minutes (`watcher::CHECK_LIMIT`), so an older check or reading is one that should have been
/// followed by another and was not.
pub const FRESH_FOR: i64 = 2 * 60 * 60;

/// How far ahead of this Mac's clock a time may be and still be taken as now: clocks of two
/// sources differ by seconds, not by minutes.
pub const AHEAD_ALLOWED: i64 = 5 * 60;
/// Why a reading whose time is ahead of the clock has no age.
pub const AHEAD: &str = "its time is ahead of this Mac's clock, so how old it is is not known";

/// The age at `now` of what was read at `at`, both UTC seconds. A time ahead of the clock by
/// more than `AHEAD_ALLOWED` gives none: the clock was set back, or the time is wrong, and
/// what has no age is never taken as fresh. Every judgment of freshness goes through this.
pub fn age(at: i64, now: i64) -> Option<i64> {
    (at <= now + AHEAD_ALLOWED).then(|| (now - at).max(0))
}

/// The last saved raw copy of this input, relative to the store's folder.
pub fn last_raw(conn: &Connection, reader: &str, input: &str) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT path FROM raw_input WHERE reader = ?1 AND input = ?2",
        params![reader, input],
        |row| row.get(0),
    )
    .map(Some)
    .or_else(|e| match e {
        rusqlite::Error::QueryReturnedNoRows => Ok(None),
        e => Err(e),
    })
}

pub fn set_raw(
    tx: &Transaction,
    reader: &str,
    input: &str,
    path: &str,
    run_id: &str,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT OR REPLACE INTO raw_input (reader, input, path, run_id) VALUES (?1, ?2, ?3, ?4)",
        params![reader, input, path, run_id],
    )?;
    Ok(())
}

/// This Mac's id in the store, kept in `meta` from the store's first run, so that a new
/// name of the Mac does not make it another machine. macOS changes its local host name by
/// itself when another device on the network has it, and the owner can rename the Mac. A
/// store made before the id was kept takes the machine its latest readings are of. `name`
/// is the Mac's name now: it is kept beside the id, and it is what is shown.
pub fn this_mac(tx: &Connection, name: &str) -> rusqlite::Result<String> {
    let id = match held_mac(tx)? {
        Some((id, _)) => id,
        None => this_machine(tx)?.unwrap_or_else(|| format!("machine:{name}")),
    };
    tx.execute(
        "INSERT INTO meta (key, value) VALUES ('machine', ?1), ('machine_name', ?2)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        params![id, name],
    )?;
    Ok(id)
}

/// This Mac's id and its name at the latest run, as `this_mac` kept them.
pub fn held_mac(conn: &Connection) -> rusqlite::Result<Option<(String, String)>> {
    let get = |key: &str| {
        conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| {
            r.get::<_, String>(0)
        })
        .optional()
    };
    Ok(match (get("machine")?, get("machine_name")?) {
        (Some(id), Some(name)) => Some((id, name)),
        _ => None,
    })
}

pub fn journal_note(
    conn: &Connection,
    at: i64,
    run_id: &str,
    entry: &str,
    text: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO journal (at, run_id, entry, text) VALUES (?1, ?2, ?3, ?4)",
        params![at, run_id, entry, text],
    )?;
    Ok(())
}

/// One entry of the owner's word: `owner_said` with what was said and the reason, or
/// `owner_withdrew` with what had been said and how it was withdrawn; `kind` is how it was
/// given: app, agent or command.
#[allow(clippy::too_many_arguments)]
pub fn journal_owner(
    tx: &Transaction,
    at: i64,
    run_id: &str,
    entry: &str,
    entity: &str,
    said: &str,
    text: &str,
    via: &str,
) -> rusqlite::Result<()> {
    let (old, new) = if entry == "owner_said" {
        (None, Some(said))
    } else {
        (Some(said), None)
    };
    tx.execute(
        "INSERT INTO journal (at, run_id, entry, kind, subject, old_value, new_value, text)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![at, run_id, entry, via, entity, old, new, text],
    )?;
    Ok(())
}

/// The journal insert shared by the differences of a reading.
pub struct Journal<'a>(rusqlite::Statement<'a>);

impl<'a> Journal<'a> {
    pub fn new(tx: &'a Transaction) -> rusqlite::Result<Self> {
        Ok(Self(tx.prepare(
            "INSERT INTO journal (at, run_id, entry, reader, scope, kind, subject, predicate,
                              old_value, new_value, text)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )?))
    }

    /// Record a difference with its note, including FIRST_READING or READ_FIRST.
    pub fn record(&mut self, r: &Reading, e: &Event, text: Option<&str>) -> rusqlite::Result<()> {
        self.0.execute(params![
            r.at,
            r.run_id,
            e.kind,
            r.reader,
            r.scope,
            r.kind,
            e.subject,
            e.predicate,
            e.old,
            e.new,
            text
        ])?;
        Ok(())
    }
}

pub fn journal_event(
    tx: &Transaction,
    r: &Reading,
    e: &Event,
    text: Option<&str>,
) -> rusqlite::Result<()> {
    Journal::new(tx)?.record(r, e, text)
}

/// One entry about the threat list: `threat_added` with the threat's name, `threat_gone`
/// with the name it had, or `threats_first_read` with how many entries the list held.
pub fn journal_threat(
    tx: &Transaction,
    at: i64,
    run_id: &str,
    entry: &str,
    source: &str,
    subject: Option<&str>,
    value: &str,
) -> rusqlite::Result<()> {
    let (old, new) = if entry == "threat_gone" {
        (Some(value), None)
    } else {
        (None, Some(value))
    };
    tx.execute(
        "INSERT INTO journal (at, run_id, entry, reader, subject, old_value, new_value)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![at, run_id, entry, source, subject, old, new],
    )?;
    Ok(())
}
