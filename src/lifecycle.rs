//! Draft becomes live at the end of a run, for one reading, by its coverage.
//! Full: new assertions become live and those no longer made are retracted, unless the reading
//! does not cover where they were (`may_go`): those are held back as they were.
//! Partial: new assertions become live and nothing is retracted.
//! A fact read again takes the place it was read at now, for a reading that says its references
//! are places on the Mac: the fact did not change, so nothing is journaled.
//! None: nothing changes. A missing reading is not evidence of absence.
//!
//! A container or checkout that is no longer anywhere takes what was read inside it along:
//! when its last `located_on` is retracted, every live assertion of a reading scoped to it
//! is retracted in the same run, whatever that reading's completeness was, and with it what
//! was read inside anything located there. The entity's removal is the one event; what was
//! inside it adds none. This is decided once, after the run's last reader (`Run::settle` in
//! `main.rs`), so that no order of readers decides what goes.
//!
//! A kind an earlier version read and this one does not is retired, which is neither a full
//! reading nor a removal: nothing was looked at, so nothing is known to be gone. Its facts are
//! closed with a journal entry of their own, `retired`, that says why, and its reading becomes
//! `none` with no reader. It is done once per scope.

use crate::store::{Cause, Event, Gap, Reading};
use rusqlite::{Transaction, params};
use std::collections::{BTreeMap, BTreeSet};

/// Objects per (subject, predicate), each with the id of one row that holds it.
type Layer = BTreeMap<(String, String), BTreeMap<String, i64>>;

fn load(tx: &Transaction, r: &Reading, layer: &str) -> rusqlite::Result<Layer> {
    // Draft holds only this run: promote empties it for the reading.
    let mut stmt = tx.prepare(
        "SELECT id, subject, predicate, object FROM assertion
         WHERE layer = ?1 AND reader = ?2 AND scope = ?3 AND kind = ?4",
    )?;
    let mut out = Layer::new();
    let rows = stmt.query_map(params![layer, r.reader, r.scope, r.kind], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
    })?;
    for row in rows {
        let (id, subject, predicate, object): (i64, String, String, String) = row?;
        out.entry((subject, predicate))
            .or_default()
            .entry(object)
            .or_insert(id);
    }
    Ok(out)
}

fn joined(objects: &BTreeMap<String, i64>) -> Option<String> {
    if objects.is_empty() {
        return None;
    }
    Some(objects.keys().cloned().collect::<Vec<_>>().join(", "))
}

/// What a reading held back as it was, not having read it now: subject, predicate and object.
pub type Held = (String, String, String);

/// A live fact, as a reading says whether it may go.
pub struct Fact<'a> {
    pub subject: &'a str,
    pub predicate: &'a str,
    pub object: &'a str,
}

/// Compares this run's draft with live and returns the differences as events, and what was
/// held back: all a partial reading did not see, and what `may_go` says a full one does not
/// cover.
/// A different set of objects for the same subject and predicate is one
/// `changed` event, so a new version of a component is not a remove plus an add.
/// With `places`, a live fact the draft repeats takes the draft's `source_ref` first.
/// Under partial coverage only growth is seen: `added` and `changed`, never `removed`.
pub fn promote(
    tx: &Transaction,
    r: &Reading,
    completeness: &str,
    places: bool,
    may_go: &dyn Fn(&Fact) -> bool,
) -> rusqlite::Result<(Vec<Event>, Vec<Held>)> {
    let mut events = (Vec::new(), Vec::new());
    if completeness != "none" {
        if places {
            take_places(tx, r)?;
        }
        events = compare(tx, r, completeness == "full", may_go)?;
    }
    // What is still draft was already live, repeated within the run, or not read.
    tx.execute(
        "DELETE FROM assertion
         WHERE layer = 'draft' AND reader = ?1 AND scope = ?2 AND kind = ?3",
        params![r.reader, r.scope, r.kind],
    )?;
    Ok(events)
}

/// Each `+` keeps SQLite on the range of `assertion_subject` for the live row of a draft, off the
/// index by reading, which gives every live row of the reading for each draft.
const TAKE_PLACES: &str = "
    UPDATE assertion SET source_ref = d.source_ref FROM assertion d
    WHERE d.layer = 'draft' AND d.reader = ?1 AND d.scope = ?2 AND d.kind = ?3
      AND assertion.subject = d.subject AND assertion.predicate = d.predicate
      AND assertion.object = d.object AND assertion.source_ref != d.source_ref
      AND +assertion.layer = 'live' AND +assertion.reader = ?1 AND +assertion.scope = ?2
      AND +assertion.kind = ?3";

/// Gives each live fact of the reading that its draft repeats the place the draft has.
fn take_places(tx: &Transaction, r: &Reading) -> rusqlite::Result<()> {
    tx.execute(TAKE_PLACES, params![r.reader, r.scope, r.kind])?;
    Ok(())
}

fn compare(
    tx: &Transaction,
    r: &Reading,
    full: bool,
    may_go: &dyn Fn(&Fact) -> bool,
) -> rusqlite::Result<(Vec<Event>, Vec<Held>)> {
    let draft = load(tx, r, "draft")?;
    let live = load(tx, r, "live")?;
    let empty = BTreeMap::new();
    let keys: BTreeSet<_> = draft.keys().chain(live.keys()).cloned().collect();
    let (mut events, mut held) = (Vec::new(), Vec::new());

    if keys.is_empty() {
        return Ok((events, held));
    }
    let mut activate = tx.prepare("UPDATE assertion SET layer = 'live' WHERE id = ?1")?;
    let mut retract = tx.prepare(
        "UPDATE assertion SET layer = 'retracted', retracted_at = ?1, retracted_by = ?2
         WHERE id = ?3",
    )?;
    for key in keys {
        let old = live.get(&key).unwrap_or(&empty);
        let mut new = draft.get(&key).unwrap_or(&empty).clone();
        let fact = |object| Fact {
            subject: &key.0,
            predicate: &key.1,
            object,
        };
        for (object, id) in old {
            // What a partial reading did not see, or a full one does not cover, stays as it was.
            if !new.contains_key(object) && !(full && may_go(&fact(object))) {
                new.insert(object.clone(), *id);
                held.push((key.0.clone(), key.1.clone(), object.clone()));
            }
        }
        let new = &new;
        if new.keys().eq(old.keys()) {
            continue;
        }
        for (object, id) in new {
            if !old.contains_key(object) {
                activate.execute([id])?;
            }
        }
        for (object, id) in old {
            if !new.contains_key(object) {
                retract.execute(params![r.at, r.run_id, id])?;
            }
        }
        let kind = match (old.is_empty(), new.is_empty()) {
            (true, _) => "added",
            (_, true) => "removed",
            _ => "changed",
        };
        events.push(Event {
            kind,
            subject: key.0,
            predicate: key.1,
            old: joined(old),
            new: joined(new),
        });
    }
    Ok((events, held))
}

/// How the reason of the reading of a retired kind begins; why follows.
pub const NO_LONGER_READ: &str = "no longer read by this version: ";

/// Retires one kind of one reader (see the top of this file) in every scope that holds live
/// facts of it, or whose latest reading of it does not say it is retired yet. `r` gives the
/// reader, the kind, the run and its time; its scope is ignored. Once done it does nothing more.
pub fn retire(tx: &Transaction, r: &Reading, why: &str) -> rusqlite::Result<()> {
    let reason = format!("{NO_LONGER_READ}{why}");
    let scopes: Vec<String> = tx
        .prepare(&format!(
            "SELECT scope FROM assertion WHERE layer = 'live' AND reader = ?1 AND kind = ?2
             UNION
             SELECT c.scope FROM coverage c
             WHERE {}
               AND NOT (c.completeness = 'none' AND c.reason IS ?3)
             ORDER BY 1",
            crate::store::latest_reading_of("c", "?1", "?2")
        ))?
        .query_map(params![r.reader, r.kind, reason], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for scope in &scopes {
        let here = Reading { scope, ..*r };
        for ((subject, predicate), objects) in load(tx, &here, "live")? {
            for id in objects.values() {
                tx.execute(
                    "UPDATE assertion SET layer = 'retracted', retracted_at = ?1, retracted_by = ?2
                     WHERE id = ?3",
                    params![r.at, r.run_id, id],
                )?;
            }
            crate::store::journal_event(
                tx,
                &here,
                &Event {
                    kind: "retired",
                    subject,
                    predicate,
                    old: joined(&objects),
                    new: None,
                },
                Some(&reason),
            )?;
        }
        crate::store::put_coverage(tx, &here, "none", Some(&reason), &Gap::of(Cause::NoReader))?;
    }
    Ok(())
}

/// How many facts were set aside as no longer read, each with a journal entry `retired`, since
/// the check before `run_id`: by that check, and by every watcher's reading in between, which
/// prints no line a person reads. The window is the journal after the last `run_finished` entry
/// before the check started, up to the check's own last entry. Facts are counted one by one.
pub fn set_aside(conn: &rusqlite::Connection, run_id: &str) -> rusqlite::Result<u64> {
    conn.query_row(
        "SELECT COUNT(*) FROM assertion a
         JOIN (SELECT DISTINCT run_id, reader, scope, kind, subject, predicate FROM journal
               WHERE entry = 'retired'
                 AND seq > COALESCE((SELECT seq FROM journal
                                     WHERE entry = 'run_finished'
                                       AND seq < (SELECT MIN(seq) FROM journal WHERE run_id = ?1)
                                     ORDER BY seq DESC LIMIT 1), 0)
                 AND seq <= (SELECT MAX(seq) FROM journal WHERE run_id = ?1)) j
           ON a.subject = j.subject AND a.predicate = j.predicate AND a.reader = j.reader
          AND a.scope = j.scope AND a.kind = j.kind AND a.retracted_by = j.run_id",
        [run_id],
        |row| row.get::<_, i64>(0),
    )
    .map(|n| n as u64)
}

/// Retracts everything read inside an entity once nothing says where it is any more, and
/// so on down: a file located in a checkout that is gone takes its own readings along. The
/// record of the files a reading inside it opened goes too (`unchanged::forget`): this is the
/// one way the facts of a reading leave with no reading of their own. Returns whether nothing
/// says where it is.
pub(crate) fn retract_inside(
    tx: &Transaction,
    r: &Reading,
    entity: &str,
) -> rusqlite::Result<bool> {
    if placed(tx, entity, None)? {
        return Ok(false);
    }
    let inside: Vec<String> = tx
        .prepare(
            "SELECT DISTINCT subject FROM assertion
             WHERE layer = 'live' AND scope = ?1 AND predicate = 'located_on'",
        )?
        .query_map([entity], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    tx.execute(
        "UPDATE assertion SET layer = 'retracted', retracted_at = ?1, retracted_by = ?2
         WHERE layer = 'live' AND scope = ?3",
        params![r.at, r.run_id, entity],
    )?;
    crate::unchanged::forget(tx, entity)?;
    for thing in inside {
        retract_inside(tx, r, &thing)?;
    }
    Ok(true)
}

/// Whether something live says where `entity` is. With `kind`, only a reading of that kind
/// counts: one of another scope, since the reading that no longer places it retracted its own.
pub(crate) fn placed(tx: &Transaction, entity: &str, kind: Option<&str>) -> rusqlite::Result<bool> {
    tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM assertion
                        WHERE layer = 'live' AND predicate = 'located_on' AND subject = ?1
                          AND (?2 IS NULL OR kind = ?2))",
        params![entity, kind],
        |row| row.get(0),
    )
}

/// Every live placement of `reader`'s readings, as subject and kind: what a run starts from.
pub(crate) fn placements(
    tx: &Transaction,
    reader: &str,
) -> rusqlite::Result<BTreeSet<[String; 2]>> {
    tx.prepare(
        "SELECT DISTINCT subject, kind FROM assertion
         WHERE layer = 'live' AND predicate = 'located_on' AND reader = ?1",
    )?
    .query_map([reader], |row| Ok([row.get(0)?, row.get(1)?]))?
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fact_read_again_takes_its_new_place_with_no_event_only_where_the_reading_gives_places() {
        for (places, then) in [(true, "shop/app/a.lock:9"), (false, "shop/a.lock:9")] {
            let dir = crate::common::Scratch::new("lifecycle-place");
            let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
            let tx = conn.transaction().unwrap();
            let scope = "machine:mac";
            crate::store::put_entity(&tx, scope).unwrap();
            let read = |run_id: &str, at: &str| {
                let r = Reading {
                    reader: crate::lockfiles::READER,
                    scope,
                    kind: crate::lockfiles::KIND,
                    run_id,
                    at: 100,
                    observed_at: 100,
                };
                let fact = crate::store::Statement {
                    subject: format!("component:{scope}/npm/example"),
                    predicate: "has_version",
                    object: "1.0.0".to_string(),
                    source_ref: at.to_string(),
                };
                crate::store::put_drafts(&tx, &r, &[("declared", &fact)]).unwrap();
                promote(&tx, &r, "full", places, &|_| true).unwrap().0.len()
            };
            assert_eq!(read("r1", "shop/a.lock:9"), 1);
            assert_eq!(read("r2", "shop/app/a.lock:9"), 0);
            let live: String = tx
                .query_row("SELECT source_ref FROM assertion", [], |r| r.get(0))
                .unwrap();
            assert_eq!(live, then);
        }
    }

    #[test]
    fn retire_closes_live_facts_and_journals_retired_entry() {
        let dir = crate::common::Scratch::new("lifecycle-retire");
        let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
        let tx = conn.transaction().unwrap();
        let scope = "machine:mac";
        let subject = "file:machine:mac/.zshrc";
        crate::store::put_entity(&tx, scope).unwrap();
        crate::store::put_entity(&tx, subject).unwrap();
        tx.execute(
            "INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind,
                                    source_ref, basis, observed_at, run_id)
             VALUES ('live', ?1, 'has_content', 'sha256:abc', ?2, ?3, ?4, 's', 'observed', 100, 'r0')",
            params![subject, crate::watched::READER, scope, crate::watched::PROFILE_KIND],
        )
        .unwrap();
        let r = Reading {
            reader: crate::watched::READER,
            scope: "",
            kind: crate::watched::PROFILE_KIND,
            run_id: "r1",
            at: 200,
            observed_at: 200,
        };
        retire(&tx, &r, "removed from table").unwrap();
        let (at, strings, opts): (i64, [String; 7], [Option<String>; 3]) = tx
            .query_row(
                "SELECT at, run_id, entry, reader, scope, kind, subject, predicate,
                        old_value, new_value, text
                 FROM journal WHERE entry = 'retired'",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        [
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                            row.get(6)?,
                            row.get(7)?,
                        ],
                        [row.get(8)?, row.get(9)?, row.get(10)?],
                    ))
                },
            )
            .unwrap();
        assert_eq!(at, 200);
        assert_eq!(
            strings,
            [
                "r1",
                "retired",
                crate::watched::READER,
                scope,
                crate::watched::PROFILE_KIND,
                subject,
                "has_content",
            ]
        );
        assert_eq!(
            opts,
            [
                Some("sha256:abc".to_string()),
                None,
                Some("no longer read by this version: removed from table".to_string()),
            ]
        );
    }
    #[test]
    fn what_a_check_set_aside_is_counted_from_the_end_of_the_check_before_it_in_any_store() {
        // The check before was written by this build, or by an earlier one, which wrote a line of
        // its own (`report`) before its end: what it set aside is never counted again.
        for earlier in [&["run_finished"][..], &["report", "run_finished"]] {
            let dir = crate::common::Scratch::new("lifecycle-set-aside");
            let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
            let tx = conn.transaction().unwrap();
            let scope = "machine:mac";
            crate::store::put_entity(&tx, scope).unwrap();
            let set_aside_in = |run_id: &str, files: &[&str]| {
                for file in files {
                    let subject = format!("file:machine:mac/{file}");
                    crate::store::put_entity(&tx, &subject).unwrap();
                    tx.execute(
                        "INSERT INTO assertion (layer, subject, predicate, object, reader, scope,
                                                kind, source_ref, basis, observed_at, run_id)
                         VALUES ('live', ?1, 'has_content', 'sha256:abc', ?2, ?3, ?4, 's',
                                 'observed', 100, 'r0')",
                        params![
                            subject,
                            crate::watched::READER,
                            scope,
                            crate::watched::PROFILE_KIND
                        ],
                    )
                    .unwrap();
                }
                let r = Reading {
                    reader: crate::watched::READER,
                    scope: "",
                    kind: crate::watched::PROFILE_KIND,
                    run_id,
                    at: 200,
                    observed_at: 200,
                };
                retire(&tx, &r, "removed from table").unwrap();
            };
            let note = |run_id: &str, entry: &str| {
                crate::store::journal_note(&tx, 200, run_id, entry, "").unwrap();
            };
            note("r1", "run_started");
            set_aside_in("r1", &["a", "b"]);
            for entry in earlier {
                note("r1", entry);
            }
            assert_eq!(set_aside(&tx, "r1").unwrap(), 2);
            // A watcher's reading in between is told by the next check.
            set_aside_in("watch-1", &["c"]);
            note("r2", "run_started");
            set_aside_in("r2", &["d", "e", "f"]);
            note("r2", "run_finished");
            assert_eq!(set_aside(&tx, "r2").unwrap(), 4, "{earlier:?}");
        }
    }
}
