//! Whether something a reading of the watched places found is a change, the baseline, or read
//! for the first time. A thing found has three possible judgements, because the store either
//! can show that it was not there before, or can show that nobody could have known, or can show
//! neither:
//!
//! - a change, raised by its rule, when the store can show it was not there: the unit that
//!   holds it was read in full by an earlier run; or the unit is new to a listing an earlier
//!   run made in full; or it is in a checkout new to a listing an earlier walk made in full,
//!   and was in reach since that checkout was first seen;
//! - the baseline, recorded and silent, in the first reading of its reader and kind, for a unit
//!   nothing met before: nobody could have known what was there. In a checkout only while the
//!   store has had no full check, as a project may be reached later; in this Mac's own places
//!   also after it, as when a later version reads a place an earlier one did not: every
//!   reading of every place by a build that knows a kind writes its coverage, so a kind with
//!   none before was known by no earlier build, on every Mac alike, and an update takes it on
//!   trust as an install does;
//! - read for the first time, recorded and told once, in every other case: a project reached
//!   later by a run pointed at its folder or through an agent's sessions, or a folder or file
//!   that could not be read before.
//!
//! A unit is the smallest thing one failure can hit: one file, read or found absent, or one
//! folder's listing. A listing that worked and could not follow one entry is still a listing:
//! that entry is its own unit, and its neighbours are judged as they are. Each unit is recorded
//! once per reader and kind, by the first run that read it in full (`read`) and the first that
//! met it present (`seen`). The record keeps the order in which units were first met, so that
//! a listing made in one run and an entry first seen in a later one tell that the entry is new.
//!
//! File integrity monitors build their baseline from their first scan of the paths given to
//! them. Immunity Core's readings cover different places at different times, the watcher's and a full
//! check's, so its baseline is kept per unit.

use crate::unit::{Unit, under};
use crate::{agent_folders, autorun, checkouts, store};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::collections::{BTreeSet, HashMap};
use std::path::Path;

// The tables are defined in `store/schema.rs` (`BASELINE`).

pub fn remember_units(
    tx: &Transaction,
    r: &store::Reading,
    units: &HashMap<String, &Unit>,
) -> rusqlite::Result<()> {
    if units.is_empty() {
        return Ok(());
    }
    let mut stmt = tx.prepare(
        "INSERT INTO watched_unit (kind, scope, subject, path, part) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (kind, scope, subject) DO UPDATE SET path = excluded.path, part = excluded.part
         WHERE (path, part) != (excluded.path, excluded.part)",
    )?;
    for (subject, unit) in units {
        stmt.execute(params![r.kind, r.scope, subject, unit.path, unit.part])?;
    }
    Ok(())
}

/// The unit of each thing a reading recorded, by subject (`remember_units`).
pub fn units_of(tx: &Transaction, r: &store::Reading) -> rusqlite::Result<HashMap<String, Unit>> {
    tx.prepare("SELECT subject, path, part FROM watched_unit WHERE kind = ?1 AND scope = ?2")?
        .query_map(params![r.kind, r.scope], |row| {
            let (path, part) = (row.get(1)?, row.get(2)?);
            Ok((row.get(0)?, Unit { path, part }))
        })?
        .collect()
}

/// Every checkout a walk or an agent's sessions ever found, as `<machine>/<path>`.
pub fn past_checkouts(conn: &Connection) -> rusqlite::Result<BTreeSet<String>> {
    conn.prepare(
        "SELECT DISTINCT substr(subject, 10) FROM assertion
         WHERE predicate = 'located_on' AND layer IN ('live', 'retracted')
           AND reader IN (?1, ?2) AND subject LIKE 'checkout:%'",
    )?
    .query_map([checkouts::READER, agent_folders::READER], |r| r.get(0))?
    .collect()
}

/// The deepest checkout the store ever knew on `machine` that holds `path`, as ids name its
/// path (the part after `<machine>/` in `past_checkouts`).
pub fn deepest_checkout<'a>(
    known: &'a BTreeSet<String>,
    machine: &str,
    path: &str,
) -> Option<&'a str> {
    known
        .iter()
        .filter_map(|c| c.strip_prefix(machine)?.strip_prefix('/'))
        .filter(|rel| under(path, rel))
        .max_by_key(|rel| rel.len())
}

/// The deepest checkout the store knows now on `machine` that holds `path`, as ids name its path:
/// one that is gone holds nothing. Asked by the id of each folder that holds the path, so what it
/// costs does not grow with the store.
pub fn checkout_holding(
    conn: &Connection,
    machine: &str,
    path: &str,
) -> rusqlite::Result<Option<String>> {
    let mut known = conn.prepare(
        "SELECT 1 FROM assertion
         WHERE subject = ?1 AND predicate = 'located_on' AND +layer = 'live'
           AND +reader IN (?2, ?3)",
    )?;
    for folder in Path::new(path).ancestors().filter_map(Path::to_str) {
        // Above the topmost folder of a path relative to the home folder is the home folder.
        let rel = if folder.is_empty() { "." } else { folder };
        let id = format!("checkout:{machine}/{rel}");
        if known.exists(params![id, checkouts::READER, agent_folders::READER])? {
            return Ok(Some(rel.to_string()));
        }
    }
    Ok(None)
}

/// Every unit a row of this build of `kind` could name `name`, its public name: none when no
/// row reads such a thing any more.
pub fn candidates(kind: &str, name: &str, checkout: impl Fn(&str) -> bool) -> BTreeSet<Unit> {
    let mut candidates = BTreeSet::new();
    // The account's table has no static path in POINTS.
    if kind == crate::watched::CRON_KIND && parent(name) == crate::watched::TABS {
        candidates.insert(Unit::whole(name));
    }
    for (p, path) in autorun::places()
        .filter(|(_, k)| k.1 == kind)
        .flat_map(|(p, _)| p.paths.iter().map(move |path| (p, *path)))
    {
        let file = match p.scope {
            autorun::Scope::Home => path.to_string(),
            autorun::Scope::System => format!("/{path}"),
            _ => {
                if parent(name)
                    .strip_suffix(&format!("/{path}"))
                    .is_some_and(&checkout)
                {
                    candidates.insert(Unit::whole(name));
                }
                continue;
            }
        };
        match p.part {
            autorun::Part::Keys(keys) | autorun::Part::FalseKeys(keys) => {
                for key in keys {
                    let unit = Unit::part(&file, format!("/{key}"));
                    if name == unit.to_string() {
                        candidates.insert(unit);
                    }
                }
            }
            autorun::Part::Proxies => {
                let part = name.strip_prefix(&file).and_then(|p| p.strip_prefix('#'));
                candidates.extend(part.map(|part| Unit::part(&file, part)));
            }
            autorun::Part::Entries if parent(name) == file => {
                candidates.insert(Unit::whole(name));
            }
            autorun::Part::File if name == file => {
                candidates.insert(Unit::whole(name));
            }
            _ => {}
        }
    }
    for p in (autorun::POINTS.iter()).filter(|p| p.read_here() && p.kind() == kind) {
        autorun::pattern_units(p, name, &checkout, &mut candidates);
    }
    candidates
}

/// The folder that holds a unit: `.` for one directly in the home folder, `/` for one directly
/// at the root.
pub fn parent(unit: &str) -> &str {
    match unit.rsplit_once('/') {
        Some(("", _)) => "/",
        Some((folder, _)) => folder,
        None => ".",
    }
}

/// Records the units a reading read in full and those it saw present; a unit recorded before
/// keeps its first run. A unit read ends the unread mark of every unit that holds it: of the
/// file it is a part of, and of each folder it is inside, as the hooks a configured folder
/// holds are read without the folder being listed.
pub fn record(
    tx: &Transaction,
    reader: &str,
    kind: &str,
    run_id: &str,
    at: i64,
    read: &[Unit],
    seen: &[Unit],
) -> rusqlite::Result<()> {
    let mut stmt = tx.prepare(
        "INSERT OR IGNORE INTO unit_read (reader, kind, unit, how, run_id, at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?;
    for (how, units) in [("read", read), ("seen", seen)] {
        for unit in units.iter().filter(|u| u.part.is_empty()) {
            stmt.execute(params![reader, kind, unit.path, how, run_id, at])?;
        }
    }
    let marked: Vec<String> = tx
        .prepare("SELECT unit FROM unit_unread WHERE reader = ?1 AND kind = ?2")?
        .query_map(params![reader, kind], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut again =
        tx.prepare("DELETE FROM unit_unread WHERE reader = ?1 AND kind = ?2 AND unit = ?3")?;
    for mark in marked
        .iter()
        .filter(|m| read.iter().any(|u| under(&u.path, m)))
    {
        again.execute(params![reader, kind, mark])?;
    }
    let mut part_again = tx.prepare(
        "DELETE FROM part_unread WHERE reader = ?1 AND kind = ?2 AND unit = ?3
           AND (?4 = '' OR part = ?4)",
    )?;
    for unit in read {
        // A readable part ends the whole-file failure without establishing full coverage.
        if !unit.part.is_empty() {
            tx.execute(
                "INSERT OR IGNORE INTO part_read (reader, kind, unit, part, run_id)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![reader, kind, unit.path, unit.part, run_id],
            )?;
        }
        part_again.execute(params![reader, kind, unit.path, unit.part])?;
    }
    Ok(())
}

/// Records an unread unit, and whether an earlier run judged it unread already: it is judged
/// once while it stays unread. The mark keeps the latest run that found it unread, so that the
/// marks of a reading are those with its run (`fault.rs`).
pub fn judged_unread(
    tx: &Transaction,
    reader: &str,
    kind: &str,
    unit: &Unit,
    run_id: &str,
) -> rusqlite::Result<bool> {
    let part = (!unit.part.is_empty()).then_some(&unit.part);
    let before: Option<String> = tx
        .query_row(
            "SELECT run_id FROM unit_unread WHERE ?4 IS NULL
               AND reader = ?1 AND kind = ?2 AND unit = ?3
             UNION ALL SELECT run_id FROM part_unread WHERE ?4 IS NOT NULL
               AND reader = ?1 AND kind = ?2 AND unit = ?3 AND part = ?4",
            params![reader, kind, unit.path, part],
            |r| r.get(0),
        )
        .optional()?;
    match part {
        None => tx.execute(
            "INSERT INTO unit_unread (reader, kind, unit, run_id) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT DO UPDATE SET run_id = excluded.run_id",
            params![reader, kind, unit.path, run_id],
        )?,
        Some(part) => tx.execute(
            "INSERT INTO part_unread (reader, kind, unit, part, run_id) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT DO UPDATE SET run_id = excluded.run_id",
            params![reader, kind, unit.path, part, run_id],
        )?,
    };
    Ok(before.is_some_and(|b| b != run_id))
}

/// Forgets the unread marks of units a reading shows are not there: inside a folder whose
/// listing it read in full, where the way to the unit leaves it by an entry none of its units
/// met, as the checkout walk shows a folder gone with all it held. Reading a unit again
/// forgets its mark too (`record`). A watched file that is gone takes what was known of it
/// with it, and `fault::lost` leaves out what is gone.
pub fn found_absent(
    tx: &Transaction,
    reader: &str,
    kind: &str,
    listed: &[Unit],
    met: &BTreeSet<&str>,
) -> rusqlite::Result<()> {
    if listed.is_empty() {
        return Ok(());
    }
    let marked: Vec<String> = tx
        .prepare(
            "SELECT unit FROM unit_unread WHERE reader = ?1 AND kind = ?2
             UNION SELECT unit FROM part_unread WHERE reader = ?1 AND kind = ?2",
        )?
        .query_map(params![reader, kind], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for unit in marked {
        // Each folder above the unit, nearest first, with the entry of it on the way down.
        let mut step = unit.as_str();
        let mut gone = false;
        while parent(step) != step {
            let up = parent(step);
            if listed.iter().any(|l| l.part.is_empty() && l.path == up) {
                gone = !met.contains(step);
                break;
            }
            step = up;
        }
        if gone {
            for table in ["unit_unread", "part_unread"] {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE reader = ?1 AND kind = ?2 AND unit = ?3"),
                    params![reader, kind, unit],
                )?;
            }
        }
    }
    Ok(())
}

/// Forgets the unread marks of `kind` inside the checkout `within` that a reading of all of it
/// did not make in its run, `run_id`, as when Git's configuration told where the checkout's
/// hooks are and a folder marked before is no longer among them: what that reading did not
/// reach there is no place of its kind now. A checkout inside it that the store ever knew on
/// `machine`, among `known` (`past_checkouts`), has a reading of its own, which the walk does not
/// look into, so its marks stay.
pub fn found_absent_within(
    tx: &Transaction,
    reader: &str,
    kind: &str,
    machine: &str,
    known: &BTreeSet<String>,
    within: &str,
    run_id: &str,
) -> rusqlite::Result<()> {
    let nested: Vec<&str> = (known.iter())
        .filter_map(|k| k.strip_prefix(machine)?.strip_prefix('/'))
        .filter(|k| *k != within && under(k, within))
        .collect();
    for table in ["unit_unread", "part_unread"] {
        let marked: Vec<String> = tx
            .prepare(&format!(
                "SELECT DISTINCT unit FROM {table} WHERE reader = ?1 AND kind = ?2 AND run_id != ?3"
            ))?
            .query_map(params![reader, kind, run_id], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let ours = |u: &String| under(u, within) && !nested.iter().any(|n| under(u, n));
        for unit in marked.iter().filter(|u| ours(u)) {
            tx.execute(
                &format!(
                    "DELETE FROM {table} WHERE reader = ?1 AND kind = ?2 AND unit = ?3 AND run_id != ?4"
                ),
                params![reader, kind, unit, run_id],
            )?;
        }
    }
    Ok(())
}

/// Forgets a whole content reading's unread mark.
pub fn read_again(tx: &Transaction, reader: &str, kind: &str, id: &str) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM unit_unread WHERE reader = ?1 AND kind = ?2 AND unit = ?3",
        params![reader, kind, id],
    )?;
    Ok(())
}

/// Whether the store has had a full check before `run_id`: a walk for checkouts, or a reading
/// of agents' sessions, which only a full check makes.
pub fn checked_before(tx: &Transaction, run_id: &str) -> rusqlite::Result<bool> {
    tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM coverage WHERE reader IN (?1, ?2) AND run_id != ?3)",
        params![checkouts::READER, agent_folders::READER, run_id],
        |r| r.get(0),
    )
}

/// How something found is judged.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Verdict {
    /// The store can show it was not there: a change, raised by its rule.
    Change,
    /// Nobody could have known what was there: the baseline, recorded and silent.
    Baseline,
    /// Neither: the baseline, recorded and told once.
    FirstRead,
}

impl Verdict {
    /// What the journal says of a difference judged so: nothing for a change.
    pub fn text(self) -> Option<&'static str> {
        match self {
            Verdict::Change => None,
            Verdict::Baseline => Some(store::FIRST_READING),
            Verdict::FirstRead => Some(store::READ_FIRST),
        }
    }
}

/// What the store can show about the unit that holds something found.
#[derive(Clone, Copy, Debug, Default)]
pub struct Facts {
    /// An earlier run read the unit in full.
    pub read_before: bool,
    /// The unit is new to a listing an earlier run made in full.
    pub new_to_listing: bool,
    /// The unit is in a checkout new to a listing an earlier walk made in full, and was in
    /// reach since the checkout was first seen.
    pub in_new_checkout: bool,
    /// An earlier run read the unit or saw it present.
    pub met_before: bool,
    /// This reading is the first of its reader and kind, so that nobody could have known what
    /// was there: no earlier run wrote coverage of them, and either the store has had no full
    /// check before this run or the reading is of this Mac's own places (`Judge::own_places`).
    pub first_of_kind: bool,
}

/// The rule. A unit present and not shown to be new is silent only in the first reading of its
/// kind, and only when nothing met it before.
pub fn verdict(f: Facts) -> Verdict {
    if f.read_before || f.new_to_listing || f.in_new_checkout {
        Verdict::Change
    } else if f.first_of_kind && !f.met_before {
        Verdict::Baseline
    } else {
        Verdict::FirstRead
    }
}

/// When a unit was first met.
struct Met {
    run: String,
    order: i64,
}

/// Whether something first met at `seen`, `None` when it is met for the first time in this
/// run, is new to a listing first made at `listing`: the listing was made by an earlier run,
/// and the thing was first met by this run or by a run later than the listing's.
fn newer(listing: Option<&Met>, seen: Option<&Met>, run_id: &str) -> bool {
    let Some(listing) = listing.filter(|l| l.run != run_id) else {
        return false;
    };
    match seen {
        None => true,
        Some(s) => s.run != listing.run && s.order > listing.order,
    }
}

/// How a checkout the store did not hold is journaled when a walk or an agent's sessions find
/// it: a change when it is new to a folder an earlier walk listed in full, the baseline in the
/// first check, and read for the first time otherwise. Finding a checkout raises nothing by
/// itself; what it holds is judged by `Judge`.
pub fn found_checkout(tx: &Transaction, run_id: &str, rel: &str) -> rusqlite::Result<Verdict> {
    let judge = Judge {
        tx,
        reader: checkouts::READER,
        kind: checkouts::KIND,
        run_id,
        first_check: false,
        checkouts: &[],
    };
    Ok(verdict(Facts {
        in_new_checkout: judge.arrived(rel)?,
        first_of_kind: !checked_before(tx, run_id)?,
        ..Facts::default()
    }))
}

/// The verdict finding a checkout, `subject` as ids name it, was journaled with in this run,
/// if this run found it.
pub fn found_as(
    tx: &Transaction,
    run_id: &str,
    subject: &str,
) -> rusqlite::Result<Option<Verdict>> {
    let text: Option<Option<String>> = tx
        .query_row(
            "SELECT text FROM journal WHERE run_id = ?1 AND subject = ?2 AND entry = 'added'
               AND predicate = 'located_on' AND reader IN (?3, ?4)
             ORDER BY seq LIMIT 1",
            params![run_id, subject, checkouts::READER, agent_folders::READER],
            |r| r.get(0),
        )
        .optional()?;
    Ok(text.map(|t| match t.as_deref() {
        Some(store::FIRST_READING) => Verdict::Baseline,
        Some(store::READ_FIRST) => Verdict::FirstRead,
        _ => Verdict::Change,
    }))
}

/// Judges what one reading found.
pub struct Judge<'a> {
    pub tx: &'a Connection,
    pub reader: &'a str,
    pub kind: &'a str,
    pub run_id: &'a str,
    /// The store has had no full check before this run (`checked_before`).
    pub first_check: bool,
    /// The checkouts the reading looked into, by their paths as ids name them.
    pub checkouts: &'a [String],
}

impl Judge<'_> {
    fn met(
        &self,
        reader: &str,
        kind: &str,
        unit: &str,
        how: &str,
    ) -> rusqlite::Result<Option<Met>> {
        self.tx
            .prepare(
                "SELECT run_id, rowid FROM unit_read
                 WHERE reader = ?1 AND kind = ?2 AND unit = ?3 AND how = ?4",
            )?
            .query_row(params![reader, kind, unit, how], |r| {
                Ok(Met {
                    run: r.get(0)?,
                    order: r.get(1)?,
                })
            })
            .optional()
    }

    /// Whether an earlier run read the part `unit` names, or any part of a whole `unit`.
    pub fn part_read_before(&self, unit: &Unit) -> rusqlite::Result<bool> {
        self.tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM part_read
             WHERE reader = ?1 AND kind = ?2 AND unit = ?3 AND ?4 IN ('', part) AND run_id != ?5)",
            params![self.reader, self.kind, unit.path, unit.part, self.run_id],
            |r| r.get(0),
        )
    }

    /// Met by a run before this one.
    fn before(&self, met: Option<Met>) -> Option<Met> {
        met.filter(|m| m.run != self.run_id)
    }

    /// Whether an earlier run read in full something inside the folder `unit`, as the hooks a
    /// configured folder holds are read without the folder being listed: what is inside a
    /// folder was read there before whatever lists it.
    fn inside_read_before(&self, unit: &str) -> rusqlite::Result<bool> {
        let mut stmt = self.tx.prepare(
            "SELECT unit FROM unit_read WHERE reader = ?1 AND kind = ?2 AND how = 'read'
               AND run_id != ?3 AND unit != ?4",
        )?;
        let rows = stmt.query_map(params![self.reader, self.kind, self.run_id, unit], |r| {
            r.get::<_, String>(0)
        })?;
        for inside in rows {
            if under(&inside?, unit) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether an earlier run read the unit in full.
    pub fn read_before(&self, unit: &str) -> rusqlite::Result<bool> {
        Ok(self
            .before(self.met(self.reader, self.kind, unit, "read")?)
            .is_some())
    }

    /// The deepest checkout the reading looked into that holds `unit`.
    pub fn checkout_of(&self, unit: &str) -> Option<&str> {
        self.checkouts
            .iter()
            .filter(|c| {
                unit.strip_prefix(c.as_str())
                    .is_some_and(|r| r.starts_with('/'))
            })
            .max_by_key(|c| c.len())
            .map(String::as_str)
    }

    /// Whether a checkout, `c` as ids name it, is new: the nearest folder above it that an
    /// earlier walk listed in full did not hold the folder on the way to it then. A clone made
    /// in a folder that is itself new is new; one in a folder no walk listed before, such as
    /// one a run is pointed at for the first time, is not shown to be.
    fn arrived(&self, c: &str) -> rusqlite::Result<bool> {
        let (r, k) = (checkouts::READER, checkouts::KIND);
        let mut here = c;
        loop {
            let up = parent(here);
            if up == here {
                return Ok(false);
            }
            if let Some(listed) = self.before(self.met(r, k, up, "read")?) {
                let found = self.met(r, k, here, "seen")?;
                return Ok(newer(Some(&listed), found.as_ref(), self.run_id));
            }
            here = up;
        }
    }

    /// What the store can show about the unit that holds what is at `path`.
    pub fn facts(&self, observed: &Unit) -> rusqlite::Result<Facts> {
        let unit = &observed.path;
        let read = self.before(self.met(self.reader, self.kind, unit, "read")?);
        // A file read whole covers its parts; a part read covers the file it is a part of.
        let part_read = read.is_none() && self.part_read_before(observed)?;
        let inside = read.is_none() && self.inside_read_before(unit)?;
        let seen = self.met(self.reader, self.kind, unit, "seen")?;
        let listing = self.before(self.met(self.reader, self.kind, parent(unit), "read")?);
        let seen_before = seen.as_ref().filter(|s| s.run != self.run_id);
        let first = [read.as_ref(), seen_before]
            .into_iter()
            .flatten()
            .min_by_key(|m| m.order);
        let in_new_checkout = match self.checkout_of(unit) {
            None => false,
            Some(c) => {
                let found = self.met(checkouts::READER, checkouts::KIND, c, "seen")?;
                self.arrived(c)?
                    && match (first, &found) {
                        // Met for the first time now, in a checkout first found now.
                        (None, found) => found.as_ref().is_none_or(|f| f.run == self.run_id),
                        // Met since the run that first found its checkout.
                        (Some(first), Some(found)) => first.run == found.run,
                        (Some(_), None) => false,
                    }
            }
        };
        Ok(Facts {
            read_before: read.is_some() || part_read || inside,
            new_to_listing: newer(listing.as_ref(), seen.as_ref(), self.run_id),
            in_new_checkout,
            met_before: first.is_some(),
            first_of_kind: (self.first_check || self.own_places()) && !self.kind_read_before()?,
        })
    }

    /// Whether the reading is of this Mac's own places: of a kind no checkout holds, whether
    /// or not the reading looks into a checkout, as one over checkouts may find none. A build
    /// that knows such a kind writes its coverage at every reading of every place that reads
    /// the kind, even if it failed or found nothing. A full check reads every kind. A watcher
    /// skips cron tables and the programs startup items run, and reads individual places only
    /// after reading all the places it watches. So no earlier coverage means that no earlier
    /// build read the kind, on every Mac alike. A reading that was stopped before it was written
    /// left nothing, and the one after it is the first, as after a first check that was stopped.
    /// In a checkout no earlier coverage can also mean that no project was there yet.
    fn own_places(&self) -> bool {
        !autorun::in_projects(self.kind)
    }

    /// Whether an earlier run wrote coverage of this reader and kind, whether it read all of it,
    /// part or nothing. A reading after it is not the first of its kind, so what nothing met
    /// before is read for the first time and told, though the store has had no full check: a
    /// watcher reads before the first check, and what is put in a place after its first reading
    /// is no part of the baseline.
    fn kind_read_before(&self) -> rusqlite::Result<bool> {
        self.tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM coverage WHERE reader = ?1 AND kind = ?2 AND run_id != ?3)",
            params![self.reader, self.kind, self.run_id],
            |r| r.get(0),
        )
    }

    pub fn verdict(&self, unit: &Unit) -> rusqlite::Result<Verdict> {
        Ok(verdict(self.facts(unit)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_unit_not_shown_to_be_new_is_silent_only_in_the_first_reading_of_its_kind_and_else_read_for_the_first_time()
     {
        // Every combination of what the store can show: the silent baseline only in the first
        // reading of its kind and only for a unit nothing met before; a change whenever the
        // store shows the unit was not there.
        for bits in 0..32u8 {
            let f = Facts {
                read_before: bits & 1 != 0,
                new_to_listing: bits & 2 != 0,
                in_new_checkout: bits & 4 != 0,
                met_before: bits & 8 != 0,
                first_of_kind: bits & 16 != 0,
            };
            let shown_new = f.read_before || f.new_to_listing || f.in_new_checkout;
            let expected = if shown_new {
                Verdict::Change
            } else if f.first_of_kind && !f.met_before {
                Verdict::Baseline
            } else {
                Verdict::FirstRead
            };
            assert_eq!(verdict(f), expected, "{f:?}");
        }
    }

    #[test]
    fn only_the_first_reading_of_its_reader_and_kind_is_the_silent_baseline_whatever_else_was_read()
    {
        // A store with no full check, where another reader read this kind and this reader read
        // another kind: the first reading of this reader and kind is still the baseline. A later
        // one is not, though the earlier one read nothing and the store still has no full check.
        let dir = crate::common::Scratch::new("first-of-kind");
        let conn = store::open_or_make(&dir.join("store.db")).unwrap();
        let (mac, agents) = ("machine:example-mac", "launch agents and daemons");
        let cover = |reader: &str, kind: &str, run: &str| {
            let tx = conn.unchecked_transaction().unwrap();
            store::put_entity(&tx, mac).unwrap();
            tx.execute(
                "INSERT OR IGNORE INTO coverage_kind (name) VALUES (?1)",
                [kind],
            )
            .unwrap();
            let r = store::Reading {
                reader,
                scope: mac,
                kind,
                run_id: run,
                at: 1,
                observed_at: 1,
            };
            let gap = store::Gap::of(store::Cause::Failed);
            store::put_coverage(&tx, &r, "none", Some("invented"), &gap).unwrap();
            tx.commit().unwrap();
        };
        let reader = crate::watched::READER;
        cover("another-reader", agents, "run-1");
        cover(reader, "shell files", "run-1");
        let judge = |run| Judge {
            tx: &conn,
            reader,
            kind: agents,
            run_id: run,
            first_check: true,
            checkouts: &[],
        };
        let thing = Unit::whole("Library/LaunchAgents/com.invented.sync.plist");
        assert_eq!(judge("run-2").verdict(&thing).unwrap(), Verdict::Baseline);
        // What this reading writes of itself is no earlier reading.
        cover(reader, agents, "run-2");
        assert_eq!(judge("run-2").verdict(&thing).unwrap(), Verdict::Baseline);
        assert_eq!(judge("run-3").verdict(&thing).unwrap(), Verdict::FirstRead);
    }

    #[test]
    fn after_a_full_check_the_first_reading_of_a_kind_of_this_macs_own_places_is_the_silent_baseline_and_in_a_checkout_is_told()
     {
        // A store that has had a full check, where no run wrote coverage of a kind, as when an
        // update brings a reader of a place no earlier version read: its first reading of this
        // Mac's own places is the baseline, as at an install. A later reading is not, and a
        // first reading inside a checkout is told, as a project may have been there unread.
        let dir = crate::common::Scratch::new("first-of-kind-update");
        let conn = store::open_or_make(&dir.join("store.db")).unwrap();
        let mac = "machine:example-mac";
        let cover = |reader: &str, kind: &str, run: &str| {
            let tx = conn.unchecked_transaction().unwrap();
            store::put_entity(&tx, mac).unwrap();
            tx.execute(
                "INSERT OR IGNORE INTO coverage_kind (name) VALUES (?1)",
                [kind],
            )
            .unwrap();
            let r = store::Reading {
                reader,
                scope: mac,
                kind,
                run_id: run,
                at: 1,
                observed_at: 1,
            };
            let gap = store::Gap::of(store::Cause::Failed);
            store::put_coverage(&tx, &r, "none", Some("invented"), &gap).unwrap();
            tx.commit().unwrap();
        };
        cover(checkouts::READER, checkouts::KIND, "run-1");
        let tx = conn.unchecked_transaction().unwrap();
        assert!(checked_before(&tx, "run-2").unwrap());
        drop(tx);
        let reader = crate::watched::READER;
        let own = crate::watched::SUDO_KIND;
        let in_projects = autorun::POINTS
            .iter()
            .find(|p| p.scope == autorun::Scope::Checkout && p.read_here())
            .unwrap()
            .kind();
        let checkout = ["dev/demo".to_string()];
        fn judge<'a>(
            tx: &'a Connection,
            kind: &'a str,
            run_id: &'a str,
            checkouts: &'a [String],
        ) -> Judge<'a> {
            Judge {
                tx,
                reader: crate::watched::READER,
                kind,
                run_id,
                first_check: false,
                checkouts,
            }
        }
        let thing = Unit::whole("/etc/sudoers.d/invented");
        assert_eq!(
            judge(&conn, own, "run-2", &[]).verdict(&thing).unwrap(),
            Verdict::Baseline
        );
        let inside = Unit::whole("dev/demo/.mcp.json");
        assert_eq!(
            judge(&conn, &in_projects, "run-2", &checkout)
                .verdict(&inside)
                .unwrap(),
            Verdict::FirstRead
        );
        let hook = Unit::whole("dev/demo/.git/hooks/pre-commit");
        assert_eq!(
            judge(&conn, crate::watched::HOOK_KIND, "run-2", &checkout)
                .verdict(&hook)
                .unwrap(),
            Verdict::FirstRead
        );
        // A reading over checkouts that looks into none is still no reading of this Mac's own.
        assert_eq!(
            judge(&conn, &in_projects, "run-2", &[])
                .verdict(&inside)
                .unwrap(),
            Verdict::FirstRead
        );
        cover(reader, own, "run-2");
        assert_eq!(
            judge(&conn, own, "run-2", &[]).verdict(&thing).unwrap(),
            Verdict::Baseline
        );
        assert_eq!(
            judge(&conn, own, "run-3", &[]).verdict(&thing).unwrap(),
            Verdict::FirstRead
        );
    }

    #[test]
    fn something_is_new_to_a_listing_only_when_an_earlier_run_made_the_listing_before_it_was_met() {
        let met = |run: &str, order| Met {
            run: run.to_string(),
            order,
        };
        let listing = met("run-1", 10);
        // Never met, or met first now: new.
        assert!(newer(Some(&listing), None, "run-3"));
        assert!(newer(Some(&listing), Some(&met("run-3", 30)), "run-3"));
        // Met first by a later run than the listing's: new, whatever run judges it.
        assert!(newer(Some(&listing), Some(&met("run-2", 20)), "run-3"));
        // Met by the run that made the listing, or before it: not new.
        assert!(!newer(Some(&listing), Some(&met("run-1", 11)), "run-3"));
        assert!(!newer(Some(&listing), Some(&met("run-0", 5)), "run-3"));
        // A listing made now, or never, proves nothing.
        assert!(!newer(Some(&met("run-3", 31)), None, "run-3"));
        assert!(!newer(None, None, "run-3"));
    }

    #[test]
    fn a_part_whose_checkout_and_selector_both_hold_a_hash_is_claimed_only_by_the_row_that_reads_it()
     {
        let kind = autorun::POINTS
            .iter()
            .find(|p| p.paths == [".mcp.json"] && p.scope == autorun::Scope::Checkout)
            .unwrap()
            .kind();
        let checkout = "dev/demo#/child";
        let part = Unit::part(format!("{checkout}/.mcp.json"), "/mcpServers/a#/x");
        assert!(candidates(&kind, &part.to_string(), |p| p == checkout).is_empty());
        let part = Unit::part(format!("{checkout}/.mcp.json"), "/mcpServers/a#~1x");
        // A row of another kind claims nothing of it.
        let other = crate::watched::CRON_KIND;
        assert!(candidates(other, &part.to_string(), |p| p == checkout).is_empty());
        assert_eq!(
            candidates(&kind, &part.to_string(), |p| p == checkout),
            BTreeSet::from([part])
        );
    }

    #[test]
    fn only_the_cron_kind_claims_a_table_and_only_in_the_spool() {
        use crate::watched::{CRON_KIND, SUDO_KIND, TABS};
        let table = format!("{TABS}/example");
        let none = |_: &str| false;
        assert_eq!(
            candidates(CRON_KIND, &table, none),
            BTreeSet::from([Unit::whole(table.clone())])
        );
        assert!(candidates(SUDO_KIND, &table, none).is_empty());
        assert!(candidates(CRON_KIND, "/private/var/at/example", none).is_empty());
    }
}
