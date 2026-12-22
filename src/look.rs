//! One reading of autorun points as its reader hands it to the store, and the rules about
//! readings of them, kept here once. Both readers of the table (`autorun::POINTS`), the watched
//! places reader (`watched.rs`) and the reader of parts (`autorun.rs`), record what they found
//! through `Look`, and the store compares and retracts through it (`read_watched` in
//! `main.rs`). The search for projects (`read_checkouts`), the reading of agent sessions
//! (`agent_folders.rs`), the reading of software changed in place (`integrity.rs`), the
//! reading of lockfiles (`lockfiles.rs`) and the matching of indicators against the texts of
//! projects (`read_indicators`) say what they did not read through it too:
//!
//! - Not read is not absent. A unit is read in full only by `absent`, which takes proof that
//!   its path is not there, or by `read`, `read_part`; a unit that could not be read is
//!   recorded with why (`unread`, `not_looked_at`, `not_into`). What was known of a unit is
//!   retracted only where the reading `covers` it: no unit not read hides it, and a reading
//!   that could not tell every place its units may be (`unplaced`) read it, its file or its
//!   folder in full. Units said together (`short_of`) and units left out by design (`aside`)
//!   hide what is in them too; only the first make the reading short.
//! - Losing sight is a change. Every unit that is there and was not read carries its reason,
//!   and `not_read` hands each one to the store, which judges it as `baseline.rs` says and
//!   never carries it as unchanged.
//! - No longer read is not a reading. What an earlier run read and this build has no row for
//!   is closed as retired by `retire_unread`: not shown as watched, never told as removed,
//!   and said once by the next run's line, also when a watcher closed it (`lifecycle::set_aside`).
//!   A match of the indicator list whose file no project a run looked into holds is closed the
//!   same way, by `retire_facts`.
//! - A time from the future proves nothing: `fresh`.
//! - Not present on this Mac is not applicable: a full reading with a note. Present and
//!   unreadable is a failed reading with its reason (`completeness`, `cause`).
//! - The completeness, the cause and the reason follow from what was read and what was not,
//!   a unit or something that is no unit of the reading (`short`), and from nothing else: a
//!   reading that read no unit in full is `none` (`completeness_noted`).

use crate::autorun::{self, POINTS, Point};
use crate::baseline;
use crate::store::{Cause, Gap, Lack, NotRead, Reading};
use crate::unit::Unit;
use crate::watched::{self, Entry};
use rusqlite::{Transaction, params};
use std::collections::BTreeSet;
use std::io::{Error, ErrorKind};
use std::path::{Path, PathBuf};

/// Proof that a path is not there, from the file system or the tool that reads it. A unit found
/// absent was read in full: it holds nothing.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Absent(());

impl Absent {
    /// A tool's absence diagnostic proves nothing alongside output or another exit code.
    pub fn tool(out: &crate::tools::Answered, diagnostic: &str) -> Option<Absent> {
        (out.status.code() == Some(1)
            && out.stdout.is_empty()
            && String::from_utf8_lossy(&out.stderr).contains(diagnostic))
        .then_some(Absent(()))
    }

    /// The path is not there.
    pub fn of(e: &Error) -> Option<Absent> {
        (e.kind() == ErrorKind::NotFound).then_some(Absent(()))
    }

    /// The path is not there, or a part on the way to it is not a folder, as under a file such
    /// as a worktree's `.git`.
    pub fn on_the_way(e: &Error) -> Option<Absent> {
        matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory).then_some(Absent(()))
    }
}

/// The note of a full reading when none of its places is on this machine.
pub const NOT_HERE: &str = "none of these places is on this machine";

/// A unit a reading did not read, with why and how its reason says it, which gives its cause:
/// it failed, or it was not given, as when it leads into a folder macOS asks permission for.
/// Whether it holds anything is not known.
#[derive(Debug)]
pub struct Unread {
    pub unit: Unit,
    pub cause: Cause,
    pub why: String,
    pub said: Said,
    /// The system's error number, from the error in hand where the unit was not read; none
    /// when the system gave none.
    pub errno: Option<i32>,
}

/// How a reading's reason says the units of one kind it did not read, and so their cause. Each
/// kind is one clause, and the clauses come in the order of this list, with the reader's note
/// and what is no unit of the reading (`Look::short`) between `SourceInto` and `Lockfile`. The
/// words are for a person: what reads a reading back decides by its rows (`Said::word`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Said {
    /// It could not be read: `could not be read: a (why); b (why)`.
    Failed,
    /// A session file that could not be read, counted among those met: `1 of 4 session files
    /// could not be read`.
    SessionFile,
    /// A folder of sessions that could not be listed in full, counted.
    SessionFolder,
    /// This many lines of a session file that name a working folder and could not be parsed.
    Lines(usize),
    /// A working folder named by a session that could not be looked at, counted.
    WorkingFolder,
    /// A checkout held before that could not be checked and is kept as it was, counted.
    Checkout,
    /// Not recorded, since another one read first has its name.
    SameName,
    /// Not recorded, over a limit the kind names, which `why` gives. A limit that leaves the
    /// reading full is no unit not read.
    OverCap,
    /// It leads into a folder macOS asks permission for, which `why` names.
    Into,
    /// The same, said of a source whose reading read nothing at all: the folders alone.
    SourceInto,
    /// A lockfile of this kind that could not be read, said by its kind alone.
    Lockfile(&'static str),
    /// An entry of a lockfile whose package cannot be told, counted.
    Untold,
    /// A folder the walk for lockfiles could not list in full, counted, with why.
    Unlisted,
    /// The same as `Into`, said of session files after everything else.
    FilesInto,
}

impl Said {
    /// The clauses said before the note and what is no unit, then the rest.
    const BEFORE: [Said; 10] = [
        Said::Failed,
        Said::SessionFile,
        Said::SessionFolder,
        Said::Lines(0),
        Said::WorkingFolder,
        Said::Checkout,
        Said::SameName,
        Said::OverCap,
        Said::Into,
        Said::SourceInto,
    ];
    const AFTER: [Said; 4] = [
        Said::Lockfile(""),
        Said::Untold,
        Said::Unlisted,
        Said::FilesInto,
    ];

    /// Why a unit said so was not read: it failed, or it was not given.
    pub fn cause(self) -> Cause {
        match self {
            Said::Failed
            | Said::SessionFile
            | Said::SessionFolder
            | Said::Lines(_)
            | Said::WorkingFolder
            | Said::Checkout
            | Said::Lockfile(_)
            | Said::Unlisted => Cause::Failed,
            Said::SameName
            | Said::OverCap
            | Said::Into
            | Said::SourceInto
            | Said::Untold
            | Said::FilesInto => Cause::NotGiven,
        }
    }

    /// How a unit said so was not read, as one word of the store's vocabulary `unread_how`, which
    /// its row of what the reading did not read holds. A finer word can be seeded when something
    /// reads one.
    pub fn word(self) -> &'static str {
        match self {
            Said::SameName => "same_name",
            Said::OverCap => "past_limit",
            Said::Into | Said::SourceInto | Said::FilesInto => crate::guarded::HOW,
            Said::Untold => "untold",
            Said::SessionFolder | Said::Unlisted => "unlisted",
            Said::Checkout => "kept",
            Said::Lines(_) => "unparsed",
            Said::Failed | Said::SessionFile | Said::WorkingFolder | Said::Lockfile(_) => {
                "unreadable"
            }
        }
    }

    fn of_kind(self, other: Said) -> bool {
        std::mem::discriminant(&self) == std::mem::discriminant(&other)
    }

    /// The clause of the units of this kind, of the reading `look`.
    fn clause(self, units: &[&Unread], look: &Look) -> String {
        let n = units.len() as i64;
        let named = |head: &str, sep: &str, each: fn(&Unread) -> String| {
            let said: Vec<String> = units.iter().map(|u| each(u)).collect();
            format!("{head}{}", said.join(sep))
        };
        let counted = |one: &str, many: &str| crate::figures::counted(n, one, many);
        match self {
            Said::Failed => named("could not be read: ", "; ", |u| {
                format!("{} ({})", u.unit, u.why)
            }),
            Said::SessionFile => format!(
                "{n} of {} could not be read",
                crate::figures::counted(look.files_met() as i64, "session file", "session files")
            ),
            Said::SessionFolder => format!(
                "{} could not be listed",
                counted("session folder", "session folders")
            ),
            Said::Lines(_) => {
                let lines = units.iter().map(|u| match u.said {
                    Said::Lines(n) => n as i64,
                    _ => 0,
                });
                let lines = crate::figures::counted(lines.sum(), "line", "lines");
                format!("{lines} with a working folder could not be parsed")
            }
            Said::WorkingFolder => format!(
                "{} could not be looked at",
                counted("working folder", "working folders")
            ),
            Said::Checkout => format!(
                "{} could not be checked and {} kept",
                counted("checkout", "checkouts"),
                if n == 1 { "is" } else { "are" }
            ),
            Said::SameName => named(
                "not recorded, since another one has the same name: ",
                "; ",
                |u| u.unit.to_string(),
            ),
            Said::OverCap => named("not recorded, over a cap: ", "; ", |u| {
                format!("{} ({})", u.unit, u.why)
            }),
            Said::Into => named(crate::guarded::NOT_LOOKED_INTO, "; ", |u| {
                format!("{}: {}", u.unit, u.why)
            }),
            Said::SourceInto => named(crate::guarded::NOT_LOOKED_INTO, ", ", |u| u.why.clone()),
            Said::Lockfile(_) | Said::Untold | Said::Unlisted => crate::lockfiles::said(units),
            Said::FilesInto => named(crate::agent_folders::FILES_NOT_LOOKED_INTO, "; ", |u| {
                u.why.clone()
            }),
        }
    }
}

/// What looking at the places of one reading found.
#[derive(Default)]
pub struct Look {
    pub entries: Vec<Entry>,
    /// Places that are there and were looked at.
    pub present: usize,
    /// Every folder macOS asks permission for that was met, a link's target among them, for
    /// the reader's coverage.
    pub guarded: Vec<PathBuf>,
    /// The units not read, in the order they were met.
    unread: Vec<Unread>,
    /// What the reading did not read that is no unit of `unread`, each with its cause, the word
    /// its rows are said by and why: checkouts not looked into, the folder Git's configuration
    /// names for hooks when it could not be told, hooks kept where this build does not read them.
    short: Vec<(Cause, &'static str, String)>,
    /// Units not read that are no unit of `unread`, those a `short` says together, by a count or
    /// by the project that holds them, each with the place of its `short`. What was known of
    /// each is kept.
    of_short: Vec<(Unit, usize)>,
    /// Units left out by design, which no reason says and which leave the reading full. What was
    /// known of each is kept.
    aside: Vec<Unit>,
    /// The units of `of_short` a `short` names: not read, and marked so with the reading
    /// (`short_named`), so that a failure of the reading is of a unit (`fault.rs`).
    named: Vec<Unit>,
    /// The units read in full, by their paths as ids name them: a file looked at, found or
    /// absent, and a folder listed or found absent (`baseline.rs`).
    read: Vec<Unit>,
    /// The units found present and not read in full. One read in full is known to be there by
    /// its reading, which is all the store asks of it (`baseline::Judge::facts`).
    seen: Vec<Unit>,
    /// The units of `read` whose listing was read or that were found absent: what is in them
    /// is known. A folder met and not listed is no proof of what is inside it.
    listed: Vec<Unit>,
    /// Whether the reading could not tell every place its units may be (`unplaced`).
    unplaced: bool,
    /// What this build has no reader for in what the reading met (`lack`).
    lacks: Vec<Lack>,
}

impl Look {
    /// A unit looked at and not there: read in full, it holds nothing.
    pub fn absent(&mut self, unit: Unit, _: Absent) {
        self.listed(unit);
    }

    /// A folder there whose listing was read in full.
    pub fn listed(&mut self, unit: Unit) {
        self.listed.push(unit.clone());
        self.read.push(unit);
    }

    /// A unit there and read in full: a file read, a folder listed.
    pub fn read(&mut self, unit: Unit) {
        self.read.push(unit);
    }

    /// A part of a file that was parsed whole, there or known absent from it: read in full.
    pub fn read_part(&mut self, file: &Unit, pointer: impl Into<String>) {
        self.read.push(Unit::part(&file.path, pointer));
    }

    /// A unit there whose parts are judged one by one, one of them not read: seen and not read
    /// in full.
    pub fn there(&mut self, unit: Unit) {
        self.seen.push(unit);
    }

    /// A unit there that could not be read, with the system's error number and why.
    pub fn unread(&mut self, unit: Unit, errno: Option<i32>, why: String) {
        self.seen.push(unit.clone());
        self.not_looked_at(unit, errno, why);
    }

    /// A unit that could not be looked at, with the system's error number and why: whether it
    /// is there is not known. A part of a file that could not be read is one too: only it is
    /// not known.
    pub fn not_looked_at(&mut self, unit: Unit, errno: Option<i32>, why: String) {
        self.unread_as(unit, Said::Failed, errno, why);
    }

    /// A unit not read, said as `said` says it, with the system's error number and why.
    pub fn unread_as(&mut self, unit: Unit, said: Said, errno: Option<i32>, why: String) {
        let cause = said.cause();
        self.unread.push(Unread {
            unit,
            cause,
            why,
            said,
            errno,
        });
    }

    /// A unit that leads into a guarded folder: not looked into, and said.
    pub fn not_into(&mut self, unit: Unit, folder: PathBuf, home: &Path) {
        self.not_into_as(unit, folder, home, Said::Into);
    }

    /// The same, said as `said` says it.
    pub fn not_into_as(&mut self, unit: Unit, folder: PathBuf, home: &Path, said: Said) {
        self.unread_as(unit, said, None, crate::guarded::leads_into(&folder, home));
        self.met(folder);
    }

    /// Something this build has no reader for, met by the reading. It is recorded whatever the
    /// reading's cause; a `short` says it.
    pub fn lack(&mut self, lack: Lack) {
        if !self.lacks.contains(&lack) {
            self.lacks.push(lack);
        }
    }

    /// Takes in what another reading of the same kind found, as one reading: what was said
    /// once by both is said once.
    pub fn add(&mut self, other: Look) {
        self.entries.extend(other.entries);
        self.present += other.present;
        for folder in other.guarded {
            self.met(folder);
        }
        self.unread.extend(other.unread);
        let at: Vec<usize> = (other.short.into_iter())
            .map(|(cause, how, why)| self.short_at(cause, how, why))
            .collect();
        (self.of_short).extend(other.of_short.into_iter().map(|(u, i)| (u, at[i])));
        self.aside.extend(other.aside);
        self.named.extend(other.named);
        self.read.extend(other.read);
        self.seen.extend(other.seen);
        self.listed.extend(other.listed);
        self.unplaced |= other.unplaced;
        for lack in other.lacks {
            self.lack(lack);
        }
    }

    /// The session files a reading of sessions met: each was read in full and not listed, as a
    /// folder of them is, or seen and not read (`Said::SessionFile`). Every unit listed is read.
    pub fn files_met(&self) -> usize {
        self.read.len() - self.listed.len() + self.seen.len()
    }

    /// Something the reading did not read that is no unit of it, with its cause and why, said
    /// once however often it was met.
    pub fn short(&mut self, cause: Cause, why: String) {
        self.short_as(cause, NotRead::word(cause), why);
    }

    /// The same, its row said by `how`, a word of `unread_how` of its own that what reads the
    /// rows back decides by.
    pub fn short_as(&mut self, cause: Cause, how: &'static str, why: String) {
        self.short_at(cause, how, why);
    }

    /// `short_as`, and the place in `short` where it is said.
    fn short_at(&mut self, cause: Cause, how: &'static str, why: String) -> usize {
        let said = (cause, how, why);
        self.short
            .iter()
            .position(|s| *s == said)
            .unwrap_or_else(|| {
                self.short.push(said);
                self.short.len() - 1
            })
    }

    /// Units not read, said together by `why` with its cause.
    pub fn short_of(&mut self, units: impl IntoIterator<Item = Unit>, cause: Cause, why: String) {
        let at = self.short_at(cause, NotRead::word(cause), why);
        self.of_short.extend(units.into_iter().map(|u| (u, at)));
    }

    /// Units not read, said together by `why` with its cause, each marked not read with the
    /// reading and judged by nothing else: the units of a failure the reason says as a whole.
    pub fn short_named(
        &mut self,
        units: impl IntoIterator<Item = Unit>,
        cause: Cause,
        why: String,
    ) {
        let units: Vec<Unit> = units.into_iter().collect();
        self.named.extend(units.iter().cloned());
        self.short_of(units, cause, why);
    }

    /// The units a `short` names (`short_named`).
    pub fn named_units(&self) -> &[Unit] {
        &self.named
    }

    /// A unit the reader leaves out by design: what was known of it is kept, and the reading is
    /// not short for it.
    pub fn aside(&mut self, unit: Unit) {
        self.aside.push(unit);
    }

    /// The reading could not tell every place its units may be, as when the folder Git's
    /// configuration names for hooks could not be told: it covers only what it read itself.
    pub fn unplaced(&mut self) {
        self.unplaced = true;
    }

    /// A unit there that leads into a guarded folder.
    pub fn there_not_into(&mut self, unit: Unit, folder: PathBuf, home: &Path) {
        self.seen.push(unit.clone());
        self.not_into(unit, folder, home);
    }

    /// A guarded folder met, for the reader's coverage.
    pub fn met(&mut self, folder: PathBuf) {
        if !self.guarded.contains(&folder) {
            self.guarded.push(folder);
        }
    }

    /// The units read in full.
    pub fn read_units(&self) -> &[Unit] {
        &self.read
    }

    /// The units found present and not read in full.
    pub fn seen_units(&self) -> &[Unit] {
        &self.seen
    }

    /// Every unit not read, with why: those that failed, then those not looked into. The store
    /// judges each (`baseline.rs`): losing sight of a unit read before is a change.
    pub fn not_read(&self) -> impl Iterator<Item = &Unread> {
        let failed = |u: &&Unread| u.cause != Cause::NotGiven;
        (self.unread.iter().filter(failed)).chain(self.unread.iter().filter(move |u| !failed(u)))
    }

    /// Whether a unit this reading did not read hides `unit`: what was known of it is kept.
    /// One that merely contains a unit read inside it that `proves` `unit` does not: the
    /// deepest unit that holds a path decides.
    pub fn hides(&self, unit: &Unit) -> bool {
        // Strictly inside: a unit both read and not read is not read, in whatever order.
        let within =
            |h: &Unit| (self.read.iter()).any(|r| r != h && h.hides(r) && self.proves(r, unit));
        self.hiding().any(|h| h.hides(unit) && !within(h))
    }

    /// Whether `r`, read in full, tells what became of `unit`: it is that unit, its file, or
    /// the folder that holds it, listed.
    fn proves(&self, r: &Unit, unit: &Unit) -> bool {
        let folder = || *r == Unit::whole(baseline::parent(&unit.path)) && self.listed.contains(r);
        r == unit || *r == Unit::whole(&unit.path) || folder()
    }

    /// `hides`, for the unit at `path`, with paths compared as a Mac's volumes compare names
    /// (`spelling::key`): on a volume that ignores case, a file met under another spelling of
    /// its name is the same file.
    pub fn hides_spelled(&self, path: &str) -> bool {
        let spelled = |u: &Unit| Unit::part(crate::spelling::key(&u.path), u.part.clone());
        let at = spelled(&Unit::whole(path));
        self.hiding().any(|u| spelled(u).hides(&at))
    }

    fn hiding(&self) -> impl Iterator<Item = &Unit> {
        let shorted = self.of_short.iter().map(|(u, _)| u);
        (self.unread.iter().map(|u| &u.unit))
            .chain(shorted)
            .chain(&self.aside)
    }

    /// Whether this reading covers a unit it knew something of, so that it may retract that:
    /// no unit it did not read hides it, and either the reading could tell every place its
    /// units may be, or a unit it read in full is that unit, its file or the folder that holds
    /// it, listed. What it did not find is then gone, at whatever level: a file, its folder, a checkout
    /// no longer found or one whose `.git` is gone takes along what was read inside it. What it
    /// cannot place, `None`, only when it read everything it looked at.
    pub fn covers(&self, unit: Option<&Unit>) -> bool {
        let Some(unit) = unit else {
            return self.cause().is_none();
        };
        let proven = || (self.read.iter()).any(|r| self.proves(r, unit));
        !self.hides(unit) && (!self.unplaced || proven())
    }

    /// The completeness of the reading of which entries are there, and its reason or note. A
    /// reading of places none of which is here is full, with the note that says so.
    pub fn completeness(&self) -> (&'static str, Option<String>) {
        self.completeness_here(NOT_HERE, None)
    }

    /// The same, for a reader that says in its own words that none of its places is here, with
    /// its `note` after that.
    pub fn completeness_here(
        &self,
        not_here: &str,
        note: Option<String>,
    ) -> (&'static str, Option<String>) {
        let here = (self.cause().is_none() && self.present == 0).then(|| not_here.to_string());
        let note = here
            .into_iter()
            .chain(note)
            .reduce(|a, b| format!("{a}; {b}"));
        self.completeness_noted(note)
    }

    /// The completeness of the reading and its reason, with `note` said after the units not
    /// read and before what else it did not read (`Said`); a full reading says the note alone.
    /// A reading that did not read everything is `none` when it read no unit in full, or when
    /// the units it could not read are all it met that is there; else `partial`.
    pub fn completeness_noted(&self, note: Option<String>) -> (&'static str, Option<String>) {
        let clause = |said: &Said| {
            let units: Vec<&Unread> = (self.unread.iter())
                .filter(|u| u.said.of_kind(*said))
                .collect();
            (!units.is_empty()).then(|| said.clause(&units, self))
        };
        let reasons: Vec<String> = (Said::BEFORE.iter().filter_map(clause))
            .chain(note)
            .chain(self.short.iter().map(|(.., why)| why.clone()))
            .chain(Said::AFTER.iter().filter_map(clause))
            .collect();
        let reason = (!reasons.is_empty()).then(|| reasons.join("; "));
        let completeness = match self.cause() {
            None => "full",
            Some(_) if self.read.is_empty() || self.present == 0 && !self.unread.is_empty() => {
                "none"
            }
            Some(_) => "partial",
        };
        (completeness, reason)
    }

    /// Why a reading that is not full is not: the worst cause of what it did not read, `None`
    /// when it read everything. What it did not look into because macOS asks permission for it
    /// was not given; the rest failed or, as hooks kept elsewhere, has no reader.
    pub fn cause(&self) -> Option<Cause> {
        Cause::worst(self.causes())
    }

    /// Whether anything the reading did not read has a cause other than `cause`, whichever
    /// cause is the worst: a folder not given beside one with no reader is still not given.
    pub fn short_of_other_than(&self, cause: Cause) -> bool {
        self.causes().any(|c| c != cause)
    }

    fn causes(&self) -> impl Iterator<Item = Cause> + '_ {
        let units = self.unread.iter().map(|u| u.cause);
        units.chain(self.short.iter().map(|(cause, ..)| *cause))
    }

    /// Why the reading is not full, what this build has no reader for in it, and what it did not
    /// read (`not_read_rows`).
    pub fn gap(&self) -> Gap {
        Gap {
            cause: self.cause(),
            lacks: self.lacks.clone(),
            not_read: self.not_read_rows(),
        }
    }

    /// What the reading did not read, as the store keeps it: each unit not read, with how its
    /// reason says it and its error number, and for one that failed why, cut as what a source
    /// said; each unit a `short` says together; and one row with no unit for each `short` that
    /// names none. Why a unit was not given is the core's words and names, such as the guarded
    /// folder it leads into or the cap it is over, and is not kept as a source's.
    pub fn not_read_rows(&self) -> Vec<NotRead> {
        let said = |u: &Unread| {
            (u.cause == Cause::Failed).then(|| crate::secrets::Text::source(&u.why).store())
        };
        let units = self.unread.iter().map(|u| NotRead {
            unit: Some(u.unit.clone()),
            cause: u.cause,
            how: u.said.word(),
            errno: u.errno,
            said: said(u),
        });
        let row = |unit, i: usize| NotRead::said(unit, self.short[i].0, self.short[i].1);
        let shorted = (self.of_short.iter()).map(|(u, i)| row(Some(u.clone()), *i));
        let alone = (0..self.short.len())
            .filter(|i| !self.of_short.iter().any(|(_, at)| at == i))
            .map(|i| row(None, i));
        units.chain(shorted).chain(alone).collect()
    }
}

/// Whether a reading observed at `at` speaks for now: taken by the latest check (`latest_run`,
/// its start), within `store::FRESH_FOR` of `now`, and not dated ahead of this Mac's clock
/// (`store::age`). A time from the future or an observation older than `store::FRESH_FOR` proves
/// nothing, even when it belongs to the latest check.
pub fn fresh(at: i64, latest_run: Option<i64>, now: i64) -> bool {
    crate::store::age(at, now).is_some_and(|age| age <= crate::store::FRESH_FOR)
        && latest_run.is_some_and(|run| at >= run)
}

/// Why what an earlier run read is closed as retired: this build has no row that reads it.
pub const NO_ROW: &str = "this version has no row for it in its table of autorun points";

/// The coverage kinds the watched places reader writes in this build: one per kind of place
/// and per row read by parts, and the readings beside them.
pub fn kinds_written() -> BTreeSet<String> {
    let mut kinds: BTreeSet<String> = POINTS
        .iter()
        .filter(|p| p.watched_place() || p.read_here())
        .map(Point::kind)
        .collect();
    for kind in [
        watched::CONTENT,
        crate::targets::KIND,
        autorun::PRESENT_KIND,
        autorun::OTHERS_KIND,
        autorun::HOME_OTHERS_KIND,
        crate::guarded::KIND,
    ] {
        kinds.insert(kind.to_string());
    }
    kinds
}

/// Closes what an earlier run read and this build has no row for: a kind no row reads any
/// more, by `lifecycle::retire`, and a thing of a kind still read that no row of the kind
/// names, such as a file a row no longer lists. Each is retracted with a journal entry
/// `retired` that says why, never told as removed, and the content read of it goes with it.
/// `r` gives the run; its scope and kind are ignored; `checkouts` are those the store ever knew
/// (`baseline::past_checkouts`). Returns how many things were closed.
pub fn retire_unread(
    tx: &Transaction,
    r: &Reading,
    checkouts: &BTreeSet<String>,
) -> rusqlite::Result<usize> {
    let written = kinds_written();
    let reader = watched::READER;
    // Kind by kind through the index of readings by reader and kind, never through every
    // reading: the cost follows how many kinds there are, not how long the store was kept.
    let kinds: Vec<String> = tx
        .prepare(
            "WITH RECURSIVE k (kind) AS (
                 SELECT MIN(kind) FROM coverage WHERE reader = ?1
                 UNION ALL
                 SELECT (SELECT MIN(kind) FROM coverage WHERE reader = ?1 AND kind > k.kind)
                 FROM k WHERE k.kind IS NOT NULL
             )
             SELECT kind FROM k WHERE kind IS NOT NULL
             UNION SELECT DISTINCT kind FROM assertion WHERE layer = 'live' AND reader = ?1",
        )?
        .query_map([reader], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let rows: Vec<(String, String, String)> = tx
        .prepare(
            "SELECT scope, kind, subject FROM assertion
             WHERE layer = 'live' AND reader = ?1 AND predicate = 'watched_as'",
        )?
        .query_map([reader], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    // An id is never cut into parts: the machine is the run's own, `r.scope`, and a thing is
    // named by what follows the prefix of its ids, as `kept` in `main.rs` takes it. A thing of
    // another machine is left as it is.
    let prefix = format!("file:{}/", r.scope);
    let checkout_prefix = format!("checkout:{}/", r.scope);
    let checkout = |rel: &str| checkouts.contains(&format!("{}/{rel}", r.scope));
    let mut watched: BTreeSet<&str> = BTreeSet::new();
    let mut unclaimed = Vec::new();
    for (scope, kind, subject) in &rows {
        crate::progress::mark(crate::progress::Place::Held);
        // A kind no row reads has no candidates, so what is of it is never claimed.
        let claimed = subject.strip_prefix(&prefix).is_none_or(|name| {
            // A resolved hook can be anywhere. Its checkout scope, not a static
            // filename pattern, is what claims it for the next comparison.
            kind == watched::HOOK_KIND && scope.strip_prefix(&checkout_prefix).is_some_and(checkout)
                // A program a startup item runs can be anywhere: its kind claims it, and it
                // goes when no item names it.
                || kind == crate::targets::KIND
                || !baseline::candidates(kind, name, checkout).is_empty()
        });
        if claimed {
            watched.insert(subject);
        } else {
            unclaimed.push((scope, kind, subject));
        }
    }
    let mut closed = 0;
    let why = format!("{}{NO_ROW}", crate::lifecycle::NO_LONGER_READ);
    for (scope, kind, subject) in &unclaimed {
        crate::progress::mark(crate::progress::Place::Held);
        let of = Reading {
            reader,
            scope,
            kind,
            ..*r
        };
        closed += retire_facts(tx, &of, subject, None, &why)?;
    }
    // The content read of a thing goes with the last kind that watched it.
    let gone: BTreeSet<&str> = unclaimed
        .iter()
        .map(|(_, _, subject)| subject.as_str())
        .filter(|subject| !watched.contains(subject))
        .collect();
    for subject in gone {
        crate::progress::mark(crate::progress::Place::Held);
        let of = Reading {
            reader,
            scope: subject,
            kind: watched::CONTENT,
            ..*r
        };
        closed += retire_facts(tx, &of, subject, None, &why)?;
    }
    for kind in kinds.iter().filter(|k| !written.contains(*k)) {
        crate::progress::mark(crate::progress::Place::Held);
        let of_kind = Reading { kind, ..*r };
        closed += crate::lifecycle::retire(tx, &of_kind, NO_ROW)?.0;
    }
    Ok(closed)
}

/// Retracts the live facts of one thing in the reading `r`, those with `object` alone when one
/// is given, each with a journal entry `retired` that says `why`: nothing looked at it, so it
/// is never told as removed. Returns how many were closed.
pub fn retire_facts(
    tx: &Transaction,
    r: &Reading,
    subject: &str,
    object: Option<&str>,
    why: &str,
) -> rusqlite::Result<usize> {
    let (reader, scope, kind) = (r.reader, r.scope, r.kind);
    let facts: Vec<(i64, String, String)> = tx
        .prepare(
            "SELECT id, predicate, object FROM assertion
             WHERE layer = 'live' AND reader = ?1 AND scope = ?2 AND kind = ?3 AND subject = ?4
               AND (?5 IS NULL OR object = ?5)",
        )?
        .query_map(params![reader, scope, kind, subject, object], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let count = facts.len();
    for (id, predicate, object) in facts {
        tx.execute(
            "UPDATE assertion SET layer = 'retracted', retracted_at = ?1, retracted_by = ?2
             WHERE id = ?3",
            params![r.at, r.run_id, id],
        )?;
        crate::store::journal_event(
            tx,
            r,
            &crate::store::Event {
                kind: "retired",
                subject: subject.to_string(),
                predicate,
                old: Some(object),
                new: None,
            },
            Some(why),
        )?;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autorun::Scope;
    use crate::watched::Roots;
    use std::os::unix::fs::PermissionsExt;

    /// An invented Mac: a home folder and a system root, empty.
    struct Mac {
        dir: PathBuf,
    }

    impl Mac {
        fn new(name: &str) -> Mac {
            let dir =
                std::env::temp_dir().join(format!("immunity-look-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("home")).unwrap();
            std::fs::create_dir_all(dir.join("sys")).unwrap();
            Mac { dir }
        }

        fn home(&self) -> PathBuf {
            self.dir.join("home")
        }

        fn put(&self, rel: &str, text: &str) -> PathBuf {
            let path = self.home().join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, text).unwrap();
            path
        }

        /// Shut, as a folder or file this user may not read.
        fn shut(&self, rel: &str) {
            let mode = std::fs::Permissions::from_mode(0o000);
            std::fs::set_permissions(self.home().join(rel), mode).unwrap();
        }

        /// A reading of a kind of watched place: a row of the watched places reader.
        fn place(&self, kind: &str) -> Look {
            let (home, system) = (self.home(), self.dir.join("sys"));
            watched::look_machine(
                &Roots {
                    home: &home,
                    system: &system,
                },
                kind,
            )
        }

        /// A reading of a known way, of the checkout `dev/a` or of the home folder.
        fn way(&self, path: &str, scope: Scope) -> autorun::Looked {
            let p = row(path, scope);
            let home = self.home();
            let (base, rel) = match scope {
                Scope::Home => (home.clone(), ""),
                _ => (home.join("dev/a"), "dev/a"),
            };
            autorun::look_all(p, [(base.as_path(), rel)].into_iter(), &home)
        }
    }

    impl Drop for Mac {
        fn drop(&mut self) {
            // Opened again, so that what a test shut can be removed.
            for entry in walk(&self.dir) {
                let _ = std::fs::set_permissions(entry, std::fs::Permissions::from_mode(0o755));
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn walk(dir: &Path) -> Vec<PathBuf> {
        let mut out = vec![dir.to_path_buf()];
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755));
        if let Ok(entries) = std::fs::read_dir(dir) {
            for e in entries.flatten() {
                let path = e.path();
                if path.is_dir() && !path.is_symlink() {
                    out.extend(walk(&path));
                } else {
                    out.push(path);
                }
            }
        }
        out
    }

    /// The row of the table at `path` in `scope`.
    fn row(path: &str, scope: Scope) -> &'static Point {
        POINTS
            .iter()
            .find(|p| p.scope == scope && p.paths.contains(&path))
            .unwrap()
    }

    #[test]
    fn only_the_error_that_says_a_path_is_not_there_proves_it_absent() {
        // A file that is there and shut, or a folder of the home folder the owner did not open,
        // is not a file that is not there: neither may be recorded as read and empty.
        let said = |errno| Error::from_raw_os_error(errno);
        // ENOENT 2, ENOTDIR 20, EACCES 13, EPERM 1, EIO 5, ELOOP 62 (sys/errno.h).
        assert!(Absent::of(&said(2)).is_some());
        assert!(Absent::of(&said(20)).is_none());
        assert!(Absent::on_the_way(&said(20)).is_some());
        for errno in [13, 1, 5, 62] {
            assert!(Absent::of(&said(errno)).is_none(), "{errno}");
            assert!(Absent::on_the_way(&said(errno)).is_none(), "{errno}");
        }
    }

    #[test]
    fn what_could_not_be_read_is_never_absent_and_what_was_known_of_it_is_never_retracted() {
        let mac = Mac::new("unread");
        // A place: the user's launch agents, a folder that cannot be listed.
        mac.put("Library/LaunchAgents/org.example.sync.plist", "<plist/>\n");
        mac.shut("Library/LaunchAgents");
        // A way: a project's MCP servers, in a file that cannot be opened.
        mac.put(
            "dev/a/.mcp.json",
            r#"{"mcpServers": {"x": {"command": "npx"}}}"#,
        );
        mac.shut("dev/a/.mcp.json");
        let place = mac.place(watched::AUTOSTART_KIND);
        let way = mac.way(".mcp.json", Scope::Checkout).look;

        let agents = Unit::whole("Library/LaunchAgents");
        let agent = Unit::whole("Library/LaunchAgents/org.example.sync.plist");
        assert!(!place.read_units().contains(&agents));
        assert!(!place.covers(Some(&agent)));
        // The system's folder is not there: read in full, and what was known in it may go.
        assert!(
            place
                .read_units()
                .contains(&Unit::whole("/Library/LaunchAgents"))
        );
        assert!(place.covers(Some(&Unit::whole(
            "/Library/LaunchAgents/org.example.gone.plist"
        ))));

        let file = Unit::whole("dev/a/.mcp.json");
        assert!(!way.read_units().contains(&file));
        assert!(!way.covers(Some(&Unit::part(&file.path, "/mcpServers/x"))));
        // What cannot be placed is kept while anything was not read. What no unit left unread
        // hides was looked for and not found: a checkout no longer found takes its ways along.
        assert!(!place.covers(None) && !way.covers(None));
        let elsewhere = Unit::whole("dev/b/.mcp.json");
        assert!(place.covers(Some(&elsewhere)) && way.covers(Some(&elsewhere)));
        // A reading whose only gap is a folder macOS guards has not read everything either.
        let mut guarded = Look::default();
        guarded.not_into(
            Unit::whole("Library/Mail/x"),
            PathBuf::from("/Users/example/Library/Mail"),
            Path::new("/Users/example"),
        );
        assert!(!guarded.covers(None));
        // Nor has one that did not look into every checkout the store holds.
        let mut short = Look::default();
        short.short(
            Cause::NotGiven,
            "known checkouts were not looked into".into(),
        );
        assert!(!short.covers(None));
    }

    #[test]
    fn a_reading_that_cannot_tell_every_place_of_its_units_covers_only_what_it_read_itself() {
        // The hooks of a checkout whose configured folder cannot be told: a hook known in
        // `.git/hooks` or in a folder listed, and no other, may be recorded as gone. A folder
        // met as an entry and not listed tells nothing of what is inside it.
        let mut look = Look::default();
        assert!(look.covers(None));
        look.listed(Unit::whole("dev/a/.git/hooks"));
        look.read(Unit::whole("tools/pre-push"));
        look.read(Unit::whole("tools/pre-commit"));
        look.read_part(&Unit::whole("conf.json"), "/a");
        look.not_looked_at(Unit::whole("shut"), None, "denied".to_string());
        let covers = |look: &Look, path: &str| look.covers(Some(&Unit::whole(path)));
        assert!(covers(&look, "old/pre-commit") && !covers(&look, "shut/pre-commit"));
        look.unplaced();
        assert!(covers(&look, "dev/a/.git/hooks/pre-commit"));
        assert!(covers(&look, "tools/pre-push"));
        assert!(look.covers(Some(&Unit::part("tools/pre-push", "/k"))));
        assert!(look.covers(Some(&Unit::part("conf.json", "/a"))));
        assert!(!look.covers(Some(&Unit::part("conf.json", "/b"))));
        assert!(!covers(&look, "old/pre-commit") && !covers(&look, "shut/pre-commit"));
        assert!(!covers(&look, "tools/pre-commit/pre-receive"));
        // A folder found absent holds nothing.
        let gone = Error::from_raw_os_error(2);
        look.absent(Unit::whole("githooks"), Absent::of(&gone).unwrap());
        assert!(covers(&look, "githooks/pre-commit"));
        assert!(!look.covers(None));
    }

    #[test]
    fn a_unit_not_read_does_not_hide_what_was_read_inside_it_and_tells_what_became_of_a_unit() {
        // A checkout not looked into holds one that was: what the inner one read is decided.
        let mut look = Look::default();
        look.short_of(
            [Unit::whole("dev/a")],
            Cause::NotGiven,
            "not looked into".to_string(),
        );
        look.read(Unit::whole("dev/a/b/.mcp.json"));
        look.read(Unit::whole("dev/a/b/tools"));
        look.listed(Unit::whole("dev/a/b/hooks"));
        let covers = |path: &str| look.covers(Some(&Unit::whole(path)));
        assert!(look.covers(Some(&Unit::part("dev/a/b/.mcp.json", "/mcpServers/x"))));
        assert!(covers("dev/a/b/hooks/pre-commit"));
        assert!(!covers("dev/a/b/tools/run") && !covers("dev/a/c/.mcp.json"));
        assert!(!covers("dev/a/b/hooks/deeper/pre-commit"));
        // A unit not read inside a folder listed is hidden by itself.
        look.unread(
            Unit::whole("dev/a/b/hooks/shut"),
            None,
            "denied".to_string(),
        );
        assert!(!look.covers(Some(&Unit::whole("dev/a/b/hooks/shut"))));
    }

    #[test]
    fn a_unit_both_found_absent_and_not_read_is_not_read_in_whichever_order_the_two_came() {
        fn absent(look: &mut Look) {
            let gone = Absent::of(&Error::from_raw_os_error(2)).unwrap();
            look.absent(Unit::whole("dev/a/.git/hooks"), gone);
        }
        fn shut(look: &mut Look) {
            look.not_looked_at(Unit::whole("dev/a/.git/hooks"), None, "denied".to_string());
        }
        let orders: [[fn(&mut Look); 2]; 2] = [[absent, shut], [shut, absent]];
        for [first, then] in orders {
            let mut look = Look::default();
            first(&mut look);
            then(&mut look);
            assert!(!look.covers(Some(&Unit::whole("dev/a/.git/hooks/pre-commit"))));
            look.unplaced();
            assert!(!look.covers(Some(&Unit::whole("dev/a/.git/hooks/pre-commit"))));
        }
    }

    #[test]
    fn an_entry_that_could_not_be_read_keeps_what_was_known_of_it_inside_a_folder_read_in_full() {
        // The editor's extensions are listed; one entry leads nowhere and cannot be looked at.
        // Its neighbour that is gone is gone; it is not.
        let mac = Mac::new("entry");
        mac.put(".vscode/extensions/example.kept-1.0.0/package.json", "{}");
        std::os::unix::fs::symlink(
            mac.home().join("nowhere"),
            mac.home().join(".vscode/extensions/example.lost-1.0.0"),
        )
        .unwrap();
        let way = mac.way(".vscode/extensions", Scope::Home).look;
        let folder = Unit::whole(".vscode/extensions");
        assert!(way.read_units().contains(&folder));
        assert!(!way.covers(Some(&Unit::whole(".vscode/extensions/example.lost"))));
        assert!(way.covers(Some(&Unit::whole(".vscode/extensions/example.gone"))));
        assert!(way.covers(None) == way.not_read().next().is_none());
    }

    #[test]
    fn every_unit_there_and_not_read_is_handed_to_the_store_with_its_reason() {
        // Losing sight of a unit read before is a change only if the store hears of it: each
        // one not read comes with why, whether it failed or leads where macOS asks first.
        let mac = Mac::new("lost");
        mac.put("Library/LaunchAgents/org.example.sync.plist", "<plist/>\n");
        mac.shut("Library/LaunchAgents");
        mac.put(".cursor/mcp.json", "{}");
        let link = mac.home().join(".cursor/hooks.json");
        mac.put("Documents/hooks.json", "{}");
        std::os::unix::fs::symlink(mac.home().join("Documents/hooks.json"), &link).unwrap();
        mac.put("dev/a/.mcp.json", "{}");
        mac.shut("dev/a/.mcp.json");
        let place = mac.place(watched::AUTOSTART_KIND);
        let guarded = mac.way(".cursor/hooks.json", Scope::Home).look;
        let failed = mac.way(".mcp.json", Scope::Checkout).look;
        let said = |look: &Look| -> Vec<(String, bool)> {
            look.not_read()
                .map(|u| (u.unit.to_string(), !u.why.is_empty()))
                .collect()
        };
        assert_eq!(said(&place), [("Library/LaunchAgents".to_string(), true)]);
        assert_eq!(said(&guarded), [(".cursor/hooks.json".to_string(), true)]);
        assert_eq!(said(&failed), [("dev/a/.mcp.json".to_string(), true)]);
        assert_eq!(place.cause(), Some(Cause::Failed));
        assert_eq!(guarded.cause(), Some(Cause::NotGiven));
        for look in [&place, &guarded, &failed] {
            assert_ne!(look.completeness().0, "full");
        }
    }

    #[test]
    fn each_kind_of_unit_not_read_says_how_by_one_word_of_the_vocabulary() {
        let words: Vec<&str> = (Said::BEFORE.iter().chain(&Said::AFTER))
            .map(|s| s.word())
            .collect();
        let said = [
            "unreadable", // Failed
            "unreadable", // SessionFile
            "unlisted",   // SessionFolder
            "unparsed",   // Lines
            "unreadable", // WorkingFolder
            "kept",       // Checkout
            "same_name",  // SameName
            "past_limit", // OverCap
            "guarded",    // Into
            "guarded",    // SourceInto
            "unreadable", // Lockfile
            "untold",     // Untold
            "unlisted",   // Unlisted
            "guarded",    // FilesInto
        ];
        assert_eq!(words, said);
    }

    #[test]
    fn a_unit_a_place_or_a_row_could_not_read_carries_the_systems_number_and_only_then() {
        // A folder and a file shut to this account carry EACCES; a link into a folder macOS
        // asks permission for was not refused by the system and carries none.
        let mac = Mac::new("errno");
        mac.put("Library/LaunchAgents/org.example.sync.plist", "<plist/>\n");
        mac.shut("Library/LaunchAgents");
        mac.put("dev/a/.mcp.json", "{}");
        mac.shut("dev/a/.mcp.json");
        mac.put("Documents/hooks.json", "{}");
        let link = mac.home().join(".cursor/hooks.json");
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(mac.home().join("Documents/hooks.json"), &link).unwrap();
        let errno = |look: &Look| -> Vec<(String, Option<i32>)> {
            look.not_read()
                .map(|u| (u.unit.to_string(), u.errno))
                .collect()
        };
        let place = mac.place(watched::AUTOSTART_KIND);
        let shut = mac.way(".mcp.json", Scope::Checkout).look;
        let guarded = mac.way(".cursor/hooks.json", Scope::Home).look;
        let denied = Some(libc::EACCES);
        assert_eq!(errno(&place), [("Library/LaunchAgents".into(), denied)]);
        assert_eq!(errno(&shut), [("dev/a/.mcp.json".into(), denied)]);
        assert_eq!(errno(&guarded), [(".cursor/hooks.json".into(), None)]);
    }

    #[test]
    fn a_place_not_on_this_mac_is_not_applicable_and_one_there_and_unreadable_failed() {
        let mac = Mac::new("here");
        // Nothing of either kind here: full, with the note that says so, and each place read.
        let place = mac.place(watched::PROFILE_KIND);
        assert_eq!(place.completeness(), ("full", Some(NOT_HERE.to_string())));
        assert!(place.read_units().contains(&Unit::whole(".zshrc")));
        let mcp = row(".mcp.json", Scope::Checkout);
        let way = mac.way(".mcp.json", Scope::Checkout);
        assert_eq!(way.coverage(mcp).0, "full");
        assert!(
            way.look
                .read_units()
                .contains(&Unit::whole("dev/a/.mcp.json"))
        );
        // There and shut: a failed reading, with its reason.
        mac.put(".ssh/config", "Host *\n");
        mac.shut(".ssh");
        mac.put("dev/a/.mcp.json", "{}");
        mac.shut("dev/a/.mcp.json");
        let place = mac.place(watched::SSH_KIND);
        let way = mac.way(".mcp.json", Scope::Checkout);
        for (completeness, reason, cause) in [
            (
                place.completeness().0,
                place.completeness().1,
                place.cause(),
            ),
            (way.coverage(mcp).0, way.coverage(mcp).1, way.look.cause()),
        ] {
            assert_eq!(completeness, "none");
            assert!(reason.is_some_and(|r| r.starts_with("could not be read: ")));
            assert_eq!(cause, Some(Cause::Failed));
        }
    }

    #[test]
    fn the_reasons_a_reading_writes_keep_their_spelling() {
        // Other code parses the reasons the store keeps (`covered.rs`, `known.rs`,
        // `vulnerabilities.rs`): a reason spelt otherwise is a store of another shape.
        let home = Path::new("/Users/example");
        let mut look = Look::default();
        look.not_into(Unit::whole("Documents/b"), home.join("Documents"), home);
        look.not_looked_at(Unit::whole("a"), None, "denied".to_string());
        look.there_not_into(Unit::whole("d"), PathBuf::from("/Volumes/Backup"), home);
        look.unread(Unit::part("c.json", "/x"), None, "not JSON".to_string());
        look.read(Unit::whole("e"));
        look.present = 1;
        let failed = "could not be read: a (denied); c.json#/x (not JSON)";
        let unreached = "not looked into: Documents/b: it leads into ~/Documents, which macOS \
                         asks permission for; d: it leads into /Volumes/Backup, which macOS asks \
                         permission for";
        let both = format!("{failed}; {unreached}");
        assert_eq!(look.completeness(), ("partial", Some(both.clone())));
        // The run's rows and the journal take them in the same order.
        let order: Vec<String> = look.not_read().map(|u| u.unit.to_string()).collect();
        assert_eq!(order, ["a", "c.json#/x", "Documents/b", "d"]);
        // Beside them, what a row read whole and the checkouts it did not look into.
        let mcp = row(".mcp.json", Scope::Checkout);
        let missed = "known checkouts were not looked into";
        let whole = "read whole, not by key: dev/a/.mcp.json (two equal keys)";
        let mut looked = autorun::Looked {
            look: Look::default(),
            whole: vec![("dev/a/.mcp.json".to_string(), "two equal keys".to_string())],
        };
        assert_eq!(looked.coverage(mcp), ("full", Some(whole.to_string())));
        looked.look.short(Cause::NotGiven, missed.to_string());
        assert_eq!(
            looked.coverage(mcp),
            ("none", Some(format!("{whole}; {missed}")))
        );
        looked.look = look;
        looked.look.short(Cause::NotGiven, missed.to_string());
        let said = format!("{both}; {whole}; {missed}");
        assert_eq!(looked.coverage(mcp), ("partial", Some(said)));
    }

    #[test]
    fn every_kind_of_unit_not_read_is_said_in_its_words_in_its_place_with_its_cause() {
        // The words of sessions and of installed things a format-9 row holds, kept as they were
        // when each reader built its own; the store parses the folders' clauses back.
        let home = Path::new("/Users/example");
        let docs = || home.join("Documents");
        let mut look = Look {
            present: 1,
            ..Look::default()
        };
        look.listed(Unit::whole("sessions"));
        look.read(Unit::whole("sessions/a.jsonl"));
        look.not_into_as(Unit::whole("s"), docs(), home, Said::FilesInto);
        look.short(
            Cause::NoReader,
            "sessions of Gemini CLI are not read".into(),
        );
        look.lack(Lack::new("sessions of a coding agent", Some("Gemini CLI")));
        for (unit, said) in [
            ("sessions/b.jsonl", Said::SessionFile),
            ("sessions/x", Said::SessionFolder),
            ("sessions/a.jsonl", Said::Lines(2)),
            ("sessions/b.jsonl", Said::Lines(1)),
            ("/w", Said::WorkingFolder),
            ("/c", Said::Checkout),
            ("/d", Said::Checkout),
            ("Applications/B.app", Said::SameName),
            ("Library/Application Support/T", Said::OverCap),
        ] {
            look.unread_as(Unit::whole(unit), said, None, "cap".into());
        }
        look.there(Unit::whole("sessions/b.jsonl"));
        look.not_looked_at(Unit::whole("/codex"), None, "denied".into());
        look.not_into(Unit::whole("Applications"), docs(), home);
        let into = "it leads into ~/Documents, which macOS asks permission for";
        let said = [
            "could not be read: /codex (denied)",
            "1 of 2 session files could not be read",
            "1 session folder could not be listed",
            "3 lines with a working folder could not be parsed",
            "1 working folder could not be looked at",
            "2 checkouts could not be checked and are kept",
            "not recorded, since another one has the same name: Applications/B.app",
            "not recorded, over a cap: Library/Application Support/T (cap)",
            &format!("not looked into: Applications: {into}"),
            "the note",
            "sessions of Gemini CLI are not read",
            &format!("session files not looked into: {into}"),
        ];
        let reason = look.completeness_noted(Some("the note".into()));
        assert_eq!(reason, ("partial", Some(said.join("; "))));
        assert_eq!(look.gap().cause, Some(Cause::Failed));
        assert_eq!(look.gap().lacks.len(), 1);
        // Not given is told from failed by the units alone: a folder macOS asks permission for,
        // a name taken first and a cap are not given; the rest failed.
        let causes: Vec<(String, Cause)> = (look.not_read())
            .map(|u| (u.unit.to_string(), u.cause))
            .collect();
        let given = |c: &(String, Cause)| c.1 == Cause::NotGiven;
        assert_eq!(causes.iter().filter(|c| given(c)).count(), 4);
        assert!(causes.contains(&("/c".into(), Cause::Failed)));
        // A source whose reading read nothing names the folders alone, as the rows of folders
        // macOS asks permission for do, and with nothing else not read is not given.
        let mut source = Look::default();
        for unit in ["a", "b"] {
            source.not_into_as(Unit::whole(unit), docs(), home, Said::SourceInto);
        }
        let not_given = format!("not looked into: {into}, {into}");
        assert_eq!(source.completeness(), ("none", Some(not_given)));
        let gap = source.gap();
        assert_eq!((gap.cause, gap.lacks), (Some(Cause::NotGiven), Vec::new()));
    }

    #[test]
    fn every_unit_a_short_says_together_has_its_row_with_that_short_s_cause_and_a_short_that_names_none_has_one_with_no_unit()
     {
        // Also once another reading of the same kind is taken in, which says its shorts again.
        let mut look = Look::default();
        let units = [Unit::whole("dev/a/uv.lock"), Unit::whole("dev/b/uv.lock")];
        look.short_of(units, Cause::NoReader, "no reader for uv.lock".into());
        look.short(Cause::NotGiven, "only the folder given".into());
        look.aside(Unit::whole("dev/c/node_modules"));
        let mut other = Look::default();
        let deeper = "deeper than 8 folders".to_string();
        other.short_of(
            [Unit::whole("dev/d/e/package-lock.json")],
            Cause::NotGiven,
            deeper,
        );
        other.short(Cause::Failed, "a checkout could not be looked at".into());
        look.add(other);
        let rows: Vec<(Option<String>, Cause, &str)> = (look.not_read_rows().into_iter())
            .map(|n| (n.unit.map(|u| u.path), n.cause, n.how))
            .collect();
        let unit = |p: &str, cause, how| (Some(p.to_string()), cause, how);
        assert_eq!(
            rows,
            [
                unit("dev/a/uv.lock", Cause::NoReader, "no_reader"),
                unit("dev/b/uv.lock", Cause::NoReader, "no_reader"),
                unit("dev/d/e/package-lock.json", Cause::NotGiven, "source"),
                (None, Cause::NotGiven, "source"),
                (None, Cause::Failed, "source"),
            ]
        );
    }

    #[test]
    fn every_word_a_row_of_what_a_reading_did_not_read_holds_is_in_the_store_s_vocabulary() {
        // A word missing from `unread_how` would fail the reading that writes it.
        let dir = crate::common::Scratch::new("look-words");
        let conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
        let causes = [Cause::Failed, Cause::NoReader, Cause::NotGiven];
        let words = (Said::BEFORE.iter().chain(&Said::AFTER).map(|s| s.word()))
            .chain(causes.map(|c| NotRead::short(None, c).how));
        for word in words {
            let seeded: bool = conn
                .query_row(
                    "SELECT COUNT(*) = 1 FROM unread_how WHERE name = ?1",
                    [word],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(seeded, "{word}");
        }
    }

    #[test]
    fn units_said_together_or_left_out_by_design_keep_what_was_known_and_only_the_said_ones_make_a_reading_short()
     {
        let inside = Unit::whole("dev/a/vendor/cache/package-lock.json");
        let mut aside = Look::default();
        aside.aside(Unit::whole("dev/a/vendor/cache"));
        assert!(aside.hides(&inside) && aside.hides_spelled("dev/a/Vendor/Cache/x"));
        assert_eq!(
            (aside.cause(), aside.completeness_noted(None).1),
            (None, None)
        );
        let mut said = Look::default();
        let why = "1 lockfile found and not opened in dev/a".to_string();
        said.short_of([inside.clone()], Cause::NoReader, why.clone());
        assert!(said.hides(&inside) && !said.hides(&Unit::whole("dev/a/package-lock.json")));
        assert_eq!(
            (said.cause(), said.completeness_noted(None).1),
            (Some(Cause::NoReader), Some(why))
        );
    }

    #[test]
    fn a_home_folder_on_a_volume_has_its_rows_said_not_looked_into_and_never_read_in_full() {
        // Every folder under `/Volumes` is one macOS asks permission for. A row of a home folder
        // there that said "there is no such file" would be calm with nothing looked at.
        let home = Path::new("/Volumes/Example/Users/example");
        let p = row(".cursor/hooks.json", Scope::Home);
        let looked = autorun::look_all(p, [(home, "")].into_iter(), home);
        assert_eq!(looked.coverage(p).0, "none");
        assert_eq!(looked.look.cause(), Some(Cause::NotGiven));
        let file = Unit::whole(".cursor/hooks.json");
        assert!(looked.look.not_read().any(|u| u.unit == file));
        assert_eq!(looked.look.guarded, [PathBuf::from("/Volumes/Example")]);
    }

    #[test]
    fn a_reading_of_hooks_that_read_nothing_says_it_read_nothing() {
        // `.git/hooks` is a file and the folder Git's configuration names for hooks is one macOS
        // asks permission for: nothing of the checkout's hooks was read, and `partial` would be
        // counted as a reading that holds facts.
        let mac = Mac::new("hooks-none");
        mac.put("dev/a/.git/hooks", "a file, not a folder\n");
        let home = mac.home();
        let homes = watched::homes(&home);
        let checkout = crate::checkouts::Checkout {
            rel: "dev/a".to_string(),
            path: home.join("dev/a"),
        };
        let hooks = home.join("Documents/hooks");
        let folder = crate::git_hooks::Folder::Configured {
            worktree: hooks.clone(),
            receive: hooks,
        };
        let watched::Hooks::Looked(look) =
            watched::look_checkout(&checkout, &home, [&homes[0], &homes[1]], folder, &[])
        else {
            panic!("the checkout's .git is a folder");
        };
        assert!(look.read_units().is_empty());
        assert_eq!(look.completeness().0, "none");
        assert_eq!(look.cause(), Some(Cause::Failed));
    }

    #[test]
    fn a_reading_dated_ahead_of_the_clock_or_older_than_fresh_for_never_speaks_for_now() {
        let (run, now) = (Some(1_000_000), 1_000_100);
        let allowed = crate::store::AHEAD_ALLOWED;
        let fresh_for = crate::store::FRESH_FOR;
        assert!(fresh(1_000_000, run, now));
        assert!(fresh(now + allowed, run, now));
        assert!(!fresh(now + allowed + 1, run, now));
        assert!(!fresh(now + 365 * 86_400, run, now));
        // Taken before the latest check, or with no check at all.
        assert!(!fresh(999_999, run, now));
        assert!(!fresh(now, None, now));
        // Even when it belongs to the latest check, an observation older than `FRESH_FOR` is stale.
        let old_run = Some(now - fresh_for - 10);
        assert!(fresh(now - fresh_for, old_run, now));
        assert!(!fresh(now - fresh_for - 1, old_run, now));
    }

    /// A store with the facts of an earlier build, of the machine `machine:mac` and the
    /// checkout `dev/a`.
    fn earlier(dir: &Path) -> rusqlite::Connection {
        let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
        let tx = conn.transaction().unwrap();
        crate::store::put_entity(&tx, "machine:mac").unwrap();
        crate::store::put_entity(&tx, "checkout:machine:mac/dev/a").unwrap();
        tx.execute(
            "INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind,
                                    source_ref, basis, observed_at, run_id)
             VALUES ('live', 'checkout:machine:mac/dev/a', 'located_on', 'machine:mac', ?1,
                     'machine:mac', ?2, 'x:1', 'observed', 1, 'run-1')",
            params![crate::checkouts::READER, crate::checkouts::KIND],
        )
        .unwrap();
        tx.commit().unwrap();
        conn
    }

    /// A live fact of the watched places reader.
    fn fact(
        tx: &Transaction,
        scope: &str,
        kind: &str,
        subject: &str,
        predicate: &str,
        object: &str,
    ) {
        crate::store::put_entity(tx, subject).unwrap();
        tx.execute(
            "INSERT OR IGNORE INTO coverage_kind (name) VALUES (?1)",
            [kind],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind,
                                    source_ref, basis, observed_at, run_id)
             VALUES ('live', ?1, ?2, ?3, ?4, ?5, ?6, 'x:1', 'observed', 1, 'run-1')",
            params![subject, predicate, object, watched::READER, scope, kind],
        )
        .unwrap();
    }

    #[test]
    fn what_no_row_reads_any_more_is_retired_and_never_counted_or_told_as_removed() {
        let dir = std::env::temp_dir().join(format!("immunity-look-retire-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut conn = earlier(&dir);
        let tx = conn.transaction().unwrap();
        let mac = "machine:mac";
        let mcp = row(".mcp.json", Scope::Checkout).kind();
        let gone_kind = "old.json of each checkout, the part that runs by itself";
        let kept = [
            // A place a row still names, and a server a row still selects.
            (watched::PROFILE_KIND, "file:machine:mac/.zshrc"),
            (
                mcp.as_str(),
                "file:machine:mac/dev/a/.mcp.json#/mcpServers/x",
            ),
            // A thing of another machine is left as it is: this run does not speak for it.
            (watched::PROFILE_KIND, "file:machine:other/.zfoo"),
        ];
        let retired = [
            // A place no row names, and a key no row selects, of kinds still read.
            (watched::PROFILE_KIND, "file:machine:mac/.zfoo"),
            (mcp.as_str(), "file:machine:mac/dev/a/.mcp.json#/other/x"),
            // A server of a folder that was never a checkout.
            (
                mcp.as_str(),
                "file:machine:mac/dev/b/.mcp.json#/mcpServers/x",
            ),
            // A way no row reads at all.
            (gone_kind, "file:machine:mac/dev/a/old.json#/x"),
        ];
        for (kind, subject) in kept.iter().chain(&retired) {
            fact(&tx, mac, kind, subject, "watched_as", "a watched thing");
            fact(
                &tx,
                subject,
                watched::CONTENT,
                subject,
                "has_content",
                "sha256:00",
            );
        }
        // The readings this build writes beside the rows' own kinds stay as they are.
        let beside = [
            autorun::PRESENT_KIND,
            autorun::OTHERS_KIND,
            autorun::HOME_OTHERS_KIND,
            crate::guarded::KIND,
        ];
        let noted = |i: usize| format!("file:machine:mac/noted/{i}");
        for (i, kind) in beside.iter().enumerate() {
            fact(&tx, mac, kind, &noted(i), "has_content", "sha256:00");
        }
        // The profile a row still names, watched also under a kind no row reads, as an earlier
        // build named its row: that kind's fact goes, the content stays with the kind left.
        let old_kind = "shell profiles of an earlier build";
        fact(
            &tx,
            mac,
            old_kind,
            "file:machine:mac/.zshrc",
            "watched_as",
            "a watched thing",
        );
        // A launch agent recorded by a part of its file, as a build whose row read it by parts
        // would: the row of this build reads the folder's files whole, so none names it.
        let agent = "file:machine:mac/Library/LaunchAgents/a.plist#/x";
        fact(
            &tx,
            mac,
            watched::AUTOSTART_KIND,
            agent,
            "watched_as",
            "a watched thing",
        );
        let at = 2_000;
        let r = |kind| Reading {
            reader: watched::READER,
            scope: mac,
            kind,
            run_id: "run-2",
            at,
            observed_at: at,
        };
        crate::store::put_coverage(&tx, &r(gone_kind), "full", None, &Default::default()).unwrap();
        let checkouts = baseline::past_checkouts(&tx).unwrap();
        let closed = retire_unread(&tx, &r(""), &checkouts).unwrap();
        // Done once: the next reading closes nothing.
        let again = retire_unread(&tx, &r(""), &checkouts).unwrap();
        let live = |subject: &str| -> i64 {
            tx.query_row(
                "SELECT COUNT(*) FROM assertion WHERE layer = 'live' AND subject = ?1",
                [subject],
                |row| row.get(0),
            )
            .unwrap()
        };
        let journaled = |entry: &str| -> i64 {
            tx.query_row(
                "SELECT COUNT(*) FROM journal WHERE entry = ?1",
                [entry],
                |row| row.get(0),
            )
            .unwrap()
        };
        let latest: (String, Option<String>) = tx
            .query_row(
                "SELECT completeness, reason FROM coverage WHERE kind = ?1 ORDER BY id DESC LIMIT 1",
                [gone_kind],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let (kept_live, retired_live): (Vec<i64>, Vec<i64>) = (
            kept.iter().map(|(_, s)| live(s)).collect(),
            retired.iter().map(|(_, s)| live(s)).collect(),
        );
        let beside_live: Vec<i64> = (0..beside.len()).map(|i| live(&noted(i))).collect();
        let agent_live = live(agent);
        let (retired_entries, removed) = (journaled("retired"), journaled("removed"));
        drop(tx);
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!((closed, again), (10, 0));
        // The profile keeps its own kind's fact and its content; the older kind's fact is gone.
        assert_eq!(kept_live, [2, 2, 2]);
        assert_eq!((retired_live, agent_live), (vec![0, 0, 0, 0], 0));
        assert_eq!(beside_live, [1, 1, 1, 1]);
        assert_eq!((retired_entries, removed), (10, 0));
        assert_eq!(latest.0, "none");
        assert!(
            latest
                .1
                .is_some_and(|r| r.starts_with(crate::lifecycle::NO_LONGER_READ))
        );
    }
}
