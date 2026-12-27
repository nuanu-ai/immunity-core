//! The state the store holds after the last finished run, read back from the store alone.
//!
//! `immunity status` and its machine-readable form are built from one `Summary`, so they cannot
//! count differently. What a run learned while it ran is read back from what it wrote: its
//! events from the journal, its readings from coverage, the catalogue from its reading.
//!
//! Text taken from a source on the machine or from a feed goes only into fields whose name
//! ends in `_text`, shown as the terminal shows it and cut to `TEXT_CAP` characters. Every
//! other string is a closed literal of the store or a sentence of the program's own.

use crate::beyond::{self, ServerCounts};
use crate::covered::Latest;
use crate::figures;
use crate::store;
use crate::view_paths;
use crate::{covered, findings, resolver, servers, threats, watched};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

mod totals;
pub use totals::{Totals, totals};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

/// The version of the machine-readable form. A field may be added without changing it; one
/// renamed, removed or changed in meaning changes it.
pub const FORMAT: i64 = 1;
/// The most characters of text from a source in one field. A longer text ends in `…`.
pub const TEXT_CAP: usize = 256;
/// The most changes of watched places given, newest first; `changes_total` counts them all.
pub const CHANGES_SHOWN: usize = 50;
/// The most groups of readings that were not plainly full given; `problems_total` counts
/// them all.
pub const PROBLEMS_SHOWN: usize = 100;
/// The most scopes given as examples of one group of readings.
pub const EXAMPLES: usize = 3;
/// The most machines that could not be reached given; `unreached_total` counts them all.
pub const UNREACHED_SHOWN: usize = 100;
/// The most things without a reader given, most places first.
pub const NO_READER_SHOWN: usize = 100;
/// At most this many things that need a look are listed; the total is always given.
pub const NEEDS_SHOWN: usize = 50;
/// The job's label in launchd.
pub const LABEL: &str = "ai.nuanu.immunity.core.watch";
/// The run of every `turned_on` and `turned_off`: one id, so that the latest entry of each kind is
/// one look-up of the journal's index by run (`status`).
pub const JOURNAL_RUN: &str = "service";
/// What this build cannot answer at all, in its own words. One sentence a line: the builder
/// who closes a gap deletes its line, and nothing else changes.
pub const CANNOT_JUDGE: &[&str] = &[
    // Places of persistence left out of the watched places (`watched.rs`): readable by root
    // only or without a permission dialog, rewritten at every logout, or not a file.
    PERSISTENCE_UNREAD,
    // The sudo policy is closed to every account but root: watched by its attributes alone
    // (`watched::Content::Attributes`).
    CLOSED_FILES_UNREAD,
    // A watched file that starts by itself is read; what it runs in turn is not (`autorun.rs`).
    RUN_IN_TURN_UNREAD,
    // Lockfiles of crates.io, npm, PyPI and Go are matched (`vulnerabilities`); the rest is planned in
    // docs/threats.md.
    "no vulnerability is matched against installed software, servers' packages or ecosystems other than crates.io, npm, PyPI and Go yet",
    // What `go.mod` does not say of a Go project (`lockfiles::gomod`, `osv`).
    GO_MOD_ONLY,
    // Homebrew and npm are read; other package managers are named only when looked for, and
    // every tool is looked for at its installers' default places only (`managers`, `tools`).
    OTHER_MANAGERS,
    // The local accounts are read (`accounts`); what is not is said here.
    ACCOUNTS_UNREAD,
    CERTIFICATES_UNREAD,
    SHARING_UNREAD,
    PROXIES_UNREAD,
];
/// What this version cannot judge of the proxies of this Mac.
pub const PROXIES_UNREAD: &str = "a proxy a program sets for itself is not read, only those in the network settings; one set and turned off again between two checks is not seen; and whether this Mac uses the network service a proxy is set on is not judged";
/// What this version cannot judge of remote access to this Mac.
pub const SHARING_UNREAD: &str = "sharing settings other than Remote Login, Screen Sharing, Remote Management and Remote Apple Events, such as File Sharing, are not read; a switch turned on and off again between two checks is not seen; and what a profile that manages this Mac sets is not seen";
pub const CERTIFICATES_UNREAD: &str = "Apple's own list of trusted certificates and the certificates themselves are not read: a certificate replaced by another of the same name and settings is not seen, a setting made and removed between two checks is not seen, and an update of macOS that changes how the settings are printed reads as a change";
/// What this version cannot judge of the accounts of this Mac.
pub const GO_MOD_ONLY: &str = "a Go project is compared by what its go.mod lists: Go's own version is not read, so a vulnerability of Go itself, its standard library or its toolchain, is not judged; a project with no go line or one below 1.17, or with a go.work in it or in a folder above it, is read in part; its vendor folder is not checked against its go.mod; and a record that names a package in place of its module is matched only through another record of the same vulnerability that names the module";
pub const ACCOUNTS_UNREAD: &str = "an account whose name begins with an underscore, as the accounts macOS makes for its own services are named, is not told as new or gone; network and mobile accounts are not read; an account hidden by a number under 500 or by the login window's own list is not told as hidden; an account made and removed between two checks is not seen; and the guest account turned on by a profile that manages this Mac is not seen";
/// What this version cannot judge of software installed on this Mac, whatever the table of
/// package managers holds.
pub const OTHER_MANAGERS: &str = "software installed by a package manager other than Homebrew and npm is not checked, and Homebrew or Tailscale installed outside the places their installers use by default is not found";
/// What this version cannot read of a watched file only root can open, as the sudo policy is.
pub const CLOSED_FILES_UNREAD: &str = "what a watched file that only root can open says is not read: it is watched by its size, mode, owner, group and modification time, which a program running as root can put back; on every Mac that is /etc/sudoers, and files the sudo policy includes from beyond /etc/sudoers.d cannot be known";
/// What a watched file that starts by itself runs in turn, which this version does not read.
pub const RUN_IN_TURN_UNREAD: &str = "what a file that starts by itself runs in turn is not read: a script that a Git hook, a file the terminal runs at start or a startup item calls or sources can change with no finding, except the scripts Husky keeps, which are read";
/// The places of persistence this version does not read, by name.
pub const PERSISTENCE_UNREAD: &str = "these places of persistence are not read: login and logout hooks in root's preferences, in ByHost preferences and in Managed Preferences, a PAM policy a device management profile installs, the authorization database, login items and background items, root's crontab, other accounts' crontabs, jobs scheduled with the at command, launchd jobs with no file on disk, and the applications reopened at login";
/// The sections of a result that hold numbers, in the order of the result.
const SECTIONS: [&str; 15] = [
    "needs_a_look",
    "vulnerabilities",
    "answered_outside_app",
    "statements_outside_app",
    "not_covered",
    "last_run",
    "last_finished_run",
    "estate",
    "watched",
    "event_level",
    "integrity",
    "threats",
    "vulnerability_data",
    "coverage",
    "no_reader_for",
];

/// Whether the latest check that started holds the store now: its own lock is held
/// (`osv::check_in_progress`) and its note says it holds the store (`osv::check_holds_store`),
/// set when the run lock is taken and gone when its lock drops (so it stays true while it tidies
/// after commit). Before the run lock is taken, or with no readable note, it does not hold the
/// store; a note written by an older build without that mark is read by its rule.
pub fn check_holds_store(conn: &Connection, home: &Path) -> rusqlite::Result<bool> {
    let latest: Option<String> = conn
        .query_row(
            "SELECT run_id FROM journal WHERE entry = 'run_started' ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    Ok(latest.is_some_and(|id| crate::osv::check_holds_store(home, &id)))
}

/// Things added, changed and removed by a run, each counted once however many assertions.
pub struct Since {
    pub added: usize,
    pub changed: usize,
    pub removed: usize,
}

/// One change of a watched place, as the run that found it counts it.
pub struct FileChange {
    pub run_id: String,
    pub at: i64,
    /// `new`, `changed` or `gone`.
    pub change: &'static str,
    /// The kind of place, the literal of `watched_as`.
    pub kind: String,
    /// The path as ids name it: text from the machine.
    pub path: String,
}

/// What a run learned of the watched places.
pub struct Watched {
    /// No reading of watched places was made before this run: this one is the baseline.
    pub first: bool,
    /// Files watched now.
    pub files: i64,
    pub new: usize,
    pub changed: usize,
    pub gone: usize,
}

/// What the latest reading of the threat catalogue found.
pub enum Catalogue {
    /// Read whole: how many entries it holds, how many are new and how many left it.
    Read {
        total: usize,
        new: usize,
        gone: usize,
        first: bool,
        at: i64,
    },
    /// Not changed since the last reading.
    Unchanged { total: usize, at: i64 },
    /// Not read, and when it was last read, with how many entries it held then.
    Failed {
        reason: String,
        last: Option<(i64, usize)>,
        at: i64,
    },
}

/// Everything the status counts, for one finished run, from the store.
pub struct Summary {
    pub run: store::RunMark,
    /// No run finished before this one.
    pub first_run: bool,
    pub totals: Totals,
    pub servers: ServerCounts,
    pub since: Since,
    /// Facts set aside as no longer read since the run before, by this run or by a watcher in
    /// between (`lifecycle::set_aside`): never counted in `since`.
    pub set_aside: u64,
    /// `None`: watched places were never read.
    pub watched: Option<Watched>,
    /// `None`: the catalogue was never read.
    pub catalogue: Option<Catalogue>,
    /// Every change of a watched place the journal holds, oldest first.
    pub changes: Vec<FileChange>,
    /// What this build has no reader for on this estate.
    pub no_reader_for: Vec<NoReader>,
    /// What is installed and whether it changed in place; `None`: never read.
    pub integrity: Option<crate::integrity::Summary>,
    /// Each feed of vulnerability data: what it holds and how its latest reading went.
    pub feeds: Vec<crate::osv::State>,
    /// What matching the lockfiles against that data answered.
    pub vulnerabilities: crate::vulnerabilities::Totals,
}

/// One kind of thing this build has no reader for, and in how many places it was found.
pub struct NoReader {
    /// What it is, in the program's words.
    pub what: String,
    /// Its name as the source gives it, where there is one, such as a lockfile's.
    pub name: Option<String>,
    /// How many scopes read last hold it.
    pub places: i64,
}

/// What the latest readings found this build has no reader for, most places first, aggregated from
/// the distinct `(scope, what, name)` triples of `covered::lacks_of`.
fn no_reader_for_of(lacks: &[(String, String, Option<String>)]) -> Vec<NoReader> {
    let mut counts: BTreeMap<(&str, Option<&str>), i64> = BTreeMap::new();
    for (_, what, name) in lacks {
        *counts.entry((what.as_str(), name.as_deref())).or_default() += 1;
    }
    let mut out: Vec<NoReader> = counts
        .into_iter()
        .map(|((what, name), places)| NoReader {
            what: what.to_string(),
            name: name.map(str::to_string),
            places,
        })
        .collect();
    out.sort_by(|a, b| {
        b.places
            .cmp(&a.places)
            .then_with(|| a.what.cmp(&b.what))
            .then_with(|| a.name.cmp(&b.name))
    });
    out
}

/// Preloaded readings shared across `summary_with` and its callers so one status computes each
/// once.
pub(crate) struct SummaryCache<'a> {
    pub latest: &'a [Latest],
    pub groups: &'a [Vec<String>],
    pub standing: &'a [crate::owner::Standing],
    pub counts: &'a watched::Counts,
    pub lacks: &'a [(String, String, Option<String>)],
    pub affecting: &'a [crate::vulnerabilities::Affecting],
}

/// Reads what `run` left. `home` is the store's folder, where the sweep's skip list is. The
/// vulnerability data is judged current or not at `now`, the time the rest of the answer is
/// judged at.
#[cfg(test)]
pub fn summary(conn: &Connection, run: store::RunMark, home: &Path, now: i64) -> Res<Summary> {
    let latest = crate::covered::latest_coverage(conn)?;
    let groups = store::machine_groups(conn)?;
    let standing = crate::owner::standing_with(conn, Some(&groups), None)?;
    let counts = watched::counts(conn)?;
    let lacks = crate::covered::lacks_of(conn, &latest)?;
    let affecting = crate::vulnerabilities::affecting(conn)?;
    summary_with(
        conn,
        run,
        home,
        now,
        SummaryCache {
            latest: &latest,
            groups: &groups,
            standing: &standing,
            counts: &counts,
            lacks: &lacks,
            affecting: &affecting,
        },
    )
}

/// Reads what `run` left using preloaded readings from `cache`. `immunity status` calls it on the
/// latest finished run.
pub(crate) fn summary_with(
    conn: &Connection,
    run: store::RunMark,
    home: &Path,
    now: i64,
    cache: SummaryCache<'_>,
) -> Res<Summary> {
    let base = baselines(conn)?;
    let changes = file_changes(conn, &base, &cache.counts.kind_of)?;
    let machine = this_machine(conn, &run.id)?;
    let skip = crate::sweep::skip_list(&home.join("sweep"));
    Ok(Summary {
        first_run: !conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM journal WHERE entry = 'run_finished' AND run_id != ?1)",
            [&run.id],
            |r| r.get(0),
        )?,
        totals: totals(conn, &run.id, cache.groups, cache.latest, cache.standing)?,
        servers: beyond::server_counts(
            conn,
            &machine,
            &skip,
            cache.groups,
            cache.standing,
            cache.latest,
        )?,
        since: since(conn, &run.id, &base)?,
        set_aside: crate::lifecycle::set_aside(conn, &run.id)?,
        watched: watched_summary(conn, &run.id, &changes, cache.counts)?,
        catalogue: catalogue(conn)?,
        no_reader_for: no_reader_for_of(cache.lacks),
        integrity: crate::integrity::summary(conn, &run.id)?,
        feeds: crate::osv::states(conn)?,
        vulnerabilities: crate::vulnerabilities::totals_with(conn, now, cache.affecting)?,
        changes,
        run,
    })
}

/// The machine a run ran on: the scope of its resolver reading, which every run makes.
fn this_machine(conn: &Connection, run_id: &str) -> rusqlite::Result<String> {
    let scope: Option<String> = conn
        .query_row(
            "SELECT scope FROM coverage WHERE run_id = ?1 AND reader = ?2 LIMIT 1",
            params![run_id, resolver::READER],
            |r| r.get(0),
        )
        .optional()?;
    Ok(scope.unwrap_or_default())
}

/// Readers whose first reading of a scope and kind is a baseline.
const BASELINED: [&str; 2] = [watched::READER, crate::integrity::READER];

/// Which differences the journal holds are a baseline, journaled and counted as nothing new.
struct Baselines {
    /// For each reading of a reader in `BASELINED`, the run whose reading of it first read
    /// something. The two readers' kinds differ, so scope and kind name one reading.
    first: HashMap<(String, String), String>,
}

/// The baselines of the journal: a reading's events are the baseline when it was the first of
/// its scope and kind to read something.
fn baselines(conn: &Connection) -> rusqlite::Result<Baselines> {
    Ok(Baselines {
        first: first_readings(conn)?,
    })
}

/// For each reading of a reader in `BASELINED`, the run whose reading of it first read
/// something.
fn first_readings(conn: &Connection) -> rusqlite::Result<HashMap<(String, String), String>> {
    // The first reading of each that read something, looked up from where its readings
    // begin, not found by going through every reading. One that never read anything, as the
    // hooks of a worktree, is told by the index of what readings read before it is walked.
    let mut stmt = conn.prepare(&format!(
        "{}
         SELECT r.scope, r.kind,
                CASE WHEN EXISTS (SELECT 1 FROM coverage f
                                  WHERE f.reader = r.reader AND f.scope = r.scope
                                    AND f.kind = r.kind AND f.completeness IN ('full', 'partial'))
                THEN (SELECT c.run_id FROM coverage c
                      WHERE c.reader = r.reader AND c.scope = r.scope AND c.kind = r.kind
                        AND c.completeness != 'none'
                      ORDER BY c.id LIMIT 1)
                END
         FROM reading r WHERE r.reader IN (?1, ?2)",
        store::LATEST
    ))?;
    let rows = stmt.query_map(BASELINED, |r| {
        Ok((r.get::<_, String>(0)?, r.get(1)?, r.get(2)?))
    })?;
    let mut out = HashMap::new();
    for row in rows {
        if let (scope, kind, Some(run)) = row? {
            out.insert((scope, kind), run);
        }
    }
    Ok(out)
}

/// One difference the journal holds.
struct Journaled {
    at: i64,
    run_id: String,
    entry: String,
    scope: String,
    subject: String,
    predicate: String,
    old: Option<String>,
    new: Option<String>,
    /// A first reading: recorded and counted as nothing new.
    first: bool,
    hook_still_active: bool,
}

/// The differences of one run, or of every run, oldest first, from all readers or from one and
/// the reader of whether hooks are executable, each with whether it is a first reading.
fn journaled(
    conn: &Connection,
    run_id: Option<&str>,
    reader: Option<&str>,
    base: &Baselines,
) -> rusqlite::Result<Vec<Journaled>> {
    // One run is asked for by a plain comparison, so that its differences are found through
    // `journal_run` and not by going through the whole journal, which `?1 IS NULL OR` would;
    // across all runs, unary `+entry` keeps primary-key `seq` order without a temp sort over
    // `journal_entry_seq`.
    let where_run_and_entry = if run_id.is_some() {
        "run_id = ?1 AND entry IN ('added', 'changed', 'removed')"
    } else {
        "?1 IS NULL AND +entry IN ('added', 'changed', 'removed')"
    };
    let mut stmt = conn.prepare(&format!(
        "SELECT at, run_id, entry, reader, scope, kind, subject, predicate, old_value, new_value,
                seq, text IN (?3, ?4), text IN (?5, ?6)
         FROM journal
         WHERE {where_run_and_entry} AND (?2 IS NULL OR reader IN (?2, ?7))
         ORDER BY seq"
    ))?;
    let rows = stmt.query_map(
        params![
            run_id,
            reader,
            store::FIRST_READING,
            store::READ_FIRST,
            watched::HOOK_STILL_ACTIVE,
            watched::HOOK_ALREADY_WATCHED,
            watched::HOOK_READER
        ],
        |r| {
            let reader: Option<String> = r.get(3)?;
            let kind: Option<String> = r.get(5)?;
            // A difference a reading journaled as a first reading is not a change; before
            // readings said so, the first reading of each scope and kind was the baseline.
            let marked = r.get::<_, Option<bool>>(11)?.unwrap_or(false);
            // A reading of the watched places says in each entry whether it was a first reading.
            let judged = reader.as_deref() == Some(watched::READER);
            let mut e = Journaled {
                at: r.get(0)?,
                run_id: r.get(1)?,
                entry: r.get(2)?,
                scope: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                subject: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
                predicate: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
                old: r.get(8)?,
                new: r.get(9)?,
                first: marked,
                hook_still_active: r.get::<_, Option<bool>>(12)?.unwrap_or(false),
            };
            e.first |= reader.as_deref().is_some_and(|r| BASELINED.contains(&r))
                && !judged
                && base.first.get(&(e.scope.clone(), kind.unwrap_or_default())) == Some(&e.run_id);
            Ok(e)
        },
    )?;
    let entries = rows.collect();
    // Across all runs the journal must already be in sequence order.
    #[cfg(test)]
    if run_id.is_none() {
        assert_eq!(stmt.get_status(rusqlite::StatementStatus::Sort), 0);
    }
    entries
}

/// Counts things, not assertions: a new component is one addition however many assertions
/// it brings. A first reading counts as nothing new.
fn since(conn: &Connection, run_id: &str, base: &Baselines) -> rusqlite::Result<Since> {
    let events = journaled(conn, Some(run_id), None, base)?;
    Ok(count_since(&events))
}

fn count_since(events: &[Journaled]) -> Since {
    let count = |entry: &str| {
        events
            .iter()
            .filter(|e| e.entry == entry && !e.first)
            .map(|e| e.subject.as_str())
            .collect::<HashSet<_>>()
            .len()
    };
    Since {
        added: count("added"),
        changed: count("changed"),
        removed: count("removed"),
    }
}

/// A file's path from its id, `file:<machine>/<path>`.
fn path_of(id: &str) -> &str {
    id.strip_prefix("file:")
        .and_then(|rest| rest.split_once('/'))
        .map_or(id, |(_, path)| path)
}

/// Every change of a watched place, oldest first. A file that appears is new, one that
/// disappears is gone, and one whose content or link target was replaced, or a hook that became
/// executable, is changed unless it is new in the same run.
fn file_changes(
    conn: &Connection,
    base: &Baselines,
    kind_of: &HashMap<String, String>,
) -> rusqlite::Result<Vec<FileChange>> {
    let mut events = journaled(conn, None, Some(watched::READER), base)?;
    events.retain(|e| !e.first && !e.hook_still_active);
    let new: HashSet<(&str, &str)> = events
        .iter()
        .filter(|e| e.entry == "added" && e.predicate == "watched_as")
        .map(|e| (e.run_id.as_str(), e.subject.as_str()))
        .collect();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for e in &events {
        let (change, id, kind) = match (e.entry.as_str(), e.predicate.as_str()) {
            ("added", "watched_as") => ("new", &e.subject, e.new.clone()),
            // A program no item names any more is still there; what went is its item's change.
            ("removed", "watched_as") if e.old.as_deref() != Some(crate::targets::TARGET) => {
                ("gone", &e.subject, e.old.clone())
            }
            // The removal of a content is journaled only for a file that went, with the
            // digest it had (`watched::content_gone`): that is not a change of the file.
            ("added" | "changed", "has_content" | "links_to") | ("removed", "links_to")
                if !new.contains(&(e.run_id.as_str(), e.scope.as_str())) =>
            {
                ("changed", &e.scope, kind_of.get(&e.scope).cloned())
            }
            // The same of a hook that became executable: one that came back in this run is new.
            ("changed", watched::EXECUTABLE)
                if e.new.as_deref() == Some(watched::YES)
                    && !new.contains(&(e.run_id.as_str(), e.scope.as_str())) =>
            {
                ("changed", &e.scope, kind_of.get(&e.scope).cloned())
            }
            _ => continue,
        };
        if seen.insert((e.run_id.as_str(), change, id.as_str())) {
            out.push(FileChange {
                run_id: e.run_id.clone(),
                at: e.at,
                change,
                kind: kind.unwrap_or_default(),
                path: path_of(id).to_string(),
            });
        }
    }
    Ok(out)
}

fn watched_summary(
    conn: &Connection,
    run_id: &str,
    changes: &[FileChange],
    counts: &watched::Counts,
) -> rusqlite::Result<Option<Watched>> {
    if !store::read_any(conn, watched::READER)? {
        return Ok(None);
    }
    let first = !store::read_before_run(conn, watched::READER, run_id)?;
    let count = |change: &str| {
        changes
            .iter()
            .filter(|c| c.run_id == run_id && c.change == change)
            .count()
    };
    Ok(Some(Watched {
        first,
        files: counts.files,
        new: count("new"),
        changed: count("changed"),
        gone: count("gone"),
    }))
}

/// The latest reading of the threat catalogue, with what it changed in the threat list.
pub fn catalogue(conn: &Connection) -> rusqlite::Result<Option<Catalogue>> {
    type Row = (i64, String, i64, String, Option<String>, Option<i64>);
    let latest: Option<Row> = conn
        .query_row(
            "SELECT id, run_id, at, outcome, reason, entries FROM feed_reading
             WHERE source = ?1 ORDER BY id DESC LIMIT 1",
            [threats::SOURCE],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .optional()?;
    let Some((id, run_id, at, outcome, reason, entries)) = latest else {
        return Ok(None);
    };
    let total = entries.unwrap_or_default() as usize;
    let journaled = |entry: &str| -> rusqlite::Result<usize> {
        conn.query_row(
            "SELECT COUNT(*) FROM journal WHERE run_id = ?1 AND reader = ?2 AND entry = ?3",
            params![run_id, threats::SOURCE, entry],
            |r| r.get::<_, i64>(0),
        )
        .map(|n| n as usize)
    };
    Ok(Some(match outcome.as_str() {
        "read" => Catalogue::Read {
            total,
            new: journaled("threat_added")?,
            gone: journaled("threat_gone")?,
            first: journaled("threats_first_read")? > 0,
            at,
        },
        "unchanged" => Catalogue::Unchanged { total, at },
        _ => {
            let last: Option<i64> = conn
                .query_row(
                    "SELECT at FROM feed_reading
                     WHERE source = ?1 AND outcome != 'failed' AND id < ?2
                     ORDER BY id DESC LIMIT 1",
                    params![threats::SOURCE, id],
                    |r| r.get(0),
                )
                .optional()?;
            let held = threats::held(conn)?;
            Catalogue::Failed {
                reason: reason.unwrap_or_default(),
                last: last.map(|at| (at, held)),
                at,
            }
        }
    }))
}

/// What cannot be known about the run's changes, in the words the status gives.
pub fn unknown(t: &Totals) -> Vec<&'static str> {
    let mut out = Vec::new();
    if t.partial > 0 {
        out.push("removals unknown where a reading was partial");
    }
    if t.none > 0 || t.not_repeated > 0 {
        out.push("changes unknown where nothing was read");
    }
    out
}

/// Everything `immunity status` shows, read in one transaction.
pub struct State {
    /// The latest run that started.
    pub last: Option<store::RunMark>,
    /// What the latest finished run left; `None` when no run finished.
    pub summary: Option<Summary>,
    /// The latest reading of each reader, scope and kind, not full first.
    pub coverage: Vec<Latest>,
    /// The incomplete readings grouped, and the machines that could not be reached.
    pub problems: Problems,
    /// Live files per kind of watched place.
    pub files: BTreeMap<String, i64>,
    /// Of them, those watched only for presence, per kind.
    pub presence_only: BTreeMap<String, i64>,
    /// Of them, those read by their attributes alone, per kind.
    pub attributes_only: BTreeMap<String, i64>,
    /// What needs a look now: findings only.
    pub needs: Vec<findings::Item>,
    /// The findings whose answer is in force now, the latest answer first.
    pub answered: Vec<findings::Item>,
    /// Every finding at `now`, read once with `needs` and `answered` for `message` and `view`.
    pub(crate) found: Vec<findings::Found>,
    /// The owner's statements that stand: machines set aside as retired or not theirs.
    pub standing: Vec<crate::owner::Standing>,
    /// Is this Mac watched, and how.
    pub this_mac: crate::covered::ThisMac,
    /// What the program does not cover, aggregated for a person.
    pub not_covered: Vec<crate::covered::Uncovered>,
    /// The event level as it is served (`events::serve`); `None` before any reading of it.
    pub event_level: Option<crate::events::Level>,
    /// Whether the collector's own files say that it records now (`events::Source::runs`).
    pub(crate) collector_runs: bool,
    /// Whether the watcher's evaluator has read the log up to about now (`matches::evaluator`),
    /// over the system root the live watcher's lock file names (or `behind` with `no_watcher`
    /// without reading any log while no live watcher holds the lock); `None` before any reading of
    /// the event level or where the collector is not installed.
    pub evaluator: Option<(
        crate::contract::v1::EvaluatorState,
        crate::contract::v1::BehindReason,
        Option<String>,
    )>,
    /// The one reading of the watcher's lock file that the answer rests on.
    pub watcher: crate::watcher::Lock,
    /// The machine groups (`store::machine_groups`), when already read for `summary`, reused by
    /// `view`.
    pub(crate) groups: Option<Vec<Vec<String>>>,
    /// Every "affects me" vulnerability answer (`vulnerabilities::affecting`), read once for
    /// `summary`, `findings`, `message` and `view`.
    pub(crate) affecting: Vec<crate::vulnerabilities::Affecting>,
}

impl State {
    /// Whether anyone reads the event log now (`matches::log_read`).
    pub(crate) fn log_read(&self) -> bool {
        (self.evaluator.as_ref())
            .is_some_and(|(state, why, _)| crate::matches::log_read(*state, *why, &self.watcher))
    }
}

/// What the store holds for `immunity status` at `now`, with the event level served from a look
/// at the collector's files under `root` (`/` but in tests), never from the watcher's.
pub fn state(conn: &Connection, home: &Path, root: &Path, now: i64) -> Res<State> {
    let latest_done = store::latest_finished(conn)?;
    let coverage = crate::covered::latest_coverage(conn)?;
    let groups = match latest_done {
        Some(_) => Some(store::machine_groups(conn)?),
        None => None,
    };
    let standing = crate::owner::standing_with(conn, groups.as_deref(), None)?;
    let counted = without_set_aside(&coverage, &standing);
    let problems = problems(conn, &counted)?;
    let lost = crate::fault::lost(conn, &coverage)?;
    let counts = watched::counts(conn)?;
    let lacks = crate::covered::lacks_of(conn, &counted)?;
    let affecting = crate::vulnerabilities::affecting(conn)?;
    let summary = match (latest_done, &groups) {
        (Some(run), Some(groups)) => Some(summary_with(
            conn,
            run,
            home,
            now,
            SummaryCache {
                latest: &coverage,
                groups,
                standing: &standing,
                counts: &counts,
                lacks: &lacks,
                affecting: &affecting,
            },
        )?),
        _ => None,
    };
    let found = findings::all_with(conn, now, Some(&affecting))?;
    let needs = needs_of(&found);
    let answered = answered_of(&found);
    // Watched live while a watcher runs and its latest reading, sample and look at what to
    // watch did not fail, by one reading of its lock file. A failed reading of the event level
    // stands for program starts alone, which are then not claimed as seen.
    let watcher = crate::watcher::Lock::read(home);
    let failed = crate::watcher::failures(conn, &watcher)?;
    let events_failed = failed.iter().any(|f| f.what == crate::watcher::EVENTS);
    let full_check_failed = failed.iter().any(|f| f.what == crate::watcher::FULL_CHECK);
    let mut this_mac = crate::covered::this_mac_with(
        conn,
        &coverage,
        &lost,
        Some(&counts.by_kind),
        watcher.live(&failed),
    )?;
    // Nothing records while the collector is not installed or paused.
    let recording = |l: &crate::events::Level| {
        ![crate::events::NOT_INSTALLED, crate::events::PAUSED].contains(&l.state.as_str())
    };
    // One look at the collector's files under `root` once a reading of it is stored: whether it
    // is there is served from the look, never from the store (`events::serve`), as right after
    // `immunity off`, which stops the watcher first; and the evaluator below is judged by it.
    let stored = crate::events::level(conn, now)?;
    let look = match &stored {
        Some(_) => Some(crate::events::source_now(conn, root, now)?),
        None => None,
    };
    let mut event_level = crate::events::serve(
        stored,
        crate::watcher::events_failed(&failed),
        look.as_ref(),
        now,
    );
    // A takeover can precede the next stored reading. Never report the earlier job's
    // cap alongside the single daemon, even when its cap cannot be read.
    if let Some(level) = &mut event_level
        && let Some(job) = crate::events::collector_job(root)
    {
        level.silent_after = job.silent_after;
        level.cap = Some(job.cap);
    }
    // No evaluator is said of a collector not installed or paused: nothing records.
    let evaluator = match event_level.as_ref().filter(|l| recording(l)) {
        None => None,
        Some(l) => Some(crate::matches::evaluator(
            conn,
            home,
            &watcher,
            Some(l),
            look.as_ref()
                .unwrap_or(&crate::events::Source::NotInstalled),
            now,
        )?),
    };
    // A collector that cannot be read, records nothing, or lost events since the latest
    // full check leaves this Mac watched in part. A later full check reads what the unseen
    // moment could have left. The day's caveats and `rules.judged` still report the loss.
    // Deleting a log file after it was read is no loss. An uninstalled or paused collector
    // is a limit that `not_covered` reports.
    if this_mac.state == "watched"
        && (events_failed
            || full_check_failed
            || event_level.as_ref().is_some_and(|l| {
                [
                    crate::events::FAILED,
                    crate::events::REFUSED,
                    crate::events::FAILING,
                    crate::events::SILENT,
                ]
                .contains(&l.state.as_str())
                    || (l.state == crate::events::RUNNING && l.lost_since_check())
            }))
    {
        this_mac.state = "watched_in_part";
    }
    // Events (program starts and file events) are watched only while the level records them.
    if let Some(l) = event_level
        .as_ref()
        .filter(|l| l.state == crate::events::RUNNING)
    {
        this_mac.watched.push((
            crate::covered::EVENTS,
            l.last_day.starts + l.files.last_day.files,
            "events",
        ));
    }
    this_mac.failed = failed;
    let fallback_catalogue = match &summary {
        Some(_) => None,
        None => catalogue(conn)?,
    };
    let cat = summary
        .as_ref()
        .map_or(fallback_catalogue.as_ref(), |s| s.catalogue.as_ref());
    let not_covered = crate::covered::not_covered_at_with(
        conn,
        &counted,
        &problems,
        cat,
        event_level.as_ref(),
        now,
        crate::covered::NotCoveredCache {
            lost: Some(&lost),
            lacks: Some(&lacks),
            vulnerabilities: summary.as_ref().map(|s| &s.vulnerabilities),
            has_finished: Some(summary.is_some()),
        },
    )?;
    Ok(State {
        watcher,
        last: store::latest_run(conn)?,
        summary,
        problems,
        coverage,
        files: counts.by_kind,
        presence_only: counts.presence_only,
        attributes_only: counts.attributes_only,
        needs,
        answered,
        found,
        standing,
        this_mac,
        not_covered,
        event_level,
        collector_runs: look.as_ref().is_some_and(crate::events::Source::runs),
        evaluator,
        groups,
        affecting,
    })
}

/// The latest readings without those the server check made of a machine under a standing
/// statement (retired, not the person's) or of a container on it: the check does not visit it any
/// more, so what its last visit could not read is no fault, and no step would end it. Only the
/// server check's readings go, and it never visits this Mac. They stay in the store.
fn without_set_aside<'a>(
    latest: &'a [Latest],
    standing: &[crate::owner::Standing],
) -> std::borrow::Cow<'a, [Latest]> {
    if standing.is_empty() {
        return latest.into();
    }
    (latest.iter())
        .filter(|r| !of_set_aside(r, standing))
        .cloned()
        .collect()
}

/// Whether the server check made this reading of a machine set aside, or of a container on it.
fn of_set_aside(r: &Latest, standing: &[crate::owner::Standing]) -> bool {
    let on = r.scope.strip_prefix("container:").unwrap_or(&r.scope);
    let machine = on.split('/').next().unwrap_or(on);
    r.reader == servers::READER && standing.iter().any(|s| s.covers(machine))
}

/// The open findings, in the order of everything that needs a look (`findings::order`), from
/// already-read findings. What the program does not cover is not among them: it is apart, in
/// `covered.rs`, and never something to look at.
pub(crate) fn needs_of(found: &[findings::Found]) -> Vec<findings::Item> {
    let mut items: Vec<findings::Item> = found
        .iter()
        .filter(|f| f.state == "open")
        .map(findings::item)
        .collect();
    findings::order(&mut items);
    items
}

/// Every finding whose answer is in force now, whoever gave it, the latest answer first.
fn answered_of(found: &[findings::Found]) -> Vec<findings::Item> {
    let mut items: Vec<findings::Item> = found
        .iter()
        .filter(|f| f.in_force)
        .map(findings::item)
        .collect();
    items.sort_by(|a, b| {
        let at = |i: &findings::Item| i.answer.as_ref().map(|a| a.at);
        at(b).cmp(&at(a)).then_with(|| findings::settled(a, b))
    });
    items
}

/// What a source said as a field's value: cut, and at most `TEXT_CAP` characters
/// (`secrets::said_within`).
pub fn said_text(s: &str) -> Value {
    Value::String(crate::secrets::said_within(s, TEXT_CAP))
}

/// Text already shown, cut to `TEXT_CAP` characters.
#[cfg(test)]
pub fn capped(shown: String) -> String {
    if shown.chars().count() <= TEXT_CAP {
        return shown;
    }
    let mut cut: String = shown.chars().take(TEXT_CAP - 1).collect();
    cut.push('…');
    cut
}

/// The envelope of a failure. `message` and `example` are the program's own words; what the
/// failure said, which may hold a path or a name from the machine or what a caller gave, is
/// `detail_text`, cut as every text from a source is.
pub fn failure(
    operation: Option<&str>,
    code: &str,
    message: &str,
    example: &str,
    detail: &str,
) -> Value {
    failure_of(
        operation,
        &crate::outcome::error(code, message, example, detail),
    )
}

/// The envelope of a contract `Error`, carrying its `outcome`, `cause` and `recovery`.
pub fn failure_of(operation: Option<&str>, e: &crate::contract::v1::Error) -> Value {
    let detail = e
        .detail_text
        .as_deref()
        .map(crate::contract::unescape)
        .unwrap_or_default();
    json!({
        "format": FORMAT,
        "operation": operation,
        "ok": false,
        "errors": [{
            "code": e.code,
            "message": e.message,
            "example": e.example.as_deref().unwrap_or_default(),
            "detail_text": said_text(&detail),
            "outcome": e.outcome,
            "cause": e.cause,
            "recovery": e.recovery,
        }],
    })
}

/// How long a status stays fresh from when the latest full check started (`store::FRESH_FOR`).
pub use crate::store::FRESH_FOR;

/// The version of the contract this build prints.
const CONTRACT_FORMAT: u32 = 1;

/// A count as the contract gives it: never below zero.
pub(crate) fn n<T: TryInto<u64>>(x: T) -> u64 {
    x.try_into().unwrap_or(0)
}

/// Whether the login job's property list is in this account's `~/Library/LaunchAgents`, for the
/// store the job watches, the default one: read from the file's presence alone, never by asking
/// launchd. `None` for any other store, and when the place cannot be read or holds something
/// other than a file.
fn login_job_installed(store: &Path) -> Option<bool> {
    if store::default_store().ok()? != store {
        return None;
    }
    let plist = store::user_home()
        .ok()?
        .join("Library/LaunchAgents")
        .join(format!("{LABEL}.plist"));
    match std::fs::symlink_metadata(plist) {
        Ok(m) => m.is_file().then_some(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

/// The contract's `Status`: what `immunity status` answers, and `immunity run` once its check
/// finished. `found` is every finding at `now`, read in the same transaction as `state`; `conn`
/// is that transaction. Without a store, `conn` and `state` are `None`. A section that cannot be
/// computed is absent and named in `not_computed` with the reason; nothing unknown is given as
/// zero.
pub fn message(
    conn: Option<&Connection>,
    state: Option<&State>,
    running: bool,
    path: &Path,
    now: i64,
) -> Res<crate::contract::v1::Status> {
    use crate::contract::v1;
    use crate::escaped::whole;
    // The state's one reading of the watcher's lock file; without a store, a reading of its own.
    let watcher = match state {
        Some(st) => &st.watcher,
        None => &crate::watcher::Lock::read(&store::home(path)),
    };
    let mut out = v1::Status {
        format: CONTRACT_FORMAT,
        answered_at: now,
        running,
        // The fixed limits, then the autorun points not checked on the macOS this Mac runs.
        cannot_judge: CANNOT_JUDGE
            .iter()
            .map(|s| s.to_string())
            .chain(crate::autorun::not_checked_said(
                crate::autorun::MacOs::this_mac(),
            ))
            .collect(),
        rules: Some(rules_now(
            state.and_then(|s| s.event_level.as_ref()),
            state.is_some_and(State::log_read),
        )),
        watching: crate::watcher::watcher(watcher, conn)?,
        answers_note: findings::ANSWERS_NOTE.to_string(),
        login_job_installed: login_job_installed(path),
        watcher_restarting_since_at: watcher.restarting_since(now),
        ..Default::default()
    };
    out.store = Some(v1::StoreFile {
        path_text: whole(&path.display().to_string()),
        exists: state.is_some(),
        view_sections: match state {
            Some(_) => view_paths::section_files(path)
                .into_iter()
                .map(|(anchor, file)| v1::ViewSection {
                    section: anchor.to_string(),
                    path_text: whole(&file.display().to_string()),
                })
                .collect(),
            None => Vec::new(),
        },
    });
    let mut not_computed = Vec::new();
    let mut absent = |section: &str, reason: &str| {
        not_computed.push(v1::NotComputed {
            section: section.to_string(),
            reason: reason.to_string(),
        });
    };
    let (Some(conn), Some(st)) = (conn, state) else {
        for section in SECTIONS {
            absent(section, crate::store::NO_STORE_REASON);
        }
        out.not_computed = not_computed;
        out.this_mac = Some(this_mac_message(
            &crate::covered::ThisMac::unchecked(false),
            now,
        ));
        return Ok(crate::headline::headed(out));
    };
    out.store_id = Some(crate::store::id(conn)?);
    let history = crate::store::history(conn)?;
    out.history = Some(v1::StoreHistory {
        since: history.since,
        reset: history.reset.map(|so| v1::StoreReset {
            at: so.at,
            via: crate::contract::value_of::<v1::Via>(so.via.literal()),
            reason_text: so.reason.as_ref().map(crate::secrets::Text::said),
            set_aside_text: whole(&so.set_aside),
            reason_cuts: so
                .reason
                .as_ref()
                .map(crate::secrets::reason_cuts)
                .unwrap_or_default(),
        }),
    });
    // Of the same state of the store as what needs a look: the caller reads `state` and this in
    // one transaction.
    out.journal_seq = Some(findings::journal_seq(conn)?);
    let latest = |entry: &str| {
        conn.query_row(
            "SELECT seq, at FROM journal WHERE run_id = ?1 AND entry = ?2
             ORDER BY seq DESC LIMIT 1",
            [JOURNAL_RUN, entry],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        )
        .optional()
    };
    let (on, off) = (latest("turned_on")?, latest("turned_off")?);
    (out.turned_on_at, out.turned_off_at) = (on.map(|e| e.1), off.map(|e| e.1));
    // Which came last by the journal's order: a clock set back between the two changes nothing.
    out.turned_on_latest = on.or(off).map(|_| on > off);
    out.this_mac = Some(this_mac_message(&st.this_mac, now));
    match &st.event_level {
        Some(l) => {
            let mut msg = crate::events::message(l);
            if let Some((state, behind, reason)) = &st.evaluator {
                msg.evaluator_state = Some(*state as i32);
                msg.evaluator_behind =
                    (*state == v1::EvaluatorState::Behind).then_some(*behind as i32);
                msg.evaluator_reason_text = reason.as_deref().map(whole);
            }
            out.event_level = Some(msg);
        }
        None => absent(
            "event_level",
            "events have not been looked for yet; the next check does",
        ),
    }
    out.not_covered = st.not_covered.iter().map(uncovered_message).collect();
    match &st.last {
        Some(l) => {
            out.last_run = Some(mark(l));
            // A check that has committed its end still holds its lock while it tidies the store.
            out.running &= l.finished_at.is_none();
        }
        None => absent("last_run", "no run has started"),
    }
    match &st.summary {
        Some(s) => {
            let t = &s.totals;
            out.last_finished_run = Some(v1::FinishedCheck {
                check: Some(mark(&s.run)),
                first_run: s.first_run,
                readings: Some(v1::CheckReadings {
                    partial: n(t.partial),
                    failed: n(t.none),
                    not_repeated: n(t.not_repeated),
                    machines_unread: n(t.machines_unread),
                }),
                since_previous_run: (!s.first_run).then(|| v1::SinceCheck {
                    added: n(s.since.added),
                    changed: n(s.since.changed),
                    removed: n(s.since.removed),
                }),
                unknown: if s.first_run {
                    Vec::new()
                } else {
                    unknown(t).into_iter().map(str::to_string).collect()
                },
                set_aside: s.set_aside,
            });
            let sv = &s.servers;
            out.estate = Some(v1::Estate {
                machines: n(t.machines),
                servers: n(sv.known),
                servers_offered: n(sv.offered),
                servers_read: n(sv.read),
                servers_in_last_check: n(sv.in_last_check),
                servers_checked_in_last_check: n(sv.checked_in_last_check),
                server_check_at: sv.last_check_at,
                server_check_oldest_at: sv.oldest_check_at,
                servers_system_not_given: n(sv.system_not_given),
                own_devices: n(sv.own_devices),
                other_devices: n(sv.other_devices),
                machines_set_aside: n(sv.set_aside),
                machines_seen_after_owner_word_text: sv.seen.iter().map(|m| whole(m)).collect(),
                checkouts: n(t.checkouts),
                components: n(t.components),
            });
            match &s.watched {
                Some(w) => out.watched = Some(covered::watched_message(st, s, w, now)),
                None => absent("watched", "watched places have never been read"),
            }
            let compared = &s.vulnerabilities.catalogue_compared;
            out.threats = Some(threats_message(s.catalogue.as_ref(), compared));
            let feeds: Vec<v1::FeedState> =
                s.feeds.iter().map(|f| feed_message(f, &s.run.id)).collect();
            out.vulnerability_data = Some(v1::VulnerabilityData {
                matched: feeds.iter().all(|f| f.matched),
                feeds,
            });
            out.vulnerabilities = Some(crate::vulnerability_answer::totals_of_with(
                conn,
                now,
                &s.vulnerabilities,
                Some(&st.coverage),
                Some(st.this_mac.machine.as_deref()),
            )?);
            match &s.integrity {
                Some(i) => out.integrity = Some(crate::integrity::message(i)),
                None => absent("integrity", "installed software has never been read"),
            }
            out.no_reader_for = Some(v1::NoReaderFor {
                items: s
                    .no_reader_for
                    .iter()
                    .take(NO_READER_SHOWN)
                    .map(|r| v1::NoReader {
                        what: r.what.clone(),
                        what_text: r.name.as_deref().map(whole),
                        where_count: n(r.places),
                    })
                    .collect(),
            });
        }
        None => {
            for section in [
                "last_finished_run",
                "estate",
                "watched",
                "integrity",
                "threats",
                "vulnerability_data",
                "vulnerabilities",
                "no_reader_for",
            ] {
                absent(section, "no run has finished yet");
            }
        }
    }
    if st.coverage.is_empty() {
        absent("coverage", "nothing has been read yet");
    } else {
        out.coverage = Some(coverage_message(&st.problems));
    }
    // Every finding, so that a finding named from another (a verdict's) is given by reference.
    let found = &st.found;
    let items: Vec<findings::Item> = found.iter().map(findings::item).collect();
    let refs = crate::finding_answer::refs(&items);
    let prepared =
        crate::finding_answer::Prepared::with_affecting(conn, found, Some(&st.affecting), now)?;
    let packages = prepared.packages(conn)?;
    let store_id = out.store_id.clone();
    let all = &st.needs;
    let judged = prepared.judged_harmless(conn, all)?;
    // The cut is taken per source, in the one order, urgent first: up to `NEEDS_SHOWN` of
    // the core's findings and up to as many of the responder's, so that neither source
    // can push the other's findings out of the list. Within a source the order puts urgent
    // findings first, so its cut never drops an urgent finding while it keeps one that is
    // not; `urgent_total` says how many urgent ones there are over both.
    let mut taken = [0; 2];
    let mut kept: Vec<&findings::Item> = Vec::new();
    for i in all {
        let source = usize::from(i.rule == crate::verdict::RULE);
        taken[source] += 1;
        if taken[source] <= NEEDS_SHOWN {
            kept.push(i);
        }
    }
    let of = kept.iter().filter_map(|i| prepared.found(&i.id));
    let rests = crate::finding_answer::Rests::of(conn, of, &prepared.checkouts)?;
    let mut shown = Vec::new();
    for i in kept {
        let evidence = match prepared.found(&i.id) {
            Some(f) => (crate::finding_answer::evidence_with(&prepared, conn, f, &rests)?)
                .map(|body| v1::Evidence { body: Some(body) }),
            None => None,
        };
        shown.push(v1::LookFinding {
            finding: Some(crate::finding_answer::listed(
                i,
                prepared.project(conn, i)?,
                store_id.as_deref(),
                &refs,
                packages,
                &judged,
            )),
            meaning: i.words.meaning.to_string(),
            advice: i.words.advice.to_string(),
            value_text: i.value.as_deref().map(whole),
            technique_text: i.technique.map(whole),
            change: i.change.as_deref().map(crate::finding_answer::change_of),
            evidence,
        });
    }
    out.needs_a_look = Some(v1::NeedsALook {
        items: shown,
        total: n(all.len()),
        urgent_total: n(all.iter().filter(|i| i.urgent()).count()),
        by_rule: by_rule(all),
        grouped_total: Some(n(grouped_count(all.iter()))),
        urgent_grouped_total: Some(n(grouped_count(all.iter().filter(|i| i.urgent())))),
        judged_harmless_total: n(judged.len()),
    });
    let outside: Vec<&findings::Item> = st
        .answered
        .iter()
        .filter(|i| i.answer.as_ref().is_some_and(|a| a.via.outside_app()))
        .collect();
    out.answered_outside_app = Some(v1::AnsweredOutsideApp {
        total: n(outside.len()),
        items: outside
            .iter()
            .take(NEEDS_SHOWN)
            .map(|i| {
                let project = prepared.project(conn, i)?;
                let (store, listed) = (store_id.as_deref(), crate::finding_answer::listed);
                Ok(listed(i, project, store, &refs, packages, &judged))
            })
            .collect::<rusqlite::Result<_>>()?,
    });
    out.statements_outside_app = Some(crate::owner::outside_app(&st.standing, NEEDS_SHOWN));
    out.not_computed = not_computed;
    Ok(crate::headline::headed(out))
}

/// The latest check, by its id, when it did not finish and its lock is free, looked at in a
/// read of its own before the state is read: the read of the state that follows is then begun
/// after the lock was seen free and serves alone (`stopped_in`), where a check that stopped was
/// otherwise read whole twice. `None` when there is no check, when it finished or runs, or when
/// the look fails, and the state is read as it was without it.
pub fn stopped_before(
    store: &Path,
    in_progress: &mut dyn FnMut(&str) -> std::io::Result<bool>,
) -> Option<String> {
    let last = store::read(store, |tx| Ok(store::latest_run(tx)?)).ok()??;
    (last.finished_at.is_none() && matches!(in_progress(&last.id), Ok(false))).then_some(last.id)
}

/// A run as the contract gives it.
/// Adds to `m.last_run` the stage its check noted last in its own file, for a check that did
/// not finish and does not run, read while no process holds that file's lock. The caller asks
/// only of a run whose lock it saw free before the state `m` is of was read: a check that ended
/// by finishing is then finished in `m`, and nothing is said of it here.
pub fn stopped_in(m: &mut crate::contract::v1::Status, home: &Path) {
    let running = m.running;
    let Some(last) = (m.last_run.as_mut()).filter(|l| !running && l.finished_at.is_none()) else {
        return;
    };
    if let Some((stage, at)) = crate::osv::check_stage(home, &last.id, true) {
        last.stopped_in = Some(stage as i32);
        last.stopped_in_since = Some(at);
    }
}

fn mark(r: &store::RunMark) -> crate::contract::v1::CheckMark {
    crate::contract::v1::CheckMark {
        id: r.id.clone(),
        started_at: r.started_at,
        finished_at: r.finished_at,
        ..Default::default()
    }
}

/// How many things `items` holds when the findings of each group (`findings::group`) are counted
/// once and every finding in no group is counted as one. Only a group joins.
fn grouped_count<'a>(items: impl Iterator<Item = &'a findings::Item>) -> usize {
    let mut seen: HashSet<[&'a str; 5]> = HashSet::new();
    let mut total = 0;
    for i in items {
        match findings::group(i) {
            Some(g) => {
                if seen.insert(g) {
                    total += 1;
                }
            }
            None => total += 1,
        }
    }
    total
}

/// The findings that need a look, counted by rule over all of them: urgent ones first, then the
/// most severe, a severity not known taken as the most severe as `findings::order` takes it,
/// then the most findings, then by rule.
fn by_rule(all: &[findings::Item]) -> Vec<crate::contract::v1::RuleCount> {
    use crate::contract::{v1, value_of};
    // The rank of a severity, `None` above every level.
    let rank = |s: Option<&str>| {
        s.map_or(findings::SEVERITIES.len(), |s| {
            findings::SEVERITIES
                .iter()
                .position(|x| *x == s)
                .unwrap_or(findings::SEVERITIES.len())
        })
    };
    struct Group<'a> {
        first: &'a findings::Item,
        /// The short title the group is shown by: its findings' own, or, when they differ, the
        /// rule's general one, since a count of both must not say what holds for one. They
        /// differ under the responder's rule (`verdict::words`), and under any rule with a
        /// finding of a place that could not be read (`findings::not_read_words`).
        short: std::borrow::Cow<'a, str>,
        worst: Option<&'static str>,
        count: usize,
        urgent: usize,
    }
    let verdict_short = crate::verdict::WORDS.short;
    let mut groups: Vec<Group> = Vec::new();
    for i in all {
        match groups.iter_mut().find(|g| g.first.rule == i.rule) {
            Some(g) => {
                if i.words.short != g.short {
                    if i.rule == crate::verdict::RULE {
                        g.short = verdict_short.clone();
                    } else if let Some(r) = findings::rule(&i.rule) {
                        g.short = r.words.short;
                    }
                }
                if rank(i.severity) > rank(g.worst) {
                    g.worst = i.severity;
                }
                g.count += 1;
                g.urgent += usize::from(i.urgent());
            }
            None => groups.push(Group {
                first: i,
                short: std::borrow::Cow::Borrowed(i.words.short.as_ref()),
                worst: i.severity,
                count: 1,
                urgent: usize::from(i.urgent()),
            }),
        }
    }
    groups.sort_by(|a, b| {
        (b.urgent > 0)
            .cmp(&(a.urgent > 0))
            .then_with(|| rank(b.worst).cmp(&rank(a.worst)))
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.first.rule.cmp(&b.first.rule))
    });
    groups
        .iter()
        .map(|g| v1::RuleCount {
            rule: g.first.rule.clone(),
            short_title: g.short.to_string(),
            rule_title_text: crate::finding_answer::rule_title(&g.first.rule),
            severity: g.worst.map(value_of::<v1::Level>),
            count: n(g.count),
            urgent: n(g.urgent),
        })
        .collect()
}

/// `this_mac`, with whether what the status says is fresh: the latest full check has finished,
/// the earlier of its start and its finish is within `FRESH_FOR` of `now`, and neither is dated
/// ahead of this Mac's clock.
fn this_mac_message(m: &crate::covered::ThisMac, now: i64) -> crate::contract::v1::ThisMac {
    use crate::contract::{v1, value_of};
    // Through `store::age`, as every judgment of freshness: a time ahead of the clock has no
    // age and is never fresh. Aging from the earlier of start and finish ensures neither a
    // check whose gathers were older than `FRESH_FOR` before commit nor a clock set back during
    // a check is ever called fresh.
    let stale_reason = match (m.checked_at, m.checked_started_at) {
        (None, _) => Some("no full check has finished on this store".to_string()),
        (Some(finished), started) => {
            let started = started.unwrap_or(finished);
            match (
                crate::store::age(started, now),
                crate::store::age(finished, now),
            ) {
                (None, _) => Some(format!(
                    "the latest full check is dated {}: {}",
                    figures::utc(started),
                    crate::store::AHEAD
                )),
                (_, None) => Some(format!(
                    "the latest full check is dated {}: {}",
                    figures::utc(finished),
                    crate::store::AHEAD
                )),
                (Some(start_age), Some(finish_age)) if start_age.max(finish_age) > FRESH_FOR => {
                    let (verb, at) = if finish_age > start_age {
                        ("finished", finished)
                    } else {
                        ("started", started)
                    };
                    Some(format!(
                        "the latest full check {verb} at {}, more than {} hours before this answer",
                        figures::utc(at),
                        FRESH_FOR / 3600
                    ))
                }
                (Some(_), Some(_)) => None,
            }
        }
    };
    v1::ThisMac {
        state: value_of::<v1::ThisMacState>(m.state),
        live: m.live,
        checked_at: m.checked_at,
        live_read_at: m.live_read_at,
        watched: m
            .watched
            .iter()
            .map(|(what, count, how)| v1::WatchedThing {
                what: what.to_string(),
                count: n(*count),
                how: how.to_string(),
            })
            .collect(),
        fresh: stale_reason.is_none(),
        stale_reason,
        fresh_for_seconds: n(FRESH_FOR),
        id_text: m.machine.as_deref().map(crate::escaped::whole),
        name_text: m.named().map(crate::escaped::whole),
        latest_sample: m
            .sample
            .map(|(at, programs, connections)| v1::LatestSample {
                at,
                programs: n(programs),
                connections: n(connections),
            }),
    }
}

/// The class of a cause of what is not covered, as the contract says it.
pub(crate) fn cause_class(c: crate::store::Cause) -> crate::contract::v1::Cause {
    match c {
        crate::store::Cause::Failed => crate::contract::v1::Cause::Failed,
        crate::store::Cause::NoReader => crate::contract::v1::Cause::NoReader,
        crate::store::Cause::NotGiven => crate::contract::v1::Cause::NotGiven,
    }
}

pub(crate) fn uncovered_message(u: &crate::covered::Uncovered) -> crate::contract::v1::Uncovered {
    use crate::escaped::whole;
    crate::contract::v1::Uncovered {
        id: u.cause.id.to_string(),
        who: u.cause.who.to_string(),
        class: cause_class(u.cause.class) as i32,
        fault: u.fault,
        scope: u.scope.to_string(),
        kind: u.cause.kind.to_string(),
        title: u.title(),
        meaning: u.meaning(),
        advice: u.cause.advice.to_string(),
        count: n(u.count),
        since_at: u.since,
        // What sources said of it, such as why a download failed: cut piece by piece where it
        // was put together (`covered::Uncovered::value`), so the names beside them stay whole.
        value_text: u.value.clone(),
        examples_text: u.examples().iter().map(|e| whole(&e.name)).collect(),
        holds_on: if u.every_mac {
            crate::contract::v1::HoldsOn::EveryMac
        } else {
            crate::contract::v1::HoldsOn::ThisMac
        } as i32,
        // What a source said is prose from it: cut where it is printed, as every such text.
        examples: u
            .examples()
            .iter()
            .map(|e| crate::contract::v1::UncoveredExample {
                name_text: whole(&e.name),
                reason_text: e.reason.as_deref().map(crate::secrets::said),
            })
            .collect(),
        watched_kinds: u.kinds.iter().map(|k| k.to_string()).collect(),
    }
}

/// The latest reading of the catalogue, as `threats_section` says it, and the ecosystems its
/// entries were compared with (`vulnerabilities::catalogue_compared`).
fn threats_message(c: Option<&Catalogue>, compared: &[&str]) -> crate::contract::v1::Threats {
    use crate::contract::v1::{FeedOutcome, Threats};
    let mut t = Threats {
        source: threats::SOURCE.to_string(),
        matched: false,
        compared_ecosystems: compared.iter().map(|e| e.to_string()).collect(),
        ..Default::default()
    };
    match c {
        Some(Catalogue::Read {
            total,
            new,
            gone,
            first,
            at,
        }) => {
            t.outcome = FeedOutcome::Read as i32;
            t.entries = Some(n(*total));
            t.first_reading = Some(*first);
            t.new = Some(n(*new));
            t.gone = Some(n(*gone));
            t.read_at = Some(*at);
            t.checked_at = Some(*at);
        }
        Some(Catalogue::Unchanged { total, at }) => {
            t.outcome = FeedOutcome::Unchanged as i32;
            t.entries = Some(n(*total));
            t.first_reading = Some(false);
            t.new = Some(0);
            t.gone = Some(0);
            t.read_at = Some(*at);
            t.checked_at = Some(*at);
        }
        Some(Catalogue::Failed { reason, last, at }) => {
            t.outcome = FeedOutcome::Failed as i32;
            t.reason_text = Some(crate::secrets::said(reason));
            t.entries = last.map(|(_, held)| n(held));
            t.read_at = last.map(|(at, _)| at);
            t.checked_at = Some(*at);
        }
        None => t.outcome = FeedOutcome::NeverRead as i32,
    }
    t
}

/// One feed of vulnerability data, as `feeds_section` says it.
fn feed_message(s: &crate::osv::State, run_id: &str) -> crate::contract::v1::FeedState {
    use crate::contract::v1::{FeedChanges, FeedOutcome, FeedState};
    let mut f = FeedState {
        source: s.feed.source.to_string(),
        ecosystem: s.feed.ecosystem.to_string(),
        asked_this_run: s.asked_in(run_id),
        read_at: s.good_at,
        changed_at: s.changed_at,
        checked_at: s.latest.as_ref().map(|(_, at, ..)| *at),
        // Nothing is counted of a feed never read whole.
        records: s.good_at.map(|_| n(s.records)),
        malicious_records: s.good_at.map(|_| n(s.malicious)),
        withdrawn_records: s.good_at.map(|_| n(s.withdrawn)),
        matched: crate::lockfiles::has_reader(s.feed.ecosystem),
        ..Default::default()
    };
    match &s.latest {
        None => f.outcome = FeedOutcome::NeverRead as i32,
        Some((_, _, outcome, reason)) if outcome == "failed" => {
            f.outcome = FeedOutcome::Failed as i32;
            f.reason_text = Some(crate::secrets::said(reason.as_deref().unwrap_or_default()));
        }
        Some((_, _, outcome, _)) if outcome == "read" && s.asked_in(run_id) => {
            f.outcome = FeedOutcome::Read as i32;
            if let Some(c) = &s.counts {
                f.first_reading = Some(c.first);
                f.since_last_reading = Some(FeedChanges {
                    new: n(c.new),
                    changed: n(c.changed),
                    withdrawn: n(c.withdrawn),
                    gone: n(c.gone),
                });
            }
        }
        Some(_) => f.outcome = FeedOutcome::Unchanged as i32,
    }
    f
}

fn coverage_message(p: &Problems) -> crate::contract::v1::CoverageSummary {
    use crate::contract::{v1, value_of};
    use crate::escaped::whole;
    let class = |c: &str| n(p.classes.get(c).copied().unwrap_or_default());
    v1::CoverageSummary {
        readings: n(p.readings),
        full: n(p.full),
        partial: n(p.partial),
        none: n(p.none),
        implied_by_unreached: n(p.implied),
        failed: class("failed"),
        no_reader: class("no_reader"),
        not_given: class("not_given"),
        read_nothing: class("read_nothing"),
        problems: p
            .groups
            .iter()
            .take(PROBLEMS_SHOWN)
            .map(|g| v1::ReadingGroup {
                class: value_of::<v1::ReadingClass>(g.class),
                reader: g.reader.clone(),
                kind: g.kind.clone(),
                // A reason is prose from a source: cut where it is printed, as every such text.
                reason_text: g.reason.as_deref().map(crate::secrets::said),
                count: n(g.scopes.len()),
                examples_text: g.scopes.iter().take(EXAMPLES).map(|s| whole(s)).collect(),
            })
            .collect(),
        problems_total: n(p.groups.len()),
        unreached: p
            .unreached
            .iter()
            .take(UNREACHED_SHOWN)
            .map(|u| v1::Unreached {
                scope_text: whole(&u.scope),
                since_at: u.since,
                reason_text: u.reason.as_deref().map(crate::secrets::said),
            })
            .collect(),
        unreached_total: n(p.unreached.len()),
    }
}

/// The published rules this build ships and what they do now, as the contract gives them, with
/// whether anyone reads the event log (`matches::log_read`).
pub fn rules_now(
    level: Option<&crate::events::Level>,
    log_read: bool,
) -> crate::contract::v1::RulesNow {
    rules_now_of(crate::sigma::Rules::shipped(), level, log_read)
}

/// `rules_now` for these rules: see `rules_section`.
pub(crate) fn rules_now_of(
    rules: &crate::sigma::Rules,
    level: Option<&crate::events::Level>,
    log_read: bool,
) -> crate::contract::v1::RulesNow {
    use crate::contract::{v1, value_of};
    use crate::escaped::whole;
    use crate::sigma::Kind;
    let (evaluated, in_part, not_evaluated) = rules.groups();
    let running = level.filter(|l| l.state == crate::events::RUNNING);
    let watching = running.filter(|_| log_read);
    let files = running.is_some_and(|l| l.files_watched());
    let starts_whole = watching.is_none_or(|l| l.last_day.whole());
    let files_whole = watching.is_none_or(crate::events::Level::files_whole);
    let (judged, note) = match watching {
        None => (
            v1::Judged::None,
            Some(match running {
                Some(_) => "Nothing reads the event log, so no event is judged now.",
                None => "The event level is not running, so no event is judged now.",
            }),
        ),
        Some(_) => match (starts_whole, files_whole) {
            (true, true) => (v1::Judged::All, None),
            (false, true) => (
                v1::Judged::Part,
                Some(
                    "Over the last day some program starts were lost, could not be read or were deleted before they were read, so the rules judged only those that were read.",
                ),
            ),
            (true, false) => (
                v1::Judged::Part,
                Some(
                    "Over the last day some file events were lost, could not be read or were deleted before they were read, so the rules judged only those that were read.",
                ),
            ),
            (false, false) => (
                v1::Judged::Part,
                Some(
                    "Over the last day some program starts and file events were lost, could not be read or were deleted before they were read, so the rules judged only those that were read.",
                ),
            ),
        },
    };
    // Whether a rule watches now is one predicate (`events::Watching`); the pages read it here.
    let now = crate::events::Watching::of(watching);
    // While the level runs and is read, a rule evaluated in full that does not watch is named, with why:
    // its events are not collected, or what it reads does not arrive because the collector
    // does not keep it, keeps it and never filled it, or no line that would carry it was read.
    let unwatched = |l: &crate::sigma::Loaded| -> Option<(&'static str, Vec<&'static str>)> {
        let level = watching?;
        let not_collected = l.file_kinds & !now.files;
        if now.watches(l) {
            None
        } else if not_collected & crate::events::CONNECTION != 0 {
            Some(("connections_not_collected", Vec::new()))
        } else if l.kind != Some(Kind::Process) && (l.file_kinds == 0 || not_collected != 0) {
            Some(("file_events_not_collected", Vec::new()))
        } else {
            let missing = l.needs & now.missing;
            Some((
                level.arrivals.worst(missing).reason()?,
                crate::events::names(missing),
            ))
        }
    };
    let watching_of = |kind: Kind| {
        evaluated
            .iter()
            .filter(|l| l.kind == Some(kind) && now.watches(l))
            .count()
    };
    let watching_file_rules = watching_of(Kind::File);
    let watching_connection_rules = watching_of(Kind::Connection);
    let watching_rules =
        watching_of(Kind::Process) + watching_file_rules + watching_connection_rules;
    let not_watching = evaluated
        .iter()
        .filter_map(|l| Some((l, l.meta.as_ref()?, unwatched(l)?)))
        .map(|(l, m, (reason, not_arriving))| v1::NotWatching {
            rule: Some(crate::sigma::rule(l.file, m)),
            reason: value_of::<v1::NotWatchingReason>(reason),
            not_arriving: not_arriving.into_iter().map(str::to_string).collect(),
        })
        .collect();
    let empty = BTreeMap::new();
    let day = level.map_or(&empty, |l| &l.matches_last_day);
    let mut matched: Vec<(&String, &i64)> = day.iter().collect();
    matched.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    v1::RulesNow {
        shipped: n(rules.rules.iter().filter(|l| !l.not_taken()).count()),
        not_taken: n(rules.rules.iter().filter(|l| l.not_taken()).count()),
        evaluated: n(evaluated.len()),
        in_part: n(in_part.len()),
        not_evaluated: n(not_evaluated.len()),
        // Before any reading of the event level, what the rules do now is not known.
        watching: level.map(|_| watching.is_some()),
        watching_rules: level.map(|_| n(watching_rules)),
        file_rules: n(rules.evaluated(Kind::File)),
        watching_file_rules: level.map(|_| n(watching_file_rules)),
        file_events_collected: running.map(|_| files),
        connection_rules: n(rules.evaluated(Kind::Connection)),
        watching_connection_rules: level.map(|_| n(watching_connection_rules)),
        not_watching,
        judged: judged as i32,
        judged_note: note.map(str::to_string),
        // Absent before any reading of the event level: nothing was counted.
        matches_last_day: level.map(|_| n(day.values().sum::<i64>())),
        matched_last_day: matched
            .iter()
            .take(MATCHED_SHOWN)
            .map(|(id, count)| v1::RuleMatches {
                id_text: whole(id),
                rule: rules
                    .by_id(id)
                    .and_then(|l| l.meta.as_ref().map(|m| crate::sigma::rule(l.file, m))),
                matches: n(**count),
            })
            .collect(),
        matched_last_day_total: level.map(|_| n(matched.len())),
    }
}

/// How many rules that matched in the last day the status lists; the rest are counted.
const MATCHED_SHOWN: usize = 10;

/// The class of a reading, from the store's own data: an incomplete reading is classed by its
/// cause, and one written without a cause, before causes were kept, is `failed`; a full
/// reading with a note is `read_nothing`, whatever the note says. A full reading without a note is
/// no problem.
pub fn class(
    completeness: &str,
    reason: Option<&str>,
    cause: Option<&str>,
) -> Option<&'static str> {
    match (completeness, reason, cause) {
        // Read as far as this account may, by its attributes: what the file says is not given.
        ("full", Some(why), _) if why == crate::watched::ATTRIBUTES_ONLY => Some("not_given"),
        ("full", Some(_), _) => Some("read_nothing"),
        ("full", None, _) => None,
        (_, _, Some("no_reader")) => Some("no_reader"),
        (_, _, Some("not_given")) => Some("not_given"),
        _ => Some("failed"),
    }
}

/// The classes in the order the problems are listed: worst first.
pub const CLASSES: [&str; 4] = ["failed", "no_reader", "not_given", "read_nothing"];

/// Readings of one class, reader, kind and reason.
pub struct Group {
    pub class: &'static str,
    pub reader: String,
    pub kind: String,
    pub reason: Option<String>,
    pub scopes: Vec<String>,
}

/// A machine whose latest sweep visit failed or did not complete.
pub struct Unreached {
    pub scope: String,
    /// When its visits began to fail: the first of the failed ones since the last that
    /// completed.
    pub since: i64,
    pub reason: Option<String>,
}

/// The incomplete readings of the latest readings, grouped, and the machines that could not
/// be reached. What failed on a machine that could not be reached is implied by it and left
/// out of the groups.
pub struct Problems {
    pub groups: Vec<Group>,
    pub unreached: Vec<Unreached>,
    /// Readings by class, over the readings in the groups.
    pub classes: BTreeMap<&'static str, usize>,
    /// Readings full without a note.
    pub full: usize,
    /// Readings that failed on a machine that could not be reached.
    pub implied: usize,
    /// Readings by completeness, all of them.
    pub partial: usize,
    pub none: usize,
    pub readings: usize,
}

pub fn problems(conn: &Connection, latest: &[Latest]) -> rusqlite::Result<Problems> {
    let mut unreached = Vec::new();
    for r in latest
        .iter()
        .filter(|r| r.reader == servers::READER && r.kind == servers::VISIT)
        .filter(|r| r.completeness != "full")
    {
        let since: i64 = conn.query_row(
            "SELECT MIN(observed_at) FROM coverage
             WHERE reader = ?1 AND kind = ?2 AND scope = ?3 AND completeness != 'full'
               AND id > COALESCE((SELECT MAX(id) FROM coverage
                                  WHERE reader = ?1 AND kind = ?2 AND scope = ?3
                                    AND completeness = 'full'), 0)",
            params![servers::READER, servers::VISIT, r.scope],
            |row| row.get(0),
        )?;
        unreached.push(Unreached {
            scope: r.scope.clone(),
            since,
            reason: r.reason.clone(),
        });
    }
    unreached.sort_by(|a, b| (a.since, &a.scope).cmp(&(b.since, &b.scope)));
    let away: HashSet<&str> = unreached.iter().map(|u| u.scope.as_str()).collect();
    let mut p = Problems {
        groups: Vec::new(),
        classes: CLASSES.iter().map(|c| (*c, 0)).collect(),
        full: 0,
        implied: 0,
        partial: latest
            .iter()
            .filter(|r| r.completeness == "partial")
            .count(),
        none: latest.iter().filter(|r| r.completeness == "none").count(),
        readings: latest.len(),
        unreached: Vec::new(),
    };
    let mut index: HashMap<(&str, &str, &str, Option<&str>), usize> = HashMap::new();
    for r in latest {
        let Some(class) = class(&r.completeness, r.reason.as_deref(), r.cause.as_deref()) else {
            p.full += 1;
            continue;
        };
        if class == "failed" && r.reader == servers::READER && away.contains(r.scope.as_str()) {
            p.implied += 1;
            continue;
        }
        *p.classes.entry(class).or_default() += 1;
        let key = (
            class,
            r.reader.as_str(),
            r.kind.as_str(),
            r.reason.as_deref(),
        );
        let i = *index.entry(key).or_insert_with(|| {
            p.groups.push(Group {
                class,
                reader: r.reader.clone(),
                kind: r.kind.clone(),
                reason: r.reason.clone(),
                scopes: Vec::new(),
            });
            p.groups.len() - 1
        });
        p.groups[i].scopes.push(r.scope.clone());
    }
    let rank = |c: &str| CLASSES.iter().position(|x| *x == c);
    p.groups.sort_by(|a, b| {
        (rank(a.class), b.scopes.len(), &a.reader, &a.kind, &a.reason).cmp(&(
            rank(b.class),
            a.scopes.len(),
            &b.reader,
            &b.kind,
            &b.reason,
        ))
    });
    p.unreached = unreached;
    Ok(p)
}

#[cfg(test)]
mod tests;
