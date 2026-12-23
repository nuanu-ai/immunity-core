//! The full check: its lock, its transaction, its gather before the store and its readers.

mod accounts;
mod event_level;
mod gather;
mod machines;
mod outside;
mod places;
mod projects;
mod report;
mod software;

pub(crate) use places::watch_places;

use crate::baseline::Verdict;
use crate::contract::v1::CheckStage;
use crate::figures::now_secs;
#[cfg(debug_assertions)]
use crate::gate;
use crate::outcome::{Code, Outcome};
use crate::store::{Cause, Event, Gap, Reading, Statement, home};
use crate::unit::Unit;
use crate::{
    agent_folders, answer, baseline, checkouts, contract, covered, escaped, events, figures,
    findings, git_hooks, guarded, known, lifecycle, look, observed, open, osv, owner, secrets,
    status, store, tools, vulnerabilities, watched, watcher,
};
use event_level::read_events;
use gather::gather;
use machines::{read_servers, read_traces, resolve};
use outside::{get_catalogue, get_feeds, match_dependencies, read_feeds, read_threats};
use places::read_other_autoruns;
use projects::{read_agent_folders, read_checkouts, read_lockfiles};
use report::{needs_sentence, report};
use software::{apply_brew, read_indicators, read_integrity};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) struct Args {
    pub(crate) store: PathBuf,
    /// The name of this machine in ids.
    pub(crate) machine: String,
    /// The one place to look for brew instead of the standard places.
    pub(crate) brew: Option<PathBuf>,
    pub(crate) brew_input: Option<PathBuf>,
    /// Files the owner's read-only sweep wrote, one per server. `None`: the `sweep`
    /// folder next to the store.
    pub(crate) servers_input: Option<PathBuf>,
    /// The home folder: checkout ids are relative to it, and the ssh files are in it.
    pub(crate) home: PathBuf,
    /// The one folder to look for checkouts in instead of the home folder.
    pub(crate) checkouts_root: Option<PathBuf>,
    /// A folder of Claude Code's sessions instead of its own; other agents' stay in the home.
    pub(crate) sessions_root: Option<PathBuf>,
    /// The one place to look for tailscale instead of the usual ones.
    pub(crate) tailscale: Option<PathBuf>,
    /// The `dscl` to read the accounts with instead of the system's (`accounts.rs`).
    pub(crate) dscl: Option<PathBuf>,
    pub(crate) crontab: Option<PathBuf>,
    pub(crate) security: Option<PathBuf>,
    /// A saved copy of the threat catalogue to read instead of fetching it.
    pub(crate) threats_input: Option<PathBuf>,
    /// Saved archives of the vulnerability data to read instead of fetching them: crates.io's,
    /// npm's, PyPI's and Go's.
    pub(crate) osv_crates_input: Option<PathBuf>,
    pub(crate) osv_npm_input: Option<PathBuf>,
    pub(crate) osv_pypi_input: Option<PathBuf>,
    pub(crate) osv_go_input: Option<PathBuf>,
    /// The curl to fetch the catalogue and the vulnerability data with instead of the system's.
    pub(crate) curl: Option<PathBuf>,
    /// The folder that `/Library` and `/etc` are resolved under for watched places: `/`
    /// unless a test gives another.
    pub(crate) system_root: PathBuf,
    /// The list of indicators. `None`: `indicators.json` next to the store.
    pub(crate) indicators: Option<PathBuf>,
    /// The form of the status it answers with once the check finished; the report line and
    /// the table of watched places for a person.
    pub(crate) form: answer::Form,
    /// Debug-only gate (`--test-gate <point>=<dir>`), absent in release builds.
    #[cfg(debug_assertions)]
    pub(crate) test_gate: Option<gate::Gate>,
}

/// Makes the store's folder, or says which folder could not be made: the error alone names
/// no path.
pub(crate) fn store_folder(folder: &Path) -> Result<(), String> {
    std::fs::create_dir_all(folder)
        .map_err(|e| format!("cannot make the store's folder {}: {e}", folder.display()))
}

/// The run lock for a full check, waiting up to `wait` for a reading or a command that holds the
/// store. The check holds the downloads, so whoever still holds the lock after the wait is a
/// reading or a command: the skip `run_lock_held`, asked again soon.
fn take_store(store: &Path, wait: std::time::Duration) -> Result<std::fs::File, Box<dyn Error>> {
    Ok(store::lock_run_waiting(store, wait)?.ok_or(Outcome::new(Code::RunLockHeld, ""))?)
}

/// Checks that `tx`'s store still holds `expected` as its `store_id` (when given) and returns its
/// `store_id`. Refuses with `Code::Moved` when another store stands at the path, so a check writes
/// neither `run_started` nor downloads fetched against an earlier store into a replacement store.
fn same_store(tx: &rusqlite::Transaction, expected: Option<&str>) -> Result<String, Outcome> {
    let actual = store::id(tx).map_err(Outcome::from)?;
    if let Some(expected) = expected
        && actual != expected
    {
        return Err(Outcome::new(
            Code::Moved,
            "the store was replaced while the check ran; run the check again",
        ));
    }
    Ok(actual)
}

/// Verifies `expected` (when the store existed at first open) and records `run_started` in the
/// same transaction, returning the store's id.
fn start_run(
    tx: &rusqlite::Transaction,
    expected: Option<&str>,
    at: i64,
    run_id: &str,
) -> Result<String, Box<dyn Error>> {
    let id = same_store(tx, expected)?;
    store::journal_note(tx, at, run_id, "run_started", "")?;
    Ok(id)
}

/// Runs every reader and commits the run.
pub(crate) fn run(args: &Args) -> Result<(), Box<dyn Error>> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let at = now.as_secs() as i64;
    let run_id = format!("{}-{:09}", now.as_secs(), now.subsec_nanos());

    // Raw input is kept next to the store so that the store can be rebuilt from it.
    let home = home(&args.store);
    store_folder(&home)?;
    // The vulnerability data and the threat catalogue are asked for before the run lock is
    // taken, so that a download of minutes holds up no watcher's reading and no status. What
    // is asked comes from the feeds' own readings only, read first from the store opened to
    // read. A second run stops here, at the lock on the downloads, and writes nothing.
    // A store this build cannot use is refused before anything is written next to it.
    let (read_only, opened_id) = match store::exists(&args.store)? {
        true => {
            let conn = store::open_read_only(&args.store)?;
            let id = store::id(&conn)?;
            (Some(conn), Some(id))
        }
        false => (None, None),
    };
    let _fetching = osv::lock_fetch(&home)
        .map_err(|e| format!("cannot write in the store's folder {}: {e}", home.display()))?
        .ok_or(Outcome::new(Code::CheckRunning, ""))?;
    let mut check = osv::lock_check(&home, &run_id)?;
    // The check has started, downloads and all: its start is written now, under the run lock
    // for that write alone, so that a status says from the first minute when it started.
    let started_id = store::write(&args.store, store::CHECK_WAIT, store::open_or_make, |tx| {
        start_run(tx, opened_id.as_deref(), at, &run_id)
    })?;
    check.stage(CheckStage::Downloading, now_secs());
    let mut feeds = get_feeds(read_only.as_ref(), args, &home, at)?;
    let catalogue = get_catalogue(read_only.as_ref(), args)?;
    drop(read_only);
    osv::prepare_all(
        &mut feeds,
        &args.store,
        &home,
        osv::PREPARE_BUDGET,
        #[cfg(debug_assertions)]
        args.test_gate.as_ref(),
    )?;
    check.stage(CheckStage::Packages, now_secs());
    let gathered = gather(args)?;
    #[cfg(debug_assertions)]
    if let Some(gate) = &args.test_gate {
        gate.wait("after-gather")?;
    }
    // Held until the run returns. Whoever holds it now is a reading or a command, waited out.
    let _lock = take_store(&args.store, store::CHECK_WAIT)?;
    check.hold_store();
    let mut conn = store::open(&args.store)?;

    let tx = conn.transaction()?;
    same_store(&tx, Some(&started_id))?;
    // The store keeps this Mac's id; its name now is kept beside it.
    let machine = store::this_mac(&tx, &args.machine)?;
    store::put_entity(&tx, &machine)?;
    let mut run = Run {
        tx: &tx,
        home: &home,
        run_id: &run_id,
        at,
        machine: &machine,
        notes: Vec::new(),
        readers: 0,
        settle: Settle::default(),
    };
    apply_brew(&mut run, args, gathered.brew)?;
    let servers = args.servers_input.clone();
    read_servers(&mut run, servers.as_deref())?;
    check.stage(CheckStage::Projects, now_secs());
    // Where the walk starts, made real once: the walk and whether the run is a full check
    // (`narrowed`) both rest on it.
    let start = checkouts::start(args.checkouts_root.as_deref(), &args.home);
    let (walked, walk_failure, not_told) = read_checkouts(&mut run, args, &start)?;
    let from_agents = read_agent_folders(
        &mut run,
        args,
        agent_folders::LOOK_LIMIT,
        gathered.session_cursors,
    )?;
    let any_checkouts = walked.is_some() || !from_agents.is_empty();
    // One checkout found by both readers is read once.
    let mut found = walked.unwrap_or_default();
    let known: BTreeSet<String> = found.iter().map(|c| c.rel.clone()).collect();
    found.extend(from_agents.into_iter().filter(|c| !known.contains(&c.rel)));
    check.stage(CheckStage::Lockfiles, now_secs());
    let used_walks = if any_checkouts {
        read_lockfiles(&mut run, args, &found, gathered.lockfiles)?
    } else {
        BTreeMap::new()
    };
    check.stage(CheckStage::Places, now_secs());
    let parsed = &mut git_hooks::Parsed::default();
    let (mut watched, mut opened) = watch_places(
        &mut run,
        args,
        &found,
        None,
        walk_failure,
        parsed,
        Some(gathered.crontab),
    )?;
    // What was set aside as no longer read, by this run or by a watcher since the last run's
    // line, is said once, here: a watcher's own line is not where a person is told.
    let set_aside = lifecycle::set_aside(run.tx, run.run_id, Some(watched::READER))?;
    if set_aside > 0 {
        run.notes.push(format!(
            "No longer read by this version: what no row of its table of autorun points \
             names, {} set aside and not counted as removed.",
            figures::counted(set_aside as i64, "fact", "facts")
        ));
    }
    read_other_autoruns(&mut run, &args.home, &found, walk_failure)?;
    check.stage(CheckStage::Software, now_secs());
    let mut changed = read_integrity(&mut run, args, gathered.software)?;
    changed.extend(read_indicators(
        &mut run,
        args,
        &found,
        walk_failure,
        &not_told,
        &used_walks,
    )?);
    for (reader, domain, answer) in gathered.trust {
        if let Some(change) = read_trust(&mut run, reader, domain, answer)? {
            changed.push(change);
        }
    }
    opened += findings::detect(run.tx, run.run_id, run.at, &changed)?;
    opened += accounts::read_accounts(&mut run, gathered.accounts)?;
    check.stage(CheckStage::Events, now_secs());
    opened += read_events(&mut run, args, gathered.tidy_job)?;
    read_traces(&mut run, args)?;
    opened += settled(&mut run, &mut watched)?;
    check.stage(CheckStage::Saving, now_secs());
    resolve(&mut run)?;
    read_threats(&run, catalogue)?;
    read_feeds(&run, args, feeds)?;
    opened += match_dependencies(&run)?;
    // A mark that ended is judged after the last matcher: one on a package that left in this
    // check opens now, as a read of the finding says it is (`findings::detect`).
    findings::detect(run.tx, run.run_id, run.at, &[])?;
    let narrowed = narrowed(&start);
    if let Some(what) = &narrowed {
        run.notes
            .push(format!("Not a full check: {}.", escaped::whole(what)));
    }

    // What the line counts is read back from what the run wrote, by the code `immunity status`
    // reads it with after the run.
    let mark = store::RunMark {
        id: run_id.clone(),
        started_at: at,
        finished_at: None,
    };
    // The data is judged current or not at one time for the whole line, as an answer judges it.
    let judged = now_secs();
    let latest = covered::latest_coverage(&tx)?;
    let groups = store::machine_groups(&tx)?;
    let standing = owner::standing_with(&tx, Some(&groups), None)?;
    let counts = watched::counts(&tx)?;
    let lacks = covered::lacks_of(&tx, &latest)?;
    let affecting = vulnerabilities::affecting(&tx)?;
    let summary = status::summary_with(
        &tx,
        mark,
        &home,
        judged,
        status::SummaryCache {
            latest: &latest,
            groups: &groups,
            standing: &standing,
            counts: &counts,
            lacks: &lacks,
            affecting: &affecting,
        },
    )?;
    // What needs a look is counted by the code `immunity status` counts it with, at the run's time.
    let problems = status::problems(&tx, &latest)?;
    let needs = findings::needs(&tx, at)?;
    // What is not covered is one clause, never a count of things to look at, with the event level
    // as `immunity status` serves it.
    let failed = watcher::failures(&tx, &watcher::Lock::read(&home))?;
    let level = events::served(&tx, watcher::events_failed(&failed), at)?;
    let catalogue = summary.catalogue.as_ref();
    let not_covered = covered::not_covered_at_with(
        &tx,
        &latest,
        &problems,
        catalogue,
        level.as_ref(),
        judged,
        covered::NotCoveredCache {
            lacks: Some(&lacks),
            vulnerabilities: Some(&summary.vulnerabilities),
            ..Default::default()
        },
    )?;
    let mut said = needs_sentence(needs.items.len(), opened);
    if let Some(clause) = covered::clause(&not_covered) {
        said.push(' ');
        said.push_str(&clause);
    }
    let line = report(run.readers, &run.notes, &summary, &said);
    store::journal_note(&tx, at, &run_id, "report", &line)?;
    if let Some(what) = &narrowed {
        store::journal_note(&tx, at, &run_id, "run_narrowed", what)?;
    }
    // The time the run finished, so that its start and its end are both in the journal.
    store::journal_note(&tx, now_secs(), &run_id, "run_finished", "")?;
    tx.commit()?;
    // The readings no page or answer asks for one by one any more are folded, under the run
    // lock still held; what the run did is committed, whatever comes of that.
    store::tidy(&conn);
    #[cfg(debug_assertions)]
    if let Some(gate) = &args.test_gate {
        gate.write_counts();
    }
    Ok(())
}

/// Each domain has its own coverage. Nothing trusted is a live fact too, the checksum of an
/// empty answer, so the first successful reading is always an addition and every later
/// difference is a change.
fn read_trust(
    run: &mut Run,
    reader: &str,
    domain: &str,
    answer: gather::GatheredValue<watched::ToolReading>,
) -> Result<Option<observed::Observed>, Box<dyn Error>> {
    use watched::ToolReading;
    let reading = Reading {
        reader,
        scope: run.machine,
        kind: watched::TRUST,
        run_id: run.run_id,
        at: run.at,
        observed_at: answer.observed_at,
    };
    run.readers += 1;
    let object = match answer.value {
        ToolReading::Digest(digest) => digest,
        ToolReading::Absent(_) => watched::hash(&[]),
        ToolReading::Failed(why) => {
            let whose = findings::place(&format!("trust:{}/{domain}", run.machine), None);
            let reason = format!("security dump-trust-settings {whose} {why}");
            run.apply(
                &reading,
                "observed",
                "none",
                Some(&reason),
                &Gap::failed(None),
                &[],
            )?;
            run.notes
                .push(not_read_note("Trusted certificates", &reason));
            return Ok(None);
        }
    };
    // The raw copy is the checksum alone: the answer names certificates and is never kept.
    let raw_file = run.keep_raw(reader, &format!("{reader}.txt"), object.as_bytes())?;
    let fact = Statement {
        subject: format!("trust:{}/{domain}", run.machine),
        predicate: "has_digest",
        object,
        source_ref: format!("{raw_file}:1"),
    };
    let applied = Applied {
        completeness: "full",
        reason: None,
        gap: &Gap::default(),
        compared: "full",
    };
    let (events, _) = run.apply_judged(
        &reading,
        &applied,
        &[("observed", &fact)],
        &|_| true,
        &mut |e| {
            Ok(if e.kind == "added" {
                Verdict::Baseline
            } else {
                Verdict::Change
            })
        },
    )?;
    Ok(events
        .into_iter()
        .find(|(_, v)| *v == Verdict::Change)
        .map(|(e, _)| observed::Observed {
            change: "changed",
            place: watched::TRUST.into(),
            file: e.subject,
        }))
}

/// What a run was told not to read of what a full check reads, `None` for a full check
/// (`store::FULL_CHECKS`). A checkouts root other than the home folder, made real, leaves the
/// rest of the home folder's projects unlooked for, and what the store knew outside it is kept
/// unread. Every other root and input stands in for a source whole, as an invented home does,
/// and its reader reads all of it.
fn narrowed(start: &checkouts::Start) -> Option<String> {
    (start.root != start.real_home).then(|| {
        format!(
            "projects were looked for only in {}, not in the whole home folder",
            start.root.display()
        )
    })
}

/// One run in progress: where it writes and what it has seen so far.
pub(crate) struct Run<'a> {
    pub(crate) tx: &'a rusqlite::Transaction<'a>,
    pub(crate) home: &'a Path,
    pub(crate) run_id: &'a str,
    pub(crate) at: i64,
    /// This machine's id.
    pub(crate) machine: &'a str,
    /// Sentences for the end of the report line: inputs that were not there.
    pub(crate) notes: Vec<String>,
    /// Readers that had input to read.
    pub(crate) readers: usize,
    /// What the run decides once, after its last reader.
    pub(crate) settle: Settle,
}

/// Every difference a reading made with its verdict, and what it held back (`Run::apply_judged`).
type Judged = (Vec<(Event, Verdict)>, Vec<lifecycle::Held>);

/// What a run decides once, after its last reader (`Run::settle`), kept in memory for that run
/// alone: whether a thing a reading no longer places is gone, with what was read inside it.
#[derive(Default)]
pub(crate) struct Settle {
    /// What the watched places reader placed when the run began, as subject and the kind of
    /// the reading (`lifecycle::placements`).
    pub(super) at_start: BTreeSet<[String; 2]>,
    /// Each thing whose `located_on` a reading retracted, with that reading's reader, scope and
    /// kind.
    candidates: Vec<([String; 3], String)>,
    /// Each `watched_as` a reading retracted, with that reading: journaled once it is known
    /// whether a reading of its kind still places it.
    departures: Vec<([String; 3], Event)>,
    /// Earlier collector jobs whose removal is journaled without a finding.
    replaced_daemons: BTreeSet<String>,
}

impl Run<'_> {
    /// Writes one reading's statements and coverage and moves it through the lifecycle.
    pub(super) fn apply(
        &mut self,
        r: &Reading,
        basis: &str,
        completeness: &str,
        reason: Option<&str>,
        gap: &Gap,
        statements: &[Statement],
    ) -> rusqlite::Result<()> {
        let with_basis: Vec<(&str, &Statement)> = statements.iter().map(|s| (basis, s)).collect();
        self.apply_each(r, completeness, reason, gap, &with_basis)
    }

    /// The same, for statements that each have their own basis.
    pub(super) fn apply_each(
        &mut self,
        r: &Reading,
        completeness: &str,
        reason: Option<&str>,
        gap: &Gap,
        statements: &[(&str, &Statement)],
    ) -> rusqlite::Result<()> {
        let reading = Applied {
            completeness,
            reason,
            gap,
            compared: completeness,
        };
        self.apply_judged(r, &reading, statements, &|_| true, &mut |_| {
            Ok(Verdict::Change)
        })?;
        Ok(())
    }

    /// The same, for a reading of where checkouts are: a checkout found is judged as
    /// `baseline::found_checkout` says, and one that is gone is a change.
    pub(super) fn apply_found(
        &mut self,
        r: &Reading,
        basis: &str,
        reading: &Applied,
        statements: &[Statement],
    ) -> rusqlite::Result<()> {
        let with_basis: Vec<(&str, &Statement)> = statements.iter().map(|s| (basis, s)).collect();
        let (tx, run_id) = (self.tx, r.run_id);
        let prefix = format!("checkout:{}/", self.machine);
        self.apply_judged(r, reading, &with_basis, &|_| true, &mut |e| match (
            e.kind,
            e.subject.strip_prefix(&prefix),
        ) {
            ("added", Some(rel)) => baseline::found_checkout(tx, run_id, rel),
            _ => Ok(Verdict::Change),
        })?;
        Ok(())
    }

    /// The same, judging each difference before it is journaled (`baseline.rs`): one that is
    /// not a change is journaled as a first reading. What was there and `may_go` says the
    /// reading does not cover is held back as it was. Returns every difference with its
    /// verdict, and what was held back.
    pub(super) fn apply_judged(
        &mut self,
        r: &Reading,
        a: &Applied,
        statements: &[(&str, &Statement)],
        may_go: &dyn Fn(&str) -> bool,
        judge: &mut dyn FnMut(&Event) -> rusqlite::Result<Verdict>,
    ) -> rusqlite::Result<Judged> {
        self.apply_noted(r, a, statements, may_go, judge, &|_| None)
    }

    /// As `apply_judged`, with an optional journal note (`note_for`) for a difference judged as a
    /// change (`Verdict::Change`).
    pub(super) fn apply_noted(
        &mut self,
        r: &Reading,
        a: &Applied,
        statements: &[(&str, &Statement)],
        may_go: &dyn Fn(&str) -> bool,
        judge: &mut dyn FnMut(&Event) -> rusqlite::Result<Verdict>,
        note_for: &dyn Fn(&Event) -> Option<&'static str>,
    ) -> rusqlite::Result<Judged> {
        if a.compared != "none" {
            for (basis, s) in statements {
                store::put_draft(self.tx, r, basis, s)?;
            }
        }
        store::put_coverage(self.tx, r, a.completeness, a.reason, a.gap)?;
        let of = || [r.reader, r.scope, r.kind].map(str::to_string);
        let (events, held) = lifecycle::promote(self.tx, r, a.compared, may_go)?;
        let mut out = Vec::new();
        for e in events {
            let verdict = judge(&e)?;
            match (e.kind, e.predicate.as_str()) {
                ("removed", "watched_as") => self.settle.departures.push((of(), e.clone())),
                ("added", "watched_as") if self.placed_at_start(r, &e.subject)? => {
                    let note = Some(watched::HOOK_ALREADY_WATCHED);
                    store::journal_event(self.tx, r, &e, note)?;
                }
                _ => {
                    let note = verdict.text().or_else(|| note_for(&e));
                    store::journal_event(self.tx, r, &e, note)?;
                }
            }
            if (e.kind, e.predicate.as_str()) == ("removed", "located_on") {
                self.settle.candidates.push((of(), e.subject.clone()));
            }
            out.push((e, verdict));
        }
        Ok((out, held))
    }

    /// Whether a reading of `r`'s kind placed `subject` when the run began: one of another
    /// scope, as another checkout's reading of a hook, since `r` adds it to its own. Whatever
    /// comes of that placement in this run, the thing is not new. Only with the bytes it had
    /// then: content another reading of this run already found changed is told here.
    pub(super) fn placed_at_start(&self, r: &Reading, subject: &str) -> rusqlite::Result<bool> {
        let placed = (self.settle.at_start).contains(&[subject, r.kind].map(str::to_string));
        let changed = "SELECT EXISTS (SELECT 1 FROM journal
             WHERE run_id = ?1 AND subject = ?2 AND predicate = 'has_content')";
        let changed = || {
            self.tx
                .query_row(changed, [self.run_id, subject], |r| r.get(0))
        };
        Ok(placed && !changed()?)
    }

    /// Decides once, after the run's last reader, what each reading's retraction of a thing's
    /// place means (`lifecycle.rs`): a thing nothing places any more goes, with what was read
    /// inside it, whatever order the readers came in. A watched entry is gone unless a reading
    /// of its kind still places it, as another checkout's reading of the same hook. Returns the
    /// rows of what is gone and what the rules look at.
    fn settle(&mut self) -> rusqlite::Result<(Rows, Vec<observed::Observed>)> {
        let settle = std::mem::take(&mut self.settle);
        let (tx, run_id, at) = (self.tx, self.run_id, self.at);
        fn of<'a>([reader, scope, kind]: &'a [String; 3], run_id: &'a str, at: i64) -> Reading<'a> {
            let observed_at = at;
            Reading {
                reader,
                scope,
                kind,
                run_id,
                at,
                observed_at,
            }
        }
        let reading = |r| of(r, run_id, at);
        for (of, subject) in &settle.candidates {
            lifecycle::retract_inside(tx, &reading(of), subject)?;
        }
        let (mut rows, mut seen, mut gone) = (Rows::new(), Vec::new(), BTreeSet::new());
        for (of, e) in &settle.departures {
            let r = reading(of);
            let still = lifecycle::placed(tx, &e.subject, Some(r.kind))?;
            store::journal_event(tx, &r, e, still.then_some(watched::HOOK_STILL_ACTIVE))?;
            let place = e.old.clone().unwrap_or_default();
            if still || !gone.insert((&e.subject, place.clone())) {
                continue;
            }
            watched::content_gone(tx, &r, &e.subject)?;
            rows.push(["gone"]);
            if settle.replaced_daemons.contains(&e.subject) {
                continue;
            }
            let file = e.subject.clone();
            seen.push(observed::Observed {
                change: "gone",
                place,
                file,
            });
        }
        Ok((rows, seen))
    }

    /// Saves raw input unless it equals the last saved copy of the same input, and returns
    /// the path that assertions point at, relative to the store's folder.
    pub(super) fn keep_raw(
        &self,
        reader: &str,
        input: &str,
        bytes: &[u8],
    ) -> Result<String, Box<dyn Error>> {
        if let Some(path) = store::last_raw(self.tx, reader, input)?
            && open::read(&self.home.join(&path), open::Reach::Own, open::UNCAPPED)
                .is_ok_and(|saved| saved == bytes)
        {
            return Ok(path);
        }
        let path = format!("raw/{}/{input}", self.run_id);
        let file = self.home.join(&path);
        if let Some(dir) = file.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&file, bytes)?;
        store::set_raw(self.tx, reader, input, &path, self.run_id)?;
        Ok(path)
    }
}

/// A tool this version looks for at fixed places and did not find there. With nothing its
/// reader wrote in force in the store, it is not installed: read in full, nothing there. With
/// facts its reader wrote still in force, an earlier check read it from somewhere this version
/// does not look: the reading is `none`, its reason names the places looked and says it was
/// read before, and the facts are kept. The store decides, not the caller's environment, so the
/// answer is the same whoever starts the check. Returns whether it was lost sight of.
pub(super) fn tool_not_found(
    run: &mut Run,
    reading: &Reading,
    basis: &str,
    absent: &str,
    name: &str,
    places: &[String],
) -> rusqlite::Result<bool> {
    let held: bool = run.tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM assertion
                        WHERE layer = 'live' AND reader = ?1 AND scope = ?2 AND kind = ?3)",
        rusqlite::params![reading.reader, reading.scope, reading.kind],
        |r| r.get(0),
    )?;
    if !held {
        run.apply(reading, basis, "full", Some(absent), &Gap::default(), &[])?;
        return Ok(false);
    }
    let reason = format!("{name}{}{}", tools::READ_BEFORE, places.join(", "));
    run.apply(
        reading,
        basis,
        "none",
        Some(&reason),
        &tools::lost(places),
        &[],
    )?;
    // The places are names of places, never cut: written as the contract writes a name, so no
    // backslash in one reads as a mark in the run's line (`escaped::whole`).
    let shown: Vec<String> = places.iter().map(|p| escaped::whole(p)).collect();
    run.notes.push(format!(
        "{name}{}{}; what was read from it is kept, not counted as removed.",
        tools::READ_BEFORE,
        shown.join(", ")
    ));
    Ok(true)
}

/// What the run's line says of a source that could not be read: the reason cut on its own.
pub(super) fn not_read_note(what: &str, reason: &str) -> String {
    format!("{what} could not be read: {}.", secrets::said(reason))
}

/// Adds to `look` as failed what the latest earlier reading of `reading`'s reader, scope and kind
/// failed to read at a path `outside` says this run did not look at, with the error and what
/// the source said then; whether there was any. What a reading did not read keeps what was
/// known of it, its failure included. Called before the reading is written, so the latest is
/// an earlier one; the readings it serves name whole files and folders.
pub(super) fn carry_failed(
    tx: &rusqlite::Connection,
    reading: &Reading,
    look: &mut look::Look,
    outside: impl Fn(&str) -> bool,
) -> rusqlite::Result<bool> {
    let failed: Vec<(String, Option<i32>, Option<String>)> = tx
        .prepare(&format!(
            "SELECT path, errno, said FROM coverage_unread
             WHERE coverage = {}
               AND cause = 'failed' AND path IS NOT NULL",
            store::latest_id_of("?1", "?2", "?3")
        ))?
        .query_map(
            rusqlite::params![reading.reader, reading.scope, reading.kind],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?
        .collect::<rusqlite::Result<_>>()?;
    let mut any = false;
    for (path, errno, said) in failed.into_iter().filter(|(path, ..)| outside(path)) {
        // Kept in the store's form, it is the source's words again (`contract::unescape`).
        let why = said.as_deref().map_or_else(String::new, contract::unescape);
        look.not_looked_at(Unit::whole(path), errno, why);
        any = true;
    }
    Ok(any)
}

/// `not_looked_into` for a reader that seldom meets a guarded folder: written when it did,
/// and once more when it no longer does, so that what the latest run did is what is said. Only
/// the reader's latest reading of this machine counts, the one this writes over.
pub(super) fn not_looked_into_when_met(
    run: &mut Run,
    reader: &'static str,
    folders: &[PathBuf],
    home: &Path,
) -> rusqlite::Result<()> {
    not_looked_into_when_met_at(run, reader, folders, home, run.at)
}

pub(super) fn not_looked_into_when_met_at(
    run: &mut Run,
    reader: &'static str,
    folders: &[PathBuf],
    home: &Path,
    observed_at: i64,
) -> rusqlite::Result<()> {
    let held: bool = run.tx.query_row(
        &format!(
            "SELECT EXISTS (SELECT 1 FROM coverage WHERE id = {} AND completeness != 'full')",
            store::latest_id_of("?1", "?2", "?3")
        ),
        rusqlite::params![reader, run.machine, guarded::KIND],
        |r| r.get(0),
    )?;
    if folders.is_empty() && !held {
        return Ok(());
    }
    not_looked_into_at(run, reader, folders, home, observed_at)
}

/// The reading of what a reader did not look into because macOS would have asked the owner's
/// permission: none, with the folders named, or full when it entered none of them.
pub(super) fn not_looked_into(
    run: &mut Run,
    reader: &'static str,
    folders: &[PathBuf],
    home: &Path,
) -> rusqlite::Result<()> {
    not_looked_into_at(run, reader, folders, home, run.at)
}

fn not_looked_into_at(
    run: &mut Run,
    reader: &'static str,
    folders: &[PathBuf],
    home: &Path,
    observed_at: i64,
) -> rusqlite::Result<()> {
    let (run_id, machine) = (run.run_id.to_string(), run.machine.to_string());
    let reading = Reading {
        reader,
        scope: &machine,
        kind: guarded::KIND,
        run_id: &run_id,
        at: run.at,
        observed_at,
    };
    if folders.is_empty() {
        return run.apply(&reading, "observed", "full", None, &Gap::default(), &[]);
    }
    let shown: Vec<String> = folders.iter().map(|g| guarded::shown(g, home)).collect();
    let reason = format!("{}{}", guarded::NOT_LOOKED_INTO, shown.join(", "));
    let gap = guarded::gap(folders, home);
    run.apply(&reading, "observed", "none", Some(&reason), &gap, &[])
}

/// How one reading is written: its coverage, and how its statements are compared with what is
/// live. A reading of which entries are there is compared as a whole reading even when some of
/// its units could not be read, since what it knew of those is held back (`may_go`): what is
/// gone from a unit read in full is then gone.
pub(super) struct Applied<'a> {
    pub(super) completeness: &'a str,
    pub(super) reason: Option<&'a str>,
    pub(super) gap: &'a Gap,
    pub(super) compared: &'a str,
}

/// Watched-place change tags counted by the watcher (`"new"`, `"changed"`, `"gone"`).
pub(crate) type Rows = Vec<[&'static str; 1]>;

/// A reading of this machine over its checkouts speaks only for the checkouts it looked into.
/// What the store holds about the others, in a folder macOS asks permission for, outside the
/// folder a run was pointed at, or not checked, is kept as it was: read as gone by one
/// reading, it would be read as new by the next, a finding about every project there.
pub(super) struct Visited {
    /// The checkouts the store holds on this machine, by their path as ids name them.
    pub(super) held: BTreeSet<String>,
    /// The checkouts the reading looked into.
    pub(super) looked: BTreeSet<String>,
    /// Whether checkouts were ever looked for on this machine, by this run or before it.
    pub(super) looked_for: bool,
}

impl Visited {
    pub(super) fn of(
        tx: &rusqlite::Transaction,
        machine: &str,
        looked: &[checkouts::Checkout],
    ) -> rusqlite::Result<Visited> {
        let held = store::live_checkouts(tx, machine, None)?;
        let looked_for = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM coverage WHERE scope = ?1 AND reader IN (?2, ?3))",
            rusqlite::params![machine, checkouts::READER, agent_folders::READER],
            |r| r.get(0),
        )?;
        Ok(Visited {
            held,
            looked: looked.iter().map(|c| c.rel.clone()).collect(),
            looked_for,
        })
    }

    /// Why a reading over this machine's checkouts is not whole, with its cause: the walk that
    /// finds them failed, or checkouts the store holds were not looked into.
    pub(super) fn missed<'a>(&self, walk_failure: Option<&'a str>) -> Option<(&'a str, Cause)> {
        let omitted = !self.held.is_subset(&self.looked);
        walk_failure
            .map(|why| (why, Cause::Failed))
            .or(omitted.then_some(("known checkouts were not looked into", Cause::NotGiven)))
    }

    /// The checkout a path as ids name it belongs to: the deepest one the store holds or the
    /// reading looked into whose folder holds it.
    pub(super) fn owner(&self, path: &str) -> Option<&String> {
        (self.held.iter().chain(&self.looked))
            .filter(|rel| known::within(path, rel))
            .max_by_key(|rel| rel.len())
    }
}

/// Settles the run (`Run::settle`): the rows of what is gone join `rows`, and the rules raise
/// what they find in it. Returns how many findings it opened.
pub(crate) fn settled(run: &mut Run, rows: &mut Rows) -> rusqlite::Result<usize> {
    let (gone, seen) = run.settle()?;
    rows.extend(gone);
    findings::detect(run.tx, run.run_id, run.at, &seen)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common;
    use crate::lockfiles;
    use crate::not_run;
    use crate::outcome::{self, EXIT_STORE};

    #[test]
    fn a_check_waits_out_whoever_holds_the_store_past_two_seconds_and_else_is_the_skip_run_lock_held()
     {
        // A reading or a verdict holds the run lock, no watcher among them. The check waits for
        // it longer than a command waits; when it still cannot take the store, it is the skip
        // that says a check or a command writes, never a failed check.
        let dir = std::env::temp_dir().join(format!(
            "immunity-take-store-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let held = std::fs::File::open(&dir).unwrap();
        held.lock().unwrap();
        let store = dir.join("store.db");
        let held_long = take_store(&store, std::time::Duration::ZERO).unwrap_err();
        let (error, exit) = not_run(&*held_long);
        assert_eq!(exit, 4);
        assert_eq!(error.outcome.as_deref(), Some("run_lock_held"));
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(std::time::Duration::from_secs(3));
                crate::common::release(held);
            });
            assert!(take_store(&store, std::time::Duration::from_secs(10)).is_ok());
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn whether_the_folders_macos_asks_permission_for_are_said_again_rests_on_this_machines_own_latest_reading()
     {
        // A reader that seldom meets such a folder writes its reading again when it met one or
        // when its latest reading of this machine named one. A reading of the same reader and
        // kind under another machine, newer or not, decides nothing about this one.
        let dir = crate::common::Scratch::new("guarded-this-machine");
        let home = dir.join("home");
        let folder = home.join("Documents");
        let mut conn = store::open_or_make(&dir.join("store.db")).unwrap();
        let tx = conn.transaction().unwrap();
        let (mac, other) = ("machine:mac", "machine:other");
        for machine in [mac, other] {
            store::put_entity(&tx, machine).unwrap();
        }
        let reader = lockfiles::READER;
        let write = |machine: &str, run_id: &str, folders: &[PathBuf], when_met: bool| {
            let mut run = Run {
                tx: &tx,
                home: &dir,
                run_id,
                at: 1,
                machine,
                notes: Vec::new(),
                readers: 0,
                settle: Settle::default(),
            };
            if when_met {
                not_looked_into_when_met(&mut run, reader, folders, &home).unwrap();
            } else {
                not_looked_into(&mut run, reader, folders, &home).unwrap();
            }
        };
        let latest_of_mac = || -> (String, String) {
            tx.query_row(
                "SELECT run_id, completeness FROM coverage
                 WHERE reader = ?1 AND scope = ?2 AND kind = ?3 ORDER BY id DESC LIMIT 1",
                [reader, mac, guarded::KIND],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
        };

        // This Mac's latest reading named a folder; another machine's newer one named none.
        write(mac, "run-1", std::slice::from_ref(&folder), false);
        write(other, "run-2", &[], false);
        write(mac, "run-3", &[], true);
        assert_eq!(latest_of_mac(), ("run-3".into(), "full".into()));

        // Another machine's newer reading names a folder; this Mac's named none.
        write(other, "run-4", std::slice::from_ref(&folder), false);
        write(mac, "run-5", &[], true);
        assert_eq!(latest_of_mac(), ("run-3".into(), "full".into()));
    }

    #[test]
    fn what_a_reading_did_not_look_at_carries_the_failures_of_its_latest_reading_alone() {
        // An earlier reading failed to read `a` and the latest one failed to read `b`. A
        // reading that looks at neither carries `b` alone.
        let dir = crate::common::Scratch::new("carry-failed-latest");
        let mut conn = store::open_or_make(&dir.join("store.db")).unwrap();
        let tx = conn.transaction().unwrap();
        store::put_entity(&tx, "machine:mac").unwrap();
        let reading = Reading {
            reader: checkouts::READER,
            scope: "machine:mac",
            kind: checkouts::KIND,
            run_id: "run-1",
            at: 1,
            observed_at: 1,
        };
        for failed in ["a", "b"] {
            let mut look = look::Look::default();
            look.not_looked_at(Unit::whole(failed), Some(13), "invented".to_string());
            let gap = Gap {
                not_read: look.not_read_rows(),
                ..Gap::of(Cause::Failed)
            };
            store::put_coverage(&tx, &reading, "partial", Some("invented"), &gap).unwrap();
        }
        let mut look = look::Look::default();
        assert!(carry_failed(&tx, &reading, &mut look, |_| true).unwrap());
        let carried: Vec<&str> = look.not_read().map(|u| u.unit.path.as_str()).collect();
        assert_eq!(carried, ["b"]);
    }

    #[test]
    fn a_check_refuses_another_store_at_start_and_at_commit_and_passes_on_the_same_store() {
        let dir = common::Scratch::new("run-same-store");
        let path = dir.join("store.db");
        let mut conn = store::open_or_make(&path).unwrap();
        let first_id = store::id(&conn).unwrap();

        // Case 1: same store passes when noting the id on a fresh store (`None`), at `run_started`
        // with the first-open id, and at the commit.
        {
            let tx = conn.transaction().unwrap();
            assert_eq!(start_run(&tx, None, 100, "r0").unwrap(), first_id);
            assert_eq!(
                start_run(&tx, Some(&first_id), 101, "r1").unwrap(),
                first_id
            );
            assert_eq!(same_store(&tx, Some(&first_id)).unwrap(), first_id);
            tx.commit().unwrap();
        }
        let started_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM journal WHERE entry = 'run_started'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(started_count, 2);
        drop(conn);

        // Replace the file at `path` with another new store (different `store_id`).
        for end in ["", "-wal", "-shm"] {
            let mut p = path.as_os_str().to_os_string();
            p.push(end);
            let _ = std::fs::remove_file(PathBuf::from(p));
        }
        let mut replacement = store::open_or_make(&path).unwrap();
        let new_id = store::id(&replacement).unwrap();
        assert_ne!(new_id, first_id);

        // Case 2: another store at the `run_started` write is refused as `moved` and writes nothing.
        let start_err = {
            let tx = replacement.transaction().unwrap();
            start_run(&tx, Some(&first_id), 102, "r2").unwrap_err()
        };
        let (error, exit) = not_run(&*start_err);
        assert_eq!(exit, EXIT_STORE);
        assert_eq!(error.outcome.as_deref(), Some("moved"));
        assert_eq!(error.recovery.as_deref(), Some("retry"));
        let written: i64 = replacement
            .query_row(
                "SELECT COUNT(*) FROM journal WHERE entry = 'run_started'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(written, 0);

        // Case 3: another store at the commit is refused the same way.
        let commit_err = {
            let tx = replacement.transaction().unwrap();
            same_store(&tx, Some(&first_id)).unwrap_err()
        };
        assert_eq!(commit_err.code, Code::Moved);
        assert_eq!(commit_err.code.recovery(), Some(outcome::Recovery::Retry));
        assert!(
            commit_err.detail.contains("replaced while the check ran")
                && commit_err.detail.contains("run the check again"),
            "{}",
            commit_err.detail
        );
        let (error, exit) = not_run(&commit_err);
        assert_eq!(exit, EXIT_STORE);
        assert_eq!(error.outcome.as_deref(), Some("moved"));
        assert_eq!(error.recovery.as_deref(), Some("retry"));
        assert!(
            error
                .detail_text
                .as_deref()
                .is_some_and(|d| d.contains("replaced while the check ran")),
            "{error:?}"
        );
    }
}
