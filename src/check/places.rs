//! Watched places and other autoruns.

use super::{Applied, Args, Rows, Run, Visited, not_looked_into_when_met};
use crate::baseline::Verdict;
use crate::event_log::files::{COLLECTOR_PLIST, EARLIER_PLISTS};
use crate::store::{Cause, Event, Gap, Lack, Reading, Statement};
use crate::unit::Unit;
use crate::{
    autorun, baseline, checkouts, closed, events, figures, findings, git_hooks, guarded, lifecycle,
    look, observed, progress, store, targets, watched, worktrees,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::error::Error;
use std::path::{Path, PathBuf};

/// One reading of which entries a kind of place holds in one scope.
struct Placed {
    scope: String,
    watched_as: &'static str,
    kind: String,
    look: look::Look,
    /// Why the checkout's hooks were not looked at where they were: its `.git` is a file, or
    /// the checkout itself is no longer a folder there.
    elsewhere: Option<String>,
    /// Whether that is because `.git` is a file: a worktree or a submodule, which may be new.
    git_file: bool,
    /// The completeness, reason and cause the reading says, where its reader gives them.
    coverage: Option<(&'static str, Option<String>, Option<Cause>)>,
    /// The checkouts it looks into, by their paths as ids name them: the one whose hooks it
    /// reads, or every checkout for a reading over checkouts.
    checkouts: Vec<String>,
}

impl Placed {
    /// The checkout whose hooks Git's configuration told, when this reading read what it told,
    /// as only a reading of a checkout's hooks does (`watched::look_checkout`).
    fn told(&self) -> Option<&String> {
        (self.checkouts.first())
            .filter(|c| self.look.read_units().contains(&watched::hooks_told(c)))
    }
}

/// The reading of a checkout's hooks that were not looked at where they are, and why: it read
/// nothing, and covers nothing.
fn elsewhere(cause: Cause, why: String) -> (look::Look, Option<String>) {
    let mut look = look::Look::default();
    look.short(cause, why.clone());
    look.unplaced();
    (look, Some(why))
}

/// Reads the watched places, moves what they hold through the lifecycle and raises what the
/// rules find, all in the run's transaction. `immunity run` calls it among the other readers; a
/// small run of the watched places alone calls it with nothing else, and with `only` the
/// readings, by scope and kind, that a change touched. Returns a row for
/// each change and how many findings it opened.
///
/// `crontab` is the account's cron table as a full check gathered it before the store was
/// taken (`watched::crontab`). A watcher brings none, and the kind keeps the coverage of the
/// full check that last read it.
pub(crate) fn watch_places(
    run: &mut Run,
    args: &Args,
    checkouts: &[checkouts::Checkout],
    only: Option<&BTreeSet<watched::Reading>>,
    walk_failure: Option<&str>,
    parsed: &mut git_hooks::Parsed,
    crontab: Option<look::Look>,
) -> Result<(Rows, usize), Box<dyn Error>> {
    let (rows, seen) = read_watched(run, args, checkouts, only, walk_failure, parsed, crontab)?;
    let mut opened = findings::detect(run.tx, run.run_id, run.at, &seen)?;
    targets::evidence(run.tx, run.run_id)?;
    opened += usize::from(findings::first_read(
        run.tx,
        run.run_id,
        run.at,
        run.machine,
    )?);
    Ok((rows, opened))
}

/// Reads the watched places of this machine and the hooks of every checkout the run holds.
/// Which entries a place holds is one reading per kind and scope; the content of each file is
/// a reading of its own, scoped to the file, so a file that cannot be read changes nothing
/// about it and nothing else. Each difference is judged by `baseline.rs`: a change, the
/// baseline, or read for the first time. Returns a row for each change, which the watcher
/// counts in its line, and what changed, for the rules.
///
/// With `only`, it makes only those readings, each whole, and writes coverage for them alone:
/// what it did not read keeps the coverage, and the time, of the reading that last read it.
///
/// The looks at the Mac are made while the store is held. The watcher writes the same readings,
/// and a look made before the hold and written after a newer one of the watcher's would tell a
/// change back and forth. Moving them out needs a second look at each entry under the hold.
fn read_watched(
    run: &mut Run,
    args: &Args,
    checkouts: &[checkouts::Checkout],
    only: Option<&BTreeSet<watched::Reading>>,
    walk_failure: Option<&str>,
    parsed: &mut git_hooks::Parsed,
    crontab: Option<look::Look>,
) -> Result<(Rows, Vec<observed::Observed>), Box<dyn Error>> {
    let asked = Asked {
        args,
        checkouts,
        only,
        walk_failure,
        machine: run.machine,
    };
    let (run_id, machine) = (run.run_id, run.machine);
    let roots = watched::Roots {
        home: &args.home,
        system: &args.system_root,
    };
    // The checkouts the store ever knew, read at most once for the whole reading: only the walk
    // and the reading of agents' sessions place one, and what this reading retracts stays known.
    let mut known = None;
    // What an earlier run read and this build has no row for is closed as retired before any
    // reading compares with it: not shown as watched, never told as removed, and counted by the
    // next check's status (`lifecycle::set_aside`), the watcher's included. Only a reading of
    // every place does it: a build's rows change between runs, never between two looks of a
    // watcher, which would pay for it at every change.
    if only.is_none() {
        let known = known.insert(baseline::past_checkouts(run.tx)?);
        let r = Reading {
            reader: watched::READER,
            scope: machine,
            kind: "",
            run_id,
            at: run.at,
            observed_at: run.at,
        };
        look::retire_unread(run.tx, &r, known)?;
    }
    // Whether a thing is new where a reading of its kind in another scope placed it is told by
    // what was placed when the run began, whatever order the readings come in.
    run.settle.at_start = lifecycle::placements(run.tx, watched::READER)?;
    let mut placed = Vec::new();
    asked.look_machine(&roots, crontab, &mut placed);
    let git = asked.look_hooks(parsed, &mut placed);
    asked.look_moved(run.tx, &mut placed)?;
    if let Some(git) = git {
        *parsed = git.kept();
    }
    let visited = Visited::of(run.tx, machine, checkouts)?;
    asked.look_autoruns(&visited, &mut placed);

    // A file that could not be read is weighed by everything this pass read, before any row.
    let mut looks: Vec<&mut look::Look> = placed.iter_mut().map(|p| &mut p.look).collect();
    closed::settle(run.tx, machine, &roots, &mut looks, &[])?;
    // What the startup items name as the programs they start, read once every other kind is read
    // and settled: a program another kind reads is that kind's alone, and what this pass read is
    // evidence for one that could not be opened (`targets::read`). At a check only, since a
    // watcher neither subscribes to them nor reads them.
    let targets = if only.is_none() && !run_id.starts_with(store::WATCH_RUN) {
        Some(read_targets(run, &roots, &mut placed)?)
    } else {
        None
    };
    let (raw, lines) = raw_copy(&placed);
    // A reading of some places is kept apart from one of every place, so that neither is saved
    // again only because the other came between.
    let raw_name = if only.is_some() {
        watched::RAW_SOME
    } else {
        watched::RAW
    };
    let raw_file = run.keep_raw(watched::READER, raw_name, raw.as_bytes())?;
    // A place new in a new worktree, the same as in another checkout of its repository as this
    // reading read it, raises no finding (`worktrees.rs`).
    let siblings = worktrees::Siblings::of(run.tx, machine, run_id, checkouts, &args.home)?;
    let read: BTreeMap<&Unit, &watched::Entry> = placed
        .iter()
        .flat_map(|p| &p.look.entries)
        .map(|e| (&e.unit, e))
        .collect();
    let first_check = !baseline::checked_before(run.tx, run_id)?;
    let known = match known {
        Some(known) => known,
        None if placed.iter().any(|p| p.told().is_some()) => baseline::past_checkouts(run.tx)?,
        None => BTreeSet::new(),
    };
    let pass = Pass {
        machine,
        raw_file,
        targets,
        siblings,
        read,
        first_check,
        known,
    };
    let mut told = Told::default();
    for (p, lines) in placed.iter().zip(&lines) {
        progress::mark(progress::Place::Watched);
        Compared::of(run, &pass, p, lines)?.record(run, &mut told)?;
    }
    journal_first_reads(run, checkouts, told.first_reads)?;
    if only.is_none() {
        say_guarded(run, args, pass.targets.is_some(), &placed)?;
    }
    Ok((told.rows, told.seen))
}

/// What a reading of the watched places was asked for. Its `look_` steps read the Mac alone,
/// apart from `look_moved`, and each adds its readings to `placed` in the order they are compared.
struct Asked<'a> {
    args: &'a Args,
    checkouts: &'a [checkouts::Checkout],
    only: Option<&'a BTreeSet<watched::Reading>>,
    walk_failure: Option<&'a str>,
    machine: &'a str,
}

impl Asked<'_> {
    fn wanted(&self, scope: &str, kind: &str) -> bool {
        (self.only).is_none_or(|o| o.contains(&(scope.to_string(), kind.to_string())))
    }

    /// Looks at the places of this machine, kind by kind.
    fn look_machine(
        &self,
        roots: &watched::Roots,
        mut crontab: Option<look::Look>,
        placed: &mut Vec<Placed>,
    ) {
        for (watched_as, kind) in watched::kinds() {
            progress::mark(progress::Place::Watched);
            if kind == watched::HOOK_KIND
                || kind == targets::KIND
                || !self.wanted(self.machine, kind)
            {
                continue;
            }
            let look = if kind == watched::CRON_KIND {
                let Some(table) = crontab.take() else {
                    continue;
                };
                let mut look = watched::look_machine(roots, kind);
                look.add(table);
                look
            } else {
                watched::look_machine(roots, kind)
            };
            placed.push(Placed {
                scope: self.machine.to_string(),
                watched_as,
                kind: kind.to_string(),
                look,
                elsewhere: None,
                git_file: false,
                coverage: None,
                checkouts: Vec::new(),
            });
        }
    }

    /// Looks at the hooks of every checkout the run holds, and returns the Git configuration it
    /// asked, when it asked any.
    fn look_hooks(
        &self,
        parsed: &mut git_hooks::Parsed,
        placed: &mut Vec<Placed>,
    ) -> Option<git_hooks::Config> {
        let (args, machine) = (self.args, self.machine);
        let homes = watched::homes(&args.home);
        let homes = [homes[0].as_path(), homes[1].as_path()];
        let given_root = args.checkouts_root.as_ref().and_then(|root| {
            if homes
                .iter()
                .any(|home| guarded::folder_of(root, home).is_some())
            {
                Some((root, root.canonicalize().ok()?))
            } else {
                None
            }
        });
        let mut git = None;
        for c in self.checkouts {
            progress::mark(progress::Place::Checkout);
            let scope = format!("checkout:{machine}/{}", c.rel);
            if !self.wanted(&scope, watched::HOOK_KIND) {
                continue;
            }
            let git = git.get_or_insert_with(|| {
                let last = std::mem::take(parsed);
                git_hooks::Config::new(&args.home, &args.system_root, &homes, last)
            });
            // A walk pointed into a guarded folder may read its checkout. The paths in
            // Git config do not extend that permission to another guarded location.
            // The walk names a checkout under the root as given or made real: both names are allowed.
            let names = given_root.as_ref().and_then(|(root, real)| {
                let rest = (c.path.strip_prefix(root))
                    .or_else(|_| c.path.strip_prefix(real))
                    .ok()?;
                Some([root.join(rest), real.join(rest)])
            });
            let names = names.as_ref().map(|[a, b]| [a.as_path(), b.as_path()]);
            let given = names.as_ref().map_or(&[][..], |names| names.as_slice());
            let folder = git.folder(&c.path, &args.home, &homes, given);
            let looked = watched::look_checkout(c, &args.home, homes, folder, given);
            let git_file = matches!(looked, watched::Hooks::GitFile);
            let (look, elsewhere) = match looked {
                watched::Hooks::GitFile => {
                    elsewhere(Cause::NoReader, watched::GIT_FILE.to_string())
                }
                watched::Hooks::Looked(look) => (*look, None),
            };
            // Every checkout is read, those with no hooks too: the first hook planted in a
            // checkout the store already held is then new, not the baseline. Hooks kept elsewhere
            // were not looked at.
            placed.push(Placed {
                scope,
                watched_as: watched::HOOK,
                kind: watched::HOOK_KIND.to_string(),
                look,
                elsewhere,
                git_file,
                coverage: None,
                checkouts: vec![c.rel.clone()],
            });
        }
        git
    }

    /// A checkout the store holds that is still there in another form, as a link where its
    /// folder was: it is not gone, and its hooks are not looked at through the link.
    fn look_moved(
        &self,
        tx: &rusqlite::Transaction,
        placed: &mut Vec<Placed>,
    ) -> rusqlite::Result<()> {
        let (args, machine) = (self.args, self.machine);
        let start = checkouts::start(args.checkouts_root.as_deref(), &args.home);
        for rel in checkouts::moved(tx, machine, &start)? {
            progress::mark(progress::Place::Checkout);
            let scope = format!("checkout:{machine}/{rel}");
            if !self.wanted(&scope, watched::HOOK_KIND) {
                continue;
            }
            let (look, elsewhere) = elsewhere(Cause::Failed, format!("{rel} {}", checkouts::MOVED));
            placed.push(Placed {
                scope,
                watched_as: watched::HOOK,
                kind: watched::HOOK_KIND.to_string(),
                look,
                elsewhere,
                git_file: false,
                coverage: None,
                checkouts: vec![rel],
            });
        }
        Ok(())
    }

    /// Each way code runs by itself that is read here, in every checkout or in the home
    /// folder, as one reading of this machine. Before checkouts were ever looked for on this
    /// machine a reading over them would look into none and say that it read every checkout,
    /// so it is not made then; and what is held about a checkout not looked into is kept as
    /// it was: the reading names those checkouts as not looked into (`look::Look::short_of`).
    fn look_autoruns(&self, visited: &Visited, placed: &mut Vec<Placed>) {
        let (args, checkouts, walk_failure) = (self.args, self.checkouts, self.walk_failure);
        for point in autorun::POINTS.iter().filter(|p| p.read_here()) {
            progress::mark(progress::Place::Watched);
            if !self.wanted(self.machine, &point.kind()) {
                continue;
            }
            let (mut looked, over) = match point.scope {
                autorun::Scope::Home => (
                    autorun::look_all(point, [(args.home.as_path(), "")].into_iter(), &args.home),
                    Vec::new(),
                ),
                _ if !visited.looked_for && walk_failure.is_none() => continue,
                _ => (
                    autorun::look_all(
                        point,
                        checkouts.iter().map(|c| (c.path.as_path(), c.rel.as_str())),
                        &args.home,
                    ),
                    checkouts.iter().map(|c| c.rel.clone()).collect(),
                ),
            };
            let missed = visited
                .missed(walk_failure)
                .filter(|_| point.scope == autorun::Scope::Checkout);
            if let Some((why, cause)) = missed {
                let unvisited = visited.held.difference(&visited.looked).map(Unit::whole);
                looked.look.short_of(unvisited, cause, why.to_string());
            }
            let (completeness, reason) = looked.coverage(point);
            let cause = looked.look.cause();
            placed.push(Placed {
                scope: self.machine.to_string(),
                watched_as: point.watched_as().unwrap_or_default(),
                kind: point.kind(),
                coverage: Some((completeness, reason, cause)),
                look: looked.look,
                elsewhere: None,
                git_file: false,
                checkouts: over,
            });
        }
    }
}

/// Reads the programs the startup items of `placed` run, by what the store and the disk say of
/// each in turn, marks each item with whether its program was told, and adds the reading.
fn read_targets(
    run: &Run,
    roots: &watched::Roots,
    placed: &mut Vec<Placed>,
) -> rusqlite::Result<(targets::Targets, Gap)> {
    let (run_id, machine) = (run.run_id, run.machine);
    let all: Vec<&look::Look> = placed.iter().map(|p| &p.look).collect();
    let items: Vec<&look::Look> = (placed.iter())
        .filter(|p| targets::runs_of(p.watched_as).is_some())
        .map(|p| &p.look)
        .collect();
    let (look, read) = targets::read(run.tx, machine, roots, &items, &all)?;
    // What each startup item runs, told or not, is a unit of its own (`fault.rs`).
    let (tx, kind) = (run.tx, targets::KIND);
    baseline::record(tx, watched::READER, kind, run_id, run.at, &read.told, &[])?;
    for unit in &read.untold {
        baseline::judged_unread(tx, watched::READER, kind, unit, run_id)?;
    }
    let (completeness, reason, gap) = read.coverage(&look);
    placed.push(Placed {
        scope: machine.to_string(),
        watched_as: targets::TARGET,
        kind: targets::KIND.to_string(),
        look,
        elsewhere: None,
        git_file: false,
        coverage: Some((completeness, reason, gap.cause)),
        checkouts: Vec::new(),
    });
    Ok((read, gap))
}

/// The raw copy: kind, path, checksum with, of a git hook, whether it is executable, and
/// link target, one line per entry; never content.
/// Returns it with the number of each entry's line, reading by reading.
fn raw_copy(placed: &[Placed]) -> (String, Vec<Vec<usize>>) {
    let mut raw = String::new();
    let mut lines: Vec<Vec<usize>> = Vec::new();
    let mut n = 0;
    for p in placed {
        let mut mine = Vec::new();
        for e in &p.look.entries {
            let content = match &e.content {
                watched::Content::Unread(_, why, _) => format!("not read: {why}"),
                other => other.literal().unwrap_or_default(),
            };
            let link = e.link.as_deref().unwrap_or_default();
            let executable = match e.executable {
                Some(true) => ", executable",
                Some(false) => ", not executable",
                None => "",
            };
            raw.push_str(&format!(
                "{}\t{}\t{}{executable}\t{}\n",
                e.watched_as,
                watched::field(&e.unit.to_string()),
                watched::field(&content),
                watched::field(link)
            ));
            n += 1;
            mine.push(n);
        }
        lines.push(mine);
    }
    (raw, lines)
}

/// What every reading of one pass is compared with the store by.
struct Pass<'a> {
    machine: &'a str,
    /// The raw copy the statements point into.
    raw_file: String,
    targets: Option<(targets::Targets, Gap)>,
    siblings: worktrees::Siblings,
    /// Every entry this pass read, by its unit.
    read: BTreeMap<&'a Unit, &'a watched::Entry>,
    first_check: bool,
    /// The checkouts the store ever knew, or none where nothing asks for them.
    known: BTreeSet<String>,
}

/// What the comparison tells, gathered over the readings of a pass.
#[derive(Default)]
struct Told {
    rows: Rows,
    seen: Vec<observed::Observed>,
    /// What was read for the first time, by the place that holds it.
    first_reads: BTreeMap<String, usize>,
}

impl Pass<'_> {
    fn file_id(&self, unit: &Unit) -> String {
        format!("file:{}/{unit}", self.machine)
    }
}

impl Told {
    fn observe(&mut self, change: &'static str, place: &str, file: &str) {
        self.seen.push(observed::Observed {
            change,
            place: place.to_string(),
            file: file.to_string(),
        });
    }
}

/// One reading as it is compared with what the store holds. Nothing here reads the Mac.
struct Compared<'a> {
    tx: &'a rusqlite::Transaction<'a>,
    pass: &'a Pass<'a>,
    p: &'a Placed,
    /// The line of each entry in the raw copy.
    lines: &'a [usize],
    reading: Reading<'a>,
    judge: baseline::Judge<'a>,
    /// What was read of the programs startup items run, in the reading of their kind.
    targets: Option<&'a (targets::Targets, Gap)>,
    /// Whether an earlier run read that kind.
    targets_read: bool,
    /// The folder a checkout's hooks are judged as if in, in the reading of its hooks.
    hooks: Option<Unit>,
    /// Whether an earlier run told the folder this checkout's hooks are run from.
    told_before: bool,
    own_collector: BTreeSet<String>,
}

impl<'a> Compared<'a> {
    fn of(
        run: &Run<'a>,
        pass: &'a Pass<'a>,
        p: &'a Placed,
        lines: &'a [usize],
    ) -> rusqlite::Result<Self> {
        let (run_id, machine) = (run.run_id, pass.machine);
        let reading = Reading {
            reader: watched::READER,
            scope: &p.scope,
            kind: &p.kind,
            run_id,
            at: run.at,
            observed_at: run.at,
        };
        let tx = run.tx;
        let judge = baseline::Judge {
            tx,
            reader: watched::READER,
            kind: &p.kind,
            run_id,
            first_check: pass.first_check,
            checkouts: &p.checkouts,
        };
        let targets = pass.targets.as_ref().filter(|_| p.kind == targets::KIND);
        // A program newly named after its kind was first read is a change, which its item's
        // rule tells; before, what is named is judged as any first reading (`baseline.rs`).
        let targets_read = targets.is_some()
            && store::read_before(tx, watched::READER, machine, targets::KIND, run_id)?;
        let hooks = p
            .checkouts
            .first()
            .filter(|_| p.kind == watched::HOOK_KIND)
            .map(|c| Unit::whole(format!("{c}/.git/hooks")));
        let told_before = match p.checkouts.first() {
            Some(c) => judge.part_read_before(&watched::hooks_told(c))?,
            None => false,
        };
        // Collector launch daemons in `/Library/LaunchDaemons` whose read bytes match what this
        // build's `install` writes: journaled with a note and not raised by `watched.autostart`.
        let own_collector: BTreeSet<String> = p
            .look
            .entries
            .iter()
            .filter(|e| events::own_collector_daemon(e))
            .map(|e| pass.file_id(&e.unit))
            .collect();
        Ok(Compared {
            tx,
            pass,
            p,
            lines,
            reading,
            judge,
            targets,
            targets_read,
            hooks,
            told_before,
            own_collector,
        })
    }

    /// Writes the reading and what it read of each entry, and tells what is new, what changed,
    /// what was read for the first time and what was lost sight of.
    fn record(&self, run: &mut Run, told: &mut Told) -> rusqlite::Result<()> {
        let p = self.p;
        let (judged, new) = self.record_entries(run, told)?;
        self.tell_unread(told)?;
        for (e, line) in p.look.entries.iter().zip(self.lines) {
            progress::mark(progress::Place::Recorded);
            if (self.targets).is_some_and(|(t, _)| t.judged_elsewhere(&e.unit)) {
                continue;
            }
            self.record_content(run, e, *line, &judged, &new, told)?;
        }
        baseline::record(
            self.tx,
            watched::READER,
            &p.kind,
            self.reading.run_id,
            self.reading.at,
            p.look.read_units(),
            p.look.seen_units(),
        )
    }

    fn verdict_for(&self, unit: &Unit) -> rusqlite::Result<Verdict> {
        let judge = &self.judge;
        let verdict = judge.verdict(unit)?;
        if verdict == Verdict::FirstRead && self.targets_read {
            return Ok(Verdict::Change);
        }
        if verdict == Verdict::FirstRead
            && let Some(hooks) = &self.hooks
        {
            // A hook is judged as if in `.git/hooks`, as a path outside belongs to its
            // checkout too. Only a folder told before shows that Git now runs hooks from
            // another one; a folder told for the first time is new only in a new checkout.
            let there = Unit::whole(format!(
                "{hooks}/{}",
                unit.path.rsplit('/').next().unwrap_or_default()
            ));
            if self.told_before {
                return judge.verdict(&there);
            }
            if judge.facts(&there)?.in_new_checkout {
                return Ok(Verdict::Change);
            }
        }
        Ok(verdict)
    }

    /// The place a thing read for the first time is told by: its checkout, the folder that
    /// was listed, or its file.
    fn group(&self, unit: &Unit) -> String {
        if let Some(c) = self.judge.checkout_of(&unit.path) {
            return c.to_string();
        }
        let folder = baseline::parent(&unit.path);
        let mut listed = self.p.look.read_units().iter();
        if listed.any(|r| r.part.is_empty() && r.path == folder) {
            folder.to_string()
        } else {
            unit.path.clone()
        }
    }

    /// Moves the entries the reading holds through the lifecycle, with its coverage, and
    /// tells those that arrived. Returns the verdict on each of these, and which are new.
    fn record_entries(
        &self,
        run: &mut Run,
        told: &mut Told,
    ) -> rusqlite::Result<(HashMap<String, Verdict>, BTreeSet<String>)> {
        let (tx, p, pass) = (self.tx, self.p, self.pass);
        let machine = pass.machine;
        let (statements, units) = self.entry_statements();
        // What the reading does not cover keeps what was known of it (`look::Look::covers`), so
        // that the rest of the reading is compared whole: what is gone from a unit read in full
        // is gone, whatever failed elsewhere. A part of a file that could not be read, its
        // neighbours read, keeps only its own. Hooks kept elsewhere keep all of theirs.
        let held = baseline::units_of(tx, &self.reading)?;
        // Where a link into a guarded folder leads was read, though the file was not.
        let links: BTreeSet<String> = (p.look.links.iter())
            .map(|(unit, _)| pass.file_id(unit))
            .collect();
        let may_go = |f: &lifecycle::Fact| {
            p.look.covers(held.get(f.subject))
                || (f.predicate == "links_to" && links.contains(f.subject))
        };
        baseline::remember_units(tx, &self.reading, &units)?;
        let (completeness, reason, gap) = self.coverage();
        let with_basis: Vec<(&str, &Statement)> =
            statements.iter().map(|s| (watched::BASIS, s)).collect();
        let applied = Applied {
            completeness,
            reason: reason.as_deref(),
            gap: &gap,
            compared: "full",
            places: false,
        };
        // Verify the replacement and all four absences in this reading.
        if p.kind == watched::AUTOSTART_KIND
            && (self.own_collector).contains(&format!("file:{machine}//{COLLECTOR_PLIST}"))
            && EARLIER_PLISTS.iter().all(|rel| {
                let u = Unit::whole(format!("/{rel}"));
                p.look.covers(Some(&u)) && !units.contains_key(&pass.file_id(&u))
            })
        {
            run.settle.replaced_daemons = EARLIER_PLISTS
                .map(|rel| format!("file:{machine}//{rel}"))
                .into();
        }
        let mut judged: HashMap<String, Verdict> = HashMap::new();
        let (events, _) = run.apply_noted(
            &self.reading,
            &applied,
            &with_basis,
            &may_go,
            &mut |e| {
                if e.kind != "added" {
                    return Ok(Verdict::Change);
                }
                if let Some(v) = judged.get(&e.subject) {
                    return Ok(*v);
                }
                let Some(unit) = units.get(&e.subject) else {
                    return Ok(Verdict::FirstRead);
                };
                let v = self.verdict_for(unit)?;
                judged.insert(e.subject.clone(), v);
                Ok(v)
            },
            &|e| (self.own_collector.contains(&e.subject)).then_some(events::OWN_DAEMON_NOTE),
        )?;
        let new = self.tell_arrivals(run, events, &units, told)?;
        Ok((judged, new))
    }

    /// What the entries the reading holds are watched as and where, and where each link into a
    /// guarded folder leads, as statements, and the unit of each by the id of its file.
    fn entry_statements(&self) -> (Vec<Statement>, HashMap<String, &'a Unit>) {
        let (p, pass) = (self.p, self.pass);
        let raw_file = &pass.raw_file;
        let mut statements = Vec::new();
        let mut units = HashMap::new();
        for (e, line) in p.look.entries.iter().zip(self.lines) {
            progress::mark(progress::Place::Recorded);
            let subject = pass.file_id(&e.unit);
            units.insert(subject.clone(), &e.unit);
            let source_ref = format!("{raw_file}:{line}");
            statements.push(Statement {
                subject: subject.clone(),
                predicate: "watched_as",
                object: e.watched_as.to_string(),
                source_ref: source_ref.clone(),
            });
            if let Some((t, _)) = self.targets {
                statements.extend(t.by(&e.unit, &subject, &source_ref));
            }
            statements.push(Statement {
                subject,
                predicate: "located_on",
                object: p.scope.clone(),
                source_ref,
            });
        }
        for (unit, to) in &p.look.links {
            let subject = pass.file_id(unit);
            units.insert(subject.clone(), unit);
            statements.push(Statement {
                subject,
                predicate: "links_to",
                object: to.clone(),
                source_ref: raw_file.clone(),
            });
        }
        (statements, units)
    }

    /// The reading's completeness and reason, and its cause with what it did not read.
    fn coverage(&self) -> (&'static str, Option<String>, Gap) {
        let p = self.p;
        let (completeness, reason) = if let Some((completeness, reason, _)) = &p.coverage {
            (*completeness, reason.clone())
        } else if p.kind == watched::HOOK_KIND && p.look.entries.is_empty() {
            match p.look.completeness() {
                ("full", _) => ("full", Some(watched::NO_HOOKS.to_string())),
                other => other,
            }
        } else {
            p.look.completeness()
        };
        // A place that could not be looked at failed; one that leads into a folder macOS asks
        // permission for was not given; hooks kept elsewhere have no reader.
        let mut gap = if let Some((_, gap)) = self.targets {
            gap.clone()
        } else if let Some((_, _, cause)) = &p.coverage {
            Gap::when(*cause)
        } else {
            let mut gap = Gap::when(p.look.cause());
            if p.elsewhere.as_deref() == Some(watched::GIT_FILE) {
                gap.lacks.push(Lack::new(watched::HOOKS_ELSEWHERE, None));
            }
            gap
        };
        gap.not_read = p.look.not_read_rows();
        (completeness, reason, gap)
    }

    /// Tells the entries that arrived and the links into a guarded folder that turned, and
    /// returns the entries that are new.
    fn tell_arrivals(
        &self,
        run: &Run,
        events: Vec<(Event, Verdict)>,
        units: &HashMap<String, &Unit>,
        told: &mut Told,
    ) -> rusqlite::Result<BTreeSet<String>> {
        let (tx, p, pass, reading) = (self.tx, self.p, self.pass, &self.reading);
        let file_id = |unit: &Unit| pass.file_id(unit);
        let (machine, siblings, read) = (pass.machine, &pass.siblings, &pass.read);
        let mut new = BTreeSet::new();
        for (e, verdict) in events {
            progress::mark(progress::Place::Recorded);
            // A hook another checkout's reading placed when this run began is not new here.
            let elsewhere = run.placed_at_start(reading, &e.subject)?;
            match (verdict, e.kind, e.predicate.as_str()) {
                (Verdict::Change, "added", "watched_as") => {
                    let Some(unit) = units.get(&e.subject).copied() else {
                        continue;
                    };
                    match siblings.same_as(unit, read) {
                        Some((checkout, there)) => {
                            let content = read.get(unit).and_then(|e| e.content.literal());
                            let ids = (format!("checkout:{machine}/{checkout}"), file_id(&there));
                            worktrees::journal(tx, reading, &e.subject, content, &ids.0, &ids.1)?;
                        }
                        None if elsewhere || self.own_collector.contains(&e.subject) => {}
                        None => {
                            // As it is watched now: a key apart from its row is of its own kind
                            // (`autorun::Apart`).
                            told.observe("new", e.new.as_deref().unwrap_or_default(), &e.subject);
                        }
                    }
                    told.rows.push(["new"]);
                    // A hook watched elsewhere keeps its content compared: it is not new here.
                    if !elsewhere {
                        new.insert(e.subject);
                    }
                }
                (Verdict::FirstRead, "added", "watched_as") => {
                    // The same as in another checkout of its repository, which the store
                    // reads: nothing to tell, and the journal says where it is the same.
                    let Some(unit) = units.get(&e.subject).copied() else {
                        continue;
                    };
                    if let Some((checkout, there)) = siblings.same_as(unit, read) {
                        let content = read.get(unit).and_then(|e| e.content.literal());
                        let ids = (format!("checkout:{machine}/{checkout}"), file_id(&there));
                        worktrees::journal(tx, reading, &e.subject, content, &ids.0, &ids.1)?;
                        continue;
                    }
                    // Of an entry whose content could not be read only that it is there is
                    // known: it is told by the reading that reads it, below. By this reading's own
                    // entry: `read` holds one entry of a file two kinds know, and that of the
                    // programs startup items run says of another kind's file that it read nothing.
                    let own = p.look.entries.iter().find(|e| &e.unit == unit);
                    let unread = own.is_some_and(|e| {
                        watched::content_coverage(&e.content, e.link.is_some()).0 == "none"
                    });
                    if !unread {
                        *told.first_reads.entry(self.group(unit)).or_default() += 1;
                    }
                }
                (_, "changed", "links_to") => {
                    told.observe("changed", p.watched_as, &e.subject);
                    told.rows.push(["changed"]);
                }
                _ => {}
            }
        }
        Ok(new)
    }

    /// What is there and could not be read, or leads where it is not looked into, is judged by
    /// the same three cases as what was read, once while it stays so. Losing sight of a unit
    /// read before is a change, and so is a thing new to a listing or in a new checkout: found
    /// by the rule of its kind, with why. Anything else unread raises nothing: the reading says
    /// it was not read and why, and the first reading that reads it tells it. What was known of
    /// it is kept, so reading it again later brings what changed meanwhile as changes. Hooks no
    /// longer where they were are lost sight of when they were read there before; a new
    /// worktree's hooks were never here. A worktree made where a watcher saw one removed meets a
    /// unit read before as well: the watcher found no `.git/hooks` there, and an absent folder
    /// is read in full. So where `.git` is a file, sight is lost only of a checkout whose hook
    /// the store still holds, in `.git/hooks` or in the folder its configuration named.
    fn tell_unread(&self, told: &mut Told) -> rusqlite::Result<()> {
        let (tx, p, judge) = (self.tx, self.p, &self.judge);
        let (run_id, machine) = (self.reading.run_id, self.pass.machine);
        let holds_hook = || -> rusqlite::Result<bool> {
            tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM assertion WHERE layer = 'live' AND reader = ?1
                   AND scope = ?2 AND kind = ?3 AND predicate = 'watched_as')",
                rusqlite::params![watched::READER, p.scope, p.kind],
                |r| r.get(0),
            )
        };
        let unread_now: Vec<(Unit, String)> = match (&p.elsewhere, &self.hooks) {
            (Some(why), Some(unit))
                if judge.read_before(&unit.path)? && (!p.git_file || holds_hook()?) =>
            {
                vec![(unit.clone(), why.clone())]
            }
            (Some(_), _) => Vec::new(),
            (None, _) => (p.look.not_read())
                .map(|u| (u.unit.clone(), u.why.clone()))
                .collect(),
        };
        // A part of a file that could not be read is judged as itself, so that losing sight
        // of the whole file later is a change of its own.
        for (unit, why) in &unread_now {
            progress::mark(progress::Place::Recorded);
            if baseline::judged_unread(tx, watched::READER, &p.kind, unit, run_id)? {
                continue;
            }
            let id = self.pass.file_id(unit);
            match self.verdict_for(unit)? {
                Verdict::Change => {
                    lost_sight(tx, &self.reading, &id, why)?;
                    told.observe(findings::NOT_READ, p.watched_as, &id);
                }
                Verdict::FirstRead | Verdict::Baseline => {}
            }
        }
        // The units a failure said as a whole names are marked with it and raise nothing.
        for unit in p.look.named_units() {
            progress::mark(progress::Place::Recorded);
            baseline::judged_unread(tx, watched::READER, &p.kind, unit, run_id)?;
        }
        // Told where Git runs the checkout's hooks from, the reading found absent what it did
        // not reach in the checkout, as a folder no longer configured.
        if let Some(c) = p.told() {
            let (reader, kind) = (watched::READER, &p.kind);
            baseline::found_absent_within(tx, reader, kind, machine, &self.pass.known, c, run_id)?;
        }
        Ok(())
    }

    /// What was read of an entry, as statements.
    fn content_statements(&self, e: &watched::Entry, id: &str, source_ref: &str) -> Vec<Statement> {
        let mut statements = Vec::new();
        if let Some(literal) = e.content.literal() {
            statements.push(Statement {
                subject: id.to_string(),
                predicate: "has_content",
                object: literal,
                source_ref: source_ref.to_string(),
            });
        }
        if let Some((t, _)) = self.targets {
            statements.extend(t.signature(&e.unit, id, source_ref));
        }
        if let Some(link) = &e.link {
            statements.push(Statement {
                subject: id.to_string(),
                predicate: "links_to",
                object: link.clone(),
                source_ref: source_ref.to_string(),
            });
        }
        statements
    }

    /// Moves the content of one entry through the lifecycle, a reading of its own, and tells
    /// what changed in it.
    fn record_content(
        &self,
        run: &mut Run,
        e: &watched::Entry,
        line: usize,
        judged: &HashMap<String, Verdict>,
        new: &BTreeSet<String>,
        told: &mut Told,
    ) -> rusqlite::Result<()> {
        let (tx, p, run_id) = (self.tx, self.p, self.reading.run_id);
        let id = self.pass.file_id(&e.unit);
        let source_ref = format!("{}:{line}", self.pass.raw_file);
        let statements = self.content_statements(e, &id, &source_ref);
        let read_before = store::read_before(tx, watched::READER, &id, watched::CONTENT, run_id)?;
        let (completeness, reason, gap) = watched::content_coverage(&e.content, e.link.is_some());
        let reading = Reading {
            scope: &id,
            kind: watched::CONTENT,
            ..self.reading
        };
        let lost = completeness != "full"
            && store::read_full_before(tx, watched::READER, &id, watched::CONTENT, run_id)?;
        // The content of a file judged in this reading is judged with it; content read for
        // the first time in a file read before was read for the first time.
        let entry = judged.get(&id).copied();
        // Of a link whose target is not given, where it leads was read in full: only that may go,
        // so a turn back to a target held before is told like any other.
        let link_alone = completeness == "partial";
        let applied = Applied {
            completeness,
            reason,
            gap: &gap,
            compared: if link_alone { "full" } else { completeness },
            places: false,
        };
        let own_daemon = self.own_collector.contains(&id);
        let (events, _) = run.apply_noted(
            &reading,
            &applied,
            &statements
                .iter()
                .map(|s| (watched::BASIS, s))
                .collect::<Vec<_>>(),
            &|fact| !link_alone || fact.predicate == "links_to",
            &mut |ev| {
                Ok(match (ev.kind, entry) {
                    ("added", Some(v)) => v,
                    ("added", None) if !read_before => Verdict::FirstRead,
                    _ => Verdict::Change,
                })
            },
            &|_| own_daemon.then_some(events::OWN_DAEMON_NOTE),
        )?;
        // The first reading by attributes of an entry known before is not told: only what
        // another account closed was read, and nothing of its content became known. Anything
        // else first read with it, such as where the entry now leads, is.
        let attributes = matches!(e.content, watched::Content::Attributes(_));
        let first = events.iter().any(|(ev, v)| {
            *v == Verdict::FirstRead && !(attributes && ev.predicate == "has_content")
        });
        if first && entry.is_none() {
            *told.first_reads.entry(self.group(&e.unit)).or_default() += 1;
        }
        // A change of where the file leads is told by its row's own kind, also on an entry
        // new in this run; a change of what the entry holds, by the entry's
        // (`autorun::Apart`). One observation for each kind and thing: the entry's own kind
        // of a new entry was decided at its arrival, told or the same as in a sibling.
        let mut changed: BTreeSet<&str> = events
            .iter()
            .filter(|(_, v)| *v == Verdict::Change)
            .map(|(ev, _)| match ev.predicate.as_str() {
                "links_to" => p.watched_as,
                _ => e.watched_as,
            })
            .collect();
        if let Some(executable) = e.executable
            && record_executable(run, &reading, executable, source_ref, &events)?
        {
            changed.insert(e.watched_as);
        }
        // A program a startup item runs, updated by its publisher, or one of the collector's
        // own launch daemons matching what this build installs, raises nothing: the journal
        // holds the change.
        let quiet = self.targets.is_some_and(|(t, _)| t.quiet(&e.unit)) || own_daemon;
        for &place in &changed {
            if !(new.contains(&id) && place == e.watched_as) && !quiet {
                told.observe("changed", place, &id);
            }
        }
        if !changed.is_empty() && !new.contains(&id) {
            told.rows.push(["changed"]);
        }
        let content_unit = Unit::whole(&id);
        if completeness == "full" {
            baseline::read_again(tx, watched::READER, watched::CONTENT, &id)?;
        } else if lost
            && !baseline::judged_unread(
                tx,
                watched::READER,
                watched::CONTENT,
                &content_unit,
                run_id,
            )?
        {
            lost_sight(tx, &reading, &id, reason.unwrap_or_default())?;
            told.observe(findings::NOT_READ, e.watched_as, &id);
        }
        Ok(())
    }
}

/// A hook that became executable is told with it. What is said first of a hook whose
/// content was known before, as one an earlier build read, is its baseline; of any
/// other it is judged as its content is. Not known now, what was known stays.
/// Returns whether it became executable. `reading` is that of its content, and `events` what
/// that one differed in.
fn record_executable(
    run: &mut Run,
    reading: &Reading,
    executable: bool,
    source_ref: String,
    events: &[(Event, Verdict)],
) -> rusqlite::Result<bool> {
    let said = Statement {
        subject: reading.scope.to_string(),
        predicate: watched::EXECUTABLE,
        object: if executable {
            watched::YES
        } else {
            watched::NO
        }
        .to_string(),
        source_ref,
    };
    let first = (events.iter())
        .find(|(ev, _)| (ev.kind, ev.predicate.as_str()) == ("added", "has_content"))
        .map_or(Verdict::Baseline, |(_, v)| *v);
    let reading = Reading {
        reader: watched::HOOK_READER,
        kind: watched::HOOK_EXECUTABLE,
        ..*reading
    };
    let applied = Applied {
        completeness: "full",
        reason: None,
        gap: &Gap::default(),
        compared: "full",
        places: false,
    };
    let (differs, _) = run.apply_judged(
        &reading,
        &applied,
        &[(watched::BASIS, &said)],
        &|_| true,
        &mut |ev| {
            Ok(match ev.kind {
                "added" => first,
                _ => Verdict::Change,
            })
        },
    )?;
    Ok(executable && differs.iter().any(|(ev, _)| ev.kind == "changed"))
}

/// One journal entry per place read for the first time, which the finding that tells them
/// rests on.
fn journal_first_reads(
    run: &Run,
    checkouts: &[checkouts::Checkout],
    first_reads: BTreeMap<String, usize>,
) -> rusqlite::Result<()> {
    let (run_id, machine) = (run.run_id, run.machine);
    for (place, n) in first_reads {
        let id = if checkouts.iter().any(|c| c.rel == place) {
            format!("checkout:{machine}/{place}")
        } else {
            format!("file:{machine}/{place}")
        };
        run.tx.execute(
            "INSERT INTO journal (at, run_id, entry, reader, scope, subject, new_value)
             VALUES (?1, ?2, 'place_first_read', ?3, ?4, ?5, ?6)",
            rusqlite::params![run.at, run_id, watched::READER, machine, id, n.to_string()],
        )?;
    }
    Ok(())
}

/// Which folders macOS asks permission for the reader met is said by a reading of every
/// place: one of some places did not meet those the others lead into. A watcher reads no
/// program the startup items run, so a folder only a program led into stays named until a
/// check reads the programs again.
fn say_guarded(
    run: &mut Run,
    args: &Args,
    targets_read: bool,
    placed: &[Placed],
) -> rusqlite::Result<()> {
    let mut guarded: Vec<PathBuf> = placed
        .iter()
        .flat_map(|p| p.look.guarded.iter().cloned())
        .collect();
    if !targets_read {
        let latest = format!("SELECT {}", store::latest_id_of("?1", "?2", "?3"));
        let named = [watched::READER, run.machine, guarded::KIND];
        let latest: Option<i64> = run.tx.query_row(&latest, named, |r| r.get(0))?;
        if let Some(id) = latest {
            let rows = store::unread_of(run.tx, id)?.into_iter();
            guarded.extend(rows.filter_map(|u| u.path).map(|p| args.home.join(p)));
        }
    }
    guarded.sort();
    guarded.dedup();
    not_looked_into_when_met(run, watched::READER, &guarded, &args.home)
}

/// Journals that a unit an earlier run read in full is there and could not be read now, with
/// why: what a finding about it rests on.
fn lost_sight(
    tx: &rusqlite::Transaction,
    r: &Reading,
    id: &str,
    why: &str,
) -> rusqlite::Result<()> {
    store::put_entity(tx, id)?;
    tx.execute(
        "INSERT INTO journal (at, run_id, entry, reader, scope, kind, subject, new_value)
         VALUES (?1, ?2, 'not_read', ?3, ?4, ?5, ?6, ?7)",
        rusqlite::params![r.at, r.run_id, r.reader, r.scope, r.kind, id, why],
    )?;
    Ok(())
}

/// Which known ways a project runs code by itself each checkout holds, and which places of
/// the home folder this machine holds, read here or not, as one reading of this machine; and
/// apart, as before, the ways present that this build does not read, each with how many
/// checkouts hold it, and the places of the home folder. What is held about a checkout the run
/// did not look into is kept, and a reading over checkouts is full only when every checkout
/// the store holds was looked into and the walk did not fail.
pub(super) fn read_other_autoruns(
    run: &mut Run,
    home: &Path,
    found: &[checkouts::Checkout],
    walk_failure: Option<&str>,
) -> Result<(), Box<dyn Error>> {
    let (run_id, machine, at) = (run.run_id.to_string(), run.machine.to_string(), run.at);
    let (statements, in_home) = ways_there(&machine, home, found);
    let on_machine = |kind| Reading {
        reader: watched::READER,
        scope: &machine,
        kind,
        run_id: &run_id,
        at,
        observed_at: at,
    };
    // Which ways each checkout holds is not a finding; its first reading is journaled as one.
    let present_kind = on_machine(autorun::PRESENT_KIND);
    let read_before = store::read_before(
        run.tx,
        present_kind.reader,
        present_kind.scope,
        present_kind.kind,
        present_kind.run_id,
    )?;
    let visited = Visited::of(run.tx, &machine, found)?;
    let missed = visited.missed(walk_failure);
    let held = write_ways_held(
        run,
        &present_kind,
        &statements,
        read_before,
        &visited,
        missed,
    )?;
    let prefix = format!("checkout:{machine}/");
    // The ways not read that checkouts hold, those held back as they were among them.
    let mut present: BTreeMap<String, usize> = BTreeMap::new();
    let said = statements.iter().map(|s| (&s.subject, &s.object));
    for (subject, object) in said.chain(held.iter().map(|(s, _, o)| (s, o))) {
        let way = autorun::ways().find(|(p, _)| p.name() == *object);
        if subject.starts_with(&prefix) && way.is_some_and(|(p, _)| !p.read()) {
            *present.entry(object.clone()).or_default() += 1;
        }
    }
    write_ways_not_read(
        run,
        &on_machine(autorun::OTHERS_KIND),
        &present,
        missed,
        found.is_empty(),
    )?;
    write_home_not_read(run, &on_machine(autorun::HOME_OTHERS_KIND), &in_home)?;
    Ok(())
}

/// Looks on the disk for the known ways in each checkout of `found` and in the home folder.
/// Returns which each checkout and this machine holds, as statements, and those of the home
/// folder this build does not read, by name.
fn ways_there(
    machine: &str,
    home: &Path,
    found: &[checkouts::Checkout],
) -> (Vec<Statement>, Vec<String>) {
    let mut statements = Vec::new();
    for c in found {
        let checkout = format!("checkout:{machine}/{}", c.rel);
        for point in autorun::present(&c.path, autorun::Scope::Checkout, home) {
            statements.push(Statement {
                subject: checkout.clone(),
                predicate: autorun::HOLDS,
                object: point.name(),
                source_ref: c.rel.clone(),
            });
        }
    }
    let mut in_home = Vec::new();
    for point in autorun::present(home, autorun::Scope::Home, home) {
        statements.push(Statement {
            subject: machine.to_string(),
            predicate: autorun::HOLDS,
            object: point.name(),
            source_ref: "~".to_string(),
        });
        if !point.read() {
            in_home.push(point.name());
        }
    }
    (statements, in_home)
}

/// Writes the reading of which ways each checkout and this machine holds. What is held about a
/// checkout this run did not look into is held back as it was, so the rest is compared whole, and
/// the reading says why it is not. Returns what was held back.
fn write_ways_held(
    run: &mut Run,
    reading: &Reading,
    statements: &[Statement],
    read_before: bool,
    visited: &Visited,
    missed: Option<(&str, Cause)>,
) -> rusqlite::Result<Vec<lifecycle::Held>> {
    let prefix = format!("checkout:{}/", run.machine);
    let may_go = |f: &lifecycle::Fact| {
        (f.subject.strip_prefix(&prefix))
            .is_none_or(|rel| !visited.held.contains(rel) || visited.looked.contains(rel))
    };
    let gap = Gap::when(missed.map(|(_, cause)| cause));
    let with_basis: Vec<(&str, &Statement)> =
        statements.iter().map(|s| (watched::BASIS, s)).collect();
    // The home folder is read whatever was missed, so the reading is never none.
    let applied = Applied {
        completeness: if missed.is_some() { "partial" } else { "full" },
        reason: missed.map(|(why, _)| why),
        gap: &gap,
        compared: "full",
        places: false,
    };
    // The ways a checkout found in this run holds are judged as finding it was.
    let (tx, run_id) = (run.tx, run.run_id);
    let (_, held) = run.apply_judged(reading, &applied, &with_basis, &may_go, &mut |e| {
        if !read_before {
            return Ok(Verdict::Baseline);
        }
        if e.kind != "added" {
            return Ok(Verdict::Change);
        }
        Ok(baseline::found_as(tx, run_id, &e.subject)?.unwrap_or(Verdict::Change))
    })?;
    Ok(held)
}

/// Writes the reading of the ways this build does not read that checkouts hold, `present` with how
/// many hold each. `missed` is why not every checkout was looked into, and `none_found` whether
/// none was.
fn write_ways_not_read(
    run: &mut Run,
    reading: &Reading,
    present: &BTreeMap<String, usize>,
    missed: Option<(&str, Cause)>,
    none_found: bool,
) -> rusqlite::Result<()> {
    let (completeness, reason, gap) = if present.is_empty() {
        match missed {
            Some((why, cause)) if none_found => ("none", Some(why.to_string()), Gap::of(cause)),
            Some((why, cause)) => ("partial", Some(why.to_string()), Gap::of(cause)),
            None => ("full", None, Gap::default()),
        }
    } else {
        let named: Vec<String> = present
            .iter()
            .map(|(name, n)| {
                format!(
                    "{name} in {}",
                    figures::counted(*n as i64, "checkout", "checkouts")
                )
            })
            .collect();
        let lacks = present
            .keys()
            .map(|name| Lack::new(autorun::OTHER_WAY, Some(name)))
            .collect();
        let gap = Gap {
            cause: Some(Cause::NoReader),
            lacks,
            ..Gap::default()
        };
        ("none", Some(format!("not read: {}", named.join("; "))), gap)
    };
    run.apply(reading, completeness, reason.as_deref(), &gap)
}

/// Writes the reading of the places of the home folder this build does not read, by name.
fn write_home_not_read(
    run: &mut Run,
    reading: &Reading,
    in_home: &[String],
) -> rusqlite::Result<()> {
    let (completeness, reason, gap) = if in_home.is_empty() {
        ("full", None, Gap::default())
    } else {
        let gap = Gap {
            cause: Some(Cause::NoReader),
            lacks: in_home
                .iter()
                .map(|name| Lack::new(autorun::OTHER_HOME, Some(name)))
                .collect(),
            ..Gap::default()
        };
        (
            "none",
            Some(format!("not read: {}", in_home.join("; "))),
            gap,
        )
    };
    run.apply(reading, completeness, reason.as_deref(), &gap)
}

#[cfg(test)]
pub(super) mod tests;
