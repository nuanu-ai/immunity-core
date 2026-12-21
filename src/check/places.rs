//! Watched places and other autoruns.

use super::{Applied, Args, Rows, Run, Visited, not_looked_into_when_met};
use crate::baseline::Verdict;
use crate::event_log::files::{COLLECTOR_PLIST, EARLIER_PLISTS};
use crate::store::{Cause, Gap, Lack, Reading, Statement};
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
/// readings, by scope and kind, that a change touched. Returns the rows printed under the
/// report line and how many findings it opened.
pub(crate) fn watch_places(
    run: &mut Run,
    args: &Args,
    checkouts: &[checkouts::Checkout],
    only: Option<&BTreeSet<watched::Reading>>,
    walk_failure: Option<&str>,
    parsed: &mut git_hooks::Parsed,
) -> Result<(Rows, usize), Box<dyn Error>> {
    let (rows, seen) = read_watched(run, args, checkouts, only, walk_failure, parsed)?;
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
/// baseline, or read for the first time. Returns the rows the run prints after its line:
/// change, kind, path and why, where paths are text from the machine; and what changed, for
/// the rules. What the line counts is read back from the store by `status::summary`.
///
/// With `only`, it makes only those readings, each whole, and writes coverage for them alone:
/// what it did not read keeps the coverage, and the time, of the reading that last read it.
fn read_watched(
    run: &mut Run,
    args: &Args,
    checkouts: &[checkouts::Checkout],
    only: Option<&BTreeSet<watched::Reading>>,
    walk_failure: Option<&str>,
    parsed: &mut git_hooks::Parsed,
) -> Result<(Rows, Vec<observed::Observed>), Box<dyn Error>> {
    let (run_id, machine) = (run.run_id.to_string(), run.machine.to_string());
    let wanted = |scope: &str, kind: &str| {
        only.is_none_or(|o| o.contains(&(scope.to_string(), kind.to_string())))
    };
    let mut rows: Rows = Vec::new();
    let mut seen = Vec::new();
    let mut observe = |change: &'static str, place: &str, file: &str| {
        seen.push(observed::Observed {
            change,
            place: place.to_string(),
            file: file.to_string(),
        });
    };
    let roots = watched::Roots {
        home: &args.home,
        system: &args.system_root,
    };
    let rels: Vec<String> = checkouts.iter().map(|c| c.rel.clone()).collect();
    // The checkouts the store ever knew, read at most once for the whole reading: only the walk
    // and the reading of agents' sessions place one, and what this reading retracts stays known.
    let mut known = None;
    // What an earlier run read and this build has no row for is closed as retired before any
    // reading compares with it: not shown as watched, never told as removed, and said once in
    // the run's line (`run`), the watcher's included. Only a reading of every place does it: a
    // build's rows change between runs, never between two looks of a watcher, which would pay
    // for it at every change.
    if only.is_none() {
        let known = known.insert(baseline::past_checkouts(run.tx)?);
        let r = Reading {
            reader: watched::READER,
            scope: &machine,
            kind: "",
            run_id: &run_id,
            at: run.at,
            observed_at: run.at,
        };
        look::retire_unread(run.tx, &r, known)?;
    }
    // Whether a thing is new where a reading of its kind in another scope placed it is told by
    // what was placed when the run began, whatever order the readings come in.
    run.settle.at_start = lifecycle::placements(run.tx, watched::READER)?;
    let mut placed = Vec::new();
    for (watched_as, kind) in watched::kinds() {
        progress::mark(progress::Place::Watched);
        if kind == watched::HOOK_KIND || kind == targets::KIND || !wanted(&machine, kind) {
            continue;
        }
        placed.push(Placed {
            scope: machine.clone(),
            watched_as,
            kind: kind.to_string(),
            look: watched::look_machine(&roots, kind),
            elsewhere: None,
            git_file: false,
            coverage: None,
            checkouts: Vec::new(),
        });
    }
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
    for c in checkouts {
        progress::mark(progress::Place::Checkout);
        let scope = format!("checkout:{machine}/{}", c.rel);
        if !wanted(&scope, watched::HOOK_KIND) {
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
            watched::Hooks::GitFile => elsewhere(Cause::NoReader, watched::GIT_FILE.to_string()),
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
    // A checkout the store holds that is still there in another form, as a link where its
    // folder was: it is not gone, and its hooks are not looked at through the link.
    let start = checkouts::start(args.checkouts_root.as_deref(), &args.home);
    for rel in checkouts::moved(run.tx, &machine, &start)? {
        progress::mark(progress::Place::Checkout);
        let scope = format!("checkout:{machine}/{rel}");
        if !wanted(&scope, watched::HOOK_KIND) {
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
    if let Some(git) = git {
        *parsed = git.kept();
    }
    // Each way code runs by itself that is read here, in every checkout or in the home
    // folder, as one reading of this machine. Before checkouts were ever looked for on this
    // machine a reading over them would look into none and say that it read every checkout,
    // so it is not made then; and what is held about a checkout not looked into is kept as
    // it was: the reading names those checkouts as not looked into (`look::Look::short_of`).
    let visited = Visited::of(run.tx, &machine, checkouts)?;
    for point in autorun::POINTS.iter().filter(|p| p.read_here()) {
        progress::mark(progress::Place::Watched);
        if !wanted(&machine, &point.kind()) {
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
                rels.clone(),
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
            scope: machine.clone(),
            watched_as: point.watched_as().unwrap_or_default(),
            kind: point.kind(),
            coverage: Some((completeness, reason, cause)),
            look: looked.look,
            elsewhere: None,
            git_file: false,
            checkouts: over,
        });
    }

    // A file that could not be read is weighed by everything this pass read, before any row.
    let mut looks: Vec<&mut look::Look> = placed.iter_mut().map(|p| &mut p.look).collect();
    closed::settle(run.tx, &machine, &roots, &mut looks, &[])?;
    // What the startup items name as the programs they start, read once every other kind is read
    // and settled: a program another kind reads is that kind's alone, and what this pass read is
    // evidence for one that could not be opened (`targets::read`). At a check only, since a
    // watcher neither subscribes to them nor reads them.
    let targets = if only.is_none() && !run_id.starts_with(store::WATCH_RUN) {
        let all: Vec<&look::Look> = placed.iter().map(|p| &p.look).collect();
        let items: Vec<&look::Look> = (placed.iter())
            .filter(|p| targets::runs_of(p.watched_as).is_some())
            .map(|p| &p.look)
            .collect();
        let (look, read) = targets::read(run.tx, &machine, &roots, &items, &all)?;
        // What each startup item runs, told or not, is a unit of its own (`fault.rs`).
        let (tx, kind) = (run.tx, targets::KIND);
        baseline::record(tx, watched::READER, kind, &run_id, run.at, &read.told, &[])?;
        for unit in &read.untold {
            baseline::judged_unread(tx, watched::READER, kind, unit, &run_id)?;
        }
        let (completeness, reason, gap) = read.coverage(&look);
        placed.push(Placed {
            scope: machine.clone(),
            watched_as: targets::TARGET,
            kind: targets::KIND.to_string(),
            look,
            elsewhere: None,
            git_file: false,
            coverage: Some((completeness, reason, gap.cause)),
            checkouts: Vec::new(),
        });
        Some((read, gap))
    } else {
        None
    };
    // The raw copy: kind, path, checksum and link target, one line per entry; never content.
    let mut raw = String::new();
    let mut lines: Vec<Vec<usize>> = Vec::new();
    let mut n = 0;
    for p in &placed {
        let mut mine = Vec::new();
        for e in &p.look.entries {
            let content = match &e.content {
                watched::Content::Unread(_, why, _) => format!("not read: {why}"),
                other => other.literal().unwrap_or_default(),
            };
            let link = e.link.as_deref().unwrap_or_default();
            raw.push_str(&format!(
                "{}\t{}\t{}\t{}\n",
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
    let siblings = worktrees::Siblings::of(run.tx, &machine, &run_id, checkouts, &args.home)?;
    let read: BTreeMap<&Unit, &watched::Entry> = placed
        .iter()
        .flat_map(|p| &p.look.entries)
        .map(|e| (&e.unit, e))
        .collect();
    let first_check = !baseline::checked_before(run.tx, &run_id)?;
    // What was read for the first time, by the place that holds it.
    let mut first_reads: BTreeMap<String, usize> = BTreeMap::new();
    let known = match known {
        Some(known) => known,
        None if placed.iter().any(|p| p.told().is_some()) => baseline::past_checkouts(run.tx)?,
        None => BTreeSet::new(),
    };

    for (p, mine) in placed.iter().zip(&lines) {
        progress::mark(progress::Place::Watched);
        let reading = Reading {
            reader: watched::READER,
            scope: &p.scope,
            kind: &p.kind,
            run_id: &run_id,
            at: run.at,
            observed_at: run.at,
        };
        let tx = run.tx;
        let judge = baseline::Judge {
            tx,
            reader: watched::READER,
            kind: &p.kind,
            run_id: &run_id,
            first_check,
            checkouts: &p.checkouts,
        };
        let file_id = |unit: &Unit| format!("file:{machine}/{unit}");
        let tg = targets.as_ref().filter(|_| p.kind == targets::KIND);
        // A program newly named after its kind was first read is a change, which its item's
        // rule tells; before, what is named is judged as any first reading (`baseline.rs`).
        let targets_read = tg.is_some()
            && store::read_before(tx, watched::READER, &machine, targets::KIND, &run_id)?;
        let hooks = p
            .checkouts
            .first()
            .filter(|_| p.kind == watched::HOOK_KIND)
            .map(|c| Unit::whole(format!("{c}/.git/hooks")));
        // Whether an earlier run told the folder this checkout's hooks are run from.
        let told_before = match p.checkouts.first() {
            Some(c) => judge.part_read_before(&watched::hooks_told(c))?,
            None => false,
        };
        let verdict_for = |unit: &Unit| -> rusqlite::Result<Verdict> {
            let verdict = judge.verdict(unit)?;
            if verdict == Verdict::FirstRead && targets_read {
                return Ok(Verdict::Change);
            }
            if verdict == Verdict::FirstRead
                && let Some(hooks) = &hooks
            {
                // A hook is judged as if in `.git/hooks`, as a path outside belongs to its
                // checkout too. Only a folder told before shows that Git now runs hooks from
                // another one; a folder told for the first time is new only in a new checkout.
                let there = Unit::whole(format!(
                    "{hooks}/{}",
                    unit.path.rsplit('/').next().unwrap_or_default()
                ));
                if told_before {
                    return judge.verdict(&there);
                }
                if judge.facts(&there)?.in_new_checkout {
                    return Ok(Verdict::Change);
                }
            }
            Ok(verdict)
        };
        // The place a thing read for the first time is told by: its checkout, the folder that
        // was listed, or its file.
        let group = |unit: &Unit| {
            if let Some(c) = judge.checkout_of(&unit.path) {
                return c.to_string();
            }
            let folder = baseline::parent(&unit.path);
            if p.look
                .read_units()
                .iter()
                .any(|r| r.part.is_empty() && r.path == folder)
            {
                folder.to_string()
            } else {
                unit.path.clone()
            }
        };
        let mut statements = Vec::new();
        let mut units = HashMap::new();
        for (e, line) in p.look.entries.iter().zip(mine) {
            progress::mark(progress::Place::Recorded);
            let subject = file_id(&e.unit);
            units.insert(subject.clone(), &e.unit);
            let source_ref = format!("{raw_file}:{line}");
            statements.push(Statement {
                subject: subject.clone(),
                predicate: "watched_as",
                object: e.watched_as.to_string(),
                source_ref: source_ref.clone(),
            });
            if let Some((t, _)) = tg {
                statements.extend(t.by(&e.unit, &subject, &source_ref));
            }
            statements.push(Statement {
                subject,
                predicate: "located_on",
                object: p.scope.clone(),
                source_ref,
            });
        }
        // What the reading does not cover keeps what was known of it (`look::Look::covers`), so
        // that the rest of the reading is compared whole: what is gone from a unit read in full
        // is gone, whatever failed elsewhere. A part of a file that could not be read, its
        // neighbours read, keeps only its own. Hooks kept elsewhere keep all of theirs.
        let held = baseline::units_of(tx, &reading)?;
        let may_go = |subject: &str| p.look.covers(held.get(subject));
        baseline::remember_units(tx, &reading, &units)?;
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
        let mut gap = if let Some((_, gap)) = tg {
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
        let with_basis: Vec<(&str, &Statement)> =
            statements.iter().map(|s| (watched::BASIS, s)).collect();
        let applied = Applied {
            completeness,
            reason: reason.as_deref(),
            gap: &gap,
            compared: "full",
        };
        // Collector launch daemons in `/Library/LaunchDaemons` whose read bytes match what this
        // build's `install` writes: journaled with a note and not raised by `watched.autostart`.
        let own_collector: BTreeSet<String> = p
            .look
            .entries
            .iter()
            .filter(|e| events::own_collector_daemon(e))
            .map(|e| file_id(&e.unit))
            .collect();
        // Verify the replacement and all four absences in this reading.
        if p.kind == watched::AUTOSTART_KIND
            && own_collector.contains(&format!("file:{machine}//{COLLECTOR_PLIST}"))
            && EARLIER_PLISTS.iter().all(|rel| {
                let u = Unit::whole(format!("/{rel}"));
                p.look.covers(Some(&u)) && !units.contains_key(&file_id(&u))
            })
        {
            run.settle.replaced_daemons = EARLIER_PLISTS
                .map(|rel| format!("file:{machine}//{rel}"))
                .into();
        }
        let mut judged: HashMap<String, Verdict> = HashMap::new();
        let (events, _) = run.apply_noted(
            &reading,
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
                let v = verdict_for(unit)?;
                judged.insert(e.subject.clone(), v);
                Ok(v)
            },
            &|e| {
                own_collector
                    .contains(&e.subject)
                    .then_some(events::OWN_DAEMON_NOTE)
            },
        )?;
        let mut new = BTreeSet::new();
        for (e, verdict) in events {
            progress::mark(progress::Place::Recorded);
            // A hook another checkout's reading placed when this run began is not new here.
            let elsewhere = run.placed_at_start(&reading, &e.subject)?;
            match (verdict, e.kind, e.predicate.as_str()) {
                (Verdict::Change, "added", "watched_as") => {
                    let Some(unit) = units.get(&e.subject).copied() else {
                        continue;
                    };
                    match siblings.same_as(unit, &read) {
                        Some((checkout, there)) => {
                            let content = read.get(unit).and_then(|e| e.content.literal());
                            let ids = (format!("checkout:{machine}/{checkout}"), file_id(&there));
                            worktrees::journal(
                                run.tx, &reading, &e.subject, content, &ids.0, &ids.1,
                            )?;
                        }
                        None if elsewhere || own_collector.contains(&e.subject) => {}
                        None => {
                            // As it is watched now: a key apart from its row is of its own kind
                            // (`autorun::Apart`).
                            observe("new", e.new.as_deref().unwrap_or_default(), &e.subject);
                        }
                    }
                    rows.push(["new"]);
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
                    if let Some((checkout, there)) = siblings.same_as(unit, &read) {
                        let content = read.get(unit).and_then(|e| e.content.literal());
                        let ids = (format!("checkout:{machine}/{checkout}"), file_id(&there));
                        worktrees::journal(run.tx, &reading, &e.subject, content, &ids.0, &ids.1)?;
                        continue;
                    }
                    *first_reads.entry(group(unit)).or_default() += 1;
                }
                _ => {}
            }
        }
        // What is there and could not be read, or leads where it is not looked into, is judged
        // by the same three cases as what was read, once while it stays so. Losing sight of a
        // unit read before is a change, and so is a thing new to a listing or in a new
        // checkout: found by the rule of its kind, with why. What was known of it is kept, so
        // reading it again later brings what changed meanwhile as changes. Hooks no longer
        // where they were are lost sight of when they were read there before; a new worktree's
        // hooks were never here. A worktree made where a watcher saw one removed meets a unit
        // read before as well: the watcher found no `.git/hooks` there, and an absent folder is
        // read in full. So where `.git` is a file, sight is lost only of a checkout whose hook
        // the store still holds, in `.git/hooks` or in the folder its configuration named.
        let holds_hook = || -> rusqlite::Result<bool> {
            tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM assertion WHERE layer = 'live' AND reader = ?1
                   AND scope = ?2 AND kind = ?3 AND predicate = 'watched_as')",
                rusqlite::params![watched::READER, p.scope, p.kind],
                |r| r.get(0),
            )
        };
        let unread_now: Vec<(Unit, String)> = match (&p.elsewhere, &hooks) {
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
            if baseline::judged_unread(tx, watched::READER, &p.kind, unit, &run_id)? {
                continue;
            }
            let id = file_id(unit);
            match verdict_for(unit)? {
                Verdict::Change => {
                    lost_sight(run.tx, &reading, &id, why)?;
                    observe(findings::NOT_READ, p.watched_as, &id);
                }
                Verdict::FirstRead => {
                    *first_reads.entry(group(unit)).or_default() += 1;
                }
                Verdict::Baseline => {}
            }
        }
        // The units a failure said as a whole names are marked with it and raise nothing.
        for unit in p.look.named_units() {
            progress::mark(progress::Place::Recorded);
            baseline::judged_unread(tx, watched::READER, &p.kind, unit, &run_id)?;
        }
        // Told where Git runs the checkout's hooks from, the reading found absent what it did
        // not reach in the checkout, as a folder no longer configured.
        if let Some(c) = p.told() {
            let (reader, kind) = (watched::READER, &p.kind);
            baseline::found_absent_within(tx, reader, kind, &machine, &known, c, &run_id)?;
        }

        for (e, line) in p.look.entries.iter().zip(mine) {
            progress::mark(progress::Place::Recorded);
            if tg.is_some_and(|(t, _)| t.judged_elsewhere(&e.unit)) {
                continue;
            }
            let id = file_id(&e.unit);
            let source_ref = format!("{raw_file}:{line}");
            let mut statements = Vec::new();
            if let Some(literal) = e.content.literal() {
                statements.push(Statement {
                    subject: id.clone(),
                    predicate: "has_content",
                    object: literal,
                    source_ref: source_ref.clone(),
                });
            }
            if let Some((t, _)) = tg {
                statements.extend(t.signature(&e.unit, &id, &source_ref));
            }
            if let Some(link) = &e.link {
                statements.push(Statement {
                    subject: id.clone(),
                    predicate: "links_to",
                    object: link.clone(),
                    source_ref,
                });
            }
            let read_before =
                store::read_before(tx, watched::READER, &id, watched::CONTENT, &run_id)?;
            let (completeness, reason, gap) =
                watched::content_coverage(&e.content, e.link.is_some());
            let reading = Reading {
                scope: &id,
                kind: watched::CONTENT,
                ..reading
            };
            let lost = completeness != "full"
                && store::read_full_before(tx, watched::READER, &id, watched::CONTENT, &run_id)?;
            // The content of a file judged in this reading is judged with it; content read for
            // the first time in a file read before was read for the first time.
            let entry = judged.get(&id).copied();
            let applied = Applied {
                completeness,
                reason,
                gap: &gap,
                compared: completeness,
            };
            let own_daemon = own_collector.contains(&id);
            let (events, _) = run.apply_noted(
                &reading,
                &applied,
                &statements
                    .iter()
                    .map(|s| (watched::BASIS, s))
                    .collect::<Vec<_>>(),
                &|_| true,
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
            let told = events.iter().any(|(ev, v)| {
                *v == Verdict::FirstRead && !(attributes && ev.predicate == "has_content")
            });
            if told && entry.is_none() {
                *first_reads.entry(group(&e.unit)).or_default() += 1;
            }
            // A change of where the file leads is told by its row's own kind, also on an entry
            // new in this run; a change of what the entry holds, by the entry's
            // (`autorun::Apart`). One observation for each kind and thing: the entry's own kind
            // of a new entry was decided at its arrival, told or the same as in a sibling.
            let changed: BTreeSet<&str> = events
                .iter()
                .filter(|(_, v)| *v == Verdict::Change)
                .map(|(ev, _)| match ev.predicate.as_str() {
                    "links_to" => p.watched_as,
                    _ => e.watched_as,
                })
                .collect();
            // A program a startup item runs, updated by its publisher, or one of the collector's
            // own launch daemons matching what this build installs, raises nothing: the journal
            // holds the change.
            let quiet = tg.is_some_and(|(t, _)| t.quiet(&e.unit)) || own_daemon;
            for &place in &changed {
                if !(new.contains(&id) && place == e.watched_as) && !quiet {
                    observe("changed", place, &id);
                }
            }
            if !changed.is_empty() && !new.contains(&id) {
                rows.push(["changed"]);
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
                    &run_id,
                )?
            {
                lost_sight(run.tx, &reading, &id, reason.unwrap_or_default())?;
                observe(findings::NOT_READ, e.watched_as, &id);
            }
        }
        baseline::record(
            run.tx,
            watched::READER,
            &p.kind,
            &run_id,
            run.at,
            p.look.read_units(),
            p.look.seen_units(),
        )?;
    }
    // One journal entry per place read for the first time, which the finding that tells them
    // rests on.
    for (place, n) in first_reads {
        let id = if rels.iter().any(|r| r == &place) {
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
    let mut guarded: Vec<PathBuf> = placed
        .iter()
        .flat_map(|p| p.look.guarded.iter().cloned())
        .collect();
    // Which folders macOS asks permission for the reader met is said by a reading of every
    // place: one of some places did not meet those the others lead into. A watcher reads no
    // program the startup items run, so a folder only a program led into stays named until a
    // check reads the programs again.
    if only.is_none() {
        if targets.is_none() {
            let latest = format!("SELECT {}", store::latest_id_of("?1", "?2", "?3"));
            let named = [watched::READER, machine.as_str(), guarded::KIND];
            let latest: Option<i64> = run.tx.query_row(&latest, named, |r| r.get(0))?;
            let rows = store::unread_of(run.tx, &Vec::from_iter(latest))?;
            let paths = rows.into_iter().flatten().filter_map(|u| u.path);
            guarded.extend(paths.map(|path| args.home.join(path)));
        }
        guarded.sort();
        guarded.dedup();
        not_looked_into_when_met(run, watched::READER, &guarded, &args.home)?;
    }
    if placed.iter().any(|p| {
        !p.look.entries.is_empty() || p.look.not_read().next().is_some() || p.elsewhere.is_some()
    }) {
        run.readers += 1;
    }
    Ok((rows, seen))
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
            subject: machine.clone(),
            predicate: autorun::HOLDS,
            object: point.name(),
            source_ref: "~".to_string(),
        });
        if !point.read() {
            in_home.push(point.name());
        }
    }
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
    // What is held about a checkout this run did not look into is held back as it was, so
    // the rest is compared whole, and the reading says why it is not.
    let visited = Visited::of(run.tx, &machine, found)?;
    let prefix = format!("checkout:{machine}/");
    let may_go = |subject: &str| {
        (subject.strip_prefix(&prefix))
            .is_none_or(|rel| !visited.held.contains(rel) || visited.looked.contains(rel))
    };
    let missed = visited.missed(walk_failure);
    let gap = Gap::when(missed.map(|(_, cause)| cause));
    let with_basis: Vec<(&str, &Statement)> =
        statements.iter().map(|s| (watched::BASIS, s)).collect();
    // The home folder is read whatever was missed, so the reading is never none.
    let applied = Applied {
        completeness: if missed.is_some() { "partial" } else { "full" },
        reason: missed.map(|(why, _)| why),
        gap: &gap,
        compared: "full",
    };
    // The ways a checkout found in this run holds are judged as finding it was.
    let tx = run.tx;
    let (_, held) = run.apply_judged(&present_kind, &applied, &with_basis, &may_go, &mut |e| {
        if !read_before {
            return Ok(Verdict::Baseline);
        }
        if e.kind != "added" {
            return Ok(Verdict::Change);
        }
        Ok(baseline::found_as(tx, run_id.as_str(), &e.subject)?.unwrap_or(Verdict::Change))
    })?;
    // The ways not read that checkouts hold, those held back as they were among them.
    let mut present: BTreeMap<String, usize> = BTreeMap::new();
    let said = statements.iter().map(|s| (&s.subject, &s.object));
    for (subject, object) in said.chain(held.iter().map(|(s, _, o)| (s, o))) {
        let way = autorun::ways().find(|(p, _)| p.name() == *object);
        if subject.starts_with(&prefix) && way.is_some_and(|(p, _)| !p.read()) {
            *present.entry(object.clone()).or_default() += 1;
        }
    }
    let (completeness, reason, gap) = if present.is_empty() {
        match missed {
            Some((why, cause)) if found.is_empty() => {
                ("none", Some(why.to_string()), Gap::of(cause))
            }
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
    run.apply(
        &on_machine(autorun::OTHERS_KIND),
        watched::BASIS,
        completeness,
        reason.as_deref(),
        &gap,
        &[],
    )?;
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
    run.apply(
        &on_machine(autorun::HOME_OTHERS_KIND),
        watched::BASIS,
        completeness,
        reason.as_deref(),
        &gap,
        &[],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{Settle, settled};
    use super::*;
    use crate::contract::v1::evidence::Body;
    use crate::{answer, common, covered, plist, status};

    /// A check of the machine `mac` that asks nothing outside the test's folders.
    fn args_at(store: PathBuf, home: PathBuf, system_root: PathBuf) -> Args {
        Args {
            store,
            machine: "mac".into(),
            brew: None,
            brew_input: None,
            servers_input: None,
            home,
            checkouts_root: None,
            sessions_root: None,
            tailscale: None,
            dscl: Some(PathBuf::from(crate::common::DSCL)),
            threats_input: None,
            osv_crates_input: None,
            osv_npm_input: None,
            osv_pypi_input: None,
            curl: None,
            system_root,
            indicators: None,
            form: answer::Form::Text,
            #[cfg(debug_assertions)]
            test_gate: None,
        }
    }

    #[test]
    fn read_watched_counts_first_reads_and_reports_changed_only_for_existing_changed_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = common::Scratch::new("main-read-watched");
        let home = dir.join("home");
        let sys = dir.join("sys");
        let agents = home.join("Library/LaunchAgents");
        std::fs::create_dir_all(&agents).unwrap();
        std::fs::create_dir_all(&sys).unwrap();
        let store_path = dir.join("store.db");
        let mut conn = store::open_or_make(&store_path).unwrap();
        let tx = conn.transaction().unwrap();
        store::put_entity(&tx, "machine:mac").unwrap();
        let kind_of = |path: &str| {
            let found = autorun::places().find(|(p, _)| p.paths.contains(&path));
            found.unwrap().1.1.to_string()
        };
        // A prior check that read both kinds, so that what they hold is judged FirstRead
        // rather than as the silent first reading of a kind.
        let (zshrc_kind, agents_kind) = (kind_of(".zshrc"), kind_of("Library/LaunchAgents"));
        let (w, prior) = (watched::READER, [(checkouts::READER, checkouts::KIND)]);
        for (reader, kind) in prior
            .into_iter()
            .chain([(w, &*zshrc_kind), (w, &*agents_kind)])
        {
            let (scope, run_id) = ("machine:mac", "run-0");
            let (at, observed_at) = (1, 1);
            let r = Reading {
                reader,
                scope,
                kind,
                run_id,
                at,
                observed_at,
            };
            store::put_coverage(&tx, &r, "full", None, &Gap::default()).unwrap();
        }
        tx.commit().unwrap();

        let args = args_at(store_path.clone(), home.clone(), sys);
        let only = BTreeSet::from([
            ("machine:mac".to_string(), zshrc_kind),
            ("machine:mac".to_string(), agents_kind),
        ]);
        let pass = |conn: &mut rusqlite::Connection, run_id: &str, at: i64| {
            let tx = conn.transaction().unwrap();
            let mut run = Run {
                tx: &tx,
                home: &dir,
                run_id,
                at,
                machine: "machine:mac",
                notes: Vec::new(),
                readers: 0,
                settle: Settle::default(),
            };
            let mut parsed = git_hooks::Parsed::default();
            let (rows, _) =
                read_watched(&mut run, &args, &[], Some(&only), None, &mut parsed).unwrap();
            let first_reads: Vec<(String, String)> = tx
                .prepare(
                    "SELECT subject, new_value FROM journal
                     WHERE run_id = ?1 AND entry = 'place_first_read' ORDER BY subject",
                )
                .unwrap()
                .query_map([run_id], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            tx.commit().unwrap();
            (rows, first_reads)
        };

        // Run 1: closed `LaunchAgents` folder (unread first-read) and unreadable `.zshrc`
        // (watched_as recorded, content unread).
        let zshrc = home.join(".zshrc");
        std::fs::write(&zshrc, "echo 1\n").unwrap();
        std::fs::set_permissions(&zshrc, std::fs::Permissions::from_mode(0o000)).unwrap();
        std::fs::set_permissions(&agents, std::fs::Permissions::from_mode(0o000)).unwrap();
        let (_, fr1) = pass(&mut conn, "run-1", 10);
        std::fs::set_permissions(&zshrc, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&agents, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            fr1.iter()
                .any(|(s, n)| s.ends_with("/Library/LaunchAgents") && n == "1"),
            "{fr1:?}"
        );

        // Run 2: `.zshrc` becomes readable (content first-read on a known entry, not reported as
        // changed).
        let (rows2, fr2) = pass(&mut conn, "run-2", 20);
        assert!(
            fr2.iter().any(|(s, n)| s.ends_with("/.zshrc") && n == "1"),
            "{fr2:?}"
        );
        assert!(!rows2.contains(&["changed"]), "{rows2:?}");

        // Run 3: unchanged files report no change; a brand-new `.zprofile` is only "new".
        std::fs::write(home.join(".zprofile"), "echo p\n").unwrap();
        let (rows3, _) = pass(&mut conn, "run-3", 30);
        assert!(rows3.contains(&["new"]), "{rows3:?}");
        assert!(!rows3.contains(&["changed"]), "{rows3:?}");

        // Run 4: modifying an existing watched file reports "changed".
        std::fs::write(&zshrc, "echo 2\n").unwrap();
        let (rows4, _) = pass(&mut conn, "run-4", 40);
        assert!(rows4.contains(&["changed"]), "{rows4:?}");
    }

    #[test]
    fn own_collector_daemons_added_and_changed_journal_without_autostart_finding_and_anything_else_raises()
     {
        use std::os::unix::fs::PermissionsExt;
        let dir = common::Scratch::new("main-own-collector-daemons");
        let home = dir.join("home");
        let sys = dir.join("sys");
        let daemons = sys.join("Library/LaunchDaemons");
        let sys_agents = sys.join("Library/LaunchAgents");
        let user_agents = home.join("Library/LaunchAgents");
        for folder in [&daemons, &sys_agents, &user_agents] {
            std::fs::create_dir_all(folder).unwrap();
        }
        let store_path = dir.join("store.db");
        let mut conn = store::open_or_make(&store_path).unwrap();
        {
            let tx = conn.transaction().unwrap();
            store::put_entity(&tx, "machine:mac").unwrap();
            tx.commit().unwrap();
        }
        let args = args_at(store_path.clone(), home.clone(), sys.clone());
        let only = BTreeSet::from([(
            "machine:mac".to_string(),
            watched::AUTOSTART_KIND.to_string(),
        )]);
        let pass = |conn: &mut rusqlite::Connection, run_id: &str, at: i64| -> usize {
            let tx = conn.transaction().unwrap();
            store::journal_note(&tx, at, run_id, "run_started", "").unwrap();
            let mut run = Run {
                tx: &tx,
                home: &dir,
                run_id,
                at,
                machine: "machine:mac",
                notes: Vec::new(),
                readers: 0,
                settle: Settle::default(),
            };
            let mut parsed = git_hooks::Parsed::default();
            let (mut rows, mut opened) =
                watch_places(&mut run, &args, &[], Some(&only), None, &mut parsed).unwrap();
            opened += settled(&mut run, &mut rows).unwrap();
            store::journal_note(&tx, at, run_id, "run_finished", "").unwrap();
            tx.commit().unwrap();
            opened
        };
        let autostart_findings = |conn: &rusqlite::Connection| -> Vec<(String, String, String)> {
            findings::all(conn, 1000)
                .unwrap()
                .into_iter()
                .filter(|f| f.rule == "watched.autostart")
                .map(|f| (f.about, f.state, f.last_seen.1))
                .collect()
        };
        let journal_notes = |conn: &rusqlite::Connection,
                             run_id: &str,
                             subject: &str|
         -> Vec<(String, String, Option<String>)> {
            conn.prepare(
                "SELECT entry, predicate, text FROM journal
                 WHERE run_id = ?1 AND subject = ?2 AND entry IN ('added', 'changed', 'removed')
                 ORDER BY seq",
            )
            .unwrap()
            .query_map(rusqlite::params![run_id, subject], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
        };

        let filter_bytes: &[u8] =
            include_bytes!("../../scripts/event-level/ai.nuanu.immunity.core.event-filter.plist");
        let eslogger_bytes: &[u8] =
            include_bytes!("../../scripts/event-level/ai.nuanu.immunity.core.eslogger.plist");
        let tidy_bytes: &[u8] =
            include_bytes!("../../scripts/event-level/ai.nuanu.immunity.core.event-tidy.plist");

        // Run 1: baseline with empty launch folders.
        assert_eq!(pass(&mut conn, "run-1", 10), 0);
        assert!(autostart_findings(&conn).is_empty());

        // Run 2: add all three collector daemons with exact build content -> no findings,
        // journaled with OWN_DAEMON_NOTE and visible in status's watched changes.
        for (rel, bytes) in [
            (events::FILTER_PLIST, filter_bytes),
            (events::PLIST, eslogger_bytes),
            (events::TIDY_PLIST, tidy_bytes),
        ] {
            std::fs::write(sys.join(rel), bytes).unwrap();
        }
        assert_eq!(pass(&mut conn, "run-2", 20), 0);
        assert!(autostart_findings(&conn).is_empty());
        for rel in [events::FILTER_PLIST, events::PLIST, events::TIDY_PLIST] {
            let subject = format!("file:machine:mac//{rel}");
            let notes = journal_notes(&conn, "run-2", &subject);
            assert!(
                notes.iter().any(|(e, p, t)| e == "added"
                    && p == "watched_as"
                    && t.as_deref() == Some(events::OWN_DAEMON_NOTE)),
                "{rel}: {notes:?}"
            );
            assert!(
                notes.iter().any(|(e, p, t)| e == "added"
                    && p == "has_content"
                    && t.as_deref() == Some(events::OWN_DAEMON_NOTE)),
                "{rel}: {notes:?}"
            );
        }
        let st = status::state(&conn, &dir, &sys, 20).unwrap();
        let summary = st.summary.as_ref().unwrap();
        for rel in [events::FILTER_PLIST, events::PLIST, events::TIDY_PLIST] {
            let path = format!("/{rel}");
            assert!(
                summary
                    .changes
                    .iter()
                    .any(|c| c.run_id == "run-2" && c.change == "new" && c.path == path),
                "{path} missing from watched changes"
            );
        }

        // Run 3: change all three to different valid build content -> no findings, journaled with
        // OWN_DAEMON_NOTE.
        std::fs::write(
            sys.join(events::FILTER_PLIST),
            plist::binary_of(filter_bytes),
        )
        .unwrap();
        let eslogger_req = std::str::from_utf8(eslogger_bytes)
            .unwrap()
            .replace("\t\t<string>deleteextattr</string>\n", "")
            .replace("\t\t<string>gatekeeper_user_override</string>\n", "");
        std::fs::write(sys.join(events::PLIST), eslogger_req.as_bytes()).unwrap();
        let tidy_3gib = std::str::from_utf8(tidy_bytes)
            .unwrap()
            .replace("2147483648", "3221225472");
        std::fs::write(sys.join(events::TIDY_PLIST), tidy_3gib.as_bytes()).unwrap();
        assert_eq!(pass(&mut conn, "run-3", 30), 0);
        assert!(autostart_findings(&conn).is_empty());
        for rel in [events::FILTER_PLIST, events::PLIST, events::TIDY_PLIST] {
            let subject = format!("file:machine:mac//{rel}");
            let notes = journal_notes(&conn, "run-3", &subject);
            assert!(
                notes.iter().any(|(e, p, t)| e == "changed"
                    && p == "has_content"
                    && t.as_deref() == Some(events::OWN_DAEMON_NOTE)),
                "{rel}: {notes:?}"
            );
        }

        // Run 4: tamper eslogger with an extra key -> finding raised, no OWN_DAEMON_NOTE.
        let eslogger_tampered = std::str::from_utf8(eslogger_bytes)
            .unwrap()
            .replace("</dict>", "<key>Extra</key><true/></dict>");
        std::fs::write(sys.join(events::PLIST), eslogger_tampered.as_bytes()).unwrap();
        assert_eq!(pass(&mut conn, "run-4", 40), 1);
        let eslogger_id = format!("file:machine:mac//{}", events::PLIST);
        assert_eq!(
            autostart_findings(&conn),
            vec![(eslogger_id.clone(), "open".to_string(), "run-4".to_string())]
        );
        assert!(
            journal_notes(&conn, "run-4", &eslogger_id)
                .iter()
                .all(|(_, _, t)| t.is_none())
        );

        // Run 5: put eslogger right again -> no new finding, existing finding stays open and
        // unchanged at run-4, change journaled with OWN_DAEMON_NOTE.
        std::fs::write(sys.join(events::PLIST), eslogger_bytes).unwrap();
        assert_eq!(pass(&mut conn, "run-5", 50), 0);
        assert_eq!(
            autostart_findings(&conn),
            vec![(eslogger_id.clone(), "open".to_string(), "run-4".to_string())]
        );
        assert!(
            journal_notes(&conn, "run-5", &eslogger_id)
                .iter()
                .any(|(e, p, t)| e == "changed"
                    && p == "has_content"
                    && t.as_deref() == Some(events::OWN_DAEMON_NOTE))
        );

        // Run 6: replace event-filter with a symlink to valid bytes -> finding raised.
        let outside = dir.join("outside-filter.plist");
        std::fs::write(&outside, filter_bytes).unwrap();
        std::fs::remove_file(sys.join(events::FILTER_PLIST)).unwrap();
        std::os::unix::fs::symlink(&outside, sys.join(events::FILTER_PLIST)).unwrap();
        assert_eq!(pass(&mut conn, "run-6", 60), 1);
        let filter_id = format!("file:machine:mac//{}", events::FILTER_PLIST);
        assert!(
            autostart_findings(&conn)
                .iter()
                .any(|(a, s, r)| a == &filter_id && s == "open" && r == "run-6")
        );

        // Run 7: replace the symlink with the real regular file -> no new finding, existing
        // finding stays at run-6, link removal journaled with OWN_DAEMON_NOTE.
        std::fs::remove_file(sys.join(events::FILTER_PLIST)).unwrap();
        std::fs::write(sys.join(events::FILTER_PLIST), filter_bytes).unwrap();
        assert_eq!(pass(&mut conn, "run-7", 70), 0);
        assert!(
            autostart_findings(&conn)
                .iter()
                .any(|(a, s, r)| a == &filter_id && s == "open" && r == "run-6")
        );
        assert!(
            journal_notes(&conn, "run-7", &filter_id)
                .iter()
                .any(|(e, p, t)| e == "removed"
                    && p == "links_to"
                    && t.as_deref() == Some(events::OWN_DAEMON_NOTE))
        );

        // Run 8: same names in ~/Library/LaunchAgents and /Library/LaunchAgents raise findings.
        std::fs::write(
            user_agents.join("ai.nuanu.immunity.core.eslogger.plist"),
            eslogger_bytes,
        )
        .unwrap();
        std::fs::write(
            sys_agents.join("ai.nuanu.immunity.core.eslogger.plist"),
            eslogger_bytes,
        )
        .unwrap();
        assert_eq!(pass(&mut conn, "run-8", 80), 2);
        let found = autostart_findings(&conn);
        assert!(found.iter().any(|(a, _, _)| a
            == "file:machine:mac/Library/LaunchAgents/ai.nuanu.immunity.core.eslogger.plist"));
        assert!(found.iter().any(|(a, _, _)| a
            == "file:machine:mac//Library/LaunchAgents/ai.nuanu.immunity.core.eslogger.plist"));

        // Run 9: unreadable event-tidy raises finding, and unparsable bytes raise finding.
        let tidy_path = sys.join(events::TIDY_PLIST);
        std::fs::set_permissions(&tidy_path, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert_eq!(pass(&mut conn, "run-9", 90), 1);
        std::fs::set_permissions(&tidy_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(&tidy_path, b"not a plist").unwrap();
        let _ = pass(&mut conn, "run-10", 100);
        let tidy_id = format!("file:machine:mac//{}", events::TIDY_PLIST);
        assert!(
            autostart_findings(&conn)
                .iter()
                .any(|(a, s, r)| a == &tidy_id && s == "open" && r == "run-10")
        );

        // Removing the jobs without a replacement updates the open findings.
        for rel in [events::FILTER_PLIST, events::PLIST, events::TIDY_PLIST] {
            std::fs::remove_file(sys.join(rel)).unwrap();
        }
        pass(&mut conn, "run-11", 110);
        let found = autostart_findings(&conn);
        for rel in [events::FILTER_PLIST, events::PLIST, events::TIDY_PLIST] {
            let subject = format!("file:machine:mac//{rel}");
            assert!(found.contains(&(subject, "open".into(), "run-11".into())));
        }
    }

    fn removed_jobs(gone: &[&str], kept: &[&str]) -> (Closed, PathBuf, String) {
        let mut mac = Closed::new("collector-takeover", watched::AUTOSTART_KIND);
        let collector = mac.sys.join(COLLECTOR_PLIST);
        std::fs::create_dir_all(collector.parent().unwrap()).unwrap();
        let installed =
            include_str!("../../scripts/collector/ai.nuanu.immunity.core.collector.plist")
                .replace("@NAME@", "Immunity Events")
                .replace("@GIB@", "5");
        for rel in gone.iter().chain(kept) {
            std::fs::write(mac.sys.join(rel), "<plist/>").unwrap();
        }
        if !kept.is_empty() {
            std::fs::write(&collector, &installed).unwrap();
        }
        assert_eq!(mac.pass("baseline", 10), 0);
        for rel in gone {
            std::fs::remove_file(mac.sys.join(rel)).unwrap();
        }
        (mac, collector, installed)
    }

    #[test]
    fn a_collector_takeover_journals_each_removal_without_a_finding() {
        let (mut mac, path, installed) = removed_jobs(&EARLIER_PLISTS, &[]);
        std::fs::write(&path, &installed).unwrap();
        assert_eq!(mac.pass("takeover", 20), 0);
        assert!(mac.findings().is_empty());
        let sql = "SELECT count(*) FROM journal WHERE run_id = 'takeover' AND subject = ?1
                   AND entry = 'removed' AND predicate = 'watched_as'";
        for rel in EARLIER_PLISTS {
            let id = format!("file:machine:mac//{rel}");
            let count: i64 = mac.conn.query_row(sql, [id], |r| r.get(0)).unwrap();
            assert_eq!(count, 1, "{rel}");
        }
        std::fs::write(&path, installed.replace("<true/>", "<false/>")).unwrap();
        assert_eq!(mac.pass("changed", 30), 1);
        assert_eq!(mac.findings()[0].2.as_deref(), Some("changed"));
        std::fs::remove_file(path).unwrap();
        mac.pass("removed", 40);
        assert_eq!(mac.findings()[0].2.as_deref(), Some("gone"));
    }

    #[test]
    fn each_removed_job_raises_when_the_replacement_is_absent_tampered_or_still_waiting() {
        let all = EARLIER_PLISTS.as_slice();
        let recording = &[events::PLIST, events::FILTER_PLIST];
        for (gone, kept, tampered) in [
            (all, &[][..], false),
            (all, &[], true),
            (recording, &[events::TIDY_PLIST], false),
            (recording, &[events::SWITCH_PLIST], false),
        ] {
            let (mut mac, path, installed) = removed_jobs(gone, kept);
            let mut expected: Vec<_> = gone.iter().map(|&rel| (rel, "gone")).collect();
            if tampered {
                std::fs::write(path, installed.replace("<true/>", "<false/>")).unwrap();
                expected.push((COLLECTOR_PLIST, "new"));
            }
            assert_eq!(mac.pass("removed", 20), expected.len());
            let found = mac.findings();
            for (rel, change) in expected {
                let id = format!("file:machine:mac//{rel}");
                let rule = "watched.autostart".into();
                assert!(found.contains(&(rule, id, Some(change.into()), "removed".into())));
            }
        }
    }

    #[test]
    fn own_collector_daemons_first_read_behaves_as_today() {
        use std::os::unix::fs::PermissionsExt;
        let dir = common::Scratch::new("main-own-collector-first-read");
        let home = dir.join("home");
        let sys = dir.join("sys");
        let daemons = sys.join("Library/LaunchDaemons");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&daemons).unwrap();
        std::fs::write(
            sys.join(events::FILTER_PLIST),
            include_bytes!("../../scripts/event-level/ai.nuanu.immunity.core.event-filter.plist"),
        )
        .unwrap();
        std::fs::set_permissions(&daemons, std::fs::Permissions::from_mode(0o000)).unwrap();

        let store_path = dir.join("store.db");
        let mut conn = store::open_or_make(&store_path).unwrap();
        {
            let tx = conn.transaction().unwrap();
            store::put_entity(&tx, "machine:mac").unwrap();
            // Prior full check so newly readable places are judged FirstRead, not Baseline.
            store::put_coverage(
                &tx,
                &Reading {
                    reader: checkouts::READER,
                    scope: "machine:mac",
                    kind: checkouts::KIND,
                    run_id: "run-0",
                    at: 1,
                    observed_at: 1,
                },
                "full",
                None,
                &Gap::default(),
            )
            .unwrap();
            tx.commit().unwrap();
        }
        let args = args_at(store_path.clone(), home, sys);
        let only = BTreeSet::from([(
            "machine:mac".to_string(),
            watched::AUTOSTART_KIND.to_string(),
        )]);
        let pass = |conn: &mut rusqlite::Connection, run_id: &str, at: i64| {
            let tx = conn.transaction().unwrap();
            let mut run = Run {
                tx: &tx,
                home: &dir,
                run_id,
                at,
                machine: "machine:mac",
                notes: Vec::new(),
                readers: 0,
                settle: Settle::default(),
            };
            let mut parsed = git_hooks::Parsed::default();
            watch_places(&mut run, &args, &[], Some(&only), None, &mut parsed).unwrap();
            tx.commit().unwrap();
        };

        // Run 1: LaunchDaemons unreadable -> cannot read collector plist.
        pass(&mut conn, "run-1", 10);
        // Run 2: LaunchDaemons readable -> collector plist is FirstRead, raising watched.first-read
        // and recording READ_FIRST (not OWN_DAEMON_NOTE).
        std::fs::set_permissions(&daemons, std::fs::Permissions::from_mode(0o755)).unwrap();
        pass(&mut conn, "run-2", 20);
        let found = findings::all(&conn, 100).unwrap();
        assert!(found.iter().any(|f| f.rule == findings::FIRST_READ_RULE));
        assert!(!found.iter().any(|f| f.rule == "watched.autostart"));
        let note: Option<String> = conn
            .query_row(
                "SELECT text FROM journal
                 WHERE run_id = 'run-2' AND entry = 'added' AND predicate = 'watched_as'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(note.as_deref(), Some(store::READ_FIRST));
    }

    #[test]
    fn login_job_plist_raises_watched_autostart_on_add_change_and_removal() {
        // Establishes that the core's own login job (`ai.nuanu.immunity.core.watch.plist` in
        // `~/Library/LaunchAgents`) raises `watched.autostart` when written after baseline,
        // rewritten with new content, or removed.
        let dir = common::Scratch::new("main-login-job-autostart");
        let home = dir.join("home");
        let sys = dir.join("sys");
        let agents = home.join("Library/LaunchAgents");
        std::fs::create_dir_all(&agents).unwrap();
        std::fs::create_dir_all(&sys).unwrap();
        let store_path = dir.join("store.db");
        let mut conn = store::open_or_make(&store_path).unwrap();
        {
            let tx = conn.transaction().unwrap();
            store::put_entity(&tx, "machine:mac").unwrap();
            tx.commit().unwrap();
        }
        let args = args_at(store_path, home.clone(), sys);
        let only = BTreeSet::from([(
            "machine:mac".to_string(),
            watched::AUTOSTART_KIND.to_string(),
        )]);
        let pass = |conn: &mut rusqlite::Connection, run_id: &str, at: i64| {
            let tx = conn.transaction().unwrap();
            let mut run = Run {
                tx: &tx,
                home: &dir,
                run_id,
                at,
                machine: "machine:mac",
                notes: Vec::new(),
                readers: 0,
                settle: Settle::default(),
            };
            let mut parsed = git_hooks::Parsed::default();
            let (mut rows, mut opened) =
                watch_places(&mut run, &args, &[], Some(&only), None, &mut parsed).unwrap();
            opened += settled(&mut run, &mut rows).unwrap();
            tx.commit().unwrap();
            opened
        };
        let plist = agents.join(format!("{}.plist", status::LABEL));
        let job_id = format!(
            "file:machine:mac/Library/LaunchAgents/{}.plist",
            status::LABEL
        );
        let sample = |program: &str| {
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>{}</string>
<key>ProgramArguments</key><array><string>{program}</string><string>watch</string><string>--background</string></array>
<key>EnvironmentVariables</key><dict><key>HOME</key><string>/Users/example</string></dict>
<key>StandardOutPath</key><string>/dev/null</string>
<key>StandardErrorPath</key><string>/dev/null</string>
<key>KeepAlive</key><true/>
<key>ThrottleInterval</key><integer>30</integer>
<key>AssociatedBundleIdentifiers</key><array><string>ai.nuanu.immunity.core</string></array>
</dict></plist>"#,
                status::LABEL
            )
        };

        // Baseline: empty LaunchAgents.
        assert_eq!(pass(&mut conn, "run-1", 10), 0);
        // Add login job plist -> raises watched.autostart (`new`).
        std::fs::write(&plist, sample("/Users/example/bin/immunity")).unwrap();
        assert_eq!(pass(&mut conn, "run-2", 20), 1);
        let f = findings::all(&conn, 100)
            .unwrap()
            .into_iter()
            .find(|f| f.rule == "watched.autostart" && f.about == job_id)
            .unwrap();
        assert_eq!(f.change.as_deref(), Some("new"));
        // Rewrite login job plist -> updates finding (`changed`).
        std::fs::write(
            &plist,
            sample("/Applications/Immunity.app/Contents/MacOS/immunity"),
        )
        .unwrap();
        pass(&mut conn, "run-3", 30);
        let f = findings::all(&conn, 100)
            .unwrap()
            .into_iter()
            .find(|f| f.rule == "watched.autostart" && f.about == job_id)
            .unwrap();
        assert_eq!(f.change.as_deref(), Some("changed"));
        // Remove login job plist -> updates finding (`gone`).
        std::fs::remove_file(&plist).unwrap();
        pass(&mut conn, "run-4", 40);
        let f = findings::all(&conn, 100)
            .unwrap()
            .into_iter()
            .find(|f| f.rule == "watched.autostart" && f.about == job_id)
            .unwrap();
        assert_eq!(f.change.as_deref(), Some("gone"));
    }

    /// A store and an invented Mac, with the watched places of `kind` read in a pass as another
    /// account would read them (`closed::READ_AS`): a file closed by its mode is then another
    /// account's file, closed to this one, as only root could make it otherwise. With `owner`, a
    /// pass reads as the account the files belong to, which a closed file then refuses as a
    /// failure.
    struct Closed {
        dir: common::Scratch,
        sys: PathBuf,
        conn: rusqlite::Connection,
        args: Args,
        kind: &'static str,
        owner: bool,
    }

    impl Closed {
        fn new(tag: &str, kind: &'static str) -> Closed {
            let dir = common::Scratch::new(tag);
            let (home, sys) = (dir.join("home"), dir.join("sys"));
            for folder in [&home, &sys] {
                std::fs::create_dir_all(folder).unwrap();
            }
            let store = dir.join("store.db");
            let mut conn = store::open_or_make(&store).unwrap();
            let tx = conn.transaction().unwrap();
            store::put_entity(&tx, "machine:mac").unwrap();
            tx.commit().unwrap();
            let args = args_at(store, home, sys.clone());
            Closed {
                dir,
                sys,
                conn,
                args,
                kind,
                owner: false,
            }
        }

        /// A pass of the kind's reading; returns how many findings it opened.
        fn pass(&mut self, run_id: &str, at: i64) -> usize {
            // SAFETY: geteuid has no preconditions and cannot fail.
            let euid = unsafe { libc::geteuid() };
            closed::READ_AS.set((!self.owner).then_some(euid + 1));
            let tx = self.conn.transaction().unwrap();
            store::journal_note(&tx, at, run_id, "run_started", "").unwrap();
            let mut run = Run {
                tx: &tx,
                home: &self.dir,
                run_id,
                at,
                machine: "machine:mac",
                notes: Vec::new(),
                readers: 0,
                settle: Settle::default(),
            };
            let only = BTreeSet::from([("machine:mac".to_string(), self.kind.to_string())]);
            let mut parsed = git_hooks::Parsed::default();
            let (mut rows, mut opened) =
                watch_places(&mut run, &self.args, &[], Some(&only), None, &mut parsed).unwrap();
            opened += settled(&mut run, &mut rows).unwrap();
            store::journal_note(&tx, at, run_id, "run_finished", "").unwrap();
            tx.commit().unwrap();
            closed::READ_AS.set(None);
            opened
        }

        /// The watched places as the status gives them at `at`.
        fn watched(&self, at: i64) -> crate::contract::v1::WatchedPlaces {
            let st = status::state(&self.conn, &self.dir, &self.sys, at).unwrap();
            let s = st.summary.as_ref().unwrap();
            covered::watched_message(&st, s, s.watched.as_ref().unwrap(), at)
        }

        /// The live `has_content` of a system path.
        fn content(&self, path: &str) -> Option<String> {
            use rusqlite::OptionalExtension;
            self.conn
                .query_row(
                    "SELECT object FROM assertion WHERE layer = 'live' AND subject = ?1
                       AND predicate = 'has_content'",
                    [format!("file:machine:mac/{path}")],
                    |r| r.get(0),
                )
                .optional()
                .unwrap()
        }

        /// Each finding as its rule, what it is about, its change and the run it was last seen in.
        fn findings(&self) -> Vec<(String, String, Option<String>, String)> {
            (findings::all(&self.conn, 1000).unwrap().into_iter())
                .map(|f| (f.rule, f.about, f.change, f.last_seen.1))
                .collect()
        }
    }

    /// Writes `bytes` into a file of this account's and closes it by its mode.
    fn closed_file(path: &Path, bytes: &str) {
        use std::os::unix::fs::PermissionsExt;
        if path.exists() {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
    }

    #[test]
    fn a_closed_launch_daemon_a_store_of_today_holds_with_no_content_raises_nothing_when_first_read_by_its_attributes()
     {
        let mut mac = Closed::new("places-closed-daemon", watched::AUTOSTART_KIND);
        let daemons = mac.sys.join("Library/LaunchDaemons");
        std::fs::create_dir_all(&daemons).unwrap();
        closed_file(&daemons.join("org.example.helper.plist"), "<plist/>\n");
        assert_eq!(mac.pass("run-1", 10), 0);
        // The store as a build before attributes wrote it: the file placed, its content a
        // reading of nothing that another account's closed file was not given.
        let tx = mac.conn.transaction().unwrap();
        tx.execute("DELETE FROM assertion WHERE predicate = 'has_content'", [])
            .unwrap();
        tx.execute(
            "UPDATE coverage SET completeness = 'none', reason = ?1, cause = ?2 WHERE kind = ?3",
            [watched::CLOSED, Cause::NotGiven.literal(), watched::CONTENT],
        )
        .unwrap();
        tx.commit().unwrap();
        let path = "/Library/LaunchDaemons/org.example.helper.plist";
        assert_eq!(mac.pass("run-2", 20), 0);
        assert_eq!(mac.findings(), vec![]);
        let read = mac.content(path).unwrap();
        assert!(read.starts_with(watched::ATTRIBUTES), "{read}");
        // Read again unchanged, it stays quiet; a change of its bytes is a change of the entry.
        assert_eq!(mac.pass("run-3", 30), 0);
        closed_file(
            &daemons.join("org.example.helper.plist"),
            "<plist></plist>\n",
        );
        assert_eq!(mac.pass("run-4", 40), 1);
        let about = format!("file:machine:mac/{path}");
        let changed = (
            "watched.autostart".into(),
            about,
            Some("changed".into()),
            "run-4".into(),
        );
        assert_eq!(mac.findings(), vec![changed]);
    }

    #[test]
    fn a_known_closed_file_replaced_by_a_link_to_another_closed_file_is_told_as_first_read() {
        // Its first reading by attributes quiets only itself: where it now leads is told.
        let mut mac = Closed::new("places-closed-link", watched::AUTOSTART_KIND);
        let daemons = mac.sys.join("Library/LaunchDaemons");
        let elsewhere = mac.sys.join("Library/Example");
        for folder in [&daemons, &elsewhere] {
            std::fs::create_dir_all(folder).unwrap();
        }
        let plist = daemons.join("org.example.helper.plist");
        closed_file(&plist, "<plist/>\n");
        mac.pass("run-1", 10);
        // The store as a build before attributes wrote it: the file placed, its content a
        // reading of nothing that another account's closed file was not given.
        let tx = mac.conn.transaction().unwrap();
        tx.execute("DELETE FROM assertion WHERE predicate = 'has_content'", [])
            .unwrap();
        tx.execute(
            "UPDATE coverage SET completeness = 'none', reason = ?1, cause = ?2 WHERE kind = ?3",
            [watched::CLOSED, Cause::NotGiven.literal(), watched::CONTENT],
        )
        .unwrap();
        tx.commit().unwrap();
        let target = elsewhere.join("helper.plist");
        closed_file(&target, "<plist><dict/></plist>\n");
        std::fs::remove_file(&plist).unwrap();
        std::os::unix::fs::symlink(&target, &plist).unwrap();
        mac.pass("run-2", 20);
        let read = mac
            .content("/Library/LaunchDaemons/org.example.helper.plist")
            .unwrap();
        assert!(read.starts_with(watched::ATTRIBUTES), "{read}");
        let rules: Vec<String> = mac.findings().into_iter().map(|f| f.0).collect();
        assert_eq!(rules, ["watched.first-read"]);
    }

    #[test]
    fn a_file_read_by_its_attributes_is_a_file_whose_content_was_not_read_until_a_reading_fails() {
        // A client that knows nothing of attributes must not take such a file for one read.
        let mut mac = Closed::new("places-closed-count", watched::SUDO_KIND);
        let policy = mac.sys.join("etc/sudoers");
        std::fs::create_dir_all(policy.parent().unwrap()).unwrap();
        closed_file(&policy, "root ALL = (ALL) ALL\n");
        mac.pass("run-1", 10);
        let counts = |w: &crate::contract::v1::WatchedPlaces| {
            let kind = (w.kinds.iter()).find(|k| k.kind == watched::SUDO).unwrap();
            let noted = kind.attributes_only_note.is_some();
            (w.content_not_read, kind.attributes_only, noted)
        };
        assert_eq!(counts(&mac.watched(10)), (1, 1, true));
        // Among the status's problems the reading by attributes is a content not given, and a
        // full reading of a kind with nothing there, which also has a note, read nothing.
        mac.kind = watched::AUTH_KIND;
        mac.pass("run-1b", 15);
        let st = status::state(&mac.conn, &mac.dir, &mac.sys, 15).unwrap();
        let class_of = |kind: &str| {
            (st.problems.groups.iter())
                .find(|g| g.reader == watched::READER && g.kind == kind)
                .map(|g| (g.class, g.reason.clone()))
        };
        let content = class_of(watched::CONTENT);
        assert_eq!(
            content,
            Some(("not_given", Some(watched::ATTRIBUTES_ONLY.into())))
        );
        assert_eq!(class_of(watched::AUTH_KIND).unwrap().0, "read_nothing");
        mac.kind = watched::SUDO_KIND;
        // Read by the account it belongs to, the closed file fails: still not read, and no
        // longer read by its attributes, though the fact that reading left stays.
        mac.owner = true;
        mac.pass("run-2", 20);
        assert!(mac.content("/etc/sudoers").is_some());
        assert_eq!(counts(&mac.watched(20)), (1, 0, false));
    }

    #[test]
    fn a_finding_about_an_entry_last_seen_as_a_dangling_link_claims_neither_content_nor_attributes()
    {
        // What its last observation saw was neither the content, nor its presence alone, nor its
        // attributes: the finding leaves each unsaid.
        let mut mac = Closed::new("places-dangling", watched::AUTOSTART_KIND);
        mac.owner = true;
        let daemons = mac.sys.join("Library/LaunchDaemons");
        std::fs::create_dir_all(&daemons).unwrap();
        let plist = daemons.join("org.example.helper.plist");
        std::fs::write(&plist, "<plist/>\n").unwrap();
        mac.pass("run-1", 10);
        std::fs::remove_file(&plist).unwrap();
        std::os::unix::fs::symlink(mac.sys.join("Library/Missing.plist"), &plist).unwrap();
        assert_eq!(mac.pass("run-2", 20), 1);
        let path = "/Library/LaunchDaemons/org.example.helper.plist";
        assert_eq!(mac.content(path).as_deref(), Some("dangling link"));
        let id = (findings::all(&mac.conn, 1000).unwrap().into_iter())
            .next()
            .unwrap()
            .id;
        let one = crate::finding_answer::one(&mac.conn, &id, &[], false, 20)
            .unwrap()
            .unwrap();
        let Some(Body::PlaceChanged(p)) = one.evidence.and_then(|e| e.body) else {
            panic!("place changed");
        };
        assert_eq!((p.presence_only, p.attributes_only), (None, None));
    }

    #[test]
    fn a_change_of_mode_alone_of_a_file_still_closed_is_a_change_of_it() {
        use std::os::unix::fs::PermissionsExt;
        let mut mac = Closed::new("places-closed-mode", watched::SUDO_KIND);
        let policy = mac.sys.join("etc/sudoers");
        std::fs::create_dir_all(policy.parent().unwrap()).unwrap();
        closed_file(&policy, "root ALL = (ALL) ALL\n");
        assert_eq!(mac.pass("run-1", 10), 0);
        // Its group may now read it; its owner, and so this account, still may not.
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o040)).unwrap();
        assert_eq!(mac.pass("run-2", 20), 1);
        // The row of the store holds the permission bits as they are now, and nothing else.
        let read = mac.content("/etc/sudoers").unwrap();
        assert!(read.starts_with(watched::ATTRIBUTES), "{read}");
        assert!(read.contains(", mode 0040, "), "{read}");
        let about = "file:machine:mac//etc/sudoers".to_string();
        let changed = (
            "watched.sudo-policy".into(),
            about,
            Some("changed".into()),
            "run-2".into(),
        );
        assert_eq!(mac.findings(), vec![changed]);
    }

    #[test]
    fn the_sudoers_policy_closed_to_this_account_is_watched_by_its_attributes() {
        use std::os::unix::fs::PermissionsExt;
        let mut mac = Closed::new("places-sudoers", watched::SUDO_KIND);
        let (policy, folder) = (mac.sys.join("etc/sudoers"), mac.sys.join("etc/sudoers.d"));
        std::fs::create_dir_all(&folder).unwrap();
        closed_file(&policy, "root ALL = (ALL) ALL\n");
        assert_eq!(mac.pass("run-1", 10), 0);
        let read = mac.content("/etc/sudoers").unwrap();
        assert!(read.starts_with(watched::ATTRIBUTES), "{read}");
        // Its content reading is full, with what it rests on, and nothing of it is presence only.
        let row: (String, Option<String>) = mac
            .conn
            .query_row(
                "SELECT completeness, reason FROM coverage WHERE kind = ?1 AND scope = ?2",
                [watched::CONTENT, "file:machine:mac//etc/sudoers"],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(row, ("full".into(), Some(watched::ATTRIBUTES_ONLY.into())));
        // Read unchanged again and again, it raises nothing.
        for (run, at) in [("run-2", 20), ("run-3", 30)] {
            assert_eq!(mac.pass(run, at), 0);
        }
        let w = mac.watched(30);
        let kind = (w.kinds.iter()).find(|k| k.kind == watched::SUDO).unwrap();
        let counted = (kind.files, kind.attributes_only, kind.presence_only);
        assert_eq!(counted, (1, 1, 0));
        assert_eq!(
            kind.attributes_only_note.as_deref(),
            Some(watched::ATTRIBUTES_ONLY)
        );
        assert_eq!(kind.presence_only_note.as_deref(), None);

        let entry = folder.join("example");
        let about = |path: &str| format!("file:machine:mac/{path}");
        let found = |path: &str, change: &str, run: &str| {
            let rule = "watched.sudo-policy".to_string();
            (rule, about(path), Some(change.to_string()), run.to_string())
        };
        // A new file in the folder, then a change of the policy's size, then the file gone.
        closed_file(&entry, "example ALL = (ALL) NOPASSWD: ALL\n");
        assert_eq!(mac.pass("run-4", 40), 1);
        closed_file(&policy, "root ALL = (ALL) ALL\nexample ALL = (ALL) ALL\n");
        assert_eq!(mac.pass("run-5", 50), 1);
        std::fs::remove_file(&entry).unwrap();
        mac.pass("run-6", 60);
        let expected = vec![
            found("/etc/sudoers", "changed", "run-5"),
            found("/etc/sudoers.d/example", "gone", "run-6"),
        ];
        let mut all = mac.findings();
        all.sort();
        assert_eq!(all, expected);
        // The finding on the policy says its content was not read, and never that it was.
        let id = (findings::all(&mac.conn, 1000).unwrap().into_iter())
            .find(|f| f.about == about("/etc/sudoers"))
            .unwrap()
            .id;
        let one = crate::finding_answer::one(&mac.conn, &id, &[], false, 60)
            .unwrap()
            .unwrap();
        let Some(Body::PlaceChanged(p)) = one.evidence.and_then(|e| e.body) else {
            panic!("place changed");
        };
        assert_eq!((p.attributes_only, p.presence_only), (Some(true), None));
        // Opened to this account, its mode changes and its content is read: a change.
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(mac.pass("run-7", 70), 0);
        let read = mac.content("/etc/sudoers").unwrap();
        assert!(read.starts_with("sha256:"), "{read}");
        let mut all = mac.findings();
        all.sort();
        assert_eq!(all[0], found("/etc/sudoers", "changed", "run-7"));
    }
}
