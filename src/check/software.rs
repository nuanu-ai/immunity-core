//! Installed software (Homebrew, integrity and package managers) and indicators.

use super::gather::{GatheredValue, Software};
use super::{
    Applied, Args, Run, Visited, carry_failed, not_looked_into_when_met,
    not_looked_into_when_met_at, tool_not_found,
};
use crate::baseline::Verdict;
use crate::lifecycle::Fact;
use crate::store::{Cause, Gap, Lack, Reading, Statement};
use crate::unit::Unit;
use crate::{
    autorun, brew, checkouts, figures, guarded, indicators, integrity, lockfiles, look, managers,
    observed, open, store, watched,
};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::path::{Path, PathBuf};

pub(super) fn apply_brew(
    run: &mut Run,
    args: &Args,
    gathered: GatheredValue<brew::Found>,
) -> Result<(), Box<dyn Error>> {
    let (found, observed_at) = (gathered.value, gathered.observed_at);
    let (at, run_id, machine) = (run.at, run.run_id.to_string(), run.machine.to_string());
    let reading = Reading {
        reader: brew::READER,
        scope: &machine,
        kind: brew::KIND,
        run_id: &run_id,
        at,
        observed_at,
    };
    match found {
        brew::Found::Output(raw) => {
            let raw_file = run.keep_raw(brew::READER, brew::RAW, raw.as_bytes())?;
            let (statements, untapped) = brew::statements(&raw, &machine, &raw_file);
            let partial = brew::partial(&untapped);
            // A package Homebrew names no tap for: the source does not give what it is.
            let gap = Gap::when(partial.is_some().then_some(Cause::NotGiven));
            // The list is whole, so a partial reading is compared whole too: only what may be one
            // of those packages is held back (`brew::may_go`).
            let applied = Applied {
                completeness: if partial.is_some() { "partial" } else { "full" },
                reason: partial.as_deref(),
                gap: &gap,
                compared: "full",
                places: false,
            };
            let with_basis: Vec<(&str, &Statement)> =
                statements.iter().map(|s| (brew::BASIS, s)).collect();
            let may_go =
                |f: &Fact| partial.is_none() || brew::may_go(&machine, &untapped, f.subject);
            run.apply_judged(&reading, &applied, &with_basis, &may_go, &mut |_| {
                Ok(Verdict::Change)
            })?;
        }
        // Not at the places this version looks: lost sight of when an earlier check read it,
        // else not installed, read in full with nothing there.
        brew::Found::NotInstalled => {
            let places = match args.brew.as_deref() {
                Some(at) => vec![at.display().to_string()],
                None => brew::places(),
            };
            tool_not_found(run, &reading, brew::NOT_INSTALLED, brew::NAME, &places)?;
        }
        brew::Found::Failed(reason, errno) => {
            let gap = Gap::failed(errno);
            run.apply(&reading, "none", Some(&reason), &gap)?;
        }
    }
    // Homebrew is looked for only at its two places, which no folder macOS asks permission
    // for holds; an earlier reading that met one is closed.
    not_looked_into_when_met_at(run, brew::READER, &[], &args.home, observed_at)?;
    Ok(())
}

/// Reads application bundles, Homebrew kegs, global npm packages and applications' code under
/// Application Support, one reading per kind scoped to this machine. A first reading of a kind
/// is its baseline, which `immunity status` counts as nothing new. Returns what changed while its
/// version stayed, for the rules, and the kept copies this run replaced, for the caller to remove
/// once the run is committed.
///
/// The kinds were read before the store was taken (`gather::gather_software`), and each is
/// applied as observed when that gather began. What the reading read of the store then, the last
/// digest and seal of each bundle, the folders of code held and the digest and list of each other
/// thing, is what it holds now: only a full
/// check writes this reader's readings, one full check runs at a time (`osv::lock_fetch`, held
/// for the whole check), and the store changes otherwise only by a reset, which `same_store`
/// refuses under the lock, or by a newer build's migration, whose format `store::open` refuses.
/// A gather that could not read the store, or that named this Mac otherwise than the store does
/// now, is read again here, under the lock, without opening the files of packages.
pub(super) fn read_integrity(
    run: &mut Run,
    args: &Args,
    gathered: GatheredValue<Option<Software>>,
) -> Result<(Vec<observed::Observed>, Vec<PathBuf>), Box<dyn Error>> {
    let (run_id, machine) = (run.run_id.to_string(), run.machine.to_string());
    let roots = integrity::Roots {
        home: &args.home,
        system: &args.system_root,
        store: &args.store,
        contents: false,
    };
    let (mut kinds, observed_at) = match gathered.value {
        Some(s) if s.machine == machine => (s.kinds, gathered.observed_at),
        _ => {
            #[cfg(debug_assertions)]
            if let Some(gate) = &args.test_gate {
                gate.note_under_lock(integrity::READER);
            }
            (integrity::read(run.tx, &roots, &machine)?, run.at)
        }
    };
    let (raw, lines) = integrity::raw(&kinds);
    let raw_file = run.keep_raw(integrity::READER, integrity::RAW, raw.as_bytes())?;
    let mut replaced = Vec::new();
    let moved = keep_lists(
        run,
        &mut replaced,
        kinds.iter_mut().enumerate().flat_map(|(ki, k)| {
            let kind = k.kind;
            k.things
                .iter_mut()
                .enumerate()
                .map(move |(ti, t)| ((ki, ti), kind, t))
        }),
    );
    let mut changed: Vec<integrity::Ask> = moved
        .into_iter()
        .map(|((ki, ti), since, changes)| integrity::Ask {
            kind: kinds[ki].kind,
            thing: &kinds[ki].things[ti],
            since,
            changes,
        })
        .collect();
    integrity::ask(&roots, &kinds, &mut changed);
    keep_changes(run, &mut replaced, &changed);
    for (k, lines) in kinds.iter().zip(&lines) {
        let reading = Reading {
            reader: integrity::READER,
            scope: &machine,
            kind: k.kind,
            run_id: &run_id,
            at: run.at,
            observed_at,
        };
        let (completeness, reason, gap) = k.coverage();
        let statements = k.statements(&raw_file, lines);
        let with_basis: Vec<(&str, &Statement)> =
            (statements.iter().map(|s| (integrity::BASIS, s))).collect();
        // A thing with a digest was read whole, so it is compared whole whatever else could not
        // be read: a version or a digest it had before, kept beside the new one, would read as a
        // change of version once it went. Of a thing not in a partial reading, or there with no
        // digest as one not read, everything is kept.
        let read: BTreeSet<&str> = (k.things.iter())
            .filter(|t| t.facts.iter().any(|(p, _)| *p == "has_digest"))
            .map(|t| t.subject.as_str())
            .collect();
        let applied = Applied {
            completeness,
            reason: reason.as_deref(),
            gap: &gap,
            compared: if completeness == "none" {
                "none"
            } else {
                "full"
            },
            places: false,
        };
        let may_go = |f: &Fact| completeness == "full" || read.contains(f.subject);
        let tx = run.tx;
        run.apply_judged(&reading, &applied, &with_basis, &may_go, &mut |e| {
            Ok(match integrity::only_let_go(tx, &reading, e)? {
                true => Verdict::Baseline,
                false => Verdict::Change,
            })
        })?;
    }
    let mut guarded: Vec<PathBuf> = kinds.iter().flat_map(|k| k.look.guarded.clone()).collect();
    guarded.extend(read_managers(run, args)?);
    guarded.sort();
    guarded.dedup();
    not_looked_into_when_met(run, integrity::READER, &guarded, &args.home)?;
    Ok((integrity::observed(run.tx, &run_id)?, replaced))
}

/// Keeps the list of files of each thing whose list moved, as a raw copy of its own, and returns
/// what changed for each that changed, with when the reading before began (`integrity::since`),
/// asked before its list is replaced. Only the latest list is kept. The lists were compared when
/// they were read, so none is read here. These copies are optional: a thing whose list cannot be
/// kept is skipped, and nothing here fails or holds up the reading.
fn keep_lists<'a>(
    run: &Run,
    replaced: &mut Vec<PathBuf>,
    things: impl Iterator<Item = ((usize, usize), &'static str, &'a mut integrity::Thing)>,
) -> Vec<((usize, usize), Option<i64>, integrity::Changes)> {
    let mut changed = Vec::new();
    for (at, kind, t) in things {
        let Some(list) = t.list.take() else { continue };
        let input = integrity::list_input(&t.subject);
        let Ok(kept) = store::last_raw(run.tx, integrity::READER, &input) else {
            continue;
        };
        let since = integrity::since(run.tx, kind, &input, run.run_id)
            .ok()
            .flatten();
        replace_raw(run, replaced, &input, kept, &list);
        if let Some(changes) = t.changes.take() {
            changed.push((at, since, changes));
        }
    }
    changed
}

/// Keeps what changed in each thing as a raw copy of its own, with who the log says wrote the
/// files when it could say (`integrity::ask`): a finding of the change reads it
/// (`integrity::files_changed`). Only the latest is kept, and one that cannot be kept is skipped.
fn keep_changes(run: &Run, replaced: &mut Vec<PathBuf>, changed: &[integrity::Ask]) {
    for c in changed {
        let input = integrity::changes_input(&c.thing.subject);
        if let (Ok(kept), Ok(bytes)) = (
            store::last_raw(run.tx, integrity::READER, &input),
            serde_json::to_vec(&c.changes),
        ) {
            replace_raw(run, replaced, &input, kept, &bytes);
        }
    }
}

/// Keeps a raw copy of an input of the integrity reader that no assertion points at, and names the
/// copy kept before, `kept`, in `replaced`: until the run is committed the store still names that
/// one, so it is removed after. A copy that cannot be kept leaves everything as it was. A copy
/// left as it was, equal to the new bytes, stays, and so does one at a path of another shape than
/// `keep_raw` writes.
fn replace_raw(
    run: &Run,
    replaced: &mut Vec<PathBuf>,
    input: &str,
    kept: Option<String>,
    bytes: &[u8],
) {
    let Ok(path) = run.keep_raw(integrity::READER, input, bytes) else {
        return;
    };
    let old = kept.filter(|old| *old != path);
    replaced.extend(old.and_then(|old| integrity::kept_file(run.home, &old, input)));
}

/// The package managers on this Mac that no reader reads, named by kind: none read, with
/// what this build has no reader for; none, not given, when nothing was found but a place
/// leads into a folder macOS asks permission for; or full (`managers.rs`). Returns those
/// folders.
fn read_managers(run: &mut Run, args: &Args) -> rusqlite::Result<Vec<PathBuf>> {
    let (run_id, machine) = (run.run_id.to_string(), run.machine.to_string());
    let reading = Reading {
        reader: integrity::READER,
        scope: &machine,
        kind: managers::KIND,
        run_id: &run_id,
        at: run.at,
        observed_at: run.at,
    };
    let homes = watched::homes(&args.home);
    let homes = [homes[0].as_path(), homes[1].as_path()];
    let found = managers::found(&args.system_root, &homes);
    if !found.names.is_empty() {
        let reason = format!("{}{}", managers::NOT_READ, found.names.join(", "));
        let gap = Gap {
            cause: Some(Cause::NoReader),
            lacks: found
                .names
                .iter()
                .map(|name| Lack::new(managers::NO_READER, Some(name)))
                .collect(),
            ..Gap::default()
        };
        run.apply(&reading, "none", Some(&reason), &gap)?;
    } else if !found.guarded.is_empty() {
        let shown: Vec<String> = found
            .guarded
            .iter()
            .map(|g| guarded::shown(g, &args.home))
            .collect();
        let reason = format!("{}{}", guarded::NOT_LOOKED_INTO, shown.join(", "));
        let gap = guarded::gap(&found.guarded, &args.home);
        run.apply(&reading, "none", Some(&reason), &gap)?;
    } else {
        run.apply(&reading, "full", None, &Gap::default())?;
    }
    Ok(found.guarded)
}

/// Leaves the reader as on a Mac with no list, when an earlier check met one: no sample goes on
/// matching the list read last (`processes.rs`), no reading of a list stands, whether it was read
/// or failed, and the readings of the matching are full with nothing there, which ends each match
/// as taking its indicator off the list does. With no list met before, nothing is written.
fn let_go_of_list(run: &mut Run) -> rusqlite::Result<()> {
    let (run_id, machine) = (run.run_id.to_string(), run.machine.to_string());
    let met = run.tx.execute(
        "DELETE FROM coverage WHERE reader = ?1 AND scope = ?2 AND kind = ?3",
        [indicators::READER, &machine, indicators::LIST_KIND],
    )?;
    if met == 0 {
        return Ok(());
    }
    run.tx.execute(
        "DELETE FROM raw_input WHERE reader = ?1 AND input = ?2",
        [indicators::READER, indicators::LIST],
    )?;
    for kind in [indicators::MATCH_KIND, indicators::UNMATCHED_KIND] {
        let reading = Reading {
            reader: indicators::READER,
            scope: &machine,
            kind,
            run_id: &run_id,
            at: run.at,
            observed_at: run.at,
        };
        let (note, gap) = (Some(indicators::NO_LIST), Gap::default());
        run.apply(&reading, "full", note, &gap)?;
    }
    Ok(())
}

/// Reads the list of indicators and matches it. The list is the file given, else the one
/// next to the store. Every check that comes here reads it, one narrowed to some projects too, and
/// so every such check lets go of a list that is no longer there (`let_go_of_list`). A list that
/// cannot be read, one given and gone since the start among them, fails and the one read before is
/// matched. Returns the files that
/// match an indicator they did not match before, for the rule. `not_told` are the checkouts
/// the store holds that the walk could not look at.
pub(super) fn read_indicators(
    run: &mut Run,
    args: &Args,
    found: &[checkouts::Checkout],
    walk_failure: Option<&str>,
    not_told: &[String],
    walks: &BTreeMap<String, lockfiles::Walk>,
) -> Result<Vec<observed::Observed>, Box<dyn Error>> {
    let path = args
        .indicators
        .clone()
        .unwrap_or_else(|| run.home.join(indicators::LIST));
    if args.indicators.is_none()
        && matches!(std::fs::symlink_metadata(&path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        let_go_of_list(run)?;
        return Ok(Vec::new());
    }
    let Some((list, raw)) = read_list(run, &path)? else {
        return Ok(Vec::new());
    };

    // What matches, as file id and indicator: hashes against watched files, the network
    // kinds against the texts read in checkouts.
    let mut matches = indicators::match_hashes(run.tx, &list)?;
    let (in_texts, read, mut look) = match_texts(run.machine, args, found, walks, &list);
    matches.extend(in_texts);
    let visited = tell_not_looked_into(run, found, walk_failure, not_told, &mut look)?;
    let mut statements: Vec<Statement> = matches
        .iter()
        .map(|(file, i)| Statement {
            subject: file.clone(),
            predicate: "matches_indicator",
            object: i.literal(),
            source_ref: raw.clone(),
        })
        .collect();
    let live = live_matches(run.tx)?;
    statements.extend(keep_not_read(run, &list, &live, &read, &look, &visited)?);
    write_matches(run, &look, &statements)?;
    write_unmatched(run, &list)?;
    Ok(newly_matched(&live, &statements))
}

/// A reading this reader makes of this machine in the run.
fn on_machine<'a>(run: &Run<'a>, kind: &'static str) -> Reading<'a> {
    Reading {
        reader: indicators::READER,
        scope: run.machine,
        kind,
        run_id: run.run_id,
        at: run.at,
        observed_at: run.at,
    }
}

/// Reads the list at `path` and writes the reading of it. Returns the list to match with its raw
/// copy: the one read, or the one read before when this one cannot be read, if there was any.
fn read_list(
    run: &mut Run,
    path: &Path,
) -> Result<Option<(indicators::List, String)>, Box<dyn Error>> {
    let given = open::read(path, open::Reach::Given, indicators::CAP)
        .map_err(|e| e.to_string())
        .and_then(|bytes| Ok((indicators::parse(&bytes)?, bytes)));
    match given {
        Ok((list, bytes)) => {
            let raw = run.keep_raw(indicators::READER, indicators::LIST, &bytes)?;
            let note = format!("{} entries", list.entries);
            run.apply(
                &on_machine(run, indicators::LIST_KIND),
                "full",
                Some(&note),
                &Gap::default(),
            )?;
            Ok(Some((list, raw)))
        }
        Err(why) => {
            let before = store::last_raw(run.tx, indicators::READER, indicators::LIST)?;
            let previous = before.and_then(|raw| {
                let bytes =
                    open::read(&run.home.join(&raw), open::Reach::Own, open::UNCAPPED).ok()?;
                Some((indicators::parse(&bytes).ok()?, raw))
            });
            let then = if previous.is_some() {
                "the list read before is matched"
            } else {
                "no list was read before"
            };
            run.apply(
                &on_machine(run, indicators::LIST_KIND),
                "none",
                Some(&format!("{why}; {then}")),
                &Gap::of(Cause::Failed),
            )?;
            Ok(previous)
        }
    }
}

/// Matches the network kinds against the texts of each checkout. Returns what matches, as file id
/// and indicator; which texts were read, by file id; and what this run did not read that could
/// hold a match (`look.rs`), each by its path as ids name it after `file:{machine}/`: a file that
/// could not be read or looked at and a folder that could not be listed, each with why; lockfiles
/// found and not opened, and a project whose look for lockfiles stopped at its limit, said
/// together; and folders the look for lockfiles leaves out by design, said by nothing. The walk
/// for checkouts that failed and known checkouts not looked into are no place.
fn match_texts(
    machine: &str,
    args: &Args,
    found: &[checkouts::Checkout],
    walks: &BTreeMap<String, lockfiles::Walk>,
    list: &indicators::List,
) -> (
    Vec<(String, indicators::Indicator)>,
    BTreeSet<String>,
    look::Look,
) {
    let mut matches = Vec::new();
    let (mut read, mut look) = (BTreeSet::new(), look::Look::default());
    let homes = watched::homes(&args.home);
    let homes = [homes[0].as_path(), homes[1].as_path()];
    for c in found {
        let texts = match walks.get(&c.rel) {
            Some(walk) => lockfiles::texts_from_walk(c, walk),
            None => lockfiles::read_as_text(c),
        };
        let in_project = |rel: &str| format!("{}/{rel}", c.rel);
        if !texts.not_opened.is_empty() {
            let n = figures::counted(texts.not_opened.len() as i64, "lockfile", "lockfiles");
            let units = texts.not_opened.iter().map(|f| Unit::whole(in_project(f)));
            let why = format!("{n} found and not opened in {}", c.rel);
            look.short_of(units, Cause::NoReader, why);
        }
        look.add(texts.look);
        let mut opened: Vec<(String, PathBuf)> = (texts.opened.into_iter())
            .map(|rel| (rel.clone(), c.path.join(rel)))
            .collect();
        use std::io::ErrorKind::{NotADirectory, NotFound};
        // The task file, or `.vscode` on its way, may be a link: it is made real first, and
        // not looked into where it leads into a guarded folder.
        let tasks = Unit::whole(in_project(autorun::TASKS));
        match guarded::under(&c.path, Path::new(autorun::TASKS), &homes) {
            Err(g) => look.not_into(tasks, g, &args.home),
            Ok(real) => match std::fs::symlink_metadata(&real) {
                Ok(_) => opened.push((autorun::TASKS.to_string(), real)),
                Err(e) if matches!(e.kind(), NotFound | NotADirectory) => {}
                Err(e) => look.not_looked_at(tasks, e.raw_os_error(), e.to_string()),
            },
        }
        for (rel, path) in opened {
            let shown = in_project(&rel);
            match open::read(&path, open::Reach::Place, indicators::CAP) {
                Ok(bytes) => {
                    let text = String::from_utf8_lossy(&bytes);
                    let file = format!("file:{machine}/{shown}");
                    for i in indicators::match_text(&text, list) {
                        matches.push((file.clone(), i));
                    }
                    read.insert(file);
                }
                Err(why) => look.not_looked_at(Unit::whole(shown), why.errno(), why.to_string()),
            }
        }
    }
    (matches, read, look)
}

/// Adds to `look` the checkouts whose texts were not looked at: those a failed walk may not have
/// found, and the known ones this run did not look into, with what the matching before failed to
/// read in them. Returns which checkouts the store holds and which were looked into.
fn tell_not_looked_into(
    run: &Run,
    found: &[checkouts::Checkout],
    walk_failure: Option<&str>,
    not_told: &[String],
    look: &mut look::Look,
) -> rusqlite::Result<Visited> {
    if let Some(why) = walk_failure {
        look.short(Cause::Failed, why.to_string());
    }
    // A known checkout the walk could not look at failed; one it did not look into, as one
    // outside the folder it was given, was not given.
    let visited = Visited::of(run.tx, run.machine, found)?;
    let (failed, omitted): (Vec<&String>, Vec<&String>) =
        (visited.held.difference(&visited.looked)).partition(|rel| not_told.contains(*rel));
    if !failed.is_empty() {
        let held = figures::counted(failed.len() as i64, "known checkout", "known checkouts");
        look.short(Cause::Failed, format!("{held} could not be looked at"));
    }
    if !omitted.is_empty() {
        let n = omitted.len() as i64;
        let held = figures::counted(n, "known checkout was", "known checkouts were");
        look.short(Cause::NotGiven, format!("{held} not looked into"));
    }
    // What the matching before it failed to read in a known checkout this run did not look
    // into is still not read.
    let looked = &visited.looked;
    let not_looked = |path: &str| visited.owner(path).is_some_and(|o| !looked.contains(o));
    let matching = on_machine(run, indicators::MATCH_KIND);
    carry_failed(run.tx, &matching, look, not_looked)?;
    Ok(visited)
}

/// The matches the store holds live, each as its file, its indicator and its source.
fn live_matches(tx: &rusqlite::Transaction) -> rusqlite::Result<Vec<(String, String, String)>> {
    tx.prepare(
        "SELECT subject, object, source_ref FROM assertion
             WHERE layer = 'live' AND reader = ?1 AND predicate = 'matches_indicator'",
    )?
    .query_map([indicators::READER], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
    })?
    .collect()
}

/// The live matches of `live` that stand though their text was not read now, as statements. One
/// whose file nothing looked at is retired here.
///
/// Each live match is decided by its own file. Its indicator off the list, it goes; a hash
/// match is this run's matching of the digests the store holds; a text read now decides
/// its own. A text not read now is made again where this run did not look: a unit it did
/// not read or left aside hides the file, whatever its spelling on a volume that ignores
/// case; the checkout the file belongs to (`Visited::owner`) was not looked into; or the
/// file is not one that checkout's reading looks for there. Otherwise, in a checkout this run
/// looked into, that walk listed the folder where the file was, or a folder above it, in
/// full and found no text: it goes. In none, nothing looked at the file: it is retired.
fn keep_not_read(
    run: &Run,
    list: &indicators::List,
    live: &[(String, String, String)],
    read: &BTreeSet<String>,
    look: &look::Look,
    visited: &Visited,
) -> rusqlite::Result<Vec<Statement>> {
    let on_list: BTreeMap<String, &indicators::Indicator> =
        list.matched.iter().map(|i| (i.literal(), i)).collect();
    let in_files = format!("file:{}/", run.machine);
    let kept = |subject: &str| {
        subject.strip_prefix(&in_files).is_some_and(|path| {
            look.hides_spelled(path)
                || visited.owner(path).is_some_and(|owner| {
                    let rel = (path.strip_prefix(owner.as_str()))
                        .and_then(|rel| rel.strip_prefix('/'))
                        .unwrap_or(path);
                    !visited.looked.contains(owner)
                        || !(rel.eq_ignore_ascii_case(autorun::TASKS)
                            || lockfiles::looked_for_as_text(rel))
                })
        })
    };
    // A match whose file no project this run looked into holds was not looked at: it is set
    // aside as retired, never told as removed.
    let match_kind = on_machine(run, indicators::MATCH_KIND);
    let unowned = |path: &str| visited.owner(path).is_none();
    let mut statements = Vec::new();
    for (subject, object, source_ref) in live {
        let Some(i) = on_list.get(object) else {
            continue;
        };
        if i.kind == indicators::SHA256 || read.contains(subject) {
            continue;
        }
        if !kept(subject) {
            if subject.strip_prefix(&in_files).is_some_and(unowned) {
                let why = indicators::NO_PROJECT;
                look::retire_facts(run.tx, &match_kind, subject, Some(object), why)?;
            }
            continue;
        }
        statements.push(Statement {
            subject: subject.clone(),
            predicate: "matches_indicator",
            object: object.clone(),
            source_ref: source_ref.clone(),
        });
    }
    Ok(statements)
}

/// Writes the reading of the matching: every match that stands, and what of `look` was not read.
fn write_matches(
    run: &mut Run,
    look: &look::Look,
    statements: &[Statement],
) -> rusqlite::Result<()> {
    // Not full while anything that could hold a match was not read. Hashes are matched
    // against every watched file whatever this run looked into, so it is partial, never none.
    let (_, reason) = look.completeness_noted(None);
    let gap = Gap {
        not_read: look.not_read_rows(),
        ..Gap::when(look.cause())
    };
    let completeness = if gap.cause.is_some() {
        "partial"
    } else {
        "full"
    };
    let applied = Applied {
        completeness,
        reason: reason.as_deref(),
        gap: &gap,
        compared: "full",
        places: false,
    };
    let with_basis: Vec<(&str, &Statement)> =
        statements.iter().map(|s| (indicators::BASIS, s)).collect();
    let match_kind = on_machine(run, indicators::MATCH_KIND);
    run.apply_judged(&match_kind, &applied, &with_basis, &|_| true, &mut |_| {
        Ok(Verdict::Change)
    })?;
    Ok(())
}

/// Writes the reading of what the list holds and this build does not match.
fn write_unmatched(run: &mut Run, list: &indicators::List) -> rusqlite::Result<()> {
    let lacks = indicators::lacks(list);
    let (completeness, reason, gap) = if lacks.is_empty() {
        ("full", None, Gap::default())
    } else {
        let names: Vec<&str> = lacks.iter().filter_map(|l| l.name.as_deref()).collect();
        let reason = format!("not matched: {}", names.join("; "));
        let cause = Some(Cause::NoReader);
        let gap = Gap {
            cause,
            lacks,
            ..Gap::default()
        };
        ("none", Some(reason), gap)
    };
    run.apply(
        &on_machine(run, indicators::UNMATCHED_KIND),
        completeness,
        reason.as_deref(),
        &gap,
    )
}

/// The files of `statements` with a match that is not in `live`, for the rule.
fn newly_matched(
    live: &[(String, String, String)],
    statements: &[Statement],
) -> Vec<observed::Observed> {
    // A file is found once in a run, however many indicators it newly matches.
    let before: BTreeSet<(&str, &str)> = live.iter().map(|(f, i, _)| (&f[..], &i[..])).collect();
    let new: BTreeSet<&String> = statements
        .iter()
        .filter(|s| !before.contains(&(&s.subject[..], &s.object[..])))
        .map(|s| &s.subject)
        .collect();
    new.into_iter()
        .map(|file| observed::Observed {
            change: "new",
            place: indicators::MATCHED.to_string(),
            file: file.clone(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::Settle;
    use super::*;

    #[test]
    fn a_list_that_cannot_be_kept_is_skipped_and_the_reading_goes_on() {
        // An optional copy never fails a check: the facts of the reading are applied after it.
        let dir = crate::common::Scratch::new("unkept-list");
        let mut conn = store::open_or_make(&dir.join("store.db")).unwrap();
        let tx = conn.transaction().unwrap();
        let run = Run {
            tx: &tx,
            home: &dir,
            run_id: "run-1",
            at: 1,
            machine: "machine:mac",
            settle: Settle::default(),
        };
        let thing = |subject: &str| integrity::Thing {
            subject: subject.to_string(),
            shown: String::new(),
            folder: PathBuf::new(),
            facts: Vec::new(),
            how: String::new(),
            list: Some(b"/bin/tool\x001.5\n".to_vec()),
            changes: None,
        };
        let (mut blocked, mut next) = (thing("file:machine:mac//a"), thing("file:machine:mac//b"));
        // A folder where the first list's file goes: it cannot be written.
        let input = |t: &integrity::Thing| integrity::list_input(&t.subject);
        std::fs::create_dir_all(dir.join("raw/run-1").join(input(&blocked))).unwrap();

        let kind = integrity::KEGS;
        keep_lists(
            &run,
            &mut Vec::new(),
            [((0, 0), kind, &mut blocked), ((0, 1), kind, &mut next)].into_iter(),
        );

        let kept = |t| store::last_raw(&tx, integrity::READER, &input(t)).unwrap();
        assert_eq!(kept(&blocked), None);
        assert_eq!(kept(&next), Some(format!("raw/run-1/{}", input(&next))));
    }

    #[test]
    fn a_check_cut_short_before_its_commit_leaves_the_kept_list_its_store_names() {
        // Without the file the next check cannot tell moved change times from changed files.
        let dir = crate::common::Scratch::new("cut-short-list");
        let mut conn = store::open_or_make(&dir.join("store.db")).unwrap();
        let input = integrity::list_input("file:machine:mac//a");
        let keep = |tx: &rusqlite::Transaction, run_id: &str, list: &[u8]| {
            let run = Run {
                tx,
                home: &dir,
                run_id,
                at: 1,
                machine: "machine:mac",
                settle: Settle::default(),
            };
            let mut thing = integrity::Thing {
                subject: "file:machine:mac//a".to_string(),
                shown: String::new(),
                folder: PathBuf::new(),
                facts: Vec::new(),
                how: String::new(),
                list: Some(list.to_vec()),
                changes: None,
            };
            let mut replaced = Vec::new();
            let things = [((0, 0), integrity::KEGS, &mut thing)].into_iter();
            keep_lists(&run, &mut replaced, things);
            replaced
        };
        let tx = conn.transaction().unwrap();
        assert_eq!(keep(&tx, "1-000000001", b"first"), Vec::<PathBuf>::new());
        tx.commit().unwrap();
        let first = dir.join("raw/1-000000001").join(&input);

        let tx = conn.transaction().unwrap();
        assert_eq!(keep(&tx, "2-000000001", b"second"), [first]);
        drop(tx);
        let named = store::last_raw(&conn, integrity::READER, &input).unwrap();
        assert_eq!(std::fs::read(dir.join(named.unwrap())).unwrap(), b"first");
    }
}
