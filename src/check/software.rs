//! Installed software (Homebrew, integrity and package managers) and indicators.

use super::gather::{GatheredValue, Software};
use super::{
    Applied, Args, Run, Visited, carry_failed, not_looked_into_when_met,
    not_looked_into_when_met_at, not_read_note, tool_not_found,
};
use crate::baseline::Verdict;
use crate::store::{Cause, Gap, Lack, Reading, Statement};
use crate::unit::Unit;
use crate::{
    autorun, brew, checkouts, figures, guarded, indicators, integrity, lockfiles, look, managers,
    observed, open, store, watched,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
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
            run.readers += 1;
            let raw_file = run.keep_raw(brew::READER, brew::RAW, raw.as_bytes())?;
            let (statements, partial) = brew::statements(&raw, &machine, &raw_file);
            let completeness = if partial.is_some() { "partial" } else { "full" };
            // A package Homebrew names no tap for: the source does not give what it is.
            let gap = Gap::when(partial.is_some().then_some(Cause::NotGiven));
            run.apply(
                &reading,
                brew::BASIS,
                completeness,
                partial.as_deref(),
                &gap,
                &statements,
            )?;
        }
        // Not at the places this version looks: lost sight of when an earlier check read it,
        // else not installed, read in full with nothing there.
        brew::Found::NotInstalled => {
            let places = match args.brew.as_deref() {
                Some(at) => vec![at.display().to_string()],
                None => brew::places(),
            };
            if !tool_not_found(
                run,
                &reading,
                brew::BASIS,
                brew::NOT_INSTALLED,
                brew::NAME,
                &places,
            )? {
                run.notes
                    .push("Homebrew is not installed, nothing to read.".to_string());
            }
        }
        brew::Found::Failed(reason, errno) => {
            run.readers += 1;
            let gap = Gap::failed(errno);
            run.apply(&reading, brew::BASIS, "none", Some(&reason), &gap, &[])?;
            run.notes.push(not_read_note("Homebrew", &reason));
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
/// version stayed, for the rules.
///
/// The kinds were read before the store was taken (`gather::gather_software`), and each is
/// applied as observed when that gather began. What the reading read of the store then, the last
/// digest and seal of each bundle and the folders of code held, is what it holds now: only a full
/// check writes this reader's readings, one full check runs at a time (`osv::lock_fetch`, held
/// for the whole check), and the store changes otherwise only by a reset, which `same_store`
/// refuses under the lock, or by a newer build's migration, whose format `store::open` refuses.
/// A gather that could not read the store, or that named this Mac otherwise than the store does
/// now, is read again here, under the lock.
pub(super) fn read_integrity(
    run: &mut Run,
    args: &Args,
    gathered: GatheredValue<Option<Software>>,
) -> Result<Vec<observed::Observed>, Box<dyn Error>> {
    let (run_id, machine) = (run.run_id.to_string(), run.machine.to_string());
    let roots = integrity::Roots {
        home: &args.home,
        system: &args.system_root,
        store: &args.store,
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
    let moved = keep_lists(
        run,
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
    keep_changes(run, &changed);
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
        run.apply(
            &reading,
            integrity::BASIS,
            completeness,
            reason.as_deref(),
            &gap,
            &statements,
        )?;
    }
    if kinds.iter().any(|k| k.look.present > 0) {
        run.readers += 1;
    }
    let mut guarded: Vec<PathBuf> = kinds.iter().flat_map(|k| k.look.guarded.clone()).collect();
    guarded.extend(read_managers(run, args)?);
    guarded.sort();
    guarded.dedup();
    not_looked_into_when_met(run, integrity::READER, &guarded, &args.home)?;
    Ok(integrity::observed(run.tx, &run_id)?)
}

/// Each integrity subject's unique live `has_digest` value in `conn`; a subject with more than
/// one live row, left by a partial reading, maps to `None` and is not trusted.
fn live_digests(conn: &rusqlite::Connection) -> HashMap<String, Option<String>> {
    let mut out: HashMap<String, Option<String>> = HashMap::new();
    let Ok(mut stmt) = conn.prepare(
        "SELECT subject, object FROM assertion
         WHERE layer = 'live' AND reader = ?1 AND predicate = 'has_digest'",
    ) else {
        return out;
    };
    let Ok(rows) = stmt.query_map([integrity::READER], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    }) else {
        return out;
    };
    for row in rows.flatten() {
        out.entry(row.0)
            .and_modify(|v| *v = None)
            .or_insert(Some(row.1));
    }
    out
}

/// Keeps each thing's list of files, of its kind, as a raw copy of its own, written again only
/// when it moved, and returns what changed for each that moved from a list kept before, with
/// when the reading before began (`integrity::since`), asked before its list is replaced. Only
/// the latest list is kept. Each thing's list is dropped as soon as it is handled, before the
/// event log is opened. These copies are optional: a thing whose list cannot be kept is skipped,
/// and nothing here fails or holds up the reading.
fn keep_lists<'a>(
    run: &Run,
    things: impl Iterator<Item = ((usize, usize), &'static str, &'a mut integrity::Thing)>,
) -> Vec<((usize, usize), Option<i64>, integrity::Changes)> {
    let live = live_digests(run.tx);
    let mut changed = Vec::new();
    for (at, kind, t) in things {
        let Some(list) = t.list.take() else { continue };
        let input = integrity::list_input(&t.subject);
        let Ok(kept) = store::last_raw(run.tx, integrity::READER, &input) else {
            continue;
        };
        let file = kept
            .as_deref()
            .and_then(|path| integrity::kept_file(run.home, path, &input));
        let digest = t
            .facts
            .iter()
            .find(|(p, _)| *p == "has_digest")
            .map(|(_, o)| o.as_str());
        // Most lists do not move between checks: when the store's live digest matches and the
        // kept copy is a readable regular file of the same length within the cap, leave it as
        // it is without reading its bytes off disk.
        if live
            .get(&t.subject)
            .and_then(Option::as_deref)
            .is_some_and(|d| Some(d) == digest)
            && file.as_ref().is_some_and(|f| {
                open::open(f, open::Reach::Own, integrity::LIST_CAP)
                    .is_ok_and(|(_, m)| m.len() == list.len() as u64)
            })
        {
            continue;
        }
        let before = file
            .as_deref()
            .and_then(|f| open::read(f, open::Reach::Own, integrity::LIST_CAP).ok());
        let since = integrity::since(run.tx, kind, &input, run.run_id)
            .ok()
            .flatten();
        replace_raw(run, &input, kept, &list);
        if let Some(changes) = before.and_then(|b| integrity::compare(&b, &list)) {
            changed.push((at, since, changes));
        }
    }
    changed
}

/// Keeps what changed in each thing as a raw copy of its own, with who the log says wrote the
/// files when it could say (`integrity::ask`): a finding of the change reads it
/// (`integrity::files_changed`). Only the latest is kept, and one that cannot be kept is skipped.
fn keep_changes(run: &Run, changed: &[integrity::Ask]) {
    for c in changed {
        let input = integrity::changes_input(&c.thing.subject);
        if let (Ok(kept), Ok(bytes)) = (
            store::last_raw(run.tx, integrity::READER, &input),
            serde_json::to_vec(&c.changes),
        ) {
            replace_raw(run, &input, kept, &bytes);
        }
    }
}

/// Keeps a raw copy of an input of the integrity reader that no assertion points at, and then
/// removes the copy kept before, `kept`, once the new one is written and its row set. A copy that
/// cannot be kept leaves everything as it was. A copy left as it was, equal to the new bytes,
/// stays, and so does one at a path of another shape than `keep_raw` writes; a removal that
/// fails is ignored.
fn replace_raw(run: &Run, input: &str, kept: Option<String>, bytes: &[u8]) {
    let Ok(path) = run.keep_raw(integrity::READER, input, bytes) else {
        return;
    };
    let old = kept.filter(|old| *old != path);
    if let Some(file) = old.and_then(|old| integrity::kept_file(run.home, &old, input)) {
        let _ = std::fs::remove_file(file);
    }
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
        run.apply(&reading, integrity::BASIS, "none", Some(&reason), &gap, &[])?;
    } else if !found.guarded.is_empty() {
        let shown: Vec<String> = found
            .guarded
            .iter()
            .map(|g| guarded::shown(g, &args.home))
            .collect();
        let reason = format!("{}{}", guarded::NOT_LOOKED_INTO, shown.join(", "));
        let gap = guarded::gap(&found.guarded, &args.home);
        run.apply(&reading, integrity::BASIS, "none", Some(&reason), &gap, &[])?;
    } else {
        run.apply(
            &reading,
            integrity::BASIS,
            "full",
            None,
            &Gap::default(),
            &[],
        )?;
    }
    Ok(found.guarded)
}

/// Reads the list of indicators and matches it. The list is the file given, else the one
/// next to the store; neither there means not applicable, and nothing is written. A list
/// that cannot be read fails and the one read before is matched. Returns the files that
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
    if matches!(std::fs::symlink_metadata(&path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(Vec::new());
    }
    run.readers += 1;
    let (run_id, machine, at) = (run.run_id.to_string(), run.machine.to_string(), run.at);
    let on_machine = |kind: &'static str| Reading {
        reader: indicators::READER,
        scope: &machine,
        kind,
        run_id: &run_id,
        at,
        observed_at: at,
    };
    let given = open::read(&path, open::Reach::Given, indicators::CAP)
        .map_err(|e| e.to_string())
        .and_then(|bytes| Ok((indicators::parse(&bytes)?, bytes)));
    let (list, raw) = match given {
        Ok((list, bytes)) => {
            let raw = run.keep_raw(indicators::READER, indicators::LIST, &bytes)?;
            let note = format!("{} entries", list.entries);
            run.apply(
                &on_machine(indicators::LIST_KIND),
                indicators::BASIS,
                "full",
                Some(&note),
                &Gap::default(),
                &[],
            )?;
            (list, raw)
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
                &on_machine(indicators::LIST_KIND),
                indicators::BASIS,
                "none",
                Some(&format!("{why}; {then}")),
                &Gap::of(Cause::Failed),
                &[],
            )?;
            match previous {
                Some(p) => p,
                None => return Ok(Vec::new()),
            }
        }
    };

    // What matches, as file id and indicator: hashes against watched files, the network
    // kinds against the texts read in checkouts; which texts were read; and what this run did
    // not read that could hold a match (`look.rs`), each by its path as ids name it after
    // `file:{machine}/`: a file that could not be read or looked at and a folder that could
    // not be listed, each with why; lockfiles found and not opened, and a project whose look
    // for lockfiles stopped at its limit, said together; and folders the look for lockfiles
    // leaves out by design, said by nothing. The walk for checkouts that failed and known
    // checkouts not looked into are no place.
    let mut matches = indicators::match_hashes(run.tx, &list)?;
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
                    for i in indicators::match_text(&text, &list) {
                        matches.push((file.clone(), i));
                    }
                    read.insert(file);
                }
                Err(why) => look.not_looked_at(Unit::whole(shown), why.errno(), why.to_string()),
            }
        }
    }
    if let Some(why) = walk_failure {
        look.short(Cause::Failed, why.to_string());
    }
    // A known checkout the walk could not look at failed; one it did not look into, as one
    // outside the folder it was given, was not given.
    let visited = Visited::of(run.tx, &machine, found)?;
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
    let matching = on_machine(indicators::MATCH_KIND);
    carry_failed(run.tx, &matching, &mut look, not_looked)?;
    let mut statements: Vec<Statement> = matches
        .iter()
        .map(|(file, i)| Statement {
            subject: file.clone(),
            predicate: "matches_indicator",
            object: i.literal(),
            source_ref: raw.clone(),
        })
        .collect();
    // Each live match is decided by its own file. Its indicator off the list, it goes; a hash
    // match is this run's matching of the digests the store holds; a text read now decides
    // its own. A text not read now is made again where this run did not look: a unit it did
    // not read or left aside hides the file, whatever its spelling on a volume that ignores
    // case; the checkout the file belongs to (`Visited::owner`) was not looked into; or the
    // file is not one that checkout's reading looks for there. Otherwise, in a checkout this run
    // looked into, that walk listed the folder where the file was, or a folder above it, in
    // full and found no text: it goes. In none, nothing looked at the file: it is retired.
    let on_list: BTreeMap<String, &indicators::Indicator> =
        list.matched.iter().map(|i| (i.literal(), i)).collect();
    let in_files = format!("file:{machine}/");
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
    let live: Vec<(String, String, String)> = run
        .tx
        .prepare(
            "SELECT subject, object, source_ref FROM assertion
             WHERE layer = 'live' AND reader = ?1 AND predicate = 'matches_indicator'",
        )?
        .query_map([indicators::READER], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    // A match whose file no project this run looked into holds was not looked at: it is set
    // aside as retired, never told as removed.
    let match_kind = on_machine(indicators::MATCH_KIND);
    let unowned = |path: &str| visited.owner(path).is_none();
    let mut retired = 0;
    for (subject, object, source_ref) in &live {
        let Some(i) = on_list.get(object) else {
            continue;
        };
        if i.kind == indicators::SHA256 || read.contains(subject) {
            continue;
        }
        if !kept(subject) {
            if subject.strip_prefix(&in_files).is_some_and(unowned) {
                let why = indicators::NO_PROJECT;
                retired += look::retire_facts(run.tx, &match_kind, subject, Some(object), why)?;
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
    };
    if retired > 0 {
        let n = figures::counted(retired as i64, "match", "matches");
        run.notes.push(format!(
            "Set aside and not counted as removed: {n} of the indicator list whose file no \
             project this run looked into holds."
        ));
    }
    let with_basis: Vec<(&str, &Statement)> =
        statements.iter().map(|s| (indicators::BASIS, s)).collect();
    run.apply_judged(&match_kind, &applied, &with_basis, &|_| true, &mut |_| {
        Ok(Verdict::Change)
    })?;
    let lacks = indicators::lacks(&list);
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
        &on_machine(indicators::UNMATCHED_KIND),
        indicators::BASIS,
        completeness,
        reason.as_deref(),
        &gap,
        &[],
    )?;

    // A file is found once in a run, however many indicators it newly matches.
    let before: BTreeSet<(&str, &str)> = live.iter().map(|(f, i, _)| (&f[..], &i[..])).collect();
    let new: BTreeSet<&String> = statements
        .iter()
        .filter(|s| !before.contains(&(&s.subject[..], &s.object[..])))
        .map(|s| &s.subject)
        .collect();
    Ok(new
        .into_iter()
        .map(|file| observed::Observed {
            change: "new",
            place: indicators::MATCHED.to_string(),
            file: file.clone(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::super::Settle;
    use super::*;
    use crate::sha256;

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
            notes: Vec::new(),
            readers: 0,
            settle: Settle::default(),
        };
        let thing = |subject: &str| integrity::Thing {
            subject: subject.to_string(),
            shown: String::new(),
            folder: PathBuf::new(),
            facts: Vec::new(),
            how: String::new(),
            list: Some(b"/bin/tool\x001.5\n".to_vec()),
        };
        let (mut blocked, mut next) = (thing("file:machine:mac//a"), thing("file:machine:mac//b"));
        // A folder where the first list's file goes: it cannot be written.
        let input = |t: &integrity::Thing| integrity::list_input(&t.subject);
        std::fs::create_dir_all(dir.join("raw/run-1").join(input(&blocked))).unwrap();

        let kind = integrity::KEGS;
        keep_lists(
            &run,
            [((0, 0), kind, &mut blocked), ((0, 1), kind, &mut next)].into_iter(),
        );

        let kept = |t| store::last_raw(&tx, integrity::READER, &input(t)).unwrap();
        assert_eq!(kept(&blocked), None);
        assert_eq!(kept(&next), Some(format!("raw/run-1/{}", input(&next))));
    }

    #[test]
    fn integrity_keep_lists_skips_unchanged_kept_copy_and_drops_lists() {
        let dir = crate::common::Scratch::new("integrity-keep-lists");
        let path = dir.join("store.db");
        let mut conn = store::open_or_make(&path).unwrap();
        let subject = "file:machine:mac//opt/homebrew/Cellar/tool/1.0";
        conn.execute(
            "INSERT INTO entity (id, type) VALUES ('machine:mac', 'machine'), (?1, 'file')",
            [subject],
        )
        .unwrap();
        let list = b"/bin/tool\x00100.5\n".to_vec();
        let digest = format!("stat:{}", sha256::hex(&list));
        let input = integrity::list_input(subject);
        let old_rel = format!("raw/run-1/{input}");
        let old_file = dir.join(&old_rel);
        std::fs::create_dir_all(old_file.parent().unwrap()).unwrap();

        let make_thing = |bytes: &[u8], d: &str| integrity::Thing {
            subject: subject.to_string(),
            shown: "/opt/homebrew/Cellar/tool/1.0".to_string(),
            folder: dir.join("keg"),
            facts: vec![
                ("located_on", "machine:mac".to_string()),
                ("has_digest", d.to_string()),
            ],
            how: String::new(),
            list: Some(bytes.to_vec()),
        };

        let seed = |conn: &mut rusqlite::Connection, digests: &[&str], on_disk: Option<&[u8]>| {
            conn.execute("DELETE FROM assertion", []).unwrap();
            conn.execute("DELETE FROM raw_input", []).unwrap();
            for d in digests {
                conn.execute(
                    "INSERT INTO assertion (layer, subject, predicate, object, basis, reader,
                       scope, kind, run_id, observed_at, source_ref)
                     VALUES ('live', ?1, 'has_digest', ?2, 'observed', ?3, 'machine:mac', ?4,
                       'run-1', 1, 'raw/run-1/integrity.txt:1')",
                    rusqlite::params![subject, d, integrity::READER, integrity::KEGS],
                )
                .unwrap();
            }
            let _ = std::fs::remove_file(&old_file);
            if let Some(bytes) = on_disk {
                std::fs::write(&old_file, bytes).unwrap();
            }
            let tx = conn.transaction().unwrap();
            store::set_raw(&tx, integrity::READER, &input, &old_rel, "run-1").unwrap();
            tx.commit().unwrap();
        };

        let run_once = |conn: &mut rusqlite::Connection, thing: &mut integrity::Thing| {
            let tx = conn.transaction().unwrap();
            let run = Run {
                tx: &tx,
                home: &dir,
                run_id: "run-2",
                at: 2,
                machine: "machine:mac",
                notes: Vec::new(),
                readers: 0,
                settle: Settle::default(),
            };
            let moved = keep_lists(&run, [((0, 0), integrity::KEGS, thing)].into_iter());
            let now = store::last_raw(&tx, integrity::READER, &input).unwrap();
            tx.commit().unwrap();
            (moved, now)
        };

        // Steady state: matching unique live digest and same-length regular file leaves the kept
        // copy unread (sentinel bytes remain untouched) and drops `Thing.list`.
        let sentinel = vec![b'X'; list.len()];
        seed(&mut conn, &[&digest], Some(&sentinel));
        let mut thing = make_thing(&list, &digest);
        let (moved, now) = run_once(&mut conn, &mut thing);
        assert!(moved.is_empty());
        assert!(thing.list.is_none());
        assert_eq!(now.as_deref(), Some(old_rel.as_str()));
        assert_eq!(std::fs::read(&old_file).unwrap(), sentinel);

        // Shorter, longer, or missing kept file, or duplicate live digest: falls through and
        // replaces the kept copy.
        for (digests, on_disk) in [
            (vec![digest.as_str()], Some(&sentinel[..list.len() - 1])),
            (
                vec![digest.as_str()],
                Some(&[sentinel.as_slice(), b"X"].concat()[..]),
            ),
            (vec![digest.as_str()], None),
            (
                vec![digest.as_str(), digest.as_str()],
                Some(sentinel.as_slice()),
            ),
        ] {
            seed(&mut conn, &digests, on_disk);
            let mut thing = make_thing(&list, &digest);
            let (moved, now) = run_once(&mut conn, &mut thing);
            assert!(moved.is_empty());
            assert!(thing.list.is_none());
            let expected = format!("raw/run-2/{input}");
            assert_eq!(now.as_deref(), Some(expected.as_str()));
            assert_eq!(std::fs::read(dir.join(&expected)).unwrap(), list);
        }

        // Changed digest with the exact same list byte length: reads before, replaces copy,
        // and reports the change.
        let new_list = b"/bin/tool\x00100.6\n".to_vec();
        assert_eq!(new_list.len(), list.len());
        let new_digest = format!("stat:{}", sha256::hex(&new_list));
        seed(&mut conn, &[&digest], Some(&list));
        let mut thing = make_thing(&new_list, &new_digest);
        let (moved, now) = run_once(&mut conn, &mut thing);
        assert_eq!(moved.len(), 1);
        assert!(thing.list.is_none());
        let expected = format!("raw/run-2/{input}");
        assert_eq!(now.as_deref(), Some(expected.as_str()));
        assert_eq!(std::fs::read(dir.join(&expected)).unwrap(), new_list);
    }
}
