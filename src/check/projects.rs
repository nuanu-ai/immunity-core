//! Checkouts, agents' session folders and lockfiles.

use super::gather::{GatheredValue, HeldAgentCheckout, held_agent_checkout, session_dir};
use super::{Applied, Args, Run, carry_failed, not_looked_into, not_looked_into_when_met};
use crate::store::{Cause, Gap, Lack, Reading, Statement};
use crate::unit::Unit;
use crate::{
    agent_folders, baseline, checkouts, figures, lockfiles, look, store, unchanged, watched,
};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::path::PathBuf;
use std::time::SystemTime;

/// What the walk for checkouts gives the readings over checkouts: the checkouts it found, a
/// reason when it failed, and the checkouts the store holds that it could not look at, by
/// their paths as ids name them.
type CheckoutWalk = (
    Option<Vec<checkouts::Checkout>>,
    Option<&'static str>,
    Vec<String>,
);

/// Which checkouts are on this machine, with a reason if the walk failed. When its root is
/// not a folder its reading failed. A walk closes a checkout the store holds only where it
/// looked: one looked at again under its root and not there (`Walk::look_again`). It leaves
/// the checkouts outside its root as they were. The folder given is made real first
/// (`checkouts::given`), and a walk of a folder outside the home folder meets the home by its
/// real path. Its completeness, cause and reason follow from what it read and did not
/// (`look.rs`): the folders it listed and the checkouts it found are read, a folder it could
/// not list is a unit not read, and what it did not look at that is no unit is said apart.
pub(super) fn read_checkouts(
    run: &mut Run,
    args: &Args,
    start: &checkouts::Start,
) -> Result<CheckoutWalk, Box<dyn Error>> {
    let root = &start.root;
    let (run_id, machine) = (run.run_id.to_string(), run.machine.to_string());
    let reading = Reading {
        reader: checkouts::READER,
        scope: &machine,
        kind: checkouts::KIND,
        run_id: &run_id,
        at: run.at,
        observed_at: run.at,
    };
    if !root.is_dir() {
        let reason = format!(
            "could not look for checkouts in {}: not a folder",
            root.display()
        );
        // It looked at nothing, so what the walk before it failed to read is still not read.
        let mut look = look::Look::default();
        carry_failed(run.tx, &reading, &mut look, |_| true)?;
        let gap = Gap {
            not_read: look.not_read_rows(),
            ..Gap::of(Cause::Failed)
        };
        run.apply(&reading, checkouts::BASIS, "none", Some(&reason), &gap, &[])?;
        // Its root is the unit of the failure (`fault.rs`).
        let unit = Unit::whole(checkouts::rel(&start.home, root));
        baseline::judged_unread(run.tx, checkouts::READER, checkouts::KIND, &unit, &run_id)?;
        return Ok((
            None,
            Some("the checkout walk could not open its root folder"),
            Vec::new(),
        ));
    }
    let mut walk = checkouts::walk(root, &start.home);
    // A checkout the store holds that the walk did not meet is kept as it was, nothing inside
    // it read, outside the walk's root, and otherwise as looking again says. One the walk met
    // comes back gone, as one the disk names as a checkout the walk met: it is held already.
    let prefix = format!("checkout:{machine}/");
    let (mut kept, mut unknown, mut linked) = (Vec::new(), Vec::new(), Vec::new());
    let mut guarded = Vec::new();
    for rel in store::live_subjects(run.tx, checkouts::READER)?
        .into_iter()
        .filter_map(|id| id.strip_prefix(&prefix).map(str::to_string))
    {
        let path = start.home.join(&rel);
        let Ok(under) = path.strip_prefix(root) else {
            kept.push(rel);
            continue;
        };
        match walk.look_again(under, start) {
            checkouts::Again::Gone => {}
            checkouts::Again::Kept => kept.push(rel),
            checkouts::Again::NotTold => {
                unknown.push(rel.clone());
                kept.push(rel);
            }
            checkouts::Again::Linked => {
                linked.push(rel.clone());
                kept.push(rel);
            }
            checkouts::Again::Guarded(g) => {
                if !walk.guarded.contains(&g) {
                    walk.guarded.push(g);
                }
                guarded.push(rel.clone());
                kept.push(rel);
            }
        }
    }
    // A known checkout there that is not looked into, under a link, in a folder macOS protects
    // or not told by the disk, has its hooks not read now (`fault.rs`). A reading of them that
    // reads them again ends it; none raises a finding.
    for rel in unknown.iter().chain(&linked).chain(&guarded) {
        let hooks = Unit::whole(format!("{rel}/.git/hooks"));
        baseline::judged_unread(run.tx, watched::READER, watched::HOOK_KIND, &hooks, &run_id)?;
    }
    let mut raw = String::new();
    for c in &walk.checkouts {
        raw.push_str(&format!("checkout\t{}\n", c.rel));
    }
    for rel in &kept {
        raw.push_str(&format!("kept, not looked into\t{rel}\n"));
    }
    for (folder, ..) in &walk.unlisted {
        raw.push_str(&format!("not listed\t{folder}\n"));
    }
    let raw_file = run.keep_raw(checkouts::READER, "checkouts.txt", raw.as_bytes())?;
    let statements: Vec<Statement> = walk
        .checkouts
        .iter()
        .map(|c| &c.rel)
        .chain(&kept)
        .enumerate()
        .map(|(i, rel)| Statement {
            subject: format!("{prefix}{rel}"),
            predicate: "located_on",
            object: machine.clone(),
            source_ref: format!("{raw_file}:{}", i + 1),
        })
        .collect();
    not_looked_into(run, checkouts::READER, &walk.guarded, &start.home)?;
    // A folder that could not be listed or a known checkout that could not be looked at
    // failed; a walk limited to the folder given read what it was given, which does not hold
    // the rest of the home folder, and a walk does not go into another file system. The worst
    // is the reading's cause. The root, a folder, is there.
    let mut look = look::Look::default();
    look.present = 1;
    for rel in walk
        .listed
        .iter()
        .chain(walk.checkouts.iter().map(|c| &c.rel))
    {
        look.read(Unit::whole(rel));
    }
    for (folder, why, errno) in &walk.unlisted {
        look.not_looked_at(Unit::whole(folder), *errno, why.clone());
    }
    // A walk of another folder than the home folder did not read what lies outside it: what
    // the walk before it failed to read there is still not read. A walk of the home folder
    // has nothing outside it.
    let outside = |rel: &str| !start.home.join(rel).starts_with(root);
    let carried = carry_failed(run.tx, &reading, &mut look, outside)?;
    if args.checkouts_root.is_some() {
        let given = checkouts::ONLY_GIVEN.to_string();
        look.short_as(Cause::NotGiven, checkouts::GIVEN, given);
    }
    if !walk.mounted.is_empty() {
        let why = format!(
            "{}{}",
            checkouts::ANOTHER_FILE_SYSTEM,
            walk.mounted.join(", ")
        );
        look.short(Cause::NotGiven, why);
    }
    if !unknown.is_empty() {
        let rels = unknown.join(", ");
        let why = format!("known checkouts that could not be looked at, kept as they were: {rels}");
        look.short(Cause::Failed, why);
    }
    // A known checkout there through a link on its path was not walked into, as a folder on
    // another file system is not: nothing in it was read.
    if !linked.is_empty() {
        let why = format!("{}{}", checkouts::UNDER_LINK, linked.join(", "));
        look.short(Cause::NotGiven, why);
    }
    let failure = (!walk.unlisted.is_empty() || carried)
        .then_some("the checkout walk could not list some folders");
    let (completeness, reason) = look.completeness_noted(None);
    let gap = Gap {
        not_read: look.not_read_rows(),
        ..Gap::when(look.cause())
    };
    // Every checkout the store holds is in the statements or was looked for and is gone, so
    // the reading is compared whole, whatever its coverage says.
    let applied = Applied {
        completeness,
        reason: reason.as_deref(),
        gap: &gap,
        compared: "full",
    };
    run.apply_found(&reading, checkouts::BASIS, &applied, &statements)?;
    // A folder that could not be listed is a unit not read, and one a listing shows is gone
    // is no longer one (`fault.rs`).
    for (folder, ..) in &walk.unlisted {
        let unit = Unit::whole(folder);
        baseline::judged_unread(run.tx, checkouts::READER, checkouts::KIND, &unit, &run_id)?;
    }
    let met: BTreeSet<&str> = (walk.listed.iter().chain(&walk.seen))
        .chain(walk.unlisted.iter().map(|(folder, ..)| folder))
        .map(String::as_str)
        .collect();
    let listed: Vec<Unit> = walk.listed.iter().map(Unit::whole).collect();
    baseline::found_absent(run.tx, checkouts::READER, checkouts::KIND, &listed, &met)?;
    // The folders the walk listed in full and those it found in them: a checkout found later
    // in a folder listed before is new (`baseline.rs`).
    baseline::record(
        run.tx,
        checkouts::READER,
        checkouts::KIND,
        &run_id,
        run.at,
        &walk.listed.iter().map(Unit::whole).collect::<Vec<_>>(),
        &walk.seen.iter().map(Unit::whole).collect::<Vec<_>>(),
    )?;
    Ok((Some(walk.checkouts), failure, unknown))
}

/// Checkouts in the folders agents worked in. The candidates are the working folders in the
/// sessions and the checkouts this reader already holds, each checked on disk, so a checkout
/// stays while it is there however long ago its session was deleted. Below the level of a
/// source's sessions at most `look_limit` folders are listed.
pub(super) fn read_agent_folders(
    run: &mut Run,
    args: &Args,
    look_limit: usize,
    gathered_cursors: BTreeMap<PathBuf, agent_folders::Held>,
) -> Result<Vec<checkouts::Checkout>, Box<dyn Error>> {
    let (run_id, machine) = (run.run_id.to_string(), run.machine.to_string());
    let reading = Reading {
        reader: agent_folders::READER,
        scope: &machine,
        kind: agent_folders::KIND,
        run_id: &run_id,
        at: run.at,
        observed_at: run.at,
    };
    let home = std::fs::canonicalize(&args.home).unwrap_or_else(|_| args.home.clone());
    let homes = [args.home.as_path(), home.as_path()];
    let mut held = agent_folders::held(run.tx)?;
    // A cursor is a statement about a file (its identity, how far it was read, the digest of
    // those bytes and what they held) that `agent_folders::sessions` checks against the file
    // before it trusts it, so one made a moment ago outside the store is as good as one the
    // store held.
    held.extend(gathered_cursors);
    // The folders of sessions, each read, not here, failed or not entered, and what was not
    // read in all of them: completeness, cause and reason follow from it.
    let (mut look, mut sessions, mut not_entered) = (look::Look::default(), None, Vec::new());
    for source in &agent_folders::SOURCES {
        let dir = session_dir(args, source);
        let unit = Unit::whole(dir.display().to_string());
        match agent_folders::sessions(source, &dir, &homes, &held, SystemTime::now(), look_limit) {
            agent_folders::Found::Absent(absent) => look.absent(unit, absent),
            agent_folders::Found::Read(s) => {
                #[cfg(debug_assertions)]
                if let Some(gate) = &args.test_gate {
                    for _ in 0..s.cost.from_start {
                        gate.note_under_lock(agent_folders::READER);
                    }
                }
                match &mut sessions {
                    None => sessions = Some(*s),
                    Some(all) => agent_folders::Sessions::add(all, *s),
                }
            }
            agent_folders::Found::Failed(why, errno) => look.not_looked_at(unit, errno, why),
            agent_folders::Found::Guarded(folder) => not_entered.push((unit, folder)),
        }
    }
    let read = sessions.is_some();
    if !read {
        for (unit, folder) in &not_entered {
            look.not_into_as(
                unit.clone(),
                folder.clone(),
                &args.home,
                look::Said::SourceInto,
            );
        }
    }
    if let (false, ("none", reason)) = (read, look.completeness()) {
        // No sessions were read: what was known from them stays as it was. A folder of them
        // that leads into a folder macOS asks permission for was not given.
        let gap = look.gap();
        run.apply(
            &reading,
            agent_folders::BASIS,
            "none",
            reason.as_deref(),
            &gap,
            &[],
        )?;
        if gap.cause == Some(Cause::NotGiven) {
            let folders: Vec<PathBuf> = not_entered.into_iter().map(|(_, g)| g).collect();
            not_looked_into(run, agent_folders::READER, &folders, &args.home)?;
        }
        return Ok(Vec::new());
    }
    let mut s = sessions.unwrap_or_default();
    if read {
        // Where each file was read up to, in the run's transaction: committed with the facts
        // derived from it or not at all.
        agent_folders::keep(run.tx, &s.held)?;
    }
    // What this version has no reader for: sessions of other agents, named only by the agent.
    let unread = agent_folders::unread_here(&args.home, &homes);
    if !unread.is_empty() {
        let why = format!("sessions of {} are not read", figures::listed(&unread));
        look.short(Cause::NoReader, why);
    }
    for agent in &unread {
        look.lack(Lack::new(agent_folders::OTHER_AGENT, Some(agent)));
    }
    look.add(std::mem::take(&mut s.look));
    // A folder of sessions that leads into a folder macOS asks permission for is told as a
    // session file that does, last, so that what comes before it names no folder.
    let not_entered: BTreeSet<PathBuf> = not_entered.into_iter().map(|(_, g)| g).collect();
    for folder in not_entered {
        let unit = Unit::whole(folder.display().to_string());
        look.not_into_as(unit, folder, &args.home, look::Said::FilesInto);
    }
    let mut found: BTreeMap<String, PathBuf> = BTreeMap::new();
    // Folders macOS asks permission for are not looked into, as in the walk, whatever name
    // led to them: a working folder or a held checkout is made real without entering one.
    for folder in &s.folders {
        match agent_folders::checkout_of(folder, &home, &homes) {
            agent_folders::OnDisk::Checkout(path) => {
                found.insert(checkouts::rel(&home, &path), path);
            }
            agent_folders::OnDisk::Nothing => {}
            agent_folders::OnDisk::Unknown(errno) => {
                let why = "the disk could not say whether it is there".to_string();
                look.unread_as(Unit::whole(folder), look::Said::WorkingFolder, errno, why);
            }
            agent_folders::OnDisk::Guarded(g) => look.met(g),
        }
    }
    let prefix = format!("checkout:{machine}/");
    // Held checkouts not found and not known to be gone: kept as they were, nothing inside
    // them read.
    let mut carried = BTreeSet::new();
    for id in store::live_subjects(run.tx, agent_folders::READER)? {
        let Some(rel) = id.strip_prefix(&prefix) else {
            continue;
        };
        if found.contains_key(rel) {
            continue;
        }
        match held_agent_checkout(rel, &args.home, &homes) {
            HeldAgentCheckout::Present(path) => {
                found.insert(rel.to_string(), path);
            }
            HeldAgentCheckout::Absent => {}
            HeldAgentCheckout::Moved => {
                carried.insert(rel.to_string());
            }
            HeldAgentCheckout::Guarded(g) => {
                look.met(g);
                carried.insert(rel.to_string());
            }
            HeldAgentCheckout::Unknown(e) => {
                let why = "the disk could not say whether it is there".to_string();
                let unit = Unit::whole(rel);
                look.unread_as(unit, look::Said::Checkout, e.raw_os_error(), why);
                carried.insert(rel.to_string());
            }
        }
    }

    let mut raw = String::new();
    for rel in found.keys() {
        raw.push_str(&format!("checkout\t{rel}\n"));
    }
    for rel in &carried {
        raw.push_str(&format!("kept, not looked into\t{rel}\n"));
    }
    let raw_file = run.keep_raw(agent_folders::READER, "agent-folders.txt", raw.as_bytes())?;
    let mut guarded = look.guarded.clone();
    guarded.sort();
    not_looked_into(run, agent_folders::READER, &guarded, &args.home)?;
    let statements: Vec<Statement> = found
        .keys()
        .chain(&carried)
        .enumerate()
        .map(|(i, rel)| Statement {
            subject: format!("{prefix}{rel}"),
            predicate: "located_on",
            object: machine.clone(),
            source_ref: format!("{raw_file}:{}", i + 1),
        })
        .collect();
    let (completeness, reason) = look.completeness_here(agent_folders::NOT_HERE, None);
    let gap = look.gap();
    // Every checkout this reader holds is in the statements or was looked for on the disk and
    // is gone, so the reading is compared whole, whatever its coverage says.
    let applied = Applied {
        completeness,
        reason: reason.as_deref(),
        gap: &gap,
        compared: "full",
    };
    run.apply_found(&reading, agent_folders::BASIS, &applied, &statements)?;
    Ok(found
        .into_iter()
        .map(|(rel, path)| checkouts::Checkout { rel, path })
        .collect())
}

/// Whether the store holds any live `has_lockfile` fact for `checkout_id` that `walk` did not list.
fn walk_misses_held_lockfile(
    tx: &rusqlite::Connection,
    checkout_id: &str,
    walk: &lockfiles::Walk,
) -> rusqlite::Result<bool> {
    let mut stmt = tx.prepare(
        "SELECT object FROM assertion
         WHERE subject = ?1 AND predicate = ?2 AND reader = ?3 AND scope = ?1 AND +layer = 'live'",
    )?;
    let mut rows = stmt.query(rusqlite::params![
        checkout_id,
        lockfiles::HAS_LOCKFILE,
        lockfiles::READER
    ])?;
    while let Some(row) = rows.next()? {
        let rel: String = row.get(0)?;
        if !walk.has_lockfile(&rel) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn read_lockfiles(
    run: &mut Run,
    args: &Args,
    found: &[checkouts::Checkout],
    gathered: GatheredValue<BTreeMap<String, lockfiles::Walk>>,
) -> Result<BTreeMap<String, lockfiles::Walk>, Box<dyn Error>> {
    let run_id = run.run_id.to_string();
    let real_home = std::fs::canonicalize(&args.home).unwrap_or_else(|_| args.home.clone());
    let homes = [args.home.as_path(), real_home.as_path()];
    let (mut prewalked, gathered_at) = (gathered.value, gathered.observed_at);
    let mut used_walks = BTreeMap::new();
    // A git folder in a folder macOS asks permission for is not entered: the commit is not
    // known, and the folder is named.
    let mut guarded = BTreeSet::new();
    // Lockfiles are under version control: the raw input is where they are and at which commit.
    let mut manifest = String::new();
    for checkout in found {
        let id = format!("checkout:{}/{}", run.machine, checkout.rel);
        let gathered_walk = match prewalked.remove(&checkout.rel) {
            Some(walk) if !walk_misses_held_lockfile(run.tx, &id, &walk)? => Some(walk),
            _ => None,
        };
        // A walk made under the lock is not kept past its checkout, so what a check holds of
        // walks stays within the gather's limit; the indicators walk such a checkout again.
        let fresh;
        let (walk, observed_at) = match gathered_walk {
            Some(walk) => (
                &*used_walks.entry(checkout.rel.clone()).or_insert(walk),
                gathered_at,
            ),
            None => {
                #[cfg(debug_assertions)]
                if let Some(gate) = &args.test_gate {
                    gate.note_under_lock(lockfiles::READER);
                }
                fresh = lockfiles::walk(&checkout.path);
                (&fresh, run.at)
            }
        };
        let reading = Reading {
            reader: lockfiles::READER,
            scope: &id,
            kind: lockfiles::KIND,
            run_id: &run_id,
            at: run.at,
            observed_at,
        };
        // The lockfiles are opened, hashed and parsed while the store is held, and that is meant.
        // What this reading does not find is retracted and its findings are cleared, so it is
        // decided by a look made as late as the write. A look made before the store can meet a
        // passing state, as a checkout switching branches removes and rewrites its files, and
        // making it safe to write needs a second look here anyway. The walk, which is most of
        // the time, is made before the store (`gather_lockfiles`). The stand's case `large_mac`
        // prints the time of this stage and holds it to a limit.
        //
        // A checkout opened with no lockfile in it is read in full with a note, so that it is
        // told from one never opened, and what an earlier reading found in it goes.
        let Some(found) = lockfiles::take_walk(checkout, walk) else {
            run.apply(
                &reading,
                lockfiles::BASIS,
                "full",
                Some(lockfiles::NONE_FOUND_NOTE),
                &Gap::default(),
                &[],
            )?;
            continue;
        };
        let commit = lockfiles::commit(&checkout.path, &homes).unwrap_or_else(|g| {
            guarded.insert(g);
            "unknown".to_string()
        });
        for (path, size) in found.lockfiles() {
            manifest.push_str(&format!("{path}\t{size}\t{commit}\n"));
        }
        // Files with the bytes and the build of the last full reading are not parsed again: the
        // reading would write its coverage, full with no note, and nothing else (`unchanged.rs`).
        let files = found.files();
        if let Some(files) = &files
            && unchanged::same(run.tx, &reading, files)?
        {
            store::put_coverage(run.tx, &reading, "full", None, &Gap::default())?;
            unchanged::record(run.tx, &reading, files)?;
            continue;
        }
        let o = found.read(&id);
        run.apply(
            &reading,
            lockfiles::BASIS,
            o.completeness,
            o.reason.as_deref(),
            &o.gap,
            &o.statements,
        )?;
        if let (Some(files), "full") = (&files, o.completeness) {
            unchanged::record(run.tx, &reading, files)?;
        }
    }
    let guarded: Vec<PathBuf> = guarded.into_iter().collect();
    not_looked_into_when_met(run, lockfiles::READER, &guarded, &args.home)?;
    let dir = run.home.join("raw").join(&run_id);
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join("lockfiles.txt"), manifest)?;
    Ok(used_walks)
}

#[cfg(test)]
mod tests {
    use super::super::Settle;
    use super::*;
    use crate::{answer, contract, covered, guarded};
    use std::time::UNIX_EPOCH;

    /// Makes the store hold checkouts at `rels`, found by the reader of agents' folders.
    fn hold(tx: &rusqlite::Transaction, rels: &[&str]) {
        for rel in rels {
            let id = format!("checkout:machine:mac/{rel}");
            store::put_entity(tx, &id).unwrap();
            tx.execute(
                "INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind,
                                        source_ref, basis, observed_at, run_id)
                 VALUES ('live', ?1, 'located_on', 'machine:mac', ?2, 'machine:mac', ?3, 'x:1',
                         'observed', 1, 'run-1')",
                rusqlite::params![id, agent_folders::READER, agent_folders::KIND],
            )
            .unwrap();
        }
    }

    /// The latest reading of agents' folders: its completeness, its cause and the checkouts
    /// held after it.
    fn said(tx: &rusqlite::Transaction) -> (String, String, Vec<String>) {
        let (completeness, cause) = tx
            .query_row(
                "SELECT completeness, COALESCE(cause, '') FROM coverage
                 WHERE reader = ?1 AND kind = ?2 ORDER BY id DESC LIMIT 1",
                [agent_folders::READER, agent_folders::KIND],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let held = store::live_subjects(tx, agent_folders::READER).unwrap();
        let rel = |id: String| id.replace("checkout:machine:mac/", "");
        (completeness, cause, held.into_iter().map(rel).collect())
    }

    /// Reads agents' folders once in an invented home in `dir` that `make` fills, given the home
    /// and its folder of sessions, with the checkouts at `rels` held before; what `said` says.
    fn read_holding(
        dir: &std::path::Path,
        rels: &[&str],
        make: impl FnOnce(&std::path::Path, &std::path::Path),
    ) -> (String, String, Vec<String>) {
        let home = std::fs::canonicalize(dir).unwrap().join("home");
        let sessions = home.join(agent_folders::SESSIONS).join("-invented-project");
        std::fs::create_dir_all(&sessions).unwrap();
        make(&home, &sessions);
        let args = Args {
            store: dir.join("store.db"),
            machine: "mac".to_string(),
            brew: None,
            brew_input: None,
            servers_input: None,
            home,
            checkouts_root: None,
            sessions_root: None,
            tailscale: None,
            dscl: Some(PathBuf::from(crate::common::DSCL)),
            crontab: Some(PathBuf::from(crate::common::CRONTAB)),
            security: Some(PathBuf::from(crate::common::SECURITY)),
            threats_input: None,
            osv_crates_input: None,
            osv_npm_input: None,
            osv_pypi_input: None,
            osv_go_input: None,
            curl: None,
            system_root: dir.join("no-system"),
            indicators: None,
            form: answer::Form::Text,
            #[cfg(debug_assertions)]
            test_gate: None,
        };
        let mut conn = store::open_or_make(&args.store).unwrap();
        let tx = conn.transaction().unwrap();
        store::put_entity(&tx, "machine:mac").unwrap();
        hold(&tx, rels);
        let mut run = Run {
            tx: &tx,
            home: dir,
            run_id: "run-2",
            at: 2,
            machine: "machine:mac",
            settle: Settle::default(),
        };
        read_agent_folders(&mut run, &args, agent_folders::LOOK_LIMIT, BTreeMap::new()).unwrap();
        said(&tx)
    }

    #[test]
    fn a_project_gone_from_the_disk_is_let_go_though_a_session_file_could_not_be_read() {
        // A link in the place of a session file is not opened: that file is not read.
        let dir = crate::common::Scratch::new("gone-unread-session");
        let read = read_holding(&dir, &["dev/gone", "dev/here"], |home, sessions| {
            std::fs::create_dir_all(home.join("dev/here/.git")).unwrap();
            std::fs::write(sessions.join("s1.jsonl"), "{\"type\":\"user\"}\n").unwrap();
            std::os::unix::fs::symlink(home.join("else"), sessions.join("s2.jsonl")).unwrap();
        });
        assert_eq!(
            read,
            ("partial".into(), "failed".into(), vec!["dev/here".into()])
        );
    }

    #[test]
    fn a_project_the_disk_could_not_tell_of_stays_held() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |dir: &std::path::Path, mode| {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let mut shut = PathBuf::new();
        let dir = crate::common::Scratch::new("untold-project");
        let read = read_holding(&dir, &["shut/proj"], |home, _| {
            shut = home.join("shut");
            std::fs::create_dir_all(shut.join("proj/.git")).unwrap();
            mode(&shut, 0o000);
        });
        mode(&shut, 0o755);
        assert_eq!(
            read,
            ("partial".into(), "failed".into(), vec!["shut/proj".into()])
        );
    }

    #[test]
    fn a_project_with_a_link_that_leads_nowhere_in_its_place_stays_held() {
        let dir = crate::common::Scratch::new("linked-project");
        let read = read_holding(&dir, &["dev/proj"], |home, _| {
            std::fs::create_dir_all(home.join("dev")).unwrap();
            std::os::unix::fs::symlink(home.join("nowhere"), home.join("dev/proj")).unwrap();
        });
        assert_eq!(
            read,
            ("full".into(), String::new(), vec!["dev/proj".into()])
        );
    }

    #[test]
    fn where_sessions_were_read_up_to_is_committed_with_the_run_or_not_at_all() {
        // A position kept apart from the facts read before it would, after a run that failed,
        // stand for lines whose facts were never written.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "immunity-session-commit-{}-{nanos}",
            std::process::id()
        ));
        let _removed = crate::common::Scratch::at(dir.clone());
        let sessions = dir.join("sessions");
        std::fs::create_dir_all(sessions.join("-invented-project")).unwrap();
        std::fs::write(
            sessions.join("-invented-project/s1.jsonl"),
            "{\"type\":\"user\",\"cwd\":\"/invented/work\"}\n",
        )
        .unwrap();
        let store_path = dir.join("store.db");
        let args = Args {
            store: store_path.clone(),
            machine: "mac".to_string(),
            brew: None,
            brew_input: None,
            servers_input: None,
            home: dir.join("home"),
            checkouts_root: None,
            sessions_root: Some(sessions),
            tailscale: None,
            dscl: Some(PathBuf::from(crate::common::DSCL)),
            crontab: Some(PathBuf::from(crate::common::CRONTAB)),
            security: Some(PathBuf::from(crate::common::SECURITY)),
            threats_input: None,
            osv_crates_input: None,
            osv_npm_input: None,
            osv_pypi_input: None,
            osv_go_input: None,
            curl: None,
            system_root: dir.join("no-system"),
            indicators: None,
            form: answer::Form::Text,
            #[cfg(debug_assertions)]
            test_gate: None,
        };
        let count = |conn: &rusqlite::Connection| -> i64 {
            conn.query_row("SELECT COUNT(*) FROM session_file", [], |r| r.get(0))
                .unwrap()
        };
        let mut conn = store::open_or_make(&store_path).unwrap();
        {
            let tx = conn.transaction().unwrap();
            store::put_entity(&tx, "machine:mac").unwrap();
            let mut run = Run {
                tx: &tx,
                home: &dir,
                run_id: "run-1",
                at: 1,
                machine: "machine:mac",
                settle: Settle::default(),
            };
            read_agent_folders(&mut run, &args, agent_folders::LOOK_LIMIT, BTreeMap::new())
                .unwrap();
            assert_eq!(count(&tx), 1);
            // Not visible outside the run's transaction before it commits.
            let other = store::open_read_only(&store_path).unwrap();
            assert_eq!(count(&other), 0);
            // The run fails here: its transaction is dropped without a commit.
        }
        assert_eq!(count(&conn), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_walk_of_sessions_that_reached_its_budget_or_did_not_enter_a_folder_is_partial_and_lets_go_only_of_what_is_gone()
     {
        // Folders past the budget were not listed: what sessions they hold is not known, so
        // the reading never says every project an agent worked in was found.
        let dir = crate::common::Scratch::new("session-budget");
        let sessions = dir.join("sessions");
        for rel in ["-invented-project/s1/subagents", "-invented-project/s2"] {
            std::fs::create_dir_all(sessions.join(rel)).unwrap();
        }
        let args = Args {
            store: dir.join("store.db"),
            machine: "mac".to_string(),
            brew: None,
            brew_input: None,
            servers_input: None,
            home: dir.join("home"),
            checkouts_root: None,
            sessions_root: Some(sessions),
            tailscale: None,
            dscl: Some(PathBuf::from(crate::common::DSCL)),
            crontab: Some(PathBuf::from(crate::common::CRONTAB)),
            security: Some(PathBuf::from(crate::common::SECURITY)),
            threats_input: None,
            osv_crates_input: None,
            osv_npm_input: None,
            osv_pypi_input: None,
            osv_go_input: None,
            curl: None,
            system_root: dir.join("no-system"),
            indicators: None,
            form: answer::Form::Text,
            #[cfg(debug_assertions)]
            test_gate: None,
        };
        let mut conn = store::open_or_make(&args.store).unwrap();
        let tx = conn.transaction().unwrap();
        store::put_entity(&tx, "machine:mac").unwrap();
        let mut run = Run {
            tx: &tx,
            home: &dir,
            run_id: "run-1",
            at: 1,
            machine: "machine:mac",
            settle: Settle::default(),
        };

        read_agent_folders(&mut run, &args, 2, BTreeMap::new()).unwrap();

        let (completeness, reason, cause, lack): (String, String, String, String) = tx
            .query_row(
                "SELECT c.completeness, c.reason, c.cause, l.what
                 FROM coverage c JOIN coverage_lack l ON l.coverage = c.id
                 WHERE c.reader = ?1",
                [agent_folders::READER],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(completeness, "partial");
        assert_eq!(cause, "no_reader");
        assert_eq!(lack, agent_folders::NOT_LOOKED);
        assert!(reason.split_whitespace().any(|w| w == "2"), "{reason}");

        // Beside a folder of sessions not entered, for macOS asks permission for it, a held
        // checkout gone from the disk is let go and one in a folder not entered stays held, and
        // the reading says it was not given, not that it failed.
        let home = dir.join("home");
        std::fs::create_dir_all(home.join("Documents/kept/sessions")).unwrap();
        std::os::unix::fs::symlink(home.join("Documents/kept"), home.join(".codex")).unwrap();
        hold(&tx, &["Documents/proj", "dev/gone"]);
        let kept = || vec!["Documents/proj".to_string()];
        run.run_id = "run-2";
        read_agent_folders(&mut run, &args, agent_folders::LOOK_LIMIT, BTreeMap::new()).unwrap();
        assert_eq!(said(&tx), ("partial".into(), "not_given".into(), kept()));
        // The same beside another agent's sessions, which have no reader and are the worse cause.
        hold(&tx, &["dev/gone"]);
        std::fs::create_dir_all(home.join(".gemini/tmp")).unwrap();
        run.run_id = "run-2b";
        read_agent_folders(&mut run, &args, agent_folders::LOOK_LIMIT, BTreeMap::new()).unwrap();
        assert_eq!(said(&tx), ("partial".into(), "no_reader".into(), kept()));

        // With no folder of sessions entered, nothing was read: the folders alone are named, as
        // the rows of folders macOS asks permission for name them.
        let args = Args {
            sessions_root: Some(home.join("Documents/kept/sessions")),
            ..args
        };
        run.run_id = "run-3";
        read_agent_folders(&mut run, &args, agent_folders::LOOK_LIMIT, BTreeMap::new()).unwrap();
        let (completeness, cause, reason): (String, String, String) = tx
            .query_row(
                "SELECT completeness, cause, reason FROM coverage
                 WHERE reader = ?1 AND kind = ?2 ORDER BY id DESC LIMIT 1",
                [agent_folders::READER, agent_folders::KIND],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(completeness, "none");
        assert_eq!(cause, "not_given");
        assert_eq!(reason.matches("~/Documents").count(), 3, "{reason}");
        let folders: String = tx
            .query_row(
                "SELECT reason FROM coverage WHERE reader = ?1 AND kind = ?2
                 ORDER BY id DESC LIMIT 1",
                [agent_folders::READER, guarded::KIND],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(folders.matches("~/Documents").count(), 3, "{folders}");
    }

    #[test]
    fn a_walk_that_did_not_go_into_another_file_system_is_partial_not_given_and_names_it_and_a_project_held_before_stays_held()
     {
        // The walk only stops finding new projects on another file system: one it held stays
        // held while its folder is there, so nothing known of it is retracted and no finding
        // of it cleared. Its own reading says what it did not walk, so the answer about
        // projects, the status and any build that reads the reading say not every one was found.
        let dir = crate::common::Scratch::new("mounted-coverage");
        let home = std::fs::canonicalize(&*dir).unwrap().join("home");
        std::fs::create_dir_all(home.join("work/proj/.git")).unwrap();
        let args = Args {
            store: dir.join("store.db"),
            machine: "mac".to_string(),
            brew: None,
            brew_input: None,
            servers_input: None,
            home: home.clone(),
            checkouts_root: None,
            sessions_root: None,
            tailscale: None,
            dscl: Some(PathBuf::from(crate::common::DSCL)),
            crontab: Some(PathBuf::from(crate::common::CRONTAB)),
            security: Some(PathBuf::from(crate::common::SECURITY)),
            threats_input: None,
            osv_crates_input: None,
            osv_npm_input: None,
            osv_pypi_input: None,
            osv_go_input: None,
            curl: None,
            system_root: dir.join("no-system"),
            indicators: None,
            form: answer::Form::Text,
            #[cfg(debug_assertions)]
            test_gate: None,
        };
        let mut conn = store::open_or_make(&args.store).unwrap();
        let tx = conn.transaction().unwrap();
        store::put_entity(&tx, "machine:mac").unwrap();
        let reading = |kind: &str| -> [Option<String>; 3] {
            tx.query_row(
                "SELECT completeness, reason, cause FROM coverage WHERE reader = ?1 AND kind = ?2
                 ORDER BY id DESC LIMIT 1",
                rusqlite::params![checkouts::READER, kind],
                |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?]),
            )
            .unwrap()
        };
        let check = |run_id: &str, at: i64| {
            let mut run = Run {
                tx: &tx,
                home: &dir,
                run_id,
                at,
                machine: "machine:mac",
                settle: Settle::default(),
            };
            let start = checkouts::start(args.checkouts_root.as_deref(), &args.home);
            read_checkouts(&mut run, &args, &start).unwrap();
            read_agent_folders(&mut run, &args, agent_folders::LOOK_LIMIT, BTreeMap::new())
                .unwrap();
        };
        let said = |s: [&str; 3]| s.map(|s| Some(s.to_string()));
        let held = || Vec::from_iter(store::live_subjects(&tx, checkouts::READER).unwrap());

        check("run-1", 1);
        assert_eq!(held(), ["checkout:machine:mac/work/proj"]);
        std::fs::create_dir_all(home.join("work/new/.git")).unwrap();
        checkouts::tests::file_systems(vec![(home.join("work"), Some(2))]);
        check("run-2", 2);
        assert_eq!(held(), ["checkout:machine:mac/work/proj"]);
        assert_eq!(
            reading(checkouts::KIND),
            said([
                "partial",
                "on another file system, not walked: work",
                "not_given"
            ])
        );
        // The answer about projects is not all, and why, in the class the status tells it by.
        let found =
            covered::projects_found(&covered::latest_coverage(&tx).unwrap(), Some("machine:mac"));
        assert!(!found.all);
        assert_eq!(found.cause, contract::v1::Cause::NotGiven as i32);
        assert_eq!(
            found.why.as_deref(),
            Some("the reading of checkouts under the home folder was not full")
        );
        let (_, said) = covered::Found::of(Some(&found));
        assert_eq!(
            said.as_deref(),
            Some("The reading of checkouts under the home folder was not full.")
        );
    }
}
