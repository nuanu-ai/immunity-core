//! What a full check gathers from the Mac before taking the run lock.

use super::Args;
use crate::figures::now_secs;
use crate::watched::{self, ToolReading};
use crate::{
    accounts, agent_folders, brew, checkouts, covered, events, guarded, integrity, lockfiles,
    store, tools,
};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// One source's gathered value with the time its gather began (`observed_at`), so every apply
/// writes the observation time of the gather rather than the run's start or commit time.
pub(super) struct GatheredValue<T> {
    pub(super) value: T,
    pub(super) observed_at: i64,
}

impl<T> GatheredValue<T> {
    fn take(read: impl FnOnce() -> T) -> Self {
        let observed_at = now_secs();
        Self {
            value: read(),
            observed_at,
        }
    }
}

/// What a full check gathered from the Mac before taking the store.
pub(super) struct Gathered {
    pub(super) brew: GatheredValue<brew::Found>,
    pub(super) session_cursors: BTreeMap<PathBuf, agent_folders::Held>,
    pub(super) lockfiles: GatheredValue<BTreeMap<String, lockfiles::Walk>>,
    /// `None` when the store could not be read to gather it: software is then read under the
    /// lock (`software::read_integrity`).
    pub(super) software: GatheredValue<Option<Software>>,
    /// The accounts of this Mac (`accounts::read`).
    pub(super) accounts: GatheredValue<accounts::Found>,
    pub(super) trust: [(&'static str, &'static str, GatheredValue<ToolReading>); 2],
    pub(super) crontab: crate::look::Look,
    /// The event level's cleanup job, its cap of the log and the limit in force (`events::tidy_job`),
    /// a file read kept out of the run lock.
    pub(super) tidy_job: events::TidyJob,
    /// The event log read and judged up to its end, or up to what a batch may keep in memory.
    /// `None` when it could not be: it is then read under the lock.
    pub(super) events: Option<events::Reader>,
}

/// Installed software as `integrity::read` read it, with the id of this Mac its subjects and
/// readings name.
pub(super) struct Software {
    pub(super) machine: String,
    pub(super) kinds: Vec<integrity::Kind>,
}

/// Maximum entries the lockfile gather keeps in memory across all walked checkouts (about
/// 200 MiB at 100 bytes an entry). A walk keeps what it found and what it did not read, not the
/// folders it listed, so a Mac of ordinary projects is far under it; this guards memory against
/// a tree of millions of links or unreadable folders. Checkouts past this limit are walked under
/// the lock.
const GATHER_LOCKFILE_ENTRIES_LIMIT: usize = 2_000_000;

/// Reads the Mac before the run lock is taken: given `Args` alone, with no write connection,
/// transaction or `Run`, so nothing gathered here can write to the store.
pub(super) fn gather(args: &Args) -> Result<Gathered, Box<dyn Error>> {
    let brew = GatheredValue::take(|| {
        #[cfg(debug_assertions)]
        if let Some(gate) = &args.test_gate {
            gate.note_gather(brew::READER);
        }
        brew::read(args.brew_input.as_deref(), args.brew.as_deref(), &args.home)
    });
    let start = checkouts::start(args.checkouts_root.as_deref(), &args.home);
    let homes = [args.home.as_path(), start.real_home.as_path()];
    let (stored_agents, held_sessions) = stored_agents_read_only(args);
    let (session_folders, session_cursors) = gather_sessions(args, &homes, &held_sessions);
    let lockfiles = gather_lockfiles(
        args,
        &start,
        &stored_agents,
        &session_folders,
        GATHER_LOCKFILE_ENTRIES_LIMIT,
    )?;
    let software = GatheredValue::take(|| gather_software(args));
    let accounts = GatheredValue::take(|| {
        let dscl = args.dscl.as_deref().unwrap_or(Path::new(tools::DSCL));
        accounts::read(dscl, &args.system_root)
    });
    let program = args.crontab.as_deref().unwrap_or(Path::new(tools::CRONTAB));
    let limit = Duration::from_secs(30);
    let security = args
        .security
        .as_deref()
        .unwrap_or(Path::new(tools::SECURITY));
    let trust = [
        (
            watched::TRUST_ADMIN,
            "admin",
            &["dump-trust-settings", "-d"][..],
        ),
        (watched::TRUST_USER, "user", &["dump-trust-settings"][..]),
    ]
    .map(|(reader, domain, args)| {
        let answer = GatheredValue::take(|| {
            watched::tool_reading(security, args, "No Trust Settings were found", limit)
        });
        (reader, domain, answer)
    });
    Ok(Gathered {
        trust,
        crontab: watched::crontab(program, limit),
        brew,
        accounts,
        session_cursors,
        lockfiles,
        software,
        tidy_job: events::tidy_job(&args.system_root),
        events: read_log_ahead(args),
    })
}

/// Reads the event log on from where the store says it was read to, over a read-only connection
/// closed before the first line: a long reading holds nothing of the store.
fn read_log_ahead(args: &Args) -> Option<events::Reader> {
    let conn = store::open_read_only(&args.store).ok()?;
    let reader = events::Reader::load(&conn, &args.system_root).ok()?;
    drop(conn);
    reader.read_ahead(now_secs(), events::BATCH_BUDGET)
}

/// Reads installed software (`integrity::read`) over a short read-only connection, closed before
/// returning, for what the store held before: each bundle's last digest and seal, the folders of
/// code it holds or held, and the digest and list of each keg, package and folder of code. The store is there: `run` writes the check's start before the
/// gather. A store that cannot be opened or read here gives `None`, and software is read under
/// the lock as it was before it was gathered: reading it as holding nothing would verify every
/// seal again and leave a folder of code it held unopened.
fn gather_software(args: &Args) -> Option<Software> {
    let conn = store::open_read_only(&args.store).ok()?;
    // As `store::this_mac` names this Mac under the lock, without writing its name.
    let machine = store::this_machine(&conn)
        .ok()?
        .unwrap_or_else(|| format!("machine:{}", args.machine));
    #[cfg(debug_assertions)]
    if let Some(gate) = &args.test_gate {
        gate.note_gather(integrity::READER);
    }
    let roots = integrity::Roots {
        home: &args.home,
        system: &args.system_root,
        store: &args.store,
        contents: true,
    };
    let kinds = integrity::read(&conn, &roots, &machine).ok()?;
    Some(Software { machine, kinds })
}

/// Reads this machine's live `agent_folders` checkouts and session cursors over a short read-only
/// connection, closing it before returning. A store that does not exist yet or cannot be read
/// gives none.
fn stored_agents_read_only(args: &Args) -> (Vec<String>, BTreeMap<PathBuf, agent_folders::Held>) {
    let Ok(true) = store::exists(&args.store) else {
        return (Vec::new(), BTreeMap::new());
    };
    let Ok(conn) = store::open_read_only(&args.store) else {
        return (Vec::new(), BTreeMap::new());
    };
    let held = agent_folders::held(&conn).unwrap_or_default();
    let agents = match covered::this_machine(&conn) {
        Ok(m) => {
            let machine = m.unwrap_or_else(|| format!("machine:{}", args.machine));
            let prefix = format!("checkout:{machine}/");
            store::live_subjects(&conn, agent_folders::READER)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|id| id.strip_prefix(&prefix).map(str::to_string))
                .collect()
        }
        Err(_) => Vec::new(),
    };
    (agents, held)
}

/// Reads each source in `agent_folders::SOURCES` once before the store is taken, using the
/// cursors read from the store, and returns the working folders named and the cursors produced.
fn gather_sessions(
    args: &Args,
    homes: &[&Path],
    held: &BTreeMap<PathBuf, agent_folders::Held>,
) -> (BTreeSet<String>, BTreeMap<PathBuf, agent_folders::Held>) {
    let mut folders = BTreeSet::new();
    let mut cursors = BTreeMap::new();
    for source in &agent_folders::SOURCES {
        #[cfg(debug_assertions)]
        if let Some(gate) = &args.test_gate {
            gate.note_gather(agent_folders::READER);
        }
        let dir = session_dir(args, source);
        if let agent_folders::Found::Read(mut s) = agent_folders::sessions(
            source,
            &dir,
            homes,
            held,
            SystemTime::now(),
            agent_folders::LOOK_LIMIT,
        ) {
            folders.append(&mut s.folders);
            cursors.append(&mut s.held);
        }
    }
    (folders, cursors)
}

/// Where a source's sessions lie for this run: `--sessions-root` stands in for Claude Code's
/// default folder, and every other source lies under the home folder.
pub(super) fn session_dir(args: &Args, source: &agent_folders::Source) -> PathBuf {
    match &args.sessions_root {
        Some(dir) if source.dir == agent_folders::SESSIONS => dir.clone(),
        _ => args.home.join(source.dir),
    }
}

pub(super) enum HeldAgentCheckout {
    Present(PathBuf),
    Absent,
    /// A link now stands at its own place and no `.git` is found through it: the checkout in
    /// another form, kept as the walk keeps it (`checkouts::Again::Kept`).
    Moved,
    Guarded(PathBuf),
    Unknown(std::io::Error),
}

/// Checks a held checkout of `agent_folders::READER` on disk without entering a guarded folder,
/// matching `read_agent_folders` (its fallback on `guarded::Real::Failed` included).
pub(super) fn held_agent_checkout(rel: &str, home: &Path, homes: &[&Path]) -> HeldAgentCheckout {
    let path = crate::checkouts::path_of(home, rel);
    let there = match guarded::real(&path, homes) {
        guarded::Real::Guarded(g) => return HeldAgentCheckout::Guarded(g),
        guarded::Real::At(real) => agent_folders::still_there(&real),
        guarded::Real::Failed(_) => agent_folders::still_there(&path),
    };
    match there {
        Ok(true) => HeldAgentCheckout::Present(path),
        // No part of the path leads into a guarded folder, so its own place may be looked at.
        // The look above went through this very path, so an error here is the entry gone since.
        Ok(false) => match std::fs::symlink_metadata(&path) {
            Ok(m) if m.is_symlink() => HeldAgentCheckout::Moved,
            _ => HeldAgentCheckout::Absent,
        },
        Err(e) => HeldAgentCheckout::Unknown(e),
    }
}

/// Finds the checkouts to walk for lockfiles before the store is taken: what `checkouts::walk`
/// finds from the check's start folder, the checkouts named by the gathered agent sessions, and
/// the live `agent_folders` checkouts the store holds that pass the same check `read_agent_folders`
/// applies.
fn lockfile_walk_candidates(
    args: &Args,
    start: &checkouts::Start,
    stored_agents: &[String],
    session_folders: &BTreeSet<String>,
) -> BTreeMap<String, PathBuf> {
    let homes = [args.home.as_path(), start.real_home.as_path()];
    let mut candidates = BTreeMap::new();
    if start.root.is_dir() {
        for c in checkouts::walk(&start.root, &start.home).checkouts {
            candidates.insert(c.rel, c.path);
        }
    }
    for folder in session_folders {
        if let agent_folders::OnDisk::Checkout(path)
        | agent_folders::OnDisk::Unknown(_, Some(path)) =
            agent_folders::checkout_of(folder, &start.real_home, &homes)
        {
            candidates
                .entry(checkouts::rel(&start.real_home, &path))
                .or_insert(path);
        }
    }
    for rel in stored_agents {
        if candidates.contains_key(rel) {
            continue;
        }
        if let HeldAgentCheckout::Present(path) = held_agent_checkout(rel, &args.home, &homes) {
            candidates.insert(rel.clone(), path);
        }
    }
    candidates
}

fn gather_lockfiles(
    args: &Args,
    start: &checkouts::Start,
    stored_agents: &[String],
    session_folders: &BTreeSet<String>,
    entry_limit: usize,
) -> Result<GatheredValue<BTreeMap<String, lockfiles::Walk>>, Box<dyn Error>> {
    let observed_at = now_secs();
    let candidates = lockfile_walk_candidates(args, start, stored_agents, session_folders);
    #[cfg(debug_assertions)]
    if let Some(gate) = &args.test_gate {
        gate.wait("before-lockfiles-walk")?;
    }
    let mut walks = BTreeMap::new();
    let mut entries = 0usize;
    for (rel, path) in candidates {
        crate::progress::mark(crate::progress::Place::Entry);
        #[cfg(debug_assertions)]
        if let Some(gate) = &args.test_gate {
            gate.note_gather(lockfiles::READER);
        }
        let walk = lockfiles::walk(&path);
        entries = entries.saturating_add(walk.entries());
        walks.insert(rel, walk);
        if entries > entry_limit {
            break;
        }
    }
    Ok(GatheredValue {
        value: walks,
        observed_at,
    })
}

#[cfg(test)]
mod tests {
    use super::super::projects::read_lockfiles;
    use super::super::{Run, Settle, run};
    use super::*;
    #[cfg(debug_assertions)]
    use crate::gate;
    use crate::{answer, common};

    #[test]
    fn lockfile_walk_candidates_guards_held_agent_checkouts_and_includes_outside_ones() {
        let dir = common::Scratch::new("gather-lockfiles-guards");
        let home = dir.join("home");
        let outside = dir.join("outside-repo");
        let hidden = home.join(".hidden/repo");
        let guarded_proj = home.join("Documents/secret");
        std::fs::create_dir_all(home.join("dev/normal/.git")).unwrap();
        std::fs::create_dir_all(outside.join(".git")).unwrap();
        std::fs::create_dir_all(hidden.join(".git")).unwrap();
        // Leave Documents readable so `still_there` would accept it if the guarded check were removed.
        std::fs::create_dir_all(guarded_proj.join(".git")).unwrap();

        let outside_real = std::fs::canonicalize(&outside).unwrap();
        let outside_rel = outside_real.to_string_lossy().into_owned();
        let args = Args {
            store: dir.join("store.db"),
            machine: "mac".into(),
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
            system_root: dir.join("sys"),
            indicators: None,
            form: answer::Form::Text,
            #[cfg(debug_assertions)]
            test_gate: None,
        };

        let start = checkouts::start(args.checkouts_root.as_deref(), &args.home);
        let candidates = lockfile_walk_candidates(
            &args,
            &start,
            &[
                "Documents/secret".to_string(),
                outside_rel.clone(),
                ".hidden/repo".to_string(),
                "dev/gone".to_string(),
            ],
            &BTreeSet::new(),
        );

        assert!(candidates.contains_key("dev/normal"));
        assert!(candidates.contains_key(&outside_rel));
        assert!(candidates.contains_key(".hidden/repo"));
        assert!(!candidates.contains_key("Documents/secret"));
        assert!(!candidates.contains_key("dev/gone"));
    }

    #[test]
    fn gather_lockfiles_stops_past_entry_limit_and_remaining_checkouts_walk_under_lock() {
        use std::os::unix::fs::PermissionsExt;
        struct Restore(Vec<PathBuf>);
        impl Drop for Restore {
            fn drop(&mut self) {
                for p in &self.0 {
                    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755));
                }
            }
        }
        let make_tree = |home: &Path, restore: &mut Restore| {
            let lock = |pkg: &str, ver: &str| {
                format!(
                    r#"{{"lockfileVersion": 3, "packages": {{"": {{"name": "p"}}, "node_modules/{pkg}": {{"version": "{ver}", "resolved": "https://registry.npmjs.org/{pkg}/-/{pkg}-{ver}.tgz"}}}}}}"#
                )
            };
            // dev/a: 1 lockfile + 1 listed + 1 aside (.git) + 1 unread (locked) = 4 entries.
            // dev/b: same = 4 entries (cumulative = 8, equal to limit: must keep walking).
            // dev/c: 0 lockfile + 1 listed + 1 aside (.git) + 0 unread = 2 entries (cumulative = 10 > 8: stops).
            // dev/d: 1 lockfile + 1 listed + 1 aside (.git) = 3 entries (past limit: walked under lock).
            for (rel, dep, unread) in [
                ("dev/a", Some(("left-pad", "1.3.0")), true),
                ("dev/b", Some(("is-odd", "3.0.1")), true),
                ("dev/c", None, false),
                ("dev/d", Some(("ms", "2.1.3")), false),
            ] {
                let repo = home.join(rel);
                std::fs::create_dir_all(repo.join(".git")).unwrap();
                if let Some((pkg, ver)) = dep {
                    std::fs::write(repo.join("package-lock.json"), lock(pkg, ver)).unwrap();
                }
                if unread {
                    let locked = repo.join("locked");
                    std::fs::create_dir_all(&locked).unwrap();
                    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))
                        .unwrap();
                    restore.0.push(locked);
                }
            }
        };

        let dir = common::Scratch::new("gather-lockfiles-entry-limit");
        let mut restore = Restore(Vec::new());
        let home1 = dir.join("home1");
        make_tree(&home1, &mut restore);

        let store1 = dir.join("s1/store.db");
        let s1_home = store::home(&store1);
        std::fs::create_dir_all(&s1_home).unwrap();
        let mut conn1 = store::open_or_make(&store1).unwrap();
        let start1 = checkouts::start(None, &home1);
        let found1 = checkouts::walk(&start1.root, &start1.home).checkouts;
        {
            let tx = conn1.transaction().unwrap();
            store::put_entity(&tx, "machine:mac").unwrap();
            for c in &found1 {
                store::put_entity(&tx, &format!("checkout:machine:mac/{}", c.rel)).unwrap();
            }
            tx.commit().unwrap();
        }
        #[cfg(debug_assertions)]
        let gate_dir = {
            let g = dir.join("gate");
            std::fs::create_dir_all(&g).unwrap();
            g
        };
        let args1 = Args {
            store: store1.clone(),
            machine: "mac".into(),
            brew: None,
            brew_input: None,
            servers_input: None,
            home: home1.clone(),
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
            system_root: dir.join("sys1"),
            indicators: None,
            form: answer::Form::Text,
            #[cfg(debug_assertions)]
            test_gate: Some(gate::Gate::parse(&format!("never={}", gate_dir.display())).unwrap()),
        };
        let gathered = gather_lockfiles(&args1, &start1, &[], &BTreeSet::new(), 8).unwrap();
        assert_eq!(
            gathered.value.keys().cloned().collect::<Vec<_>>(),
            vec!["dev/a", "dev/b", "dev/c"],
            "gather must stop once total entries pass the limit"
        );
        {
            let tx = conn1.transaction().unwrap();
            let mut r = Run {
                tx: &tx,
                home: &s1_home,
                run_id: "r1",
                at: 1_800_000_000,
                machine: "machine:mac",
                settle: Settle::default(),
            };
            let used = read_lockfiles(&mut r, &args1, &found1, gathered).unwrap();
            assert_eq!(
                used.keys().cloned().collect::<Vec<_>>(),
                vec!["dev/a", "dev/b", "dev/c"],
                "a walk made under the lock is not kept"
            );
            tx.commit().unwrap();
        }
        #[cfg(debug_assertions)]
        {
            args1.test_gate.as_ref().unwrap().write_counts();
            assert_eq!(
                std::fs::read_to_string(gate_dir.join("counts")).unwrap(),
                "lockfiles gather=3\nlockfiles under_lock=1\n"
            );
        }

        // Compare against a full ungated run on the same four checkouts.
        let home2 = dir.join("home2");
        make_tree(&home2, &mut restore);
        let store2 = dir.join("s2/store.db");
        let s2_home = store::home(&store2);
        let absent = dir.join("absent");
        let brew = dir.join("brew.json");
        std::fs::write(&brew, r#"{"formulae":[],"casks":[]}"#).unwrap();
        run(&Args {
            store: store2.clone(),
            machine: "mac".into(),
            brew: None,
            brew_input: Some(brew),
            servers_input: Some(absent.clone()),
            home: home2,
            checkouts_root: None,
            sessions_root: Some(absent.clone()),
            tailscale: Some(absent.clone()),
            dscl: Some(PathBuf::from(crate::common::DSCL)),
            crontab: Some(PathBuf::from(crate::common::CRONTAB)),
            security: Some(PathBuf::from(crate::common::SECURITY)),
            threats_input: Some(absent.clone()),
            osv_crates_input: Some(absent.clone()),
            osv_npm_input: Some(absent.clone()),
            osv_pypi_input: Some(absent.clone()),
            osv_go_input: Some(absent),
            curl: None,
            system_root: dir.join("sys2"),
            indicators: None,
            form: answer::Form::Text,
            #[cfg(debug_assertions)]
            test_gate: None,
        })
        .unwrap();

        let query = |store_path: &Path, sql: &str| -> Vec<String> {
            let conn = store::open_read_only(store_path).unwrap();
            let mut stmt = conn.prepare(sql).unwrap();
            let cols = stmt.column_count();
            stmt.query_map([], |row| {
                let mut parts = Vec::with_capacity(cols);
                for i in 0..cols {
                    parts.push(match row.get_ref(i)? {
                        rusqlite::types::ValueRef::Null => String::new(),
                        rusqlite::types::ValueRef::Integer(n) => n.to_string(),
                        rusqlite::types::ValueRef::Real(x) => x.to_string(),
                        rusqlite::types::ValueRef::Text(t) => {
                            String::from_utf8_lossy(t).into_owned()
                        }
                        rusqlite::types::ValueRef::Blob(_) => "<blob>".to_string(),
                    });
                }
                Ok(parts.join("|"))
            })
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
        };
        let facts_sql = "SELECT layer, subject, predicate, object, reader, scope, kind, basis
             FROM assertion WHERE reader = 'lockfiles'
             ORDER BY scope, subject, predicate, object";
        let cov_sql = "SELECT reader, scope, kind, completeness, COALESCE(reason, '')
             FROM coverage WHERE reader = 'lockfiles'
             ORDER BY scope, kind";
        let files_sql = "SELECT path, sha256 FROM coverage_file ORDER BY path";
        assert_eq!(query(&store1, facts_sql), query(&store2, facts_sql));
        assert_eq!(query(&store1, cov_sql), query(&store2, cov_sql));
        assert_eq!(query(&store1, files_sql), query(&store2, files_sql));

        let run2_id = query(
            &store2,
            "SELECT run_id FROM journal WHERE entry = 'run_finished' ORDER BY seq DESC LIMIT 1",
        )
        .pop()
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(s1_home.join("raw/r1/lockfiles.txt")).unwrap(),
            std::fs::read_to_string(s2_home.join("raw").join(run2_id).join("lockfiles.txt"))
                .unwrap()
        );
    }
}
