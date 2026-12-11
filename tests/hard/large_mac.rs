//! Case `large_mac` of the hard-conditions stand.
//!
//! Question: does a full check finish in minutes on a Mac with many checkouts that hold deep
//! built trees, on a quiet disk and on a busy one?

use crate::env::{
    BUILT_TREE_NAMES, DiskLoad, FeedInputs, LargeMacSpec, StandMac, TRACKED_LOCKFILES,
    build_deep_tree, build_large_mac, developer_git, is_finished_check_outcome,
};
use crate::measure::{Figures, Sampler, Usage, is_small, mode_name, store_sizes, wait_measured};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Full-mode dimensions chosen from calibration on this machine (1,766,400 folders -> 206 s
/// quiet first check, 225 s quiet second check) so today's `main` takes >= 5 minutes (~5.5 min)
/// on a quiet disk while staying under 45 minutes including teardown.
pub const FULL_SPEC: LargeMacSpec = LargeMacSpec {
    repos: 56,
    worktrees_per_repo: 4,
    built_folders_per_tree: 2_000,
    ignored_dep_folders: 24,
};

/// Small-mode dimensions (`IMMUNITY_STAND=small`), finishing in seconds.
pub const SMALL_SPEC: LargeMacSpec = LargeMacSpec {
    repos: 2,
    worktrees_per_repo: 1,
    built_folders_per_tree: 10,
    ignored_dep_folders: 8,
};

/// Maximum duration for any single check phase in full mode (10 minutes).
const FULL_CHECK_LIMIT: Duration = Duration::from_secs(600);
/// Hard cap for setup plus all four check phases in full mode (30 minutes), leaving 15 minutes
/// of headroom for parallel scratch teardown so the whole case cannot run past 45 minutes in all.
const FULL_CASE_BUDGET: Duration = Duration::from_secs(30 * 60);

const QUIET_FIRST_WALL_LIMIT_MS: u64 = 180_000;
const QUIET_FIRST_LOCKFILES_LIMIT_MS: u64 = 60_000;
const QUIET_SECOND_WALL_LIMIT_MS: u64 = 60_000;

#[derive(Clone, Debug, PartialEq, Eq)]
struct ProjectSnapshot {
    checkout_rel: String,
    presence: String,
    has_lockfile: Vec<String>,
    packages: Vec<(String, String, String)>,
    lockfiles_coverage: Option<LockfilesCoverage>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LockfilesCoverage {
    completeness: String,
    cause: Option<String>,
    reason_text: Option<String>,
    lacks: Vec<(String, Option<String>)>,
}

struct PhaseResult {
    name: &'static str,
    busy: bool,
    first: bool,
    usage: Usage,
    store_bytes: u64,
    wal_bytes: u64,
    finished: bool,
    stopped: bool,
    outcome_ok: bool,
    stage_ms: BTreeMap<String, u64>,
    stage_transitions: Vec<(String, u64)>,
    snapshots: Option<Vec<ProjectSnapshot>>,
    tracked_lockfiles_ok: bool,
    tracked_missing: Vec<String>,
    below_depth4_has_lockfile: Vec<String>,
    below_depth4_with_packages: Vec<String>,
}

#[test]
#[ignore]
pub fn large_mac() {
    let Some(git) = developer_git() else {
        eprintln!(
            "large_mac: not run: no developer folder with git answered /usr/bin/xcode-select --print-path"
        );
        return;
    };

    let small = is_small();
    let spec = if small { SMALL_SPEC } else { FULL_SPEC };
    let check_limit = if small {
        Duration::from_secs(60)
    } else {
        FULL_CHECK_LIMIT
    };
    let case_t0 = Instant::now();
    let case_deadline = case_t0
        + if small {
            Duration::from_secs(300)
        } else {
            FULL_CASE_BUDGET
        };

    let mac = StandMac::new("stand-large-mac");
    let layout = build_large_mac(&mac, &git, spec);
    let checkouts_count = layout.checkouts.len();
    let folders_made = layout.folders_made;

    // Build the disk-load scratch tree ahead of the busy phases so its creation does not affect
    // any phase's measured wall time.
    let load_root = mac.scratch.join("disk-load");
    let load_io = load_root.join("io");
    let load_tree = load_root.join("tree");
    let load_tree_folders = if small { 32 } else { 1_000 };
    build_deep_tree(&load_tree, load_tree_folders, true);

    let store_quiet_dir = mac.scratch.join("store-quiet");
    let store_busy_dir = mac.scratch.join("store-busy");
    fs::create_dir_all(&store_quiet_dir).unwrap();
    fs::create_dir_all(&store_busy_dir).unwrap();
    let store_quiet = store_quiet_dir.join("store.db");
    let store_busy = store_busy_dir.join("store.db");

    let phase_defs: [(&'static str, &Path, bool, bool); 4] = [
        ("quiet_first", &store_quiet, false, true),
        ("quiet_second", &store_quiet, false, false),
        ("busy_first", &store_busy, true, true),
        ("busy_second", &store_busy, true, false),
    ];

    let mut figs = Figures::create("large_mac");
    let mut results: Vec<PhaseResult> = Vec::with_capacity(4);
    let mut total_usage = Usage::default();
    let mut last_store_sizes = (0u64, 0u64);

    for (name, store, busy, first) in phase_defs {
        let remaining = case_deadline.saturating_duration_since(Instant::now());
        let phase_limit = check_limit.min(remaining);
        let res = if phase_limit < Duration::from_secs(5) {
            PhaseResult {
                name,
                busy,
                first,
                usage: Usage::default(),
                store_bytes: store_sizes(store).0,
                wal_bytes: store_sizes(store).1,
                finished: false,
                stopped: true,
                outcome_ok: false,
                stage_ms: BTreeMap::new(),
                stage_transitions: Vec::new(),
                snapshots: None,
                tracked_lockfiles_ok: false,
                tracked_missing: vec!["skipped: overall case time budget reached".to_string()],
                below_depth4_has_lockfile: Vec::new(),
                below_depth4_with_packages: Vec::new(),
            }
        } else {
            let load = busy.then(|| {
                let (writers, listers) = if small { (1, 1) } else { (2, 2) };
                DiskLoad::start(&load_io, &load_tree, writers, listers)
            });
            let res = run_phase(
                &mac,
                store,
                &layout.sessions_root,
                &layout.checkouts,
                name,
                busy,
                first,
                phase_limit,
            );
            if let Some(l) = load {
                l.stop();
            }
            res
        };

        total_usage.accumulate(res.usage);
        last_store_sizes = (res.store_bytes, res.wal_bytes);
        let lockfiles_ms = res.stage_ms.get("lockfiles").copied().unwrap_or(0);
        let status_word = if res.stopped {
            "STOPPED"
        } else if res.finished && res.outcome_ok {
            "finished"
        } else {
            "FAILED"
        };

        figs.write(&json!({
            "case": "large_mac",
            "kind": "phase",
            "item": res.name,
            "mode": mode_name(),
            "busy_disk": res.busy,
            "first_check": res.first,
            "repos": spec.repos,
            "worktrees_per_repo": spec.worktrees_per_repo,
            "built_folders_per_tree": spec.built_folders_per_tree,
            "built_tree_names": BUILT_TREE_NAMES,
            "checkouts": checkouts_count,
            "folders_made": folders_made,
            "wall_ms": res.usage.wall_ms,
            "user_ms": res.usage.user_ms,
            "sys_ms": res.usage.sys_ms,
            "curr_footprint_bytes": res.usage.curr_footprint_bytes,
            "peak_footprint_bytes": res.usage.peak_footprint_bytes,
            "disk_read_bytes": res.usage.disk_read_bytes,
            "disk_write_bytes": res.usage.disk_write_bytes,
            "store_bytes": res.store_bytes,
            "wal_bytes": res.wal_bytes,
            "finished": res.finished,
            "stopped": res.stopped,
            "outcome_ok": res.outcome_ok,
            "stage_ms": res.stage_ms,
            "lockfiles_stage_ms": lockfiles_ms,
            "stage_transitions_ms": res.stage_transitions,
            "tracked_lockfiles_ok": res.tracked_lockfiles_ok,
            "below_depth4_in_has_lockfile": res.below_depth4_has_lockfile,
            "below_depth4_with_packages": res.below_depth4_with_packages,
            "note": format!(
                "{status_word} lockfiles={:.1}s checkouts={checkouts_count} folders={folders_made} tracked={}",
                lockfiles_ms as f64 / 1000.0,
                if res.tracked_lockfiles_ok { "ok" } else { "DIFF" }
            ),
        }));

        results.push(res);
    }

    let all_finished = results.iter().all(|r| r.finished && r.outcome_ok);
    let all_tracked_ok = results.iter().all(|r| r.tracked_lockfiles_ok);
    let first_snaps = results.first().and_then(|r| r.snapshots.as_ref());
    let phases_findings_equal = all_finished
        && first_snaps.is_some()
        && results.iter().all(|r| r.snapshots.as_ref() == first_snaps);

    let timing_ok = if small {
        true
    } else {
        check_timing_limits(&results).is_ok()
    };
    let passed = all_finished && all_tracked_ok && phases_findings_equal && timing_ok;

    let below_has = results
        .iter()
        .find_map(|r| {
            (!r.below_depth4_has_lockfile.is_empty()).then(|| r.below_depth4_has_lockfile.clone())
        })
        .unwrap_or_default();
    let below_pkgs = results
        .iter()
        .find_map(|r| {
            (!r.below_depth4_with_packages.is_empty()).then(|| r.below_depth4_with_packages.clone())
        })
        .unwrap_or_default();

    figs.write(&json!({
        "case": "large_mac",
        "kind": "summary",
        "item": format!("{checkouts_count} checkouts"),
        "mode": mode_name(),
        "repos": spec.repos,
        "worktrees_per_repo": spec.worktrees_per_repo,
        "built_folders_per_tree": spec.built_folders_per_tree,
        "checkouts": checkouts_count,
        "folders_made": folders_made,
        "wall_ms": case_t0.elapsed().as_millis() as u64,
        "user_ms": total_usage.user_ms,
        "sys_ms": total_usage.sys_ms,
        "curr_footprint_bytes": total_usage.curr_footprint_bytes,
        "peak_footprint_bytes": total_usage.peak_footprint_bytes,
        "disk_read_bytes": total_usage.disk_read_bytes,
        "disk_write_bytes": total_usage.disk_write_bytes,
        "store_bytes": last_store_sizes.0,
        "wal_bytes": last_store_sizes.1,
        "all_finished": all_finished,
        "all_tracked_ok": all_tracked_ok,
        "phases_findings_equal": phases_findings_equal,
        "timing_ok": timing_ok,
        "below_depth4_in_has_lockfile": below_has,
        "below_depth4_with_packages": below_pkgs,
        "passed": passed,
        "note": format!(
            "{} checkouts={checkouts_count} folders={folders_made} finished={} findings={} timing={}",
            if passed { "PASS" } else { "FAIL" },
            if all_finished { "all" } else { "NO" },
            if phases_findings_equal && all_tracked_ok { "match" } else { "DIFF" },
            if timing_ok { "ok" } else { "SLOW" },
        ),
    }));

    for r in &results {
        assert!(
            r.finished && !r.stopped && r.outcome_ok,
            "large_mac phase {} did not finish with a finished-check outcome (finished={} stopped={} outcome_ok={} wall_ms={} lockfiles_ms={})",
            r.name,
            r.finished,
            r.stopped,
            r.outcome_ok,
            r.usage.wall_ms,
            r.stage_ms.get("lockfiles").copied().unwrap_or(0),
        );
    }
    for r in &results {
        assert!(
            r.tracked_lockfiles_ok,
            "large_mac phase {}: tracked lockfiles not accounted for in immunity project answers: {:?}",
            r.name, r.tracked_missing
        );
    }
    assert!(
        phases_findings_equal,
        "large_mac: immunity project answers differed between the four phases"
    );
    if !small && let Err(msg) = check_timing_limits(&results) {
        panic!("large_mac full-mode timing assertion failed: {msg}");
    }
}

fn check_timing_limits(results: &[PhaseResult]) -> Result<(), String> {
    let mut violations = Vec::new();
    for r in results {
        let factor = if r.busy { 3 } else { 1 };
        let wall_limit = if r.first {
            QUIET_FIRST_WALL_LIMIT_MS * factor
        } else {
            QUIET_SECOND_WALL_LIMIT_MS * factor
        };
        if r.usage.wall_ms > wall_limit {
            violations.push(format!(
                "{}: wall_ms={} > limit {}ms",
                r.name, r.usage.wall_ms, wall_limit
            ));
        }
        if r.first {
            let lock_limit = QUIET_FIRST_LOCKFILES_LIMIT_MS * factor;
            let lock_ms = r.stage_ms.get("lockfiles").copied().unwrap_or(0);
            if lock_ms > lock_limit {
                violations.push(format!(
                    "{}: lockfiles_stage_ms={} > limit {}ms",
                    r.name, lock_ms, lock_limit
                ));
            }
        }
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations.join("; "))
    }
}

#[allow(clippy::too_many_arguments)]
fn run_phase(
    mac: &StandMac,
    store: &Path,
    sessions_root: &Path,
    checkouts: &[PathBuf],
    name: &'static str,
    busy: bool,
    first: bool,
    limit: Duration,
) -> PhaseResult {
    let stdout_path = mac.scratch.join(format!("large-mac-{name}.stdout.json"));
    let stderr_path = mac.scratch.join(format!("large-mac-{name}.stderr.txt"));
    let stdout_file = File::create(&stdout_path).unwrap();
    let stderr_file = File::create(&stderr_path).unwrap();

    let (stage_stop, stage_handle) = spawn_stage_poller(mac, store);

    let mut cmd = mac.run_cmd_with_sessions(
        store,
        &mac.sys(),
        sessions_root,
        &FeedInputs::default(),
        false,
    );
    cmd.arg("--json")
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));

    let mut child = cmd.spawn().expect("failed to spawn immunity run");
    let pgid = child.id() as libc::pid_t;
    let sampler = Sampler::start(child.id());

    let wait_res = wait_measured(&mut child, limit, &sampler);
    let stopped = wait_res.is_none();
    if stopped {
        // SAFETY: pgid is the process group created for this child above.
        unsafe { libc::killpg(pgid, libc::SIGKILL) };
    }
    let usage = sampler.finish();

    stage_stop.store(true, Ordering::Relaxed);
    let (stage_ms, stage_transitions) = stage_handle.join().unwrap();
    let (store_bytes, wal_bytes) = store_sizes(store);

    let finished = wait_res.is_some_and(|st| st.success());
    let outcome_ok = finished
        && fs::read(&stdout_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .is_some_and(|v| is_finished_check_outcome(&v));

    let (snapshots, tracked_lockfiles_ok, tracked_missing, below_has, below_pkgs) = if outcome_ok {
        let snaps = inspect_all_projects(mac, store, checkouts);
        let (ok, missing, b_has, b_pkgs) = evaluate_snapshots(&snaps);
        (Some(snaps), ok, missing, b_has, b_pkgs)
    } else {
        (None, false, Vec::new(), Vec::new(), Vec::new())
    };

    PhaseResult {
        name,
        busy,
        first,
        usage,
        store_bytes,
        wal_bytes,
        finished,
        stopped,
        outcome_ok,
        stage_ms,
        stage_transitions,
        snapshots,
        tracked_lockfiles_ok,
        tracked_missing,
        below_depth4_has_lockfile: below_has,
        below_depth4_with_packages: below_pkgs,
    }
}

type StagePollOut = (BTreeMap<String, u64>, Vec<(String, u64)>);

fn spawn_stage_poller(
    mac: &StandMac,
    store: &Path,
) -> (Arc<AtomicBool>, std::thread::JoinHandle<StagePollOut>) {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let home = mac.home();
    let store = store.to_path_buf();
    let t0 = Instant::now();
    let handle = std::thread::spawn(move || {
        let mut stage_ms: BTreeMap<String, u64> = BTreeMap::new();
        let mut transitions: Vec<(String, u64)> = Vec::new();
        let mut current: Option<(String, Instant)> = None;
        while !stop_bg.load(Ordering::Relaxed) {
            let poll_t0 = Instant::now();
            let out = std::process::Command::new(env!("CARGO_BIN_EXE_immunity"))
                .env("HOME", &home)
                .current_dir(&home)
                .args(["status", "--json", "--store"])
                .arg(&store)
                .output();
            let now = Instant::now();
            if let Ok(out) = out
                && out.status.success()
                && let Ok(v) = serde_json::from_slice::<Value>(&out.stdout)
            {
                let running = v["running"].as_bool() == Some(true);
                let stage = running
                    .then(|| v["check_stage"].as_str().map(str::to_string))
                    .flatten();
                match (&mut current, stage) {
                    (Some((prev, prev_at)), Some(st)) => {
                        let dt = now.saturating_duration_since(*prev_at).as_millis() as u64;
                        *stage_ms.entry(prev.clone()).or_insert(0) += dt;
                        if *prev != st {
                            transitions
                                .push((st.clone(), now.duration_since(t0).as_millis() as u64));
                            *prev = st;
                        }
                        *prev_at = now;
                    }
                    (None, Some(st)) => {
                        transitions.push((st.clone(), now.duration_since(t0).as_millis() as u64));
                        current = Some((st, now));
                    }
                    (Some((prev, prev_at)), None) => {
                        let dt = now.saturating_duration_since(*prev_at).as_millis() as u64;
                        *stage_ms.entry(prev.clone()).or_insert(0) += dt;
                        current = None;
                    }
                    (None, None) => {}
                }
            }
            let next = poll_t0 + Duration::from_millis(250);
            while !stop_bg.load(Ordering::Relaxed) && Instant::now() < next {
                std::thread::sleep(Duration::from_millis(25));
            }
        }
        if let Some((prev, prev_at)) = current {
            let dt = Instant::now()
                .saturating_duration_since(prev_at)
                .as_millis() as u64;
            *stage_ms.entry(prev).or_insert(0) += dt;
        }
        (stage_ms, transitions)
    });
    (stop, handle)
}

fn inspect_all_projects(
    mac: &StandMac,
    store: &Path,
    checkouts: &[PathBuf],
) -> Vec<ProjectSnapshot> {
    let home = mac.home();
    let idx = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .min(6)
        .min(checkouts.len().max(1));

    let per_worker: Vec<Vec<ProjectSnapshot>> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let idx = &idx;
            let home = &home;
            handles.push(s.spawn(move || {
                let mut local = Vec::new();
                loop {
                    let i = idx.fetch_add(1, Ordering::Relaxed);
                    if i >= checkouts.len() {
                        break;
                    }
                    let path = &checkouts[i];
                    let path_str = path.to_string_lossy();
                    let v = mac.contract_json(store, &["project", &path_str]);
                    let rel = path
                        .strip_prefix(home)
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_else(|_| path_str.into_owned());
                    local.push(parse_project_snapshot(rel, &v));
                }
                local
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let mut all: Vec<ProjectSnapshot> = per_worker.into_iter().flatten().collect();
    all.sort_by(|a, b| a.checkout_rel.cmp(&b.checkout_rel));
    all
}

fn parse_project_snapshot(checkout_rel: String, v: &Value) -> ProjectSnapshot {
    let presence = v["presence"].as_str().unwrap_or("").to_string();
    let mut has_lockfile: Vec<String> = Vec::new();
    let mut packages: Vec<(String, String, String)> = Vec::new();

    if let Some(facts) = v["facts"].as_array() {
        for fact in facts {
            let pred = fact["predicate"].as_str().unwrap_or("");
            let subj = fact["subject_text"].as_str().unwrap_or("");
            let obj = fact["object_text"].as_str().unwrap_or("");
            if pred == "has_lockfile" {
                has_lockfile.push(obj.to_string());
            } else if pred == "has_version"
                && let Some(assertions) = fact["assertions"].as_array()
            {
                for a in assertions {
                    if a["reader"].as_str() == Some("lockfiles") {
                        let src = a["source_ref_text"].as_str().unwrap_or("").to_string();
                        packages.push((subj.to_string(), obj.to_string(), src));
                    }
                }
            }
        }
    }
    has_lockfile.sort();
    has_lockfile.dedup();
    packages.sort();
    packages.dedup();

    let lockfiles_coverage = v["coverage"].as_array().and_then(|arr| {
        arr.iter()
            .find(|c| c["reader"].as_str() == Some("lockfiles"))
            .map(|c| {
                let mut lacks: Vec<(String, Option<String>)> = c["lacks"]
                    .as_array()
                    .map(|ls| {
                        ls.iter()
                            .map(|l| {
                                (
                                    l["what"].as_str().unwrap_or("").to_string(),
                                    l["name_text"].as_str().map(str::to_string),
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                lacks.sort();
                LockfilesCoverage {
                    completeness: c["completeness"].as_str().unwrap_or("").to_string(),
                    cause: c["cause"].as_str().map(str::to_string),
                    reason_text: c["reason_text"].as_str().map(str::to_string),
                    lacks,
                }
            })
    });

    ProjectSnapshot {
        checkout_rel,
        presence,
        has_lockfile,
        packages,
        lockfiles_coverage,
    }
}

fn evaluate_snapshots(snaps: &[ProjectSnapshot]) -> (bool, Vec<String>, Vec<String>, Vec<String>) {
    let mut missing = Vec::new();
    let mut below_has: BTreeSet<String> = BTreeSet::new();
    let mut below_pkgs: BTreeSet<String> = BTreeSet::new();

    for snap in snaps {
        if snap.presence != "held" {
            if missing.len() < 10 {
                missing.push(format!(
                    "{}: presence={} (expected held)",
                    snap.checkout_rel, snap.presence
                ));
            }
            continue;
        }
        let prefix = format!("{}/", snap.checkout_rel);
        let pkg_sources: BTreeSet<String> = snap
            .packages
            .iter()
            .map(|(_, _, src)| {
                let rel_with_loc = src.strip_prefix(&prefix).unwrap_or(src.as_str());
                let rel = rel_with_loc
                    .split_once('#')
                    .or_else(|| rel_with_loc.split_once(':'))
                    .map_or(rel_with_loc, |(path, _)| path);
                rel.to_string()
            })
            .collect();

        let cov_names_unopened = snap.lockfiles_coverage.as_ref().is_some_and(|c| {
            c.completeness == "partial"
                && (c.lacks.iter().any(|(what, _)| {
                    matches!(
                        what.as_str(),
                        "lockfile below the folders read"
                            | "lockfile in a folder set aside"
                            | "folders not looked through for lockfiles"
                    )
                }) || c
                    .reason_text
                    .as_deref()
                    .is_some_and(|r| r.contains("not opened:")))
        });

        for &tracked in &TRACKED_LOCKFILES {
            let has_pkgs = pkg_sources.contains(tracked);
            let named_unopened =
                snap.has_lockfile.iter().any(|p| p == tracked) && cov_names_unopened;
            if !has_pkgs && !named_unopened && missing.len() < 10 {
                missing.push(format!("{}/{tracked}", snap.checkout_rel));
            }
        }

        for lf in &snap.has_lockfile {
            if lf.matches('/').count() > 4 {
                below_has.insert(lf.clone());
            }
        }
        for lf in &pkg_sources {
            if lf.matches('/').count() > 4 {
                below_pkgs.insert(lf.clone());
            }
        }
    }

    (
        missing.is_empty(),
        missing,
        below_has.into_iter().collect(),
        below_pkgs.into_iter().collect(),
    )
}
