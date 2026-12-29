//! Shared check-phase runner, stage poller, and project snapshot helpers for the
//! hard-conditions stand (`large_mac`, `first_check_with_sessions` and `many_applications`).

use crate::env::{
    BUILT_TREE_NAMES, FeedInputs, LargeMacSpec, LockHeld, LockProbe, StandMac, TRACKED_LOCKFILES,
    is_finished_check_outcome,
};
use crate::measure::{Sampler, Usage, mode_name, store_sizes, wait_measured};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const STAGE_POLL_INTERVAL: Duration = Duration::from_millis(100);
const STAGE_POLL_SLEEP_SLICE: Duration = Duration::from_millis(20);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectSnapshot {
    pub checkout_rel: String,
    pub presence: String,
    pub has_lockfile: Vec<String>,
    pub packages: Vec<(String, String, String)>,
    pub lockfiles_coverage: Option<LockfilesCoverage>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockfilesCoverage {
    pub completeness: String,
    pub cause: Option<String>,
    pub reason_text: Option<String>,
    pub lacks: Vec<(String, Option<String>)>,
}

pub struct PhaseSpec {
    pub name: &'static str,
    pub busy: bool,
    pub first: bool,
    pub limit: Duration,
}

pub struct PhaseResult {
    pub name: &'static str,
    pub busy: bool,
    pub first: bool,
    pub usage: Usage,
    pub store_bytes: u64,
    pub wal_bytes: u64,
    pub finished: bool,
    pub stopped: bool,
    pub outcome_ok: bool,
    pub stage_ms: BTreeMap<String, u64>,
    pub stage_transitions: Vec<(String, u64)>,
    pub lock_held: LockHeld,
    pub snapshots: Option<Vec<ProjectSnapshot>>,
    pub tracked_lockfiles_ok: bool,
    pub tracked_missing: Vec<String>,
    pub below_depth4_has_lockfile: Vec<String>,
    pub below_depth4_with_packages: Vec<String>,
}

pub type StagePollOut = (BTreeMap<String, u64>, Vec<(String, u64)>);

/// Runs one `immunity run --json` phase with outside `proc_pid_rusage` sampling, a 100 ms stage
/// poller, a probe of the run lock, and post-check project snapshot verification.
///
/// Time the lock is held counts under the stage the poller saw last (`none` before the first and
/// after the last), so it is as coarse as the poll: every 100 ms, or as long as one `status`
/// takes when that is longer. A stage under about 200 ms may be missed, its held time counted
/// under the stage before it.
pub fn run_phase(
    mac: &StandMac,
    store: &Path,
    sessions_root: &Path,
    checkouts: &[PathBuf],
    phase: PhaseSpec,
) -> PhaseResult {
    let stdout_path = mac
        .scratch
        .join(format!("phase-{}.stdout.json", phase.name));
    let stderr_path = mac.scratch.join(format!("phase-{}.stderr.txt", phase.name));
    let stdout_file = File::create(&stdout_path).unwrap();
    let stderr_file = File::create(&stderr_path).unwrap();

    let probe = LockProbe::start(store.parent().unwrap());
    let (stage_stop, stage_handle) = spawn_stage_poller(mac, store, Arc::clone(&probe.stage));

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

    let wait_res = wait_measured(&mut child, phase.limit, &sampler);
    let stopped = wait_res.is_none();
    if stopped {
        // SAFETY: pgid is the process group created for this child above.
        unsafe { libc::killpg(pgid, libc::SIGKILL) };
    }
    let usage = sampler.finish();
    let lock_held = probe.finish();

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
        name: phase.name,
        busy: phase.busy,
        first: phase.first,
        usage,
        store_bytes,
        wal_bytes,
        finished,
        stopped,
        outcome_ok,
        stage_ms,
        stage_transitions,
        lock_held,
        snapshots,
        tracked_lockfiles_ok,
        tracked_missing,
        below_depth4_has_lockfile: below_has,
        below_depth4_with_packages: below_pkgs,
    }
}

pub fn phase_status_word(res: &PhaseResult) -> &'static str {
    if res.stopped {
        "STOPPED"
    } else if res.finished && res.outcome_ok {
        "finished"
    } else {
        "FAILED"
    }
}

/// Builds the JSON figure object written for one check phase.
pub fn phase_figure(
    case: &str,
    spec: LargeMacSpec,
    checkouts_count: usize,
    folders_made: usize,
    res: &PhaseResult,
    note: String,
) -> Value {
    let lockfiles_ms = res.stage_ms.get("lockfiles").copied().unwrap_or(0);
    json!({
        "case": case,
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
        "lock_held_ms": res.lock_held.0,
        "lock_max_span_ms": res.lock_held.1,
        "lock_held_by_stage_ms": res.lock_held.2,
        "tracked_lockfiles_ok": res.tracked_lockfiles_ok,
        "below_depth4_in_has_lockfile": res.below_depth4_has_lockfile,
        "below_depth4_with_packages": res.below_depth4_with_packages,
        "note": note,
    })
}

/// Polls `immunity status --json --store <store>` every 100 ms while a check runs and accumulates
/// time spent in each `check_stage` together with stage transition timestamps. The stage seen
/// last is kept in `seen`.
pub fn spawn_stage_poller(
    mac: &StandMac,
    store: &Path,
    seen: Arc<Mutex<String>>,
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
                .args([
                    "status",
                    "--system-root",
                    crate::common::NO_SYSTEM_ROOT,
                    "--json",
                    "--store",
                ])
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
                *seen.lock().unwrap() = stage.clone().unwrap_or_else(|| "none".to_string());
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
            let next = poll_t0 + STAGE_POLL_INTERVAL;
            while !stop_bg.load(Ordering::Relaxed) && Instant::now() < next {
                std::thread::sleep(STAGE_POLL_SLEEP_SLICE);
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
                && (c
                    .lacks
                    .iter()
                    .any(|(what, _)| what == "lockfile that is a link")
                    || c.reason_text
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
