//! Case `large_mac` of the hard-conditions stand.
//!
//! Question: does a full check finish in minutes on a Mac with many checkouts that hold deep
//! built trees, on a quiet disk and on a busy one?

use crate::env::{
    DiskLoad, LargeMacSpec, StandMac, build_deep_tree, build_large_mac, developer_git,
};
use crate::measure::{Figures, Usage, is_small, mode_name, store_sizes};
use crate::phase::{PhaseResult, PhaseSpec, phase_figure, phase_status_word, run_phase};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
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

/// A quiet check ends within five minutes, the first one and the one after it alike: the walk
/// of the folders is most of either, every folder of every project is walked, and a second
/// check walks the same folders. Five minutes is a sixth of the 30 the watcher gives a check,
/// and a check on a busy Mac, held to three times that, ends in half of them.
const QUIET_WALL_LIMIT_MS: u64 = 300_000;
const QUIET_FIRST_LOCKFILES_LIMIT_MS: u64 = 60_000;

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
                lock_held: (0, 0, Vec::new()),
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
                PhaseSpec {
                    name,
                    busy,
                    first,
                    limit: phase_limit,
                },
            );
            if let Some(l) = load {
                l.stop();
            }
            res
        };

        total_usage.accumulate(res.usage);
        last_store_sizes = (res.store_bytes, res.wal_bytes);
        // Every stage of the check with its time, so that what holds the store is read off the
        // figures and not from the lockfiles stage alone.
        let stages: Vec<String> = (res.stage_ms.iter())
            .map(|(stage, ms)| format!("{stage}={:.1}s", *ms as f64 / 1000.0))
            .collect();
        let status_word = phase_status_word(&res);
        let note = format!(
            "{status_word} {} checkouts={checkouts_count} folders={folders_made} tracked={}",
            stages.join(" "),
            if res.tracked_lockfiles_ok {
                "ok"
            } else {
                "DIFF"
            }
        );
        figs.write(&phase_figure(
            "large_mac",
            spec,
            checkouts_count,
            folders_made,
            &res,
            note,
        ));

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
        let wall_limit = QUIET_WALL_LIMIT_MS * factor;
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
