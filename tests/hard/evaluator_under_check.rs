//! Case `evaluator_under_check` of the hard-conditions stand.
//!
//! Question: while a full check runs, does a rule match of the event level reach the store within
//! seconds?

use crate::common;
use crate::env::{
    FeedInputs, LargeMacSpec, StandMac, StandWatcher, all_matches_json, benign_exec_line,
    build_large_mac, build_osv_zip, developer_git, is_finished_check_outcome, matching_exec_line,
    now_secs, run_lock_held, write_cargo_lock, write_kev_file, write_npm_lock, write_uv_lock,
};
use crate::large_mac::SMALL_SPEC;
use crate::measure::{
    Figures, Sampler, Usage, is_small, median_and_worst, mode_name, store_sizes, wait_measured,
};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const LOG_FILE: &str = "exec-20261207T00.jsonl";
const LOG_HOUR: &str = "20261207T00";
const MATCH_DEADLINE_MS: u64 = 2_000;
const STATUS_DEADLINE_MS: u64 = 2_000;
const LOCK_SPAN_DEADLINE_MS: u64 = 2_000;
const PART1_GATE_SECS: u64 = 15;
const APPEND_EVERY_SECS: u64 = 2;
const ANSWER_REASON: &str = "stand check answer during run";

/// Middle-sized `large_mac` home for Part 2 in full mode (50 checkouts, ~504k folders -> ~60 s
/// on today's `main`, calibrated from 1.77M folders taking 206 s).
const MIDDLE_SPEC: LargeMacSpec = LargeMacSpec {
    repos: 10,
    worktrees_per_repo: 4,
    built_folders_per_tree: 2_000,
    ignored_dep_folders: 24,
};

struct SentLine {
    index: usize,
    file_hour: &'static str,
    offset: u64,
    pid: u64,
    seen_in_matches: bool,
    seen_in_findings: bool,
    lateness_ms: Option<u64>,
    gate_open_before_done: bool,
}

struct Part1Result {
    usage: Usage,
    store_bytes: u64,
    wal_bytes: u64,
    lines: Vec<SentLine>,
    status_all_ok: bool,
    status_all_running: bool,
    status_times_ms: Vec<u64>,
    answer_finding_id: Option<String>,
    answer_during_check_ok: bool,
    answer_persisted: bool,
    check_running_before_gate_open: bool,
    check_finished_ok: bool,
    post_check_exact_once: bool,
    post_check_counts: Vec<(u64, u64, usize)>,
}

struct Part2Result {
    skipped: bool,
    checkouts: usize,
    folders_made: usize,
    usage: Usage,
    store_bytes: u64,
    wal_bytes: u64,
    check_finished_ok: bool,
    lines_appended: usize,
    lines_seen: usize,
    max_lateness_ms: u64,
    median_lateness_ms: u64,
    lock_held_ms: u64,
    lock_max_span_ms: u64,
    exact_once: bool,
}

/// Ensures the gate file is always written and the gated child process is always reaped on drop,
/// even if the test panics before opening the gate.
struct GateGuard {
    go_file: PathBuf,
    child: Option<Child>,
}

impl GateGuard {
    fn open_and_take(&mut self) -> Child {
        let _ = fs::write(&self.go_file, "");
        self.child.take().expect("gated child already taken")
    }

    fn is_running(&mut self) -> bool {
        self.child
            .as_mut()
            .is_some_and(|c| matches!(c.try_wait(), Ok(None)))
    }
}

impl Drop for GateGuard {
    fn drop(&mut self) {
        let _ = fs::write(&self.go_file, "");
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

#[test]
#[ignore]
pub fn evaluator_under_check() {
    let case_t0 = Instant::now();
    let mut figs = Figures::create("evaluator_under_check");

    let p1 = run_part1();
    let (p1_st_med, p1_st_max) = median_and_worst(&p1.status_times_ms);
    let p1_seen_count = p1
        .lines
        .iter()
        .filter(|l| {
            l.seen_in_matches
                && l.seen_in_findings
                && l.lateness_ms.is_some_and(|ms| ms <= MATCH_DEADLINE_MS)
        })
        .count();
    let p1_max_lat = p1.lines.iter().filter_map(|l| l.lateness_ms).max();

    figs.write(&json!({
        "case": "evaluator_under_check",
        "kind": "part",
        "item": "part1 gated",
        "mode": mode_name(),
        "wall_ms": p1.usage.wall_ms,
        "user_ms": p1.usage.user_ms,
        "sys_ms": p1.usage.sys_ms,
        "curr_footprint_bytes": p1.usage.curr_footprint_bytes,
        "peak_footprint_bytes": p1.usage.peak_footprint_bytes,
        "disk_read_bytes": p1.usage.disk_read_bytes,
        "disk_write_bytes": p1.usage.disk_write_bytes,
        "store_bytes": p1.store_bytes,
        "wal_bytes": p1.wal_bytes,
        "gate_secs": PART1_GATE_SECS,
        "lines_appended": p1.lines.len(),
        "lines_within_2s": p1_seen_count,
        "max_lateness_ms": p1_max_lat,
        "status_count": p1.status_times_ms.len(),
        "status_all_ok": p1.status_all_ok,
        "status_all_running": p1.status_all_running,
        "status_median_ms": p1_st_med,
        "status_worst_ms": p1_st_max,
        "answer_during_check_ok": p1.answer_during_check_ok,
        "answer_persisted": p1.answer_persisted,
        "check_running_before_gate_open": p1.check_running_before_gate_open,
        "check_finished_ok": p1.check_finished_ok,
        "post_check_exact_once": p1.post_check_exact_once,
        "note": format!(
            "within_2s={p1_seen_count}/{} status(n={} max={p1_st_max}ms {}) answer={}->{} exact1={}",
            p1.lines.len(),
            p1.status_times_ms.len(),
            if p1.status_all_ok { "ok" } else { "ERR" },
            if p1.answer_during_check_ok { "ok" } else { "FAIL" },
            if p1.answer_persisted { "kept" } else { "LOST" },
            if p1.post_check_exact_once { "ok" } else { "DIFF" },
        ),
    }));

    let p2 = run_part2();
    figs.write(&json!({
        "case": "evaluator_under_check",
        "kind": "part",
        "item": "part2 large",
        "mode": mode_name(),
        "skipped": p2.skipped,
        "checkouts": p2.checkouts,
        "folders_made": p2.folders_made,
        "wall_ms": p2.usage.wall_ms,
        "user_ms": p2.usage.user_ms,
        "sys_ms": p2.usage.sys_ms,
        "curr_footprint_bytes": p2.usage.curr_footprint_bytes,
        "peak_footprint_bytes": p2.usage.peak_footprint_bytes,
        "disk_read_bytes": p2.usage.disk_read_bytes,
        "disk_write_bytes": p2.usage.disk_write_bytes,
        "store_bytes": p2.store_bytes,
        "wal_bytes": p2.wal_bytes,
        "check_finished_ok": p2.check_finished_ok,
        "lines_appended": p2.lines_appended,
        "lines_seen": p2.lines_seen,
        "median_lateness_ms": p2.median_lateness_ms,
        "max_lateness_ms": p2.max_lateness_ms,
        "lock_held_ms": p2.lock_held_ms,
        "lock_max_span_ms": p2.lock_max_span_ms,
        "exact_once": p2.exact_once,
        "note": if p2.skipped {
            "not run (no developer git)".to_string()
        } else {
            format!(
                "seen={}/{} max_lat={}ms lock_max={}ms checkouts={}",
                p2.lines_seen, p2.lines_appended, p2.max_lateness_ms, p2.lock_max_span_ms, p2.checkouts
            )
        },
    }));

    let mut total_usage = Usage::default();
    total_usage.accumulate(p1.usage);
    total_usage.accumulate(p2.usage);

    let p1_ok = p1_seen_count == p1.lines.len()
        && p1.status_all_ok
        && p1.status_all_running
        && p1_st_max <= STATUS_DEADLINE_MS
        && p1.answer_during_check_ok
        && p1.answer_persisted
        && p1.check_running_before_gate_open
        && p1.check_finished_ok
        && p1.post_check_exact_once;
    let p2_ok = !p2.skipped
        && p2.check_finished_ok
        && p2.lines_appended > 0
        && p2.lines_seen == p2.lines_appended
        && p2.max_lateness_ms <= MATCH_DEADLINE_MS
        && p2.lock_max_span_ms <= LOCK_SPAN_DEADLINE_MS
        && p2.exact_once;
    let passed = p1_ok && p2_ok;

    figs.write(&json!({
        "case": "evaluator_under_check",
        "kind": "summary",
        "item": "summary",
        "mode": mode_name(),
        "wall_ms": case_t0.elapsed().as_millis() as u64,
        "user_ms": total_usage.user_ms,
        "sys_ms": total_usage.sys_ms,
        "curr_footprint_bytes": total_usage.curr_footprint_bytes,
        "peak_footprint_bytes": total_usage.peak_footprint_bytes,
        "disk_read_bytes": total_usage.disk_read_bytes,
        "disk_write_bytes": total_usage.disk_write_bytes,
        "store_bytes": p2.store_bytes.max(p1.store_bytes),
        "wal_bytes": p2.wal_bytes.max(p1.wal_bytes),
        "part1_ok": p1_ok,
        "part2_ok": p2_ok,
        "passed": passed,
        "note": format!(
            "{} p1_within_2s={p1_seen_count}/{} p2_max_lat={}ms p2_lock_max={}ms",
            if passed { "PASS" } else { "FAIL" },
            p1.lines.len(),
            p2.max_lateness_ms,
            p2.lock_max_span_ms,
        ),
    }));

    // Assertions: Part 1 lines first so today's `main` fails immediately on the first line whose
    // match did not arrive within 2 seconds while the gate was closed.
    assert!(
        !p1.lines.is_empty(),
        "part1 appended no matching lines while gate was closed"
    );
    for line in &p1.lines {
        assert!(
            line.seen_in_matches
                && line.seen_in_findings
                && line.lateness_ms.is_some_and(|ms| ms <= MATCH_DEADLINE_MS),
            "part1 line {} (file={} offset={} pid={}): match/finding did not arrive within {}ms while gate was closed (seen_in_matches={}, seen_in_findings={}, lateness_ms={:?}, gate_open_before_done={})",
            line.index,
            line.file_hour,
            line.offset,
            line.pid,
            MATCH_DEADLINE_MS,
            line.seen_in_matches,
            line.seen_in_findings,
            line.lateness_ms,
            line.gate_open_before_done,
        );
    }
    assert!(
        !p1.status_times_ms.is_empty()
            && p1.status_all_ok
            && p1.status_all_running
            && p1_st_max <= STATUS_DEADLINE_MS,
        "part1 immunity status --json failed or exceeded {}ms while gate was closed (count={}, all_ok={}, all_running={}, worst={}ms)",
        STATUS_DEADLINE_MS,
        p1.status_times_ms.len(),
        p1.status_all_ok,
        p1.status_all_running,
        p1_st_max,
    );
    assert!(
        p1.answer_during_check_ok,
        "part1 answering finding {:?} while check was in progress failed",
        p1.answer_finding_id,
    );
    assert!(
        p1.answer_persisted,
        "part1 answer to finding {:?} did not persist after check finished",
        p1.answer_finding_id,
    );
    assert!(
        p1.check_running_before_gate_open,
        "part1 gated check exited before the gate opened",
    );
    assert!(
        p1.check_finished_ok,
        "part1 gated check did not finish with a finished-check outcome",
    );
    assert!(
        p1.post_check_exact_once,
        "part1 post-check matches did not match each appended line exactly once: {:?}",
        p1.post_check_counts,
    );

    // Part 2 assertions.
    assert!(
        !p2.skipped,
        "part2 skipped because no developer folder with git answered xcode-select --print-path"
    );
    assert!(
        p2.check_finished_ok,
        "part2 long check did not finish with a finished-check outcome"
    );
    assert!(
        p2.lines_appended > 0 && p2.lines_seen == p2.lines_appended,
        "part2 not all appended lines reached the store ({}/{})",
        p2.lines_seen,
        p2.lines_appended,
    );
    assert!(
        p2.max_lateness_ms <= MATCH_DEADLINE_MS,
        "part2 longest append-to-match lateness was {}ms (limit {}ms)",
        p2.max_lateness_ms,
        MATCH_DEADLINE_MS,
    );
    assert!(
        p2.lock_max_span_ms <= LOCK_SPAN_DEADLINE_MS,
        "part2 run lock was held for {}ms without a break (limit {}ms)",
        p2.lock_max_span_ms,
        LOCK_SPAN_DEADLINE_MS,
    );
    assert!(
        p2.exact_once,
        "part2 matches were missing or doubled after the check finished"
    );
}

fn run_part1() -> Part1Result {
    // Small form of `lock_under_check`: 1 project per ecosystem, 60 packages each, OSV + KEV feeds.
    let mac = StandMac::new("stand-eval-check-p1");
    mac.install_event_level();
    let log_path = mac.log_dir().join(LOG_FILE);
    let init_iso = common::utc_iso(now_secs());
    let mut seq: u64 = 1;
    let first_line = benign_exec_line(seq, &init_iso, 6100, 1, 1);
    fs::write(&log_path, &first_line).unwrap();
    let mut log_offset = first_line.len() as u64;

    let feeds_dir = mac.scratch.join("feeds");
    fs::create_dir_all(&feeds_dir).unwrap();
    let feeds = FeedInputs {
        threats: Some(write_kev_file(&feeds_dir.join("kev.json"), 5)),
        crates: Some(build_osv_zip(
            &feeds_dir,
            "crates.zip",
            "crates.io",
            "INV-CRATE",
            "crate-pkg",
            100,
            15,
        )),
        npm: Some(build_osv_zip(
            &feeds_dir, "npm.zip", "npm", "INV-NPM", "npm-pkg", 300, 15,
        )),
        pypi: Some(build_osv_zip(
            &feeds_dir, "pypi.zip", "PyPI", "INV-PYPI", "pypi-pkg", 100, 15,
        )),
    };

    let npm_pkgs: Vec<(String, String)> = (0..60)
        .map(|i| (format!("npm-pkg-{i:04}"), "1.2.0".to_string()))
        .collect();
    let cargo_pkgs: Vec<(String, String)> = (0..60)
        .map(|i| (format!("crate-pkg-{i:04}"), "1.2.0".to_string()))
        .collect();
    let pypi_pkgs: Vec<(String, String)> = (0..60)
        .map(|i| (format!("pypi-pkg-{i:04}"), "1.2.0".to_string()))
        .collect();
    write_npm_lock(&mac.home().join("dev/npm-0"), &npm_pkgs);
    write_cargo_lock(&mac.home().join("dev/cargo-0"), &cargo_pkgs);
    write_uv_lock(&mac.home().join("dev/pypi-0"), &pypi_pkgs);
    mac.put(".zshrc", "export STAND_EVAL=0\n");

    // Baseline check so the store exists and has open findings.
    mac.run_ok(&feeds);

    // Find an open baseline finding to answer if no event finding arrives before the gate opens.
    let baseline_findings = mac.contract_json(&mac.store(), &["findings"]);
    let baseline_open_id = baseline_findings["findings"].as_array().and_then(|arr| {
        arr.iter()
            .find(|item| item["finding"]["state"].as_str() == Some("open"))
            .and_then(|item| item["finding"]["id"].as_str())
            .map(str::to_string)
    });

    let mut watcher = StandWatcher::start(mac.watch_cmd(&mac.store(), &mac.sys(), 1, false));
    watcher.wait_ready(&mac.store_dir(), Duration::from_secs(30));
    settle_run_lock(&mac.store_dir(), Duration::from_secs(15));

    // Gate script passed to `--brew`: `brew::run` has a 60 s tool timeout (`src/brew.rs`), whereas
    // `tailnet::run` times out at 10 s (`src/tailnet.rs`), shorter than the 15 s gate window.
    let gate_dir = mac.scratch.join("gate");
    fs::create_dir_all(&gate_dir).unwrap();
    let waiting_file = gate_dir.join("waiting");
    let go_file = gate_dir.join("go");
    let gate_script = mac.scratch.join("gated-brew");
    let script_body = format!(
        "#!/bin/sh\ntouch '{}'\ni=0\nwhile [ ! -f '{}' ] && [ $i -lt 550 ]; do\n  sleep 0.1\n  i=$((i+1))\ndone\nprintf '{{\"formulae\": [], \"casks\": []}}\\n'\nexit 0\n",
        waiting_file.display(),
        go_file.display(),
    );
    fs::write(&gate_script, script_body).unwrap();
    fs::set_permissions(&gate_script, fs::Permissions::from_mode(0o755)).unwrap();

    let run_stdout = mac.scratch.join("part1-run.stdout.json");
    let run_stderr = mac.scratch.join("part1-run.stderr.txt");
    let mut cmd = mac.run_cmd_with_brew(&mac.store(), &mac.sys(), &gate_script, &feeds);
    cmd.arg("--json")
        .stdin(Stdio::null())
        .stdout(Stdio::from(File::create(&run_stdout).unwrap()))
        .stderr(Stdio::from(File::create(&run_stderr).unwrap()));
    let child = cmd.spawn().expect("failed to spawn gated immunity run");
    let sampler = Sampler::start(child.id());
    let mut guard = GateGuard {
        go_file: go_file.clone(),
        child: Some(child),
    };

    // Wait for the check to reach the gate script.
    let wait_deadline = Instant::now() + Duration::from_secs(30);
    while !waiting_file.exists() {
        assert!(
            Instant::now() < wait_deadline,
            "gated check never reached gate script within 30s"
        );
        assert!(
            guard.is_running(),
            "gated check exited before reaching gate script"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // Poll `immunity status --json` once a second while the gate is closed.
    let status_stop = Arc::new(AtomicBool::new(false));
    let status_stop_bg = Arc::clone(&status_stop);
    let st_home = mac.home();
    let st_store = mac.store();
    let status_handle = std::thread::spawn(move || {
        let mut all_ok = true;
        let mut all_running = true;
        let mut times = Vec::new();
        while !status_stop_bg.load(Ordering::Relaxed) {
            let t0 = Instant::now();
            let out = std::process::Command::new(env!("CARGO_BIN_EXE_immunity"))
                .env("HOME", &st_home)
                .current_dir(&st_home)
                .args(["status", "--json", "--store"])
                .arg(&st_store)
                .output()
                .unwrap();
            let ms = t0.elapsed().as_millis() as u64;
            let ok = out.status.success();
            let parsed: Option<Value> = serde_json::from_slice(&out.stdout).ok();
            let running = parsed
                .as_ref()
                .and_then(|v| v["running"].as_bool())
                .unwrap_or(false);
            all_ok &= ok && parsed.is_some();
            all_running &= running;
            times.push(ms);
            let next = t0 + Duration::from_secs(1);
            while !status_stop_bg.load(Ordering::Relaxed) && Instant::now() < next {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        (all_ok, all_running, times)
    });

    // While the gate is closed, for 15 seconds, append a matching line every 2 seconds.
    let gate_t0 = Instant::now();
    let gate_dur = Duration::from_secs(PART1_GATE_SECS);
    let mut lines: Vec<SentLine> = Vec::new();
    let mut answer_handle: Option<std::thread::JoinHandle<(String, bool)>> = None;

    let mut line_idx = 0usize;
    while gate_t0.elapsed() < gate_dur {
        line_idx += 1;
        seq += 1;
        let pid = 8100 + line_idx as u64;
        let offset = log_offset;
        let line = matching_exec_line(seq, &common::utc_iso(now_secs()), pid, 1, 1);
        {
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log_path)
                .unwrap();
            f.write_all(line.as_bytes()).unwrap();
            f.flush().unwrap();
        }
        log_offset += line.len() as u64;
        let append_at = Instant::now();

        // Poll `immunity matches --json` and `immunity findings --json` for up to 2 seconds.
        let poll_deadline = append_at + Duration::from_millis(MATCH_DEADLINE_MS);
        let mut seen_in_matches = false;
        let mut seen_in_findings = false;
        let mut lateness_ms = None;
        let mut finding_id: Option<String> = None;

        while Instant::now() < poll_deadline {
            let matches = all_matches_json(&mac, &mac.store());
            if let Some(m) = find_match(&matches, LOG_HOUR, offset, pid) {
                seen_in_matches = true;
                if let Some(fid) = m["findings"]
                    .as_array()
                    .and_then(|arr| arr.first())
                    .and_then(|f| f["id"].as_str())
                {
                    finding_id = Some(fid.to_string());
                    let f_json = mac.contract_json(&mac.store(), &["findings"]);
                    if finding_present(&f_json, fid) {
                        seen_in_findings = true;
                        lateness_ms = Some(append_at.elapsed().as_millis() as u64);
                        break;
                    }
                }
            }
            let left = poll_deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            std::thread::sleep(left.min(Duration::from_millis(50)));
        }

        let gate_open_before_done = !guard.is_running();
        lines.push(SentLine {
            index: line_idx,
            file_hour: LOG_HOUR,
            offset,
            pid,
            seen_in_matches,
            seen_in_findings,
            lateness_ms,
            gate_open_before_done,
        });

        // Once during the closed-gate window, answer a finding with a reason on a helper thread
        // so `LOCK_WAIT` does not disturb the 2-second append cadence.
        if answer_handle.is_none() && (finding_id.is_some() || line_idx >= 2) {
            let target = finding_id.or_else(|| baseline_open_id.clone());
            if let Some(fid) = target {
                let ans_home = mac.home();
                let ans_store = mac.store();
                answer_handle = Some(std::thread::spawn(move || {
                    let out = std::process::Command::new(env!("CARGO_BIN_EXE_immunity"))
                        .env("HOME", &ans_home)
                        .current_dir(&ans_home)
                        .args([
                            "finding",
                            &fid,
                            "expected",
                            "--reason",
                            ANSWER_REASON,
                            "--json",
                            "--store",
                        ])
                        .arg(&ans_store)
                        .output()
                        .unwrap();
                    let ok = out.status.success()
                        && serde_json::from_slice::<Value>(&out.stdout)
                            .ok()
                            .is_some_and(|v| {
                                v["answer"]["given"].as_str() == Some("expected")
                                    && v["answer"]["reason_text"].as_str() == Some(ANSWER_REASON)
                            });
                    (fid, ok)
                }));
            }
        }

        let next_at = gate_t0 + Duration::from_secs(line_idx as u64 * APPEND_EVERY_SECS);
        let stop_at = next_at.min(gate_t0 + gate_dur);
        while Instant::now() < stop_at {
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    let (answer_finding_id, answer_during_check_ok) = match answer_handle {
        Some(h) => {
            let (fid, ok) = h.join().unwrap();
            (Some(fid), ok)
        }
        None => (None, false),
    };

    status_stop.store(true, Ordering::Relaxed);
    let (status_all_ok, status_all_running, status_times_ms) = status_handle.join().unwrap();
    let check_running_before_gate_open = guard.is_running();

    // Open the gate and wait for the check to finish cleanly.
    let mut run_child = guard.open_and_take();
    let status = wait_measured(&mut run_child, Duration::from_secs(60), &sampler);
    let usage = sampler.finish();

    let check_finished_ok = status.is_some_and(|st| st.success())
        && fs::read(&run_stdout)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .is_some_and(|v| is_finished_check_outcome(&v));

    // Give the watcher a brief moment to settle, then stop it cleanly.
    wait_for_log_offset(&mac.store(), log_offset, Duration::from_secs(5));
    let _ = watcher.stop(Duration::from_secs(15));

    // Verify every appended line has exactly one match (none missing, none doubled).
    let final_matches = all_matches_json(&mac, &mac.store());
    let mut post_check_counts = Vec::with_capacity(lines.len());
    let mut post_check_exact_once = true;
    for l in &lines {
        let count = count_matches(&final_matches, l.file_hour, l.offset, l.pid);
        if count != 1 {
            post_check_exact_once = false;
        }
        post_check_counts.push((l.offset, l.pid, count));
    }

    // Verify the finding answer is still there after the check finished.
    let answer_persisted = answer_finding_id.as_deref().is_some_and(|fid| {
        let v = mac.contract_json(&mac.store(), &["finding", fid]);
        v["answer"]["given"].as_str() == Some("expected")
            && v["answer"]["reason_text"].as_str() == Some(ANSWER_REASON)
    });

    let (store_bytes, wal_bytes) = store_sizes(&mac.store());
    Part1Result {
        usage,
        store_bytes,
        wal_bytes,
        lines,
        status_all_ok,
        status_all_running,
        status_times_ms,
        answer_finding_id,
        answer_during_check_ok,
        answer_persisted,
        check_running_before_gate_open,
        check_finished_ok,
        post_check_exact_once,
        post_check_counts,
    }
}

fn run_part2() -> Part2Result {
    let Some(git) = developer_git() else {
        return Part2Result {
            skipped: true,
            checkouts: 0,
            folders_made: 0,
            usage: Usage::default(),
            store_bytes: 0,
            wal_bytes: 0,
            check_finished_ok: false,
            lines_appended: 0,
            lines_seen: 0,
            max_lateness_ms: 0,
            median_lateness_ms: 0,
            lock_held_ms: 0,
            lock_max_span_ms: 0,
            exact_once: false,
        };
    };

    let small = is_small();
    let spec = if small { SMALL_SPEC } else { MIDDLE_SPEC };
    let check_timeout = if small {
        Duration::from_secs(60)
    } else {
        Duration::from_secs(300)
    };

    let mac = StandMac::new("stand-eval-check-p2");
    mac.install_event_level();
    let log_path = mac.log_dir().join(LOG_FILE);
    let mut seq: u64 = 1;
    let first_line = benign_exec_line(seq, &common::utc_iso(now_secs()), 9000, 1, 1);
    fs::write(&log_path, &first_line).unwrap();
    let mut log_offset = first_line.len() as u64;

    let layout = build_large_mac(&mac, &git, spec);

    // Initialize the store quickly over an empty checkouts root so the watcher starts immediately
    // without paying for a second long walk ahead of the measured check.
    let empty_root = mac.scratch.join("empty-root");
    fs::create_dir_all(&empty_root).unwrap();
    let init_out = mac
        .run_cmd(&mac.store(), &mac.sys(), &FeedInputs::default(), false)
        .arg("--checkouts-root")
        .arg(&empty_root)
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "part2 store init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let mut watcher = StandWatcher::start(mac.watch_cmd(&mac.store(), &mac.sys(), 1, false));
    watcher.wait_ready(&mac.store_dir(), Duration::from_secs(30));
    settle_run_lock(&mac.store_dir(), Duration::from_secs(15));

    // Probe the run lock every 5 ms without blocking.
    let probe_stop = Arc::new(AtomicBool::new(false));
    let probe_stop_bg = Arc::clone(&probe_stop);
    let probe_dir = mac.store_dir();
    let probe_handle = std::thread::spawn(move || {
        let f = File::open(&probe_dir).unwrap();
        let mut total_held = Duration::ZERO;
        let mut max_span = Duration::ZERO;
        let mut span_start: Option<Instant> = None;
        let mut last_tick = Instant::now();
        while !probe_stop_bg.load(Ordering::Relaxed) {
            let now = Instant::now();
            let dt = now.saturating_duration_since(last_tick);
            last_tick = now;
            if run_lock_held(&f) {
                total_held += dt;
                let start = *span_start.get_or_insert(now);
                max_span = max_span.max(now.saturating_duration_since(start));
            } else {
                span_start = None;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        (total_held.as_millis() as u64, max_span.as_millis() as u64)
    });

    // Poll `rule_line` read-only every 5 ms to capture exact arrival time of every match.
    let seen_matches: Arc<Mutex<HashMap<u64, Instant>>> = Arc::new(Mutex::new(HashMap::new()));
    let poller_stop = Arc::new(AtomicBool::new(false));
    let poller_seen = Arc::clone(&seen_matches);
    let poller_stop_bg = Arc::clone(&poller_stop);
    let poller_store = mac.store();
    let poller_handle = std::thread::spawn(move || {
        let conn = Connection::open_with_flags(&poller_store, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("open store read-only for part2 match poller");
        let _ = conn.busy_timeout(Duration::from_millis(50));
        let mut last_seq: i64 = 0;
        while !poller_stop_bg.load(Ordering::Relaxed) {
            if let Ok(mut stmt) =
                conn.prepare("SELECT seq, offset FROM rule_line WHERE seq > ?1 ORDER BY seq")
                && let Ok(rows) = stmt.query_map([last_seq], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
                })
            {
                let now = Instant::now();
                let mut batch = Vec::new();
                for row in rows.flatten() {
                    last_seq = last_seq.max(row.0);
                    batch.push(row.1 as u64);
                }
                if !batch.is_empty() {
                    let mut map = poller_seen.lock().unwrap();
                    for off in batch {
                        map.entry(off).or_insert(now);
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    });

    let run_stdout = mac.scratch.join("part2-run.stdout.json");
    let run_stderr = mac.scratch.join("part2-run.stderr.txt");
    let mut cmd = mac.run_cmd_with_sessions(
        &mac.store(),
        &mac.sys(),
        &layout.sessions_root,
        &FeedInputs::default(),
        false,
    );
    cmd.arg("--json")
        .stdin(Stdio::null())
        .stdout(Stdio::from(File::create(&run_stdout).unwrap()))
        .stderr(Stdio::from(File::create(&run_stderr).unwrap()));
    let mut run_child = cmd.spawn().expect("failed to spawn part2 immunity run");
    let sampler = Sampler::start(run_child.id());

    // Append a matching line every 2 seconds for the whole duration of the check.
    let run_t0 = Instant::now();
    let mut sent: Vec<(u64, u64, Instant)> = Vec::new();
    let mut next_append = run_t0 + Duration::from_millis(50);
    let child_pid = run_child.id() as libc::pid_t;

    let timed_out = loop {
        // Inspect child exit without reaping (`WNOWAIT`) so `sampler.sample_now()` captures
        // final `proc_pid_rusage` counters before the zombie is reaped.
        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        // SAFETY: waitid with WNOWAIT inspects child exit status without reaping it.
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                child_pid as libc::id_t,
                info.as_mut_ptr(),
                libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
            )
        };
        if rc == 0 {
            // SAFETY: waitid succeeded; si_pid is 0 while child is still running.
            let si_pid = unsafe { (*info.as_ptr()).si_pid };
            if si_pid == child_pid {
                sampler.sample_now();
                break false;
            }
        }
        if run_t0.elapsed() >= check_timeout {
            sampler.sample_now();
            break true;
        }
        if Instant::now() >= next_append {
            seq += 1;
            let pid = 9100 + sent.len() as u64;
            let offset = log_offset;
            let line = matching_exec_line(seq, &common::utc_iso(now_secs()), pid, 1, 1);
            {
                let mut f = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&log_path)
                    .unwrap();
                f.write_all(line.as_bytes()).unwrap();
                f.flush().unwrap();
            }
            log_offset += line.len() as u64;
            sent.push((offset, pid, Instant::now()));
            next_append = Instant::now() + Duration::from_secs(APPEND_EVERY_SECS);
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let exit_status = if timed_out {
        let _ = run_child.kill();
        let _ = run_child.wait();
        None
    } else {
        Some(run_child.wait().unwrap())
    };
    let usage = sampler.finish();

    probe_stop.store(true, Ordering::Relaxed);
    let (lock_held_ms, lock_max_span_ms) = probe_handle.join().unwrap();

    // Wait briefly for any matches delayed by the check to commit so we record true lateness.
    let flush_deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < flush_deadline {
        let map = seen_matches.lock().unwrap();
        if sent.iter().all(|(off, _, _)| map.contains_key(off)) {
            break;
        }
        drop(map);
        std::thread::sleep(Duration::from_millis(20));
    }
    poller_stop.store(true, Ordering::Relaxed);
    let _ = poller_handle.join();
    let _ = watcher.stop(Duration::from_secs(15));

    let check_finished_ok = exit_status.is_some_and(|st| st.success())
        && fs::read(&run_stdout)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .is_some_and(|v| is_finished_check_outcome(&v));

    let seen_map = seen_matches.lock().unwrap();
    let mut latencies = Vec::with_capacity(sent.len());
    for &(off, _, sent_at) in &sent {
        if let Some(&seen_at) = seen_map.get(&off) {
            latencies.push(seen_at.saturating_duration_since(sent_at).as_millis() as u64);
        }
    }
    let (median_lateness_ms, max_lateness_ms) = median_and_worst(&latencies);

    let final_matches = all_matches_json(&mac, &mac.store());
    let exact_once = sent
        .iter()
        .all(|&(off, pid, _)| count_matches(&final_matches, LOG_HOUR, off, pid) == 1);

    let (store_bytes, wal_bytes) = store_sizes(&mac.store());
    Part2Result {
        skipped: false,
        checkouts: layout.checkouts.len(),
        folders_made: layout.folders_made,
        usage,
        store_bytes,
        wal_bytes,
        check_finished_ok,
        lines_appended: sent.len(),
        lines_seen: latencies.len(),
        max_lateness_ms,
        median_lateness_ms,
        lock_held_ms,
        lock_max_span_ms,
        exact_once,
    }
}

fn settle_run_lock(store_dir: &Path, limit: Duration) {
    let dir_probe = File::open(store_dir).unwrap();
    let settle_end = Instant::now() + limit;
    while run_lock_held(&dir_probe) && Instant::now() < settle_end {
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn match_is(m: &Value, file_hour: &str, offset: u64, pid: u64) -> bool {
    let Some(pos) = m["position"].as_str() else {
        return false;
    };
    let mut parts = pos.split('-');
    let (Some(hour), Some(_gen), Some(off), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    hour == file_hour
        && off.parse::<u64>().ok() == Some(offset)
        && m["event"]["program_start"]["process"]["pid"].as_u64() == Some(pid)
}

fn find_match<'a>(
    matches: &'a [Value],
    file_hour: &str,
    offset: u64,
    pid: u64,
) -> Option<&'a Value> {
    matches.iter().find(|m| match_is(m, file_hour, offset, pid))
}

fn count_matches(matches: &[Value], file_hour: &str, offset: u64, pid: u64) -> usize {
    matches
        .iter()
        .filter(|m| match_is(m, file_hour, offset, pid))
        .count()
}

fn finding_present(findings_json: &Value, finding_id: &str) -> bool {
    findings_json["findings"].as_array().is_some_and(|arr| {
        arr.iter()
            .any(|item| item["finding"]["id"].as_str() == Some(finding_id))
    })
}

fn wait_for_log_offset(store: &Path, target_bytes: u64, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    let Ok(conn) = Connection::open_with_flags(store, OpenFlags::SQLITE_OPEN_READ_ONLY) else {
        return false;
    };
    let _ = conn.busy_timeout(Duration::from_millis(50));
    while Instant::now() < deadline {
        let sum: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(offset), 0) FROM event_file WHERE gone = 0",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if sum as u64 >= target_bytes {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    false
}
