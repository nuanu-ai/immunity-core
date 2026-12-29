//! Hard-conditions stand for Immunity Core.
//!
//! Each test is `#[ignore]`, so `./check` compiles it without running it. Run with
//! `scripts/stand.sh` (or `IMMUNITY_STAND=small scripts/stand.sh` for a quick smoke run).
//! Every case measures from outside (`proc_pid_rusage` on the process tree), on invented data,
//! the core or, in `sensor_under_load`, the collector's filter, and writes JSONL figures under
//! `target/stand/`.

#[path = "event_level/collector.rs"]
mod collector;
mod common;
#[path = "hard/env.rs"]
mod env;
#[path = "hard/evaluator_under_check.rs"]
mod evaluator_under_check;
#[path = "hard/first_check_with_sessions.rs"]
mod first_check_with_sessions;
#[path = "hard/large_mac.rs"]
mod large_mac;
#[path = "hard/many_applications.rs"]
mod many_applications;
#[path = "hard/measure.rs"]
mod measure;
#[path = "hard/phase.rs"]
mod phase;
#[cfg(feature = "sql-profile")]
#[path = "hard/queries_on_a_large_store.rs"]
mod queries_on_a_large_store;
#[cfg(feature = "rule-profile")]
#[path = "hard/rule_cost.rs"]
mod rule_cost;
#[path = "hard/sensor.rs"]
mod sensor;
#[path = "hard/status_on_a_large_store.rs"]
mod status_on_a_large_store;
#[path = "hard/watcher_on_a_large_store.rs"]
mod watcher_on_a_large_store;

use env::{
    FeedInputs, LockProbe, StandMac, StandWatcher, benign_exec_line, build_osv_zip,
    matching_exec_line, now_secs, run_lock_held, write_backlog, write_backlog_parts,
    write_cargo_lock, write_kev_file, write_long_parent_backlog, write_npm_lock, write_uv_lock,
};
use measure::{
    BusyLoops, Figures, Rng, Sampler, Usage, is_small, median_and_worst, mode_name, store_sizes,
    wait_measured,
};
use rusqlite::{Connection, OpenFlags};
use sensor::{Launchd, PhaseStats, Recorder, Supervised, mib, round1, second_line, secs};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Case 1: Killed at any moment
// ---------------------------------------------------------------------------

/// Question: Does a check killed at any moment leave the store whole and the next check complete?
#[test]
#[ignore]
fn killed_at_any_moment() {
    const SEED: u64 = 0x51a0_d001_c0de_2026;
    let kills: usize = if is_small() { 6 } else { 60 };
    let case_t0 = Instant::now();

    let victim = StandMac::new("stand-kill-victim");
    let control = StandMac::new("stand-kill-control");
    let feeds_dir = victim.scratch.join("feeds");
    fs::create_dir_all(&feeds_dir).unwrap();
    let feeds = FeedInputs {
        threats: Some(write_kev_file(&feeds_dir.join("kev.json"), 5)),
        crates: Some(build_osv_zip(
            &feeds_dir,
            "crates.zip",
            "crates.io",
            "INV-CRATE",
            "crate-pkg",
            10,
            4,
        )),
        npm: Some(build_osv_zip(
            &feeds_dir, "npm.zip", "npm", "INV-NPM", "npm-pkg", 20, 4,
        )),
        pypi: Some(build_osv_zip(
            &feeds_dir, "pypi.zip", "PyPI", "INV-PYPI", "pypi-pkg", 10, 4,
        )),
    };

    let mut npm_pkgs: Vec<(String, String)> = (0..40)
        .map(|i| (format!("npm-pkg-{i:04}"), "1.2.0".to_string()))
        .collect();
    let cargo_pkgs: Vec<(String, String)> = (0..40)
        .map(|i| (format!("crate-pkg-{i:04}"), "1.2.0".to_string()))
        .collect();
    let pypi_pkgs: Vec<(String, String)> = (0..40)
        .map(|i| (format!("pypi-pkg-{i:04}"), "1.2.0".to_string()))
        .collect();

    let time_iso = common::utc_iso(now_secs());
    let mut seq: u64 = 0;
    let mut initial_log = String::new();
    for i in 0..400u64 {
        seq += 1;
        let line = if i % 100 == 50 {
            matching_exec_line(seq, &time_iso, 3000 + i, 1, 1)
        } else {
            benign_exec_line(seq, &time_iso, 3000 + i, 1, 1)
        };
        initial_log.push_str(&line);
    }

    for mac in [&victim, &control] {
        mac.install_event_level();
        write_npm_lock(&mac.home().join("dev/web"), &npm_pkgs);
        write_cargo_lock(&mac.home().join("dev/core"), &cargo_pkgs);
        write_uv_lock(&mac.home().join("dev/ml"), &pypi_pkgs);
        mac.put(".zshrc", "export STAND_VER=0\n");
        fs::write(mac.log_dir().join("exec-20261207T00.jsonl"), &initial_log).unwrap();
    }

    // Calibrate the length of an unkilled run on the control home.
    let cal_t0 = Instant::now();
    control.run_ok(&feeds);
    let first_run_ms = cal_t0.elapsed().as_millis().max(10) as u64;

    // Generate stratified delays spread across the whole unkilled run, shuffled with fixed seed.
    let mut rng = Rng::new(SEED);
    let mut slice_order: Vec<usize> = (0..kills).collect();
    for i in (1..slice_order.len()).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        slice_order.swap(i, j);
    }

    let mut total_usage = Usage::default();
    let mut kills_in_flight: usize = 0;
    let mut repeat_run_ms = first_run_ms;

    for (iter, &slice) in slice_order.iter().enumerate() {
        if iter == 1 {
            // After baseline completed on both homes, modify a watched file so both raise a
            // watched-place finding in addition to event and vulnerability findings.
            victim.put(".zshrc", "export STAND_VER=1\n");
            control.put(".zshrc", "export STAND_VER=1\n");
            let t0 = Instant::now();
            control.run_ok(&feeds);
            repeat_run_ms = t0.elapsed().as_millis().max(10) as u64;
        } else if iter > 1 {
            // Apply an identical small mutation on both homes so each check writes real data.
            let idx = iter % npm_pkgs.len();
            npm_pkgs[idx].1 = format!("1.{}.0", (iter % 9) + 1);
            write_npm_lock(&victim.home().join("dev/web"), &npm_pkgs);
            write_npm_lock(&control.home().join("dev/web"), &npm_pkgs);
            let mut batch = String::new();
            for k in 0..20u64 {
                seq += 1;
                let line = if k == 0 && iter % 10 == 0 {
                    matching_exec_line(seq, &time_iso, 4000 + seq % 500, 1, 1)
                } else {
                    benign_exec_line(seq, &time_iso, 4000 + seq % 500, 1, 1)
                };
                batch.push_str(&line);
            }
            for mac in [&victim, &control] {
                let mut f = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(mac.log_dir().join("exec-20261207T00.jsonl"))
                    .unwrap();
                f.write_all(batch.as_bytes()).unwrap();
            }
        }

        let span_ms = if iter == 0 {
            first_run_ms
        } else {
            repeat_run_ms
        };
        let lo = (span_ms * slice as u64) / kills as u64;
        let hi = (span_ms * (slice as u64 + 1)) / kills as u64;
        let delay_ms = rng.range(lo.max(1), hi.max(lo.max(1)));

        // Start immunity run in its own process group so any child (e.g. bsdtar) is also reaped.
        let mut cmd = victim.run_cmd(&victim.store(), &victim.sys(), &feeds, false);
        cmd.process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = cmd.spawn().expect("failed to spawn immunity run");
        let pid = child.id() as libc::pid_t;
        let sampler = Sampler::start(child.id());

        let kill_at = Instant::now() + Duration::from_millis(delay_ms);
        let early = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break Some(status);
            }
            if Instant::now() >= kill_at {
                break None;
            }
            std::thread::sleep(Duration::from_millis(2));
        };

        let status = match early {
            Some(st) => st,
            None => {
                sampler.sample_now();
                // SAFETY: pid belongs to the child we spawned in its own process group.
                unsafe { libc::kill(pid, libc::SIGKILL) };
                let st = child.wait().unwrap();
                // Clean up any lingering descendants in the child's process group.
                unsafe { libc::killpg(pid, libc::SIGKILL) };
                st
            }
        };
        if status.signal() == Some(libc::SIGKILL) {
            kills_in_flight += 1;
        } else {
            assert!(
                status.success(),
                "iteration {iter}: run ended with {status}"
            );
        }
        total_usage.accumulate(sampler.finish());

        // 1. Copy the store (including -wal and -shm) and verify PRAGMA integrity_check == ok.
        if victim.store().exists() {
            assert_integrity_ok_on_copy(&victim.store(), &victim.scratch.join("copy"));
        }

        // 2. Next command opens the store (schema check passes).
        let (ok, _, parsed) = victim.status_json(&victim.store());
        assert!(
            ok,
            "iteration {iter}: immunity status failed after SIGKILL at {delay_ms} ms"
        );
        assert!(
            parsed.is_some(),
            "iteration {iter}: immunity status produced invalid JSON"
        );

        // 3. Recovery immunity run ends with 0.
        let rec_t0 = Instant::now();
        let mut rec_cmd = victim.run_cmd(&victim.store(), &victim.sys(), &feeds, false);
        rec_cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut rec_child = rec_cmd.spawn().expect("failed to spawn recovery run");
        let rec_sampler = Sampler::start(rec_child.id());
        let status = wait_measured(&mut rec_child, Duration::from_secs(60), &rec_sampler)
            .expect("recovery immunity run timed out");
        total_usage.accumulate(rec_sampler.finish());
        assert!(
            status.success(),
            "iteration {iter}: recovery immunity run failed with {status:?}"
        );
        if iter >= 1 {
            // Keep repeat_run_ms calibrated to actual unkilled run length.
            let elapsed = rec_t0.elapsed().as_millis().max(10) as u64;
            repeat_run_ms = (repeat_run_ms * 3 + elapsed) / 4;
        }
    }

    // Bring control up to the exact final state and compare findings and open answers.
    control.run_ok(&feeds);

    let v_findings = normalized_findings(&victim);
    let c_findings = normalized_findings(&control);
    let findings_matched = !v_findings.is_empty() && v_findings == c_findings;

    let v_open = normalized_open_looks(&victim);
    let c_open = normalized_open_looks(&control);
    let v_vulns = normalized_vulns(&victim);
    let c_vulns = normalized_vulns(&control);
    let answers_matched =
        !v_open.is_empty() && v_open == c_open && !v_vulns.is_empty() && v_vulns == c_vulns;

    let passed = kills_in_flight > 0 && findings_matched && answers_matched;
    let (store_bytes, wal_bytes) = store_sizes(&victim.store());
    total_usage.wall_ms = case_t0.elapsed().as_millis() as u64;

    let mut figs = Figures::create("killed_at_any_moment");
    figs.write(&json!({
        "case": "killed_at_any_moment",
        "kind": "summary",
        "item": format!("{kills} kills"),
        "mode": mode_name(),
        "wall_ms": total_usage.wall_ms,
        "user_ms": total_usage.user_ms,
        "sys_ms": total_usage.sys_ms,
        "curr_footprint_bytes": total_usage.curr_footprint_bytes,
        "peak_footprint_bytes": total_usage.peak_footprint_bytes,
        "disk_read_bytes": total_usage.disk_read_bytes,
        "disk_write_bytes": total_usage.disk_write_bytes,
        "store_bytes": store_bytes,
        "wal_bytes": wal_bytes,
        "seed": format!("0x{SEED:016x}"),
        "kills_attempted": kills,
        "kills_in_flight": kills_in_flight,
        "baseline_run_ms": first_run_ms,
        "findings_matched": findings_matched,
        "answers_matched": answers_matched,
        "passed": passed,
        "note": format!(
            "{} ({kills_in_flight}/{kills} killed in flight; findings={} answers={})",
            if passed { "PASS" } else { "FAIL" },
            if findings_matched { "match" } else { "DIFF" },
            if answers_matched { "match" } else { "DIFF" }
        ),
    }));

    assert!(kills_in_flight > 0, "no run was interrupted by SIGKILL");
    assert!(
        !v_findings.is_empty() && findings_matched,
        "findings differ or empty after kills:\nvictim:  {v_findings:?}\ncontrol: {c_findings:?}"
    );
    assert!(
        !v_open.is_empty() && v_open == c_open,
        "open needs_a_look differ or empty after kills:\nvictim:  {v_open:?}\ncontrol: {c_open:?}"
    );
    assert!(
        !v_vulns.is_empty() && v_vulns == c_vulns,
        "vulnerability answers differ or empty after kills:\nvictim:  {v_vulns:?}\ncontrol: {c_vulns:?}"
    );
}

fn assert_integrity_ok_on_copy(store: &Path, copy_dir: &Path) {
    let _ = fs::remove_dir_all(copy_dir);
    fs::create_dir_all(copy_dir).unwrap();
    let dst = copy_dir.join("store.db");
    fs::copy(store, &dst).unwrap();
    for suffix in ["-wal", "-shm"] {
        let mut src_os = store.as_os_str().to_os_string();
        src_os.push(suffix);
        let src_side = Path::new(&src_os);
        if src_side.exists() {
            let mut dst_os = dst.as_os_str().to_os_string();
            dst_os.push(suffix);
            let _ = fs::copy(src_side, Path::new(&dst_os));
        }
    }
    let conn = Connection::open(&dst).expect("could not open copied store");
    let mut stmt = conn.prepare("PRAGMA integrity_check").unwrap();
    let rows: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    drop(stmt);
    drop(conn);
    let _ = fs::remove_dir_all(copy_dir);
    assert_eq!(
        rows,
        vec!["ok".to_string()],
        "integrity_check failed: {rows:?}"
    );
}

fn normalize_home(mac: &StandMac, s: &str) -> String {
    s.replace(&mac.home().display().to_string(), "<HOME>")
        .replace(&mac.sys().display().to_string(), "<SYS>")
}

fn normalized_findings(mac: &StandMac) -> Vec<String> {
    let v = mac.contract_json(&mac.store(), &["findings"]);
    let mut out: Vec<String> = v["findings"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|item| {
            let f = &item["finding"];
            let rule = f["rule"].as_str().unwrap_or("");
            let state = f["state"].as_str().unwrap_or("");
            let urgent = f["urgent"].as_bool().unwrap_or(false);
            let kind = item["kind"].as_str().unwrap_or("");
            let about = normalize_home(mac, f["about_text"].as_str().unwrap_or(""));
            format!("{rule}|{state}|{urgent}|{kind}|{about}")
        })
        .collect();
    out.sort();
    out
}

fn normalized_open_looks(mac: &StandMac) -> Vec<String> {
    let (ok, _, parsed) = mac.status_json(&mac.store());
    assert!(ok);
    let status = parsed.unwrap();
    let mut out: Vec<String> = common::looks(&status)
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|item| {
            let rule = item["rule"].as_str().unwrap_or("");
            let state = item["state"].as_str().unwrap_or("");
            let urgent = item["urgent"].as_bool().unwrap_or(false);
            let about = normalize_home(mac, item["about_text"].as_str().unwrap_or(""));
            format!("{rule}|{state}|{urgent}|{about}")
        })
        .collect();
    out.sort();
    out
}

fn normalized_vulns(mac: &StandMac) -> Vec<String> {
    let v = mac.contract_json(&mac.store(), &["vulnerabilities", "--all"]);
    let mut out: Vec<String> = v["affected"]["items"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|a| {
            let id = a["record"]["id_text"].as_str().unwrap_or("");
            let pkg = a["package_text"].as_str().unwrap_or("");
            let eco = a["ecosystem"].as_str().unwrap_or("");
            let project = normalize_home(mac, a["project_text"].as_str().unwrap_or(""));
            format!("{id}|{eco}|{pkg}|{project}")
        })
        .collect();
    out.sort();
    out
}

// ---------------------------------------------------------------------------
// Case 2: Event storm
// ---------------------------------------------------------------------------

/// Question: How many events a second does the reader keep up with, and does its memory stop
/// growing past that?
///
/// Judged: once the writing stops the reader reaches the log's end, every match written is on
/// the record, and every status answered. How late a match is, how long the catching up takes and
/// the memory are a measure, written and not judged: they depend on the Mac and its load, and
/// nothing in the core names a bound for them.
#[test]
#[ignore]
fn event_storm() {
    let (rounds, round_secs, events_every): (usize, u64, u64) =
        if is_small() { (3, 2, 1) } else { (8, 10, 2) };
    let case_t0 = Instant::now();

    let mac = StandMac::new("stand-storm");
    mac.install_event_level();
    let log_path = mac.log_dir().join("exec-20261207T00.jsonl");
    File::create(&log_path).unwrap();
    mac.run_ok(&FeedInputs::default());

    let mut watcher =
        StandWatcher::start(mac.watch_cmd(&mac.store(), &mac.sys(), events_every, false));
    watcher.wait_ready(&mac.store_dir(), Duration::from_secs(30));

    let sampler = Sampler::start(watcher.pid());

    // Poll `rule_line` read-only every 5 ms so we record the exact arrival instant of each match
    // without touching the run lock.
    let seen_matches: Arc<Mutex<HashMap<u64, Instant>>> = Arc::new(Mutex::new(HashMap::new()));
    let poller_stop = Arc::new(AtomicBool::new(false));
    let poller_seen = Arc::clone(&seen_matches);
    let poller_stop_bg = Arc::clone(&poller_stop);
    let poller_store = mac.store();
    let poller = std::thread::spawn(move || {
        let conn = Connection::open_with_flags(&poller_store, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("open store read-only for match poller");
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

    let mut log_file = BufWriter::with_capacity(
        256 * 1024,
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .unwrap(),
    );

    struct RoundRec {
        round: usize,
        rate: u64,
        lines_written: u64,
        sent_matches: Vec<(u64, Instant)>,
        usage: Usage,
        status_ok: bool,
        status_ms: u64,
        evaluator_state: String,
        evaluator_behind: bool,
    }

    let mut recs: Vec<RoundRec> = Vec::with_capacity(rounds);
    let mut seq: u64 = 0;
    let mut byte_offset: u64 = 0;
    let mut cached_sec = now_secs();
    let mut cached_iso = common::utc_iso(cached_sec);
    let mut all_status_ok = true;

    for r in 0..rounds {
        let rate: u64 = 250u64 << r;
        let round_dur = Duration::from_secs(round_secs);
        let target_lines = rate * round_secs;
        let start_usage = sampler.begin_round();
        let round_t0 = Instant::now();

        let mut sent_matches: Vec<(u64, Instant)> = Vec::new();
        let mut written_in_round: u64 = 0;
        let mut status_handle = None;

        // Pace appends in 10 ms slices; hard time cap prevents runaway if disk stalls.
        let hard_cap = round_dur + Duration::from_secs(15);
        while written_in_round < target_lines && round_t0.elapsed() < hard_cap {
            let elapsed = round_t0.elapsed();
            if status_handle.is_none() && elapsed >= round_dur / 2 {
                let home = mac.home();
                let store = mac.store();
                status_handle = Some(std::thread::spawn(move || {
                    let t0 = Instant::now();
                    let out = std::process::Command::new(env!("CARGO_BIN_EXE_immunity"))
                        .env("HOME", &home)
                        .current_dir(&home)
                        .args([
                            "status",
                            "--system-root",
                            common::NO_SYSTEM_ROOT,
                            "--json",
                            "--store",
                        ])
                        .arg(&store)
                        .output()
                        .unwrap();
                    let ms = t0.elapsed().as_millis() as u64;
                    let parsed: Option<Value> = serde_json::from_slice(&out.stdout).ok();
                    (out.status.success(), ms, parsed)
                }));
            }

            let cur_sec = now_secs();
            if cur_sec != cached_sec {
                cached_sec = cur_sec;
                cached_iso = common::utc_iso(cur_sec);
            }

            let desired = ((elapsed.as_secs_f64() * rate as f64).ceil() as u64).min(target_lines);
            let mut batch_matches = Vec::new();
            while written_in_round < desired {
                seq += 1;
                written_in_round += 1;
                let line_offset = byte_offset;
                let is_match = seq.is_multiple_of(200);
                let line = if is_match {
                    matching_exec_line(seq, &cached_iso, 5000 + (seq % 1000), 1, 1)
                } else {
                    benign_exec_line(seq, &cached_iso, 5000 + (seq % 1000), 1, 1)
                };
                log_file.write_all(line.as_bytes()).unwrap();
                byte_offset += line.len() as u64;
                if is_match {
                    batch_matches.push(line_offset);
                }
            }
            if !batch_matches.is_empty() || written_in_round == target_lines {
                log_file.flush().unwrap();
                let flushed_at = Instant::now();
                for off in batch_matches {
                    sent_matches.push((off, flushed_at));
                }
            } else {
                log_file.flush().unwrap();
            }

            if written_in_round < target_lines {
                let next_tick = Duration::from_millis((elapsed.as_millis() as u64 / 10 + 1) * 10);
                if let Some(sleep_for) = next_tick.checked_sub(round_t0.elapsed()) {
                    std::thread::sleep(sleep_for.min(Duration::from_millis(10)));
                }
            }
        }
        log_file.flush().unwrap();

        let (status_ok, status_ms, status_val) = match status_handle {
            Some(h) => h.join().unwrap(),
            None => mac.status_json(&mac.store()),
        };
        all_status_ok &= status_ok;
        let eval_state = status_val
            .as_ref()
            .and_then(|v| v["event_level"]["evaluator_state"].as_str())
            .unwrap_or("absent")
            .to_string();
        let eval_behind = eval_state == "behind";

        let (end_usage, round_peak) = sampler.end_round();
        let round_wall = round_t0.elapsed().as_millis() as u64;
        let round_usage = end_usage.delta_since(start_usage, round_wall, round_peak);

        recs.push(RoundRec {
            round: r + 1,
            rate,
            lines_written: written_in_round,
            sent_matches,
            usage: round_usage,
            status_ok,
            status_ms,
            evaluator_state: eval_state,
            evaluator_behind: eval_behind,
        });
    }

    // Stop writing and time the catch-up until `event_file.offset >= byte_offset`.
    let catchup_t0 = Instant::now();
    let caught_up = read_to(&mac.store(), byte_offset);
    let catchup_ms = catchup_t0.elapsed().as_millis() as u64;

    // Give the match poller a final sweep to pick up the last committed rows.
    std::thread::sleep(Duration::from_millis(50));
    poller_stop.store(true, Ordering::Relaxed);
    let _ = poller.join();

    let total_usage = sampler.finish();
    let _ = watcher.stop(Duration::from_secs(15));
    let (store_bytes, wal_bytes) = store_sizes(&mac.store());
    // Asked of the store and not of the poller, which may be late to look.
    let recorded = recorded_offsets(&mac.store());
    let written: Vec<u64> = (recs.iter())
        .flat_map(|r| r.sent_matches.iter().map(|&(offset, _)| offset))
        .collect();
    let not_recorded = written.iter().filter(|o| !recorded.contains(o)).count();

    let seen_map = seen_matches.lock().unwrap();
    let mut figs = Figures::create("event_storm");
    let mut capacity_rate: Option<u64> = None;
    let mut grew_seen = false;
    let mut first_round_median: Option<u64> = None;

    for rec in &recs {
        let mut latencies: Vec<u64> = Vec::with_capacity(rec.sent_matches.len());
        for &(off, sent_at) in &rec.sent_matches {
            if let Some(&seen_at) = seen_map.get(&off) {
                latencies.push(seen_at.saturating_duration_since(sent_at).as_millis() as u64);
            }
        }
        let (med_ms, worst_ms) = median_and_worst(&latencies);
        if first_round_median.is_none() {
            first_round_median = Some(med_ms);
        }
        let base = first_round_median.unwrap_or(0);
        // Lateness has piled up once median exceeds 500 ms (and 3x round 1) or worst > 2 s,
        // or if matches were still unseen after catch-up.
        let piling_up = latencies.len() < rec.sent_matches.len()
            || (med_ms > 500 && med_ms > base.saturating_mul(3))
            || worst_ms > 2_000;
        if !grew_seen {
            if piling_up {
                grew_seen = true;
            } else {
                capacity_rate = Some(rec.rate);
            }
        }

        figs.write(&json!({
            "case": "event_storm",
            "kind": "round",
            "item": format!("{} /s", rec.rate),
            "mode": mode_name(),
            "round": rec.round,
            "rate_per_sec": rec.rate,
            "lines_written": rec.lines_written,
            "matches_written": rec.sent_matches.len(),
            "matches_seen": latencies.len(),
            "median_lateness_ms": med_ms,
            "worst_lateness_ms": worst_ms,
            "wall_ms": rec.usage.wall_ms,
            "user_ms": rec.usage.user_ms,
            "sys_ms": rec.usage.sys_ms,
            "curr_footprint_bytes": rec.usage.curr_footprint_bytes,
            "peak_footprint_bytes": rec.usage.peak_footprint_bytes,
            "disk_read_bytes": rec.usage.disk_read_bytes,
            "disk_write_bytes": rec.usage.disk_write_bytes,
            "status_ok": rec.status_ok,
            "status_ms": rec.status_ms,
            "evaluator_state": rec.evaluator_state,
            "evaluator_behind": rec.evaluator_behind,
            "note": format!(
                "lat med={med_ms}ms max={worst_ms}ms status={}({}) {}",
                if rec.status_ok { "ok" } else { "ERR" },
                rec.status_ms,
                rec.evaluator_state
            ),
        }));
    }

    let cap_label = match (capacity_rate, grew_seen) {
        (Some(r), true) => format!("{r}/s"),
        (Some(r), false) => format!(">={r}/s"),
        (None, _) => "<250/s".to_string(),
    };

    figs.write(&json!({
        "case": "event_storm",
        "kind": "summary",
        "item": "catch-up",
        "mode": mode_name(),
        "wall_ms": case_t0.elapsed().as_millis() as u64,
        "user_ms": total_usage.user_ms,
        "sys_ms": total_usage.sys_ms,
        "curr_footprint_bytes": total_usage.curr_footprint_bytes,
        "peak_footprint_bytes": total_usage.peak_footprint_bytes,
        "disk_read_bytes": total_usage.disk_read_bytes,
        "disk_write_bytes": total_usage.disk_write_bytes,
        "store_bytes": store_bytes,
        "wal_bytes": wal_bytes,
        "capacity_per_sec": capacity_rate.unwrap_or(0),
        "capacity_label": cap_label,
        "catchup_ms": catchup_ms,
        "caught_up": caught_up,
        "matches_not_recorded": not_recorded,
        "all_status_ok": all_status_ok,
        "note": format!(
            "cap={cap_label} catchup={catchup_ms}ms({}) status_all={}",
            if caught_up { "done" } else { "stalled" },
            if all_status_ok { "ok" } else { "ERR" }
        ),
    }));

    assert!(
        all_status_ok,
        "every immunity status --json call during event_storm must exit 0"
    );
    assert!(
        caught_up,
        "the reader stopped at byte {} of {byte_offset}: nothing more read in {STALLED:?}",
        frontier(&mac.store())
    );
    assert!(!written.is_empty(), "no match was written");
    assert_eq!(
        not_recorded,
        0,
        "of {} matches written, these many are not on the record",
        written.len()
    );
}

/// Where in the log the lines that `matching_exec_line`'s rule matched begin, a row it could not
/// judge left out.
fn recorded_offsets(store: &Path) -> HashSet<u64> {
    let conn = Connection::open_with_flags(store, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut stmt = conn
        .prepare("SELECT offset FROM rule_line WHERE rule = ?1")
        .unwrap();
    stmt.query_map(["sigma:95361ce5-c891-4b0a-87ca-e24607884a96"], |r| {
        r.get::<_, i64>(0)
    })
    .unwrap()
    .map(|o| o.unwrap() as u64)
    .collect()
}

/// How long the reader may read nothing more of a log with lines left before it is taken as
/// stopped. A reader that goes on is never given up, however slow the Mac.
const STALLED: Duration = Duration::from_secs(60);

/// How many bytes of the log's files the store says are read; 0 while it cannot be asked.
fn frontier(store: &Path) -> u64 {
    let read = || {
        let conn = Connection::open_with_flags(store, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(Duration::from_millis(50))?;
        conn.query_row(
            "SELECT COALESCE(SUM(offset), 0) FROM event_file WHERE gone = 0",
            [],
            |r| r.get::<_, i64>(0),
        )
    };
    read().map_or(0, |n| n as u64)
}

/// Waits until `target_bytes` of the log are read, and says whether they were: `false` once the
/// reader stood still for `STALLED`.
fn read_to(store: &Path, target_bytes: u64) -> bool {
    let (mut most, mut moved) = (0, Instant::now());
    loop {
        let now = frontier(store);
        if now >= target_bytes {
            return true;
        }
        if now > most {
            (most, moved) = (now, Instant::now());
        }
        if moved.elapsed() > STALLED {
            return false;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

// ---------------------------------------------------------------------------
// Case 3: A log left unread
// ---------------------------------------------------------------------------

/// Question: What does a backlog cost in memory and time, and does the cost grow with it?
///
/// Judged: each check and each watcher reads the backlog to its end, and every status asked
/// meanwhile answered. The memory and its growth are a measure, written and not judged. Both read
/// in batches of `events::BATCH_BUDGET`, each written before the next is read, but what they keep
/// beside the batch (processes, open steps of sequences) has no bound that a number here could
/// rest on.
#[test]
#[ignore]
fn log_left_unread() {
    let (sizes_mib, timeout, events_every): ([u64; 3], Duration, u64) = if is_small() {
        ([2, 4, 8], Duration::from_secs(60), 1)
    } else {
        // Each size four times the last, the largest half the log's default cap: a cost that
        // only fills a cache levels off across these, and one that follows the backlog does not.
        ([64, 256, 1024], Duration::from_secs(300), 2)
    };
    let case_t0 = Instant::now();
    let mut figs = Figures::create("log_left_unread");
    let mut run_peaks: Vec<u64> = Vec::with_capacity(3);
    let mut watch_peaks: Vec<u64> = Vec::with_capacity(3);
    let mut last_store_sizes = (0u64, 0u64);
    // The runs during which a status failed; what each said is with the run's figures.
    let mut status_failed: Vec<String> = Vec::new();
    // The checks that ended before the log's end: which, the bytes read and the bytes there.
    let mut not_read: Vec<(String, u64, u64)> = Vec::new();
    let mut read_whole = |which: String, store: &Path, there: u64| {
        let read = frontier(store);
        if read != there {
            not_read.push((which, read, there));
        }
    };
    let mut total_usage = Usage::default();

    for size_mib in sizes_mib {
        let mac = StandMac::new(&format!("stand-backlog-{size_mib}"));
        mac.install_event_level();
        let (written_bytes, written_lines) = write_backlog(&mac.log_dir(), size_mib << 20);

        // (a) Fresh store: one `immunity run` over the unread backlog.
        let store_run_dir = mac.scratch.join("store-run");
        fs::create_dir_all(&store_run_dir).unwrap();
        let store_run = store_run_dir.join("store.db");

        let probe = LockProbe::start(&store_run_dir);
        let (run_status_stop, run_status_handle) = spawn_status_poller(&mac, &store_run, &probe);
        let mut cmd = mac.run_cmd(&store_run, &mac.sys(), &FeedInputs::default(), false);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("failed to spawn immunity run");
        let sampler = Sampler::start(child.id());
        let status = wait_measured(&mut child, timeout, &sampler)
            .unwrap_or_else(|| panic!("immunity run timed out on {size_mib} MiB backlog"));
        let run_usage = sampler.finish();
        let lock_held = probe.finish();
        run_status_stop.store(true, Ordering::Relaxed);
        let (run_status_ok, run_status_times, run_status_said) = run_status_handle.join().unwrap();
        assert!(
            status.success(),
            "immunity run failed on {size_mib} MiB backlog: {status:?}"
        );
        if !run_status_ok {
            status_failed.push(format!("run over {size_mib} MiB"));
        }
        read_whole(
            format!("run over {size_mib} MiB"),
            &store_run,
            written_bytes,
        );

        let (run_db_bytes, run_wal_bytes) = store_sizes(&store_run);
        let (run_st_med, run_st_max) = median_and_worst(&run_status_times);
        run_peaks.push(run_usage.peak_footprint_bytes);
        total_usage.accumulate(run_usage);

        figs.write(&json!({
            "case": "log_left_unread",
            "kind": "run",
            "item": format!("{size_mib} MiB run"),
            "mode": mode_name(),
            "size_mib": size_mib,
            "runner": "run",
            "backlog_bytes": written_bytes,
            "backlog_lines": written_lines,
            "wall_ms": run_usage.wall_ms,
            "user_ms": run_usage.user_ms,
            "sys_ms": run_usage.sys_ms,
            "curr_footprint_bytes": run_usage.curr_footprint_bytes,
            "peak_footprint_bytes": run_usage.peak_footprint_bytes,
            "disk_read_bytes": run_usage.disk_read_bytes,
            "disk_write_bytes": run_usage.disk_write_bytes,
            "store_bytes": run_db_bytes,
            "wal_bytes": run_wal_bytes,
            "status_count": run_status_times.len(),
            "status_ok": run_status_ok,
            "status_median_ms": run_st_med,
            "status_worst_ms": run_st_max,
            "status_said": run_status_said,
            "lock_held_ms": lock_held.0,
            "lock_max_span_ms": lock_held.1,
            "lock_held_by_stage_ms": lock_held.2,
            "note": format!(
                "lines={written_lines} status(n={} med={run_st_med}ms max={run_st_max}ms {})",
                run_status_times.len(),
                if run_status_ok { "ok" } else { "ERR" }
            ),
        }));

        // (b) Fresh store: `immunity watch` started on the unread backlog until caught up.
        let store_watch_dir = mac.scratch.join("store-watch");
        fs::create_dir_all(&store_watch_dir).unwrap();
        let store_watch = store_watch_dir.join("store.db");

        let probe = LockProbe::start(&store_watch_dir);
        let (watch_status_stop, watch_status_handle) =
            spawn_status_poller(&mac, &store_watch, &probe);
        let mut watcher =
            StandWatcher::start(mac.watch_cmd(&store_watch, &mac.sys(), events_every, false));
        let w_sampler = Sampler::start(watcher.pid());
        let ready = watcher.wait_lock_ready(&store_watch_dir, timeout);
        let at_end = ready && read_to(&store_watch, written_bytes);
        let watch_usage = w_sampler.finish();
        let lock_held = probe.finish();
        watch_status_stop.store(true, Ordering::Relaxed);
        let (watch_status_ok, watch_status_times, watch_status_said) =
            watch_status_handle.join().unwrap();
        let _ = watcher.stop(Duration::from_secs(15));
        assert!(
            at_end,
            "watcher stopped at byte {} of {written_bytes} of a {size_mib} MiB backlog",
            frontier(&store_watch)
        );
        if !watch_status_ok {
            status_failed.push(format!("watcher over {size_mib} MiB"));
        }

        let (watch_db_bytes, watch_wal_bytes) = store_sizes(&store_watch);
        last_store_sizes = (watch_db_bytes, watch_wal_bytes);
        let (w_st_med, w_st_max) = median_and_worst(&watch_status_times);
        watch_peaks.push(watch_usage.peak_footprint_bytes);
        total_usage.accumulate(watch_usage);

        figs.write(&json!({
            "case": "log_left_unread",
            "kind": "run",
            "item": format!("{size_mib} MiB watch"),
            "mode": mode_name(),
            "size_mib": size_mib,
            "runner": "watch",
            "backlog_bytes": written_bytes,
            "backlog_lines": written_lines,
            "wall_ms": watch_usage.wall_ms,
            "user_ms": watch_usage.user_ms,
            "sys_ms": watch_usage.sys_ms,
            "curr_footprint_bytes": watch_usage.curr_footprint_bytes,
            "peak_footprint_bytes": watch_usage.peak_footprint_bytes,
            "disk_read_bytes": watch_usage.disk_read_bytes,
            "disk_write_bytes": watch_usage.disk_write_bytes,
            "store_bytes": watch_db_bytes,
            "wal_bytes": watch_wal_bytes,
            "status_count": watch_status_times.len(),
            "status_ok": watch_status_ok,
            "status_median_ms": w_st_med,
            "status_worst_ms": w_st_max,
            "status_said": watch_status_said,
            "lock_held_ms": lock_held.0,
            "lock_max_span_ms": lock_held.1,
            "lock_held_by_stage_ms": lock_held.2,
            "note": format!(
                "lines={written_lines} status(n={} med={w_st_med}ms max={w_st_max}ms {})",
                watch_status_times.len(),
                if watch_status_ok { "ok" } else { "ERR" }
            ),
        }));
    }

    // (c) Concluded store with unread backlog spread over four files.
    {
        let size_mib = sizes_mib[2];
        let mac = StandMac::new("stand-backlog-concluded");
        mac.install_event_level();
        let init_line = benign_exec_line(1, &common::utc_iso(now_secs()), 4000, 1, 1);
        fs::write(mac.log_dir().join("exec-20261207T00.jsonl"), &init_line).unwrap();
        mac.run_ok(&FeedInputs::default());

        let target = size_mib << 20;
        let (written_bytes, written_lines, _) =
            write_backlog_parts(&mac.log_dir(), target, target / 4, 1, 1);
        let probe = LockProbe::start(&mac.store_dir());
        let (st_stop, st_handle) = spawn_status_poller(&mac, &mac.store(), &probe);
        let mut cmd = mac.run_cmd(&mac.store(), &mac.sys(), &FeedInputs::default(), false);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("failed to spawn concluded immunity run");
        let sampler = Sampler::start(child.id());
        let status =
            wait_measured(&mut child, timeout, &sampler).expect("concluded immunity run timed out");
        let usage = sampler.finish();
        let lock_held = probe.finish();
        st_stop.store(true, Ordering::Relaxed);
        let (st_ok, st_times, st_said) = st_handle.join().unwrap();
        assert!(
            status.success(),
            "concluded immunity run failed: {status:?}"
        );
        if !st_ok {
            status_failed.push("the check of a concluded store".to_string());
        }
        let there = written_bytes + init_line.len() as u64;
        read_whole("a concluded store".to_string(), &mac.store(), there);
        let (db_bytes, wal_bytes) = store_sizes(&mac.store());
        let (st_med, st_max) = median_and_worst(&st_times);
        total_usage.accumulate(usage);

        figs.write(&json!({
            "case": "log_left_unread",
            "kind": "run",
            "item": format!("{size_mib} MiB concluded"),
            "mode": mode_name(),
            "size_mib": size_mib,
            "runner": "run_concluded",
            "files": 4,
            "backlog_bytes": written_bytes,
            "backlog_lines": written_lines,
            "wall_ms": usage.wall_ms,
            "user_ms": usage.user_ms,
            "sys_ms": usage.sys_ms,
            "curr_footprint_bytes": usage.curr_footprint_bytes,
            "peak_footprint_bytes": usage.peak_footprint_bytes,
            "disk_read_bytes": usage.disk_read_bytes,
            "disk_write_bytes": usage.disk_write_bytes,
            "store_bytes": db_bytes,
            "wal_bytes": wal_bytes,
            "status_count": st_times.len(),
            "status_ok": st_ok,
            "status_median_ms": st_med,
            "status_worst_ms": st_max,
            "status_said": st_said,
            "lock_held_ms": lock_held.0,
            "lock_max_span_ms": lock_held.1,
            "lock_held_by_stage_ms": lock_held.2,
            "note": format!(
                "lines={written_lines} files=4 status(n={} med={st_med}ms max={st_max}ms {})",
                st_times.len(),
                if st_ok { "ok" } else { "ERR" }
            ),
        }));
    }

    // (d) Matches whose parents carry ~16 KiB arguments.
    {
        let size_mib = if is_small() {
            sizes_mib[2]
        } else {
            sizes_mib[0]
        };
        let mac = StandMac::new("stand-backlog-long-parent");
        mac.install_event_level();
        let (written_bytes, written_lines) =
            write_long_parent_backlog(&mac.log_dir(), size_mib << 20);
        let probe = LockProbe::start(&mac.store_dir());
        let (st_stop, st_handle) = spawn_status_poller(&mac, &mac.store(), &probe);
        let mut cmd = mac.run_cmd(&mac.store(), &mac.sys(), &FeedInputs::default(), false);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = cmd
            .spawn()
            .expect("failed to spawn long-parent immunity run");
        let sampler = Sampler::start(child.id());
        let status = wait_measured(&mut child, timeout, &sampler)
            .expect("long-parent immunity run timed out");
        let usage = sampler.finish();
        let lock_held = probe.finish();
        st_stop.store(true, Ordering::Relaxed);
        let (st_ok, st_times, st_said) = st_handle.join().unwrap();
        assert!(
            status.success(),
            "long-parent immunity run failed: {status:?}"
        );
        if !st_ok {
            status_failed.push("the check of long parents".to_string());
        }
        read_whole("long parents".to_string(), &mac.store(), written_bytes);
        let conn = Connection::open_with_flags(mac.store(), OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("open long-parent store");
        let with_parent_args: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM rule_evidence WHERE parent_args IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(with_parent_args > 0, "expected evidence with parent_args");
        let (db_bytes, wal_bytes) = store_sizes(&mac.store());
        let (st_med, st_max) = median_and_worst(&st_times);
        total_usage.accumulate(usage);

        figs.write(&json!({
            "case": "log_left_unread",
            "kind": "run",
            "item": format!("{size_mib} MiB long-parent"),
            "mode": mode_name(),
            "size_mib": size_mib,
            "runner": "run_long_parent",
            "backlog_bytes": written_bytes,
            "backlog_lines": written_lines,
            "wall_ms": usage.wall_ms,
            "user_ms": usage.user_ms,
            "sys_ms": usage.sys_ms,
            "curr_footprint_bytes": usage.curr_footprint_bytes,
            "peak_footprint_bytes": usage.peak_footprint_bytes,
            "disk_read_bytes": usage.disk_read_bytes,
            "disk_write_bytes": usage.disk_write_bytes,
            "store_bytes": db_bytes,
            "wal_bytes": wal_bytes,
            "status_count": st_times.len(),
            "status_ok": st_ok,
            "status_median_ms": st_med,
            "status_worst_ms": st_max,
            "status_said": st_said,
            "lock_held_ms": lock_held.0,
            "lock_max_span_ms": lock_held.1,
            "lock_held_by_stage_ms": lock_held.2,
            "note": format!(
                "lines={written_lines} ev={with_parent_args} status(n={} med={st_med}ms max={st_max}ms {})",
                st_times.len(),
                if st_ok { "ok" } else { "ERR" }
            ),
        }));
    }

    let ratio = |peaks: &[u64]| -> f64 {
        if peaks[0] == 0 {
            1.0
        } else {
            peaks[peaks.len() - 1] as f64 / peaks[0] as f64
        }
    };
    let grows = |peaks: &[u64]| -> bool {
        let first = peaks[0];
        let last = peaks[peaks.len() - 1];
        last > first + (8 << 20) && (last as f64) > (first as f64) * 1.25
    };
    let run_ratio = ratio(&run_peaks);
    let watch_ratio = ratio(&watch_peaks);
    let run_grows = grows(&run_peaks);
    let watch_grows = grows(&watch_peaks);

    figs.write(&json!({
        "case": "log_left_unread",
        "kind": "summary",
        "item": "footprint growth",
        "mode": mode_name(),
        "wall_ms": case_t0.elapsed().as_millis() as u64,
        "user_ms": total_usage.user_ms,
        "sys_ms": total_usage.sys_ms,
        "curr_footprint_bytes": total_usage.curr_footprint_bytes,
        "peak_footprint_bytes": total_usage.peak_footprint_bytes,
        "disk_read_bytes": total_usage.disk_read_bytes,
        "disk_write_bytes": total_usage.disk_write_bytes,
        "store_bytes": last_store_sizes.0,
        "wal_bytes": last_store_sizes.1,
        "run_peak_grows": run_grows,
        "watch_peak_grows": watch_grows,
        "run_peak_ratio": (run_ratio * 100.0).round() / 100.0,
        "watch_peak_ratio": (watch_ratio * 100.0).round() / 100.0,
        "note": format!(
            "peak grows? run={} ({run_ratio:.2}x) watch={} ({watch_ratio:.2}x)",
            if run_grows { "yes" } else { "no" },
            if watch_grows { "yes" } else { "no" },
        ),
    }));

    assert!(
        status_failed.is_empty(),
        "a status failed during: {status_failed:?}"
    );
    assert!(
        not_read.is_empty(),
        "checks that ended before the log's end: {not_read:?}"
    );
}

type StatusPoll = (bool, Vec<u64>, Vec<Value>);

/// Asks for the status every second and gives `probe` the stage it says. So the lock's held time
/// by stage is no finer than that second, and a watcher's, which is in no stage, is all `none`.
fn spawn_status_poller(
    mac: &StandMac,
    store: &Path,
    probe: &LockProbe,
) -> (Arc<AtomicBool>, std::thread::JoinHandle<StatusPoll>) {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let home = mac.home();
    let store = store.to_path_buf();
    let stage = Arc::clone(&probe.stage);
    let handle = std::thread::spawn(move || {
        let mut all_ok = true;
        let mut times = Vec::new();
        let mut said = Vec::new();
        while !stop_bg.load(Ordering::Relaxed) {
            let t0 = Instant::now();
            let out = std::process::Command::new(env!("CARGO_BIN_EXE_immunity"))
                .env("HOME", &home)
                .current_dir(&home)
                .args([
                    "status",
                    "--system-root",
                    common::NO_SYSTEM_ROOT,
                    "--json",
                    "--store",
                ])
                .arg(&store)
                .output()
                .unwrap();
            let ms = t0.elapsed().as_millis() as u64;
            let ok = out.status.success();
            all_ok &= ok;
            times.push(ms);
            let parsed: Option<Value> = serde_json::from_slice(&out.stdout).ok();
            if let Some(v) = &parsed {
                *stage.lock().unwrap() = v["check_stage"].as_str().unwrap_or("none").to_string();
            }
            said.push(match &parsed {
                Some(v) => json!({
                    "ok": ok,
                    "ms": ms,
                    "running": v["running"],
                    "check_stage": v["check_stage"],
                    "headline": v["headline"],
                    "event_state": v["event_level"]["state"],
                    "evaluator_state": v["event_level"]["evaluator_state"],
                }),
                None => json!({
                    "ok": ok,
                    "ms": ms,
                    "parse_error": true,
                }),
            });
            // Sleep until ~1 s after this call began, waking early if stopped.
            let next = t0 + Duration::from_secs(1);
            while !stop_bg.load(Ordering::Relaxed) && Instant::now() < next {
                std::thread::sleep(Duration::from_millis(25));
            }
        }
        (all_ok, times, said)
    });
    (stop, handle)
}

// ---------------------------------------------------------------------------
// Case 4: The lock under a check
// ---------------------------------------------------------------------------

/// Question: For how long does a repeat check hold the store, and how late is a match that
/// arrives meanwhile?
#[test]
#[ignore]
fn lock_under_check() {
    let (
        projects_per_eco,
        pkgs_per_project,
        npm_advs,
        crates_advs,
        pypi_advs,
        kev_entries,
        min_checks,
        target_store_bytes,
        events_every,
        check_timeout,
    ): (
        usize,
        usize,
        usize,
        usize,
        usize,
        usize,
        usize,
        u64,
        u64,
        Duration,
    ) = if is_small() {
        (1, 60, 300, 100, 100, 5, 4, 0, 1, Duration::from_secs(60))
    } else {
        (
            5,
            800,
            12_000,
            3_000,
            3_000,
            20,
            16,
            90 << 20,
            2,
            Duration::from_secs(300),
        )
    };
    let case_t0 = Instant::now();

    let mac = StandMac::new("stand-lock");
    mac.install_event_level();
    let log_path = mac.log_dir().join("exec-20261207T00.jsonl");
    let init_iso = common::utc_iso(now_secs());
    let mut seq: u64 = 1;
    let first_line = benign_exec_line(seq, &init_iso, 6000, 1, 1);
    fs::write(&log_path, &first_line).unwrap();
    let mut log_offset = first_line.len() as u64;

    let feeds_dir = mac.scratch.join("feeds");
    fs::create_dir_all(&feeds_dir).unwrap();
    let matched_per_eco = (pkgs_per_project / 4).min(150);
    let feeds = FeedInputs {
        threats: Some(write_kev_file(&feeds_dir.join("kev.json"), kev_entries)),
        crates: Some(build_osv_zip(
            &feeds_dir,
            "crates.zip",
            "crates.io",
            "INV-CRATE",
            "crate-pkg",
            crates_advs,
            matched_per_eco,
        )),
        npm: Some(build_osv_zip(
            &feeds_dir,
            "npm.zip",
            "npm",
            "INV-NPM",
            "npm-pkg",
            npm_advs,
            matched_per_eco,
        )),
        pypi: Some(build_osv_zip(
            &feeds_dir,
            "pypi.zip",
            "PyPI",
            "INV-PYPI",
            "pypi-pkg",
            pypi_advs,
            matched_per_eco,
        )),
    };

    // Build invented checkouts across npm, Cargo, and PyPI.
    let mut npm_sets: Vec<Vec<(String, String)>> = (0..projects_per_eco)
        .map(|_| {
            (0..pkgs_per_project)
                .map(|i| (format!("npm-pkg-{i:04}"), "1.2.0".to_string()))
                .collect()
        })
        .collect();
    let mut cargo_sets: Vec<Vec<(String, String)>> = (0..projects_per_eco)
        .map(|_| {
            (0..pkgs_per_project)
                .map(|i| (format!("crate-pkg-{i:04}"), "1.2.0".to_string()))
                .collect()
        })
        .collect();
    let mut pypi_sets: Vec<Vec<(String, String)>> = (0..projects_per_eco)
        .map(|_| {
            (0..pkgs_per_project)
                .map(|i| (format!("pypi-pkg-{i:04}"), "1.2.0".to_string()))
                .collect()
        })
        .collect();

    let write_all_lockfiles = |npm: &[Vec<(String, String)>],
                               cargo: &[Vec<(String, String)>],
                               pypi: &[Vec<(String, String)>]| {
        for (p, pkgs) in npm.iter().enumerate() {
            write_npm_lock(&mac.home().join(format!("dev/npm-{p}")), pkgs);
        }
        for (p, pkgs) in cargo.iter().enumerate() {
            write_cargo_lock(&mac.home().join(format!("dev/cargo-{p}")), pkgs);
        }
        for (p, pkgs) in pypi.iter().enumerate() {
            write_uv_lock(&mac.home().join(format!("dev/pypi-{p}")), pkgs);
        }
    };

    let bump_quarter = |round: usize,
                        npm: &mut [Vec<(String, String)>],
                        cargo: &mut [Vec<(String, String)>],
                        pypi: &mut [Vec<(String, String)>]| {
        let minor = (round % 9) + 1;
        let patch = (round / 9) % 10;
        let next_ver = format!("1.{minor}.{patch}");
        for sets in [npm, cargo, pypi] {
            for pkgs in sets.iter_mut() {
                for (i, (_, ver)) in pkgs.iter_mut().enumerate() {
                    if i % 4 == round % 4 {
                        *ver = next_ver.clone();
                    }
                }
            }
        }
    };

    write_all_lockfiles(&npm_sets, &cargo_sets, &pypi_sets);

    // Age the store with at least `min_checks` finished checks (and up to 28 if still under
    // target_store_bytes in full mode).
    let max_checks = min_checks.max(28);
    let mut checks_done = 0usize;
    for round in 0..max_checks {
        if round > 0 {
            bump_quarter(round, &mut npm_sets, &mut cargo_sets, &mut pypi_sets);
            write_all_lockfiles(&npm_sets, &cargo_sets, &pypi_sets);
        }
        mac.run_ok(&feeds);
        checks_done += 1;
        let (db, wal) = store_sizes(&mac.store());
        if checks_done >= min_checks && db + wal >= target_store_bytes {
            break;
        }
    }

    let mut figs = Figures::create("lock_under_check");
    let mut total_usage = Usage::default();
    let mut summary_notes = Vec::new();

    for (cond_idx, (label, utility_qos, with_busy)) in
        [("normal", false, false), ("utility+busy", true, true)]
            .into_iter()
            .enumerate()
    {
        // Bump a share of package versions so this repeat check parses lockfiles and writes.
        bump_quarter(
            checks_done + cond_idx + 1,
            &mut npm_sets,
            &mut cargo_sets,
            &mut pypi_sets,
        );
        write_all_lockfiles(&npm_sets, &cargo_sets, &pypi_sets);

        // Start busy loops ONLY for the utility+busy condition; dropped immediately after.
        let busy = with_busy.then(BusyLoops::start_per_core);
        let busy_cores = busy.as_ref().map_or(0, BusyLoops::count);

        let mut watcher =
            StandWatcher::start(mac.watch_cmd(&mac.store(), &mac.sys(), events_every, utility_qos));
        watcher.wait_ready(&mac.store_dir(), Duration::from_secs(60));
        // Ensure watcher is not holding the run lock before starting the measured check.
        let dir_probe = File::open(mac.store_dir()).unwrap();
        let settle_end = Instant::now() + Duration::from_secs(15);
        while run_lock_held(&dir_probe) && Instant::now() < settle_end {
            std::thread::sleep(Duration::from_millis(10));
        }

        let watch_sampler = Sampler::start(watcher.pid());

        // Non-blocking run-lock probe every 5 ms on `store_dir` (`flock` in `src/store.rs`).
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

        // Cheap stage observer via `immunity status --json` while the check runs.
        let stage_stop = Arc::new(AtomicBool::new(false));
        let stage_stop_bg = Arc::clone(&stage_stop);
        let stage_home = mac.home();
        let stage_store = mac.store();
        let stage_handle = std::thread::spawn(move || {
            let mut stages: Vec<String> = Vec::new();
            let mut samples: usize = 0;
            while !stage_stop_bg.load(Ordering::Relaxed) {
                let out = std::process::Command::new(env!("CARGO_BIN_EXE_immunity"))
                    .env("HOME", &stage_home)
                    .current_dir(&stage_home)
                    .args([
                        "status",
                        "--system-root",
                        common::NO_SYSTEM_ROOT,
                        "--json",
                        "--store",
                    ])
                    .arg(&stage_store)
                    .output()
                    .unwrap();
                samples += 1;
                if out.status.success()
                    && let Ok(v) = serde_json::from_slice::<Value>(&out.stdout)
                    && v["running"].as_bool() == Some(true)
                    && let Some(st) = v["check_stage"].as_str()
                    && stages.last().map(String::as_str) != Some(st)
                {
                    stages.push(st.to_string());
                }
                std::thread::sleep(Duration::from_millis(80));
            }
            (stages, samples)
        });

        // Start the measured repeat check.
        let check_t0 = Instant::now();
        let mut cmd = mac.run_cmd(&mac.store(), &mac.sys(), &feeds, utility_qos);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut run_child = cmd.spawn().expect("failed to spawn measured immunity run");
        let run_sampler = Sampler::start(run_child.id());

        // Append one matching event line and measure when its match reaches `rule_line`.
        seq += 1;
        let match_offset = log_offset;
        let match_line = matching_exec_line(
            seq,
            &common::utc_iso(now_secs()),
            7000 + cond_idx as u64,
            1,
            1,
        );
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .unwrap();
        // The watcher uses the same directory lock. Only the measured run also holds
        // a check file, marked store_held after it takes the directory lock.
        let checks = mac.store_dir().join("feeds");
        let wait_lock_end = Instant::now() + check_timeout;
        let check = loop {
            if run_child.try_wait().unwrap().is_some() || Instant::now() >= wait_lock_end {
                break None;
            }
            let active = fs::read_dir(&checks).unwrap().find_map(|entry| {
                let entry = entry.unwrap();
                if !entry.file_name().to_string_lossy().starts_with("check-") {
                    return None;
                }
                let note = fs::read_to_string(entry.path()).ok()?;
                if !note.ends_with("\nstore_held") {
                    return None;
                }
                let file = File::open(entry.path()).ok()?;
                run_lock_held(&file).then_some(file)
            });
            if active.is_some() && run_lock_held(&dir_probe) {
                break active;
            }
            std::thread::sleep(Duration::from_millis(2));
        };
        f.write_all(match_line.as_bytes()).unwrap();
        f.flush().unwrap();
        let lock_held_at_append =
            check.as_ref().is_some_and(run_lock_held) && run_lock_held(&dir_probe);
        log_offset += match_line.len() as u64;
        let append_at = Instant::now();

        let match_lateness = Arc::new(AtomicU64::new(u64::MAX));
        let match_lateness_bg = Arc::clone(&match_lateness);
        let match_store = mac.store();
        let match_handle = std::thread::spawn(move || {
            let conn = Connection::open_with_flags(&match_store, OpenFlags::SQLITE_OPEN_READ_ONLY)
                .expect("open store read-only for match wait");
            let _ = conn.busy_timeout(Duration::from_millis(50));
            let deadline = Instant::now() + check_timeout + Duration::from_secs(30);
            while Instant::now() < deadline {
                let found: bool = conn
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM rule_line WHERE offset = ?1)",
                        [match_offset as i64],
                        |r| r.get(0),
                    )
                    .unwrap_or(false);
                if found {
                    match_lateness_bg
                        .store(append_at.elapsed().as_millis() as u64, Ordering::Release);
                    return true;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            false
        });

        let status = wait_measured(&mut run_child, check_timeout, &run_sampler)
            .unwrap_or_else(|| panic!("measured check ({label}) timed out"));
        let check_wall_ms = check_t0.elapsed().as_millis() as u64;
        let run_usage = run_sampler.finish();

        probe_stop.store(true, Ordering::Relaxed);
        stage_stop.store(true, Ordering::Relaxed);
        let (lock_held_ms, lock_max_span_ms) = probe_handle.join().unwrap();
        let (stages, status_samples) = stage_handle.join().unwrap();
        let match_seen = match_handle.join().unwrap();
        let match_lateness_ms = if match_seen {
            match_lateness.load(Ordering::Acquire)
        } else {
            0
        };

        let watch_usage = watch_sampler.finish();
        let _ = watcher.stop(Duration::from_secs(15));
        // Stop busy loops immediately before assertions or next iteration.
        if let Some(b) = busy {
            b.stop();
        }

        assert!(
            status.success(),
            "measured check ({label}) failed with {status:?}"
        );
        assert!(
            lock_held_at_append,
            "run lock did not surround the matching event write ({label})"
        );
        assert!(
            match_seen,
            "matching line never appeared in store ({label})"
        );

        let (store_bytes, wal_bytes) = store_sizes(&mac.store());
        total_usage.accumulate(run_usage);

        let stages_str = if stages.is_empty() {
            "-".to_string()
        } else {
            stages.join("->")
        };
        summary_notes.push(format!(
            "{label}: lock={lock_held_ms}ms match={match_lateness_ms}ms"
        ));

        figs.write(&json!({
            "case": "lock_under_check",
            "kind": "run",
            "item": label,
            "mode": mode_name(),
            "condition": if with_busy { "utility_busy" } else { "normal" },
            "busy_cores": busy_cores,
            "wall_ms": check_wall_ms,
            "check_wall_ms": check_wall_ms,
            "lock_held_ms": lock_held_ms,
            "lock_held_at_append": lock_held_at_append,
            "lock_max_span_ms": lock_max_span_ms,
            "match_lateness_ms": match_lateness_ms,
            "match_seen": match_seen,
            "stages": stages,
            "status_samples": status_samples,
            "user_ms": run_usage.user_ms,
            "sys_ms": run_usage.sys_ms,
            "curr_footprint_bytes": run_usage.curr_footprint_bytes,
            "peak_footprint_bytes": run_usage.peak_footprint_bytes,
            "disk_read_bytes": run_usage.disk_read_bytes,
            "disk_write_bytes": run_usage.disk_write_bytes,
            "watcher_user_ms": watch_usage.user_ms,
            "watcher_sys_ms": watch_usage.sys_ms,
            "watcher_peak_footprint_bytes": watch_usage.peak_footprint_bytes,
            "store_bytes": store_bytes,
            "wal_bytes": wal_bytes,
            "note": format!(
                "lock={lock_held_ms}ms(max={lock_max_span_ms}ms) match={match_lateness_ms}ms stages={stages_str}"
            ),
        }));
    }

    let (store_bytes, wal_bytes) = store_sizes(&mac.store());
    figs.write(&json!({
        "case": "lock_under_check",
        "kind": "summary",
        "item": format!("aged ({checks_done} checks)"),
        "mode": mode_name(),
        "checks_to_age": checks_done,
        "wall_ms": case_t0.elapsed().as_millis() as u64,
        "user_ms": total_usage.user_ms,
        "sys_ms": total_usage.sys_ms,
        "curr_footprint_bytes": total_usage.curr_footprint_bytes,
        "peak_footprint_bytes": total_usage.peak_footprint_bytes,
        "disk_read_bytes": total_usage.disk_read_bytes,
        "disk_write_bytes": total_usage.disk_write_bytes,
        "store_bytes": store_bytes,
        "wal_bytes": wal_bytes,
        "note": summary_notes.join("; "),
    }));
}

// ---------------------------------------------------------------------------
// Case 5: The sensor under load
// ---------------------------------------------------------------------------

/// Question: When the Mac is so busy that the filter gets a small share of a processor, does
/// what eslogger holds for it stay bounded, is the log level again once the load is gone, and
/// is every line counted?
///
/// The path is the collector's own: collect.sh, immunity-filter and rotatelogs, fed by a
/// stand-in for eslogger (`tests/hard/sensor.rs`) that never waits for its reader, and a
/// stand-in for launchd that stops it when collect.sh asks and starts collect.sh again when it
/// ends. Three phases: calm, load (busy processes, many for each core) and relief. The case ends
/// with what the filter's bound promises, after every figure is written.
#[test]
#[ignore]
fn sensor_under_load() {
    let p = sensor::Params::read();
    let mut figs = Figures::create(p.case_name());
    let dir = common::Scratch::new("stand-sensor");
    let launchd = Launchd::start(&dir, p.rate, p.queue_limit, p.utility);
    let recorder = Recorder::start(&launchd);

    let first = recorder.next();
    let mut base = first;
    let mut busy: Option<BusyLoops> = None;
    let mut phases: Vec<PhaseStats> = Vec::new();
    for (name, limit) in [("calm", p.calm), ("load", p.load), ("relief", p.relief)] {
        if name == "load" {
            busy = Some(BusyLoops::start(p.busy_per_core));
        } else if let Some(b) = busy.take() {
            b.stop();
        }
        let mut phase = PhaseStats::new(name, base, busy.as_ref().map_or(0, BusyLoops::count));
        loop {
            let s = recorder.next();
            let over = phase.add(s, &p, limit);
            figs.write(&second_line(&p, &phase, &s, first.at));
            if over {
                break;
            }
        }
        figs.write(&phase.line(&p));
        base = phase.last;
        phases.push(phase);
    }
    if let Some(b) = busy.take() {
        b.stop();
    }
    let last = base;
    let mut tally = recorder.finish();
    let (root, log) = (launchd.root.clone(), launchd.log.clone());
    let Supervised {
        sensor,
        collector,
        ends,
    } = launchd.finish();
    let sensor_end = sensor.finish();
    let last_end = collector.map(|c| c.finish());
    tally.update();
    // What the core's reader counts in the log: every line written is read as a program start,
    // and each restart of the filter is one loss of unknown size for program starts and one for
    // file events.
    let read = sensor::read_by_the_core(&root);
    let reader_starts = read["program_starts"]["since_check"].as_u64();
    let reader_lost = read["lost"]["since_check"].as_u64();
    let reader_unknown = read["unknown_losses"]["since_check"].as_u64();
    let reader_file_unknown = read["file_events"]["unknown_losses"]["since_check"].as_u64();

    let phase = |name: &str| phases.iter().find(|ph| ph.name == name);
    let made = sensor_end.counts.lines_made;
    let line_bytes = sensor_end.counts.line_bytes();
    let run_secs = last.at.saturating_duration_since(first.at).as_secs_f64();
    let rate_reached =
        (last.counts.lines_made - first.counts.lines_made) as f64 / run_secs.max(1e-3);
    // The bound on what the sensor holds, as the seconds of lines at the rate asked that fill it.
    let behind = (sensor::shipped("HELD_MIB") << 20) / (p.rate * line_bytes).max(1);
    let bound_secs = behind + sensor::SLACK_SECS;
    let bound_ms = bound_secs as i64 * 1000;
    let held_bound = p.rate * bound_secs * line_bytes;
    let restarts = ends.len() as u64;
    let made_by_run = &sensor_end.runs;
    let logged = sensor::runs_in_log(&log);
    let last_written: Vec<u64> = logged.iter().map(|r| r.last).collect();
    let written = tally.lines;
    // Each run that ended, ended as the filter ends it past its bound: collect.sh exits with
    // rotatelogs's 0 and nothing said, and the log holds that run and the one after it. How far
    // behind the last line of such a run was written is a figure and not a promise: the bound
    // is on memory, and the filter measures this whole process, where the sensor's lines wait
    // beside the test's own memory. The last run is ended by the stand, with status 0 and
    // nothing said.
    let own_end = |(code, said): &sensor::RunEnd| *code == Some(0) && said.is_empty();
    let ended_delays_ms: Vec<Option<i64>> = logged
        .iter()
        .take(ends.len())
        .map(|r| r.last_delay_micros().map(|us| us / 1_000))
        .collect();
    let ended_logged = logged.len() == ends.len() + 1;
    let whole = sensor_end.write_error.is_none()
        && ends.iter().all(own_end)
        && ended_logged
        && last_end
            .as_ref()
            .is_some_and(|(code, said)| *code == Some(0) && said.is_empty());
    let held_peak = phases.iter().map(|ph| ph.held_peak).max();
    let delay_peak = phases.iter().filter_map(|ph| ph.delay_peak_ms).max();
    let relief_after = phase("relief").and_then(|ph| ph.level_after);
    let held_ok = held_peak.is_some_and(|h| h < held_bound);
    let delay_ok = delay_peak.is_some_and(|d| d < bound_ms);
    let relief_ok = relief_after.is_some();
    // Every line made is accounted for, by what the reader counts. A run of the sensor numbers
    // its lines from 1, and the filter writes every line it reads up to the last it wrote. The
    // lines of a run that ended, after the last it wrote (left in the pipe or held by the sensor
    // when the run ended), and the lines made while no run was on, are covered by the reader's
    // loss of unknown size at the next run. The lines of the last run after the last it wrote
    // are only those the sensor still held when the stand stopped it, after the log was level.
    // The reader's losses of unknown size equal the restarts, for program starts and for file
    // events both.
    let tails: Vec<u64> = made_by_run
        .iter()
        .zip(&last_written)
        .map(|(m, w)| m.saturating_sub(*w))
        .collect();
    let (covered_by_restarts, tail_at_end) = match tails.split_last() {
        Some((end, before)) => (before.iter().sum::<u64>(), *end),
        None => (0, 0),
    };
    let unseen = sensor_end.counts.lines_unseen;
    let dropped_at_restarts = sensor_end.counts.lines_dropped;
    let made_in_runs: u64 = made_by_run.iter().sum();
    let counted = made_by_run.len() as u64 == restarts + 1
        && logged.len() == made_by_run.len()
        && made_in_runs + unseen == made
        && reader_starts == Some(written)
        && reader_lost == Some(0)
        && reader_unknown == Some(restarts)
        && reader_file_unknown == Some(restarts)
        && tail_at_end == sensor_end.lines_dropped
        && written + covered_by_restarts + unseen + tail_at_end == made;
    let passed = whole && held_ok && delay_ok && relief_ok && counted;
    let relief_words = match (relief_after, phase("relief")) {
        (Some(after), _) => format!("level {:.1}s after the load", after.as_secs_f64()),
        (None, Some(ph)) => format!(
            "not level {:.1}s after the load (ended by {})",
            ph.elapsed().as_secs_f64(),
            ph.ended_by
        ),
        (None, None) => "not reached".to_string(),
    };
    let peaks = |pick: fn(&PhaseStats) -> Value| -> Value {
        phases
            .iter()
            .map(|ph| (ph.name.to_string(), pick(ph)))
            .collect::<serde_json::Map<String, Value>>()
            .into()
    };
    let none = || "-".to_string();
    let figures = format!(
        "the sensor held up to {} bytes against a bound of {held_bound} ({bound_secs} s of lines \
         at {} lines a second of {line_bytes} bytes), the log's delay reached {} ms against \
         {bound_ms} ms, and relief was {relief_words}; the filter had {:.1} % of a processor under \
         load; \
         collect.sh was started again {restarts} times (last-line delays {ended_delays_ms:?} ms); \
         lines made {made}: written {written}, past the last line a run that \
         ended wrote {covered_by_restarts} (of them dropped by the sensor at a restart \
         {dropped_at_restarts}), held by the sensor when the stand stopped {}, made while no \
         sensor ran {unseen}; the reader read {} starts ({} lost) and counted {} / {} losses of \
         unknown size (starts / files); runs made {made_by_run:?} and wrote up to {last_written:?}",
        held_peak.map_or_else(none, |h| h.to_string()),
        p.rate,
        delay_peak.map_or_else(none, |d| d.to_string()),
        phase("load").map_or(0.0, |ph| ph.filter_share() * 100.0),
        sensor_end.lines_dropped,
        reader_starts.map_or_else(none, |n| n.to_string()),
        reader_lost.map_or_else(none, |n| n.to_string()),
        reader_unknown.map_or_else(none, |n| n.to_string()),
        reader_file_unknown.map_or_else(none, |n| n.to_string()),
    );

    // The lines and the runs, apart: one `json!` of all would be too deep for its macro.
    let accounts = json!({
        "restarts": restarts,
        "ended_run_last_delay_ms": ended_delays_ms,
        "ended_logged": ended_logged,
        "lines_made": made,
        "lines_written": written,
        "lines_past_last_written_of_ended_runs": covered_by_restarts,
        "lines_dropped_at_restarts": dropped_at_restarts,
        "lines_dropped_at_end": sensor_end.lines_dropped,
        "bytes_dropped_at_end": sensor_end.bytes_dropped,
        "lines_unseen": unseen,
        "made_by_run": made_by_run,
        "last_written_by_run": last_written,
        "reader_lost": reader_lost,
        "reader_unknown_losses": reader_unknown,
        "reader_file_unknown_losses": reader_file_unknown,
        "reader_program_starts": reader_starts,
        "every_line_counted": counted,
        "sensor_write_error": sensor_end.write_error,
        "run_ends": ends.iter().map(|(code, said)| json!({"code": code, "said": said})).collect::<Vec<_>>(),
        "collector_exit": last_end.as_ref().map(|(code, _)| *code),
        "collector_said": last_end.as_ref().map(|(_, said)| said.clone()),
        "pipeline_whole": whole,
    });
    let mut summary = json!({
        "case": p.case_name(),
        "kind": "summary",
        "item": "summary",
        "mode": mode_name(),
        "filter_class": if p.utility { "utility" } else { "default" },
        "wall_ms": (run_secs * 1000.0) as u64,
        "user_ms": phases.iter().map(|ph| ph.user_ms).sum::<u64>(),
        "sys_ms": phases.iter().map(|ph| ph.sys_ms).sum::<u64>(),
        "peak_footprint_bytes": phases.iter().map(|ph| ph.footprint_peak).max(),
        "cores": std::thread::available_parallelism().map_or(0, usize::from),
        "busy_processes": phase("load").map_or(0, |ph| ph.busy),
        "rate_asked": p.rate,
        "rate_reached": round1(rate_reached),
        "line_bytes": line_bytes,
        "queue_limit_bytes": p.queue_limit,
        "behind_secs": behind,
        "bound_secs": bound_secs,
        "held_bound_bytes": held_bound,
        "held_peak_bytes": peaks(|ph| json!(ph.held_peak)),
        "delay_peak_ms": peaks(|ph| json!(ph.delay_peak_ms)),
        "filter_share": peaks(|ph| json!(sensor::round3(ph.filter_share()))),
        "restarts_by_phase": peaks(|ph| json!(ph.restarts())),
        "ended_by": peaks(|ph| json!(ph.ended_by)),
        "load_held_growth_bytes_per_sec": phase("load").map(|ph| ph.held_growth().round() as i64),
        "relief_level": relief_ok,
        "relief_ms": relief_after.map(|d| d.as_millis() as u64),
        "passed": passed,
        "note": format!(
            "{} held {} (bound {}) load {}/s delay {} (bound {bound_secs}s) relief {relief_words} \
             filter {:.0}% restarts {restarts} written {written} past last {covered_by_restarts} \
             unseen {unseen}",
            if passed { "PASS" } else { "FAIL" },
            held_peak.map_or_else(none, |h| mib(h as f64)),
            mib(held_bound as f64),
            phase("load").map_or_else(none, |ph| mib(ph.held_growth())),
            secs(delay_peak),
            phase("load").map_or(0.0, |ph| ph.filter_share() * 100.0),
        ),
    });
    summary
        .as_object_mut()
        .unwrap()
        .extend(accounts.as_object().unwrap().clone());
    figs.write(&summary);

    assert!(
        whole,
        "a run of collect.sh ended otherwise than by the filter's bound, or the sensor's lines \
         were refused: {:?}; ends: {ends:?}; ended_logged: {ended_logged} ({ended_delays_ms:?} ms); \
         last: {last_end:?}",
        sensor_end.write_error
    );
    assert!(held_ok && delay_ok && relief_ok && counted, "{figures}");
}
