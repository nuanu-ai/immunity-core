//! Case `log_left_unread` of the hard-conditions stand.

use crate::common;
use crate::env::{
    FeedInputs, LockProbe, StandMac, StandWatcher, benign_exec_line, matching_exec_line, now_secs,
    write_backlog, write_backlog_parts, write_long_parent_backlog,
};
use crate::measure::{
    Figures, Sampler, Usage, is_small, median_and_worst, mode_name, store_sizes, wait_measured,
};
use crate::phase::spawn_stage_poller;
use crate::{frontier, read_to};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Question: What does a backlog cost in memory and time, and does the cost grow with it?
///
/// Judged: each check and each watcher reads the backlog to its end, and every status asked
/// meanwhile answered. The memory and its growth are a measure, written and not judged. Both read
/// in batches of `events::BATCH_BUDGET`, each written before the next is read, but what they keep
/// beside the batch (processes, open steps of sequences) has no bound that a number here could
/// rest on.
#[test]
#[ignore]
pub fn log_left_unread() {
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

        // (e) The store of (a), whose check read this log to its end and concluded: a check that
        // finds ten new program starts, and at the largest size, before it, one that finds none.
        // The new starts are an hour after the log's lines, as on a Mac whose log covers days: of
        // the lines before a new one, only those within the sequence rules' window are judged
        // again. Their parents are the starts the log begins with.
        for new in [0u64, 10] {
            if new == 0 && size_mib != sizes_mib[2] {
                continue;
            }
            let time_iso = common::utc_iso(now_secs() + 3600);
            let mut added = String::new();
            for i in 1..=new {
                let line = if i == new {
                    matching_exec_line
                } else {
                    benign_exec_line
                };
                added += &line(written_lines + i, &time_iso, 1000 + i, 499 + i, 10_000 + i);
            }
            let newest = (fs::read_dir(mac.log_dir()).unwrap())
                .map(|e| e.unwrap().path())
                .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
                .max()
                .unwrap();
            let mut log = fs::OpenOptions::new().append(true).open(newest).unwrap();
            log.write_all(added.as_bytes()).unwrap();

            let which = format!("{size_mib} MiB read, {new} new");
            let probe = LockProbe::start(&store_run_dir);
            let (st_stop, st_handle) = spawn_status_poller(&mac, &store_run, &probe);
            // These checks may end within the status poller's second, so the stage is also asked
            // every 100 ms.
            let (stage_stop, stage_handle) =
                spawn_stage_poller(&mac, &store_run, Arc::clone(&probe.stage));
            let mut cmd = mac.run_cmd(&store_run, &mac.sys(), &FeedInputs::default(), false);
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            let mut child = cmd.spawn().expect("failed to spawn immunity run");
            let sampler = Sampler::start(child.id());
            let status = wait_measured(&mut child, timeout, &sampler)
                .unwrap_or_else(|| panic!("immunity run timed out: {which}"));
            let usage = sampler.finish();
            let lock_held = probe.finish();
            st_stop.store(true, Ordering::Relaxed);
            stage_stop.store(true, Ordering::Relaxed);
            let (st_ok, st_times, st_said) = st_handle.join().unwrap();
            stage_handle.join().unwrap();
            assert!(status.success(), "immunity run failed: {which}: {status:?}");
            if !st_ok {
                status_failed.push(which.clone());
            }
            let there = written_bytes + added.len() as u64;
            read_whole(which.clone(), &store_run, there);
            if new > 0 {
                let found: String =
                    Connection::open_with_flags(&store_run, OpenFlags::SQLITE_OPEN_READ_ONLY)
                        .unwrap()
                        .query_row(
                            "SELECT parent_found FROM rule_line ORDER BY seq DESC LIMIT 1",
                            [],
                            |r| r.get(0),
                        )
                        .unwrap();
                assert_eq!(found, "own_start", "the new start's parent was not placed");
            }
            let (db_bytes, wal_bytes) = store_sizes(&store_run);
            let (st_med, st_max) = median_and_worst(&st_times);
            total_usage.accumulate(usage);

            figs.write(&json!({
                "case": "log_left_unread",
                "kind": "run",
                "item": which,
                "mode": mode_name(),
                "size_mib": size_mib,
                "runner": if new == 0 { "run_read_none_new" } else { "run_read_few_new" },
                "backlog_bytes": added.len(),
                "backlog_lines": new,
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
                    "lines={new} read={written_lines} status(n={} med={st_med}ms max={st_max}ms {})",
                    st_times.len(),
                    if st_ok { "ok" } else { "ERR" }
                ),
            }));
        }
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
