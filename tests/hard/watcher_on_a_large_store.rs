//! Case `watcher_on_a_large_store` of the hard-conditions stand.
//!
//! Question: does a watcher started on the store of a Mac checked for a long time, one that
//! holds many checkouts, become ready, and how long do its start and its first reading take?
//!
//! A real check (`immunity run`) reads an invented Mac with `CHECKOUTS` checkouts, each a folder
//! with `.git`, its configuration and its hooks folder, so the store holds each where a check
//! leaves it. One checkout's hooks folder holds `MANY` files, and so does the folder of the
//! user's launch agents, a kind of its own, so one folder the watcher lists and one kind it
//! reads are each as large as on a Mac used for years. Then the facts that check left live are copied, under other scopes and subjects, until
//! the store reaches a size (`grow_live`), as the live facts of a store of years make it large:
//! none of the copies is a checkout or is read by the watcher, so only their number weighs on
//! it. Nothing is read from this Mac.
//!
//! `IMMUNITY_STAND_WATCHER_MIB` sets the size the copies grow the store to (1024), and
//! `IMMUNITY_STAND_WATCHER_KEEP`, a folder, keeps the store there to be read again by hand.
//!
//! While the watcher starts, `immunity status --json` says it is starting or watching, never
//! that no watcher runs. Its time is read against the same command at rest: the copies make this
//! store's watched files thirty times those of the invented Mac, which the status counts, so
//! the status is slow here with no watcher at all.

use crate::env::{FeedInputs, StandMac, StandWatcher};
use crate::measure::{Figures, is_small, store_sizes};
use rusqlite::Connection;
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How many checkouts the invented Mac holds, in both sizes of the stand.
const CHECKOUTS: usize = 1_500;

/// How many files one hooks folder and the folder of launch agents each hold.
const MANY: usize = 10_000;

#[test]
#[ignore]
fn watcher_on_a_large_store_becomes_ready() {
    let small = is_small();
    let target_mib = target_mib();
    let mac = StandMac::new("stand-watcher-large");
    mac.install_event_level();
    fs::File::create(mac.log_dir().join("exec-20261207T00.jsonl")).unwrap();
    for i in 0..CHECKOUTS {
        let git = mac.home().join(format!("dev/project-{i:04}/.git"));
        fs::create_dir_all(git.join("hooks")).unwrap();
        fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(git.join("config"), "[core]\n\tbare = false\n").unwrap();
    }
    let hooks = mac.home().join("dev/project-0000/.git/hooks");
    let agents = mac.home().join("Library/LaunchAgents");
    fs::create_dir_all(&agents).unwrap();
    for i in 0..MANY {
        fs::write(hooks.join(format!("hook-{i:05}")), "#!/bin/sh\n").unwrap();
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
             <key>Label</key><string>org.example.job-{i:05}</string></dict></plist>\n"
        );
        fs::write(agents.join(format!("org.example.job-{i:05}.plist")), plist).unwrap();
    }

    let t0 = Instant::now();
    let out = mac
        .run_cmd(&mac.store(), &mac.sys(), &FeedInputs::default(), false)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let check_ms = t0.elapsed().as_millis() as u64;
    let held = held_checkouts(&mac.store());
    assert!(
        held >= CHECKOUTS as i64,
        "the check placed {held} checkouts"
    );

    let t0 = Instant::now();
    let copies = grow_live(&mac.store(), target_mib << 20);
    let grow_ms = t0.elapsed().as_millis() as u64;
    let (db, wal) = store_sizes(&mac.store());
    assert!(
        db + wal >= target_mib << 20,
        "the store grew to {} bytes, short of {target_mib} MiB",
        db + wal
    );
    let live = live_facts(&mac.store());
    let mut figs = Figures::create("watcher_on_a_large_store");
    figs.write(&json!({
        "case": "watcher_on_a_large_store",
        "item": "store",
        "wall_ms": check_ms + grow_ms,
        "store_bytes": db,
        "wal_bytes": wal,
        "note": format!(
            "one check of {CHECKOUTS} checkouts ({check_ms} ms) holding {held}; its live facts \
             copied {copies} times ({grow_ms} ms), {live} live facts in all"
        ),
    }));
    if let Some(keep) = std::env::var_os("IMMUNITY_STAND_WATCHER_KEEP").map(PathBuf::from) {
        fs::create_dir_all(&keep).unwrap();
        fs::copy(mac.store(), keep.join("store.db")).unwrap();
    }

    // The second of two asks, as the one asked while the watcher starts finds the store read.
    mac.status_json(&mac.store());
    let (ok, rest_ms, _) = mac.status_json(&mac.store());
    assert!(ok, "status answered at rest");

    let limit = Duration::from_secs(if small { 120 } else { 900 });
    let t0 = Instant::now();
    // The stall limit is ten seconds, where a watcher's own is 180: a step of the start or of
    // the first reading that marks no progress for ten seconds ends this watcher here, as it
    // would end a real one on a Mac eighteen times slower. Not less: nothing can mark inside the
    // commit of the first reading, where SQLite moves its log into the store and waits for the
    // disk once, and for this store that took up to 3.7 s in a guest of 4 processors under load.
    let mut cmd = mac.watch_cmd(&mac.store(), &mac.sys(), 10, false);
    cmd.args(["--stall-limit", "10"]);
    let mut watcher = StandWatcher::start(cmd);
    // Once the watcher holds its lock and has said so in the file, it is a watcher that runs.
    let lock = mac.store_dir().join("watch.lock");
    while fs::metadata(&lock).map_or(0, |m| m.len()) == 0 {
        assert!(
            t0.elapsed() < limit,
            "the watcher wrote no lock file in {limit:?}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    // Asked on a thread of its own, so the times of the watcher's lines are not held up by it.
    let (watching_ms, read_ms, ready_ms, status_ms) = std::thread::scope(|s| {
        let status = s.spawn(|| mac.status_json(&mac.store()));
        watcher.wait_for("watching", limit);
        let watching_ms = t0.elapsed().as_millis() as u64;
        watcher.wait_for("read", limit);
        let read_ms = t0.elapsed().as_millis() as u64;
        if !watcher.wait_lock_ready(&mac.store_dir(), limit.saturating_sub(t0.elapsed())) {
            panic!(
                "the watcher did not become ready within {limit:?}, or it ended: {}",
                watcher.said_when_ended()
            );
        }
        let ready_ms = t0.elapsed().as_millis() as u64;
        let (ok, status_ms, status) = status.join().unwrap();
        let status = status.filter(|_| ok).expect("status answered");
        let reasons: Vec<&str> = (status["conditions"].as_array().into_iter().flatten())
            .filter_map(|c| c["reason"].as_str())
            .collect();
        assert!(
            !reasons.contains(&"watcher_off") && !reasons.contains(&"evaluator_no_watcher"),
            "status said no watcher runs while it started: {reasons:?}"
        );
        assert!(
            status.get("watching").is_some() || reasons.contains(&"watcher_starting"),
            "status said neither starting nor watching: {reasons:?}"
        );
        (watching_ms, read_ms, ready_ms, status_ms)
    });
    for (item, ms, note) in [
        (
            "start",
            watching_ms,
            "from its launch to its `watching` line: the store opened, its checkouts read, what \
             to watch derived and the streams started",
        ),
        (
            "first reading",
            read_ms,
            "from its launch to its first `read` line",
        ),
        (
            "ready",
            ready_ms,
            "from its launch to `ready` in its lock file",
        ),
        (
            "status at rest",
            rest_ms,
            "`immunity status --json` before the watcher is started",
        ),
        (
            "status while starting",
            status_ms,
            "`immunity status --json`, asked once the watcher wrote its lock file",
        ),
    ] {
        figs.write(&json!({
            "case": "watcher_on_a_large_store",
            "item": item,
            "wall_ms": ms,
            "note": note,
        }));
    }
    let _ = watcher.stop(Duration::from_secs(30));
}

/// The size the copies of live facts grow the store to, in MiB.
pub(crate) fn target_mib() -> u64 {
    if is_small() {
        32
    } else {
        std::env::var("IMMUNITY_STAND_WATCHER_MIB")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1024u64)
    }
}

/// How many checkouts the store holds live on the invented Mac, the machine `mac`.
fn held_checkouts(store: &Path) -> i64 {
    Connection::open(store)
        .unwrap()
        .query_row(
            "SELECT COUNT(DISTINCT subject) FROM assertion
             WHERE layer = 'live' AND predicate = 'located_on'
               AND subject >= 'checkout:machine:mac/' AND subject < 'checkout:machine:mac0'",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

pub(crate) fn live_facts(store: &Path) -> i64 {
    Connection::open(store)
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM assertion WHERE layer = 'live'",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

/// Copies the live facts the check left, but where a thing is, under a scope and a subject of
/// their own (`~<copy>` after each), below every id the store holds, each copy in a transaction
/// of its own, until the store holds `target` bytes. Returns how many copies were made.
pub(crate) fn grow_live(store: &Path, target: u64) -> i64 {
    let conn = Connection::open(store).unwrap();
    let (low, high): (i64, i64) = conn
        .query_row("SELECT MIN(id), MAX(id) FROM assertion", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    let span = high - low.min(1) + 1;
    let bytes = |conn: &Connection| -> u64 {
        conn.query_row(
            "SELECT page_count * page_size FROM pragma_page_count(), pragma_page_size()",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap() as u64
    };
    // The entities as the check left them, each copy's own made from these.
    conn.execute_batch("CREATE TEMP TABLE checked AS SELECT id, type FROM entity")
        .unwrap();
    let mut copies = 0;
    while bytes(&conn) < target && copies < 10_000 {
        copies += 1;
        let (k, below) = (copies, copies * span);
        let tx = conn.unchecked_transaction().unwrap();
        tx.execute_batch(&format!(
            "INSERT OR IGNORE INTO entity (id, type)
             SELECT id || '~{k}', type FROM temp.checked;
             INSERT INTO assertion (id, layer, subject, predicate, object, reader, scope, kind,
                                    source_ref, basis, observed_at, run_id)
             SELECT id - {below}, 'live', subject || '~{k}', predicate, object, reader,
                    scope || '~{k}', kind, source_ref, basis, observed_at, run_id
             FROM assertion WHERE id > 0 AND layer = 'live' AND predicate != 'located_on';"
        ))
        .unwrap();
        tx.commit().unwrap();
    }
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .unwrap();
    copies
}
