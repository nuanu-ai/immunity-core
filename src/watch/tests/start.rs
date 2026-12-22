//! The watcher's start, its first reading and its marks of progress.

use super::super::*;
use super::{args_in, held, watched_for_a_while};
use rusqlite::Connection;

#[test]
fn a_watcher_keeps_both_trust_readings_of_the_full_check() {
    let dir = crate::common::Scratch::new("watch-trust");
    let (w, folder) = super::checked_with_crontab(&dir, crate::common::CRONTAB.into());
    let readings = || {
        crate::common::open_store(&w.store)
            .query_row(
                "SELECT COUNT(*), SUM(completeness = 'full'), MAX(id)
                 FROM coverage WHERE kind = 'trusted certificates'",
                [],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .unwrap()
    };
    let full = readings();
    assert_eq!((full.0, full.1), (2, 2));
    super::read_now(&w, &folder, None, &mut Default::default());
    assert_eq!(readings(), full);
}

#[test]
fn a_watcher_keeps_the_cron_reading_of_the_full_check() {
    let dir = crate::common::Scratch::new("watch-cron");
    let answer = include_bytes!("../../../tests/answers/crontab/table.out");
    let program = crate::common::crontab_with_table(&dir, answer);
    let (w, folder) = super::checked_with_crontab(&dir, program);
    let coverage = || {
        super::latest_watched(&w.store)
            .into_iter()
            .find(|r| r.1 == watched::CRON_KIND)
            .unwrap()
    };
    let digest = || -> String {
        crate::common::open_store(&w.store)
            .query_row(
                "SELECT object FROM assertion WHERE layer = 'live' AND predicate = 'has_content'
                 AND subject LIKE 'file:machine:mac//private/var/at/tabs/%'",
                [],
                |r| r.get(0),
            )
            .unwrap()
    };
    let full = coverage();
    assert_eq!(full.3, "full");
    let before = digest();
    let table = w.system_root.join("etc/crontab");
    std::fs::write(table, "17 3 * * * example /usr/bin/true\n").unwrap();
    super::read_now(&w, &folder, None, &mut Default::default());
    assert_eq!(digest(), before);
    assert_eq!(coverage(), full);
}

#[test]
fn the_first_reading_drops_the_previous_watchers_failures_even_if_its_clock_was_ahead() {
    for difference in [0, 60] {
        let (dir, lock) = held("watch-restart-failures");
        let mut args = args_in(&dir);
        args.standalone = true;
        let since = crate::figures::now_secs();
        let conn = store::open(&args.store).unwrap();
        for what in [READ, SAMPLED, RESUBSCRIBE, PLACES, EVENTS, FULL_CHECK] {
            conn.execute(
                "INSERT INTO watcher_failed (what, at, detail) VALUES (?1, ?2, 'previous watcher')",
                params![what, since + difference],
            )
            .unwrap();
        }
        let (tx, _rx) = mpsc::channel();
        let (mut w, _) = begin(&args, &lock, (since, STALLED), tx, (1, None)).unwrap();
        assert!(w.read(&Changed::EveryPlace).unwrap().is_some());
        w.heartbeat.read().unwrap();
        w.heartbeat.caught_up().unwrap();
        let current = Lock::read(&dir);
        let failed = watcher::failures(&conn, &current).unwrap();
        assert!(failed.is_empty(), "previous watcher at {difference:+} s");
        assert!(current.live(&failed));
    }
}

#[test]
fn a_busy_store_on_restart_keeps_the_watcher_unready_and_a_retry_drops_only_old_failures() {
    let (dir, lock) = held("watch-restart-busy");
    let mut args = args_in(&dir);
    args.standalone = true;
    let since = crate::figures::now_secs();
    let conn = Connection::open(&args.store).unwrap();
    conn.execute(
        "INSERT INTO watcher_failed (what, at, detail) VALUES (?1, ?2, 'previous watcher')",
        params![READ, since],
    )
    .unwrap();
    conn.execute_batch("BEGIN IMMEDIATE").unwrap();
    let (tx, _rx) = mpsc::channel();
    let (mut w, _) = begin(&args, &lock, (since, STALLED), tx, (1, None)).unwrap();
    assert!(is_skip(&*w.read(&Changed::EveryPlace).unwrap_err()));
    let current = Lock::read(&dir);
    let failures = watcher::failures(&conn, &current).unwrap();
    assert!(!current.live(&failures));
    assert_eq!(
        failures.iter().map(|f| f.what.as_str()).collect::<Vec<_>>(),
        [watcher::STORE]
    );
    conn.execute_batch("ROLLBACK").unwrap();

    // A new failure was also found during subscription, before the first run lock.
    let path = args.home.join("unwatched");
    w.left_unwatched(BTreeMap::from([(path, "invented failure".into())]));
    // The first run lock records the new failure. Later locks leave it alone.
    for _ in 0..2 {
        drop(w.lock().unwrap().unwrap());
        let failed = watcher::failures(&conn, &Lock::read(&dir)).unwrap();
        let kinds: Vec<_> = failed.iter().map(|f| f.what.as_str()).collect();
        assert_eq!(kinds, [PLACES, watcher::STORE]);
    }
    assert!(w.read(&Changed::EveryPlace).unwrap().is_some());
    let failed = watcher::failures(&conn, &Lock::read(&dir)).unwrap();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].what, PLACES);
}

/// A start, and a reading of every place, over many checkouts and a folder with many entries:
/// at least one mark for each checkout and each entry, so that no walk over them, however
/// long, goes without progress.
#[test]
fn a_start_and_a_reading_mark_progress_at_least_once_for_each_checkout_and_each_entry() {
    let dir = crate::common::Scratch::new("watch-marks");
    let home = dir.join("home");
    let (checkouts, entries) = (40_u64, 60_u64);
    for i in 0..checkouts {
        let git = home.join(format!("dev/project-{i:02}/.git"));
        std::fs::create_dir_all(git.join("hooks")).unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    }
    let agents = home.join("Library/LaunchAgents");
    std::fs::create_dir_all(&agents).unwrap();
    for i in 0..entries {
        std::fs::write(
            agents.join(format!("org.example.job-{i:02}.plist")),
            "<plist/>\n",
        )
        .unwrap();
    }
    let (args, folder) = watched_for_a_while(&dir);
    let lock = store::lock_watch(&folder).unwrap().unwrap();
    let (tx, _rx) = mpsc::channel();
    // SAFETY: getppid(2) takes nothing and cannot fail.
    let parent = unsafe { libc::getppid() };
    let (mut w, _) = begin(&args, &lock, (0, STALLED), tx, (parent, None)).unwrap();
    let items = checkouts + entries;
    let started = w.heartbeat.marks.count();
    assert!(started >= items, "{started} marks at the start");
    assert!(w.read(&Changed::EveryPlace).unwrap().is_some());
    let read = w.heartbeat.marks.count() - started;
    assert!(read >= items, "{read} marks in a reading");
}

/// A statement that counts to `n`, some thousands of SQLite's instructions for each thousand.
fn count_to(conn: &Connection, n: i64) {
    conn.query_row(
        "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < ?1)
         SELECT count(*) FROM c",
        [n],
        |_| Ok(()),
    )
    .unwrap();
}

/// A statement SQLite runs on the watcher's thread marks its progress as it runs. The same
/// statement on another thread of the process, the evaluator's, marks nothing.
#[test]
fn a_statement_marks_progress_on_the_watcher_s_thread_alone() {
    let (dir, lock) = held("watch-statement");
    let args = args_in(&dir);
    let (tx, _rx) = mpsc::channel();
    // SAFETY: getppid(2) takes nothing and cannot fail.
    let parent = unsafe { libc::getppid() };
    let (w, _) = begin(&args, &lock, (0, STALLED), tx, (parent, None)).unwrap();
    let marks = &w.heartbeat.marks;
    let conn = store::open(&args.store).unwrap();
    let (before, at) = (marks.count(), marks.last());
    count_to(&conn, 100_000);
    assert!(marks.count() > before + 10);
    assert!(marks.last() > at);
    let (before, at) = (marks.count(), marks.last());
    let store = args.store.clone();
    let other = std::thread::spawn(move || count_to(&store::open(&store).unwrap(), 100_000));
    other.join().unwrap();
    assert_eq!((marks.count(), marks.last()), (before, at));
}

/// Once the watcher is gone, or its start failed, nothing on its thread marks: a later watcher
/// or command on the thread is never taken for it.
#[test]
fn a_watcher_gone_or_whose_start_failed_leaves_no_mark_behind() {
    let (dir, lock) = held("watch-marks-gone");
    let args = args_in(&dir);
    // SAFETY: getppid(2) takes nothing and cannot fail.
    let parent = unsafe { libc::getppid() };
    let (tx, _rx) = mpsc::channel();
    let (w, _) = begin(&args, &lock, (0, STALLED), tx, (parent, None)).unwrap();
    let marks = w.heartbeat.marks.clone();
    drop(w);
    let (before, at) = (marks.count(), marks.last());
    crate::progress::mark(crate::progress::Place::Step);
    count_to(&store::open(&args.store).unwrap(), 100_000);
    assert_eq!((marks.count(), marks.last()), (before, at));

    // A store that is not one: the start fails after its heartbeat began.
    std::fs::write(&args.store, "not a store").unwrap();
    let (tx, _rx) = mpsc::channel();
    assert!(begin(&args, &lock, (0, STALLED), tx, (parent, None)).is_err());
    assert!(crate::progress::handle().is_none());
}

/// A wait for the run lock that another process holds is a wait for something outside, and
/// marks progress as it waits, so a watcher waiting is never taken for one that stalled.
#[test]
fn a_wait_for_the_run_lock_marks_progress_as_it_waits() {
    let (dir, _lock) = held("watch-marks-wait");
    let args = args_in(&dir);
    let _run = store::lock_run(&args.store).unwrap().unwrap();
    let marks = crate::progress::Handle::new();
    crate::progress::set(&marks);
    let before = marks.count();
    let waited = store::lock_run_waiting(&args.store, Duration::from_millis(100)).unwrap();
    crate::progress::clear(&marks);
    assert!(waited.is_none());
    assert!(marks.count() > before + 1);
    assert_eq!(marks.place(), crate::progress::Place::Wait);
}

/// A reading of a place with many thousands of things writes a row for each in statements too
/// short for the store's handler to count. Each row is a mark, so a watcher writing them on a
/// slow disk is never taken for one that stalled.
#[test]
fn a_row_of_a_reading_marks_progress_as_it_is_written() {
    let (dir, _lock) = held("watch-marks-row");
    let args = args_in(&dir);
    let marks = crate::progress::Handle::new();
    crate::progress::set(&marks);
    let mut conn = store::open(&args.store).unwrap();
    let tx = conn.transaction().unwrap();
    store::put_entity(&tx, "machine:mac").unwrap();
    let reading = store::Reading {
        reader: "watched-places",
        scope: "machine:mac",
        kind: "launch agents and daemons",
        run_id: "1900000000-000000000",
        at: 1_900_000_000,
        observed_at: 1_900_000_000,
    };
    let row = store::Statement {
        subject: "file:/Users/example/Library/LaunchAgents/org.example.job.plist".to_string(),
        predicate: "located_on",
        object: "machine:mac".to_string(),
        source_ref: String::new(),
    };
    let before = marks.count();
    store::put_draft(&tx, &reading, "observed", &row).unwrap();
    crate::progress::clear(&marks);
    assert_eq!(marks.count(), before + 1);
    assert_eq!(marks.place(), crate::progress::Place::Row);
}

#[test]
fn only_a_failed_full_check_emits_a_problem() {
    for (case, tag, expected) in [
        (
            "a_full_check_that_failed_stands_in_the_status_with_the_reason_it_printed",
            "watch-check-reason",
            1,
        ),
        (
            "a_full_check_that_committed_and_could_not_read_its_answer_back_is_no_failed_check",
            "watch-check-committed",
            0,
        ),
    ] {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("watch::tests::{case}"),
                "--nocapture",
                "--quiet",
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let lines: Vec<_> = out
            .stdout
            .split(|b| *b == b'\n')
            .filter_map(|line| serde_json::from_slice::<serde_json::Value>(line).ok())
            .collect();
        assert!(lines.iter().any(|line| line["completed"] == tag), "{out:?}");
        let problems = lines
            .iter()
            .filter(|line| line["event"] == "problem" && line["code"] == "full_check_failed")
            .count();
        assert_eq!(problems, expected, "{out:?}");
    }
}
