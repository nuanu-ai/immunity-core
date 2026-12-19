//! The marks of progress of a watcher's start and of a reading in its loop.

use super::super::*;
use super::{args_in, held, watched_for_a_while};
use rusqlite::Connection;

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
