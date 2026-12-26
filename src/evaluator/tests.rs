use super::*;
use crate::common::GIVE_UP;
use std::sync::mpsc;

/// A program start the rule of high level that a search for passwords matches. Its parent is
/// launchd, by its token: a start without a parent token leaves a sequence keyed by the parent
/// not judged, which would be a row of its own.
const HIGH: &str = r#"{"schema_version":1,"version":7,"seq_num":1,"global_seq_num":1,"time":"2026-10-04T00:00:02.000002Z","process":{"executable":{"path":"/bin/zsh"}},"event":{"exec":{"args":["grep","-r","password","."],"cwd":{"path":"/Users/example"},"target":{"executable":{"path":"/usr/bin/grep"},"audit_token":{"pid":402,"euid":501},"parent_audit_token":{"pid":1,"pidversion":1},"ppid":1,"signing_id":"com.apple.grep","team_id":null,"is_platform_binary":true}}}}"#;
/// A program start whose parent is not in the log: rules that read the parent cannot judge it,
/// leaving rows with `not_judged` set and matching no rule.
const NOT_JUDGED: &str = r#"{"schema_version":1,"version":10,"seq_num":1,"global_seq_num":1,"time":"2026-10-04T00:00:02.000002Z","process":{"executable":{"path":"/bin/zsh"},"audit_token":{"pid":402,"euid":501,"pidversion":9402},"start_time":"2026-10-04T00:00:01.900000Z"},"event":{"exec":{"args":["true"],"cwd":{"path":"/Users/example"},"target":{"executable":{"path":"/usr/bin/true"},"audit_token":{"pid":402,"euid":501,"pidversion":9403},"start_time":"2026-10-04T00:00:01.900000Z","parent_audit_token":{"pid":300,"euid":501,"pidversion":9000},"ppid":300,"signing_id":"com.apple.true","team_id":null,"is_platform_binary":true,"codesigning_flags":570522385}}}}"#;
const NAME: &str = "exec-20261004T000013-20261004T000000.jsonl";

/// A store that knows its Mac, and a system root with the collector and an empty log file.
fn scene(tag: &str) -> (crate::common::Scratch, PathBuf, PathBuf) {
    let dir = crate::common::Scratch::new(tag);
    let root = dir.join("root");
    std::fs::create_dir_all(root.join(events::LOG)).unwrap();
    std::fs::create_dir_all(root.join(events::PLIST).parent().unwrap()).unwrap();
    for list in [events::PLIST, events::FILTER_PLIST] {
        std::fs::write(root.join(list), "<plist/>").unwrap();
    }
    std::fs::write(root.join(events::LOG).join(NAME), "").unwrap();
    let store = dir.join("store.db");
    let conn = store::open_or_make(&store).unwrap();
    let mac =
        "INSERT INTO meta (key, value) VALUES ('machine', 'machine:mac'), ('machine_name', 'mac')";
    conn.execute_batch(mac).unwrap();
    (dir, root, store)
}

fn append(root: &Path, line: &str) {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(root.join(events::LOG).join(NAME))
        .unwrap();
    writeln!(f, "{line}").unwrap();
}

fn rows(store: &Path) -> i64 {
    let conn = store::open_read_only(store).unwrap();
    conn.query_row("SELECT COUNT(*) FROM rule_line", [], |r| r.get(0))
        .unwrap()
}

fn match_rows(store: &Path) -> i64 {
    let conn = store::open_read_only(store).unwrap();
    conn.query_row(
        "SELECT COUNT(*) FROM rule_line WHERE not_judged IS NULL",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

fn not_judged_rows(store: &Path) -> i64 {
    let conn = store::open_read_only(store).unwrap();
    conn.query_row(
        "SELECT COUNT(*) FROM rule_line WHERE not_judged IS NOT NULL",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

fn with_seq(line: &str, seq: u64) -> String {
    line.replace("_num\":1,", &format!("_num\":{seq},"))
}

fn wait_turn(e: &Evaluator, after: u64) {
    let t = Instant::now();
    while e.shared.turns.load(Ordering::SeqCst) <= after {
        assert!(
            t.elapsed() < GIVE_UP,
            "evaluator did not finish a turn after {:?}",
            t.elapsed()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn store_id_of(store: &Path) -> String {
    store::id(&store::open_read_only(store).unwrap()).unwrap()
}

/// Starts an evaluator and waits for it to say it caught up.
fn started(store: &Path, root: &Path) -> (Evaluator, mpsc::Receiver<Said>) {
    started_with_group(store, root, GROUP)
}

/// Starts an evaluator with a chosen match-grouping window and waits for it to catch up.
fn started_with_group(
    store: &Path,
    root: &Path,
    group: Duration,
) -> (Evaluator, mpsc::Receiver<Said>) {
    let (tx, rx) = mpsc::channel();
    let e = Evaluator::start_with(
        store.to_path_buf(),
        store_id_of(store),
        root.to_path_buf(),
        Duration::from_secs(10),
        group,
        move |said| tx.send(said).is_ok(),
    )
    .unwrap();
    loop {
        match rx.recv_timeout(GIVE_UP).unwrap() {
            Said::CaughtUp => return (e, rx),
            Said::Marked(Some(why)) => panic!("{why}"),
            _ => {}
        }
    }
}

#[test]
fn a_backlog_past_the_budget_is_concluded_once_it_was_read_to_its_end_and_never_part_way() {
    // A conclusion says the log was read whole: a pass that stopped at its budget writes what
    // it read and reads on, and the conclusion that follows counts every line of the backlog.
    let (dir, root, store) = scene("evaluator-backlog");
    let mut conn = store::open(&store).unwrap();
    let tx = conn.transaction().unwrap();
    store::put_entity(&tx, "machine:mac").unwrap();
    let (now, tidy) = (crate::figures::now_secs(), events::tidy_job(&root));
    events::read(&tx, "events-1", "machine:mac", &root, now, tidy).unwrap();
    tx.commit().unwrap();
    let line = HIGH.replace("password", "nothing");
    let n = events::BATCH_BUDGET as usize / line.len() + 100;
    let backlog: String = (1..=n)
        .map(|i| line.replace("_num\":1,", &format!("_num\":{i},")) + "\n")
        .collect();
    std::fs::write(root.join(events::LOG).join(NAME), backlog).unwrap();
    let (tx, rx) = mpsc::channel();
    let every = Duration::from_secs(10);
    let mut e = Evaluator::start(
        store.clone(),
        store_id_of(&store),
        root.clone(),
        every,
        move |said| tx.send(said).is_ok(),
    )
    .unwrap();
    let read = loop {
        if let Said::Concluded(read) = rx.recv_timeout(GIVE_UP).unwrap() {
            break read;
        }
    };
    assert_eq!((read.starts, read.behind), (n as i64, false));
    e.stop();
    drop(dir);
}

#[test]
fn a_fresh_store_holds_back_part_way_backlog_writes_until_the_log_ends() {
    // Without a prior conclusion in the store, writing part way through a backlog past the
    // budget would record a partial conclusion before the log was read whole.
    let (dir, root, store) = scene("evaluator-holds-back");
    let quiet = HIGH.replace("password", "nothing");
    let n = events::BATCH_BUDGET as usize / quiet.len() + 100;
    let mut backlog = format!("{HIGH}\n");
    for i in 2..=n + 1 {
        backlog.push_str(&quiet.replace("_num\":1,", &format!("_num\":{i},")));
        backlog.push('\n');
    }
    backlog.push_str(&HIGH.replace("_num\":1,", &format!("_num\":{},", n + 2)));
    backlog.push('\n');
    std::fs::write(root.join(events::LOG).join(NAME), backlog).unwrap();
    let (tx, rx) = mpsc::channel();
    let every = Duration::from_secs(10);
    let mut e = Evaluator::start(
        store.clone(),
        store_id_of(&store),
        root.clone(),
        every,
        move |said| tx.send(said).is_ok(),
    )
    .unwrap();
    let read = loop {
        if let Said::Concluded(read) = rx.recv_timeout(GIVE_UP).unwrap() {
            break read;
        }
    };
    assert_eq!((read.starts, read.behind), ((n + 2) as i64, false));
    let conn = store::open_read_only(&store).unwrap();
    let writes: i64 = conn
        .query_row(
            "SELECT COUNT(DISTINCT run_id) FROM journal WHERE entry = 'matched'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(writes, 1);
    e.stop();
    drop(dir);
}

#[test]
fn a_registration_made_before_a_read_is_woken_by_a_line_written_after_it() {
    // The evaluator registers for the file the collector writes, then reads it to its end,
    // then waits: a line written between the read and the wait wakes it at once, never only
    // at the tick. A file made in the folder wakes it as the folder.
    let (dir, root, _) = scene("evaluator-wake");
    let kq = Kqueue::new().unwrap();
    let mut watch = Watched::default();
    let folder = root.join(events::LOG);
    watch.register(&kq, &folder, Some(NAME));
    append(&root, HIGH);
    let t = Instant::now();
    assert!(matches!(kq.wait(Duration::from_secs(5)), Woken::File));
    assert!(t.elapsed() < Duration::from_secs(4));
    std::fs::write(
        folder.join("exec-20261004T000013-20261004T010000.jsonl"),
        "",
    )
    .unwrap();
    assert!(matches!(kq.wait(Duration::from_secs(5)), Woken::Folder));
    // Nothing written: the wait lasts its time and says so.
    assert!(matches!(kq.wait(Duration::from_millis(50)), Woken::Nothing));
    drop(dir);
}

#[test]
fn a_match_is_in_the_store_within_the_promise_of_its_line_and_the_evaluator_stops_when_asked() {
    // A line is known within the tick at most; with the wake, in milliseconds, even in a log
    // whose file the collector has not written a line to yet. Asked
    // to stop, the thread ends between two transactions and is joined.
    let (dir, root, store) = scene("evaluator-match");
    let (mut e, _rx) = started(&store, &root);
    assert_eq!(rows(&store), 0);
    let t = Instant::now();
    append(&root, HIGH);
    // Half the tick: a row that waited for the tick, and not for the wake, is late.
    while rows(&store) == 0 {
        assert!(t.elapsed() < TICK / 2, "no row after {:?}", t.elapsed());
        std::thread::sleep(Duration::from_millis(5));
    }
    println!("a match recorded {:?} after its line", t.elapsed());
    let t = Instant::now();
    e.stop();
    assert!(e.finished());
    assert!(
        t.elapsed() < TICK + Duration::from_secs(1),
        "{:?}",
        t.elapsed()
    );
    drop(dir);
}

#[test]
fn lines_that_match_nothing_are_written_as_read_within_about_a_second_not_at_the_conclusion() {
    // How far it read is written about once a second (`IDLE`) while lines come that match
    // nothing, so an answer does not take the evaluator for one that stalled.
    let (dir, root, store) = scene("evaluator-idle");
    let (mut e, _rx) = started(&store, &root);
    let offset = || -> i64 {
        let conn = store::open_read_only(&store).unwrap();
        conn.query_row("SELECT COALESCE(MAX(offset), 0) FROM event_file", [], |r| {
            r.get(0)
        })
        .unwrap()
    };
    let before = offset();
    append(&root, &HIGH.replace("password", "nothing"));
    let t = Instant::now();
    while offset() == before {
        assert!(
            t.elapsed() < IDLE * 3,
            "not written after {:?}",
            t.elapsed()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(rows(&store), 0);
    e.stop();
    drop(dir);
}

#[test]
fn a_command_under_the_run_lock_is_never_refused_while_the_evaluator_writes() {
    // The evaluator holds the run lock for one write at a time, so a command waiting for it gets
    // it between two writes, however many lines come. On a busy Mac one write can outlast
    // `LOCK_WAIT`: a command is then refused, and that is no lock kept between two writes.
    let (dir, root, store) = scene("evaluator-run-lock");
    let (mut e, _rx) = started(&store, &root);
    // Hold the SQLite writer until we see the evaluator take the run lock.
    // Otherwise every command could finish before the evaluator even starts.
    let writer = rusqlite::Connection::open(&store).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    append(&root, HIGH);
    let start = Instant::now();
    loop {
        let folder = std::fs::File::open(store::home(&store)).unwrap();
        match folder.try_lock_shared() {
            Err(std::fs::TryLockError::WouldBlock) => break,
            Err(err) => panic!("{err}"),
            Ok(()) => drop(folder),
        }
        assert!(
            start.elapsed() < GIVE_UP,
            "the evaluator never took the run lock"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(writer);
    for n in 0..200u32 {
        append(&root, &with_seq(HIGH, u64::from(n + 2)));
        let begun = Instant::now();
        loop {
            let before = e.shared.attempts.load(Ordering::SeqCst);
            let wrote = store::write::<_, Box<dyn std::error::Error>>(
                &store,
                store::LOCK_WAIT,
                store::open,
                |tx| {
                    tx.execute(
                        "INSERT OR REPLACE INTO meta (key, value) VALUES ('example', ?1)",
                        [n],
                    )?;
                    Ok(())
                },
            );
            let Err(why) = wrote else { break };
            let writes = e.shared.attempts.load(Ordering::SeqCst) - before;
            assert!(
                writes <= 1 && begun.elapsed() < GIVE_UP,
                "{n}: {why:?} after {writes} writes"
            );
        }
    }
    e.stop();
    assert!(rows(&store) > 0);
    drop(dir);
}

#[test]
fn the_evaluator_writes_nothing_while_another_holds_the_run_lock_and_writes_once_it_is_let_go() {
    // Nothing is written to the store outside the run lock: a full check, which holds it for
    // its whole length, never has a write of the evaluator inside it, so the rows a check
    // keeps are those of its own run (`store::kept_from`). Meanwhile the evaluator waits,
    // and says so.
    let (dir, root, store) = scene("evaluator-held");
    let (mut e, _rx) = started(&store, &root);
    let held = store::lock_run(&store).unwrap().unwrap();
    append(&root, HIGH);
    let t = Instant::now();
    while e.shared.since(&e.shared.waiting).is_none() {
        assert!(t.elapsed() < GIVE_UP, "it never waited");
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(rows(&store), 0);
    drop(held);
    let t = Instant::now();
    while rows(&store) == 0 {
        assert!(t.elapsed() < GIVE_UP, "no row after the lock was let go");
        std::thread::sleep(Duration::from_millis(5));
    }
    e.stop();
    drop(dir);
}

#[test]
fn a_finding_is_about_the_mac_of_the_store_written_to_also_a_store_put_in_place_of_another() {
    // The Mac a finding is about is read in the transaction that writes it: a store put in
    // place of the one the evaluator started on, of another Mac, is written about its own.
    let (dir, root, store) = scene("evaluator-swap");
    let (mut e, _rx) = started(&store, &root);
    let held = store::lock_run(&store).unwrap().unwrap();
    let fresh = dir.join("fresh.db");
    let old = rusqlite::Connection::open(&store).unwrap();
    old.execute("VACUUM INTO ?1", [fresh.to_str().unwrap()])
        .unwrap();
    let new = rusqlite::Connection::open(&fresh).unwrap();
    // `VACUUM INTO` writes a file in the rollback journal's mode.
    new.pragma_update(None, "journal_mode", "wal").unwrap();
    new.execute(
        "UPDATE meta SET value = 'machine:willow' WHERE key = 'machine'",
        [],
    )
    .unwrap();
    drop(new);
    old.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    drop(old);
    std::fs::rename(&fresh, &store).unwrap();
    drop(held);
    append(&root, HIGH);
    let t = Instant::now();
    let about = || -> Option<String> {
        let conn = store::open_read_only(&store).ok()?;
        conn.query_row("SELECT about FROM finding", [], |r| r.get(0))
            .ok()
    };
    while about().is_none() {
        assert!(t.elapsed() < GIVE_UP, "no finding");
        std::thread::sleep(Duration::from_millis(5));
    }
    let about = about().unwrap();
    assert!(about.contains("machine:willow"), "{about}");
    e.stop();
    drop(dir);
}

fn ago(d: Duration) -> Instant {
    Instant::now().checked_sub(d).unwrap()
}

/// An evaluator with no thread, started at `started`, that advanced `advanced` after that
/// and has waited for the run lock since `waiting` after it, if it waits.
fn of(started: Instant, advanced: Duration, waiting: Option<Duration>) -> Evaluator {
    let shared = Arc::new(Shared {
        stop: AtomicBool::new(false),
        stopping: Mutex::new(false),
        wake: Condvar::new(),
        store_replaced: AtomicBool::new(false),
        advanced: AtomicU64::new(advanced.as_millis() as u64 + 1),
        waiting: AtomicU64::new(waiting.map_or(0, |w| w.as_millis() as u64 + 1)),
        held: AtomicU64::new(0),
        started,
        attempts: AtomicU64::new(0),
        turns: AtomicU64::new(0),
        for_a_match: AtomicU64::new(0),
        stop_on_hold_back: AtomicBool::new(false),
    });
    Evaluator {
        handle: None,
        shared,
        id: 1,
    }
}

#[test]
fn a_write_that_got_the_run_lock_after_a_long_wait_is_not_stalled() {
    // Behind a full check the evaluator waits for longer than three conclusions. Once it
    // holds the lock it has moved: the watcher, which asks every second, must not say
    // `events_stalled` while that write is under way.
    let (dir, root, store) = scene("evaluator-lock-got");
    let every = Duration::from_secs(10);
    // It last advanced 100 seconds ago and has waited for the lock since.
    let e = of(
        ago(Duration::from_secs(4000)),
        Duration::from_secs(3900),
        Some(Duration::from_secs(3900)),
    );
    let mut reader = open(&store, &root).unwrap();
    let attempt = try_write(
        &store,
        &store_id_of(&store),
        &mut reader,
        crate::figures::now_secs(),
        "events-1",
        false,
        &e.shared,
    );
    assert!(matches!(attempt, Attempt::Done(_)));
    assert!(!e.stalled(every));
    drop(dir);
}

#[test]
fn an_evaluator_that_has_not_advanced_for_three_conclusions_or_waited_past_a_check_is_stalled() {
    let every = Duration::from_secs(10);
    let start = ago(Duration::from_secs(4000));
    // It advanced 29 seconds ago, then 31.
    assert!(!of(start, Duration::from_secs(3971), None).stalled(every));
    assert!(of(start, Duration::from_secs(3969), None).stalled(every));
    // It waits for the run lock: stalled only past the time a check may take.
    let limit = crate::watcher::CHECK_LIMIT.as_secs();
    let waiting = |s: u64| Some(Duration::from_secs(4000 - s));
    assert!(!of(start, Duration::ZERO, waiting(limit - 60)).stalled(every));
    assert!(of(start, Duration::ZERO, waiting(limit + 60)).stalled(every));
}

/// Waits until `done`, for as long as a Mac under load may need.
fn wait_until(what: &str, done: impl Fn() -> bool) {
    let t = Instant::now();
    while !done() {
        assert!(t.elapsed() < GIVE_UP, "{what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn an_evaluator_with_nothing_left_to_write_is_not_stalled_however_long_ago_it_last_wrote() {
    let (dir, root, store) = scene("evaluator-idle-advances");
    let (tx, rx) = mpsc::channel();
    // No conclusion comes due after the first, so no write marks it as advanced meanwhile.
    let mut e = Evaluator::start(
        store.clone(),
        store_id_of(&store),
        root,
        Duration::from_secs(3600),
        move |said| tx.send(said).is_ok(),
    )
    .unwrap();
    while !matches!(
        rx.recv_timeout(Duration::from_secs(60)).unwrap(),
        Said::CaughtUp
    ) {}
    let (wrote, caught_up) = (e.shared.attempts.load(Ordering::SeqCst), Instant::now());
    // Past three conclusions of a second, and the second after a write.
    wait_until("time", || caught_up.elapsed() > Duration::from_millis(4200));
    let turns = e.shared.turns.load(Ordering::SeqCst);
    wait_until("no turn", || e.shared.turns.load(Ordering::SeqCst) > turns);
    assert!(!e.stalled(Duration::from_secs(1)));
    assert_eq!(e.shared.attempts.load(Ordering::SeqCst), wrote);
    e.stop();
    drop(dir);
}

#[test]
fn an_evaluator_that_cannot_write_what_it_read_is_stalled_after_three_conclusions_not_before() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, root, store) = scene("evaluator-owes-stalled");
    let (mut e, rx) = started(&store, &root);
    let set_mode = |m| {
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(m)).unwrap();
    };
    set_mode(0o444);
    append(&root, HIGH);
    while !matches!(
        rx.recv_timeout(Duration::from_secs(60)).unwrap(),
        Said::Marked(Some(_))
    ) {}
    let tried = e.shared.attempts.load(Ordering::SeqCst);
    let advanced = e.shared.advanced.load(Ordering::SeqCst);
    assert!(!e.stalled(Duration::from_secs(20)));
    // Two more tries, one and three seconds after the first: a try that fails is no advance.
    // While a try is under way `stalled` asks how long it waits for the run lock instead.
    wait_until("no further tries", || {
        e.shared.attempts.load(Ordering::SeqCst) >= tried + 2
    });
    wait_until("not stalled", || e.stalled(Duration::from_millis(900)));
    assert_eq!(e.shared.advanced.load(Ordering::SeqCst), advanced);
    e.stop();
    set_mode(0o644);
    drop(dir);
}

#[test]
fn an_evaluator_stops_without_writing_when_the_store_id_changes() {
    let (dir, root, store) = scene("evaluator-new-store-id");
    let (mut e, _rx) = started(&store, &root);
    wait_turn(&e, 0);
    let attempts_before = e.shared.attempts.load(Ordering::SeqCst);
    let held = store::lock_run(&store).unwrap().unwrap();
    // Replace the store with a brand-new store that has a different store_id.
    let replacement = dir.join("replacement.db");
    let new_conn = store::open_or_make(&replacement).unwrap();
    let new_id = store::id(&new_conn).unwrap();
    drop(new_conn);
    for end in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{end}", store.display()));
        let src = format!("{}{end}", replacement.display());
        if std::path::Path::new(&src).exists() {
            std::fs::rename(&src, format!("{}{end}", store.display())).unwrap();
        }
    }
    drop(held);
    append(&root, HIGH);
    let t = Instant::now();
    while !e.store_replaced() {
        assert!(
            t.elapsed() < GIVE_UP,
            "evaluator did not notice new store_id"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    e.stop();
    // Nothing was written into the new store, and the stop did not try a second write.
    assert_eq!(
        e.shared.attempts.load(Ordering::SeqCst),
        attempts_before + 1
    );
    let conn = store::open_read_only(&store).unwrap();
    assert_eq!(store::id(&conn).unwrap(), new_id);
    let findings: i64 = conn
        .query_row("SELECT COUNT(*) FROM finding", [], |r| r.get(0))
        .unwrap();
    assert_eq!(findings, 0);
    assert_eq!(rows(&store), 0);
    let files: i64 = conn
        .query_row("SELECT COUNT(*) FROM event_file", [], |r| r.get(0))
        .unwrap();
    assert_eq!(files, 0);
    drop(dir);
}

#[test]
fn retry_delay_doubles_with_each_failure_up_to_the_ceiling() {
    let got: Vec<Duration> = (0..9).map(|n| retry_delay(n, TICK, RETRY_MAX)).collect();
    assert_eq!(
        got,
        [1, 2, 4, 8, 16, 32, 60, 60, 60].map(Duration::from_secs)
    );
    assert_eq!(retry_delay(u32::MAX, TICK, RETRY_MAX), RETRY_MAX);
}

#[test]
fn a_failing_store_retries_on_a_growing_delay_despite_arriving_lines_stops_at_once_and_writes_once_on_recovery()
 {
    use crate::contract::v1;
    use std::os::unix::fs::PermissionsExt;

    let (dir, root, store) = scene("evaluator-backoff");
    // Seed a finished check and current feeds so `immunity status` starts calm and any change
    // to `InPart` / `Evaluator` comes solely from the evaluator falling behind.
    {
        let now = crate::figures::now_secs();
        let modified = crate::figures::iso(now);
        let mut conn = store::open(&store).unwrap();
        let tx = conn.transaction().unwrap();
        store::put_entity(&tx, "machine:mac").unwrap();
        for feed in crate::osv::FEEDS {
            tx.execute(
                "INSERT INTO feed_reading (source, run_id, at, outcome, entries)
                 VALUES (?1, 'run-1', ?2, 'read', 1)",
                rusqlite::params![feed.source, now],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO advisory (source, id, modified, kind, summary, severity, cvss,
                     aliases, cwe_ids, first_run, first_seen_at, written_run, written_at)
                 VALUES (?1, 'GHSA-0000-0000-0001', ?2, 'vulnerability', 'invented', 'LOW',
                     '[]', '[]', '[]', 'run-1', ?3, 'run-1', ?3)",
                rusqlite::params![feed.source, modified, now],
            )
            .unwrap();
        }
        store::journal_note(&tx, now, "run-1", "run_started", "").unwrap();
        store::journal_note(&tx, now, "run-1", "run_finished", "").unwrap();
        tx.commit().unwrap();
    }
    let (mut e, rx) = started(&store, &root);

    // Hold a live watcher lock naming this evaluator and system root, as a running watcher
    // does, so `immunity status` and `immunity matches` judge this evaluator directly.
    let _watch_lock = store::lock_watch(&dir).unwrap().unwrap();
    std::fs::write(
        dir.join(store::WATCH_LOCK),
        format!(
            "{}\nheartbeat {} {}\nready",
            crate::figures::now_secs(),
            e.id(),
            root.display()
        ),
    )
    .unwrap();

    let base_attempts = e.shared.attempts.load(Ordering::SeqCst);

    // Make the store refuse writes while keeping read-only queries possible.
    let set_mode = |m| {
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(m)).unwrap();
    };
    set_mode(0o444);

    // Append one matching line, then keep appending quiet lines steadily while the store
    // refuses writes: arriving lines must not cut the growing retry delay short.
    let quiet = HIGH.replace("password", "nothing");
    append(&root, HIGH);
    // Wait for the first failing attempt to be reported (bounded).
    let t_fail = Instant::now();
    loop {
        assert!(
            t_fail.elapsed() < GIVE_UP,
            "evaluator never reported write failure"
        );
        if matches!(
            rx.recv_timeout(Duration::from_millis(50)),
            Ok(Said::Marked(Some(_)))
        ) {
            break;
        }
    }

    let start = Instant::now();
    let mut seq = 2u64;
    while start.elapsed() < Duration::from_millis(2200) {
        append(
            &root,
            &quiet.replace("_num\":1,", &format!("_num\":{seq},")),
        );
        seq += 1;
        std::thread::sleep(Duration::from_millis(25));
    }
    // In ~2.2 s with delays of 1 s then 2 s, at most 2 (or 3 with scheduling jitter) attempts
    // can have run, even though ~80+ lines arrived in that time.
    let during_failure = e.shared.attempts.load(Ordering::SeqCst) - base_attempts;
    assert!(
        (2..=3).contains(&during_failure),
        "expected 2..=3 attempts during 2.2 s backoff, got {during_failure} with {seq} lines"
    );
    assert_eq!(rows(&store), 0);

    // While it waits on the backoff delay with unread lines, past the watcher's own bound, both `immunity status` and
    // `immunity matches` report the evaluator as behind (`not_advancing`), never current.
    let late = crate::figures::now_secs() + 40;
    let status = crate::status_answer(&store, &root, late).unwrap();
    let level = status.event_level.as_ref().unwrap();
    assert_eq!(
        (level.evaluator_state, level.evaluator_behind),
        (
            Some(v1::EvaluatorState::Behind as i32),
            Some(v1::BehindReason::NotAdvancing as i32)
        )
    );
    assert_eq!(status.headline, v1::Headline::InPart as i32);
    assert!(
        status
            .headline_because
            .contains(&(v1::HeadlineBecause::Evaluator as i32))
    );
    let matched = crate::matches::read_with(
        crate::sigma::Rules::shipped(),
        &crate::matches::MatchesArgs {
            store: store.clone(),
            form: crate::answer::Form::Json,
            after: None,
            limit: crate::matches::LIMIT,
            single: false,
            system_root: root.clone(),
        },
        late,
    )
    .ok()
    .unwrap();
    let evaluated = matched.evaluated.as_ref().unwrap();
    assert_eq!(
        (evaluated.state, evaluated.behind),
        (
            v1::EvaluatorState::Behind as i32,
            v1::BehindReason::NotAdvancing as i32
        )
    );

    // Restore write access: the next retry commits the pending match exactly once and resets
    // the backoff delay.
    set_mode(0o644);
    let t_recover = Instant::now();
    while rows(&store) == 0 {
        assert!(
            t_recover.elapsed() < GIVE_UP,
            "match was not written after writes returned"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    // Give any in-flight work a moment and confirm the match was recorded once, not repeated.
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(rows(&store), 1);

    // After recovery, the delay is back to `TICK` (1 s): a new failure retries after ~1 s
    // rather than ~4 s, and asking the evaluator to stop during the subsequent 2 s wait ends
    // the wait at once.
    let after_recover = e.shared.attempts.load(Ordering::SeqCst);
    set_mode(0o444);
    append(&root, &HIGH.replace("_num\":1,", &format!("_num\":{seq},")));
    let t_second = Instant::now();
    while e.shared.attempts.load(Ordering::SeqCst) < after_recover + 2 {
        assert!(
            t_second.elapsed() < Duration::from_millis(2500),
            "delay did not reset to TICK after success (elapsed {:?})",
            t_second.elapsed()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    // Now it is sleeping in its 2 s wait after the second consecutive failure: stop must end
    // the wait at once, far faster than the 2 s delay.
    let t_stop = Instant::now();
    e.stop();
    assert!(e.finished());
    assert!(
        t_stop.elapsed() < Duration::from_millis(500),
        "stop waited for backoff: {:?}",
        t_stop.elapsed()
    );
    set_mode(0o644);
    drop(dir);
}

#[test]
fn a_log_with_a_line_this_version_cannot_read_is_read_again_on_a_growing_delay_and_is_no_stall() {
    let (_dir, root, store) = scene("evaluator-unreadable-line");
    let (mut e, rx) = started(&store, &root);
    let start = Instant::now();
    append(&root, r#"{"schema_version":99,"seq_num":1}"#);
    let end = Instant::now() + GIVE_UP;
    loop {
        match rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
            Ok(Said::Marked(Some(_))) => break,
            Ok(_) => {}
            Err(_) => panic!("no reading that failed"),
        }
    }
    // The next readings come 1, 3 and 7 seconds after the first, whatever lines arrive meanwhile,
    // on a busy Mac later and never sooner.
    let from = e.shared.attempts.load(Ordering::SeqCst);
    let quiet = HIGH.replace("password", "nothing");
    let mut seq = 2;
    let mut advanced = std::collections::BTreeSet::new();
    let third = loop {
        append(&root, &with_seq(&quiet, seq));
        seq += 1;
        std::thread::sleep(Duration::from_millis(50));
        match e.shared.attempts.load(Ordering::SeqCst) - from {
            0 | 1 => {}
            2 => drop(advanced.insert(e.shared.advanced.load(Ordering::SeqCst))),
            _ => break start.elapsed(),
        }
        assert!(start.elapsed() < GIVE_UP, "no third reading");
    };
    assert!(third >= Duration::from_secs(7), "{third:?}");
    // Before and after the second reading, and then at the turns of the wait of four seconds:
    // the wait is no stall (`Evaluator::stalled`).
    assert!(advanced.len() > 2, "{advanced:?}");
    let conn = store::open_read_only(&store).unwrap();
    let level = events::level(&conn, crate::figures::now_secs()).unwrap();
    assert_eq!(level.unwrap().state, events::FAILED);
    e.stop();
}

#[test]
fn a_log_that_could_not_be_opened_is_tried_again_at_once_however_long_it_was_closed() {
    use std::os::unix::fs::PermissionsExt;
    let (_dir, root, store) = scene("evaluator-closed-log");
    let (mut e, rx) = started(&store, &root);
    let mode = |m| {
        let log = root.join(events::LOG);
        std::fs::set_permissions(log, std::fs::Permissions::from_mode(m)).unwrap();
    };
    let marked = |failed: bool| {
        let end = Instant::now() + GIVE_UP;
        while let Ok(said) = rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
            if matches!(said, Said::Marked(why) if why.is_some() == failed) {
                return;
            }
        }
        panic!("no reading that failed: {failed}");
    };
    mode(0o000);
    marked(true);
    // Five more readings: on a growing delay the fourth alone would come after 15 seconds.
    let (from, start) = (e.shared.attempts.load(Ordering::SeqCst), Instant::now());
    while e.shared.attempts.load(Ordering::SeqCst) < from + 5 {
        assert!(start.elapsed() < Duration::from_secs(14), "it waits longer");
        std::thread::sleep(Duration::from_millis(20));
    }
    mode(0o700);
    marked(false);
    e.stop();
}

#[test]
fn stopping_while_waiting_to_open_a_refused_store_ends_the_wait_at_once() {
    let dir = crate::common::Scratch::new("evaluator-open-stop");
    let root = dir.join("root");
    std::fs::create_dir_all(root.join(events::LOG)).unwrap();
    let missing = dir.join("missing.db");
    let (tx, rx) = mpsc::channel();
    let mut e = Evaluator::start(
        missing,
        "00000000000000000000000000000000".into(),
        root,
        Duration::from_secs(10),
        move |said| tx.send(said).is_ok(),
    )
    .unwrap();
    assert!(matches!(
        rx.recv_timeout(GIVE_UP),
        Ok(Said::Marked(Some(_)))
    ));
    let t = Instant::now();
    e.stop();
    assert!(e.finished());
    assert!(
        t.elapsed() < Duration::from_millis(500),
        "stop waited for retry delay: {:?}",
        t.elapsed()
    );
    drop(dir);
}

#[test]
fn a_start_a_rule_could_not_judge_is_written_without_a_write_of_its_own() {
    // A row for a start a rule could not judge is not a match: it reaches the store with the
    // idle write, and no write is taken for it as for a match. Counted by the path the write
    // took: the clock only bounds how long the test waits for the row.
    let (dir, root, store) = scene("evaluator-not-judged-idle");
    let (mut e, _rx) = started(&store, &root);
    let t = Instant::now();
    append(&root, NOT_JUDGED);
    while not_judged_rows(&store) == 0 {
        assert!(
            t.elapsed() < GIVE_UP,
            "the row not judged was not written after {:?}",
            t.elapsed()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(match_rows(&store), 0);
    assert_eq!(e.shared.for_a_match.load(Ordering::SeqCst), 0);
    e.stop();
    drop(dir);
}

#[test]
fn a_match_is_written_at_once_and_rows_not_judged_that_waited_are_in_the_store_with_it() {
    // After a quiet spell a match is written at once, whether or not rows not judged wait in
    // the batch, and once it is in the store so are they.
    let (dir, root, store) = scene("evaluator-match-with-not-judged");
    let (mut e, _rx) = started(&store, &root);
    let base_turns = e.shared.turns.load(Ordering::SeqCst);
    append(&root, NOT_JUDGED);
    wait_turn(&e, base_turns);
    assert_eq!(e.shared.for_a_match.load(Ordering::SeqCst), 0);
    let t = Instant::now();
    append(&root, &with_seq(HIGH, 2));
    while match_rows(&store) == 0 {
        assert!(
            t.elapsed() < TICK / 2,
            "match was not written at once: {:?}",
            t.elapsed()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(not_judged_rows(&store) > 0);
    assert_eq!(e.shared.for_a_match.load(Ordering::SeqCst), 1);
    e.stop();
    drop(dir);
}

#[test]
fn a_stream_of_starts_not_judged_does_not_put_off_a_match() {
    // Writing a batch of rows not judged must not set `last_match`: a match arriving right
    // after that write is written at once instead of waiting for `GROUP`.
    let (dir, root, store) = scene("evaluator-not-judged-no-delay");
    let (mut e, _rx) = started_with_group(&store, &root, IDLE * 2);
    for seq in 1..=5 {
        append(&root, &with_seq(NOT_JUDGED, seq));
    }
    // The match is appended as soon as the rows are in the store: the evaluator reads it only
    // after that write, and well within the idle time, so only the group can hold it.
    let t_idle = Instant::now();
    while not_judged_rows(&store) == 0 {
        assert!(
            t_idle.elapsed() < GIVE_UP,
            "not_judged batch was not written after {:?}",
            t_idle.elapsed()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(match_rows(&store), 0);
    assert_eq!(e.shared.for_a_match.load(Ordering::SeqCst), 0);
    // The idle write of rows not judged just finished; a match arriving now must write at once.
    let t_match = Instant::now();
    append(&root, &with_seq(HIGH, 6));
    while match_rows(&store) == 0 {
        assert!(
            t_match.elapsed() < TICK / 2,
            "match was put off after rows not judged were written: {:?}",
            t_match.elapsed()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(match_rows(&store), 1);
    e.stop();
    drop(dir);
}

#[test]
fn a_match_that_follows_another_inside_the_group_is_written_when_the_group_ends() {
    // The evaluator wakes for the end of the group: a match read inside it does not wait for
    // the idle write, a second after the last one.
    let (dir, root, store) = scene("evaluator-group-end");
    let group = Duration::from_millis(200);
    let (mut e, _rx) = started_with_group(&store, &root, group);
    let before_first = Instant::now();
    append(&root, &with_seq(HIGH, 1));
    let t = Instant::now();
    while match_rows(&store) == 0 {
        assert!(t.elapsed() < GIVE_UP, "the first match was not written");
        std::thread::sleep(Duration::from_millis(5));
    }
    let t = Instant::now();
    append(&root, &with_seq(HIGH, 2));
    while match_rows(&store) < 2 {
        assert!(
            t.elapsed() < Duration::from_millis(700),
            "the match inside the group waited for the idle write: {:?}",
            t.elapsed()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    // The first commit cannot precede the first append. Measuring from
    // its observation instead could shorten the interval by a poll.
    assert!(
        before_first.elapsed() >= group,
        "second match written too early"
    );
    e.stop();
    drop(dir);
}

#[test]
fn an_evaluator_with_nothing_to_read_sleeps_until_it_is_woken() {
    // With nothing read and nothing owed it waits for the log or the tick, and does not go
    // round: an idle Mac spends nothing on it.
    let (dir, root, store) = scene("evaluator-sleeps");
    let (mut e, _rx) = started(&store, &root);
    wait_turn(&e, 0);
    let before = e.shared.turns.load(Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(300));
    let went = e.shared.turns.load(Ordering::SeqCst) - before;
    assert!(went < 10, "the evaluator went round {went} times in 300 ms");
    e.stop();
    drop(dir);
}

#[test]
fn matches_that_keep_coming_are_grouped_and_written_no_more_often_than_group() {
    // Under sustained matches, writes happen at most once per `GROUP` (50 ms), gathering
    // arriving matches into each transaction while losing none.
    let (dir, root, store) = scene("evaluator-group");
    let (mut e, _rx) = started(&store, &root);
    wait_turn(&e, 0);
    let base = e.shared.attempts.load(Ordering::SeqCst);
    // First match of a quiet spell writes at once and sets `last_match`.
    append(&root, &with_seq(HIGH, 1));
    let t_first = Instant::now();
    while match_rows(&store) == 0 {
        assert!(
            t_first.elapsed() < GIVE_UP,
            "first match was not written: {:?}",
            t_first.elapsed()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let after_first = e.shared.attempts.load(Ordering::SeqCst);
    let burst = Instant::now();
    let mut seq = 2u64;
    while burst.elapsed() < Duration::from_millis(350) {
        append(&root, &with_seq(HIGH, seq));
        append(&root, &with_seq(HIGH, seq + 1));
        seq += 2;
        std::thread::sleep(Duration::from_millis(5));
    }
    let elapsed = burst.elapsed();
    let writes_during = e.shared.attempts.load(Ordering::SeqCst) - after_first;
    // At 50 ms per group, at most one write per 50 ms of the burst (plus slack for boundaries).
    let max_at_50ms = elapsed.as_millis() as u64 / 50 + 2;
    assert!(
        writes_during <= max_at_50ms,
        "expected at most {max_at_50ms} writes in {elapsed:?} at 50 ms grouping, got {writes_during}"
    );
    let sent = (seq - 1) as i64;
    let t_flush = Instant::now();
    while match_rows(&store) < sent {
        assert!(
            t_flush.elapsed() < GIVE_UP,
            "only {}/{sent} matches written after {:?}",
            match_rows(&store),
            t_flush.elapsed()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let total_writes = e.shared.attempts.load(Ordering::SeqCst) - base;
    assert!(
        (total_writes as i64) < sent,
        "expected grouping across {sent} matches, got {total_writes} writes"
    );
    assert_eq!(match_rows(&store), sent);
    e.stop();
    drop(dir);
}

#[test]
fn a_start_a_rule_could_not_judge_that_was_read_is_written_when_the_evaluator_stops() {
    // A start a rule could not judge waits for the idle write; stopping before that write
    // flushes it once without concluding, so removing the log meanwhile leaves a record.
    let (dir, root, store) = scene("evaluator-stop-not-judged");
    let (mut e, rx) = started(&store, &root);
    wait_turn(&e, 0);
    // Drain the startup conclusion so we can confirm the stop write does not conclude.
    while rx.try_recv().is_ok() {}
    let base_turns = e.shared.turns.load(Ordering::SeqCst);
    append(&root, NOT_JUDGED);
    wait_turn(&e, base_turns);
    assert_eq!(not_judged_rows(&store), 0);
    assert_eq!(e.shared.for_a_match.load(Ordering::SeqCst), 0);
    e.stop();
    assert!(not_judged_rows(&store) > 0);
    assert_eq!(match_rows(&store), 0);
    assert_eq!(e.shared.waiting.load(Ordering::SeqCst), 0);
    assert_eq!(e.shared.held.load(Ordering::SeqCst), 0);
    assert!(
        rx.try_recv().is_err(),
        "stop write should not tell or conclude"
    );
    drop(dir);
}

#[test]
fn a_match_that_waited_in_its_group_is_written_when_the_evaluator_stops() {
    // A match read inside a match-grouping window is written at stop with its record row,
    // offset, finding count, evidence and journal entry.
    let (dir, root, store) = scene("evaluator-stop-group");
    let (mut e, _rx) = started_with_group(&store, &root, IDLE * 10);
    wait_turn(&e, 0);
    let t1 = e.shared.turns.load(Ordering::SeqCst);
    append(&root, &with_seq(HIGH, 1));
    wait_turn(&e, t1);
    assert_eq!(match_rows(&store), 1);
    let offset = || -> i64 {
        let conn = store::open_read_only(&store).unwrap();
        conn.query_row("SELECT COALESCE(MAX(offset), 0) FROM event_file", [], |r| {
            r.get(0)
        })
        .unwrap()
    };
    let offset_after_first = offset();
    let t2 = e.shared.turns.load(Ordering::SeqCst);
    append(&root, &with_seq(HIGH, 2));
    wait_turn(&e, t2);
    assert_eq!(match_rows(&store), 1);
    e.stop();
    assert_eq!(match_rows(&store), 2);
    assert!(offset() > offset_after_first);
    let conn = store::open_read_only(&store).unwrap();
    let finding_matches: i64 = conn
        .query_row("SELECT matches FROM rule_finding", [], |r| r.get(0))
        .unwrap();
    let evidence: i64 = conn
        .query_row("SELECT COUNT(*) FROM rule_evidence", [], |r| r.get(0))
        .unwrap();
    let journal: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM journal WHERE entry = 'matched'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!((finding_matches, evidence, journal), (2, 2, 2));
    assert_eq!(e.shared.waiting.load(Ordering::SeqCst), 0);
    assert_eq!(e.shared.held.load(Ordering::SeqCst), 0);
    drop(dir);
}

#[test]
fn the_last_write_at_a_stop_is_stamped_as_the_turn_that_read_and_says_nothing_of_the_evaluator() {
    // A write waits for the run lock for seconds, then the watcher is stopped and the lock is
    // let go. What the last try writes carries the time of the turn that owed it, and leaves
    // the evaluator's own state alone: an old read is not made to look fresh, which would let
    // `immunity status` and `immunity matches` say current with lines unread.
    let (dir, root, store) = scene("evaluator-stop-stamp");
    let (mut e, _rx) = started_with_group(&store, &root, IDLE * 10);
    wait_turn(&e, 0);
    append(&root, &with_seq(HIGH, 1));
    let until = |what: &str, done: &dyn Fn() -> bool| {
        let t = Instant::now();
        while !done() {
            assert!(t.elapsed() < GIVE_UP, "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    // Waited for by its row: a turn that a wake before the line began ends without it.
    until("the first match was not written", &|| {
        match_rows(&store) == 1
    });

    let (locked_tx, locked_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let store_for_lock = store.clone();
    let holder = std::thread::spawn(move || {
        let _held = store::lock_run(&store_for_lock).unwrap().unwrap();
        locked_tx.send(()).unwrap();
        let _ = release_rx.recv_timeout(Duration::from_secs(30));
    });
    locked_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let before = events::evaluator(&store::open_read_only(&store).unwrap()).unwrap();
    assert!(before.is_some());
    append(&root, &with_seq(HIGH, 2));
    until("the loop's write did not wait for the run lock", &|| {
        e.shared.waiting.load(Ordering::SeqCst) != 0
    });
    let waited_from = crate::covered::stamped_run(events::RUN_PREFIX).0;
    std::thread::sleep(Duration::from_secs(2));
    let attempts = e.shared.attempts.load(Ordering::SeqCst);
    e.shared.request_stop();
    until("the last try did not begin", &|| {
        e.shared.attempts.load(Ordering::SeqCst) > attempts
    });
    release_tx.send(()).unwrap();
    holder.join().unwrap();
    e.stop();

    assert_eq!(match_rows(&store), 2, "the last try wrote the match");
    let conn = store::open_read_only(&store).unwrap();
    let evaluated_at: i64 = conn
        .query_row("SELECT evaluated_at FROM event_level", [], |r| r.get(0))
        .unwrap();
    assert!(
        evaluated_at <= waited_from,
        "stamped {evaluated_at}, the write waited from {waited_from}"
    );
    assert_eq!(
        events::evaluator(&conn).unwrap(),
        before,
        "the evaluator's own state is as its loop's last write left it"
    );
    drop(dir);
}

#[test]
fn a_stop_while_the_run_lock_is_held_ends_within_one_lock_wait_and_the_next_evaluator_writes_once()
{
    // When another holds the run lock, a stopping evaluator tries once (one `LOCK_WAIT`),
    // writes nothing and leaves the next evaluator to record those rows once, not twice.
    let (dir, root, store) = scene("evaluator-stop-lock-held");
    let (mut e, _rx) = started_with_group(&store, &root, IDLE * 10);
    wait_turn(&e, 0);
    let t1 = e.shared.turns.load(Ordering::SeqCst);
    append(&root, &with_seq(HIGH, 1));
    wait_turn(&e, t1);
    assert_eq!(match_rows(&store), 1);
    let t2 = e.shared.turns.load(Ordering::SeqCst);
    append(
        &root,
        &format!("{}\n{}", with_seq(HIGH, 2), with_seq(NOT_JUDGED, 3)),
    );
    wait_turn(&e, t2);
    assert_eq!(match_rows(&store), 1);
    assert_eq!(not_judged_rows(&store), 0);

    let (locked_tx, locked_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let store_for_lock = store.clone();
    let holder = std::thread::spawn(move || {
        let _held = store::lock_run(&store_for_lock).unwrap().unwrap();
        locked_tx.send(()).unwrap();
        let _ = release_rx.recv_timeout(store::LOCK_WAIT * 3);
    });
    locked_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    let t_stop = Instant::now();
    e.stop();
    let elapsed = t_stop.elapsed();
    let _ = release_tx.send(());
    holder.join().unwrap();

    assert!(
        elapsed < store::LOCK_WAIT * 2 + Duration::from_millis(500),
        "stop waited longer than wake + one LOCK_WAIT: {elapsed:?}"
    );
    assert_eq!(match_rows(&store), 1);
    assert_eq!(not_judged_rows(&store), 0);
    assert_eq!(e.shared.waiting.load(Ordering::SeqCst), 0);
    assert_eq!(e.shared.held.load(Ordering::SeqCst), 0);

    let (mut e2, _rx2) = started(&store, &root);
    e2.stop();
    assert_eq!(match_rows(&store), 2);
    let nj = not_judged_rows(&store);
    assert!(nj > 0);
    let conn = store::open_read_only(&store).unwrap();
    let distinct_rules: i64 = conn
        .query_row(
            "SELECT COUNT(DISTINCT rule) FROM rule_line WHERE not_judged IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(nj, distinct_rules);
    drop(dir);
}

#[test]
fn a_stop_with_nothing_read_makes_no_write() {
    let (dir, root, store) = scene("evaluator-stop-nothing-read");
    let (mut e, _rx) = started(&store, &root);
    wait_turn(&e, 0);
    let attempts_before = e.shared.attempts.load(Ordering::SeqCst);
    e.stop();
    assert_eq!(e.shared.attempts.load(Ordering::SeqCst), attempts_before);
    assert_eq!(e.shared.waiting.load(Ordering::SeqCst), 0);
    assert_eq!(e.shared.held.load(Ordering::SeqCst), 0);
    drop(dir);
}

#[test]
fn a_stop_whose_last_write_meets_another_store_writes_nothing_into_it() {
    // Even when the store is replaced only after a line was read and before the stop write,
    // the last write checks `store_id` and writes nothing into the new store.
    let (dir, root, store) = scene("evaluator-stop-new-store-id");
    let (mut e, _rx) = started(&store, &root);
    wait_turn(&e, 0);
    let base_turns = e.shared.turns.load(Ordering::SeqCst);
    append(&root, NOT_JUDGED);
    wait_turn(&e, base_turns);
    assert_eq!(not_judged_rows(&store), 0);

    let held = store::lock_run(&store).unwrap().unwrap();
    let replacement = dir.join("replacement.db");
    let new_conn = store::open_or_make(&replacement).unwrap();
    let new_id = store::id(&new_conn).unwrap();
    drop(new_conn);
    for end in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{end}", store.display()));
        let src = format!("{}{end}", replacement.display());
        if std::path::Path::new(&src).exists() {
            std::fs::rename(&src, format!("{}{end}", store.display())).unwrap();
        }
    }
    drop(held);

    e.stop();
    assert!(e.store_replaced());
    let conn = store::open_read_only(&store).unwrap();
    assert_eq!(store::id(&conn).unwrap(), new_id);
    assert_eq!(rows(&store), 0);
    let files: i64 = conn
        .query_row("SELECT COUNT(*) FROM event_file", [], |r| r.get(0))
        .unwrap();
    assert_eq!(files, 0);
    drop(dir);
}

#[test]
fn an_evaluator_holding_back_its_first_pass_has_advanced_and_writes_no_part_of_it_at_a_stop() {
    // On a fresh store with a backlog past the budget, stopping while holding back writes no
    // partial pass into the store. The batch it read is an advance all the same, however long it
    // took, so a first pass over a long log is never taken as stalled.
    let (dir, root, store) = scene("evaluator-stop-holds-back");
    let quiet = HIGH.replace("password", "nothing");
    let n = events::BATCH_BUDGET as usize / quiet.len() + 100;
    let mut backlog = format!("{HIGH}\n");
    for i in 2..=n + 1 {
        backlog.push_str(&quiet.replace("_num\":1,", &format!("_num\":{i},")));
        backlog.push('\n');
    }
    backlog.push_str(&HIGH.replace("_num\":1,", &format!("_num\":{},", n + 2)));
    backlog.push('\n');
    std::fs::write(root.join(events::LOG).join(NAME), backlog).unwrap();

    let (tx, _rx) = mpsc::channel();
    let shared = Shared::new();
    shared.stop_on_hold_back.store(true, Ordering::SeqCst);
    let mut e = Evaluator::spawn(
        store.clone(),
        store_id_of(&store),
        root.clone(),
        Duration::from_secs(10),
        GROUP,
        shared,
        move |said| tx.send(said).is_ok(),
    )
    .unwrap();
    let t = Instant::now();
    while !e.shared.stop.load(Ordering::SeqCst) {
        assert!(t.elapsed() < GIVE_UP, "evaluator did not reach hold-back");
        std::thread::sleep(Duration::from_millis(5));
    }
    e.stop();
    let advanced = Duration::from_millis(e.shared.advanced.load(Ordering::SeqCst));
    assert!(advanced >= HELD_BACK, "{advanced:?}");
    assert_eq!(e.shared.attempts.load(Ordering::SeqCst), 0);
    assert_eq!(rows(&store), 0);
    let conn = store::open_read_only(&store).unwrap();
    let files: i64 = conn
        .query_row("SELECT COUNT(*) FROM event_file", [], |r| r.get(0))
        .unwrap();
    assert_eq!(files, 0);
    drop(dir);
}

#[test]
fn a_failed_reading_stands_only_until_the_log_is_read_again_not_until_the_next_conclusion() {
    use std::os::unix::fs::PermissionsExt;
    // The installer takes the reader's access to the log away for a moment. Conclusions are ten
    // minutes apart here, so only the reading itself can lift the failure in time.
    let (_dir, root, store) = scene("reads-again");
    append(&root, HIGH);
    let (tx, rx) = mpsc::channel();
    let every = Duration::from_secs(600);
    let tell = move |said| tx.send(said).is_ok();
    let id = store_id_of(&store);
    let mut e = Evaluator::start(store.clone(), id, root.clone(), every, tell).unwrap();
    let marked = |failed: bool| {
        let end = Instant::now() + GIVE_UP;
        while let Ok(said) = rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
            if matches!(said, Said::Marked(why) if why.is_some() == failed) {
                return;
            }
        }
        panic!(
            "no reading that {}",
            if failed { "failed" } else { "succeeded" }
        );
    };
    let state = || {
        let conn = store::open_read_only(&store).unwrap();
        let level = events::level(&conn, crate::figures::now_secs()).unwrap();
        level.unwrap().state
    };
    let mode = |m| {
        let log = root.join(events::LOG);
        std::fs::set_permissions(log, std::fs::Permissions::from_mode(m)).unwrap();
    };
    mode(0o000);
    marked(true);
    assert_eq!(state(), events::FAILED);
    // A reading that keeps failing concludes nothing anew: the store is not written each turn.
    let turns = |more: u64| {
        let from = e.shared.turns.load(Ordering::SeqCst);
        let end = Instant::now() + GIVE_UP;
        while e.shared.turns.load(Ordering::SeqCst) < from + more {
            assert!(Instant::now() < end, "the loop did not turn");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    turns(1);
    while rx.try_recv().is_ok() {}
    turns(2);
    assert!(!rx.try_iter().any(|said| matches!(said, Said::Concluded(_))));
    mode(0o700);
    marked(false);
    assert_eq!(state(), events::RUNNING);
    // Two files to read after a failure are two batches: the failure stands until both are read,
    // and no longer. The folder takes files while it cannot be listed.
    mode(0o300);
    marked(true);
    assert_eq!(state(), events::FAILED);
    for (hour, seq) in [(1, 2), (2, 3)] {
        let name = format!("exec-20261004T000013-20261004T0{hour}0000.jsonl");
        let line = with_seq(HIGH, seq) + "\n";
        std::fs::write(root.join(events::LOG).join(name), line).unwrap();
    }
    mode(0o700);
    marked(false);
    assert_eq!((state().as_str(), match_rows(&store)), (events::RUNNING, 3));
    e.stop();
}
