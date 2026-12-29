use super::*;
use crate::common::GIVE_UP;
use std::sync::mpsc;

/// A program start the rule of high level that a search for passwords matches. Its parent is
/// launchd, by its token: a start without a parent token leaves a sequence keyed by the parent
/// not judged, which would be a row of its own.
const HIGH: &str = r#"{"schema_version":1,"version":7,"seq_num":1,"global_seq_num":1,"time":"2026-10-04T00:00:02.000002Z","process":{"executable":{"path":"/bin/zsh"}},"event":{"exec":{"args":["grep","-r","password","."],"cwd":{"path":"/Users/example"},"target":{"executable":{"path":"/usr/bin/grep"},"audit_token":{"pid":402,"euid":501},"parent_audit_token":{"pid":1,"pidversion":1},"ppid":1,"signing_id":"com.apple.grep","team_id":null,"is_platform_binary":true}}}}"#;
/// A program start whose parent is not in the log: rules that read the parent cannot judge it,
/// leaving starts not judged and matching no rule.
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

/// How many times a rule could not judge an event, as the totals hold it.
fn not_judged(store: &Path) -> i64 {
    let conn = store::open_read_only(store).unwrap();
    events::not_judged(&conn).iter().sum()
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
        // No conclusion comes due while a test runs, however slow the Mac.
        Duration::from_secs(3600),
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

/// Waits until the evaluator says that a write or a reading failed.
fn refused(rx: &mpsc::Receiver<Said>) {
    while !matches!(rx.recv_timeout(GIVE_UP).unwrap(), Said::Marked(Some(_))) {}
}

/// Stops an evaluator that has read lines while the test holds the run lock, `held`. The idle
/// write of those lines, which could otherwise come before the stop, is waited for first: it
/// waits for that lock. The lock is let go once the last try began, so what is in the store then
/// is what the last try wrote.
fn stop_at_the_last_try(e: &mut Evaluator, held: std::fs::File) {
    wait_until("no write waited for the run lock", || {
        e.shared.waiting.load(Ordering::SeqCst) != 0
    });
    let attempts = e.shared.attempts.load(Ordering::SeqCst);
    e.shared.request_stop();
    wait_until("the last try did not begin", || {
        e.shared.attempts.load(Ordering::SeqCst) > attempts
    });
    crate::common::release(held);
    e.stop();
}

/// Holds that the evaluator writes a line without waiting out `wait`. Each attempt appends two
/// lines, the second once `written` says the first is in the store, and takes the time from
/// before the first: a second line that waited `wait` from the write before it took at least
/// that. On a slow Mac one that did not can take as long too: one of thirty attempts that took
/// less is enough.
fn sooner_than(wait: Duration, root: &Path, line: &str, written: &dyn Fn(u64) -> bool) {
    let sooner = (0..30).any(|n| {
        let t = Instant::now();
        for seq in [2 * n + 1, 2 * n + 2] {
            append(root, &with_seq(line, seq));
            wait_until("not written", || written(seq));
        }
        t.elapsed() < wait
    });
    assert!(sooner, "every line waited {wait:?}");
}

/// Appends a match and holds that the turn that read it goes to write it, and none puts it off:
/// that turn meets the run lock, held here, and does not end. A turn under way at the append can
/// have read the log before it, so one may end. Lines go on arriving, so an evaluator that puts
/// the match off goes round at each of them until it writes.
fn written_by_the_turn_that_reads_it(e: &Evaluator, root: &Path, store: &Path, seq: u64) {
    let held = store::lock_run(store).unwrap().unwrap();
    append(root, &with_seq(HIGH, seq));
    let turns = e.shared.turns.load(Ordering::SeqCst);
    let quiet = with_seq(&HIGH.replace("password", "nothing"), seq + 1);
    wait_until("no write waited for the run lock", || {
        append(root, &quiet);
        e.shared.waiting.load(Ordering::SeqCst) != 0
    });
    let ended = e.shared.turns.load(Ordering::SeqCst) - turns;
    crate::common::release(held);
    assert!(ended <= 1, "{ended} turns ended before the match's write");
    wait_until("the match was not written", || rows(store) > 0);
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

/// A backlog past the budget: `HIGH`, starts that match nothing, and `HIGH` again at its end; and
/// how many program starts it holds.
fn long_backlog(root: &Path) -> i64 {
    let quiet = HIGH.replace("password", "nothing");
    let n = 3 * events::BATCH_BUDGET as usize / quiet.len();
    let mut backlog = format!("{HIGH}\n");
    for i in 2..=n + 1 {
        backlog.push_str(&with_seq(&quiet, i as u64));
        backlog.push('\n');
    }
    backlog.push_str(&with_seq(HIGH, n as u64 + 2));
    backlog.push('\n');
    std::fs::write(root.join(events::LOG).join(NAME), backlog).unwrap();
    n as i64 + 2
}

#[test]
fn a_first_pass_over_a_long_log_is_written_as_it_goes_and_concluded_once_at_the_log_s_end() {
    // What the pass found is not held until the log's end, which would take memory by the log's
    // length; and the one conclusion counts every line.
    let (dir, root, store) = scene("evaluator-first-pass");
    let n = long_backlog(&root);
    let (tx, rx) = mpsc::channel();
    let mut e = Evaluator::start(
        store.clone(),
        store_id_of(&store),
        root.clone(),
        Duration::from_secs(10),
        move |said| tx.send(said).is_ok(),
    )
    .unwrap();
    let read = loop {
        if let Said::Concluded(read) = rx.recv_timeout(GIVE_UP).unwrap() {
            break read;
        }
    };
    assert_eq!((read.starts, read.behind), (n, false));
    // One entry of the journal for each write that held a match: the first line's and the last's.
    let conn = store::open_read_only(&store).unwrap();
    let writes: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM journal WHERE entry = 'matched'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(writes, 2);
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
    // A wait that only ran out says `Nothing`.
    assert!(matches!(kq.wait(GIVE_UP), Woken::File));
    std::fs::write(
        folder.join("exec-20261004T000013-20261004T010000.jsonl"),
        "",
    )
    .unwrap();
    assert!(matches!(kq.wait(GIVE_UP), Woken::Folder));
    // Nothing written: the wait lasts its time and says so.
    assert!(matches!(kq.wait(Duration::from_millis(50)), Woken::Nothing));
    drop(dir);
}

#[test]
fn a_match_is_written_on_the_wake_of_its_line_and_a_stop_ends_the_evaluator_at_its_next_wake() {
    // With the wake a line is written in milliseconds and not at the tick, even in a log whose
    // file the collector has not written a line to yet. Asked to stop, the thread ends between two transactions, within
    // the turn it is in, and is joined.
    let (dir, root, store) = scene("evaluator-match");
    let (mut e, _rx) = started(&store, &root);
    assert_eq!(rows(&store), 0);
    sooner_than(TICK, &root, HIGH, &|seq| rows(&store) == seq as i64);
    e.shared.request_stop();
    let turns = e.shared.turns.load(Ordering::SeqCst);
    e.stop();
    let after = e.shared.turns.load(Ordering::SeqCst) - turns;
    assert!(after <= 1, "{after} turns after the stop");
    drop(dir);
}

#[test]
fn lines_that_match_nothing_are_written_as_read_within_about_a_second_not_at_the_conclusion() {
    // How far it read is written about once a second (`IDLE`) while lines come that match
    // nothing, so an answer does not take the evaluator for one that stalled. Two lines take up
    // to two seconds, so three leave room for the rest.
    let (dir, root, store) = scene("evaluator-idle");
    let (mut e, _rx) = started(&store, &root);
    let offset = || -> i64 {
        let conn = store::open_read_only(&store).unwrap();
        conn.query_row("SELECT COALESCE(MAX(offset), 0) FROM event_file", [], |r| {
            r.get(0)
        })
        .unwrap()
    };
    let quiet = HIGH.replace("password", "nothing");
    sooner_than(IDLE * 3, &root, &quiet, &|_| {
        offset()
            == std::fs::metadata(root.join(events::LOG).join(NAME))
                .unwrap()
                .len() as i64
    });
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
    // One that no longer advanced would stay stalled; one whose thread the Mac held up is not at
    // its next turn.
    wait_until("stalled", || !e.stalled(Duration::from_secs(1)));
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
    let start = Instant::now();

    // Make the store refuse writes while keeping read-only queries possible.
    let set_mode = |m| {
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(m)).unwrap();
    };
    set_mode(0o444);

    // Append one matching line, then keep appending quiet lines steadily while the store
    // refuses writes: arriving lines must not cut the growing retry delay short.
    let quiet = HIGH.replace("password", "nothing");
    append(&root, HIGH);
    refused(&rx);

    let mut seq = 2u64;
    while e.shared.attempts.load(Ordering::SeqCst) < base_attempts + 3 {
        assert!(start.elapsed() < GIVE_UP, "no third attempt");
        append(&root, &with_seq(&quiet, seq));
        seq += 1;
        std::thread::sleep(Duration::from_millis(25));
    }
    // The third attempt comes 1 s and then 2 s after the first, on a busy Mac later and never
    // sooner, however many lines arrived meanwhile.
    let third = start.elapsed();
    assert!(third >= Duration::from_secs(3), "{third:?}, {seq} lines");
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

    // After a write that succeeded the delay is back to `TICK`: five more failures, each followed
    // by one, are retried after 1 s each. A delay that went on growing would take 8, 16, 32, 60
    // and 60 s.
    let t = Instant::now();
    for written in 2..=6 {
        while rx.try_recv().is_ok() {}
        set_mode(0o444);
        append(&root, &with_seq(HIGH, seq));
        seq += 1;
        refused(&rx);
        set_mode(0o644);
        wait_until("not written", || rows(&store) == written);
    }
    assert!(t.elapsed() < Duration::from_secs(80), "{:?}", t.elapsed());
    e.stop();

    // A stop ends the wait for the next retry at once: of twenty evaluators each stopped in a
    // wait of 1 s, 20 s in all, no more than half is waited.
    let mut waited = Duration::ZERO;
    for _ in 0..20 {
        let (mut e, rx) = started(&store, &root);
        set_mode(0o444);
        append(&root, &with_seq(HIGH, seq));
        seq += 1;
        refused(&rx);
        let t = Instant::now();
        e.stop();
        waited += t.elapsed();
        set_mode(0o644);
    }
    println!("twenty stops took {waited:?}");
    assert!(waited < Duration::from_secs(10), "{waited:?}");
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
    // Eight more readings, a second apart: on a growing delay they would take over three minutes.
    let (from, start) = (e.shared.attempts.load(Ordering::SeqCst), Instant::now());
    while e.shared.attempts.load(Ordering::SeqCst) < from + 8 {
        assert!(start.elapsed() < Duration::from_secs(80), "it waits longer");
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
    // Thirty evaluators, each stopped in its first wait of 1 s, 30 s in all: no more than half of
    // that is waited.
    let mut waited = Duration::ZERO;
    for _ in 0..30 {
        let (tx, rx) = mpsc::channel();
        let mut e = Evaluator::start(
            dir.join("missing.db"),
            "00000000000000000000000000000000".into(),
            root.clone(),
            Duration::from_secs(10),
            move |said| tx.send(said).is_ok(),
        )
        .unwrap();
        refused(&rx);
        let t = Instant::now();
        e.stop();
        waited += t.elapsed();
    }
    println!("thirty stops took {waited:?}");
    assert!(waited < Duration::from_secs(15), "{waited:?}");
    drop(dir);
}

#[test]
fn a_start_a_rule_could_not_judge_is_written_without_a_write_of_its_own() {
    // A start a rule could not judge is not a match: its count reaches the store with the idle
    // write, and no write is taken for it as for a match. Counted by the path the write took: the
    // clock only bounds how long the test waits for the count.
    let (dir, root, store) = scene("evaluator-not-judged-idle");
    let (mut e, _rx) = started(&store, &root);
    let t = Instant::now();
    append(&root, NOT_JUDGED);
    while not_judged(&store) == 0 {
        assert!(
            t.elapsed() < GIVE_UP,
            "the start not judged was not counted after {:?}",
            t.elapsed()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(rows(&store), 0);
    assert_eq!(e.shared.for_a_match.load(Ordering::SeqCst), 0);
    e.stop();
    drop(dir);
}

#[test]
fn a_match_is_written_at_once_and_starts_not_judged_that_waited_are_counted_with_it() {
    // After a quiet spell a match is written at once, whether or not starts not judged wait
    // in the batch, and once it is in the store they are counted.
    let (dir, root, store) = scene("evaluator-match-with-not-judged");
    let (mut e, _rx) = started(&store, &root);
    let base_turns = e.shared.turns.load(Ordering::SeqCst);
    append(&root, NOT_JUDGED);
    wait_turn(&e, base_turns);
    assert_eq!(e.shared.for_a_match.load(Ordering::SeqCst), 0);
    written_by_the_turn_that_reads_it(&e, &root, &store, 2);
    assert!(not_judged(&store) > 0);
    assert_eq!(e.shared.for_a_match.load(Ordering::SeqCst), 1);
    e.stop();
    drop(dir);
}

#[test]
fn a_stream_of_starts_not_judged_does_not_put_off_a_match() {
    // Writing a batch of starts not judged must not set `last_match`: a match arriving right
    // after that write is written at once instead of waiting for `GROUP`.
    let (dir, root, store) = scene("evaluator-not-judged-no-delay");
    let (mut e, _rx) = started_with_group(&store, &root, IDLE * 3600);
    for seq in 1..=5 {
        append(&root, &with_seq(NOT_JUDGED, seq));
    }
    // The match is appended once they are counted in the store: the evaluator reads it only after
    // that write. A group of an hour does not end meanwhile.
    let t_idle = Instant::now();
    while not_judged(&store) == 0 {
        assert!(
            t_idle.elapsed() < GIVE_UP,
            "the starts not judged were not counted after {:?}",
            t_idle.elapsed()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(rows(&store), 0);
    assert_eq!(e.shared.for_a_match.load(Ordering::SeqCst), 0);
    written_by_the_turn_that_reads_it(&e, &root, &store, 6);
    assert_eq!(rows(&store), 1);
    assert_eq!(e.shared.for_a_match.load(Ordering::SeqCst), 1);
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
    sooner_than(IDLE, &root, HIGH, &|seq| {
        let written = rows(&store) == seq as i64;
        // The first commit cannot precede the first append.
        let early = written && seq == 2 && before_first.elapsed() < group;
        assert!(!early, "second match written too early");
        written
    });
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
    while rows(&store) == 0 {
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
    while rows(&store) < sent {
        assert!(
            t_flush.elapsed() < GIVE_UP,
            "only {}/{sent} matches written after {:?}",
            rows(&store),
            t_flush.elapsed()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let total_writes = e.shared.attempts.load(Ordering::SeqCst) - base;
    assert!(
        (total_writes as i64) < sent,
        "expected grouping across {sent} matches, got {total_writes} writes"
    );
    assert_eq!(rows(&store), sent);
    e.stop();
    drop(dir);
}

#[test]
fn a_start_a_rule_could_not_judge_that_was_read_is_written_when_the_evaluator_stops() {
    // A start a rule could not judge that is not in the store yet is written once at the stop
    // without concluding, so removing the log meanwhile leaves a record.
    let (dir, root, store) = scene("evaluator-stop-not-judged");
    let (mut e, rx) = started(&store, &root);
    wait_turn(&e, 0);
    let held = store::lock_run(&store).unwrap().unwrap();
    // Drain the startup conclusion so we can confirm the stop write does not conclude.
    while rx.try_recv().is_ok() {}
    append(&root, NOT_JUDGED);
    stop_at_the_last_try(&mut e, held);
    assert_eq!(e.shared.for_a_match.load(Ordering::SeqCst), 0);
    assert!(not_judged(&store) > 0);
    assert_eq!(rows(&store), 0);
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
    append(&root, &with_seq(HIGH, 1));
    wait_until("the first match was not written", || rows(&store) == 1);
    let offset = || -> i64 {
        let conn = store::open_read_only(&store).unwrap();
        conn.query_row("SELECT COALESCE(MAX(offset), 0) FROM event_file", [], |r| {
            r.get(0)
        })
        .unwrap()
    };
    let offset_after_first = offset();
    let held = store::lock_run(&store).unwrap().unwrap();
    append(&root, &with_seq(HIGH, 2));
    stop_at_the_last_try(&mut e, held);
    assert_eq!(rows(&store), 2);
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
    // Waited for by its row: a turn that a wake before the line began ends without it.
    wait_until("the first match was not written", || rows(&store) == 1);

    let held = store::lock_run(&store).unwrap().unwrap();
    let before = events::evaluator(&store::open_read_only(&store).unwrap()).unwrap();
    assert!(before.is_some());
    append(&root, &with_seq(HIGH, 2));
    wait_until("the loop's write did not wait for the run lock", || {
        e.shared.waiting.load(Ordering::SeqCst) != 0
    });
    let waited_from = crate::covered::stamped_run(events::RUN_PREFIX).0;
    std::thread::sleep(Duration::from_secs(2));
    stop_at_the_last_try(&mut e, held);

    assert_eq!(rows(&store), 2, "the last try wrote the match");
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
fn a_stop_while_the_run_lock_is_held_ends_after_one_more_try_and_the_next_evaluator_writes_once() {
    // When another holds the run lock, a stopping evaluator tries once (one `LOCK_WAIT`),
    // writes nothing and leaves the next evaluator to record those rows once, not twice.
    let (dir, root, store) = scene("evaluator-stop-lock-held");
    let (mut e, _rx) = started_with_group(&store, &root, IDLE * 10);
    wait_turn(&e, 0);
    append(&root, &with_seq(HIGH, 1));
    wait_until("the first match was not written", || rows(&store) == 1);

    // Held far longer than the two waits for the lock a stop may take, `LOCK_WAIT` each.
    let (locked_tx, locked_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let store_for_lock = store.clone();
    let holder = std::thread::spawn(move || {
        let _held = store::lock_run(&store_for_lock).unwrap().unwrap();
        locked_tx.send(()).unwrap();
        let _ = release_rx.recv_timeout(store::LOCK_WAIT * 40);
    });
    locked_rx.recv_timeout(GIVE_UP).unwrap();
    append(
        &root,
        &format!("{}\n{}", with_seq(HIGH, 2), with_seq(NOT_JUDGED, 3)),
    );
    // They are read once their idle write waits for the lock.
    wait_until("no write waited for the run lock", || {
        e.shared.waiting.load(Ordering::SeqCst) != 0
    });

    let attempts = e.shared.attempts.load(Ordering::SeqCst);
    let t_stop = Instant::now();
    e.stop();
    let elapsed = t_stop.elapsed();
    let _ = release_tx.send(());
    holder.join().unwrap();

    assert!(
        elapsed < store::LOCK_WAIT * 20,
        "the stop waited for the lock to be let go: {elapsed:?}"
    );
    assert_eq!(e.shared.attempts.load(Ordering::SeqCst), attempts + 1);
    assert_eq!(rows(&store), 1);
    assert_eq!(not_judged(&store), 0);
    assert_eq!(e.shared.waiting.load(Ordering::SeqCst), 0);
    assert_eq!(e.shared.held.load(Ordering::SeqCst), 0);

    let (mut e2, _rx2) = started(&store, &root);
    e2.stop();
    assert_eq!(rows(&store), 2);
    let events::Replay::Read {
        not_judged: by_rule,
        ..
    } = events::replay(&root, crate::figures::now_secs())
    else {
        panic!("the log is read");
    };
    let once: u64 = by_rule.values().map(|(_, n)| n.rows()).sum();
    assert!(once > 0);
    assert_eq!(not_judged(&store), once as i64);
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
    let held = store::lock_run(&store).unwrap().unwrap();
    append(&root, NOT_JUDGED);
    // Its idle write waits for the lock: the line was read.
    wait_until("no write waited for the run lock", || {
        e.shared.waiting.load(Ordering::SeqCst) != 0
    });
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
    stop_at_the_last_try(&mut e, held);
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
fn a_first_pass_that_was_stopped_is_gone_on_with_and_no_line_is_judged_twice_or_skipped() {
    // What a first pass wrote before a stop stays, and the next evaluator reads on from there: a
    // watcher started again on a long log does not begin the same work from nothing.
    let (dir, root, store) = scene("evaluator-first-pass-stopped");
    let n = long_backlog(&root);
    let (tx, _rx) = mpsc::channel();
    let mut e = Evaluator::start(
        store.clone(),
        store_id_of(&store),
        root.clone(),
        Duration::from_secs(10),
        move |said| tx.send(said).is_ok(),
    )
    .unwrap();
    let t = Instant::now();
    while rows(&store) == 0 {
        assert!(t.elapsed() < GIVE_UP, "nothing written of the first pass");
        std::thread::sleep(Duration::from_millis(1));
    }
    e.stop();
    let (mut e, _rx) = started(&store, &root);
    e.stop();
    let conn = store::open_read_only(&store).unwrap();
    assert_eq!(events::totals(&conn).unwrap()[..3], [n, 0, 0]);
    assert_eq!(rows(&store), 2);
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
    assert_eq!((state().as_str(), rows(&store)), (events::RUNNING, 3));
    e.stop();
}
