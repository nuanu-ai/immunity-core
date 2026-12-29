pub(super) mod start;

use super::Mark::Report;
use super::*;
use crate::checkouts;
use crate::fsevents::Batch;
use crate::watcher::{STORE, failures, lock_text, place_said, read_lock, unwatched, watcher};
use rusqlite::Connection;

/// A folder whose watcher's lock is held by the returned handle, as a watcher holds it.
fn held(tag: &str) -> (crate::common::Scratch, std::fs::File) {
    let dir = crate::common::Scratch::new(tag);
    let lock = store::lock_watch(&dir).unwrap().unwrap();
    (dir, lock)
}

fn put_lock(lock: &std::fs::File, text: &str) {
    lock.write_all_at(text.as_bytes(), 0).unwrap();
    lock.set_len(text.len() as u64).unwrap();
}

/// Whether one reading of the lock file in `dir` says its watcher is ready.
fn watching_live(dir: &Path) -> bool {
    Lock::read(dir).live(&[])
}

/// The status judges the lock file's time on the calendar, so after a sleep the first turn
/// of the watcher's loop touches it, though no awake time passed.
#[test]
fn the_heartbeat_is_due_after_a_minute_of_the_calendar_or_when_the_calendar_went_back() {
    let last = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    assert_eq!(until_touch(last, last), ALIVE);
    let ms = Duration::from_millis(1);
    assert_eq!(until_touch(last, last + ALIVE - ms), ms);
    assert!(until_touch(last, last + ALIVE).is_zero());
    assert!(until_touch(last, last + Duration::from_secs(3 * 3600)).is_zero());
    assert!(until_touch(last, last - Duration::from_secs(1)).is_zero());
}

/// The job's watcher leaves when the path it was started from holds another file, as after
/// an update that renamed a new core into place; nothing there, or a path it cannot look
/// at, does not make it leave.
#[test]
fn a_watcher_s_file_is_replaced_only_when_its_path_holds_another_file() {
    let dir = crate::common::Scratch::new("watch-core-replaced");
    let core = dir.join("immunity");
    std::fs::write(&core, "invented core").unwrap();
    let started = identity(&std::fs::metadata(&core).unwrap());
    assert!(!replaced(started, std::fs::metadata(&core)));
    let new = dir.join("immunity.new");
    std::fs::write(&new, "invented new core").unwrap();
    std::fs::rename(&new, &core).unwrap();
    assert!(replaced(started, std::fs::metadata(&core)));
    std::fs::remove_file(&core).unwrap();
    assert!(!replaced(started, std::fs::metadata(&core)));
    let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
    assert!(!replaced(started, Err(denied)));
}

#[test]
fn a_watcher_s_store_is_replaced_only_when_the_path_holds_another_store_id() {
    assert!(!store_id_changed("aaa", Some("aaa".to_string())));
    assert!(store_id_changed("aaa", Some("bbb".to_string())));
    assert!(!store_id_changed("aaa", None));
}

/// A lock file that is no regular file cannot be asked who holds it. That is not known, which
/// install must never take for no watcher.
#[test]
fn a_lock_that_cannot_be_asked_is_seen_as_unknown_and_never_as_no_watcher() {
    let dir = crate::common::Scratch::new("watch-seen-unknown");
    std::fs::create_dir(dir.join(store::WATCH_LOCK)).unwrap();
    assert!(!Lock::read(&dir).known());
    assert_eq!(seen(&dir.join("store.db")), None);
}

/// Install takes what `seen` says for whether Immunity Core is watching: live only for a watcher
/// that is ready on a store with nothing failed but program starts or a full check, and
/// unknown, never no, when the store cannot be read.
#[test]
fn a_watcher_is_seen_live_only_when_ready_with_nothing_failed_and_unknown_is_none() {
    let (dir, lock) = held("watch-seen");
    let store_path = dir.join("store.db");
    let since = crate::figures::now_secs() - 10;
    put_lock(&lock, &format!("{since}\nheartbeat"));
    assert_eq!(seen(&store_path), Some(Seen::Starting));
    put_lock(&lock, &format!("{since}\nheartbeat\nready"));
    assert_eq!(seen(&store_path), None);
    let conn = store::open_or_make(&store_path).unwrap();
    let store_id = store::id(&conn).unwrap();
    drop(conn);
    assert_eq!(seen(&store_path), Some(Seen::Live));
    assert!(mark(&store_path, &store_id, Report(EVENTS, Some("invented")), 0).unwrap());
    assert_eq!(seen(&store_path), Some(Seen::Live));
    assert!(mark(&store_path, &store_id, Report(READ, Some("invented")), 0).unwrap());
    assert_eq!(
        seen(&store_path),
        Some(Seen::Failing(vec![EVENTS.into(), READ.into()]))
    );
    assert!(mark(&store_path, &store_id, Report(READ, None), 0).unwrap());
    put_lock(
        &lock,
        &format!("{since}\nheartbeat\nunrecorded {since}\ninvented"),
    );
    assert_eq!(
        seen(&store_path),
        Some(Seen::Failing(vec![EVENTS.into(), STORE.into()]))
    );
    // A lock held with no heartbeat in it is no watcher.
    // A lock held with no heartbeat lock in it is a watcher starting.
    put_lock(&lock, "damaged");
    assert_eq!(seen(&store_path), Some(Seen::Starting));
    // One that left for a new core a moment ago is restarting, until the time is over.
    let left = format!(
        "{since}\nheartbeat\ncore-replaced {}",
        crate::figures::now_secs()
    );
    put_lock(&lock, &left);
    crate::common::release(lock);
    assert_eq!(seen(&store_path), Some(Seen::Restarting));
    let path = dir.join(store::WATCH_LOCK);
    std::fs::write(&path, format!("{since}\nheartbeat\nready")).unwrap();
    assert_eq!(seen(&store_path), Some(Seen::Absent));
}

#[test]
fn a_new_watcher_is_not_ready_on_the_word_of_the_one_before_it() {
    // The watcher before it left `ready` in the file; start times are of one length, so a
    // new one written over the first two lines would keep that third line.
    let (dir, lock) = held("watch-lock-inherited");
    put_lock(&lock, "1800000000\nheartbeat\nready");
    assert!(watching_live(&dir));
    let mut heartbeat = Heartbeat::start(
        &lock,
        1_800_000_001,
        Path::new("/"),
        Duration::from_secs(3600),
    )
    .unwrap();
    // Emptied: starting, with no start time.
    let starting = Some((None, &LockState::Starting));
    assert_eq!(Lock::read(&dir).responsive(), starting);
    heartbeat.write().unwrap();
    assert_eq!(
        Lock::read(&dir).responsive(),
        Some((Some(1_800_000_001), &LockState::Starting))
    );
    drop(heartbeat);
}

/// A lock file without a root, as an earlier build's watcher writes it, is read as `/`; a
/// watcher on `/` writes no root so earlier builds still read it; and a watcher on another
/// root writes and reads that root back, including paths with spaces.
#[test]
fn a_lock_file_without_a_root_is_read_as_slash_and_a_custom_root_is_kept() {
    let (dir, lock) = held("watch-lock-root");
    for (text, evaluator) in [
        ("17\nheartbeat\nready", None),
        ("17\nheartbeat 7\nready", Some(7)),
    ] {
        let parsed = read_lock(text).unwrap();
        assert_eq!(
            (parsed.since, parsed.evaluator, parsed.system_root.as_path()),
            (17, evaluator, Path::new("/")),
            "{text:?}"
        );
        assert_eq!(
            lock_text(17, evaluator, Path::new("/"), &LockState::Ready, false),
            text
        );
        put_lock(&lock, text);
        let read = Lock::read(&dir);
        assert_eq!(read.evaluator(), evaluator);
    }
    let custom = Path::new("/Users/example/my root");
    let mut heartbeat = Heartbeat::start(&lock, 17, custom, Duration::from_secs(3600)).unwrap();
    heartbeat.read().unwrap();
    heartbeat.caught_up().unwrap();
    let read = read_lock(&std::fs::read_to_string(dir.join(store::WATCH_LOCK)).unwrap()).unwrap();
    assert_eq!((read.evaluator, read.system_root.as_path()), (None, custom));
    heartbeat.evaluator(9);
    let read = read_lock(&std::fs::read_to_string(dir.join(store::WATCH_LOCK)).unwrap()).unwrap();
    assert_eq!(
        (read.evaluator, read.system_root.as_path()),
        (Some(9), custom)
    );
    drop(heartbeat);
    for bad in [
        "17\nheartbeat \nready",
        "17\nheartbeat -\nready",
        "17\nheartbeat - \nready",
        "17\nheartbeat 7 \nready",
        "17\nheartbeat abc /Users/example/root\nready",
        "17\nheartbeat /Users/example/root\nready",
    ] {
        assert_eq!(read_lock(bad), None, "{bad:?}");
    }
    crate::common::release(lock);
}

#[test]
fn a_failure_the_store_did_not_take_withdraws_ready_until_the_kind_succeeds_or_is_recorded() {
    let (dir, lock) = held("watch-lock-unrecorded");
    let mut heartbeat =
        Heartbeat::start(&lock, 17, Path::new("/"), Duration::from_secs(3600)).unwrap();
    let said = || {
        read_lock(&std::fs::read_to_string(dir.join(store::WATCH_LOCK)).unwrap())
            .map(|f| (f.since, f.state))
    };
    heartbeat.write().unwrap();
    assert_eq!(said(), Some((17, LockState::Starting)));
    // Ready only once the watched places were read and the evaluator has read the event
    // level's log to its end once, in either order.
    heartbeat.read().unwrap();
    assert_eq!(said(), Some((17, LockState::Starting)));
    heartbeat.caught_up().unwrap();
    assert_eq!(said(), Some((17, LockState::Ready)));
    // What the store said is one line, and at most `UNRECORDED_CAP` characters.
    let long = format!("disk\nfull\r{}", "é".repeat(400));
    heartbeat.unrecorded(READ, &long);
    heartbeat.unrecorded(SAMPLED, "read-only");
    let Some((17, LockState::Unrecorded { said: first, .. })) = said() else {
        panic!("{:?}", said());
    };
    assert!(
        first == "read-only" || first.starts_with("disk full é"),
        "{first}"
    );
    heartbeat.recorded(SAMPLED);
    let Some((17, LockState::Unrecorded { said: left, .. })) = said() else {
        panic!("{:?}", said());
    };
    assert!(left.starts_with("disk full é"), "{left}");
    assert_eq!(left.chars().count(), UNRECORDED_CAP);
    // Ready comes back only when every kind left, and the old, longer content is gone.
    heartbeat.recorded(READ);
    assert_eq!(said(), Some((17, LockState::Ready)));
    assert_eq!(
        std::fs::read_to_string(dir.join(store::WATCH_LOCK)).unwrap(),
        "17\nheartbeat\nready"
    );
    drop(heartbeat);
}

/// A watcher with a store, past its first reading, and what the status reads of its failures.
fn watcher_of(tag: &str) -> (crate::common::Scratch, std::fs::File, Connection) {
    let (dir, lock) = held(tag);
    let conn = store::open_or_make(&dir.join("store.db")).unwrap();
    (dir, lock, conn)
}

fn told(conn: &Connection, dir: &Path) -> Vec<(String, String)> {
    let failed = failures(conn, &Lock::read(dir)).unwrap().into_iter();
    failed.map(|f| (f.what, f.detail)).collect()
}

/// The arguments of a watcher of an empty Mac with a store in `dir`.
fn args_in(dir: &Path) -> WatchArgs {
    let (home, sys) = (dir.join("home"), dir.join("sys"));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&sys).unwrap();
    let store = dir.join("store.db");
    drop(store::open_or_make(&store).unwrap());
    WatchArgs {
        store,
        system_root: sys,
        home,
        sample_input: None,
        sample_every: SAMPLE,
        events_every: EVENTS_EVERY,
        alive_every: ALIVE,
        stall_limit: STALLED,
        standalone: false,
        background: false,
    }
}

/// A watcher past its first reading, ready, watching what it would watch now, whose next
/// reading of watched places looks again at what to watch first.
fn ready<'a>(args: &'a WatchArgs, lock: &'a std::fs::File) -> Watcher<'a> {
    let mut heartbeat =
        Heartbeat::start(lock, crate::figures::now_secs(), &args.system_root, STALLED).unwrap();
    heartbeat.read().unwrap();
    heartbeat.caught_up().unwrap();
    let (tx, _rx) = mpsc::channel();
    let pending = Arc::new(Pending::new(tx.clone()));
    let mut w = Watcher {
        args,
        folder: store::home(&args.store),
        tx,
        pending,
        streams: Vec::new(),
        roots: Vec::new(),
        places: 0,
        stream_starts: 0,
        read_everything: true,
        owed: false,
        table: Table::default(),
        found: Changed::None,
        // SAFETY: getppid(2) takes nothing and cannot fail.
        parent: unsafe { libc::getppid() },
        signers: crate::processes::Signers::default(),
        standing: BTreeSet::new(),
        checks: None,
        check_result: None,
        left_out: BTreeMap::new(),
        unwatched: None,
        heartbeat,
        core: None,
        store_id: store::id_if_current(&args.store).unwrap_or_default(),
        left: false,
        parsed: Default::default(),
        evaluator: None,
        evaluated: None,
        stall_said: false,
        held_said: false,
    };
    let derived = w.derive().unwrap();
    w.roots = derived.roots;
    w.places = derived.places;
    w.set_table(derived.table);
    w
}

/// What `watching.failed` holds once a full check that printed the failure `error` and
/// exited 1 has ended and what it printed was read, each as what failed and what it said.
fn after_check(tag: &str, error: crate::contract::v1::Error) -> Vec<(String, String)> {
    let (dir, lock) = held(tag);
    let args = args_in(&dir);
    let mut w = ready(&args, &lock);
    let failure = crate::contract::v1::Failure {
        operation: "run".into(),
        ok: false,
        errors: vec![error],
    };
    let mut check = std::process::Command::new("/bin/sh");
    check
        .args(["-c", "printf '%s\\n' \"$1\"; exit 1", "check"])
        .arg(serde_json::to_string(&failure).unwrap());
    w.checks = Some(crate::background::Checks::new(check));
    // Wait for the result of reading the answer, even if the exit was observed first.
    let end = Instant::now() + crate::common::GIVE_UP;
    loop {
        assert!(w.progress());
        let read = w.check_result.is_some() && !w.checks.as_ref().unwrap().awaiting_output();
        w.mark_pending();
        if read {
            break;
        }
        assert!(
            Instant::now() < end,
            "what the check printed was never read"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let told = store::read(&args.store, |c| {
        Ok(watcher(&Lock::read(&store::home(&args.store)), Some(c))?.unwrap())
    });
    println!("{}", json!({"completed": tag}));
    let failed = told.unwrap().failed.into_iter();
    failed.map(|f| (f.what, f.detail_text)).collect()
}

#[test]
fn a_watcher_waiting_for_the_run_lock_past_the_limit_is_not_live_until_it_has_it() {
    // A check that does not end holds the run lock, and no reading takes place. A wait as
    // long as an ordinary check is no fault, and a wait past `watcher::CHECK_LIMIT` is.
    let (dir, lock) = held("watch-waits-for-the-run-lock");
    let args = args_in(&dir);
    let mut w = ready(&args, &lock);
    let file = || std::fs::read_to_string(dir.join(store::WATCH_LOCK)).unwrap();
    let limit = crate::watcher::CHECK_LIMIT;
    for waited in [limit - Duration::from_secs(60), limit] {
        let check = store::lock_run(&args.store).unwrap().unwrap();
        let began = Instant::now().checked_sub(waited).unwrap();
        let seen = std::thread::scope(|s| {
            let seen = s.spawn(|| {
                // A wait past the limit is said in the end; one that is not is watched for 2 s.
                let end = Instant::now()
                    + match waited < limit {
                        true => Duration::from_secs(2),
                        false => crate::common::GIVE_UP,
                    };
                let mut seen = None;
                while seen.is_none() && Instant::now() < end {
                    if file().contains("\nwaiting ") {
                        let conn = store::open_read_only(&args.store).unwrap();
                        seen = Some((watching_live(&dir), told(&conn, &dir)));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                crate::common::release(check);
                seen
            });
            assert!(w.lock_from(began).unwrap().is_some());
            seen.join().unwrap()
        });
        match waited < limit {
            true => assert_eq!(seen, None),
            false => {
                let (live, told) = seen.unwrap();
                assert!(!live);
                assert_eq!(told.len(), 1, "{told:?}");
                assert_eq!(told[0].0, READ);
                assert!(told[0].1.contains("waited for the run lock"), "{told:?}");
            }
        }
        // Once it has the lock, the wait is over.
        assert!(
            file().ends_with("\nready") && watching_live(&dir),
            "{}",
            file()
        );
    }
}

#[test]
fn a_full_check_that_failed_stands_in_the_status_with_the_reason_it_printed() {
    let error = crate::outcome::error("run_failed", "the run failed", "", "held");
    let failures = after_check("watch-check-reason", error);
    let [(reader, why)] = failures.as_slice() else {
        panic!("expected one problem: {failures:?}");
    };
    assert_eq!(reader, FULL_CHECK);
    assert!(why.ends_with("run_failed: held"), "{why}");
}

#[test]
fn a_conclusion_with_a_loss_since_the_latest_check_asks_for_a_full_check_only_while_running() {
    let (dir, lock) = held("watch-check-soon");
    let args = args_in(&dir);
    let mut w = ready(&args, &lock);
    w.checks = Some(crate::background::Checks::new(std::process::Command::new(
        "/no/such/immunity-test-tool",
    )));
    let now = crate::figures::now_secs();
    // The check at the start ran 20 minutes ago, so the next is 40 minutes away by the hour.
    let started = now - 20 * 60;
    assert!(
        w.checks
            .as_mut()
            .unwrap()
            .tick(started, Instant::now())
            .unwrap()
            .is_err()
    );
    let level = |state: &str, lost: bool| crate::events::Level {
        forks: crate::events::KindCollected {
            collected: true,
            why: None,
        },
        state: state.to_string(),
        read_at: now,
        stored: (state.to_string(), now),
        written: None,
        said_by: None,
        said: None,
        reason: None,
        version: None,
        since_check: crate::events::Tally {
            unknown_gaps: i64::from(lost),
            ..Default::default()
        },
        last_day: Default::default(),
        matches_last_day: BTreeMap::new(),
        matches_last_week: BTreeMap::new(),
        starts_by_hour: Default::default(),
        starts_by_minute: Default::default(),
        events_by_hour: Default::default(),
        events_by_minute: Default::default(),
        files: Default::default(),
        arrivals: Default::default(),
        cap: None,
        silent_after: crate::events::SILENT_AFTER,
    };
    let concluded = |level: Option<crate::events::Level>| {
        crate::evaluator::Said::Concluded(Box::new(crate::evaluator::Read {
            starts: 0,
            changed: false,
            level,
            at: now,
            behind: false,
        }))
    };
    for idle in [
        None,
        Some(level(crate::events::NOT_INSTALLED, true)),
        Some(level(crate::events::RUNNING, false)),
    ] {
        assert!(w.evaluated(concluded(idle)));
        assert!(
            w.checks
                .as_mut()
                .unwrap()
                .tick(crate::figures::now_secs(), Instant::now())
                .is_none()
        );
    }
    assert!(w.evaluated(concluded(Some(level(crate::events::RUNNING, true)))));
    assert!(
        w.checks
            .as_mut()
            .unwrap()
            .tick(crate::figures::now_secs(), Instant::now())
            .is_some()
    );
}

#[test]
fn a_reading_cut_short_by_a_closed_stdout_clears_no_failure_of_the_reading() {
    const CHILD: &str = "IMMUNITY_TEST_CUT_SHORT";
    if std::env::var_os(CHILD).is_none() {
        // In a process of its own, so that stdout is closed under this test alone.
        let name =
            "watch::tests::a_reading_cut_short_by_a_closed_stdout_clears_no_failure_of_the_reading";
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && said.contains("1 passed"), "{said}");
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let (dir, lock) = held("watch-cut-short");
    let args = args_in(&dir);
    // A place left unwatched, which the reading's look says first: there stdout is closed.
    let etc = args.system_root.join("etc");
    std::fs::create_dir_all(etc.join("ssh")).unwrap();
    let mode = |m| std::fs::set_permissions(&etc, std::fs::Permissions::from_mode(m));
    mode(0).unwrap();
    let mut w = ready(&args, &lock);
    w.mark_held(READ, Some("invented".into()));
    // SAFETY: descriptors this test opens and closes; fd 1 is put back as it was.
    let read = unsafe {
        let (saved, mut ends) = (libc::dup(1), [0; 2]);
        assert_eq!(libc::pipe(ends.as_mut_ptr()), 0);
        libc::close(ends[0]);
        libc::dup2(ends[1], 1);
        libc::close(ends[1]);
        let read = w.read(&Changed::EveryPlace);
        libc::dup2(saved, 1);
        libc::close(saved);
        read
    };
    mode(0o755).unwrap();
    assert!(matches!(read, Ok(None)), "{read:?}");
    let conn = store::open_read_only(&args.store).unwrap();
    let told = told(&conn, &dir);
    assert!(told.contains(&(READ.into(), "invented".into())), "{told:?}");
}

#[test]
fn two_readings_of_watched_places_in_a_row_whose_look_met_a_busy_store_say_it_was_busy_and_not_live()
 {
    let (dir, lock) = held("watch-look-busy");
    let args = args_in(&dir);
    let mut w = ready(&args, &lock);
    let conn = Connection::open(&args.store).unwrap();
    assert!(watching_live(&dir));
    conn.execute_batch("BEGIN EXCLUSIVE").unwrap();
    // The look at what to watch reads the store: each waits out the five seconds.
    for _ in 0..2 {
        assert!(is_skip(&*w.read(&Changed::EveryPlace).unwrap_err()));
    }
    conn.execute_batch("ROLLBACK").unwrap();
    assert!(!watching_live(&dir));
    let busy = Code::StoreBusy.words().to_string();
    assert_eq!(told(&conn, &dir), [(STORE.to_string(), busy)]);
    drop(w);
}

#[test]
fn a_look_that_failed_otherwise_is_the_failure_of_the_reading_of_watched_places_until_one_reads() {
    let (dir, lock) = held("watch-look-failed");
    let args = args_in(&dir);
    let mut w = ready(&args, &lock);
    // A file that is not a store in place of the store: the look refuses it, and the
    // store cannot take the failure either, so the lock file says it.
    let kept = dir.join("kept.db");
    std::fs::rename(&args.store, &kept).unwrap();
    std::fs::write(&args.store, "invented notes, not a store\n").unwrap();
    assert!(!is_skip(&*w.read(&Changed::EveryPlace).unwrap_err()));
    assert!(w.standing.contains(READ) && w.heartbeat.unrecorded.contains_key(READ));
    assert!(!watching_live(&dir));
    std::fs::rename(&kept, &args.store).unwrap();
    assert!(w.read(&Changed::EveryPlace).unwrap().is_some());
    assert!(!w.standing.contains(READ));
    assert!(watching_live(&dir));
    drop(w);
}

#[test]
fn a_second_skip_in_a_row_of_one_kind_says_the_store_was_busy_and_one_alone_or_of_another_kind_does_not()
 {
    let (dir, lock, conn) = watcher_of("watch-skips");
    let mut heartbeat =
        Heartbeat::start(&lock, 17, Path::new("/"), Duration::from_secs(3600)).unwrap();
    heartbeat.read().unwrap();
    heartbeat.caught_up().unwrap();
    let busy = Code::StoreBusy.words();
    for what in [EVENTS, SAMPLED, READ] {
        heartbeat.skipped(what, busy);
    }
    assert!(watching_live(&dir));
    assert_eq!(told(&conn, &dir), []);
    heartbeat.skipped(EVENTS, busy);
    assert!(!watching_live(&dir));
    assert_eq!(told(&conn, &dir), [(STORE.to_string(), busy.to_string())]);
    drop(heartbeat);
}

#[test]
fn a_reading_of_the_kind_that_does_not_skip_ends_what_its_skips_said_and_counts_again() {
    let (dir, lock, conn) = watcher_of("watch-skips-end");
    let mut heartbeat =
        Heartbeat::start(&lock, 17, Path::new("/"), Duration::from_secs(3600)).unwrap();
    heartbeat.read().unwrap();
    heartbeat.caught_up().unwrap();
    let busy = Code::StoreBusy.words();
    heartbeat.skipped(EVENTS, busy);
    heartbeat.skipped(EVENTS, busy);
    heartbeat.recorded(EVENTS);
    assert!(watching_live(&dir));
    heartbeat.skipped(EVENTS, busy);
    assert!(watching_live(&dir));
    // A failure the store did not take is no skip either: it is said as it is, and the
    // skip after it is a first one.
    heartbeat.unrecorded(EVENTS, "refused");
    heartbeat.skipped(EVENTS, busy);
    assert_eq!(
        told(&conn, &dir),
        [(STORE.to_string(), "refused".to_string())]
    );
    drop(heartbeat);
}

#[test]
fn a_watcher_whose_lock_file_cannot_say_an_unrecorded_failure_stops() {
    // A file it cannot rewrite would go on saying `ready`: the watcher stops instead, and
    // its lock goes with it.
    let (dir, lock) = held("watch-lock-unwritable");
    let read_only = std::fs::File::open(dir.join(store::WATCH_LOCK)).unwrap();
    let mut heartbeat =
        Heartbeat::start(&lock, 17, Path::new("/"), Duration::from_secs(3600)).unwrap();
    heartbeat.read().unwrap();
    heartbeat.caught_up().unwrap();
    assert!(watching_live(&dir));
    heartbeat.lock = &read_only;
    heartbeat.progress().unwrap();
    heartbeat.unrecorded(READ, "attempt to write a readonly database");
    // At every turn after it, not at the next one alone.
    assert!(heartbeat.progress().is_err());
    assert!(heartbeat.progress().is_err());
    drop(heartbeat);
}

#[test]
fn a_background_stall_is_distinct_from_a_regular_shutdown_even_after_progress() {
    let (_dir, lock) = held("watch-stall-or-shutdown");
    let untouched = Mutex::new(None);
    let marks = crate::progress::Handle::new();
    let (_alive, gone) = mpsc::channel::<()>();
    assert!(watch_stalls(
        gone,
        Duration::ZERO,
        &marks,
        &lock,
        &untouched
    ));
    let (alive, gone) = mpsc::channel::<()>();
    drop(alive);
    let hour = Duration::from_secs(3600);
    assert!(!watch_stalls(gone, hour, &marks, &lock, &untouched));
    assert!(untouched.lock().unwrap().is_none());
}

// A store that has watched for months. The watcher reads at every change for as long as
// the Mac runs, every reading adds to the history of what was looked through, and the app
// asks for the status after each. What reads the store must not do more work as that history
// grows. The work is counted in SQLite's steps (`store::steps`), not timed: a time on a
// loaded machine grows for nothing, while a statement that looks through the history takes
// a step for each of its rows, and the history added here is a reading's rows ten thousand
// times over. Less than one more step for each reading added says that nothing looked
// through them.

/// The readings of the watcher added for a Mac open for months.
const READINGS: u64 = 10_000;

/// A Mac with a few projects, after its first full run and its watcher's first reading,
/// with what a reading takes: the watcher's arguments and the store's folder.
fn watched_for_a_while(dir: &Path) -> (WatchArgs, PathBuf) {
    let (w, folder) = checked_with_crontab(dir, crate::common::CRONTAB.into());
    read_now(&w, &folder, None, &mut Default::default());
    (w, folder)
}

fn checked_with_crontab(dir: &Path, crontab: PathBuf) -> (WatchArgs, PathBuf) {
    let (home, sys) = (dir.join("home"), dir.join("sys"));
    let put = |p: PathBuf, s: &str| {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, s).unwrap();
    };
    put(home.join(".zshrc"), "export EDITOR=vi\n");
    put(
        home.join("Library/LaunchAgents/org.example.sync.plist"),
        "<plist/>\n",
    );
    put(sys.join("etc/zshrc"), "setopt nobeep\n");
    for c in ["api", "site", "shop"] {
        put(
            home.join(format!("dev/{c}/.git/HEAD")),
            "ref: refs/heads/main\n",
        );
        put(
            home.join(format!("dev/{c}/.git/hooks/pre-commit")),
            "#!/bin/sh\n",
        );
        put(
            home.join(format!("dev/{c}/.vscode/tasks.json")),
            r#"{"tasks": [{"label": "dev", "runOptions": {"runOn": "folderOpen"}}]}"#,
        );
    }
    // A working folder whose hooks git keeps elsewhere, which a reading names as not read.
    put(
        home.join("dev/shop-fix/.git"),
        "gitdir: ../shop/.git/worktrees/shop-fix\n",
    );
    // A server the owner's check has read.
    put(
        dir.join("servers/web-1.txt"),
        "##os_release\n##kernel_package\n##package_managers\ndpkg\n##dpkg_with_source\n##docker_access\n##results\nos_release\t0\nuname_r\t0\nkernel_package\t1\nuname_n\t0\nhostname_f\t0\naddresses\t0\ndpkg\t0\nsnap\t0\ndocker_ps\t0\ndocker_inspect\t0\n##end\n",
    );
    put(dir.join("brew.json"), r#"{"formulae": [], "casks": []}"#);
    let (store, absent) = (dir.join("store/store.db"), dir.join("absent"));
    crate::check::run(&crate::check::Args {
        store: store.clone(),
        machine: "mac".into(),
        brew: None,
        brew_input: Some(dir.join("brew.json")),
        servers_input: Some(dir.join("servers")),
        home: home.clone(),
        checkouts_root: Some(home.clone()),
        sessions_root: Some(absent.clone()),
        tailscale: Some(absent.clone()),
        dscl: Some(PathBuf::from(crate::common::DSCL)),
        crontab: Some(crontab),
        security: Some(crate::common::SECURITY.into()),
        threats_input: Some(absent.clone()),
        osv_crates_input: Some(absent.clone()),
        osv_npm_input: Some(absent.clone()),
        osv_pypi_input: Some(absent.clone()),
        osv_go_input: Some(absent),
        curl: None,
        system_root: sys.clone(),
        indicators: None,
        form: crate::answer::Form::Text,
        #[cfg(debug_assertions)]
        test_gate: None,
    })
    .unwrap();
    let w = WatchArgs {
        store: store.clone(),
        system_root: sys,
        home,
        sample_input: None,
        sample_every: SAMPLE,
        events_every: EVENTS_EVERY,
        alive_every: ALIVE,
        stall_limit: STALLED,
        standalone: false,
        background: false,
    };
    let folder = store::home(&store);
    (w, folder)
}

fn read_now(
    w: &WatchArgs,
    folder: &Path,
    only: Option<&BTreeSet<Reading>>,
    parsed: &mut crate::git_hooks::Parsed,
) -> Value {
    let id = store::id_if_current(&w.store).unwrap();
    read_held(w, &id, folder, only, parsed).unwrap().unwrap()
}

/// The history `READINGS` readings of the watcher leave, made in two statements: the rows
/// of its latest reading again, each time under a run id of its own, with what each names
/// as not read.
fn add_watcher_history(store: &Path) {
    let conn = Connection::open(store).unwrap();
    let run: String = conn
        .query_row(
            "SELECT run_id FROM coverage WHERE run_id LIKE 'watch-%' ORDER BY id DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let rows = conn
        .execute(
            "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
             INSERT INTO coverage (reader, run_id, observed_at, scope, kind, completeness,
                                   reason, cause)
             SELECT reader, run_id || '-' || i, observed_at, scope, kind, completeness,
                    reason, cause
             FROM n, coverage WHERE run_id = ?2",
            params![READINGS as i64, run],
        )
        .unwrap();
    assert!(rows as u64 >= READINGS, "{rows}");
    let lacks = conn
        .execute(
            "INSERT INTO coverage_lack (coverage, what, name)
             SELECT copy.id, l.what, l.name
             FROM coverage c JOIN coverage_lack l ON l.coverage = c.id
             JOIN coverage copy ON copy.run_id >= ?1 || '-' AND copy.run_id < ?1 || '.'
              AND copy.reader = c.reader AND copy.scope = c.scope AND copy.kind = c.kind
             WHERE c.run_id = ?1",
            [&run],
        )
        .unwrap();
    assert!(lacks as u64 >= READINGS, "{lacks}");
}

/// The steps SQLite takes for `work` on a Mac watched for a while, on its first day and
/// after `READINGS` readings of its watcher.
fn first_day_and_later<T>(tag: &str, work: impl Fn(&WatchArgs, &Path) -> T) -> (u64, u64) {
    let dir = crate::common::Scratch::new(tag);
    let (w, folder) = watched_for_a_while(&dir);
    let (_, first) = store::steps::counted(|| work(&w, &folder));
    add_watcher_history(&w.store);
    let (_, later) = store::steps::counted(|| work(&w, &folder));
    assert!(first > 0, "nothing was counted");
    (first, later)
}

#[test]
fn a_watchers_reading_settles_its_own_removals_and_never_those_of_places_it_did_not_read() {
    let dir = crate::common::Scratch::new("watch-settles");
    let (w, folder) = watched_for_a_while(&dir);
    std::fs::remove_file(w.home.join("Library/LaunchAgents/org.example.sync.plist")).unwrap();
    std::fs::remove_file(w.home.join("dev/api/.git/hooks/pre-commit")).unwrap();
    let live = |subject: &str| -> i64 {
        let conn = Connection::open(&w.store).unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM assertion WHERE layer = 'live' AND subject = ?1",
            [subject],
            |r| r.get(0),
        )
        .unwrap()
    };
    let (agent, hook) = (
        "file:machine:mac/Library/LaunchAgents/org.example.sync.plist",
        "file:machine:mac/dev/api/.git/hooks/pre-commit",
    );
    let (agents, hooks) = (
        reading("machine:mac", watched::AUTOSTART_KIND),
        reading("checkout:machine:mac/dev/api", watched::HOOK_KIND),
    );
    // The agent goes with its content; the hook, whose reading this was not, stays whole.
    let read = read_now(&w, &folder, Some(&[agents].into()), &mut Default::default());
    assert_eq!(
        (read["gone"].as_u64(), live(agent), live(hook)),
        (Some(1), 0, 4)
    );
    let read = read_now(&w, &folder, Some(&[hooks].into()), &mut Default::default());
    assert_eq!((read["gone"].as_u64(), live(hook)), (Some(1), 0));
}

#[test]
fn a_hook_every_checkout_stops_using_in_one_reading_is_counted_gone_once() {
    let dir = crate::common::Scratch::new("watch-gone-once");
    let (w, folder) = watched_for_a_while(&dir);
    let shared = w.home.join(".shared-hooks");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::write(shared.join("pre-push"), "#!/bin/sh\n").unwrap();
    let configs = ["api", "site"].map(|c| w.home.join(format!("dev/{c}/.git/config")));
    let set = |text: &str| {
        configs
            .iter()
            .for_each(|c| std::fs::write(c, text).unwrap())
    };
    set(&format!("[core]\n hooksPath = {}\n", shared.display()));
    read_now(&w, &folder, None, &mut Default::default());
    set("[core]\n hooksPath = /dev/null\n");
    let read = read_now(&w, &folder, None, &mut Default::default());
    assert_eq!(read["gone"].as_u64(), Some(1));
}

/// The keys of what Git parsed: the SHA-256 of each configuration's text.
fn parsed_keys(parsed: &crate::git_hooks::Parsed) -> BTreeSet<String> {
    parsed.records.keys().cloned().collect()
}

fn keys(texts: &[&str]) -> BTreeSet<String> {
    texts
        .iter()
        .map(|t| crate::sha256::hex(t.as_bytes()))
        .collect()
}

/// The checkouts `names` under `dev/` of `home`, as the store holds them.
fn found(home: &Path, names: &[&str]) -> Vec<checkouts::Checkout> {
    let checkout = |c: &&str| checkouts::Checkout {
        rel: format!("dev/{c}"),
        path: home.join(format!("dev/{c}")),
    };
    names.iter().map(checkout).collect()
}

#[test]
fn the_look_at_what_to_watch_and_the_reading_each_keep_what_git_parsed_for_the_next() {
    let dir = crate::common::Scratch::new("watch-keeps-parsed");
    let (w, folder) = watched_for_a_while(&dir);
    let config = w.home.join("dev/api/.git/config");
    let (before, after) = (
        "[core]\n hooksPath = /dev/null\n",
        "[core]\n hooksPath = x\n",
    );
    let look = |parsed: &mut _| {
        let found = found(&w.home, &["api"]);
        roots::places(&w.home, &w.system_root, "mac", &found, &[&w.home], parsed);
    };
    // One cache through a look, a reading of every place and the next look.
    let mut parsed = crate::git_hooks::Parsed::default();
    std::fs::write(&config, before).unwrap();
    look(&mut parsed);
    assert_eq!(parsed_keys(&parsed), keys(&[before]));
    std::fs::write(&config, after).unwrap();
    read_now(&w, &folder, None, &mut parsed);
    assert_eq!(parsed_keys(&parsed), keys(&[before, after]));
    look(&mut parsed);
    assert_eq!(parsed_keys(&parsed), keys(&[after]));
}

#[test]
fn a_reading_of_some_places_keeps_what_git_parsed_for_the_others() {
    let dir = crate::common::Scratch::new("watch-reading-keeps-parsed");
    let (w, folder) = watched_for_a_while(&dir);
    let config = |c: &str, text: &str| {
        std::fs::write(w.home.join(format!("dev/{c}/.git/config")), text).unwrap();
    };
    let (api, site, api_now) = (
        "[core]\n hooksPath = /dev/null\n",
        "[core]\n hooksPath = hooks\n",
        "[core]\n hooksPath = other\n",
    );
    config("api", api);
    config("site", site);
    let found = found(&w.home, &["api", "site"]);
    let mut parsed = crate::git_hooks::Parsed::default();
    roots::places(
        &w.home,
        &w.system_root,
        "mac",
        &found,
        &[&w.home],
        &mut parsed,
    );
    assert_eq!(parsed_keys(&parsed), keys(&[api, site]));
    // A reading of api's hooks alone adds what it parsed and keeps site's.
    config("api", api_now);
    let reading = reading("checkout:machine:mac/dev/api", watched::HOOK_KIND);
    read_now(&w, &folder, Some(&[reading].into()), &mut parsed);
    assert_eq!(parsed_keys(&parsed), keys(&[api, site, api_now]));
}

#[test]
fn a_finding_about_a_file_of_a_project_that_is_gone_keeps_its_own_words_and_is_not_reworded_as_not_read()
 {
    let dir = crate::common::Scratch::new("watch-project-gone-words");
    let (w, folder) = watched_for_a_while(&dir);
    // Add a new project after the first check with files that each raise an open finding:
    // a git hook, a Husky script, a package install script, an editor task and an agent hook.
    let put = |rel: &str, text: &str| {
        let p = w.home.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    };
    put("dev/vanished/.git/HEAD", "ref: refs/heads/main\n");
    put("dev/vanished/.git/hooks/pre-commit", "#!/bin/sh\necho hi\n");
    put("dev/vanished/.husky/pre-push", "#!/bin/sh\necho push\n");
    put(
        "dev/vanished/package.json",
        r#"{"name":"vanished","scripts":{"postinstall":"node setup.js"}}"#,
    );
    put(
        "dev/vanished/.vscode/tasks.json",
        r#"{"tasks":[{"label":"dev","runOptions":{"runOn":"folderOpen"}}]}"#,
    );
    put(
        "dev/vanished/.claude/settings.json",
        r#"{"hooks":{"PreToolUse":[{"command":"echo hi"}]}}"#,
    );
    // A full check discovers `dev/vanished` as a new checkout and opens a finding for each file.
    let absent = dir.join("absent");
    crate::check::run(&crate::check::Args {
        machine: "mac".into(),
        brew_input: Some(dir.join("brew.json")),
        servers_input: Some(dir.join("servers")),
        checkouts_root: Some(w.home.clone()),
        sessions_root: Some(absent.clone()),
        tailscale: Some(absent.clone()),
        dscl: Some(PathBuf::from(crate::common::DSCL)),
        crontab: Some(PathBuf::from(crate::common::CRONTAB)),
        security: Some(PathBuf::from(crate::common::SECURITY)),
        threats_input: Some(absent.clone()),
        osv_crates_input: Some(absent.clone()),
        osv_npm_input: Some(absent.clone()),
        osv_pypi_input: Some(absent.clone()),
        osv_go_input: Some(absent),
        ..reader_args(&w)
    })
    .unwrap();
    let snapshot = || -> Vec<(String, String, String, String, Option<i32>)> {
        let conn = Connection::open(&w.store).unwrap();
        let list = crate::finding_answer::list(&conn, crate::figures::now_secs()).unwrap();
        let mut mine: Vec<_> = list
            .findings
            .into_iter()
            .filter(|f| f.project_text.as_deref() == Some("checkout:machine:mac/dev/vanished"))
            .map(|f| {
                let r = f.finding.unwrap();
                (
                    r.id,
                    r.rule.unwrap_or_default(),
                    f.title,
                    f.short_title,
                    f.change,
                )
            })
            .collect();
        mine.sort_by(|a, b| a.0.cmp(&b.0));
        mine
    };
    let before = snapshot();
    assert_eq!(before.len(), 5, "{before:?}");

    // Delete the project folder before the next full check, then run a watcher's reading:
    // first targeted to its hooks, then of every place.
    std::fs::remove_dir_all(w.home.join("dev/vanished")).unwrap();
    let hooks = reading("checkout:machine:mac/dev/vanished", watched::HOOK_KIND);
    read_now(&w, &folder, Some(&[hooks].into()), &mut Default::default());
    read_now(&w, &folder, None, &mut Default::default());

    let after = snapshot();
    assert_eq!(after.len(), before.len(), "{after:?}");
    for (was, now) in before.iter().zip(&after) {
        assert_eq!(was.0, now.0);
        assert_eq!(was.1, now.1);
        assert_eq!(was.2, now.2, "title changed for {}", now.1);
        assert_eq!(was.3, now.3, "short_title changed for {}", now.1);
        assert_ne!(
            now.4,
            Some(crate::contract::v1::Change::NotRead as i32),
            "finding {} was marked not_read",
            now.1
        );
    }
}

#[test]
fn a_look_that_meets_no_checkout_drops_what_was_kept() {
    let dir = crate::common::Scratch::new("watch-look-meets-none");
    let (home, system) = (dir.join("home"), dir.join("system"));
    let text = "[core]\n hooksPath = hooks\n";
    std::fs::create_dir_all(home.join("dev/api/.git")).unwrap();
    std::fs::create_dir_all(&system).unwrap();
    std::fs::write(home.join("dev/api/.git/config"), text).unwrap();
    let mut parsed = crate::git_hooks::Parsed::default();
    let found = found(&home, &["api"]);
    roots::places(&home, &system, "mac", &found, &[&home], &mut parsed);
    assert_eq!(parsed_keys(&parsed), keys(&[text]));
    roots::places(&home, &system, "mac", &[], &[&home], &mut parsed);
    assert!(parsed.records.is_empty());
}

#[test]
fn a_watchers_reading_after_ten_thousand_readings_does_no_more_work_than_the_first() {
    // A reading that grew with the history would after months take longer than the quiet
    // second it waits, and hold the store from a full run and from the status as long.
    let (first, later) = first_day_and_later("watch-flat", |w, folder| {
        read_now(w, folder, None, &mut Default::default())
    });
    assert!(
        later < first + READINGS,
        "a reading took {first} steps, one after {READINGS} readings {later}"
    );
}

#[test]
fn the_status_after_ten_thousand_readings_does_no_more_work_than_on_the_first_day() {
    // The app asks for the status after every reading of its watcher and every sample. One
    // that grew with what the watcher has read would, after months of an open app, make the
    // panel slow and hold the store while the next reading waits.
    let (first, later) = first_day_and_later("status-flat", |w, _| {
        crate::status_answer(&w.store, &w.system_root, 1_800_000_000).unwrap()
    });
    assert!(
        later < first + READINGS,
        "the status took {first} steps on the first day, {later} after {READINGS} readings"
    );
}

#[test]
fn the_view_after_ten_thousand_readings_is_made_with_no_more_work_than_on_the_first_day() {
    // The owner's pages are written when asked for after a change; they must not take
    // longer the longer the app has been open.
    let (first, later) = first_day_and_later("view-flat", |w, _| {
        crate::write_view(&w.store, &w.system_root, false).unwrap()
    });
    assert!(
        later < first + READINGS,
        "the view took {first} steps on the first day, {later} after {READINGS} readings"
    );
}

fn reading(scope: &str, kind: &str) -> Reading {
    (scope.to_string(), kind.to_string())
}

#[test]
fn every_place_is_read_until_every_place_was_read_once_and_on_dropped_events() {
    let profiles = reading("machine:mac", watched::PROFILE_KIND);
    let partial = Changed::Readings([profiles.clone()].into());
    assert_eq!(to_read(&partial, false), None);
    assert_eq!(to_read(&partial, true), Some([profiles].into()));
    assert_eq!(to_read(&Changed::EveryPlace, true), None);
    assert_eq!(to_read(&Changed::None, true), None);
}

#[test]
fn pending_last_time_never_moves_back() {
    let (tx, _rx) = mpsc::channel();
    let pending = Pending::new(tx);
    let earlier = Instant::now();
    let later = earlier + Duration::from_secs(2);
    pending.record_at(Batch::Anywhere, later);
    pending.record_at(Batch::Anywhere, earlier);
    let t = pending.take().unwrap();
    assert_eq!((t.first, t.last), (later, later));
}

#[test]
fn more_reports_than_watched_places_stay_bounded_and_every_changed_place_is_read_again() {
    let (dir, lock) = held("watch-bounded-reports");
    let args = args_in(&dir);
    let agents = args.home.join("Library/LaunchAgents");
    std::fs::create_dir_all(&agents).unwrap();
    let mut w = ready(&args, &lock);
    let (tx, rx) = mpsc::channel();
    let initial_table = w.table.clone();
    w.pending = Arc::new(Pending::new(tx));
    w.pending.set_index(w.table.index(), false);

    // Establish a baseline for every watched place.
    assert!(w.read(&Changed::EveryPlace).unwrap().is_some());
    let zshrc = args.home.join(".zshrc");
    let home_real = std::fs::canonicalize(&args.home).unwrap();
    let agents_real = std::fs::canonicalize(&agents).unwrap();

    // Hold the run lock so the watcher cannot read while a flood of reports arrives.
    let held_lock = store::lock_run(&args.store).unwrap().unwrap();
    std::fs::write(&zshrc, "export A=1\n").unwrap();
    std::fs::write(agents.join("org.example.plist"), "<plist/>").unwrap();

    let place_count = w.places;
    let report_count = place_count * 10 + 50;
    let t0 = Instant::now();
    // An empty batch or an unwatched folder sends no wake and records nothing.
    w.pending.record_at(Batch::Folders(Vec::new()), t0);
    w.pending
        .record_at(Batch::Folders(vec![Path::new("/elsewhere/unwatched")]), t0);
    assert!(rx.try_recv().is_err());
    assert!(w.pending.take().is_none());

    for i in 0..report_count {
        let folder: &Path = if i % 2 == 0 { &home_real } else { &agents_real };
        w.pending.record_at(
            Batch::Folders(vec![folder]),
            t0 + Duration::from_millis(i as u64),
        );
    }

    // The channel holds at most one wake, and what is pending stays bounded by the table's
    // folders and readings while covering both changed places.
    assert!(matches!(rx.try_recv(), Ok(Msg::Events)));
    assert!(rx.try_recv().is_err());
    let taken = w.pending.take().unwrap();
    assert!(w.pending.take().is_none());
    assert_eq!(taken.folders, [home_real.clone()].into());
    let (changed, first, last) = w.probe(taken).unwrap();
    assert_eq!(first, t0);
    assert_eq!(last, t0 + Duration::from_millis((report_count - 1) as u64));
    let mac = crate::this_machine_named();
    match &changed {
        Changed::Readings(set) => {
            assert!(set.len() <= place_count);
            assert!(set.contains(&reading(&mac, watched::PROFILE_KIND)));
            assert!(set.contains(&reading(&mac, watched::AUTOSTART_KIND)));
        }
        other => panic!("expected Readings, got {other:?}"),
    }

    // Once the watcher can read again, both changed places are read and recorded.
    drop(held_lock);
    let counts = w.read(&changed).unwrap().unwrap();
    assert_eq!(counts["new"], 2, "{counts}");

    // Dropped or coalesced events (`Batch::Anywhere`) mark every place to be read again, even
    // when followed by attributable reports, and a fresh wake is sent after take.
    let zprofile = args.home.join(".zprofile");
    std::fs::write(&zprofile, "export B=2\n").unwrap();
    w.pending.record(Batch::Anywhere);
    w.pending.record(Batch::Folders(vec![&home_real]));
    assert!(matches!(rx.try_recv(), Ok(Msg::Events)));
    assert!(rx.try_recv().is_err());
    let (changed, _, _) = w.pending.take().and_then(|t| w.probe(t)).unwrap();
    assert_eq!(changed, Changed::EveryPlace);
    assert_eq!(to_read(&changed, true), None);
    let counts = w.read(&changed).unwrap().unwrap();
    assert_eq!(counts["new"], 1, "{counts}");

    // Updating the table while partial readings are pending promotes them to EveryPlace;
    // keeping the same structure leaves partial readings intact.
    w.pending.record(Batch::Folders(vec![&agents_real]));
    assert!(!w.set_table(initial_table.clone()));
    assert!(matches!(
        w.pending.take().unwrap().changed,
        Changed::Readings(_)
    ));

    w.pending.record(Batch::Folders(vec![&agents_real]));
    let mut updated = initial_table.clone();
    updated.insert_exact(
        PathBuf::from("/extra/folder"),
        PathBuf::from("/extra/folder/config"),
        false,
        Arc::new(reading("machine:mac", watched::SSH_KIND)),
        0,
    );
    assert!(w.set_table(updated));
    assert_eq!(w.pending.take().unwrap().changed, Changed::EveryPlace);
    // Changing the table when nothing is pending leaves nothing pending.
    assert!(w.set_table(initial_table));
    assert!(w.pending.take().is_none());

    // Merging drained changes preserves QUIET, caps at MOST_WAIT, and unions changed sets.
    let r1 = reading("machine:mac", watched::PROFILE_KIND);
    let r2 = reading("machine:mac", watched::AUTOSTART_KIND);
    let d1 = merge_due(
        None,
        Changed::Readings([r1.clone()].into()),
        t0,
        t0 + Duration::from_millis(200),
        t0,
    );
    assert_eq!(
        (d1.first, d1.at),
        (t0, t0 + Duration::from_millis(200) + QUIET)
    );
    let d2 = merge_due(
        Some(d1),
        Changed::Readings([r2.clone()].into()),
        t0 + Duration::from_secs(6),
        t0 + Duration::from_secs(6),
        t0,
    );
    assert_eq!(
        (d2.first, d2.at, d2.changed),
        (t0, t0 + MOST_WAIT, Changed::Readings([r1, r2].into()))
    );
    // A late-drained event from before a retry's start still waits QUIET after the retry's start.
    let retry = Due {
        first: t0 + Duration::from_secs(10),
        at: t0 + Duration::from_secs(40),
        changed: Changed::EveryPlace,
    };
    let d3 = merge_due(
        Some(retry),
        Changed::None,
        t0 + Duration::from_secs(5),
        t0 + Duration::from_secs(5),
        t0,
    );
    assert_eq!(
        (d3.first, d3.at, d3.changed),
        (
            t0 + Duration::from_secs(10),
            t0 + Duration::from_secs(10) + QUIET,
            Changed::EveryPlace
        )
    );
    drop(w);
}

#[test]
fn a_reading_a_look_made_due_at_once_is_not_put_off_by_events_drained_after_it() {
    let t0 = Instant::now();
    let r1 = reading("machine:mac", watched::PROFILE_KIND);
    let r2 = reading("machine:mac", watched::AUTOSTART_KIND);
    let found = due_now(None, Changed::Readings([r1.clone()].into()), t0);
    let later = t0 + Duration::from_millis(10);
    let merged = merge_due(
        Some(found),
        Changed::Readings([r2.clone()].into()),
        later,
        later,
        later,
    );
    assert!(merged.at <= later);
    assert_eq!(merged.changed, Changed::Readings([r1, r2].into()));
}

#[test]
fn the_look_at_what_to_watch_comes_at_least_every_minute_whatever_alive_every_says() {
    assert_eq!(look_every(Duration::from_secs(3600)), ALIVE);
    assert_eq!(look_every(Duration::from_secs(1)), Duration::from_secs(1));
}

#[test]
fn a_checkout_that_comes_under_the_home_folder_is_watched_with_no_stream_started_again() {
    let (dir, lock) = held("watch-new-checkout-no-restart");
    let args = args_in(&dir);
    std::fs::write(dir.join("brew.json"), r#"{"formulae": [], "casks": []}"#).unwrap();
    let absent = dir.join("absent");
    let run_check = || {
        crate::check::run(&crate::check::Args {
            machine: "mac".into(),
            brew_input: Some(dir.join("brew.json")),
            servers_input: Some(absent.clone()),
            checkouts_root: Some(args.home.clone()),
            sessions_root: Some(absent.clone()),
            tailscale: Some(absent.clone()),
            dscl: Some(PathBuf::from(crate::common::DSCL)),
            crontab: Some(PathBuf::from(crate::common::CRONTAB)),
            security: Some(PathBuf::from(crate::common::SECURITY)),
            threats_input: Some(absent.clone()),
            osv_crates_input: Some(absent.clone()),
            osv_npm_input: Some(absent.clone()),
            osv_pypi_input: Some(absent.clone()),
            osv_go_input: Some(absent.clone()),
            ..reader_args(&args)
        })
        .unwrap();
    };
    run_check();

    let (tx, rx) = mpsc::channel();
    let mut w = ready(&args, &lock);
    w.tx = tx.clone();
    w.pending = Arc::new(Pending::new(tx));
    w.subscribe().unwrap();
    assert_eq!(w.stream_starts, 1);
    assert_eq!(w.streams.len(), 1);
    let roots_before = w.roots.clone();
    assert!(w.read(&Changed::EveryPlace).unwrap().is_some());

    // A new checkout appears under home and a full check records it in the store.
    let hooks = args.home.join("dev/arrived/.git/hooks");
    std::fs::create_dir_all(&hooks).unwrap();
    std::fs::write(
        args.home.join("dev/arrived/.git/HEAD"),
        "ref: refs/heads/main\n",
    )
    .unwrap();
    run_check();

    // Rebuilding the table at the next look picks up the new checkout with no stream restart.
    let (moved, problems) = w.again().unwrap();
    assert!(moved);
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!(w.roots, roots_before);
    assert_eq!(
        w.stream_starts, 1,
        "stream restarted for a checkout under home"
    );
    // Drain any event from creating the checkout before testing live hook detection.
    let _ = w.pending.take();
    while rx.try_recv().is_ok() {}

    // A hook written in the new checkout arrives through the existing FSEvents stream.
    let hook = hooks.join("pre-commit");
    let end = Instant::now() + crate::common::GIVE_UP;
    let mut saw_hook = false;
    while Instant::now() < end {
        std::fs::write(&hook, "#!/bin/sh\necho hi\n").unwrap();
        if matches!(rx.recv_timeout(Duration::from_secs(2)), Ok(Msg::Events))
            && let Some((changed, _, _)) = w.pending.take().and_then(|t| w.probe(t))
        {
            let counts = w.read(&changed).unwrap().unwrap();
            if counts["new"].as_u64() == Some(1) {
                saw_hook = true;
                break;
            }
        }
    }
    assert!(saw_hook, "hook in newly arrived checkout was never read");
    drop(w);
}

#[test]
fn an_event_marked_dropped_reads_every_place() {
    let (dir, lock) = held("watch-dropped-reads-all");
    let args = args_in(&dir);
    let agents = args.home.join("Library/LaunchAgents");
    std::fs::create_dir_all(&agents).unwrap();
    std::fs::write(args.home.join(".zshrc"), "export A=1\n").unwrap();
    std::fs::write(agents.join("org.example.a.plist"), "<plist/>\n").unwrap();
    let mut w = ready(&args, &lock);
    let (tx, _rx) = mpsc::channel();
    w.pending = Arc::new(Pending::new(tx));
    w.pending.set_index(w.table.index(), false);
    assert!(w.read(&Changed::EveryPlace).unwrap().is_some());

    // Change two places in separate folders, then feed a dropped-event batch (MustScanSubDirs |
    // UserDropped, then KernelDropped) through `fsevents::classify`.
    for (flag, version) in [(0x01 | 0x02, "two"), (0x01 | 0x04, "three")] {
        std::fs::write(args.home.join(".zshrc"), format!("export A={version}\n")).unwrap();
        std::fs::write(
            agents.join("org.example.a.plist"),
            format!("<plist><!-- {version} --></plist>\n"),
        )
        .unwrap();
        let batch = fsevents::classify(&[flag], &[Some(Path::new("/"))]);
        assert_eq!(batch, Batch::Anywhere, "{flag:#x}");
        w.pending.record(batch);
        let (changed, _, _) = w.pending.take().and_then(|t| w.probe(t)).unwrap();
        assert_eq!(changed, Changed::EveryPlace, "{flag:#x}");
        let counts = w.read(&changed).unwrap().unwrap();
        assert_eq!(counts["changed"].as_u64(), Some(2), "{flag:#x}: {counts}");
    }
    drop(w);
}

/// What one look at what to watch makes due: whether at once, and of what.
fn look_now(w: &mut Watcher) -> Option<(bool, Changed)> {
    let (mut due, now) = (None, Instant::now());
    assert!(w.look(now, &mut due));
    due.map(|d| (d.at == now, d.changed))
}

#[test]
fn a_look_reads_at_once_what_it_finds_changed_and_after_a_reading_of_some_places_every_place_once()
{
    // The bound of a minute holds whatever the events did: what a look finds differing is due
    // at once, with no quiet second. After a reading of some places one reading of every place
    // is owed, and then no look reads anything while nothing changes, or a watcher would read
    // every place at every look, for ever.
    let (dir, lock) = held("watch-look-owed");
    let args = args_in(&dir);
    let zshrc = args.home.join(".zshrc");
    std::fs::write(&zshrc, "one\n").unwrap();
    // Past the second after a change in which its signature is not trusted.
    let settle = || std::thread::sleep(Duration::from_millis(1100));
    settle();
    let mut w = ready(&args, &lock);
    assert!(w.read(&Changed::EveryPlace).unwrap().is_some());
    assert_eq!((look_now(&mut w), look_now(&mut w)), (None, None));
    // Of the same length, and no event is given: the look finds it.
    std::fs::write(&zshrc, "two\n").unwrap();
    settle();
    let profiles: BTreeSet<Reading> =
        [reading(&crate::this_machine_named(), watched::PROFILE_KIND)].into();
    assert_eq!(
        look_now(&mut w),
        Some((true, Changed::Readings(profiles.clone())))
    );
    let counts = w.read(&Changed::Readings(profiles)).unwrap().unwrap();
    assert_eq!(counts["changed"], 1, "{counts}");
    assert_eq!(look_now(&mut w), Some((true, Changed::EveryPlace)));
    assert!(w.read(&Changed::EveryPlace).unwrap().is_some());
    assert_eq!((look_now(&mut w), look_now(&mut w)), (None, None));
}

/// The latest reading of each scope and kind of the watched places: scope, kind, the run that
/// made it and its completeness.
fn latest_watched(store: &Path) -> Vec<(String, String, String, String)> {
    let conn = Connection::open(store).unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT scope, kind, run_id, completeness FROM coverage c
             WHERE reader = 'watched-places'
               AND id = (SELECT MAX(id) FROM coverage l
                         WHERE (l.reader, l.scope, l.kind) = (c.reader, c.scope, c.kind))
             ORDER BY scope, kind",
        )
        .unwrap();
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn a_reading_of_one_watched_place_writes_its_own_coverage_alone_and_every_other_keeps_its_time() {
    // A reading of one place that wrote coverage for every place would say all of them were
    // read when they were not. A place that leads into Documents keeps it said that the reader
    // did not look there: only a reading of every place can say what it met.
    let dir = crate::common::Scratch::new("watch-reading-one");
    let (w, folder) = watched_for_a_while(&dir);
    std::fs::create_dir_all(w.home.join("Documents/ssh")).unwrap();
    std::fs::write(w.home.join("Documents/ssh/config"), "Host web\n").unwrap();
    std::os::unix::fs::symlink(w.home.join("Documents/ssh"), w.home.join(".ssh")).unwrap();
    read_now(&w, &folder, None, &mut Default::default());
    let before = latest_watched(&w.store);
    let last_read = || -> Option<i64> {
        let conn = Connection::open(&w.store).unwrap();
        conn.query_row("SELECT last_read FROM watcher", [], |r| r.get(0))
            .unwrap()
    };
    let read_every_place = last_read();
    std::fs::write(w.home.join(".zshrc"), "export EDITOR=ed\n").unwrap();
    let profiles = reading("machine:mac", watched::PROFILE_KIND);
    let read = read_now(
        &w,
        &folder,
        Some(&[profiles].into()),
        &mut Default::default(),
    );
    assert_eq!(read["changed"], 1, "{read}");
    let after = latest_watched(&w.store);
    assert_eq!(after.len(), before.len());
    let read_again = |scope: &str, kind: &str| {
        (kind == watched::PROFILE_KIND && scope == "machine:mac")
            || (kind == "content of a watched file"
                && (scope.ends_with("/.zshrc") || scope.ends_with("/etc/zshrc")))
    };
    for (was, now) in before.iter().zip(&after) {
        assert_eq!((&was.0, &was.1), (&now.0, &now.1));
        if read_again(&now.0, &now.1) {
            assert_ne!(was.2, now.2, "{now:?}");
        } else {
            assert_eq!(was, now, "read again though no change was in it");
        }
    }
    assert_eq!(before.iter().filter(|r| read_again(&r.0, &r.1)).count(), 3);
    let guarded = after.iter().find(|r| r.1 == crate::guarded::KIND).unwrap();
    assert_eq!(guarded.3, "none");
    // When every place was last read is not moved by a reading of some.
    assert_eq!(last_read(), read_every_place);
}

#[test]
fn a_problem_the_watcher_prints_holds_no_secret_what_failed_said_and_marks_the_cut() {
    // What failed can repeat what the system or a tool said: a token in it is cut, marked as
    // in a failure's detail.
    let token = format!(
        "{}{}",
        ["gh", "p_"].concat(),
        "Q7mZ2xK9pL4vR8nT3wY6bH1cJ5dF0gS2aE7u"
    );
    let line = problem(
        "events_failed",
        &format!("the log said ?t={token} and stopped"),
    );
    let detail = line["detail_text"].as_str().unwrap();
    assert!(
        !detail.contains(&token)
            && detail.contains(&crate::secrets::mark("gitleaks:github-pat", 40)),
        "{detail}"
    );
}

#[test]
fn a_problem_s_detail_keeps_the_place_s_name_breaks_no_mark_and_holds_none_a_source_wrote() {
    // The place and why are cut each on its own, so why, however long, never takes the name
    // with it; the cap never breaks a mark; and a mark a source wrote is its text.
    let place = Path::new("/Users/example/Library/LaunchAgents");
    let long = "x".repeat(crate::secrets::LINE_CAP + 1);
    let detail = |v: Value| v["detail_text"].as_str().unwrap().to_string();
    assert_eq!(
        detail(place_problem(place, &long)),
        format!(
            "{}: {}",
            place.display(),
            crate::secrets::mark(crate::secrets::TOO_LONG, long.len())
        )
    );
    let token = format!(
        "{}{}",
        ["gh", "p_"].concat(),
        "Q7mZ2xK9pL4vR8nT3wY6bH1cJ5dF0gS2aE7u"
    );
    assert_eq!(
        detail(problem(
            "read_failed",
            &format!("{} ?t={token}", "y".repeat(240))
        )),
        format!("{} ?t=…", "y".repeat(240))
    );
    assert_eq!(
        detail(problem("read_failed", "x \\cut{gitleaks:github-pat 40}")),
        "x \\u{5c}cut{gitleaks:github-pat 40}"
    );
    // The name stays when nothing can be cut, and a failure's detail has the same cap.
    assert_eq!(
        crate::secrets::without_patterns(|| detail(place_problem(place, "denied"))),
        format!(
            "{}: {}",
            place.display(),
            crate::secrets::mark(crate::secrets::NO_PATTERNS, 6)
        )
    );
    let failure = status::failure(Some("watch"), "usage", "m", "e", &long);
    assert_eq!(
        failure["errors"][0]["detail_text"],
        crate::secrets::mark(crate::secrets::TOO_LONG, long.len())
    );
    let near = format!("{} ?t={token}", "y".repeat(240));
    let failure = status::failure(Some("watch"), "usage", "m", "e", &near);
    assert_eq!(
        failure["errors"][0]["detail_text"],
        format!("{} ?t=…", "y".repeat(240))
    );
}

#[test]
fn a_failed_full_check_is_no_longer_said_once_a_check_has_finished_after_it_and_is_while_none_has()
{
    let (dir, lock) = held("watch-check-after");
    let store_path = dir.join("store.db");
    let conn = store::open_or_make(&store_path).unwrap();
    let store_id = store::id(&conn).unwrap();
    drop(conn);
    let since = crate::figures::now_secs() - 10;
    put_lock(&lock, &format!("{since}\nheartbeat\nready"));
    assert!(
        mark(
            &store_path,
            &store_id,
            Report(FULL_CHECK, Some("exit status: 1")),
            since
        )
        .unwrap()
    );
    assert!(
        mark(
            &store_path,
            &store_id,
            Report(EVENTS, Some("invented")),
            since
        )
        .unwrap()
    );
    let at: i64 = store::open_read_only(&store_path)
        .unwrap()
        .query_row(
            "SELECT at FROM watcher_failed WHERE what = ?1",
            [FULL_CHECK],
            |r| r.get(0),
        )
        .unwrap();
    let standing = || -> Vec<String> {
        let conn = store::open_read_only(&store_path).unwrap();
        failures(&conn, &Lock::read(&dir))
            .unwrap()
            .into_iter()
            .map(|f| f.what)
            .collect()
    };
    let finished = |t: i64, id: &str| {
        let conn = store::open(&store_path).unwrap();
        store::journal_note(&conn, t, id, "run_finished", "").unwrap();
    };
    // A check that finished before it, or in the same second, does not end it, nor does a
    // run after it told to read less than a full check reads.
    finished(at - 100, "before");
    finished(at, "same-second");
    let conn = store::open(&store_path).unwrap();
    store::journal_note(&conn, at + 1, "narrowed", "run_narrowed", "").unwrap();
    drop(conn);
    finished(at + 1, "narrowed");
    assert_eq!(standing(), [EVENTS, FULL_CHECK]);
    // A check by hand finished after it: the failure is over, and only that one.
    finished(at + 1, "by-hand");
    assert_eq!(standing(), [EVENTS]);
}

#[test]
fn only_a_busy_store_is_a_reading_skipped_and_every_other_error_is_recorded() {
    let busy =
        rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY), None);
    let locked = rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_LOCKED),
        None,
    );
    let full =
        rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL), None);
    let io: Box<dyn Error> = std::io::Error::other("invented").into();
    let words: Box<dyn Error> = "database is locked".into();
    let skip = to_mark::<()>(&Err(busy.into()), |_| None).unwrap_err();
    assert_eq!(skip.code, Code::StoreBusy);
    for e in [locked.into(), full.into(), io, words] {
        let said = e.to_string();
        assert_eq!(to_mark::<()>(&Err(e), |_| None).unwrap(), Some(said));
    }
    // A reading that read records its own failure, or clears one.
    let own = |failed: &Option<String>| failed.clone();
    for failed in [None, Some("invented".to_string())] {
        assert_eq!(to_mark(&Ok(failed.clone()), own).unwrap(), failed);
    }
}

#[test]
fn a_failure_recorded_while_the_clock_is_behind_the_watcher_s_start_is_still_read() {
    let (dir, lock) = held("watch-clock-behind");
    let store_path = dir.join("store.db");
    let conn = store::open_or_make(&store_path).unwrap();
    let store_id = store::id(&conn).unwrap();
    drop(conn);
    let since = crate::figures::now_secs() + 600;
    put_lock(&lock, &format!("{since}\nheartbeat\nready"));
    assert!(
        mark(
            &store_path,
            &store_id,
            Report(PLACES, Some("invented")),
            since
        )
        .unwrap()
    );
    let conn = store::open_read_only(&store_path).unwrap();
    let failed: Vec<_> = failures(&conn, &Lock::read(&dir))
        .unwrap()
        .into_iter()
        .map(|f| (f.what, f.at))
        .collect();
    assert_eq!(failed, [(PLACES.to_string(), since)]);
}

#[test]
fn the_status_names_three_unwatched_places_as_their_problem_lines_do_and_counts_the_rest() {
    // Each named place is said as its problem line says it: the name whole, whatever it
    // looks like, and why cut on its own, so neither takes the other places or the count
    // with it. What a source wrote breaks no line and carries no secret.
    let (dir, lock) = held("watch-unwatched");
    let store_path = dir.join("store.db");
    let conn = store::open_or_make(&store_path).unwrap();
    let store_id = store::id(&conn).unwrap();
    drop(conn);
    put_lock(
        &lock,
        &format!("{}\nheartbeat\nready", crate::figures::now_secs() - 10),
    );
    let token = format!(
        "{}{}",
        ["gh", "p_"].concat(),
        "Q7mZ2xK9pL4vR8nT3wY6bH1cJ5dF0gS2aE7u"
    );
    let shown = |left: &BTreeMap<PathBuf, String>| {
        assert!(
            mark(
                &store_path,
                &store_id,
                Report(PLACES, unwatched(left).as_deref()),
                0
            )
            .unwrap()
        );
        store::read(&store_path, |c| {
            Ok(watcher(&Lock::read(&store::home(&store_path)), Some(c))?.unwrap())
        })
        .unwrap()
        .failed[0]
            .detail_text
            .clone()
    };
    let lines = |left: &BTreeMap<PathBuf, String>| -> Vec<String> {
        left.iter()
            .take(3)
            .map(|(place, why)| {
                place_problem(place, why)["detail_text"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect()
    };
    let assert_summary = |left: &BTreeMap<PathBuf, String>, said: &str, count: &str, rest: &str| {
        assert!(said.starts_with(count) && said.ends_with(rest), "{said}");
        let mut remaining = said;
        for detail in lines(left) {
            remaining = remaining
                .split_once(&detail)
                .unwrap_or_else(|| panic!("{detail}: {said}"))
                .1;
        }
        for place in left.keys().skip(3) {
            assert!(!said.contains(place.to_str().unwrap()), "{said}");
        }
    };
    let denied = |first: String| -> BTreeMap<PathBuf, String> {
        [
            first,
            "/Users/example/b".into(),
            "/Users/example/c".into(),
            "/Users/example/d".into(),
        ]
        .into_iter()
        .map(|p| (PathBuf::from(p), "denied".to_string()))
        .collect()
    };
    for first in [
        "/Users/example/a`b --secret x/pre-commit".to_string(),
        "/Users/example/a/x?token=/pre-commit".to_string(),
        format!("/Users/example/a/{token}/hooks"),
    ] {
        let left = denied(first.clone());
        let shown = shown(&left);
        assert_summary(&left, &shown, "4 places not watched live", "and 1 more");
        assert!(shown.contains(&format!("{first}: denied")), "{shown}");
    }
    let mut left = denied("/Users/example/a'b".into());
    left.insert(
        "/Users/example/a'c --password x/pre-commit".into(),
        "denied".into(),
    );
    let summary = shown(&left);
    assert_summary(&left, &summary, "5 places not watched live", "and 2 more");
    assert!(summary.contains("/Users/example/a'b: denied"), "{summary}");
    assert!(
        summary.contains("/Users/example/a'c --password x/pre-commit: denied"),
        "{summary}"
    );

    let left: BTreeMap<PathBuf, String> = [
        (
            "/Users/example/a\nodd",
            "denied \\cut{gitleaks:github-pat 40}".to_string(),
        ),
        ("/Users/example/b", format!("refused ?t={token}")),
        ("/Users/example/c", "x".repeat(300)),
        ("/Users/example/d", "denied".to_string()),
        ("/Users/example/e", "denied".to_string()),
    ]
    .into_iter()
    .map(|(p, why)| (PathBuf::from(p), why))
    .collect();
    let said = lines(&left);
    let all = shown(&left);
    assert_summary(&left, &all, "5 places not watched live", "and 2 more");
    assert!(
        !all.contains('\n')
            && !all.contains(&token)
            && all.contains("/Users/example/a\\u{a}odd: denied \\u{5c}cut{")
            && all.contains(&crate::secrets::mark("gitleaks:github-pat", 40))
            && said[2].ends_with('…')
            && said[2].chars().count() == status::TEXT_CAP,
        "{all}"
    );
    let one: BTreeMap<PathBuf, String> = [("/Users/example/d".into(), "denied".into())]
        .into_iter()
        .collect();
    let one = shown(&one);
    assert!(one.starts_with("1 place not watched live"), "{one}");
    assert!(one.ends_with("/Users/example/d: denied"), "{one}");
    assert_eq!(unwatched(&BTreeMap::new()), None);
    // A long name is shortened, and the reason always keeps room: all it needs, or half
    // when both are long.
    let name = format!("/Users/example/{}", "l".repeat(300));
    let said = place_said(Path::new(&name), "denied");
    assert!(said.ends_with("l…: denied") && said.starts_with("/Users/example/lll"));
    assert_eq!(said.chars().count(), status::TEXT_CAP);
    let said = place_said(Path::new(&name), &"x".repeat(300));
    let (name_part, why) = said.split_once(": ").unwrap();
    assert_eq!(
        (name_part.chars().count(), why.chars().count()),
        (127, 127),
        "{said}"
    );
    // A detail that is not what this build keeps is a source's text, cut whole.
    let odd = format!("not kept by this build ?t={token}");
    assert!(mark(&store_path, &store_id, Report(PLACES, Some(&odd)), 0).unwrap());
    let shown = store::read(&store_path, |c| {
        Ok(watcher(&Lock::read(&store::home(&store_path)), Some(c))?.unwrap())
    })
    .unwrap()
    .failed[0]
        .detail_text
        .clone();
    assert_eq!(shown, crate::secrets::said(&odd));
    assert!(!shown.contains(&token));
}

#[test]
fn this_machine_reads_held_mac_from_meta_before_coverage() {
    let dir = crate::common::Scratch::new("watch-this-machine");
    let conn = store::open_or_make(&dir.join("store.db")).unwrap();
    store::this_mac(&conn, "held-mac").unwrap();
    assert_eq!(
        crate::this_machine_or_named(&conn).unwrap(),
        "machine:held-mac"
    );
    assert!(crate::this_machine_named().starts_with("machine:"));
}

#[test]
fn watcher_writes_do_nothing_inside_their_transaction_when_the_store_id_changed() {
    let (dir, lock) = held("watch-tx-store-id");
    let args = args_in(&dir);
    let mut w = ready(&args, &lock);
    let old_id = w.store_id.clone();

    // Replace `args.store` with a brand-new store (different `store_id`) holding one
    // existing `watcher_failed` row so clearing against the old id is tested too.
    for end in ["", "-wal", "-shm"] {
        let mut p = args.store.as_os_str().to_os_string();
        p.push(end);
        let _ = std::fs::remove_file(PathBuf::from(p));
    }
    let new_conn = store::open_or_make(&args.store).unwrap();
    let new_id = store::id(&new_conn).unwrap();
    assert_ne!(new_id, old_id);
    drop(new_conn);
    assert!(mark(&args.store, &new_id, Report(READ, Some("existing")), 0).unwrap());

    // Pending full-check and unwatched-places marks write nothing into the new store and
    // signal the watcher to leave.
    w.check_result = Some(Err("invented full check failure".into()));
    w.unwatched = Some(Some("invented unwatched place".into()));
    w.mark_pending();
    assert!(w.left);
    let rows = || -> Vec<String> {
        let conn = store::open_read_only(&args.store).unwrap();
        conn.prepare("SELECT what FROM watcher_failed ORDER BY what")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    assert_eq!(rows(), [READ]);

    // Clearing a failure against the old store id does not delete the new store's row.
    assert!(!mark(&args.store, &old_id, Report(READ, None), 0).unwrap());
    assert!(!mark(&args.store, &old_id, Mark::Restart, 0).unwrap());
    assert_eq!(rows(), [READ]);
    w.left = false;
    w.standing.insert(READ);
    w.mark_held(READ, None);
    assert!(w.left);
    assert_eq!(rows(), [READ]);

    // A watched-places reading under the old store id writes nothing into the new store.
    let read = read_held(
        &args,
        &old_id,
        &store::home(&args.store),
        None,
        &mut Default::default(),
    )
    .unwrap();
    assert!(read.is_none());
    let conn = store::open_read_only(&args.store).unwrap();
    let watcher_rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM watcher", [], |r| r.get(0))
        .unwrap();
    let cov_rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM coverage", [], |r| r.get(0))
        .unwrap();
    assert_eq!((watcher_rows, cov_rows), (0, 0));
    drop(conn);

    // A sample inside its transaction against the old store id writes nothing; against the
    // new store id it proceeds.
    let sample_file = dir.join("sample.json");
    std::fs::write(
        &sample_file,
        r#"{"at":1795000000,"processes":[],"connections":[]}"#,
    )
    .unwrap();
    let mut conn = store::open(&args.store).unwrap();
    {
        let tx = conn.transaction().unwrap();
        let skipped = sample_if_same(
            &tx,
            &old_id,
            &args.store,
            Some(&sample_file),
            &mut Default::default(),
        )
        .unwrap();
        assert!(skipped.is_none());
        let ran = sample_if_same(
            &tx,
            &new_id,
            &args.store,
            Some(&sample_file),
            &mut Default::default(),
        )
        .unwrap();
        assert!(ran.is_some());
    }
}
