use super::*;

#[test]
fn counts_older_than_two_days_are_deleted_so_the_store_does_not_grow_with_the_readings() {
    // The watcher reads for as long as the Mac runs. A reading that read nothing writes no
    // row of counts; each of these reads a program start.
    let dir = installed("keep");
    let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    let now = 1_791_000_000;
    let mut text = String::new();
    let mut read = |conn: &mut rusqlite::Connection, at: i64, seq: u64| {
        text.push_str(&(exec(seq, OBJECT) + "\n"));
        std::fs::write(dir.join(LOG).join("exec-20261004T00.jsonl"), &text).unwrap();
        reading(conn, &dir, at);
    };
    read(&mut conn, now - KEEP - 1, 1);
    read(&mut conn, now - KEEP + 1, 2);
    read(&mut conn, now, 3);
    let kept: Vec<i64> = conn
        .prepare("SELECT at FROM event_count ORDER BY at")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(kept, [now - KEEP + 1, now]);
}

#[test]
fn the_pages_basis_moves_with_a_start_read_or_a_new_state_and_not_with_a_reading_alone() {
    // A click after new program starts writes the pages that count them again; a reading
    // every ten seconds that took nothing writes nothing, or every click would.
    let dir = installed("basis");
    let (log, plist) = (dir.join(LOG), dir.join(PLIST));
    let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    let read = |conn: &mut rusqlite::Connection, at: i64| {
        reading(conn, &dir, at);
        basis(conn).unwrap()
    };
    let now = crate::figures::now_secs();
    let first = read(&mut conn, now);
    std::fs::write(log.join("exec-20261004T00.jsonl"), exec(1, OBJECT) + "\n").unwrap();
    let started = read(&mut conn, now + 10);
    assert_ne!(started, first);
    assert_eq!(read(&mut conn, now + 20), started);
    // The collector is established to record file events: the pages that said the rules
    // for files do not watch are written again.
    std::fs::write(
        dir.join(COLLECTS),
        r#"["/usr/bin/eslogger","exec","create","rename"]"#,
    )
    .unwrap();
    let collecting = read(&mut conn, now + 25);
    assert_ne!(collecting, started);
    std::fs::remove_file(&plist).unwrap();
    std::fs::remove_file(dir.join(FILTER_PLIST)).unwrap();
    let removed = read(&mut conn, now + 30);
    let _ = std::fs::remove_dir_all(&dir);
    assert_ne!(removed, collecting);
}

#[test]
fn matches_are_served_by_the_hour_for_the_last_day_and_the_week_and_deleted_after_a_week() {
    // The owner tunes the rules on a week of counts; the status serves the last day. Both
    // are kept by the hour of the reading, so the hour that holds the start of the span
    // counts whole, and an hour older than the week is deleted.
    let dir = installed("hours");
    let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    // On the hour, so that each reading below is in an hour of its own.
    let now = 1_791_000_000;
    assert_eq!(now % HOUR, 0);
    let log = dir.join(LOG).join("exec-20261004T00.jsonl");
    let mut text = String::new();
    for (seq, at) in [
        (1, now - KEEP_MATCHES - HOUR),
        (2, now - KEEP_MATCHES),
        (3, now - DAY - HOUR),
        (4, now - DAY),
        (5, now),
    ] {
        text.push_str(
            &exec(seq, OBJECT)
                .replace(
                    r#"["git","status","--short"]"#,
                    r#"["sw_vers","-productVersion"]"#,
                )
                .replace("/usr/bin/git", "/usr/bin/sw_vers"),
        );
        text.push('\n');
        std::fs::write(&log, &text).unwrap();
        reading(&mut conn, &dir, at);
    }
    let l = level(&conn, now).unwrap().unwrap();
    let hours: i64 = conn
        .query_row("SELECT COUNT(*) FROM rule_match", [], |r| r.get(0))
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let sw_vers = "5de06a6f-673a-4fc0-8d48-bcfe3837b033";
    assert_eq!(l.matches_last_day[sw_vers], 2);
    assert_eq!(l.matches_last_week[sw_vers], 4);
    assert_eq!(hours, 4);
}

#[test]
fn a_loss_holds_this_mac_in_part_until_a_full_check_read_it_again_whatever_the_clock_says() {
    // No false calm, and no state a person cannot wait out. A loss stands while the store
    // received it from the latest finished full check's own reading on, or at any time when
    // none has finished: a check whose reading came after the loss read again what the
    // unseen moment could have left. The journal's sequence decides, never the stamps, so a
    // clock set back cannot put a later loss before the check. A check that runs, failed or
    // was killed clears nothing. The day still says the loss: `rules.judged` and the caveats
    // keep their span. A check's own reading is stamped with its start, as a run writes it.
    let dir = crate::common::Scratch::new("events-since-check");
    let conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    let now = 1_791_000_000;
    let sql = |q: &str, p: &[i64]| {
        conn.execute(q, rusqlite::params_from_iter(p)).unwrap();
    };
    sql(
        "INSERT INTO event_level (id, read_at, state) VALUES (1, ?1, 'running')",
        &[now],
    );
    sql(
        "INSERT INTO event_files (kind, collected) VALUES ('create', 0), ('rename', 0)",
        &[],
    );
    let restart = |at: i64| counted(&conn, at, [1, 1, 0, 0]);
    let read = |at: i64, files_lost: i64| counted(&conn, at, [1, 0, 1, files_lost]);
    let note = |at: i64, run: &str, entry: &str| {
        crate::store::journal_note(&conn, at, run, entry, "").unwrap()
    };
    // Whether a loss stands since the check, whether `rules.judged` is `part`, and how many
    // caveats the day says.
    let state = || {
        let l = level(&conn, now).unwrap().unwrap();
        let part = crate::status::rules_now(Some(&l), true).judged
            == crate::contract::v1::Judged::Part as i32;
        (l.lost_since_check(), part, words(&l).caveats.len())
    };
    // A restart read more than a day ago, and no full check has finished: the day is whole,
    // this Mac is not.
    restart(now - DAY - HOUR);
    assert_eq!(state(), (true, false, 0));
    // A check killed and one running, both begun after it, clear nothing, though a watcher
    // read the log in the second the running one began.
    note(now - 3 * HOUR, "killed", "run_started");
    note(now - 2 * HOUR, "running", "run_started");
    read(now - 2 * HOUR, 0);
    assert_eq!(state(), (true, false, 0));
    // A restart a watcher read in the second a check began, before the check's own reading:
    // it counts as since that check, as its stamp says.
    note(now - 90 * 60, "within", "run_started");
    restart(now - 90 * 60);
    read(now - 90 * 60, 0);
    note(now - 90 * 60 + 60, "within", "run_finished");
    assert_eq!(state(), (true, true, 1));
    // A finished check begun after the restarts clears this Mac's state; the day's judgement
    // and its caveat stay.
    note(now - HOUR, "after", "run_started");
    read(now - HOUR, 0);
    note(now - HOUR + 60, "after", "run_finished");
    assert_eq!(state(), (false, true, 1));
    // A restart read after it by a clock set back ten minutes, stamped before it began,
    // holds this Mac in part all the same, also after the store is vacuumed.
    sql("DELETE FROM event_count WHERE at = ?1", &[now - DAY - HOUR]);
    restart(now - HOUR - 600);
    conn.execute_batch("VACUUM").unwrap();
    assert_eq!(state(), (true, true, 1));
    note(now - HOUR + 100, "back", "run_started");
    read(now - HOUR + 100, 0);
    note(now - HOUR + 160, "back", "run_finished");
    assert_eq!(state(), (false, true, 1));
    // An observed loss stands even before collection can be verified again.
    read(now - HOUR + 200, 1);
    assert_eq!(state(), (true, true, 1));
    sql("UPDATE event_files SET collected = 1", &[]);
    note(now - HOUR + 300, "later", "run_started");
    assert_eq!(state(), (true, true, 1));
    // Once that check has read and finished, the file event lost before it is behind it;
    // one lost after it, stamped before it began, is not.
    read(now - HOUR + 300, 0);
    note(now - HOUR + 360, "later", "run_finished");
    assert_eq!(state(), (false, true, 1));
    read(now - HOUR + 250, 1);
    assert_eq!(state(), (true, true, 1));
}

#[test]
fn a_loss_read_after_a_check_began_counts_since_it_and_one_read_before_does_not_whatever_the_clock()
{
    // No false calm. A reading carries where the journal stood when it was written, so a
    // loss the store received after the latest finished full check began holds this Mac in
    // part whatever its stamp: of program starts or of file events, one followed by a
    // reading a clock set back stamped with the check's start, and one kept past two days by
    // a clock stepped forward. A loss received before the check is behind it, though a clock
    // ahead stamped it after the check's start. These checks' own readings of the log failed,
    // so no reading carries a check's stamp but the one a clock set back gave.
    let dir = installed("since-seq");
    let root = dir.to_path_buf();
    let collects = r#"["/usr/bin/eslogger","exec","create","rename"]"#;
    std::fs::write(root.join(COLLECTS), collects).unwrap();
    let log = root.join(LOG).join("exec-20261004T00.jsonl");
    let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    let start = crate::figures::now_secs();
    let mut lines = String::new();
    // Program starts by their numbers, and file events by theirs, negative.
    let mut read = |conn: &mut Connection, at: i64, seqs: &[i64]| {
        for &seq in seqs {
            let line = match seq {
                s if s > 0 => exec(s as u64, OBJECT),
                s => created(-s as u64, "/Users/example/a"),
            };
            lines.push_str(&(line + "\n"));
        }
        std::fs::write(&log, &lines).unwrap();
        reading(conn, &root, at);
    };
    let lost = |conn: &Connection| level(conn, start).unwrap().unwrap().lost_since_check();
    let check = |conn: &Connection, run: &str, at: i64| {
        crate::store::journal_note(conn, at, run, "run_started", "").unwrap();
        crate::store::journal_note(conn, at + 60, run, "run_finished", "").unwrap();
    };
    read(&mut conn, start + 500, &[1, 3]);
    check(&conn, "check", start);
    assert!(!lost(&conn));
    read(&mut conn, start + 100, &[4, -1, -3]);
    assert!(lost(&conn));
    check(&conn, "next", start + 200);
    assert!(!lost(&conn));
    read(&mut conn, start + 300, &[6]);
    read(&mut conn, start + 200, &[7]);
    assert!(lost(&conn));
    // A run told to read less than a full check reads is no check: the loss stays counted.
    crate::store::journal_note(&conn, start + 400, "given", "run_narrowed", "").unwrap();
    check(&conn, "given", start + 400);
    assert!(lost(&conn));
    read(&mut conn, start + 3 * DAY, &[8]);
    assert!(lost(&conn));
}

#[test]
fn a_loss_read_while_a_check_downloads_is_kept_past_two_days_and_counted_once_it_finishes() {
    // No false calm. A check writes its start and lets the store go while it downloads; a
    // loss a watcher reads then is since that check. A clock stepped forward past two days
    // before the check finishes must not delete it, though no check has finished yet: once
    // the check finishes, the loss holds this Mac in part, as its own reading does not meet
    // it again.
    let dir = installed("spared-open");
    let root = dir.to_path_buf();
    let log = root.join(LOG).join("exec-20261004T00.jsonl");
    let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    let start = crate::figures::now_secs();
    let mut lines = String::new();
    let mut read = |conn: &mut Connection, at: i64, seqs: &[u64]| {
        for &seq in seqs {
            lines.push_str(&(exec(seq, OBJECT) + "\n"));
        }
        std::fs::write(&log, &lines).unwrap();
        reading(conn, &root, at);
    };
    crate::store::journal_note(&conn, start, "first", "run_started", "").unwrap();
    read(&mut conn, start + 100, &[1, 3]);
    read(&mut conn, start + 3 * DAY, &[4]);
    crate::store::journal_note(&conn, start + 3 * DAY, "first", "run_finished", "").unwrap();
    assert!(level(&conn, start).unwrap().unwrap().lost_since_check());
}

#[test]
fn a_busy_mac_s_starts_are_each_read_and_matched_and_only_the_latest_evidence_kept() {
    // The watcher reads at every sample, every thirty seconds, and a full run reads what
    // accumulated since the last one, under the lock, each start evaluated against every
    // published rule. A busy Mac starts about 100 programs a second, so a sample adds
    // about 3,000 lines. One start in ten matches a high rule, so a finding's evidence is
    // taken too, and one in ten a medium rule. The speed is not pinned, since a clock on
    // a loaded machine measures the machine: it is measured and printed with
    // `--nocapture`, with the share of the time the rules take, measured over the same
    // starts apart from the reading.
    let dir = installed("speed");
    let git = r#"["git","status","--short"]"#;
    let n: u64 = 5_000;
    let mut text = String::new();
    for seq in 1..=n {
        let line = exec(seq, OBJECT);
        text.push_str(&match seq % 10 {
            0 => line
                .replace(git, r#"["grep","-r","password","."]"#)
                .replace("/usr/bin/git", "/usr/bin/grep"),
            5 => line
                .replace(git, r#"["sw_vers","-productVersion"]"#)
                .replace("/usr/bin/git", "/usr/bin/sw_vers"),
            _ => line,
        });
        text.push('\n');
    }
    std::fs::write(dir.join(LOG).join("exec-20261004T00.jsonl"), &text).unwrap();
    let rules = Rules::shipped();
    let t = std::time::Instant::now();
    let found = whole_log(&dir, &Left::default(), 1_791_000_000);
    let took = t.elapsed();
    let _ = std::fs::remove_dir_all(&dir);
    let log = found.batch;
    assert_eq!((log.tally.starts, log.tally.lost), (n as i64, 0));
    let counts: Vec<(&str, i64)> = log
        .matched
        .rules
        .iter()
        .map(|((id, _), h)| (*id, h.count))
        .collect();
    assert_eq!(
        counts,
        [
            ("53b1b378-9b06-4992-b972-dde6e423d2b4", n as i64 / 10),
            ("5de06a6f-673a-4fc0-8d48-bcfe3837b033", n as i64 / 10),
        ]
    );
    // However many starts a high rule matched, a reading holds only the latest few.
    let credentials = (log.matched.rules.iter())
        .find(|((id, _), _)| *id == "53b1b378-9b06-4992-b972-dde6e423d2b4")
        .unwrap()
        .1;
    assert_eq!(credentials.latest.len(), EVIDENCE);
    assert_eq!(
        log.matched.rules[&("5de06a6f-673a-4fc0-8d48-bcfe3837b033", None)]
            .latest
            .len(),
        0
    );
    let starts: Vec<ProcessStart> = text
        .lines()
        .map(|l| match line(l.as_bytes()) {
            Ok(Line::Exec { start, .. }) => *start,
            other => panic!("{other:?}"),
        })
        .collect();
    let t = std::time::Instant::now();
    let matched: usize = starts.iter().map(|s| rules.evaluate(s).len()).sum();
    let evaluating = t.elapsed();
    assert_eq!(matched as u64, n / 5);
    let rate = n as f64 / took.as_secs_f64();
    println!(
        "read {n} lines of {} bytes each in {took:?}: {rate:.0} lines a second; evaluating {} rules over them alone took {evaluating:?}",
        text.len() as u64 / n,
        rules.groups().0.len() + rules.groups().1.len()
    );
}

#[test]
fn after_more_matches_than_are_kept_a_finding_still_holds_the_event_that_raised_it_and_the_latest_five()
 {
    // A rule matches once from an unknown program, then again and again from the person's
    // own: the start and the file event that raised each finding stay beside the latest
    // five, whether they were pushed out within the reading that raised it or by a later one.
    let dir = installed("first");
    let log = dir.join(LOG);
    let grep = |seq: u64, pid: u64| {
        exec(seq, &format!(r#"{{"pid":{pid},"euid":501}}"#))
            .replace(
                r#"["git","status","--short"]"#,
                r#"["grep","-r","password","."]"#,
            )
            .replace("/usr/bin/git", "/usr/bin/grep")
    };
    let helper =
        |seq: u64, by: &str| created(seq, "/Users/example/.helper").replace("/usr/bin/curl", by);
    let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    let mut text = format!("{}\n{}\n", grep(1, 777), helper(1, "/private/tmp/curl"));
    for seq in 2..=14 {
        text.push_str(&format!(
            "{}\n{}\n",
            grep(seq, 400 + seq),
            helper(seq, "/usr/bin/curl")
        ));
        if seq == 7 || seq == 14 {
            std::fs::write(log.join("exec-20261004T00.jsonl"), &text).unwrap();
            reading(&mut conn, &dir, 1_791_000_000);
        }
    }
    let column = |sql: &str| -> Vec<String> {
        conn.prepare(sql)
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    let starts = column("SELECT CAST(pid AS TEXT) FROM rule_evidence ORDER BY rowid");
    let files = column("SELECT executable FROM rule_file_evidence ORDER BY rowid");
    drop(conn);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(starts, ["777", "410", "411", "412", "413", "414"]);
    assert_eq!(files[0], "/private/tmp/curl");
    assert_eq!(files.len(), EVIDENCE + 1, "{files:?}");
    assert!(files[1..].iter().all(|f| f == "/usr/bin/curl"), "{files:?}");
}

#[test]
fn a_busy_mac_s_file_events_are_each_read_and_asked_only_of_the_rules_for_files() {
    // A Mac under agents' builds creates and renames about 200 files a second, measured on
    // a developer's Mac, so the watcher's reading every ten seconds takes about 2,000.
    // As for program starts, the speed is printed with `--nocapture` and not pinned.
    // One file event in ten matches a high rule for file events, so its
    // finding's evidence is taken, and only the latest few are kept. Each file event is
    // asked only of the rules for file events.
    let dir = installed("files");
    let n: u64 = 20_000;
    let mut text = String::new();
    for seq in 1..=n {
        let path = match seq % 10 {
            3 => "/Users/example/.helper".to_string(),
            _ => format!("/Users/example/dev/site/target/debug/build/obj-{seq}.o"),
        };
        text.push_str(&created(seq, &path));
        text.push('\n');
    }
    std::fs::write(dir.join(LOG).join("exec-20261004T00.jsonl"), &text).unwrap();
    let t = std::time::Instant::now();
    let found = whole_log(&dir, &Left::default(), 1_791_000_000);
    let took = t.elapsed();
    let _ = std::fs::remove_dir_all(&dir);
    let log = found.batch;
    assert_eq!(
        log.file_tally,
        FileTally {
            files: n as i64,
            ..FileTally::default()
        }
    );
    assert_eq!(log.tally.starts, 0);
    let amos = "e710a880-1f18-4417-b6a0-b5afdf7e3023";
    let counts: Vec<(&str, i64)> = log
        .matched
        .rules
        .iter()
        .map(|((id, _), h)| (*id, h.count))
        .collect();
    assert_eq!(counts, [(amos, n as i64 / 10)]);
    let latest = &log.matched.rules[&(amos, None)].latest;
    assert_eq!(latest.len(), EVIDENCE);
    assert!(
        latest
            .iter()
            .all(|o| matches!(&o.event, Evidence::File(f) if f.path == "/Users/example/.helper"))
    );
    let rate = n as f64 / took.as_secs_f64();
    println!(
        "read {n} file events of {} bytes each in {took:?}: {rate:.0} a second",
        text.len() as u64 / n
    );
}

#[test]
fn each_loss_has_a_named_count_and_a_note_and_a_clean_day_has_neither() {
    let mut l = Level {
        forks: crate::events::KindCollected {
            collected: true,
            why: None,
        },
        state: RUNNING.to_string(),
        read_at: 0,
        stored: (RUNNING.to_string(), 0),
        written: None,
        said_by: None,
        said: None,
        reason: None,
        version: None,
        since_check: Tally::default(),
        last_day: Tally::default(),
        matches_last_day: BTreeMap::new(),
        matches_last_week: BTreeMap::new(),
        starts_by_hour: Series::default(),
        starts_by_minute: Series::default(),
        events_by_hour: Series::default(),
        events_by_minute: Series::default(),
        files: Files::default(),
        arrivals: Default::default(),
        cap: None,
        silent_after: crate::events::SILENT_AFTER,
    };
    let clean = words(&l);
    assert_eq!(clean.state, "on");
    assert!(clean.notes.is_empty() && clean.caveats.is_empty());

    // Use distinct counts so a label paired with another loss is observable.
    l.last_day = Tally {
        starts: 49_842,
        unknown_gaps: 2,
        lost: 12,
        unreadable: 3,
        removed_cap: 4,
        removed_unread: 1,
        forks_lost: 5,
        ..Tally::default()
    };
    let said = words(&l);
    let expected = [
        ("restarts", "2", "twice", "restart"),
        ("lost", "12", "12", "lost"),
        ("forks_lost", "5", "5", "forks"),
        ("unreadable", "3", "3", "unreadable"),
        ("deleted_early", "4", "4", "early"),
        ("deleted_unread", "1", "1", "unread"),
    ];
    assert_eq!(said.state, clean.state);
    assert_eq!(said.caveats.len(), expected.len());
    assert_eq!(said.notes.len(), expected.len());
    for ((mark, note), (kind, count, detail, label)) in
        said.caveats.iter().zip(&said.notes).zip(expected)
    {
        assert_eq!(mark.kind, kind);
        assert_eq!(
            mark.short.split_whitespace().next(),
            Some(count),
            "{mark:?}"
        );
        assert!(
            mark.short.contains(label) && mark.short.len() < note.len(),
            "{mark:?}"
        );
        assert!(
            note.split(|c: char| !c.is_alphanumeric())
                .any(|w| w == detail),
            "{note}"
        );
    }
    // A count alone cannot tell a reader whether those events were observed.
    let restart = &said.notes[0];
    assert!(
        restart.contains("not seen") || restart.contains("missed"),
        "{restart}"
    );
    l.last_day.unknown_gaps = 1_200;
    assert!(words(&l).notes[0].contains("1,200"));
    l.state = NOT_INSTALLED.to_string();
    let off = words(&l);
    assert_eq!(off.state, "not installed");
    assert!(off.caveats.is_empty());
    assert_eq!(off.notes.len(), 1);
    assert!(off.notes[0].contains("install") && off.notes[0].contains("not seen"));
}

#[test]
fn the_status_serves_the_series_ending_when_asked_and_the_words_a_surface_shows() {
    // The app holds no logic: it draws the series Immunity Core gives, says where the day ends as
    // Immunity Core says, and takes "none lost" only from an empty list of caveats.
    let l = Level {
        forks: crate::events::KindCollected {
            collected: true,
            why: None,
        },
        state: RUNNING.to_string(),
        read_at: 1_000,
        stored: (RUNNING.to_string(), 1_000),
        written: None,
        said_by: None,
        said: None,
        reason: None,
        version: None,
        since_check: Tally::default(),
        last_day: Tally {
            starts: 7,
            unknown_gaps: 1,
            ..Tally::default()
        },
        matches_last_day: BTreeMap::new(),
        matches_last_week: BTreeMap::new(),
        starts_by_hour: Series {
            ends_at: 1_791_000_000,
            step: HOUR,
            counts: vec![7],
        },
        starts_by_minute: Series {
            ends_at: 1_791_000_000,
            step: MINUTE,
            counts: vec![2, 0, 3],
        },
        events_by_hour: Series {
            ends_at: 1_791_000_000,
            step: HOUR,
            counts: vec![19],
        },
        events_by_minute: Series {
            ends_at: 1_791_000_000,
            step: MINUTE,
            counts: vec![5, 1, 6],
        },
        files: Files::default(),
        arrivals: Default::default(),
        cap: None,
        silent_after: crate::events::SILENT_AFTER,
    };
    let v = serde_json::to_value(message(&l)).unwrap();
    assert_eq!(
        v["program_starts_by_hour"],
        json!({ "ends_at": 1_791_000_000, "step_seconds": 3600, "counts": [7] })
    );
    assert_eq!(
        v["program_starts_by_minute"],
        json!({ "ends_at": 1_791_000_000, "step_seconds": 60, "counts": [2, 0, 3] })
    );
    assert_eq!(
        v["events_by_hour"],
        json!({ "ends_at": 1_791_000_000, "step_seconds": 3600, "counts": [19] })
    );
    assert_eq!(
        v["events_by_minute"],
        json!({ "ends_at": 1_791_000_000, "step_seconds": 60, "counts": [5, 1, 6] })
    );
    // Status and the watcher's JSON must carry the same warning for the same reading.
    let said = words(&l);
    assert_eq!(v["in_words"], in_words(&said));
    assert_eq!(said.state, "on");
    assert_eq!((said.caveats.len(), said.notes.len()), (1, 1));
    assert_eq!(said.caveats[0].kind, "restarts");
    assert_eq!(said.caveats[0].short.split_whitespace().next(), Some("1"));
    assert!(said.notes[0].contains("once"));
}

#[test]
fn the_series_by_hour_adds_up_to_the_count_of_the_day_and_puts_each_reading_in_its_hour() {
    // The panel and the page draw the day as 24 bars beside its count. A bar that loses a
    // reading at the edge of the day, or counts one twice, makes the drawing disagree
    // with the number next to it.
    let dir = crate::common::Scratch::new("events-series");
    let conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    let now = 1_791_000_000;
    for (at, starts) in [
        (now - DAY - 1, 1_000),    // older than the day: in neither
        (now - DAY, 7),            // the very start of the day: the first hour
        (now - DAY + HOUR, 1),     // the end of the first hour: still the first
        (now - DAY + HOUR + 1, 3), // just after: the second
        (now - 2 * HOUR, 11),      // the end of the hour that ends two hours ago
        (now - HOUR + 1, 5),       // within the last hour
        (now, 2),                  // this reading: the last hour
        (now + 90, 4),             // a clock set back: the last hour, as the day counts it
    ] {
        counted(&conn, at, [starts, 0, 0, 0]);
    }
    let h = by_hour(&conn, now).unwrap().0;
    assert_eq!(h.ends_at, now);
    assert_eq!(h.counts.len(), HOURS);
    assert_eq!(
        h.counts.iter().sum::<i64>(),
        tally_since(&conn, Since::At(now - DAY)).unwrap().0.starts
    );
    assert_eq!((h.counts[0], h.counts[1]), (8, 3));
    assert_eq!((h.counts[21], h.counts[22], h.counts[23]), (11, 0, 11));
}

#[test]
fn the_minutes_of_the_last_hour_add_up_to_the_last_hour_of_the_day() {
    // The panel draws the last hour by the minute and the page the day by the hour: the
    // two drawings must not disagree about the same hour.
    let dir = crate::common::Scratch::new("events-series");
    let conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    let now = 1_791_000_000;
    for (at, starts) in [
        (now - HOUR, 1_000),  // an hour old: the hour before, in neither
        (now - HOUR + 1, 5),  // the first minute
        (now - HOUR + 61, 3), // the second
        (now - 61, 2),        // the minute before the last
        (now - 59, 7),        // the last minute
        (now + 90, 4),        // a clock set back: the last minute
    ] {
        counted(&conn, at, [starts, 0, 0, 0]);
    }
    let m = by_minute(&conn, now).unwrap().0;
    let h = by_hour(&conn, now).unwrap().0;
    assert_eq!((m.ends_at, m.step, m.counts.len()), (now, MINUTE, MINUTES));
    assert_eq!(m.counts.iter().sum::<i64>(), h.counts[HOURS - 1]);
    assert_eq!((m.counts[0], m.counts[1]), (5, 3));
    assert_eq!((m.counts[58], m.counts[59]), (2, 11));
}

#[test]
fn the_status_s_event_series_add_program_starts_and_file_events_and_equal_starts_without_file_events()
 {
    // The status serves both program starts alone and all events (program starts plus file
    // events), hour by hour and minute by minute. Where no file event was read, the new
    // series equal the old ones; with file events, each step is their sum.
    let dir = crate::common::Scratch::new("events-series-all");
    let conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    let now = 1_791_000_000;
    conn.execute(
        "INSERT INTO event_level (id, read_at, state) VALUES (1, ?1, 'running')",
        [now],
    )
    .unwrap();
    counted(&conn, now - DAY, [7, 0, 0, 0]);
    counted(&conn, now - 2 * HOUR, [11, 0, 0, 0]);
    counted(&conn, now - HOUR + 1, [5, 0, 0, 0]);
    counted(&conn, now - 59, [2, 0, 0, 0]);
    let no_files = message(&level(&conn, now).unwrap().unwrap());
    assert_eq!(no_files.events_by_hour, no_files.program_starts_by_hour);
    assert_eq!(no_files.events_by_minute, no_files.program_starts_by_minute);

    // Add file events in the same steps and in a step with no program starts.
    counted(&conn, now - DAY, [0, 0, 13, 0]);
    counted(&conn, now - 3 * HOUR, [0, 0, 19, 0]);
    counted(&conn, now - HOUR + 61, [3, 0, 29, 0]);
    counted(&conn, now - 59, [0, 0, 31, 0]);
    let both = message(&level(&conn, now).unwrap().unwrap());
    let sh = both.program_starts_by_hour.as_ref().unwrap();
    let eh = both.events_by_hour.as_ref().unwrap();
    let sm = both.program_starts_by_minute.as_ref().unwrap();
    let em = both.events_by_minute.as_ref().unwrap();
    assert_eq!(
        (eh.ends_at, eh.step_seconds, eh.counts.len()),
        (now, 3600, HOURS)
    );
    assert_eq!(
        (em.ends_at, em.step_seconds, em.counts.len()),
        (now, 60, MINUTES)
    );
    assert_eq!(
        (sh.counts[0], sh.counts[20], sh.counts[21], sh.counts[23]),
        (7, 0, 11, 10)
    );
    assert_eq!(
        (eh.counts[0], eh.counts[20], eh.counts[21], eh.counts[23]),
        (20, 19, 11, 70)
    );
    assert_eq!((sm.counts[0], sm.counts[1], sm.counts[59]), (5, 3, 2));
    assert_eq!((em.counts[0], em.counts[1], em.counts[59]), (5, 32, 33));
    assert_eq!(em.counts.iter().sum::<u64>(), eh.counts[HOURS - 1]);
    let day_total = both.program_starts.as_ref().unwrap().last_day
        + both
            .file_events
            .as_ref()
            .unwrap()
            .events
            .as_ref()
            .unwrap()
            .last_day;
    assert_eq!(eh.counts.iter().sum::<u64>(), day_total);
}

#[test]
fn a_gap_in_the_numbering_is_counted_and_a_restart_is_a_loss_of_unknown_size() {
    let mut t = Tally::default();
    let mut last = None;
    let mut pending = Pending::default();
    for seq in [1, 2, 5, 6, 1, 2] {
        count_seq(
            seq,
            &mut last,
            (&mut t.lost, &mut t.unknown_gaps),
            (&mut pending, START_AT),
        );
    }
    assert_eq!((t.lost, t.unknown_gaps), (2, 1));
    // The first number ever read says nothing about what came before.
    let (mut t, mut last) = (Tally::default(), None);
    count_seq(
        40,
        &mut last,
        (&mut t.lost, &mut t.unknown_gaps),
        (&mut pending, START_AT),
    );
    assert_eq!((t.lost, t.unknown_gaps, last), (0, 0, Some(40)));
    // A number so far past the last one that the count cannot hold the gap is a loss of
    // unknown size, never one below zero, and the largest number is read like any other.
    let (mut t, mut last) = (Tally::default(), Some(1));
    for seq in [u64::MAX, u64::MAX, 3, 9] {
        count_seq(
            seq,
            &mut last,
            (&mut t.lost, &mut t.unknown_gaps),
            (&mut pending, START_AT),
        );
    }
    assert_eq!((t.lost, t.unknown_gaps, last), (5, 3, Some(9)));
    // Nor does a gap that fits take a count already at its end past it.
    let (mut t, mut last) = (Tally::default(), Some(1));
    t.lost = i64::MAX;
    count_seq(
        4,
        &mut last,
        (&mut t.lost, &mut t.unknown_gaps),
        (&mut pending, START_AT),
    );
    assert_eq!((t.lost, t.unknown_gaps), (i64::MAX, 1));
}

#[test]
fn a_day_with_as_many_starts_lost_as_restarts_never_has_its_starts_whole() {
    let day = |lost, unknown_gaps, forks_lost| Tally {
        lost,
        unknown_gaps,
        forks_lost,
        ..Tally::default()
    };
    assert!(!day(1, 1, 0).starts_whole());
    assert!(day(0, 0, 1).starts_whole());
}

#[test]
fn a_message_the_filter_marked_unreadable_is_counted_once_and_never_again_as_lost() {
    // Two markers, then a gap of three: two of the numbers are the markers' messages, one
    // the kernel dropped. A marker no gap took in is still pending, and a restart takes in
    // every marker before it, since what was lost across it is of unknown size.
    let marked = |count| Pending {
        count,
        ..Pending::default()
    };
    let (mut t, mut last, mut pending) = (Tally::default(), Some(10), marked(2));
    count_seq(
        14,
        &mut last,
        (&mut t.lost, &mut t.unknown_gaps),
        (&mut pending, START_AT),
    );
    assert_eq!((t.lost, pending.count), (1, 0));
    let mut pending = marked(3);
    count_seq(
        16,
        &mut last,
        (&mut t.lost, &mut t.unknown_gaps),
        (&mut pending, START_AT),
    );
    assert_eq!((t.lost, pending.count), (1, 2));
    count_seq(
        17,
        &mut last,
        (&mut t.lost, &mut t.unknown_gaps),
        (&mut pending, START_AT),
    );
    assert_eq!((t.lost, pending.count), (1, 2));
    count_seq(
        3,
        &mut last,
        (&mut t.lost, &mut t.unknown_gaps),
        (&mut pending, START_AT),
    );
    assert_eq!((t.lost, t.unknown_gaps, pending.count), (1, 1, 0));
    // A marker on each side of a fork: the next fork's gap can hold only the second, so the first
    // is left for the starts, and each is used once.
    let mut pending = Pending::default();
    let (mut starts, mut forks, mut lost, mut unknown) = (Some(1), Some(1), [0, 0], 0);
    pending.count += 1;
    count_seq(
        2,
        &mut forks,
        (&mut lost[1], &mut unknown),
        (&mut pending, FORK_AT),
    );
    pending.count += 1;
    count_seq(
        5,
        &mut forks,
        (&mut lost[1], &mut unknown),
        (&mut pending, FORK_AT),
    );
    count_seq(
        4,
        &mut starts,
        (&mut lost[0], &mut unknown),
        (&mut pending, START_AT),
    );
    assert_eq!((lost, pending.count), ([1, 1], 0));
    // The filter's marker is told from a line that is not an object and from a message.
    assert_eq!(line(br#"{"unreadable":true}"#), Ok(Line::Marker));
    assert_eq!(line(br#""unreadable""#), Ok(Line::Unreadable));
    assert!(line(br#"{"unreadable":true,"event":{"exec":{}}}"#).is_err());
    assert!(line(br#"{"unreadable":false}"#).is_err());
}
