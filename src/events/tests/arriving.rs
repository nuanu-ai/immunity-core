use super::*;

#[test]
fn a_field_the_collector_stops_filling_is_told_as_no_longer_arriving_and_since_when() {
    // No false calm after a macOS update renames a field or changes its shape, or after an
    // older filter is put back: the filter then writes the key with null, and the state
    // follows the lines read now. A field every process has (who it is, its code-signing
    // flags, its signer on a file event) no longer arrives from the first line without it;
    // the script, which few starts have, after `most(SCRIPT)` starts in a row without one.
    // Each says since the first line without a value, and arrives again from the next value.
    use crate::sigma::Kind::{File, Process};
    let mut a = Arrivals::default();
    a.line(Process, ALL_KEPT, ALL_KEPT, 10);
    a.line(File, IDENTITY | SIGNATURE, IDENTITY | SIGNATURE, 11);
    assert_eq!(told(&a), ["+11", "+10", "+11"]);
    // A start that gives no start time: who each process is no longer arrives.
    a.line(Process, ALL_KEPT, SIGNATURE, 20);
    assert_eq!(told(&a), ["!20", "+10", "+11"]);
    assert_eq!(a.not_arriving(), IDENTITY);
    assert_eq!(
        a.no_longer(),
        [crate::contract::v1::NoLongerArriving {
            name: "identity".into(),
            since: 20
        }]
    );
    a.line(Process, ALL_KEPT, SIGNATURE, 21);
    assert_eq!(told(&a), ["!20", "+10", "+11"]);
    // It arrives again from the next start that gives it.
    a.line(Process, ALL_KEPT, IDENTITY | SIGNATURE, 30);
    assert_eq!(told(&a), ["+30", "+10", "+11"]);
    // A file event whose program's signer is null: the signer no longer arrives.
    a.line(File, IDENTITY | SIGNATURE, IDENTITY, 31);
    assert_eq!(told(&a), ["+30", "+10", "!31"]);
    // Starts 20, 21 and 30 gave no script. The rest of a run of `most(SCRIPT)` keeps it
    // arriving until its last line, and then it no longer arrives, since the first of them.
    let run = most(SCRIPT);
    assert!(run > 4);
    for t in 0..run - 4 {
        a.line(Process, ALL_KEPT, IDENTITY | SIGNATURE, 100 + t as i64);
    }
    assert_eq!(told(&a)[1], "+10");
    a.line(Process, ALL_KEPT, IDENTITY | SIGNATURE, 5000);
    assert_eq!(told(&a)[1], "!20");
    a.line(Process, ALL_KEPT, IDENTITY | SIGNATURE, 5001);
    assert_eq!(told(&a)[1], "!20");
    // A line that lacks a key is an earlier collector's, whatever came before.
    a.line(Process, 0, 0, 5002);
    assert_eq!(told(&a), ["x", "x", "x"]);
    // And a key that is there with no value after it, kept and never filled.
    a.line(Process, ALL_KEPT, 0, 5003);
    assert_eq!(told(&a), ["0", "0", "0"]);
    assert_eq!(a.0[4], Arrival::NoLonger(31));
    // Both kinds that mark a group stopped: it stopped when the first of them did.
    let mut b = Arrivals::default();
    b.line(Process, ALL_KEPT, ALL_KEPT, 1);
    b.line(File, IDENTITY | SIGNATURE, IDENTITY | SIGNATURE, 2);
    b.line(File, IDENTITY | SIGNATURE, 0, 7);
    b.line(Process, ALL_KEPT, SCRIPT, 9);
    assert_eq!(told(&b), ["!7", "+1", "!7"]);
    // Each mark of a field every process has: one line of its kind without a value.
    for (kind, keep) in [
        (Process, IDENTITY),
        (Process, SIGNATURE),
        (File, IDENTITY),
        (File, SIGNATURE),
    ] {
        let mut c = Arrivals::default();
        c.line(Process, ALL_KEPT, ALL_KEPT, 1);
        c.line(File, IDENTITY | SIGNATURE, IDENTITY | SIGNATURE, 1);
        let kept = if kind == Process {
            ALL_KEPT
        } else {
            IDENTITY | SIGNATURE
        };
        c.line(kind, kept, kept & !keep, 5);
        assert_eq!(c.of(keep), Arrival::NoLonger(5), "{kind:?} {keep}");
    }
}

#[test]
fn a_rarely_filled_field_is_not_told_as_stopped_by_starts_that_never_carry_it_by_nature() {
    // On the first install on a Mac one start in 32 named a script. Starts that are no
    // interpreter run on a script file carry its key with null, in runs as long as the work
    // of the moment makes them: up to one short of `most(SCRIPT)`, the script goes on
    // arriving since the first start that gave one, and who each process is and its
    // signer, which every start gives, go on arriving too.
    use crate::sigma::Kind::{File, Process};
    let mut a = Arrivals::default();
    a.line(File, IDENTITY | SIGNATURE, IDENTITY | SIGNATURE, 1_000);
    let mut t = 1_000;
    for run in [31, 0, 5, most(SCRIPT) - 1, 400, most(SCRIPT) - 1] {
        a.line(Process, ALL_KEPT, ALL_KEPT, t);
        for _ in 0..run {
            t += 1;
            a.line(Process, ALL_KEPT, IDENTITY | SIGNATURE, t);
        }
        assert_eq!(told(&a), ["+1000", "+1000", "+1000"], "a run of {run}");
        t += 1;
    }
    // A start without a value under a field every process has is no such run.
    a.line(Process, ALL_KEPT, SCRIPT | SIGNATURE, t);
    assert_eq!(told(&a), [format!("!{t}"), "+1000".into(), "+1000".into()]);
    // The run is 1,000 starts, the number docs/event-level.md states: changing one is
    // changing both.
    assert_eq!(most(SCRIPT), 1000);
}

#[test]
fn a_parent_s_arguments_are_read_only_for_a_rule_that_reads_them_or_a_finding_s_evidence() {
    // Reading a parent's line again costs a read of the log, and its arguments are kept
    // nowhere but a finding's evidence: no shipped rule reads them, so a medium match leaves
    // the parent's file unread, and only a high one, which raises a finding, reads it for its
    // evidence.
    use std::os::unix::fs::PermissionsExt;
    let dir = installed("parent-args");
    let line = |seq: u64,
                image: &str,
                args: &[&str],
                (pid, version): (u64, u64),
                parent: (u64, u64)| {
        let token = |(pid, version): (u64, u64)| {
            format!(r#"{{"pid":{pid},"euid":501,"pidversion":{version}}}"#)
        };
        format!(
            r#"{{"schema_version":1,"version":10,"seq_num":{seq},"global_seq_num":{seq},"time":"2026-10-04T00:00:02.000002Z","process":{{"executable":{{"path":"/bin/zsh"}},"audit_token":{},"start_time":"2026-10-04T00:00:01.900000Z"}},"event":{{"exec":{{"args":{},"cwd":{{"path":"/Users/example"}},"target":{{"executable":{{"path":"{image}"}},"audit_token":{},"start_time":"2026-10-04T00:00:01.900000Z","parent_audit_token":{},"ppid":{},"signing_id":"com.example.tool","team_id":null,"is_platform_binary":false}}}}}}}}"#,
            token((pid, version - 1)),
            serde_json::to_string(args).unwrap(),
            token((pid, version)),
            token(parent),
            parent.0,
        ) + "\n"
    };
    let now = 1_791_090_000;
    let f0 = "exec-20261004T00.jsonl";
    let f1 = "exec-20261004T01.jsonl";
    let parent = line(
        1,
        "/Users/example/bin/deploy",
        &["deploy", "--stage"],
        (401, 9401),
        (1, 1),
    );
    let medium = line(
        2,
        "/usr/bin/sw_vers",
        &["sw_vers", "-productVersion"],
        (402, 9403),
        (401, 9401),
    );
    let high = line(
        3,
        "/bin/dd",
        &["dd", "if=/dev/zero", "bs=1", "count=1"],
        (403, 9405),
        (401, 9401),
    );
    write_at(&dir, f0, &parent, now - 20);
    let mut r = Reader::at(&dir, Left::default());
    r.relist(now - 15, u64::MAX, |_, _| {});
    assert!(matches!(r.found, Found::Read));
    r.wrote();
    // Make the parent's file unreadable after listing and before reading: reading the medium
    // match in the next file succeeds only because its parent's arguments are not read again.
    let p0 = dir.join(LOG).join(f0);
    write_at(&dir, f1, &medium, now - 10);
    r.relist(now - 5, u64::MAX, |_, _| {
        std::fs::set_permissions(&p0, std::fs::Permissions::from_mode(0o000)).unwrap();
    });
    std::fs::set_permissions(&p0, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(r.found, Found::Read), "{:?}", r.found);
    let med = r
        .batch
        .matched
        .order
        .iter()
        .find(|j| j.meta.id == "5de06a6f-673a-4fc0-8d48-bcfe3837b033")
        .unwrap();
    assert_eq!(
        med.parent.as_ref().unwrap().found,
        crate::parents::Found::OwnStart
    );
    r.wrote();
    // The high match raises a finding and reads the parent's arguments for its evidence.
    write_at(&dir, f1, &high, now - 2);
    r.relist(now, u64::MAX, |_, _| {});
    assert!(matches!(r.found, Found::Read), "{:?}", r.found);
    let ev = (r.batch.matched.rules.iter())
        .find(|((id, _), _)| *id == "95361ce5-c891-4b0a-87ca-e24607884a96")
        .and_then(|(_, hits)| hits.first.as_ref())
        .unwrap();
    let Evidence::Start(s) = &ev.event else {
        panic!("expected start evidence");
    };
    let p = s.parent_seen.as_deref().unwrap();
    assert_eq!(p.found, crate::parents::Found::OwnStart);
    let deploy = ["deploy", "--stage"].map(String::from).to_vec();
    assert_eq!(p.args, Some(deploy));
}

#[test]
fn lines_of_an_earlier_collector_read_before_or_after_the_current_one_s_do_not_change_what_is_told()
{
    // No false calm after a downgrade. An earlier collector names its files by the hour, and
    // they sort before a later collector's, so after a downgrade the files the later one
    // wrote before are read after what the earlier one writes now. What the core's reading
    // tells comes from the file being written now, however the names sort.
    let now = 1_791_090_000;
    let earlier = "exec-20261004T00.jsonl";
    let later = "exec-20261004T000013-20261004T000000.jsonl";
    let kept = kept_start(1, now - 100, true, false);
    let old = exec(2, OBJECT) + "\n";
    // A file event as each collector writes it: the later one keeps who acted and its
    // signer.
    let old_file = created(1, "/Users/example/a") + "\n";
    let kept_file = old_file.replace(
            r#"{"executable":{"path":"/usr/bin/curl"}}"#,
            r#"{"executable":{"path":"/usr/bin/curl"},"audit_token":{"pid":402,"pidversion":9402},"start_time":"2026-10-04T00:00:01.900000Z","signing_id":"com.example.tool","codesigning_flags":570522385}"#,
        );
    assert_ne!(kept_file, old_file);
    // An upgrade: the earlier collector's file written first, the later one's after. No
    // file event was read, so who acts on files is not yet known.
    let up = installed("arrival-upgrade");
    write_at(&up, earlier, &old, now - 200);
    write_at(&up, later, &kept, now - 100);
    assert_eq!(
        told(&looked(&up, &Left::default(), now).arrivals),
        ["-", "0", "-"]
    );
    // The earlier collector put back: its lines, written now, say what is kept, though its
    // file is read first and the later collector's after it. It has written a file event
    // and no program start yet, so what program starts carry is not yet known. A file the
    // later collector left empty, written last, holds nothing to tell.
    let down = installed("arrival-downgrade");
    write_at(&down, later, &(kept.clone() + &kept_file), now - 200);
    write_at(&down, earlier, &old_file, now - 100);
    write_at(&down, "exec-20261004T000013-20261004T060000.jsonl", "", now);
    let read = looked(&down, &Left::default(), now);
    assert_eq!(told(&read.arrivals), ["x", "-", "x"]);
    // Read on: the earlier collector goes on writing, and the later one's file holds
    // nothing new.
    write_at(&down, earlier, &(exec(3, OBJECT) + "\n"), now - 50);
    let read = looked(&down, &read, now);
    assert_eq!(told(&read.arrivals), ["x", "x", "x"]);
    // The later collector installed again: told from its first line.
    write_at(&down, later, &kept_start(4, now - 10, true, true), now - 10);
    assert_eq!(
        told(&looked(&down, &read, now).arrivals),
        ["x", "+1791089990", "x"]
    );
    // A clock set back: the file being written has the earlier name and the earlier time of
    // the two, and the other, written before with the clock ahead, held values its
    // collector no longer gives. Only the file that grows speaks.
    let back = installed("arrival-clock");
    let ahead_name = "exec-20261004T000013-20261004T050000.jsonl";
    let back_name = "exec-20261004T000013-20261004T010000.jsonl";
    write_at(&back, ahead_name, &kept, now);
    write_at(&back, back_name, &kept, now - 3600);
    let read = looked(&back, &Left::default(), now);
    write_at(
        &back,
        back_name,
        &kept_start(5, now - 3500, false, false),
        now - 3500,
    );
    // Who the program started is, in a program start: no file event was read.
    let stopped = Arrival::NoLonger(now - 3500);
    assert_eq!(looked(&back, &read, now).arrivals.0[0], stopped);
    for root in [up, down, back] {
        let _ = std::fs::remove_dir_all(root);
    }
}

#[test]
fn a_run_of_lines_without_a_value_is_counted_across_readings() {
    // The core reads every ten seconds, so the run of starts without a script goes on from
    // where the last reading left it, in the store.
    let now = 1_791_090_000;
    let root = installed("arrival-run");
    let name = "exec-20261004T000013-20261004T000000.jsonl";
    let starts = |from: u64, n: u64| -> String {
        (from..from + n)
            .map(|seq| kept_start(seq, now - 5000 + seq as i64, true, seq == 1))
            .collect()
    };
    let run = most(SCRIPT);
    write_at(&root, name, &starts(1, run / 2), now - 2);
    let mut conn = crate::store::open_or_make(&root.join("store.db")).unwrap();
    let read = |conn: &mut rusqlite::Connection| {
        reading(conn, &root, now);
        told(&arrivals(conn).unwrap())
    };
    assert_eq!(read(&mut conn)[1], format!("+{}", now - 4999));
    write_at(
        &root,
        name,
        &starts(run / 2 + 1, run - run / 2 + 1),
        now - 1,
    );
    assert_eq!(read(&mut conn)[1], format!("!{}", now - 4998));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn the_bound_counts_the_starts_of_the_file_being_written_as_the_core_reads_them() {
    // The bound of a script's run is 1,000 starts of the file the collector is writing,
    // read by the core. A reading that finds new lines in two files, across a new file,
    // counts only the newer one's: 1,200 starts without a script over two files leave the
    // script arriving, and it no longer arrives once the newer file alone holds 1,000.
    let now = 1_791_090_000;
    let root = installed("arrival-bound");
    let older = "exec-20261004T000013-20261004T000000.jsonl";
    let newer = "exec-20261004T000013-20261004T010000.jsonl";
    let starts = |from: u64, to: u64| -> String {
        (from..to)
            .map(|seq| kept_start(seq, now - 5000 + seq as i64, true, seq == 1))
            .collect()
    };
    let first = kept_start(1, now - 4999, true, true);
    write_at(&root, older, &first, now - 3000);
    let read = looked(&root, &Left::default(), now);
    assert_eq!(told(&read.arrivals)[1], format!("+{}", now - 4999));
    write_at(&root, older, &starts(2, 602), now - 2000);
    write_at(&root, newer, &starts(602, 1202), now - 1000);
    let read = looked(&root, &read, now);
    assert_eq!(told(&read.arrivals)[1], format!("+{}", now - 4999));
    write_at(&root, newer, &starts(1202, 1602), now - 500);
    let read = looked(&root, &read, now);
    assert_eq!(told(&read.arrivals)[1], format!("!{}", now - 5000 + 602));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_stretch_names_what_its_lines_did_not_give_a_missing_key_or_an_empty_field_every_process_has() {
    // What `immunity matches` names beside the store's reading. A line of a kind without a
    // mark's key was not judged by a rule that reads it; a line with the key and no value
    // was judged without it when every process has the field. Most starts run no script,
    // so a start with the script's key and no value is not named. Each kind stands for its
    // own rules, and one line that did not give a field names it for the whole stretch.
    use crate::sigma::Kind::{File, Process};
    let after = |lines: &[(crate::sigma::Kind, Keeps, Keeps)]| {
        let mut lacked = Lacked::default();
        for (kind, kept, filled) in lines {
            lacked.line(*kind, *kept, *filled);
        }
        (lacked.of(Process), lacked.of(File))
    };
    let file = IDENTITY | SIGNATURE;
    assert_eq!(after(&[]), (0, 0));
    assert_eq!(
        after(&[(Process, ALL_KEPT, ALL_KEPT), (File, file, file)]),
        (0, 0)
    );
    assert_eq!(after(&[(Process, ALL_KEPT, IDENTITY | SIGNATURE)]), (0, 0));
    assert_eq!(
        after(&[(Process, IDENTITY | SIGNATURE, IDENTITY | SIGNATURE)]),
        (SCRIPT, 0)
    );
    assert_eq!(
        after(&[
            (Process, ALL_KEPT, SCRIPT | SIGNATURE),
            (Process, ALL_KEPT, ALL_KEPT)
        ]),
        (IDENTITY, 0)
    );
    assert_eq!(
        after(&[(Process, ALL_KEPT, IDENTITY | SCRIPT)]),
        (SIGNATURE, 0)
    );
    assert_eq!(after(&[(File, file, IDENTITY)]), (0, SIGNATURE));
    assert_eq!(after(&[(File, SIGNATURE, SIGNATURE)]), (0, IDENTITY));
    assert_eq!(after(&[(Process, 0, 0)]), (ALL_KEPT, 0));
}

#[test]
fn a_run_no_build_stores_never_makes_calm_and_a_long_one_does_not_overflow() {
    // The store is a file a program running as the user can rewrite. A run of lines
    // without a value as long as its mark's bound, or longer, is told as no longer
    // arriving, since its first line; one shorter goes on. A run at the largest count
    // stays there instead of wrapping to none, in a debug build and a release one.
    let mut quiet = Quiet {
        lines: u64::MAX,
        from: 7,
    };
    let a = Arrival::Kept(Some(1)).after(&mut quiet, u64::MAX, true, false, 9);
    assert_eq!(a, Arrival::NoLonger(7));
    let dir = crate::common::Scratch::at(
        std::env::temp_dir().join(format!("immunity-events-forged-{}", std::process::id())),
    );
    std::fs::create_dir_all(&dir).unwrap();
    let conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    conn.execute_batch(
        "INSERT INTO event_arrival VALUES ('program_start', 'script', 1, 5, NULL, 1000, 6);
             INSERT INTO event_arrival VALUES ('program_start', 'identity', 1, 5, NULL, 9, 6);
             INSERT INTO event_arrival VALUES ('file_event', 'identity', 1, 5, NULL, 1, 8);",
    )
    .unwrap();
    let a = arrivals(&conn).unwrap();
    assert_eq!(
        a.0,
        [
            Arrival::NoLonger(6),
            Arrival::NoLonger(6),
            Arrival::Unknown,
            Arrival::NoLonger(8),
            Arrival::Unknown,
        ]
    );
    conn.execute_batch("UPDATE event_arrival SET quiet = 999 WHERE keep = 'script';")
        .unwrap();
    let mut a = arrivals(&conn).unwrap();
    assert_eq!(a.0[1], Arrival::Kept(Some(5)));
    a.line(
        crate::sigma::Kind::Process,
        ALL_KEPT,
        IDENTITY | SIGNATURE,
        20,
    );
    assert_eq!(a.0[1], Arrival::NoLonger(6));
    drop(conn);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_mac_that_slept_the_night_is_not_silent_on_waking_and_is_after_fifteen_awake_minutes() {
    // A line 5 minutes before a reading, the lid closed right after it for nine hours,
    // and a watcher that reads every ten seconds once the Mac wakes.
    let mut mac = Mac::default();
    let line = [T0 - 300];
    assert_eq!(mac.read(&line, up(U0), T0), RUNNING);
    let woke = T0 + 9 * 3600;
    assert_eq!(calendar(&line, woke + 10), SILENT);
    // An hour of readings at most, so that broken code fails here and does not spin.
    let first_silent = (1..360)
        .map(|k| woke + 10 * k)
        .find(|t| mac.read(&line, up(U0 + t - woke), *t) == SILENT);
    // 5 minutes before the night and 10 after it are not more than fifteen; ten seconds
    // more are.
    assert_eq!(first_silent, Some(woke + 610));
}

#[test]
fn a_mac_whose_cleanup_job_runs_every_minute_is_silent_after_three_awake_minutes_without_a_line() {
    // A line 10 seconds before a reading, the lid closed for an hour, and a watcher that reads
    // every ten seconds once the Mac wakes.
    let mut mac = Mac(Awake::default(), 180);
    assert_eq!(mac.read(&[T0 - 10], up(U0), T0), RUNNING);
    let woke = T0 + 3600;
    let first_silent = (1..360)
        .map(|k| woke + 10 * k)
        .find(|t| mac.read(&[T0 - 10], up(U0 + t - woke), *t) == SILENT);
    // 10 seconds before the sleep and 170 after it are not more than three minutes.
    assert_eq!(first_silent, Some(woke + 180));
    // A line within the three minutes keeps it running.
    let mut mac = Mac(Awake::default(), 180);
    assert_eq!(mac.read(&[T0 - 170], up(U0), T0), RUNNING);
}

#[test]
fn the_limit_is_three_runs_of_the_cleanup_job_and_never_more_than_fifteen_minutes() {
    let dir = installed("tidy-interval");
    let shipped = std::str::from_utf8(TIDY_TEMPLATE).unwrap();
    let every = "<key>StartInterval</key>\n\t<integer>60</integer>";
    assert!(shipped.contains(every));
    let limit = |list: Option<Vec<u8>>| {
        let path = dir.join(TIDY_PLIST);
        let _ = std::fs::remove_file(&path);
        if let Some(bytes) = list {
            std::fs::write(&path, bytes).unwrap();
        }
        tidy_job(&dir).silent_after
    };
    let with = |value: &str| {
        let line = format!("<key>StartInterval</key>\n\t{value}");
        Some(shipped.replace(every, &line).into_bytes())
    };
    // The job as shipped, every minute, in XML and in binary form.
    let binary = crate::plist::binary_of(TIDY_TEMPLATE);
    assert_eq!(limit(with("<integer>60</integer>")), 180);
    assert_eq!(limit(Some(binary)), 180);
    // A collector installed before, whose job runs every ten minutes, is given fifteen, not thirty.
    // Three runs up to fifteen minutes, and fifteen minutes past it.
    assert_eq!(limit(with("<integer>120</integer>")), 360);
    assert_eq!(limit(with("<integer>300</integer>")), SILENT_AFTER);
    assert_eq!(limit(with("<integer>301</integer>")), SILENT_AFTER);
    assert_eq!(limit(with("<integer>600</integer>")), SILENT_AFTER);
    // No list, one that is not a property list, and no interval of whole seconds above zero.
    let lists = [
        None,
        Some(b"not a property list".to_vec()),
        Some(shipped.replace(every, "").into_bytes()),
        with("<integer>0</integer>"),
        with("<integer>-60</integer>"),
        with("<real>60</real>"),
        with("<string>60</string>"),
    ];
    for list in lists {
        let shown = list
            .as_deref()
            .map(String::from_utf8_lossy)
            .map(|s| s.into_owned());
        assert_eq!(limit(list), SILENT_AFTER, "{shown:?}");
    }
}

#[test]
fn a_full_check_stores_silent_after_three_quiet_runs_of_a_cleanup_job_that_runs_every_minute() {
    // What a full check stores is what an answer with no live look of its own serves, so the
    // reading itself judges by the installed job's limit, 180 seconds, and not by fifteen minutes.
    let dir = installed("stored-silent");
    let now = crate::figures::now_secs();
    let hour_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    let daemon = std::fs::File::options().append(true).open(dir.join(PLIST));
    daemon.unwrap().set_modified(hour_ago).unwrap();
    std::fs::write(dir.join(TIDY_PLIST), TIDY_TEMPLATE).unwrap();
    write_at(
        &dir,
        "exec-20261004T00.jsonl",
        &(exec(1, OBJECT) + "\n"),
        now - 240,
    );
    let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    reading(&mut conn, &dir, now);
    let stored: String = conn
        .query_row("SELECT state FROM event_level", [], |r| r.get(0))
        .unwrap();
    assert_eq!(stored, SILENT);
}

#[test]
fn an_awake_mac_whose_collector_writes_nothing_is_told_silent_as_soon_as_the_calendar_says() {
    // A line just before the first reading and one a little later, then none.
    let line = |t: i64| [if t < T0 + 100 { T0 - 5 } else { T0 + 100 }];
    for every in [10, 3600] {
        let mut mac = Mac::default();
        let times: Vec<i64> = (0..10_000 / every).map(|k| T0 + k * every).collect();
        let told: Vec<_> = times
            .iter()
            .map(|t| mac.read(&line(*t), up(U0 + t - T0), *t))
            .collect();
        let calendar: Vec<_> = times.iter().map(|t| calendar(&line(*t), *t)).collect();
        assert_eq!(told, calendar, "a reading every {every} seconds");
        assert!(told.contains(&SILENT));
    }
}

#[test]
fn a_new_line_starts_the_count_of_awake_time_again() {
    // Awake 890 seconds with no line at the reading before; a line 5 seconds after it,
    // then an hour asleep, and 30 seconds awake by the next reading.
    let mut mac = Mac(
        Awake {
            before: Some(Before {
                clocks: up(U0).unwrap(),
                written: Some(T0 - 890),
                quiet: 890,
            }),
            clocks: None,
        },
        SILENT_AFTER,
    );
    assert_eq!(mac.read(&[T0 + 5], up(U0 + 30), T0 + 3630), RUNNING);
    assert_eq!(mac.quiet(), Some(30));
}

#[test]
fn a_line_written_after_a_long_sleep_in_the_same_gap_counts_the_awake_time_since() {
    // Read at 2000, asleep from 2010 to 5610, a line at 5620, read at 6620.
    let mut mac = Mac::default();
    assert_eq!(mac.read(&[T0 + 1995], up(U0), T0 + 2000), RUNNING);
    assert_eq!(mac.read(&[T0 + 5620], up(U0 + 1020), T0 + 6620), SILENT);
    assert_eq!(mac.quiet(), Some(1000));
    // The line at 2005 instead, before the sleep: the time awake since the reading before,
    // less than the calendar's.
    let mut mac = Mac::default();
    mac.read(&[T0 + 1995], up(U0), T0 + 2000);
    assert_eq!(mac.read(&[T0 + 2005], up(U0 + 1020), T0 + 6620), SILENT);
    assert_eq!(mac.quiet(), Some(1020));
}

#[test]
fn a_line_out_of_sight_for_one_reading_does_not_start_the_count_again_when_seen() {
    let mut mac = Mac::default();
    mac.read(&[T0 - 100], up(U0), T0);
    // The clock set back an hour: the line is dated ahead of it and has no age.
    mac.read(&[T0 - 100], up(U0 + 10), T0 + 10 - 3600);
    // The clock right again: the line is seen, and it is not a new one.
    mac.read(&[T0 - 100], up(U0 + 20), T0 + 20);
    assert_eq!(mac.quiet(), Some(120));
}

#[test]
fn a_boot_id_is_taken_only_as_a_text_with_no_space_or_control_character() {
    let id = Some("AA16C49E-B983".to_string());
    assert_eq!(
        (boot_id(b"AA16C49E-B983\0"), boot_id(b"AA16C49E-B983")),
        (id.clone(), id)
    );
    for bad in [
        &b""[..],
        b"\0",
        b"AA16 B983\0",
        b"AA16\x01\0",
        b"AA\0B\0",
        b"\xff\xfe\0",
    ] {
        assert_eq!(boot_id(bad), None, "{bad:?}");
    }
}

#[test]
fn a_line_written_just_before_a_long_sleep_is_not_silence_at_the_first_reading_after() {
    let mut mac = Mac::default();
    assert_eq!(mac.read(&[T0 - 5], up(U0), T0), RUNNING);
    // A line 5 seconds later, asleep a second after it for nine hours.
    let read = T0 + 6 + 9 * 3600 + 10;
    assert_eq!(mac.read(&[T0 + 5], up(U0 + 16), read), RUNNING);
    assert_eq!(mac.quiet(), Some(16));
}

#[test]
fn a_mac_that_was_off_is_not_silent_for_that_time_and_is_after_fifteen_awake_minutes() {
    let mut mac = Mac::default();
    let line = [T0 - 5];
    assert_eq!(mac.read(&line, up(U0), T0), RUNNING);
    // Shut down soon after, booted eight hours on; nothing written since.
    let booted = T0 + 8 * 3600;
    let after = |up| {
        Some(Clocks {
            boot: "00000000-0000-4000-8000-000000000002".to_string(),
            up,
        })
    };
    assert_eq!(calendar(&line, booted + 30), SILENT);
    let first_silent = (0..360)
        .map(|k| booted + 30 + 10 * k)
        .find(|t| mac.read(&line, after(t - booted), *t) == SILENT);
    assert_eq!(first_silent, Some(booted + 910));
}

#[test]
fn a_log_file_removed_or_dated_ahead_is_not_taken_for_a_new_line() {
    let mut mac = Mac::default();
    assert_eq!(mac.read(&[T0 - 5, T0 - 2], up(U0), T0), RUNNING);
    // The tidy job removed the newest file: the count goes on.
    mac.read(&[T0 - 5], up(U0 + 10), T0 + 10);
    assert_eq!(mac.quiet(), Some(12));
    // It removed every file.
    mac.read(&[], up(U0 + 20), T0 + 20);
    assert_eq!(mac.quiet(), Some(22));
    // A file dated two hours ahead.
    mac.read(&[T0 + 7200], up(U0 + 30), T0 + 30);
    assert_eq!(mac.quiet(), Some(32));
}

#[test]
fn a_clock_set_back_or_forward_moves_the_count_only_as_far_as_the_calendar_allows() {
    // Awake 100 seconds with no line at the reading before, 10 more by the next.
    let count = |now| {
        let before = Before {
            clocks: up(U0).unwrap(),
            written: Some(T0 - 100),
            quiet: 100,
        };
        quiet_awake(
            T0 - 100,
            Some(T0 - 100),
            Some(&before),
            up(U0 + 10).as_ref(),
            now,
        )
    };
    assert_eq!(count(T0 + 10), Some(110));
    assert_eq!(count(T0 + 10 + 3600), Some(110));
    assert_eq!(count(T0 + 10 - 120), Some(0));
    assert_eq!(count(T0 - 3600), None);
    // A time with no age is silent, as today.
    assert_eq!(calendar(&[], INSTALLED - 3600), SILENT);
}

#[test]
fn with_no_record_or_one_that_does_not_hold_the_calendar_decides() {
    // Ten seconds awake since a record of 100 seconds with no line, a calendar of an hour.
    let now = T0 + 3600;
    let record = |up, quiet| Before {
        clocks: Clocks {
            boot: BOOT.to_string(),
            up,
        },
        written: Some(T0),
        quiet,
    };
    let held = record(U0, 100);
    let records = [None, Some(&record(U0 + 20, 100)), Some(&record(U0, -1))];
    for before in records {
        let quiet = quiet_awake(T0, Some(T0), before, up(U0 + 10).as_ref(), now);
        assert_eq!(quiet, Some(3600), "{before:?}");
    }
    let quiet = quiet_awake(T0, Some(T0), Some(&record(-1, 100)), up(10).as_ref(), now);
    assert_eq!(quiet, Some(3600));
    assert_eq!(
        quiet_awake(T0, Some(T0), Some(&held), None, now),
        Some(3600)
    );
    // A record made at the boot, one of no time without a line, and a reading in the same
    // second as the one before are records that hold.
    let at_boot = quiet_awake(T0, Some(T0), Some(&record(0, 100)), up(10).as_ref(), now);
    let none_yet = quiet_awake(
        T0,
        Some(T0),
        Some(&record(U0, 0)),
        up(U0 + 10).as_ref(),
        now,
    );
    let same_second = quiet_awake(T0, Some(T0), Some(&held), up(U0).as_ref(), now);
    assert_eq!(
        (at_boot, none_yet, same_second),
        (Some(110), Some(10), Some(100))
    );
    let quiet = quiet_awake(T0, Some(T0), Some(&held), up(U0 + 10).as_ref(), now);
    assert_eq!(quiet, Some(110));
}

#[test]
fn a_reading_keeps_its_record_in_meta_and_the_store_still_opens_and_a_bad_record_is_none() {
    let dir = installed("awake");
    let path = dir.join("store.db");
    let now = crate::figures::now_secs();
    write_at(
        &dir,
        "exec-20261004T00.jsonl",
        &(exec(1, OBJECT) + "\n"),
        now,
    );
    let read_at = |root: &Path| {
        let mut conn = crate::store::open_or_make(&path).unwrap();
        let tx = conn.transaction().unwrap();
        crate::store::put_entity(&tx, "machine:mac").unwrap();
        let state = read(
            &tx,
            "events-1",
            "machine:mac",
            root,
            now,
            tidy_job(root),
            None,
        )
        .unwrap()
        .state;
        tx.commit().unwrap();
        state
    };
    read_at(&dir);
    let conn = crate::store::open(&path).unwrap();
    let b = before(&conn).unwrap().expect("the record is kept");
    assert_eq!((b.written, b.quiet), (Some(now), 0));
    assert_eq!(b.clocks.boot, Clocks::now().unwrap().boot);
    let set = |value: &dyn rusqlite::ToSql| {
        let sql = "UPDATE meta SET value = ?1 WHERE key = ?2";
        conn.execute(sql, params![value, AWAKE]).unwrap();
        before(&conn).unwrap()
    };
    for bad in [
        "",
        "b 1 2",
        "b 1 2 3 4",
        "b x 2 3",
        "b 1  2 3",
        "b 1 2 3.5",
        "b 1 none 3",
    ] {
        assert_eq!(set(&bad), None, "{bad:?}");
    }
    assert_eq!(set(&7), None);
    assert_eq!(set(&vec![0xffu8, 0xfe]), None);
    assert_eq!(set(&format!("{} 1 - 3", "b".repeat(123))), None);
    assert!(set(&format!("{} 1 - 3", "b".repeat(122))).is_some());
    assert_eq!(set(&"b 1 - 3").map(|b| b.written), Some(None));
    // Text that is not UTF-8: no record, and the reading judges and writes the row again.
    let sql = "UPDATE meta SET value = CAST(x'ff2031202d2033' AS TEXT) WHERE key = ?1";
    conn.execute(sql, [AWAKE]).unwrap();
    assert_eq!(before(&conn).unwrap(), None);
    drop(conn);
    assert_eq!(read_at(&dir), RUNNING);
    let conn = crate::store::open(&path).unwrap();
    assert!(before(&conn).unwrap().is_some());
    // After a sleep the line is five hours old; a reading that fails keeps the row, so the
    // next one counts the time awake and not the calendar's.
    let clocks = Clocks::now().unwrap();
    let line = now - 5 * 3600;
    let row = format!("{} {} {line} 0", clocks.boot, clocks.up);
    let set_row = "UPDATE meta SET value = ?1 WHERE key = ?2";
    conn.execute(set_row, params![row, AWAKE]).unwrap();
    drop(conn);
    write_at(&dir, "exec-20261004T00.jsonl", "", line);
    let (log, aside) = (dir.join(LOG), dir.join("log-aside"));
    std::fs::rename(&log, &aside).unwrap();
    std::fs::write(&log, "").unwrap();
    assert_eq!(read_at(&dir), FAILED);
    std::fs::remove_file(&log).unwrap();
    std::fs::rename(&aside, &log).unwrap();
    assert_eq!(read_at(&dir), RUNNING);
    // A reading that finds no level keeps nothing to count from.
    std::fs::remove_file(dir.join(PLIST)).unwrap();
    let _ = std::fs::remove_file(
        dir.join(PLIST)
            .with_file_name("ai.nuanu.immunity.core.event-filter.plist"),
    );
    read_at(&dir);
    let left = before(&crate::store::open(&path).unwrap()).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(left, None);
}
