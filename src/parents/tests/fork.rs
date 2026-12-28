//! The promises about processes that only forked: what a `fork` line gives the memory of processes,
//! and what it never gives.

use super::*;

/// A `fork` line as the filter writes it: `child` forked from `by`, which ran `image` then.
fn fork(seq: u64, child: (i64, i64), by: (i64, i64), image: &str) -> String {
    format!(
        r#"{{"schema_version":1,"seq_num":{seq},"time":"2026-10-04T00:00:02.000002Z","event":{{"fork":{{"child":{{"audit_token":{{"pid":{},"pidversion":{}}},"start_time":"{T1}","executable":{{"path":"{image}"}}}}}}}},"process":{{"audit_token":{{"pid":{},"pidversion":{}}}}}}}"#,
        child.0, child.1, by.0, by.1
    )
}

/// A log of one file holding `lines`.
fn log_of(tag: &str, lines: &[String]) -> Log {
    let log = Log::new(tag);
    log.add(F1, lines);
    log
}

/// The parent of the start on line `n` of `F1`, its arguments read as a rule that asks reads them.
fn with_args(log: &Log, n: usize, child: &S) -> Parent {
    let mut p = log.parent(F1, n);
    read_args(&log.root, &mut p, &read_start(child).who.parent).unwrap();
    p
}

fn args(p: &Parent) -> Vec<&str> {
    p.args.iter().flatten().map(String::as_str).collect()
}

/// A start whose parent only forked is given the program and the arguments of the start that parent
/// was forked from, through any number of forks in a row, and the time its parent itself began.
#[test]
fn any_number_of_forks_in_a_row_gives_the_same_start() {
    for forks in 1..=5 {
        let mut all = vec![earlier(1).line(), zsh(2).line()];
        let mut by = (401, 9401);
        for n in 1..=forks {
            let child = (401 + n, 9401 + n);
            all.push(fork(n as u64, child, by, "/bin/zsh"));
            by = child;
        }
        let child = exec(3, 450, 9451, "/usr/bin/git").by(by.0, by.1);
        all.push(child.line());
        let log = log_of("parents-fork-chain", &all);
        let last = all.len() - 1;
        let p = with_args(&log, last, &child);
        assert_eq!(
            (p.found, program(&p), p.cause, args(&p)),
            (Found::Forked, Some("/bin/zsh"), None, vec!["-zsh", "-l"]),
            "{forks}"
        );
        assert_eq!(p.at, Some(log.at(F1, 1)));
        let named = read_resolved(&mut Table::default(), &log.dir(), &log.at(F1, last)).named;
        assert_eq!(named, crate::sequences::nanos(T1));
    }
}

#[test]
fn a_pid_used_again_never_gives_the_forked_process_before_it() {
    let bash = exec(3, 500, 9490, "/bin/bash").args(&["-bash"]);
    let now = exec(4, 450, 9502, "/usr/bin/git").by(402, 9500);
    let before = exec(5, 451, 9504, "/usr/bin/git").by(402, 9402);
    let log = log_of(
        "parents-fork-reused",
        &[
            earlier(1).line(),
            zsh(2).line(),
            fork(1, (402, 9402), (401, 9401), "/bin/zsh"),
            bash.line(),
            fork(2, (402, 9500), (500, 9490), "/bin/bash"),
            now.line(),
            before.line(),
        ],
    );
    let p = with_args(&log, 5, &now);
    assert_eq!((p.found, args(&p)), (Found::Forked, vec!["-bash"]));
    let p = with_args(&log, 6, &before);
    assert!(p.found != Found::Forked && p.args.is_none(), "{p:?}");
}

#[test]
fn a_fork_before_the_first_start_of_a_run_joins_nothing() {
    let fork = |seq| fork(seq, (402, 9402), (401, 9401), "/bin/zsh");
    let child = |seq| exec(seq, 450, 9451, "/usr/bin/git").by(402, 9402).line();
    let log = log_of(
        "parents-fork-first",
        &[fork(1), earlier(1).line(), child(2), fork(2), child(3)],
    );
    // The same process of another boot, in a run whose first start is not read yet.
    log.add(RUN2, &[fork(9), child(1)]);
    assert_ne!(log.parent(F1, 2).found, Found::Forked);
    assert_eq!(log.parent(F1, 4).found, Found::Forked);
    assert_eq!(log.parent(RUN2, 1).found, Found::Nothing);
}

#[test]
fn a_fork_number_that_falls_ends_what_forks_say_until_the_next_segment() {
    let fork = |seq, pid: i64| fork(seq, (pid, 9000 + pid), (401, 9401), "/bin/zsh");
    let child = |seq, by: i64| {
        exec(seq, 450, 9950, "/usr/bin/git")
            .by(by, 9000 + by)
            .line()
    };
    let log = log_of(
        "parents-fork-fell",
        &[
            zsh(1).line(),
            fork(5, 402),
            fork(5, 403),
            child(2, 403),
            fork(6, 404),
            child(3, 404),
            child(4, 402),
        ],
    );
    log.add(RUN2, &[zsh(1).line(), fork(1, 405), child(2, 405)]);
    assert_ne!(log.parent(F1, 3).found, Found::Forked);
    assert_ne!(log.parent(F1, 5).found, Found::Forked);
    assert_eq!(log.parent(F1, 6).found, Found::Forked);
    assert_eq!(log.parent(RUN2, 2).found, Found::Forked);
}

#[test]
fn a_fork_of_an_image_not_read_gives_its_program_and_no_arguments() {
    let child = exec(2, 450, 9451, "/usr/bin/git").by(403, 9403);
    let log = log_of(
        "parents-fork-unread",
        &[
            earlier(1).line(),
            fork(1, (402, 9402), (390, 8000), "/bin/bash"),
            fork(2, (403, 9403), (402, 9402), "/bin/bash"),
            child.line(),
        ],
    );
    let p = with_args(&log, 3, &child);
    assert_eq!(
        (p.found, program(&p), p.cause, &p.args, &p.at),
        (
            Found::Forked,
            Some("/bin/bash"),
            Some(Cause::ParentStartNotInLog),
            &None,
            &None
        )
    );
}

#[test]
fn an_exec_of_the_forking_process_after_the_fork_does_not_change_the_forked_process() {
    let child = exec(4, 450, 9451, "/usr/bin/git").by(402, 9402);
    let log = log_of(
        "parents-fork-then-exec",
        &[
            earlier(1).line(),
            zsh(2).line(),
            fork(1, (402, 9402), (401, 9401), "/bin/zsh"),
            (exec(3, 401, 9403, "/usr/bin/python3").before("/bin/zsh", 9401)).line(),
            child.line(),
        ],
    );
    let p = with_args(&log, 4, &child);
    assert_eq!(
        (program(&p), args(&p)),
        (Some("/bin/zsh"), vec!["-zsh", "-l"])
    );
}

#[test]
fn a_fork_read_late_never_replaces_the_program_started() {
    let bash = exec(3, 402, 9403, "/bin/bash").by(401, 9401);
    for late in [9402, 9403] {
        let log = log_of(
            "parents-fork-late",
            &[
                earlier(1).line(),
                zsh(2).line(),
                bash.clone().args(&["bash", "run.sh"]).line(),
                fork(1, (402, late), (401, 9401), "/bin/zsh"),
                exec(4, 450, 9451, "/usr/bin/git").by(402, 9403).line(),
            ],
        );
        let p = log.parent(F1, 4);
        assert_eq!(
            (p.found, program(&p)),
            (Found::OwnStart, Some("/bin/bash")),
            "{late}"
        );
    }
}

/// Of three forks one is missing from the numbering and one says not who forked: both are counted,
/// the day is not whole, and a start of such a parent has no arguments. The collector started again
/// is one loss of unknown size, whatever the forks are numbered, and one fork number that falls
/// within a run is one.
#[test]
fn a_lost_fork_leaves_the_arguments_not_known_and_is_counted() {
    let lost = exec(3, 450, 9451, "/usr/bin/git").by(403, 9403);
    let log = log_of(
        "parents-fork-lost",
        &[
            earlier(1).line(),
            zsh(2).line(),
            fork(1, (402, 9402), (401, 9401), "/bin/zsh"),
            r#"{"schema_version":1,"seq_num":3,"time":"2026-10-04T00:00:02.000002Z","event":{"fork":{}}}"#.to_string(),
            lost.line(),
        ],
    );
    let p = with_args(&log, 4, &lost);
    assert!(p.found != Found::Forked && p.args.is_none(), "{p:?}");
    let store = store_of(&log, "store");
    let counted = || {
        check_reads(&store, &log.root);
        let conn = crate::store::open_read_only(&store).unwrap();
        let day = events::level(&conn, NOW).unwrap().unwrap().last_day;
        assert!(!day.whole());
        (day.lost, day.forks_lost, day.unknown_gaps)
    };
    assert_eq!(counted(), (0, 2, 0));
    let first = fork(9, (402, 9402), (401, 9401), "/bin/zsh");
    log.add(RUN2, &[zsh(1).line(), first.clone()]);
    assert_eq!(counted(), (0, 2, 1));
    log.add(RUN2, &[first]);
    assert_eq!(counted(), (0, 2, 2));
}

/// The arguments of a parent that only forked are read again, also from the record, only while the
/// line at the kept place is the start it was forked from.
#[test]
fn a_forked_parent_s_arguments_come_only_from_the_start_it_was_forked_from() {
    let child = dd(3, 450, 9451).by(402, 9402);
    let log = log_of(
        "parents-fork-origin",
        &[
            earlier(1).line(),
            zsh(2).line(),
            fork(1, (402, 9402), (401, 9401), "/bin/zsh"),
            child.line(),
        ],
    );
    let store = store_of(&log, "store");
    check_reads(&store, &log.root);
    let conn = crate::store::open_read_only(&store).unwrap();
    let rows = events::recorded_after(&conn, 0, usize::MAX).unwrap();
    let begins = log.at(F1, 3).offset;
    let row = rows.iter().find(|r| r.at.offset == begins).unwrap();
    let token = read_start(&child).who.parent;
    let read = || {
        let mut p = row.parent.clone().unwrap();
        read_args(&log.root, &mut p, &token).unwrap();
        p
    };
    let p = read();
    assert_eq!((p.found, args(&p)), (Found::Forked, vec!["-zsh", "-l"]));
    // Another start at the place, that of the parent's own token among them.
    let path = log.dir().join(F1);
    let text = std::fs::read_to_string(&path).unwrap();
    for (pid, version) in [(401, 9409), (402, 9402)] {
        let mut other = zsh(2);
        (other.pid, other.version) = (pid, version);
        std::fs::write(&path, text.replace(&zsh(2).line(), &other.line())).unwrap();
        let p = read();
        assert_eq!((p.args, p.cause), (None, Some(Cause::NotItsStart)));
    }
}

#[test]
fn a_connection_of_a_forked_process_joins_no_other_process() {
    let log = log_of(
        "parents-fork-connection",
        &[
            zsh(1).line(),
            fork(1, (402, 9402), (401, 9401), "/bin/zsh"),
            dd(2, 450, 9451).line(),
        ],
    );
    let mut table = Table::default();
    read(&mut table, &log.dir(), &log.at(F1, 2));
    let joined = |pid, version| {
        let mut e = FileEvent {
            timestamp: "2026-10-04T00:00:03.000000Z".into(),
            ..FileEvent::default()
        };
        (e.instigator.pid, e.instigator.pid_version) = (Some(pid), Some(version));
        table.join(&log.root, &mut e).unwrap();
        e.executable
    };
    assert_eq!(joined(401, 9401), "/bin/zsh");
    assert_eq!(joined(402, 9402), "");
}

/// A log with forks gives one table and one record however it is read: a line at a time, whole, by a
/// reader that begins at the frontier another left, and after its oldest file left.
#[test]
fn a_table_read_on_equals_one_built_anew_with_forks() {
    let log = Log::new("parents-fork-same");
    let mut files = varied_files();
    files[0].1.extend([
        fork(1, (420, 9420), (401, 9401), "/bin/zsh"),
        fork(2, (421, 9421), (390, 8000), "/bin/bash"),
    ]);
    files[1].1.extend([
        dd(12, 422, 9423).by(420, 9420).line(),
        fork(4, (423, 9424), (420, 9420), "/bin/zsh"),
        dd(13, 424, 9426).by(423, 9424).line(),
        dd(14, 425, 9428).by(421, 9421).line(),
        fork(5, (420, 9430), (406, 9412), "/bin/bash"),
        dd(15, 426, 9432).by(420, 9430).line(),
    ]);
    files[2].1.extend([
        fork(1, (420, 9420), (401, 9401), "/bin/zsh"),
        dd(4, 422, 9423).by(420, 9420).line(),
    ]);
    let steps = store_of(&log, "steps");
    let conn = crate::store::open_or_make(&steps).unwrap();
    let mut evaluator = events::Reader::load(&conn, &log.root).unwrap();
    drop(conn);
    for (file, lines) in files {
        for line in lines {
            log.add(file, &[line]);
            evaluator_reads(&mut evaluator, &steps);
        }
    }
    let same = |evaluator: &events::Reader, name| {
        let once = store_of(&log, name);
        let table = check_reads(&once, &log.root);
        assert!(evaluator.parents() == &table, "{name}");
        assert_eq!(recorded(&steps), recorded(&once), "{name}");
    };
    same(&evaluator, "once");
    let forked = (recorded(&steps).values())
        .filter(|k| k.0.as_deref() == Some("forked"))
        .count();
    assert!(forked >= 5, "{forked}");
    // A full check's reader builds its table by scanning up to the frontier.
    log.add(RUN2, &[dd(5, 427, 9434).by(420, 9420).line()]);
    let checked = check_reads(&steps, &log.root);
    assert!(checked == check_reads(&store_of(&log, "again"), &log.root));
    evaluator_reads(&mut evaluator, &steps);
    // Table by table, a start at a time, kept and built anew.
    let text = |a: &LinePlace| {
        let text = std::fs::read_to_string(log.dir().join(&a.file)).unwrap();
        text[a.offset as usize..]
            .lines()
            .next()
            .unwrap()
            .to_string()
    };
    let starts: Vec<_> = (log.lines().into_iter())
        .filter(|a| keyed(text(a).as_bytes()))
        .collect();
    let mut kept = Table::default();
    for a in &starts {
        assert_eq!(read(&mut kept, &log.dir(), a), log.parent_at(a), "{a:?}");
    }
    std::fs::remove_file(log.dir().join(F1)).unwrap();
    for a in starts.iter().filter(|a| a.file == RUN2) {
        assert_eq!(read(&mut kept, &log.dir(), a), log.parent_at(a), "{a:?}");
    }
}

/// The same start with its parent's `fork` line and without it: a published rule that reads a
/// parent's arguments cannot judge it without, and judges it with.
#[test]
fn a_rule_that_reads_a_parent_s_arguments_judges_a_start_whose_parent_only_forked() {
    let judged = |name: &str, forks: &[String]| {
        let log = Log::proven(name);
        log.add(F1, &lines(&[earlier(1), zsh(2)]));
        log.add(F1, forks);
        let touch = exec(3, 450, 9451, "/usr/bin/touch").by(402, 9402);
        let touch = touch.args(&["touch", "-t", "202601010000", "notes.txt"]);
        log.add(F1, &lines(&[touch]));
        let store = store_of(&log, "store");
        check_reads(&store, &log.root);
        let begins = log.at(F1, 2 + forks.len()).offset as i64;
        let rows: Vec<Kept> = (recorded(&store).into_iter())
            .filter(|(line, _)| line.0 == F1 && line.1 == begins)
            .map(|(_, kept)| kept)
            .collect();
        assert!(!rows.is_empty(), "{name}");
        rows.iter().filter(|k| k.6.is_some()).count()
    };
    assert!(judged("parents-fork-without", &[]) > 0);
    let line = fork(1, (402, 9402), (401, 9401), "/bin/zsh");
    assert_eq!(judged("parents-fork-with", &[line]), 0);
}
