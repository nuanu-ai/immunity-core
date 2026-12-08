//! Promises of joining a log line that `rotatelogs` cut between two files of the same run of the
//! collector's filter: exact counting, matching, reading back by place, memory of processes,
//! sequences, evaluator pieces, full-check races and file deletions.

use super::*;
use crate::sequences::tests::{invented, rule_file, start as seq_start};
use std::os::unix::fs::PermissionsExt;

const NOW: i64 = 1_791_090_000;
const HIGH: &str = "53b1b378-9b06-4992-b972-dde6e423d2b4";
const AXIOS: &str = "2db0458c-05c9-4069-a26f-77becd9c8c13";

fn run_file(run: u32, hour: u32) -> String {
    format!("exec-20261004T{run:02}0013-20261004T{hour:02}0000.jsonl")
}

fn plain(seq: u64) -> String {
    exec(seq, OBJECT).replace(
        r#""ppid":401"#,
        r#""parent_audit_token":{"pid":1,"pidversion":1},"ppid":1"#,
    ) + "\n"
}

fn high(seq: u64) -> String {
    plain(seq)
        .replace(
            r#"["git","status","--short"]"#,
            r#"["grep","-r","password","."]"#,
        )
        .replace("/usr/bin/git", "/usr/bin/grep")
}

fn high_file_event(seq: u64) -> String {
    created(seq, "/private/tmp/6202033").replace("/usr/bin/curl", "/usr/local/bin/node") + "\n"
}

fn file_event(seq: u64, path: &str) -> String {
    created(seq, path) + "\n"
}

fn write_bytes_at(root: &Path, name: &str, bytes: &[u8], at: i64) {
    use std::io::Write;
    let path = root.join(LOG).join(name);
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .unwrap();
    f.write_all(bytes).unwrap();
    drop(f);
    let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(at as u64);
    std::fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(t))
        .unwrap();
}

fn store(tag: &str) -> (crate::common::Scratch, Connection) {
    let dir = crate::common::Scratch::new(tag);
    let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    let mac =
        "INSERT INTO meta (key, value) VALUES ('machine', 'machine:mac'), ('machine_name', 'mac')";
    conn.execute_batch(mac).unwrap();
    reading(&mut conn, &installed(&format!("{tag}-empty")), NOW - 3600);
    (dir, conn)
}

fn commit_reader(conn: &mut Connection, r: &mut Reader, now: i64, conclude: bool) -> Outcome {
    let tx = conn.transaction().unwrap();
    crate::store::put_entity(&tx, "machine:mac").unwrap();
    let out = r
        .write(&tx, "events-1", "machine:mac", now, conclude)
        .unwrap()
        .expect("frontier unchanged");
    tx.commit().unwrap();
    r.wrote();
    out
}

fn offsets(conn: &Connection) -> BTreeMap<String, (u64, bool)> {
    let mut q = conn
        .prepare("SELECT name, offset, ended FROM event_file ORDER BY name")
        .unwrap();
    q.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            (r.get::<_, i64>(1)? as u64, r.get::<_, bool>(2)?),
        ))
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

fn rows_text(conn: &Connection, sql: &str) -> Vec<String> {
    let mut q = conn.prepare(sql).unwrap();
    let cols = q.column_count();
    q.query_map([], |r| {
        let mut parts = Vec::with_capacity(cols);
        for i in 0..cols {
            parts.push(match r.get_ref(i)? {
                rusqlite::types::ValueRef::Null => "NULL".into(),
                rusqlite::types::ValueRef::Integer(n) => n.to_string(),
                rusqlite::types::ValueRef::Real(x) => x.to_string(),
                rusqlite::types::ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned(),
                rusqlite::types::ValueRef::Blob(b) => format!("blob:{}", b.len()),
            });
        }
        Ok(parts.join("|"))
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

#[test]
fn a_program_start_or_file_event_cut_across_files_of_one_run_is_read_once_at_any_cut_point() {
    // A program start with a multi-byte UTF-8 argument and a file event, each cut at byte 1, in
    // the middle, inside a multi-byte character and right before the newline, are each read as
    // one event with zero unreadable lines and zero losses. Also covers equal mtimes and a cut
    // line starting at offset 0 of the first file.
    let utf8_start = high(2).replace(r#""."]"#, r#""/Users/example/café😀"]"#);
    let utf8_pos = utf8_start.find('😀').unwrap() + 2; // inside 4-byte UTF-8 sequence
    let cuts_start = [
        ("one-byte", 1usize, true),
        ("middle", 80, true),
        ("mid-utf8", utf8_pos, true),
        ("before-nl", utf8_start.len() - 1, true),
        ("from-zero", 45, false),
    ];
    for (tag, at, prefix) in cuts_start {
        let root = installed(&format!("join-start-{tag}"));
        let (f0, f1) = (run_file(0, 0), run_file(0, 1));
        let pre = if prefix { plain(1) } else { String::new() };
        let b = utf8_start.as_bytes();
        let mut first = pre.as_bytes().to_vec();
        first.extend_from_slice(&b[..at]);
        let mut second = b[at..].to_vec();
        second.extend_from_slice(plain(3).as_bytes());
        // Equal mtime on both files still joins (mtime >= prev).
        write_bytes_at(&root, &f0, &first, NOW - 200);
        write_bytes_at(&root, &f1, &second, NOW - 200);
        let (_dir, mut conn) = store(&format!("join-start-store-{tag}"));
        let mut r = Reader::load(&conn, &root).unwrap();
        let mut bytes = 0;
        loop {
            r.relist(NOW, u64::MAX, |_, _| {});
            bytes += r.batch.bytes;
            let more = r.more();
            commit_reader(&mut conn, &mut r, NOW, !more);
            if !more {
                break;
            }
        }
        assert_eq!(
            bytes,
            (first.len() + second.len()) as u64,
            "{tag}: byte tally covers both files exactly"
        );
        let l = level(&conn, NOW).unwrap().unwrap();
        let expected_starts = if prefix { 3 } else { 2 };
        assert_eq!(
            (
                l.last_day.starts,
                l.last_day.lost,
                l.last_day.unknown_gaps,
                l.last_day.unreadable
            ),
            (expected_starts, 0, 0, 0),
            "{tag}"
        );
        assert_eq!(
            offsets(&conn),
            BTreeMap::from([
                (f0.clone(), (first.len() as u64, true)),
                (f1.clone(), (second.len() as u64, false)),
            ]),
            "{tag}"
        );
        // The rule matched the cut start and its evidence reads back whole by place.
        let rows = recorded_after(&conn, 0, 10).unwrap();
        let row = rows
            .iter()
            .find(|r| r.rule.contains(HIGH))
            .expect("high rule matched cut line");
        assert_eq!(row.at.file, f0, "{tag}");
        assert_eq!(row.at.offset, pre.len() as u64, "{tag}");
        let Ok(AtLine::Event(ev, len)) = at_line(&root, &row.at, row.inode, &row.line) else {
            panic!("{tag}: joined line did not read back");
        };
        assert_eq!(len, utf8_start.len(), "{tag}");
        let Evidence::Start(s) = *ev else {
            panic!("expected start");
        };
        assert!(
            s.args.iter().any(|a| a == "/Users/example/café😀"),
            "{tag}: {s:?}"
        );
    }

    // File events cut at several places, including mid-UTF-8 and right before the newline.
    let utf8_file = file_event(2, "/Users/example/café_日本語.txt");
    let mid_utf8 = utf8_file.find('日').unwrap() + 1;
    let axios = high_file_event(2);
    for (tag, line, at, matches_axios) in [
        ("file-mid-utf8", utf8_file.as_str(), mid_utf8, false),
        ("file-before-nl", axios.as_str(), axios.len() - 1, true),
        ("file-middle", axios.as_str(), 50, true),
    ] {
        let root = installed(&format!("join-file-{tag}"));
        let (f0, f1) = (run_file(0, 0), run_file(0, 1));
        let pre = file_event(1, "/Users/example/before");
        let b = line.as_bytes();
        let mut first = pre.as_bytes().to_vec();
        first.extend_from_slice(&b[..at]);
        let mut second = b[at..].to_vec();
        second.extend_from_slice(file_event(3, "/Users/example/after").as_bytes());
        write_bytes_at(&root, &f0, &first, NOW - 200);
        write_bytes_at(&root, &f1, &second, NOW - 100);
        let (_dir, mut conn) = store(&format!("join-file-store-{tag}"));
        reading(&mut conn, &root, NOW);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!(
            (
                l.last_day.unreadable,
                l.files.last_day.files,
                l.files.last_day.lost,
                l.files.last_day.unreadable
            ),
            (0, 3, 0, 0),
            "{tag}"
        );
        if matches_axios {
            let rows = recorded_after(&conn, 0, 10).unwrap();
            let row = rows
                .iter()
                .find(|r| r.rule.contains(AXIOS))
                .expect("file rule matched cut file event");
            let Ok(AtLine::Event(ev, len)) = at_line(&root, &row.at, row.inode, &row.line) else {
                panic!("{tag}: cut file event did not read back");
            };
            assert_eq!(len, line.len(), "{tag}");
            let Evidence::File(f) = *ev else {
                panic!("expected file event");
            };
            assert_eq!(f.path, "/private/tmp/6202033", "{tag}");
        }
    }
}

#[test]
fn two_halves_that_do_not_make_a_line_are_one_unreadable_line() {
    // Non-JSON halves, halves together longer than LINE, halves of exactly LINE bytes, a cut
    // filter marker, and two over files with no newline in the second file.
    // 1. Two non-JSON halves -> 1 unreadable line, next line in f1 read normally.
    {
        let root = installed("join-bad-json");
        let (f0, f1) = (run_file(0, 0), run_file(0, 1));
        let first = plain(1) + "{\"schema_version\":1,";
        let second = "not valid json}\n".to_string() + &plain(3);
        write_bytes_at(&root, &f0, first.as_bytes(), NOW - 200);
        write_bytes_at(&root, &f1, second.as_bytes(), NOW - 100);
        let (_dir, mut conn) = store("join-bad-json-store");
        let mut r = Reader::load(&conn, &root).unwrap();
        let mut bytes = 0;
        loop {
            r.relist(NOW, u64::MAX, |_, _| {});
            bytes += r.batch.bytes;
            let more = r.more();
            commit_reader(&mut conn, &mut r, NOW, !more);
            if !more {
                break;
            }
        }
        assert_eq!(bytes, (first.len() + second.len()) as u64);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!(
            (l.last_day.starts, l.last_day.lost, l.last_day.unreadable),
            (2, 1, 1)
        );
    }

    // 2. Two halves each <= LINE, together LINE + 1 bytes: one unreadable line (neither two nor
    // zero). Also tests a fresh reader rebuilding parents and sequence state across it: the
    // oversized joined line opens a shadow in both the reading and the rebuild.
    {
        let root = installed("join-over-line");
        let (f0, f1) = (run_file(0, 0), run_file(0, 1));
        let rules = invented(&[rule_file(
            "over-seq",
            &["a", "b"],
            &["process.working_directory"],
            "5s",
        )]);
        let s0 = seq_start(1, 10_000, &[], "/Users/example/w").line() + "\n";
        let s1 = seq_start(2, 20_000, &[], "/Users/example/w").line() + "\n";
        let s2 = seq_start(3, 30_000, &[], "/Users/example/w").line() + "\n";
        let s3 = seq_start(4, 32_000, &[], "/Users/example/w").line() + "\n";
        let s4 = seq_start(5, 40_000, &[], "/Users/example/w").line() + "\n";
        let half = "x".repeat(LINE / 2);
        let tail = "y".repeat(LINE - half.len()) + "\n"; // half + tail == LINE + 1
        assert_eq!(half.len() + tail.len(), LINE + 1);
        let first = s0.clone() + &s1 + &half;
        let second = tail.clone() + &s2;
        write_bytes_at(&root, &f0, first.as_bytes(), NOW - 200);
        write_bytes_at(&root, &f1, second.as_bytes(), NOW - 100);
        let (_dir, mut conn) = store("join-over-line-store");
        let mut r = Reader::load(&conn, &root).unwrap().with_rules(rules);
        let mut bytes = 0;
        loop {
            r.relist(NOW, u64::MAX, |_, _| {});
            bytes += r.batch.bytes;
            let more = r.more();
            commit_reader(&mut conn, &mut r, NOW, !more);
            if !more {
                break;
            }
        }
        assert_eq!(bytes, (first.len() + second.len()) as u64);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!(
            (l.last_day.starts, l.last_day.lost, l.last_day.unreadable),
            (3, 0, 1)
        );
        // s0 is in the initial shadow (to 16_000); s1 is clear; half+tail opens a shadow at s2
        // (30_000 to 36_000), so s2 is shadowed too.
        assert_eq!(totals(&conn).unwrap()[COUNTS - 1], 2);
        // line_at on a joined line over LINE returns NoLine.
        let ino0 = std::fs::metadata(root.join(LOG).join(&f0)).unwrap().ino();
        assert!(matches!(
            line_at(&root, &f0, ino0, (s0.len() + s1.len()) as u64),
            Ok(Held::NoLine)
        ));
        // A fresh reader rebuilds across the oversized joined line into f1. Because s2 has no seq
        // gap from s1, s3 (at 32_000 <= 36_000) is shadowed only if scan told sequences the line
        // was lost; s4 (at 40_000) is outside that shadow.
        write_bytes_at(&root, &f1, (s3 + &s4).as_bytes(), NOW - 50);
        let mut r2 = Reader::load(&conn, &root).unwrap().with_rules(rules);
        r2.relist(NOW, u64::MAX, |_, _| {});
        commit_reader(&mut conn, &mut r2, NOW, true);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!(
            (l.last_day.starts, l.last_day.lost, l.last_day.unreadable),
            (5, 0, 1)
        );
        assert_eq!(totals(&conn).unwrap()[COUNTS - 1], 3);
    }

    // 3. Two halves together of exactly LINE bytes (including '\n') are NOT too long.
    {
        let root = installed("join-exact-line");
        let (f0, f1) = (run_file(0, 0), run_file(0, 1));
        let base = plain(1);
        let pad = " ".repeat(LINE - base.len());
        let exact = format!("{pad}{base}");
        assert_eq!(exact.len(), LINE);
        let (head, tail) = exact.split_at(LINE / 2);
        write_bytes_at(&root, &f0, head.as_bytes(), NOW - 200);
        write_bytes_at(&root, &f1, tail.as_bytes(), NOW - 100);
        let (_dir, mut conn) = store("join-exact-line-store");
        reading(&mut conn, &root, NOW);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!((l.last_day.starts, l.last_day.unreadable), (1, 0));
    }

    // 4. Filter marker split across two files behaves as today: 1 unreadable, absorbs next gap.
    {
        let root = installed("join-marker");
        let (f0, f1) = (run_file(0, 0), run_file(0, 1));
        let marker = "{\"unreadable\":true}\n";
        let (head, tail) = marker.split_at(9);
        write_bytes_at(&root, &f0, (plain(1) + head).as_bytes(), NOW - 200);
        write_bytes_at(
            &root,
            &f1,
            (tail.to_string() + &plain(3)).as_bytes(),
            NOW - 100,
        );
        let (_dir, mut conn) = store("join-marker-store");
        reading(&mut conn, &root, NOW);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!(
            (l.last_day.starts, l.last_day.lost, l.last_day.unreadable),
            (2, 0, 1)
        );
    }

    // 5. f0 (over) + f1 (over, same run, non-empty without '\n') + f2 (another run):
    // counts ONE unreadable line, ends both f0 and f1, and scan passes over both.
    {
        let root = installed("join-over-no-nl");
        let (f0, f1, f2) = (run_file(0, 0), run_file(0, 1), run_file(1, 2));
        let first = plain(1) + "{\"schema_version\":1,";
        let mid = "\"seq_num\":2";
        let third = plain(1);
        write_bytes_at(&root, &f0, first.as_bytes(), NOW - 300);
        write_bytes_at(&root, &f1, mid.as_bytes(), NOW - 200);
        write_bytes_at(&root, &f2, third.as_bytes(), NOW - 100);
        let (_dir, mut conn) = store("join-over-no-nl-store");
        let mut r = Reader::load(&conn, &root).unwrap();
        let mut bytes = 0;
        loop {
            r.relist(NOW, u64::MAX, |_, _| {});
            bytes += r.batch.bytes;
            let more = r.more();
            commit_reader(&mut conn, &mut r, NOW, !more);
            if !more {
                break;
            }
        }
        assert_eq!(bytes, (first.len() + mid.len() + third.len()) as u64);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!(
            (
                l.last_day.starts,
                l.last_day.unreadable,
                l.last_day.unknown_gaps
            ),
            (2, 1, 1)
        );
        assert_eq!(
            offsets(&conn),
            BTreeMap::from([
                (f0.clone(), (first.len() as u64, true)),
                (f1.clone(), (mid.len() as u64, true)),
                (f2.clone(), (third.len() as u64, false)),
            ])
        );
        // Fresh reader scanning across f0+f1 to read a new line in f2 also succeeds cleanly.
        write_bytes_at(&root, &f2, plain(2).as_bytes(), NOW - 50);
        reading(&mut conn, &root, NOW);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!((l.last_day.starts, l.last_day.unreadable), (3, 1));
    }

    // 6. Schema error on a cut line fails the reading and takes nothing as read.
    {
        let root = installed("join-schema-err");
        let (f0, f1) = (run_file(0, 0), run_file(0, 1));
        let bad = "{\"schema_version\":99,\"seq_num\":2}\n";
        let (head, tail) = bad.split_at(15);
        write_bytes_at(&root, &f0, head.as_bytes(), NOW - 200);
        write_bytes_at(&root, &f1, tail.as_bytes(), NOW - 100);
        let (_dir, mut conn) = store("join-schema-err-store");
        let out = reading(&mut conn, &root, NOW);
        assert_eq!(out.state, FAILED);
        assert!(out.failed.unwrap().contains("schema_version 99"));
        assert!(offsets(&conn).is_empty());
    }

    // 7. Cut unreadable file event and cut other-kind event count in their own tallies.
    {
        let root = installed("join-file-unreadable-and-other");
        let (f0, f1, f2) = (run_file(0, 0), run_file(0, 1), run_file(0, 2));
        let bad_file = "{\"schema_version\":1,\"seq_num\":1,\"time\":\"2026-10-04T00:00:01Z\",\"event\":{\"create\":{}}}\n";
        let other = "{\"schema_version\":1,\"seq_num\":1,\"time\":\"2026-10-04T00:00:02Z\",\"event\":{\"fork\":{}}}\n";
        let (h0, t0) = bad_file.split_at(30);
        let (h1, t1) = other.split_at(30);
        write_bytes_at(&root, &f0, h0.as_bytes(), NOW - 300);
        write_bytes_at(&root, &f1, (t0.to_string() + h1).as_bytes(), NOW - 200);
        write_bytes_at(&root, &f2, t1.as_bytes(), NOW - 100);
        let (_dir, mut conn) = store("join-file-unreadable-and-other-store");
        reading(&mut conn, &root, NOW);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!(
            (
                l.last_day.unreadable,
                l.last_day.other,
                l.files.last_day.unreadable
            ),
            (0, 1, 1)
        );
    }
}

#[test]
fn files_of_two_runs_earlier_collector_files_and_clock_setback_files_are_never_joined() {
    let split = plain(2);
    let (head, tail) = split.split_at(50);

    // 1. Two different runs: never joined -> 2 unreadable, 1 lost, byte tally still exact.
    {
        let root = installed("join-two-runs");
        let (f0, f1) = (run_file(0, 0), run_file(1, 1));
        let first = plain(1) + head;
        let second = tail.to_string() + &plain(3);
        write_bytes_at(&root, &f0, first.as_bytes(), NOW - 200);
        write_bytes_at(&root, &f1, second.as_bytes(), NOW - 100);
        let (_dir, mut conn) = store("join-two-runs-store");
        let mut r = Reader::load(&conn, &root).unwrap();
        let mut bytes = 0;
        loop {
            r.relist(NOW, u64::MAX, |_, _| {});
            bytes += r.batch.bytes;
            let more = r.more();
            commit_reader(&mut conn, &mut r, NOW, !more);
            if !more {
                break;
            }
        }
        assert_eq!(bytes, (first.len() + second.len()) as u64);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!(
            (l.last_day.starts, l.last_day.lost, l.last_day.unreadable),
            (2, 1, 2)
        );
        let ino0 = std::fs::metadata(root.join(LOG).join(&f0)).unwrap().ino();
        assert!(matches!(
            line_at(&root, &f0, ino0, plain(1).len() as u64),
            Ok(Held::NoLine)
        ));
    }

    // 2. Earlier collector files (exec-YYYYMMDDTHH.jsonl, run == 0): never joined.
    {
        let root = installed("join-old-names");
        let (f0, f1) = ("exec-20261004T00.jsonl", "exec-20261004T01.jsonl");
        write_bytes_at(&root, f0, (plain(1) + head).as_bytes(), NOW - 200);
        write_bytes_at(
            &root,
            f1,
            (tail.to_string() + &plain(3)).as_bytes(),
            NOW - 100,
        );
        let (_dir, mut conn) = store("join-old-names-store");
        reading(&mut conn, &root, NOW);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!(
            (l.last_day.starts, l.last_day.lost, l.last_day.unreadable),
            (2, 1, 2)
        );
        let ino0 = std::fs::metadata(root.join(LOG).join(f0)).unwrap().ino();
        assert!(matches!(
            line_at(&root, f0, ino0, plain(1).len() as u64),
            Ok(Held::NoLine)
        ));
    }

    // 3. Clock set back: f1 was written BEFORE f0 (f1.mtime < f0.mtime), then f2 makes f0 over.
    // f0 must NOT join with f1 even though both share the same run.
    {
        let root = installed("join-clock-back");
        let (f0, f1, f2) = (run_file(0, 0), run_file(0, 5), run_file(0, 9));
        write_bytes_at(&root, &f1, plain(1).as_bytes(), NOW - 300);
        write_bytes_at(&root, &f0, head.as_bytes(), NOW - 200);
        write_bytes_at(&root, &f2, plain(3).as_bytes(), NOW - 100);
        let (_dir, mut conn) = store("join-clock-back-store");
        reading(&mut conn, &root, NOW);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!((l.last_day.starts, l.last_day.unreadable), (2, 1));
        let ino0 = std::fs::metadata(root.join(LOG).join(&f0)).unwrap().ino();
        assert!(matches!(line_at(&root, &f0, ino0, 0), Ok(Held::NoLine)));
    }

    // 4. f1 already read past offset 0 before f0 becomes over (clock ahead -> back -> ahead):
    // f0 does NOT re-read f1 from 0 or rewind past lines already read in f1.
    {
        let root = installed("join-next-started");
        let (f0, f1) = (run_file(0, 0), run_file(0, 5));
        write_bytes_at(&root, &f1, (plain(1) + &plain(2)).as_bytes(), NOW - 300);
        let (_dir, mut conn) = store("join-next-started-store");
        reading(&mut conn, &root, NOW - 250);
        write_bytes_at(&root, &f0, head.as_bytes(), NOW - 200);
        write_bytes_at(&root, &f1, plain(3).as_bytes(), NOW - 100);
        reading(&mut conn, &root, NOW);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!(
            (
                l.last_day.starts,
                l.last_day.unreadable,
                l.last_day.unknown_gaps
            ),
            (3, 1, 0)
        );
    }

    // 5. Clock setback without f2: f0 is written AFTER f1 (f0.mtime > f1.mtime) and ends with
    // partial bytes. f0 is not over and does not block reading f1 in the same pass.
    {
        let root = installed("join-clock-no-block");
        let (f0, f1) = (run_file(0, 0), run_file(0, 5));
        write_bytes_at(&root, &f1, plain(1).as_bytes(), NOW - 200);
        write_bytes_at(&root, &f0, head.as_bytes(), NOW - 100);
        let (_dir, mut conn) = store("join-clock-no-block-store");
        reading(&mut conn, &root, NOW);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!((l.last_day.starts, l.last_day.unreadable), (1, 0));
    }

    // 6. f1 rewritten in place on the same inode with different first bytes while f0 has a cut
    // line: old generation of f1 is let go as unread and the new f1 is joined from offset 0.
    {
        let root = installed("join-next-rewritten");
        let (f0, f1) = (run_file(0, 0), run_file(0, 1));
        write_bytes_at(&root, &f1, plain(1).as_bytes(), NOW - 300);
        let (_dir, mut conn) = store("join-next-rewritten-store");
        reading(&mut conn, &root, NOW - 250);
        write_bytes_at(&root, &f0, head.as_bytes(), NOW - 200);
        // Rewrite f1 in place (same inode, >= old length, different head bytes).
        let p1 = root.join(LOG).join(&f1);
        let replacement = tail.to_string() + &plain(3) + &plain(4);
        std::fs::write(&p1, &replacement).unwrap();
        let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs((NOW - 100) as u64);
        std::fs::File::options()
            .write(true)
            .open(&p1)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(t))
            .unwrap();
        reading(&mut conn, &root, NOW);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!(
            (
                l.last_day.starts,
                l.last_day.unreadable,
                l.last_day.removed_unread
            ),
            (4, 0, 1)
        );
    }

    // 7. f1 already recorded in event_file with offset 0 (no newline yet when first seen):
    // still joins with f0 once f0 arrives and f1 gets its newline.
    {
        let root = installed("join-next-at-zero");
        let (f0, f1) = (run_file(0, 0), run_file(0, 1));
        let (mid, end) = tail.split_at(20);
        write_bytes_at(&root, &f1, mid.as_bytes(), NOW - 300);
        let (_dir, mut conn) = store("join-next-at-zero-store");
        reading(&mut conn, &root, NOW - 250);
        assert_eq!(offsets(&conn)[&f1], (0, false));
        write_bytes_at(&root, &f0, head.as_bytes(), NOW - 200);
        write_bytes_at(&root, &f1, end.as_bytes(), NOW - 100);
        reading(&mut conn, &root, NOW);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!((l.last_day.starts, l.last_day.unreadable), (1, 0));
    }
}

#[test]
fn old_or_next_file_deleted_before_reading_keeps_exact_loss_counts() {
    let split = high(2);
    let (head, tail) = split.split_at(60);

    // 1. Old file deleted by cap before the next file is read: f0 counts removed_unread + cap,
    // f1's leading tail counts as 1 unreadable line and 1 lost start.
    {
        let root = installed("join-del-old");
        let (f0, f1) = (run_file(0, 0), run_file(0, 1));
        let first = plain(1) + head;
        write_bytes_at(&root, &f0, first.as_bytes(), NOW - 300);
        let (_dir, mut conn) = store("join-del-old-store");
        reading(&mut conn, &root, NOW - 250);
        write_bytes_at(
            &root,
            &f1,
            (tail.to_string() + &plain(3)).as_bytes(),
            NOW - 200,
        );
        std::fs::remove_file(root.join(LOG).join(&f0)).unwrap();
        let note = format!("{} {f0} {} cap\n", NOW - 150, first.len());
        std::fs::write(root.join(LOG).join(REMOVED), note).unwrap();
        reading(&mut conn, &root, NOW);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!(
            (
                l.last_day.starts,
                l.last_day.lost,
                l.last_day.unreadable,
                l.last_day.removed_cap,
                l.last_day.removed_unread
            ),
            (2, 1, 1, 1, 1)
        );
    }

    // 2. Old file deleted by tidy.sh AFTER the cut line was read (before f1 grows further):
    // f0 was read to its exact length -> removed_unread == 0, removed_cap == 1, f1 continues
    // cleanly from after the joined tail.
    {
        let root = installed("join-del-old-after");
        let (f0, f1) = (run_file(0, 0), run_file(0, 1));
        let first = plain(1) + head;
        write_bytes_at(&root, &f0, first.as_bytes(), NOW - 300);
        write_bytes_at(&root, &f1, tail.as_bytes(), NOW - 200);
        let (_dir, mut conn) = store("join-del-old-after-store");
        reading(&mut conn, &root, NOW - 150);
        std::fs::remove_file(root.join(LOG).join(&f0)).unwrap();
        let note = format!("{} {f0} {} cap\n", NOW - 100, first.len());
        std::fs::write(root.join(LOG).join(REMOVED), note).unwrap();
        write_bytes_at(&root, &f1, plain(3).as_bytes(), NOW - 50);
        reading(&mut conn, &root, NOW);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!(
            (
                l.last_day.starts,
                l.last_day.lost,
                l.last_day.unreadable,
                l.last_day.removed_cap,
                l.last_day.removed_unread
            ),
            (3, 0, 0, 1, 0)
        );
    }

    // 3. Next file deleted before it is read: counted as removed_unread; f0 stays waiting while
    // it is the last file, and once a file of another run follows, f0's tail is 1 unreadable.
    {
        let root = installed("join-del-next");
        let (f0, f1, f2) = (run_file(0, 0), run_file(0, 1), run_file(1, 2));
        write_bytes_at(&root, &f0, (plain(1) + head).as_bytes(), NOW - 300);
        let (_dir, mut conn) = store("join-del-next-store");
        reading(&mut conn, &root, NOW - 250);
        let second = tail.to_string() + &plain(3);
        let note = format!("{} {f1} {} cap\n", NOW - 200, second.len());
        std::fs::write(root.join(LOG).join(REMOVED), note).unwrap();
        reading(&mut conn, &root, NOW - 150);
        let l = level(&conn, NOW - 150).unwrap().unwrap();
        assert_eq!(
            (
                l.last_day.starts,
                l.last_day.unreadable,
                l.last_day.removed_cap,
                l.last_day.removed_unread
            ),
            (1, 0, 1, 1)
        );
        assert_eq!(offsets(&conn)[&f0], (plain(1).len() as u64, false));
        write_bytes_at(&root, &f2, plain(1).as_bytes(), NOW - 100);
        reading(&mut conn, &root, NOW);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!(
            (
                l.last_day.starts,
                l.last_day.unreadable,
                l.last_day.unknown_gaps
            ),
            (2, 1, 1)
        );
    }
}

#[test]
fn a_cut_line_waits_while_the_next_file_has_no_newline_yet_and_read_on_relists() {
    // When f0 is over and f1 holds bytes of the cut line with no newline yet, neither file
    // advances over the cut line. Once '\n' arrives in f1, read_on asks for a relist so f0 joins
    // with f1 before f1 is read on its own.
    let root = installed("join-wait-next");
    let (f0, f1) = (run_file(0, 0), run_file(0, 1));
    let split = high(2);
    let (head, rest) = split.split_at(50);
    let (mid, end) = rest.split_at(30); // mid has no '\n', end ends with '\n'
    write_bytes_at(&root, &f0, (plain(1) + head).as_bytes(), NOW - 300);
    write_bytes_at(&root, &f1, mid.as_bytes(), NOW - 200);
    let (_dir, mut conn) = store("join-wait-next-store");
    let mut r = Reader::load(&conn, &root).unwrap();
    r.by_evaluator(1);
    r.relist(NOW - 150, u64::MAX, |_, _| {});
    // While waiting on f1's first newline, more stays false so the evaluator does not spin, and
    // caught_up stays false so nothing reports the log read to its end.
    assert!(!r.more());
    let out = commit_reader(&mut conn, &mut r, NOW - 150, true);
    assert!(!out.caught_up);
    assert_eq!(evaluator(&conn).unwrap(), Some((1, false, NOW - 150)));
    let l = level(&conn, NOW - 150).unwrap().unwrap();
    assert_eq!((l.last_day.starts, l.last_day.unreadable), (1, 0));
    assert_eq!(offsets(&conn)[&f0], (plain(1).len() as u64, false));
    // Now the newline and another line arrive in f1.
    write_bytes_at(
        &root,
        &f1,
        (end.to_string() + &plain(3)).as_bytes(),
        NOW - 100,
    );
    // read_on sees f0 still waits on f1 and asks the caller to relist instead of reading f1 from 0.
    assert!(r.read_on(NOW - 50, u64::MAX));
    r.relist(NOW, u64::MAX, |_, _| {});
    assert!(r.more());
    let out = commit_reader(&mut conn, &mut r, NOW, false);
    assert!(!out.caught_up);
    r.relist(NOW, u64::MAX, |_, _| {});
    assert!(!r.more());
    let out = commit_reader(&mut conn, &mut r, NOW, true);
    assert!(out.caught_up);
    assert_eq!(evaluator(&conn).unwrap(), Some((1, true, NOW)));
    let l = level(&conn, NOW).unwrap().unwrap();
    assert_eq!(
        (l.last_day.starts, l.last_day.lost, l.last_day.unreadable),
        (3, 0, 0)
    );
    assert_eq!(l.matches_last_day[HIGH], 1);
    assert_eq!(
        offsets(&conn),
        BTreeMap::from([
            (f0.clone(), ((plain(1).len() + head.len()) as u64, true)),
            (f1.clone(), ((rest.len() + plain(3).len()) as u64, false)),
        ])
    );
}

#[test]
fn evaluator_pieces_and_a_full_check_across_the_cut_read_the_line_once() {
    // Tests:
    // 1. Reading stops before f1 exists, then f1 arrives.
    // 2. Evaluator budget ends right before the cut line, right after the cut line, and when f1
    //    holds only the tail (more must be false).
    // 3. Full check and evaluator racing across the cut: evaluator reloads and reads nothing twice.
    let split = high(2);
    let (head, tail) = split.split_at(70);
    let f0 = run_file(0, 0);
    let f1 = run_file(0, 1);

    // 1. Reading stops between f0 (partial) and f1 appearing later.
    {
        let root = installed("join-stop-between");
        write_bytes_at(&root, &f0, (plain(1) + head).as_bytes(), NOW - 300);
        let (_dir, mut conn) = store("join-stop-between-store");
        reading(&mut conn, &root, NOW - 200);
        assert_eq!(level(&conn, NOW - 200).unwrap().unwrap().last_day.starts, 1);
        write_bytes_at(
            &root,
            &f1,
            (tail.to_string() + &plain(3)).as_bytes(),
            NOW - 100,
        );
        reading(&mut conn, &root, NOW);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!(
            (l.last_day.starts, l.last_day.lost, l.last_day.unreadable),
            (3, 0, 0)
        );
        assert_eq!(l.matches_last_day[HIGH], 1);
    }

    // 2. Evaluator budgets stopping right before the cut, right after the cut, and on every tiny
    // budget all conclude identically to one full reading.
    for budget in [
        1u64,
        plain(1).len() as u64,
        (plain(1).len() + split.len()) as u64,
    ] {
        let root = installed(&format!("join-budget-{budget}"));
        write_bytes_at(&root, &f0, (plain(1) + head).as_bytes(), NOW - 300);
        write_bytes_at(
            &root,
            &f1,
            (tail.to_string() + &plain(3) + &high(4)).as_bytes(),
            NOW - 200,
        );
        let (_once_dir, mut once) = store(&format!("join-budget-once-{budget}"));
        let (_step_dir, mut steps) = store(&format!("join-budget-steps-{budget}"));
        reading(&mut once, &root, NOW);
        let mut r = Reader::load(&steps, &root).unwrap();
        let mut writes = 0;
        loop {
            r.relist(NOW, budget, |_, _| {});
            let more = r.more();
            commit_reader(&mut steps, &mut r, NOW, !more);
            writes += 1;
            if !more {
                break;
            }
            assert!(writes < 20);
        }
        assert!(writes >= 2, "budget={budget}");
        let l_once = level(&once, NOW).unwrap().unwrap();
        let l_steps = level(&steps, NOW).unwrap().unwrap();
        assert_eq!(l_steps.last_day, l_once.last_day, "budget={budget}");
        assert_eq!(offsets(&steps), offsets(&once), "budget={budget}");
        let rec = |c: &Connection| {
            rows_text(
                c,
                "SELECT f.name, r.offset, r.line, r.rule FROM rule_line r
                 JOIN event_file f ON f.id = r.file ORDER BY r.seq",
            )
        };
        assert_eq!(rec(&steps), rec(&once), "budget={budget}");
        assert_eq!(l_steps.last_day.starts, 4);
        assert_eq!(l_steps.last_day.unreadable, 0);
    }

    // 3. Budget hit on a cut line when f1 holds ONLY the tail (no more bytes in f1): more == false,
    // and ended is false when f1 is last, true when f1 is over, and false when f1 is over with more.
    {
        let root = installed("join-only-tail");
        write_bytes_at(&root, &f0, head.as_bytes(), NOW - 300);
        write_bytes_at(&root, &f1, tail.as_bytes(), NOW - 200);
        let (_dir, mut conn) = store("join-only-tail-store");
        let mut r = Reader::load(&conn, &root).unwrap();
        r.relist(NOW, 1, |_, _| {});
        assert!(!r.more(), "f1 has no bytes left after the joined tail");
        assert_eq!(r.batch.tally.starts, 1);
        commit_reader(&mut conn, &mut r, NOW, true);
        assert_eq!(offsets(&conn)[&f1], (tail.len() as u64, false));
    }
    {
        let root = installed("join-only-tail-over");
        let f2 = run_file(0, 2);
        write_bytes_at(&root, &f0, head.as_bytes(), NOW - 300);
        write_bytes_at(&root, &f1, tail.as_bytes(), NOW - 200);
        write_bytes_at(&root, &f2, plain(3).as_bytes(), NOW - 100);
        let (_dir, mut conn) = store("join-only-tail-over-store");
        let mut r = Reader::load(&conn, &root).unwrap();
        r.relist(NOW, 1, |_, _| {});
        assert!(r.more());
        commit_reader(&mut conn, &mut r, NOW, false);
        assert_eq!(offsets(&conn)[&f1], (tail.len() as u64, true));
    }
    {
        let root = installed("join-over-more-in-f1");
        let f2 = run_file(0, 2);
        write_bytes_at(&root, &f0, head.as_bytes(), NOW - 300);
        write_bytes_at(
            &root,
            &f1,
            (tail.to_string() + &plain(3)).as_bytes(),
            NOW - 200,
        );
        write_bytes_at(&root, &f2, plain(4).as_bytes(), NOW - 100);
        let (_dir, mut conn) = store("join-over-more-in-f1-store");
        let mut r = Reader::load(&conn, &root).unwrap();
        r.relist(NOW, 1, |_, _| {});
        assert!(r.more());
        commit_reader(&mut conn, &mut r, NOW, false);
        assert_eq!(offsets(&conn)[&f1], (tail.len() as u64, false));
    }

    // 4. Full check and evaluator both reading over the cut.
    {
        let root = installed("join-race");
        write_bytes_at(&root, &f0, (plain(1) + head).as_bytes(), NOW - 300);
        write_bytes_at(
            &root,
            &f1,
            (tail.to_string() + &plain(3)).as_bytes(),
            NOW - 200,
        );
        let (_dir, mut conn) = store("join-race-store");
        let mut eval = Reader::load(&conn, &root).unwrap();
        // Evaluator reads piece 1 (stopping before the cut) and writes.
        eval.relist(NOW - 100, plain(1).len() as u64, |_, _| {});
        assert!(eval.more());
        commit_reader(&mut conn, &mut eval, NOW - 100, false);
        // Evaluator reads the cut line in memory, not yet written.
        eval.relist(NOW - 50, split.len() as u64, |_, _| {});
        // Full check runs over the whole log while evaluator holds its batch.
        reading(&mut conn, &root, NOW - 40);
        // Evaluator tries to write: frontier moved -> returns None, reloads and reads on.
        let tx = conn.transaction().unwrap();
        assert!(
            eval.write(&tx, "events-1", "machine:mac", NOW - 30, false)
                .unwrap()
                .is_none()
        );
        drop(tx);
        eval.reload(&conn).unwrap();
        write_bytes_at(&root, &f1, plain(4).as_bytes(), NOW - 20);
        eval.relist(NOW, u64::MAX, |_, _| {});
        commit_reader(&mut conn, &mut eval, NOW, true);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!(
            (l.last_day.starts, l.last_day.lost, l.last_day.unreadable),
            (4, 0, 0)
        );
        assert_eq!(l.matches_last_day[HIGH], 1);
    }
}

#[test]
fn a_parent_start_on_a_cut_line_is_remembered_and_its_arguments_read_back_whole() {
    // Parent start (pid 500, pidversion 10) is cut across f0 and f1. Child (pid 501) in f1 names
    // pid 500 / pidversion 10 as its parent. Both a single reading and a fresh reader rebuilding
    // the parents table via `events::scan` find `Found::OwnStart` and read back the parent's
    // arguments whole through `line_at`.
    let parent_line = r#"{"schema_version":1,"version":10,"seq_num":1,"global_seq_num":1,"time":"2026-10-04T00:00:01.000000Z","process":{"executable":{"path":"/sbin/launchd"},"audit_token":{"pid":500,"pidversion":9,"euid":501},"start_time":"2026-10-04T00:00:00.000000Z"},"event":{"exec":{"args":["/bin/sh","-c","echo parent-arg"],"cwd":{"path":"/Users/example"},"target":{"executable":{"path":"/bin/sh"},"audit_token":{"pid":500,"pidversion":10,"euid":501},"parent_audit_token":{"pid":1,"pidversion":1},"ppid":1,"start_time":"2026-10-04T00:00:00.000000Z","signing_id":"com.apple.sh","team_id":null,"is_platform_binary":true,"codesigning_flags":0}}}}"#
        .to_string()
        + "\n";
    let child_line = r#"{"schema_version":1,"version":10,"seq_num":2,"global_seq_num":2,"time":"2026-10-04T00:00:02.000000Z","process":{"executable":{"path":"/bin/sh"},"audit_token":{"pid":501,"pidversion":11,"euid":501},"start_time":"2026-10-04T00:00:02.000000Z"},"event":{"exec":{"args":["grep","-r","password","."],"cwd":{"path":"/Users/example"},"target":{"executable":{"path":"/usr/bin/grep"},"audit_token":{"pid":501,"pidversion":12,"euid":501},"parent_audit_token":{"pid":500,"pidversion":10},"ppid":500,"start_time":"2026-10-04T00:00:02.000000Z","signing_id":"com.apple.grep","team_id":null,"is_platform_binary":true,"codesigning_flags":0}}}}"#
        .to_string()
        + "\n";
    let (head, tail) = parent_line.split_at(140);
    let root = installed("join-parent");
    let (f0, f1) = (run_file(0, 0), run_file(0, 1));
    write_bytes_at(&root, &f0, head.as_bytes(), NOW - 200);
    write_bytes_at(&root, &f1, tail.as_bytes(), NOW - 150);
    let (_dir, mut conn) = store("join-parent-store");
    // Reading 1 reads the cut parent line.
    reading(&mut conn, &root, NOW - 100);
    // Now child arrives in f1; Reading 2 uses a fresh Reader so `events::scan` rebuilds the
    // memory of processes across the cut line in f0+f1!
    write_bytes_at(&root, &f1, child_line.as_bytes(), NOW - 50);
    reading(&mut conn, &root, NOW);
    let rows = recorded_after(&conn, 0, 10).unwrap();
    let row = rows
        .iter()
        .find(|r| r.rule.contains(HIGH))
        .expect("child matched");
    let mut parent = row.parent.clone().expect("parent recorded");
    assert_eq!(parent.found, crate::parents::Found::OwnStart);
    assert_eq!(parent.program.as_deref(), Some("/bin/sh"));
    let place = parent.at.as_ref().expect("parent place");
    assert_eq!((place.file.as_str(), place.offset), (f0.as_str(), 0));
    let token = Identity {
        pid: Some(500),
        pid_version: Some(10),
        ..Identity::default()
    };
    let len = crate::parents::read_args(&root, &mut parent, &token).unwrap();
    assert_eq!(len, parent_line.len());
    assert_eq!(
        parent.args.as_deref(),
        Some(&["/bin/sh".into(), "-c".into(), "echo parent-arg".into()][..])
    );

    // A kept Reader whose f0 is longer than f1's joined tail keeps its parents table across
    // front-file expiry (f0 deleted, f1 stays) without corrupting f1's consumed offset.
    {
        let root = installed("join-parent-expire");
        let (f0, f1) = (run_file(0, 0), run_file(0, 1));
        let prefix = plain(1) + &plain(2);
        let p_cut = parent_line
            .replace("\"seq_num\":1", "\"seq_num\":3")
            .replace("\"global_seq_num\":1", "\"global_seq_num\":3");
        let c_line = child_line
            .replace("\"seq_num\":2", "\"seq_num\":4")
            .replace("\"global_seq_num\":2", "\"global_seq_num\":4");
        let (h, t) = p_cut.split_at(p_cut.len() - 40);
        write_bytes_at(&root, &f0, (prefix + h).as_bytes(), NOW - 200);
        write_bytes_at(&root, &f1, t.as_bytes(), NOW - 150);
        let (_dir, mut conn) = store("join-parent-expire-store");
        let mut r = Reader::load(&conn, &root)
            .unwrap()
            .with_rules(invented(&[]));
        r.relist(NOW - 100, u64::MAX, |_, _| {});
        commit_reader(&mut conn, &mut r, NOW - 100, true);
        // Delete f0 from the front and append child to f1: kept table expires f0 and still knows
        // parent's program (/bin/sh) with Found::OwnStart (counted in parents_own_start).
        std::fs::remove_file(root.join(LOG).join(&f0)).unwrap();
        write_bytes_at(&root, &f1, c_line.as_bytes(), NOW - 50);
        r.relist(NOW, u64::MAX, |_, _| {});
        commit_reader(&mut conn, &mut r, NOW, true);
        let own_start = totals(&conn).unwrap()[COUNTS + MARKS.len()];
        assert_eq!(own_start, 1);
    }

    // scan across an over non-newline f1 (same run as f0 and f2) ends f1 instead of joining f1
    // with f2's parent line; and scan across a non-over non-newline f1 does not advance f1.
    {
        let root = installed("join-scan-waiting-over");
        let (f0, f1, f2) = (run_file(0, 0), run_file(0, 1), run_file(0, 2));
        write_bytes_at(&root, &f0, "{\"schema_version\":1,".as_bytes(), NOW - 300);
        write_bytes_at(&root, &f1, "\"seq_num\":99".as_bytes(), NOW - 200);
        write_bytes_at(
            &root,
            &f2,
            (parent_line.clone() + &child_line).as_bytes(),
            NOW - 100,
        );
        let (files, _) = list(&root.join(LOG)).unwrap();
        let mut table = crate::parents::Table::default();
        let mut seq_state = crate::sequences::State::default();
        let mut walk = Walk::idle(&mut seq_state);
        table
            .place(&files, 2, parent_line.len() as u64, &mut walk)
            .unwrap();
        let Line::Exec { seq, start, .. } =
            line(&child_line.as_bytes()[..child_line.len() - 1]).unwrap()
        else {
            panic!("exec");
        };
        let resolved = table.start(
            parent_line.len() as u64,
            &child_line.as_bytes()[..child_line.len() - 1],
            seq,
            &start,
        );
        assert_eq!(resolved.parent.found, crate::parents::Found::OwnStart);
    }
    {
        let root = installed("join-scan-waiting-not-over");
        let (f0, f1, f2) = (run_file(0, 0), run_file(0, 1), run_file(0, 2));
        let s_before = seq_start(1, 10_000, &[], "/Users/example/w").line() + "\n";
        let s_after = seq_start(2, 20_000, &[], "/Users/example/w").line() + "\n";
        let rules = invented(&[rule_file(
            "wait-seq",
            &["a", "b"],
            &["process.working_directory"],
            "5s",
        )]);
        // f0 has s_before + partial (t=100), f1 has partial without '\n' (t=300, NOT over!),
        // f2 has s_after (t=200, clock setback). scan must NOT treat f1 as over/lost.
        write_bytes_at(&root, &f0, (s_before + "{\"partial").as_bytes(), NOW - 300);
        write_bytes_at(&root, &f1, "still-writing".as_bytes(), NOW - 100);
        write_bytes_at(&root, &f2, s_after.as_bytes(), NOW - 200);
        let (files, _) = list(&root.join(LOG)).unwrap();
        assert!(files[0].over && !files[1].over);
        let mut table = crate::parents::Table::default();
        let mut seq_state = crate::sequences::State::default();
        let mut walk = Walk::for_test(&mut seq_state, rules, &root);
        table.place(&files, 2, 0, &mut walk).unwrap();
        // s_before opened the initial shadow at 10_000 + 6_000 = 16_000; if scan had wrongly
        // called walk.lost_line() on non-over f1, shadow would be None (still shadowed at 20_000).
        seq_state.begin(
            rules.window().unwrap(),
            files[2].key.run,
            &crate::sequences::facts(&s_after.as_bytes()[..s_after.len() - 1]),
        );
        assert!(!seq_state.shadowed());
    }
}

#[test]
fn a_sequence_with_either_step_on_a_cut_line_completes_and_reads_back_whole() {
    let rules = invented(&[rule_file(
        "cut-seq",
        &["a", "b"],
        &["process.working_directory"],
        "60s",
    )]);
    let s0 = seq_start(1, 10_000, &["a"], "/Users/example/work").line() + "\n";
    let s1 = seq_start(2, 20_000, &["b"], "/Users/example/work").line() + "\n";
    let s2 = seq_start(3, 30_000, &[], "/Users/example/work").line() + "\n";

    // Case 1: Step 0 is on the cut line; step 1 is in f1. Also test fresh reader scanning step 0
    // from f0+f1 before evaluating step 1!
    for split_read in [false, true] {
        let root = installed(&format!("join-seq-step0-{split_read}"));
        let (f0, f1) = (run_file(0, 0), run_file(0, 1));
        let (head, tail) = s0.split_at(90);
        write_bytes_at(&root, &f0, head.as_bytes(), NOW - 300);
        let (_dir, mut conn) = store(&format!("join-seq-step0-store-{split_read}"));
        if split_read {
            write_bytes_at(&root, &f1, tail.as_bytes(), NOW - 200);
            let mut r = Reader::load(&conn, &root).unwrap().with_rules(rules);
            r.relist(NOW - 150, u64::MAX, |_, _| {});
            commit_reader(&mut conn, &mut r, NOW - 150, true);
            write_bytes_at(&root, &f1, (s1.clone() + &s2).as_bytes(), NOW - 100);
            // Fresh reader rebuilds sequences::State via `events::scan` across the cut step 0.
            let mut r2 = Reader::load(&conn, &root).unwrap().with_rules(rules);
            r2.relist(NOW, u64::MAX, |_, _| {});
            commit_reader(&mut conn, &mut r2, NOW, true);
        } else {
            write_bytes_at(
                &root,
                &f1,
                (tail.to_string() + &s1 + &s2).as_bytes(),
                NOW - 200,
            );
            let mut r = Reader::load(&conn, &root).unwrap().with_rules(rules);
            loop {
                r.relist(NOW, u64::MAX, |_, _| {});
                let more = r.more();
                commit_reader(&mut conn, &mut r, NOW, !more);
                if !more {
                    break;
                }
            }
        }
        let rows = recorded_after(&conn, 0, 10).unwrap();
        assert_eq!(rows.len(), 1, "split_read={split_read}");
        let steps = steps_of(&conn, rows[0].seq).unwrap();
        assert_eq!(steps.len(), 1, "split_read={split_read}");
        assert_eq!(
            (steps[0].0.file.as_str(), steps[0].0.offset),
            (f0.as_str(), 0)
        );
        let Ok(AtLine::Event(_, len)) = at_line(&root, &steps[0].0, steps[0].1, &steps[0].2) else {
            panic!("step 0 on cut line did not read back");
        };
        assert_eq!(len, s0.len());
        // Finding evidence stored both steps whole.
        let ev_steps = rows_text(&conn, "SELECT step FROM rule_evidence ORDER BY step");
        assert_eq!(ev_steps, ["0", "1"], "split_read={split_read}");
    }

    // Case 2: Step 1 (completing step) is on the cut line; step 0 is earlier in f0.
    {
        let root = installed("join-seq-step1");
        let (f0, f1) = (run_file(0, 0), run_file(0, 1));
        let (head, tail) = s1.split_at(85);
        write_bytes_at(&root, &f0, (s0.clone() + head).as_bytes(), NOW - 300);
        write_bytes_at(&root, &f1, (tail.to_string() + &s2).as_bytes(), NOW - 200);
        let (_dir, mut conn) = store("join-seq-step1-store");
        let mut r = Reader::load(&conn, &root).unwrap().with_rules(rules);
        r.relist(NOW, u64::MAX, |_, _| {});
        commit_reader(&mut conn, &mut r, NOW, true);
        let rows = recorded_after(&conn, 0, 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].at.file.as_str(), rows[0].at.offset),
            (f0.as_str(), s0.len() as u64)
        );
        let Ok(AtLine::Event(_, len)) = at_line(&root, &rows[0].at, rows[0].inode, &rows[0].line)
        else {
            panic!("completing step on cut line did not read back");
        };
        assert_eq!(len, s1.len());
    }
}

#[test]
fn line_at_finds_the_immediate_next_file_of_the_same_run_and_reports_errors() {
    // Four files [f0, f1, f2, f3] of the same run: line_at on f1 joins with f2 (ignoring f0
    // before it and f3 after f2). When f2 is unreadable, line_at fails with f2's name; when f2
    // has no newline yet, NoLine; when f2's first line changes, at_line returns Gone; when f1 is
    // gone, Gone.
    let root = installed("join-line-at");
    let (f0, f1, f2, f3) = (
        run_file(0, 0),
        run_file(0, 1),
        run_file(0, 2),
        run_file(0, 3),
    );
    let cut = high(2);
    let (head, tail) = cut.split_at(55);
    write_bytes_at(&root, &f0, plain(1).as_bytes(), NOW - 400);
    write_bytes_at(&root, &f1, head.as_bytes(), NOW - 300);
    write_bytes_at(&root, &f2, tail.as_bytes(), NOW - 200);
    write_bytes_at(&root, &f3, plain(3).as_bytes(), NOW - 100);
    // Also place a non-log side file in the directory to ensure next_file_in skips it.
    std::fs::write(root.join(LOG).join("notes.txt"), "x").unwrap();
    let ino1 = std::fs::metadata(root.join(LOG).join(&f1)).unwrap().ino();
    let Ok(Held::Line(bytes)) = line_at(&root, &f1, ino1, 0) else {
        panic!("joined line should read back");
    };
    assert_eq!(bytes, &cut.as_bytes()[..cut.len() - 1]);

    // If f2 is unreadable (chmod 000), line_at returns Err naming f2.
    let p2 = root.join(LOG).join(&f2);
    std::fs::set_permissions(&p2, std::fs::Permissions::from_mode(0o000)).unwrap();
    let err = line_at(&root, &f1, ino1, 0)
        .err()
        .expect("unreadable f2 fails");
    std::fs::set_permissions(&p2, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(err.contains(&f2), "{err}");

    // If f2's first line is modified, at_line rejects it by hash (AtLine::Gone).
    let at = LineAt {
        file: f1.clone(),
        row: 1,
        offset: 0,
    };
    let expected_hash = line_hash(&bytes);
    std::fs::write(&p2, tail.replace("password", "passw0rd")).unwrap();
    assert!(matches!(
        at_line(&root, &at, ino1, &expected_hash),
        Ok(AtLine::Gone)
    ));

    // If f2 has no newline yet, line_at returns NoLine.
    std::fs::write(&p2, tail.trim_end_matches('\n')).unwrap();
    assert!(matches!(line_at(&root, &f1, ino1, 0), Ok(Held::NoLine)));

    // If f2 is a dangling symlink (NotFound on open after read_dir), line_at returns NoLine.
    std::fs::remove_file(&p2).unwrap();
    std::os::unix::fs::symlink(root.join("missing-target"), &p2).unwrap();
    assert!(matches!(line_at(&root, &f1, ino1, 0), Ok(Held::NoLine)));

    // If f1 is deleted, line_at returns Gone.
    std::fs::remove_file(root.join(LOG).join(&f1)).unwrap();
    assert!(matches!(line_at(&root, &f1, ino1, 0), Ok(Held::Gone)));
}

#[test]
fn a_pass_that_joins_reads_on_in_the_next_file_when_it_grew_after_the_listing() {
    // When the look lists B before B finishes receiving the cut line and a following whole event,
    // what is left of B after the join is judged from B's handle as the join saw it, never from
    // the stale length in the listing. Covers B initially empty, holding part of the cut line,
    // and holding only the cut line with its newline, with both unbounded and bounded budgets.
    let split = high(2);
    let (head, tail) = split.split_at(60);
    let (mid, end) = tail.split_at(25);
    let (f0, f1) = (run_file(0, 0), run_file(0, 1));

    for (tag, initial, added) in [
        ("empty", "", format!("{tail}{}", plain(3))),
        ("mid-no-nl", mid, format!("{end}{}", plain(3))),
        ("only-tail", tail, plain(3)),
    ] {
        let root = installed(&format!("join-grew-{tag}"));
        write_bytes_at(&root, &f0, (plain(1) + head).as_bytes(), NOW - 300);
        write_bytes_at(&root, &f1, initial.as_bytes(), NOW - 200);
        let (_dir, mut conn) = store(&format!("join-grew-store-{tag}"));
        let mut r = Reader::load(&conn, &root).unwrap();
        r.by_evaluator(1);
        r.relist(NOW, u64::MAX, |_, _| {
            write_bytes_at(&root, &f1, added.as_bytes(), NOW - 100);
        });
        assert!(r.more(), "{tag}");
        let out = commit_reader(&mut conn, &mut r, NOW, false);
        assert!(!out.caught_up, "{tag}");
        r.relist(NOW, u64::MAX, |_, _| {});
        assert!(!r.more(), "{tag}");
        let out = commit_reader(&mut conn, &mut r, NOW, true);
        assert!(out.caught_up, "{tag}");
        assert_eq!(evaluator(&conn).unwrap(), Some((1, true, NOW)), "{tag}");
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!(
            (l.last_day.starts, l.last_day.lost, l.last_day.unreadable),
            (3, 0, 0),
            "{tag}"
        );
        assert_eq!(
            offsets(&conn),
            BTreeMap::from([
                (f0.clone(), ((plain(1).len() + head.len()) as u64, true)),
                (f1.clone(), ((tail.len() + plain(3).len()) as u64, false)),
            ]),
            "{tag}"
        );
    }

    // With a small budget hit on the joined line: when B grew past the cut line after the look,
    // more is true and caught_up is false until the next pass reads the following event.
    {
        let root = installed("join-grew-budget-more");
        write_bytes_at(&root, &f0, head.as_bytes(), NOW - 300);
        write_bytes_at(&root, &f1, tail.as_bytes(), NOW - 200);
        let (_dir, mut conn) = store("join-grew-budget-more-store");
        let mut r = Reader::load(&conn, &root).unwrap();
        r.by_evaluator(1);
        r.relist(NOW - 50, 1, |_, _| {
            write_bytes_at(&root, &f1, plain(3).as_bytes(), NOW - 100);
        });
        assert!(r.more());
        let out = commit_reader(&mut conn, &mut r, NOW - 50, false);
        assert!(!out.caught_up);
        assert_eq!(evaluator(&conn).unwrap(), Some((1, false, NOW - 50)));
        r.relist(NOW, u64::MAX, |_, _| {});
        assert!(!r.more());
        let out = commit_reader(&mut conn, &mut r, NOW, true);
        assert!(out.caught_up);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!(
            (l.last_day.starts, l.last_day.lost, l.last_day.unreadable),
            (2, 0, 0)
        );
    }

    // With a small budget hit on the joined line: when B grew only to finish the cut line's
    // newline with no bytes after it, more stays false and caught_up is true.
    {
        let root = installed("join-grew-budget-end");
        write_bytes_at(&root, &f0, head.as_bytes(), NOW - 300);
        write_bytes_at(&root, &f1, mid.as_bytes(), NOW - 200);
        let (_dir, mut conn) = store("join-grew-budget-end-store");
        let mut r = Reader::load(&conn, &root).unwrap();
        r.by_evaluator(1);
        r.relist(NOW, 1, |_, _| {
            write_bytes_at(&root, &f1, end.as_bytes(), NOW - 100);
        });
        assert!(!r.more());
        let out = commit_reader(&mut conn, &mut r, NOW, true);
        assert!(out.caught_up);
        assert_eq!(evaluator(&conn).unwrap(), Some((1, true, NOW)));
        assert_eq!(offsets(&conn)[&f1], (tail.len() as u64, false));
    }
}

#[test]
fn an_unreadable_file_end_tells_the_state_of_sequences_even_when_the_reader_stands_past_it() {
    // When a kept reader already stands in a later file, counting an earlier file's trailing
    // bytes as unreadable (without reading any whole line in that file) still opens a shadow in
    // the state of sequences, even though the next placement reuses the later file without
    // walking the earlier file again.
    let rules = invented(&[rule_file(
        "lost-seq",
        &["a", "b"],
        &["process.working_directory"],
        "5s",
    )]);
    let s0 = seq_start(1, 10_000, &[], "/Users/example/w").line() + "\n";
    let s1 = seq_start(2, 20_000, &[], "/Users/example/w").line() + "\n";
    let s2 = seq_start(3, 30_000, &[], "/Users/example/w").line() + "\n";
    let s3 = seq_start(4, 40_000, &[], "/Users/example/w").line() + "\n";

    // 1. The !joined arm: A becomes over after B was already read past offset 0.
    {
        let root = installed("join-lost-past-unjoined");
        let (f0, f1) = (run_file(0, 0), run_file(0, 1));
        write_bytes_at(
            &root,
            &f0,
            (s0.clone() + "{\"partial").as_bytes(),
            NOW - 100,
        );
        write_bytes_at(&root, &f1, s1.as_bytes(), NOW - 200);
        let (_dir, mut conn) = store("join-lost-past-unjoined-store");
        let mut r = Reader::load(&conn, &root).unwrap().with_rules(rules);
        loop {
            r.relist(NOW - 80, u64::MAX, |_, _| {});
            let more = r.more();
            commit_reader(&mut conn, &mut r, NOW - 80, !more);
            if !more {
                break;
            }
        }
        // s0 is in the initial shadow; s1 (20_000 > 16_000) is clear. r now stands in f1.
        assert_eq!(totals(&conn).unwrap()[COUNTS - 1], 1);
        // f1 receives s2 and s3 at a newer mtime, making f0 over while f1 is already started.
        write_bytes_at(&root, &f1, (s2.clone() + &s3).as_bytes(), NOW - 50);
        loop {
            r.relist(NOW, u64::MAX, |_, _| {});
            let more = r.more();
            commit_reader(&mut conn, &mut r, NOW, !more);
            if !more {
                break;
            }
        }
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!(
            (l.last_day.starts, l.last_day.lost, l.last_day.unreadable),
            (4, 0, 1)
        );
        // s2 (at 30_000, consecutive seq 3) is shadowed by f0's unreadable end; s3 (40_000) is not.
        assert_eq!(totals(&conn).unwrap()[COUNTS - 1], 2);
    }

    // 2. The Joined::Waiting if g.over arm: A waited on B while the reader moved on to C, then C
    // makes B over and A+B are counted as one unreadable line while the reader already stands in C.
    {
        let root = installed("join-lost-past-over-waiting");
        let (f0, f1, f2) = (run_file(0, 0), run_file(0, 1), run_file(0, 2));
        write_bytes_at(&root, &f0, (s0 + "{\"partial").as_bytes(), NOW - 150);
        write_bytes_at(&root, &f1, "still-writing".as_bytes(), NOW - 100);
        write_bytes_at(&root, &f2, s1.as_bytes(), NOW - 200);
        let (_dir, mut conn) = store("join-lost-past-over-waiting-store");
        let mut r = Reader::load(&conn, &root).unwrap().with_rules(rules);
        let mut out;
        loop {
            r.relist(NOW - 80, u64::MAX, |_, _| {});
            let more = r.more();
            out = commit_reader(&mut conn, &mut r, NOW - 80, !more);
            if !more {
                break;
            }
        }
        // f0 still waits on f1 even after f2 was read.
        assert!(!out.caught_up);
        assert_eq!(totals(&conn).unwrap()[COUNTS - 1], 1);
        // f2 receives s2 and s3 at a newer mtime, making f1 over.
        write_bytes_at(&root, &f2, (s2 + &s3).as_bytes(), NOW - 50);
        loop {
            r.relist(NOW, u64::MAX, |_, _| {});
            let more = r.more();
            out = commit_reader(&mut conn, &mut r, NOW, !more);
            if !more {
                break;
            }
        }
        assert!(out.caught_up);
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!(
            (l.last_day.starts, l.last_day.lost, l.last_day.unreadable),
            (4, 0, 1)
        );
        assert_eq!(totals(&conn).unwrap()[COUNTS - 1], 2);
    }
}
