//! Promises of treating a new run of the collector's filter as a restart for every held sequence
//! kind, deriving the frontier's run from the log files in the store without a schema change.

use super::*;
use crate::evaluator::{Evaluator, Said};
use crate::sequences::tests::{invented, rule_file, start as seq_start};
use std::sync::mpsc;
use std::time::Duration;

const NOW: i64 = 1_791_090_000;
const MARKER: &str = "{\"unreadable\":true}\n";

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

fn create_line(seq: u64) -> String {
    created(seq, "/Users/example/doc.txt") + "\n"
}

fn rename_line(seq: u64) -> String {
    format!(
        r#"{{"schema_version":1,"seq_num":{seq},"time":"2026-10-04T00:00:04.000004Z","process":{{"executable":{{"path":"/bin/mv"}}}},"event":{{"rename":{{"source":"/Users/example/a.txt","destination":"/Users/example/b.txt"}}}}}}"#
    ) + "\n"
}

fn fresh(tag: &str) -> (crate::common::Scratch, std::path::PathBuf, Connection) {
    let dir = crate::common::Scratch::new(tag);
    let path = dir.join("store.db");
    let conn = crate::store::open_or_make(&path).unwrap();
    let mac =
        "INSERT INTO meta (key, value) VALUES ('machine', 'machine:mac'), ('machine_name', 'mac')";
    conn.execute_batch(mac).unwrap();
    (dir, path, conn)
}

fn tallies(conn: &Connection, now: i64) -> (Tally, FileTally) {
    let l = level(conn, now).unwrap().unwrap();
    (l.last_day, l.files.last_day)
}

fn note_removed(root: &Path, name: &str, bytes: u64, at: i64) {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(root.join(LOG).join(REMOVED))
        .unwrap();
    writeln!(f, "{at} {name} {bytes} age").unwrap();
}

#[test]
fn a_new_run_is_a_restart_for_each_held_kind_even_when_numbers_rise_and_drops_pending_markers() {
    // Crossing from one filter run to another inside one reading counts one unknown gap for
    // program starts and one for file events (even when several file kinds held numbers), drops
    // pending markers from the old run, and counts a falling number across the boundary only once.
    {
        let root = installed("run-gap-one-read");
        let (f0, f1) = (run_file(0, 0), run_file(1, 1));
        let first = plain(5) + &create_line(10) + &rename_line(1) + MARKER;
        // Rising exec (5 -> 6), rising rename (1 -> 2), falling create (10 -> 1), then a real
        // exec drop (6 -> 8) that must not absorb the old run's pending marker.
        let second = plain(6) + &rename_line(2) + &create_line(1) + &plain(8);
        write_at(&root, &f0, &first, NOW - 200);
        write_at(&root, &f1, &second, NOW - 100);
        let (_dir, _, mut conn) = fresh("run-gap-one-read-store");
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!(
            (t.starts, t.lost, t.unknown_gaps, t.unreadable),
            (3, 1, 1, 1)
        );
        assert_eq!((f.files, f.lost, f.unknown_gaps), (4, 0, 1));
    }

    // Only program starts held before the boundary: file events get no unknown gap.
    {
        let root = installed("run-gap-starts-only");
        write_at(&root, &run_file(0, 0), &plain(5), NOW - 200);
        write_at(
            &root,
            &run_file(1, 1),
            &(plain(6) + &rename_line(2)),
            NOW - 100,
        );
        let (_dir, _, mut conn) = fresh("run-gap-starts-only-store");
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (2, 0, 1));
        assert_eq!((f.files, f.lost, f.unknown_gaps), (1, 0, 0));
    }

    // Only file events held before the boundary: program starts get no unknown gap.
    {
        let root = installed("run-gap-files-only");
        write_at(&root, &run_file(0, 0), &rename_line(1), NOW - 200);
        write_at(
            &root,
            &run_file(1, 1),
            &(rename_line(2) + &plain(6)),
            NOW - 100,
        );
        let (_dir, _, mut conn) = fresh("run-gap-files-only-store");
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (1, 0, 0));
        assert_eq!((f.files, f.lost, f.unknown_gaps), (2, 0, 1));
    }

    // First line of the new run is a marker: the old run's pending marker is dropped before the
    // new run's marker is recorded, so the new run's marker still absorbs a gap of one inside the
    // new run while a second missing start is counted as lost.
    {
        let root = installed("run-gap-first-marker");
        write_at(&root, &run_file(0, 0), &(plain(5) + MARKER), NOW - 200);
        write_at(
            &root,
            &run_file(1, 1),
            &(MARKER.to_string() + &plain(1) + &plain(4)),
            NOW - 100,
        );
        let (_dir, _, mut conn) = fresh("run-gap-first-marker-store");
        reading(&mut conn, &root, NOW);
        let (t, _) = tallies(&conn, NOW);
        assert_eq!(
            (t.starts, t.lost, t.unknown_gaps, t.unreadable),
            (3, 1, 1, 2)
        );
    }

    // First file of the new run holds only an unfinished fragment (lost_line) and is over before a
    // second file of the same new run: the boundary still fires on the fragment so the held
    // numbers from the old run do not leak into the second file.
    {
        let root = installed("run-gap-lost-line");
        let (f0, f1, f2) = (run_file(0, 0), run_file(1, 1), run_file(1, 2));
        write_at(&root, &f0, &(plain(5) + &rename_line(1)), NOW - 300);
        // Give f2 an earlier mtime than f1 so next_of does not join f1 with f2, while f3 makes f1
        // over. f1's trailing fragment then goes through Into::lost_line.
        let f3 = run_file(1, 3);
        write_at(&root, &f1, "{\"schema_version\":1,", NOW - 200);
        write_at(&root, &f2, &(plain(6) + &rename_line(2)), NOW - 250);
        write_at(&root, &f3, &plain(7), NOW - 100);
        let (_dir, _, mut conn) = fresh("run-gap-lost-line-store");
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!(
            (t.starts, t.lost, t.unknown_gaps, t.unreadable),
            (3, 0, 1, 1)
        );
        assert_eq!((f.files, f.lost, f.unknown_gaps), (2, 0, 1));
    }
}

#[test]
fn a_run_boundary_between_two_readings_counts_once_whether_the_old_file_stays_or_leaves() {
    // Case 1: old run's file is read to its end and concluded, then removed; a later check finds
    // only the new run's file.
    {
        let root = installed("run-gap-between-gone");
        let (f0, f1) = (run_file(0, 0), run_file(1, 1));
        let first = plain(5) + &rename_line(1);
        write_at(&root, &f0, &first, NOW - 300);
        let (_dir, _, mut conn) = fresh("run-gap-between-gone-store");
        reading(&mut conn, &root, NOW - 200);
        std::fs::remove_file(root.join(LOG).join(&f0)).unwrap();
        note_removed(&root, &f0, first.len() as u64, NOW - 150);
        write_at(&root, &f1, &(plain(6) + &rename_line(2)), NOW - 100);
        reading(&mut conn, &root, NOW - 50);
        write_at(&root, &f1, &(plain(7) + &rename_line(3)), NOW - 20);
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (3, 0, 1));
        assert_eq!((f.files, f.lost, f.unknown_gaps), (3, 0, 1));
    }

    // Case 2: old run's file stays on disk and an empty new-run file (offset 0) appears during
    // Reading 1. Reading 1 counts no restart; Reading 2 counts one when the first line arrives.
    {
        let root = installed("run-gap-empty-first");
        let (f0, f1) = (run_file(0, 0), run_file(1, 1));
        write_at(&root, &f0, &(plain(5) + &rename_line(1)), NOW - 300);
        write_at(&root, &f1, "{\"schema_version\":1,", NOW - 250);
        let (_dir, _, mut conn) = fresh("run-gap-empty-first-store");
        reading(&mut conn, &root, NOW - 200);
        let (t, f) = tallies(&conn, NOW - 200);
        assert_eq!(
            (t.starts, t.unknown_gaps, f.files, f.unknown_gaps),
            (1, 0, 1, 0)
        );
        // Overwrite with a new inode is not needed: finish the partial line as a whole line and add
        // rising start and rename lines.
        write_at(
            &root,
            &f1,
            &format!("}}\n{}{}", plain(6), rename_line(2)),
            NOW - 100,
        );
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!(
            (t.starts, t.lost, t.unknown_gaps, t.unreadable),
            (2, 0, 1, 1)
        );
        assert_eq!((f.files, f.lost, f.unknown_gaps), (2, 0, 1));
    }
}

#[test]
fn a_drained_check_and_a_replay_count_the_same_at_a_run_boundary_as_one_piece() {
    let root = installed("run-gap-drained");
    let (f0, f1, f2, f3) = (
        run_file(0, 0),
        run_file(0, 1),
        run_file(1, 2),
        run_file(1, 3),
    );
    write_at(&root, &f0, &(plain(1) + &create_line(1)), NOW - 400);
    write_at(
        &root,
        &f1,
        &(plain(2) + &rename_line(1) + MARKER),
        NOW - 300,
    );
    write_at(
        &root,
        &f2,
        &(plain(3) + &rename_line(2) + &create_line(1) + &plain(5)),
        NOW - 200,
    );
    write_at(&root, &f3, &(plain(6) + &rename_line(3)), NOW - 100);

    // Full check on a fresh store: one piece vs tiny allowance that drains many pieces.
    let (_d1, _, mut one) = fresh("run-gap-drained-one");
    let tx = one.transaction().unwrap();
    crate::store::put_entity(&tx, "machine:mac").unwrap();
    read_with_budget(
        &tx,
        "run-1",
        "machine:mac",
        &root,
        NOW,
        Rules::shipped(),
        u64::MAX,
        |_| {},
    )
    .unwrap();
    tx.commit().unwrap();

    let (_d2, _, mut many) = fresh("run-gap-drained-many");
    let mut pieces = 0usize;
    let tx = many.transaction().unwrap();
    crate::store::put_entity(&tx, "machine:mac").unwrap();
    read_with_budget(
        &tx,
        "run-1",
        "machine:mac",
        &root,
        NOW,
        Rules::shipped(),
        1,
        |_| pieces += 1,
    )
    .unwrap();
    tx.commit().unwrap();
    assert!(pieces > 4, "expected many pieces, got {pieces}");

    let (t_one, f_one) = tallies(&one, NOW);
    let (t_many, f_many) = tallies(&many, NOW);
    assert_eq!(t_many, t_one);
    assert_eq!(f_many, f_one);
    assert_eq!(
        (
            t_one.starts,
            t_one.lost,
            t_one.unknown_gaps,
            t_one.unreadable
        ),
        (5, 1, 1, 1)
    );
    assert_eq!((f_one.files, f_one.lost, f_one.unknown_gaps), (5, 0, 1));

    // Replay: one piece vs tiny allowance.
    let Replay::Read {
        tally: rt_one,
        file_tally: rf_one,
        ..
    } = replay_with_budget(&root, NOW, Rules::shipped(), u64::MAX, |_| {})
    else {
        panic!("replay one");
    };
    let mut replay_pieces = 0usize;
    let Replay::Read {
        tally: rt_many,
        file_tally: rf_many,
        ..
    } = replay_with_budget(&root, NOW, Rules::shipped(), 1, |_| replay_pieces += 1)
    else {
        panic!("replay many");
    };
    assert!(replay_pieces > 4, "expected many replay pieces");
    assert_eq!(rt_many, t_one);
    assert_eq!(rf_many, f_one);
    assert_eq!(rt_one, t_one);
    assert_eq!(rf_one, f_one);
}

#[test]
fn rotation_within_one_run_counts_no_restart_and_joins_a_cut_line() {
    let root = installed("run-gap-same-run");
    let (f0, f1) = (run_file(0, 0), run_file(0, 1));
    let cut = plain(2);
    let (head, tail) = cut.split_at(40);
    write_at(&root, &f0, &(plain(1) + &rename_line(1) + head), NOW - 200);
    let (_dir, _, mut conn) = fresh("run-gap-same-run-store");
    reading(&mut conn, &root, NOW - 150);
    write_at(
        &root,
        &f1,
        &(tail.to_string() + &plain(3) + &rename_line(2)),
        NOW - 100,
    );
    reading(&mut conn, &root, NOW);
    let (t, f) = tallies(&conn, NOW);
    assert_eq!(
        (t.starts, t.lost, t.unknown_gaps, t.unreadable),
        (3, 0, 0, 0)
    );
    assert_eq!((f.files, f.lost, f.unknown_gaps), (2, 0, 0));
}

#[test]
fn a_first_reading_of_an_empty_store_counts_no_restart() {
    let root = installed("run-gap-first-ever");
    let f0 = run_file(0, 0);
    write_at(&root, &f0, "", NOW - 200);
    let (_dir, _, mut conn) = fresh("run-gap-first-ever-store");
    reading(&mut conn, &root, NOW - 150);
    write_at(&root, &f0, &(plain(5) + &rename_line(3)), NOW - 100);
    reading(&mut conn, &root, NOW);
    let (t, f) = tallies(&conn, NOW);
    assert_eq!((t.starts, t.lost, t.unknown_gaps), (1, 0, 0));
    assert_eq!((f.files, f.lost, f.unknown_gaps), (1, 0, 0));
}

#[test]
fn earlier_collector_files_decide_by_numbers_alone_and_crossing_to_or_from_a_run_is_a_restart() {
    // Two run == 0 files: continuous numbers count nothing, a gap counts lost, a fallback counts
    // unknown_gaps.
    {
        let root = installed("run-gap-legacy-same");
        let (f0, f1) = ("exec-20261004T00.jsonl", "exec-20261004T01.jsonl");
        write_at(&root, f0, &(plain(1) + &rename_line(5)), NOW - 200);
        let (_dir, _, mut conn) = fresh("run-gap-legacy-same-store");
        reading(&mut conn, &root, NOW - 150);
        write_at(&root, f1, &(plain(4) + &rename_line(1)), NOW - 100);
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (2, 2, 0));
        assert_eq!((f.files, f.lost, f.unknown_gaps), (2, 0, 1));
    }

    // Crossing from run == 0 to a file with a run is a boundary even with rising numbers.
    {
        let root = installed("run-gap-legacy-to-run");
        write_at(
            &root,
            "exec-20261004T00.jsonl",
            &(plain(1) + &rename_line(1)),
            NOW - 200,
        );
        write_at(
            &root,
            &run_file(1, 1),
            &(plain(2) + &rename_line(2)),
            NOW - 100,
        );
        let (_dir, _, mut conn) = fresh("run-gap-legacy-to-run-store");
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (2, 0, 1));
        assert_eq!((f.files, f.lost, f.unknown_gaps), (2, 0, 1));
    }

    // Crossing from a file with a run back to run == 0 (downgrade) is a boundary too.
    {
        let root = installed("run-gap-run-to-legacy");
        write_at(
            &root,
            &run_file(1, 1),
            &(plain(1) + &rename_line(1)),
            NOW - 200,
        );
        let (_dir, _, mut conn) = fresh("run-gap-run-to-legacy-store");
        reading(&mut conn, &root, NOW - 150);
        write_at(
            &root,
            "exec-20261004T02.jsonl",
            &(plain(2) + &rename_line(2)),
            NOW - 100,
        );
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (2, 0, 1));
        assert_eq!((f.files, f.lost, f.unknown_gaps), (2, 0, 1));
    }
}

#[test]
fn when_the_tidy_job_removes_the_newest_read_file_before_a_same_run_file_the_derivation_stays_honest()
 {
    // 1. Tidy removes the newest read file f0 right before the next reading while the same-run
    // next file f1 is already there: base.files still carries f0's run, so f1 continues that run
    // with no spurious restart.
    {
        let root = installed("run-gap-tidy-same-pass");
        let (f0, f1) = (run_file(0, 0), run_file(0, 1));
        let first = plain(1) + &rename_line(1);
        write_at(&root, &f0, &first, NOW - 300);
        let (_dir, _, mut conn) = fresh("run-gap-tidy-same-pass-store");
        reading(&mut conn, &root, NOW - 200);
        std::fs::remove_file(root.join(LOG).join(&f0)).unwrap();
        note_removed(&root, &f0, first.len() as u64, NOW - 150);
        write_at(&root, &f1, &(plain(2) + &rename_line(2)), NOW - 100);
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (2, 0, 0));
        assert_eq!((f.files, f.lost, f.unknown_gaps), (2, 0, 0));
    }

    // 2. Tidy removes f0 in Reading 2 before f1 arrives, leaving event_file empty while last_seq
    // and file_seq remain in the store. Reading 3 cannot prove which run the held numbers came
    // from, so reading same-run f1 counts one honest unknown gap for each held kind.
    {
        let root = installed("run-gap-tidy-earlier-pass");
        let (f0, f1) = (run_file(0, 0), run_file(0, 1));
        let first = plain(1) + &rename_line(1);
        write_at(&root, &f0, &first, NOW - 300);
        let (_dir, _, mut conn) = fresh("run-gap-tidy-earlier-pass-store");
        reading(&mut conn, &root, NOW - 200);
        std::fs::remove_file(root.join(LOG).join(&f0)).unwrap();
        note_removed(&root, &f0, first.len() as u64, NOW - 150);
        reading(&mut conn, &root, NOW - 100);
        write_at(&root, &f1, &(plain(2) + &rename_line(2)), NOW - 50);
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (2, 0, 1));
        assert_eq!((f.files, f.lost, f.unknown_gaps), (2, 0, 1));
    }

    // 3. Same when f0 left without a removed note (marked gone = true in Reading 2): Reading 3
    // ignores the gone row in base.files and counts one honest unknown gap for each held kind.
    {
        let root = installed("run-gap-gone-row");
        let (f0, f1) = (run_file(0, 0), run_file(0, 1));
        write_at(&root, &f0, &(plain(1) + &rename_line(1)), NOW - 300);
        let (_dir, _, mut conn) = fresh("run-gap-gone-row-store");
        reading(&mut conn, &root, NOW - 200);
        std::fs::remove_file(root.join(LOG).join(&f0)).unwrap();
        reading(&mut conn, &root, NOW - 100);
        write_at(&root, &f1, &(plain(2) + &rename_line(2)), NOW - 50);
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (2, 0, 1));
        assert_eq!((f.files, f.lost, f.unknown_gaps), (2, 0, 1));
    }
}

#[test]
fn the_evaluator_and_a_full_check_count_a_run_boundary_once_whichever_meets_it_first() {
    // 1. Live evaluator meets the boundary first, then a full check reads on.
    {
        let root = installed("run-gap-eval-first");
        let (f0, f1) = (run_file(0, 0), run_file(1, 1));
        let now = crate::now_secs();
        write_at(&root, &f0, &(plain(5) + &rename_line(1)), now - 60);
        let (_dir, store_path, mut conn) = fresh("run-gap-eval-first-store");
        reading(&mut conn, &root, now - 30);
        let store_id = crate::store::id(&conn).unwrap();
        let (tx, rx) = mpsc::channel();
        let mut eval = Evaluator::start(
            store_path.clone(),
            store_id,
            root.to_path_buf(),
            Duration::from_secs(10),
            move |said| tx.send(said).is_ok(),
        )
        .unwrap();
        loop {
            match rx.recv_timeout(Duration::from_secs(10)).unwrap() {
                Said::CaughtUp => break,
                Said::Marked(Some(why)) => panic!("{why}"),
                _ => {}
            }
        }
        // Write a matching high start and a rising rename into the new run so the evaluator writes
        // at once.
        write_at(&root, &f1, &(high(6) + &rename_line(2)), now - 10);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let ro = crate::store::open_read_only(&store_path).unwrap();
            let (t, f) = tallies(&ro, now);
            if t.starts >= 2 && f.files >= 2 {
                assert_eq!((t.starts, t.lost, t.unknown_gaps), (2, 0, 1));
                assert_eq!((f.files, f.lost, f.unknown_gaps), (2, 0, 1));
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "evaluator did not write the new run in time"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        eval.stop();
        // A full check reading further lines in the new run must not count the boundary again.
        write_at(&root, &f1, &(plain(7) + &rename_line(3)), now);
        reading(&mut conn, &root, now);
        let (t, f) = tallies(&conn, now);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (3, 0, 1));
        assert_eq!((f.files, f.lost, f.unknown_gaps), (3, 0, 1));
    }

    // 2. Full check meets the boundary first while an evaluator's Reader already read the new run
    // unwritten: the evaluator sees the moved frontier, reloads, and never counts it twice.
    {
        let root = installed("run-gap-check-first");
        let (f0, f1) = (run_file(0, 0), run_file(1, 1));
        write_at(&root, &f0, &(plain(5) + &rename_line(1)), NOW - 200);
        let (_dir, _, mut conn) = fresh("run-gap-check-first-store");
        reading(&mut conn, &root, NOW - 150);
        let mut eval_reader = Reader::load(&conn, &root).unwrap();
        write_at(&root, &f1, &(plain(6) + &rename_line(2)), NOW - 100);
        // Evaluator reads the boundary into its batch before the full check runs.
        eval_reader.relist(NOW - 80, BATCH_BUDGET, |_, _| {});
        assert_eq!(eval_reader.batch.tally.unknown_gaps, 1);
        assert_eq!(eval_reader.batch.file_tally.unknown_gaps, 1);
        // Full check commits first.
        reading(&mut conn, &root, NOW - 60);
        // Evaluator's write sees the moved frontier and reloads.
        let tx = conn.transaction().unwrap();
        crate::store::put_entity(&tx, "machine:mac").unwrap();
        let wrote = eval_reader
            .write(&tx, "events-2", "machine:mac", NOW - 50, false)
            .unwrap();
        assert!(wrote.is_none());
        eval_reader.reload(&tx).unwrap();
        tx.commit().unwrap();
        // More lines arrive in the new run; evaluator reads and commits them.
        write_at(&root, &f1, &(plain(7) + &rename_line(3)), NOW - 20);
        eval_reader.relist(NOW, BATCH_BUDGET, |_, _| {});
        let tx = conn.transaction().unwrap();
        crate::store::put_entity(&tx, "machine:mac").unwrap();
        eval_reader
            .write(&tx, "events-3", "machine:mac", NOW, true)
            .unwrap()
            .expect("frontier matches after reload");
        tx.commit().unwrap();
        eval_reader.wrote();
        let (t, f) = tallies(&conn, NOW);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (3, 0, 1));
        assert_eq!((f.files, f.lost, f.unknown_gaps), (3, 0, 1));
    }
}

#[test]
fn events_parents_and_sequences_cross_a_new_run_at_the_same_boundary() {
    // With rising sequence numbers across two runs, events counts an unknown gap, parents clears
    // its table with Cause::Restart, and sequences drops pending state and shadows the new run.
    let rules = invented(&[rule_file("cross-run-seq", &["a", "b"], &["host.id"], "60s")]);
    let root = installed("run-gap-all-three");
    let (f0, f1) = (run_file(0, 0), run_file(1, 1));
    // Run 0: pid 500 (ver 9500) matches step "a", followed by a rename.
    let step_a = seq_start(1, 1_000, &["a"], "k").line().replace(
        r#""pid":402,"euid":501,"pidversion":9402"#,
        r#""pid":500,"euid":501,"pidversion":9500"#,
    ) + "\n";
    write_at(&root, &f0, &(step_a + &rename_line(1)), NOW - 200);
    // Run 1: rising seq 2, child whose parent token names (500, 9500) from Run 0 and matches step
    // "b", followed by rising rename seq 2.
    let step_b = seq_start(2, 2_000, &["b"], "k").line().replace(
        r#""parent_audit_token":{"pid":401,"pidversion":9401}"#,
        r#""parent_audit_token":{"pid":500,"pidversion":9500}"#,
    ) + "\n";
    write_at(&root, &f1, &(step_b + &rename_line(2)), NOW - 100);

    let (_dir, _, conn) = fresh("run-gap-all-three-store");
    let mut r = Reader::load(&conn, &root).unwrap().with_rules(rules);
    r.relist(NOW, u64::MAX, |_, _| {});
    // Sequences: step "a" in run 0 and step "b" in run 1 never join across the run boundary.
    assert!(r.batch.matched.order.is_empty());
    assert!(r.batch.shadowed > 0);
    // Events: both starts and file events count one unknown gap and zero lost.
    assert_eq!(
        (
            r.batch.tally.starts,
            r.batch.tally.lost,
            r.batch.tally.unknown_gaps
        ),
        (2, 0, 1)
    );
    assert_eq!(
        (
            r.batch.file_tally.files,
            r.batch.file_tally.lost,
            r.batch.file_tally.unknown_gaps
        ),
        (2, 0, 1)
    );
    // Parents: the second start did not join (500, 9500) from run 0 (both starts are not_found,
    // zero own_start).
    assert_eq!(
        r.batch.parents.0[crate::parents::Found::OwnStart as usize],
        0
    );
    assert_eq!(
        r.batch.parents.0[crate::parents::Found::Nothing as usize],
        2
    );
}

#[test]
fn a_run_named_before_one_read_earlier_is_crossed_into_once_and_its_own_losses_stay_counted() {
    // A clock set back between two starts of the filter: the run being written has the earlier
    // name, and the file of the run read before it stays in the folder.
    let root = installed("run-gap-clock-back");
    let (ahead, back) = (run_file(2, 2), run_file(1, 1));
    write_at(&root, &ahead, &(plain(5) + &rename_line(1)), NOW - 400);
    let (_dir, _, mut conn) = fresh("run-gap-clock-back-store");
    reading(&mut conn, &root, NOW - 300);
    write_at(&root, &back, &(plain(6) + &rename_line(2)), NOW - 200);
    reading(&mut conn, &root, NOW - 150);
    write_at(&root, &back, &(plain(7) + &rename_line(3)), NOW - 100);
    reading(&mut conn, &root, NOW - 50);
    // Two starts of this run were dropped before the next one: a counted loss, which a reader
    // crossing again at every reading would have forgotten its numbers for.
    write_at(&root, &back, &(plain(10) + &rename_line(4)), NOW - 20);
    reading(&mut conn, &root, NOW);
    let (t, f) = tallies(&conn, NOW);
    assert_eq!((t.starts, t.lost, t.unknown_gaps), (4, 2, 1));
    assert_eq!((f.files, f.lost, f.unknown_gaps), (4, 0, 1));
    let _ = std::fs::remove_dir_all(root);
}
