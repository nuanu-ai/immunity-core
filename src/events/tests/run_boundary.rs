//! Promises of treating a new run of the collector's filter as a restart for every held sequence
//! kind, keeping the filter's run beside the held sequence numbers in the store.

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
    rename_line_at(seq, "2026-10-04T00:00:04.000004Z")
}

fn rename_line_at(seq: u64, time: &str) -> String {
    format!(
        r#"{{"schema_version":1,"seq_num":{seq},"time":"{time}","process":{{"executable":{{"path":"/bin/mv"}}}},"event":{{"rename":{{"source":"/Users/example/a.txt","destination":"/Users/example/b.txt"}}}}}}"#
    ) + "\n"
}

fn stored_run(conn: &Connection) -> Option<u64> {
    conn.query_row("SELECT last_run FROM event_level WHERE id = 1", [], |r| {
        r.get::<_, Option<i64>>(0)
    })
    .optional()
    .unwrap()
    .flatten()
    .map(|r| r as u64)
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

    // Only program starts held before the boundary: file events passed unseen between the two
    // runs too, and get their unknown gap.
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
        assert_eq!((f.files, f.lost, f.unknown_gaps), (1, 0, 1));
    }

    // Only file events held before the boundary: program starts get their unknown gap too.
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
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (1, 0, 1));
        assert_eq!((f.files, f.lost, f.unknown_gaps), (2, 0, 1));
    }

    // First line of the new run is a marker: neither it, read before the run's first start, nor the
    // old run's can be of a gap after that start. One read after that start absorbs one missing
    // start, and the second is counted as lost.
    {
        let root = installed("run-gap-first-marker");
        write_at(&root, &run_file(0, 0), &(plain(5) + MARKER), NOW - 200);
        write_at(
            &root,
            &run_file(1, 1),
            &(MARKER.to_string() + &plain(1) + MARKER + &plain(4)),
            NOW - 100,
        );
        let (_dir, _, mut conn) = fresh("run-gap-first-marker-store");
        reading(&mut conn, &root, NOW);
        let (t, _) = tallies(&conn, NOW);
        assert_eq!(
            (t.starts, t.lost, t.unknown_gaps, t.unreadable),
            (3, 1, 1, 3)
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
fn a_new_run_after_one_that_wrote_only_program_starts_is_a_loss_of_unknown_size_for_file_events_whenever_it_is_read()
 {
    // A run that wrote only program starts, then a new run whose first file event comes after
    // its starts: what file events passed between the two runs was not seen, though no file
    // event's number was held. The same whether the new run is read in the reading that read the
    // old one or in a later one, where the held run comes from the store.
    for apart in [false, true] {
        let tag = format!("run-gap-starts-then-file-{apart}");
        let root = installed(&tag);
        write_at(&root, &run_file(0, 0), &(plain(1) + &plain(2)), NOW - 300);
        let (_dir, _, mut conn) = fresh(&format!("{tag}-store"));
        if apart {
            reading(&mut conn, &root, NOW - 200);
        }
        write_at(
            &root,
            &run_file(1, 1),
            &(plain(1) + &create_line(1)),
            NOW - 100,
        );
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (3, 0, 1), "{apart}");
        assert_eq!((f.files, f.lost, f.unknown_gaps), (1, 0, 1), "{apart}");
    }
}

#[test]
fn a_fresh_store_counts_no_restart_and_records_the_run_when_events_arrive() {
    for (tag, empty_first, rename) in [
        ("run-gap-first-ever", true, 3),
        ("run-gap-fresh-none-held", false, 1),
    ] {
        let root = installed(tag);
        let f0 = run_file(0, 0);
        let run0 = key_of(&f0).unwrap().run;
        let (_dir, _, mut conn) = fresh(&format!("{tag}-store"));
        assert_eq!(stored_run(&conn), None, "{tag}");
        if empty_first {
            write_at(&root, &f0, "", NOW - 200);
            reading(&mut conn, &root, NOW - 150);
        }
        write_at(&root, &f0, &(plain(5) + &rename_line(rename)), NOW - 100);
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (1, 0, 0), "{tag}");
        assert_eq!((f.files, f.lost, f.unknown_gaps), (1, 0, 0), "{tag}");
        assert_eq!(stored_run(&conn), Some(run0), "{tag}");
    }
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
        assert_eq!(stored_run(&conn), Some(0));
    }

    // Upgrade then downgrade while the first earlier-collector file is still on disk: reading
    // legacy (run == 0), then a run, then a new legacy file with numbers right above the run's
    // last must cross both ways and never compare the downgraded collector against the run between.
    {
        let root = installed("run-gap-upgrade-downgrade");
        let (old_legacy, with_run, new_legacy, next_legacy) = (
            "exec-20261004T00.jsonl",
            run_file(1, 1),
            "exec-20261004T02.jsonl",
            "exec-20261004T03.jsonl",
        );
        write_at(&root, old_legacy, &(plain(1) + &rename_line(1)), NOW - 400);
        let (_dir, _, mut conn) = fresh("run-gap-upgrade-downgrade-store");
        reading(&mut conn, &root, NOW - 350);
        assert_eq!(stored_run(&conn), Some(0));

        write_at(&root, &with_run, &(plain(5) + &rename_line(5)), NOW - 300);
        reading(&mut conn, &root, NOW - 250);
        assert_eq!(stored_run(&conn), Some(key_of(&with_run).unwrap().run));

        // The original legacy file is still in the folder; the downgraded collector writes a new
        // legacy file whose numbers continue right above the run's last (5 -> 6).
        write_at(&root, new_legacy, &(plain(6) + &rename_line(6)), NOW - 200);
        reading(&mut conn, &root, NOW - 150);
        assert_eq!(stored_run(&conn), Some(0));

        // A further legacy file stays in run == 0 with no extra crossing.
        write_at(&root, next_legacy, &(plain(7) + &rename_line(7)), NOW - 100);
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (4, 0, 2));
        assert_eq!((f.files, f.lost, f.unknown_gaps), (4, 0, 2));
        assert_eq!(stored_run(&conn), Some(0));
    }
}

#[test]
fn a_rotation_within_one_run_is_never_a_restart_whatever_the_tidy_job_removed() {
    let f0 = run_file(0, 0);
    let f1 = run_file(0, 1);
    let run0 = key_of(&f0).unwrap().run;

    for (tag, same_look, with_note) in [
        ("same-look-noted", true, true),
        ("same-look-unnoted", true, false),
        ("earlier-look-noted", false, true),
        ("earlier-look-unnoted", false, false),
    ] {
        let root = installed(&format!("run-gap-tidy-{tag}"));
        let first = plain(1) + &rename_line(1);
        write_at(&root, &f0, &first, NOW - 300);
        let (_dir, _, mut conn) = fresh(&format!("run-gap-tidy-{tag}-store"));
        reading(&mut conn, &root, NOW - 200);
        assert_eq!(stored_run(&conn), Some(run0));

        std::fs::remove_file(root.join(LOG).join(&f0)).unwrap();
        if with_note {
            note_removed(&root, &f0, first.len() as u64, NOW - 150);
        }
        if !same_look {
            reading(&mut conn, &root, NOW - 100);
            assert_eq!(stored_run(&conn), Some(run0));
        }

        // A real gap of 2 starts (1 -> 4) in the rotated file must stay counted as lost while
        // counting zero unknown gaps, proving the held numbers and run survived the removal.
        write_at(&root, &f1, &(plain(4) + &rename_line(2)), NOW - 50);
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (2, 2, 0), "{tag}");
        assert_eq!((f.files, f.lost, f.unknown_gaps), (2, 0, 0), "{tag}");
        assert_eq!(stored_run(&conn), Some(run0), "{tag}");
    }
}

#[test]
fn returning_to_a_run_after_reading_a_later_named_run_counts_both_crossings_and_never_reads_a_drop_as_continuous()
 {
    let r_file = run_file(1, 1);
    let l_file = run_file(2, 2);
    let r_run = key_of(&r_file).unwrap().run;
    let l_run = key_of(&l_file).unwrap().run;

    // Across readings: R, then later-named L, then back to R with dropped lines whose next number
    // is exactly one above L's last (10 -> 11).
    {
        let root = installed("run-gap-return-across");
        write_at(&root, &r_file, &(plain(1) + &rename_line(1)), NOW - 400);
        let (_dir, _, mut conn) = fresh("run-gap-return-across-store");
        reading(&mut conn, &root, NOW - 350);
        assert_eq!(stored_run(&conn), Some(r_run));

        write_at(&root, &l_file, &(plain(10) + &rename_line(10)), NOW - 300);
        reading(&mut conn, &root, NOW - 250);
        assert_eq!(stored_run(&conn), Some(l_run));

        // Returning to R: lines 2..=10 of R were dropped, and 11 is one above L's last 10.
        write_at(&root, &r_file, &(plain(11) + &rename_line(11)), NOW - 200);
        reading(&mut conn, &root, NOW - 150);
        assert_eq!(stored_run(&conn), Some(r_run));

        // Staying in R counts no further crossing.
        write_at(&root, &r_file, &(plain(12) + &rename_line(12)), NOW - 100);
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (4, 0, 2));
        assert_eq!((f.files, f.lost, f.unknown_gaps), (4, 0, 2));
        assert_eq!(stored_run(&conn), Some(r_run));
    }

    // Fresh-store form: both R and L are unread at the first reading, so Reading 1 reads R then L
    // (one crossing, leaving last_run = L and last_seq = 10), and Reading 2 returns to R with a
    // dropped line whose next number is 11.
    {
        let root = installed("run-gap-return-fresh");
        write_at(&root, &r_file, &(plain(1) + &rename_line(1)), NOW - 300);
        write_at(&root, &l_file, &(plain(10) + &rename_line(10)), NOW - 250);
        let (_dir, _, mut conn) = fresh("run-gap-return-fresh-store");
        reading(&mut conn, &root, NOW - 200);
        assert_eq!(stored_run(&conn), Some(l_run));
        let (t1, f1) = tallies(&conn, NOW - 200);
        assert_eq!((t1.starts, t1.lost, t1.unknown_gaps), (2, 0, 1));
        assert_eq!((f1.files, f1.lost, f1.unknown_gaps), (2, 0, 1));

        write_at(&root, &r_file, &(plain(11) + &rename_line(11)), NOW - 100);
        reading(&mut conn, &root, NOW);
        let (t2, f2) = tallies(&conn, NOW);
        assert_eq!((t2.starts, t2.lost, t2.unknown_gaps), (3, 0, 2));
        assert_eq!((f2.files, f2.lost, f2.unknown_gaps), (3, 0, 2));
        assert_eq!(stored_run(&conn), Some(r_run));
    }
}

#[test]
fn a_migrated_store_with_unknown_run_and_held_numbers_crosses_once_at_the_first_line_read() {
    // 1. A real format-13 store migrated to format 14 keeps its held numbers with last_run NULL.
    // The first line read after migration crosses once even when the file's run matches the
    // fixture's active log file and numbers rise; later lines in that run do not cross again.
    {
        let dir = crate::common::Scratch::new("run-gap-migrated-f13");
        let path = dir.join("store.db");
        let dump = include_str!("../../../tests/stores/format-13.sql");
        {
            let raw = Connection::open(&path).unwrap();
            raw.execute_batch(dump).unwrap();
            let mode: String = raw
                .pragma_update_and_check(None, "journal_mode", "wal", |r| r.get(0))
                .unwrap();
            assert_eq!(mode, "wal");
        }
        let mut conn = crate::store::open(&path).unwrap();
        assert_eq!(stored_run(&conn), None);
        // The fixture's last_day ends at 2026-10-07T09:00:00Z (1791363600). Read a file of the
        // same run (20261007T084500) right after it with rising numbers (exec 1 -> 2, create 2 -> 3).
        let now = 1_791_363_700;
        let (before_t, before_f) = tallies(&conn, now);
        let root = installed("run-gap-migrated-f13-log");
        let same_run_next = "exec-20261007T084500-20261007T094500.jsonl";
        write_at(
            &root,
            same_run_next,
            &(plain(2) + &create_line(3)),
            now - 50,
        );
        reading(&mut conn, &root, now);
        let (after_t, after_f) = tallies(&conn, now);
        assert_eq!(after_t.unknown_gaps, before_t.unknown_gaps + 1);
        assert_eq!(after_f.unknown_gaps, before_f.unknown_gaps + 1);
        assert_eq!(stored_run(&conn), Some(20261007084500));

        // A second reading in the same run crosses no more.
        write_at(
            &root,
            same_run_next,
            &(plain(3) + &create_line(4)),
            now + 10,
        );
        reading(&mut conn, &root, now + 20);
        let (later_t, later_f) = tallies(&conn, now + 20);
        assert_eq!(later_t.unknown_gaps, after_t.unknown_gaps);
        assert_eq!(later_f.unknown_gaps, after_f.unknown_gaps);
    }

    // 2. Unknown run with held numbers and a pending marker: the first reading crosses once and
    // drops the pending marker so a real drop inside the file is not absorbed.
    {
        let root = installed("run-gap-migrated-pending");
        let f0 = run_file(0, 0);
        let run0 = key_of(&f0).unwrap().run;
        write_at(
            &root,
            &f0,
            &(plain(5) + &rename_line(1) + MARKER),
            NOW - 300,
        );
        let (_dir, _, mut conn) = fresh("run-gap-migrated-pending-store");
        reading(&mut conn, &root, NOW - 200);
        conn.execute("UPDATE event_level SET last_run = NULL WHERE id = 1", [])
            .unwrap();
        // Rising numbers (5 -> 6, 1 -> 2) followed by a real start drop (6 -> 8).
        write_at(
            &root,
            &f0,
            &(plain(6) + &rename_line(2) + &plain(8)),
            NOW - 100,
        );
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!(
            (t.starts, t.lost, t.unknown_gaps, t.unreadable),
            (3, 1, 1, 1)
        );
        assert_eq!((f.files, f.lost, f.unknown_gaps), (2, 0, 1));
        assert_eq!(stored_run(&conn), Some(run0));
    }
}

#[test]
fn a_migrated_store_with_unknown_run_and_only_one_group_held_counts_a_restart_for_both_groups() {
    // 1. Unknown run with only program starts' number held (no file event number): the next line
    // of a new run gives file events their loss of unknown size too.
    {
        let root = installed("run-gap-migrated-starts-only");
        let f0 = run_file(0, 0);
        write_at(&root, &f0, &plain(5), NOW - 300);
        let (_dir, _, mut conn) = fresh("run-gap-migrated-starts-only-store");
        reading(&mut conn, &root, NOW - 200);
        conn.execute("UPDATE event_level SET last_run = NULL WHERE id = 1", [])
            .unwrap();
        write_at(
            &root,
            &run_file(1, 1),
            &(plain(6) + &create_line(1)),
            NOW - 100,
        );
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (2, 0, 1));
        assert_eq!((f.files, f.lost, f.unknown_gaps), (1, 0, 1));
    }

    // 2. Unknown run with only a file event's number held (no program starts' number): the next
    // line of a new run gives program starts their loss of unknown size too.
    {
        let root = installed("run-gap-migrated-files-only");
        let f0 = run_file(0, 0);
        write_at(&root, &f0, &rename_line(1), NOW - 300);
        let (_dir, _, mut conn) = fresh("run-gap-migrated-files-only-store");
        reading(&mut conn, &root, NOW - 200);
        conn.execute("UPDATE event_level SET last_run = NULL WHERE id = 1", [])
            .unwrap();
        write_at(
            &root,
            &run_file(1, 1),
            &(rename_line(2) + &plain(1)),
            NOW - 100,
        );
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (1, 0, 1));
        assert_eq!((f.files, f.lost, f.unknown_gaps), (2, 0, 1));
    }
}

#[test]
fn a_dropped_batch_leaves_the_held_run_where_the_store_has_it() {
    let f0 = run_file(0, 0);
    let f1 = run_file(1, 1);
    let run0 = key_of(&f0).unwrap().run;
    let run1 = key_of(&f1).unwrap().run;

    // 1. Failed read written and committed (`wrote()` on Found::Failed): store keeps run0, reader
    // restores run0 from base, and the next reading after the bad file is fixed crosses once.
    {
        let root = installed("run-gap-drop-failed");
        write_at(&root, &f0, &(plain(5) + &rename_line(1)), NOW - 300);
        let (_dir, _, mut conn) = fresh("run-gap-drop-failed-store");
        reading(&mut conn, &root, NOW - 250);
        assert_eq!(stored_run(&conn), Some(run0));

        let mut reader = Reader::load(&conn, &root).unwrap();
        write_at(
            &root,
            &f1,
            &(plain(6) + "{\"schema_version\":2,\"seq_num\":7}\n"),
            NOW - 200,
        );
        reader.relist(NOW - 150, BATCH_BUDGET, |_, _| {});
        let tx = conn.transaction().unwrap();
        let out = reader
            .write(&tx, "events-fail", "machine:mac", NOW - 150, true)
            .unwrap()
            .unwrap();
        assert_eq!(out.state, FAILED);
        tx.commit().unwrap();
        reader.wrote();
        assert_eq!(stored_run(&conn), Some(run0));
        assert_eq!(reader.left.last_run, Some(run0));
        assert_eq!(reader.base.last_run, Some(run0));

        // Fix f1 with valid lines: the crossing from run0 to run1 is now counted once.
        std::fs::remove_file(root.join(LOG).join(&f1)).unwrap();
        write_at(&root, &f1, &(plain(6) + &rename_line(2)), NOW - 100);
        reader.relist(NOW, BATCH_BUDGET, |_, _| {});
        let tx = conn.transaction().unwrap();
        let out = reader
            .write(&tx, "events-ok", "machine:mac", NOW, true)
            .unwrap()
            .unwrap();
        assert_eq!(out.state, RUNNING);
        tx.commit().unwrap();
        reader.wrote();
        assert_eq!(stored_run(&conn), Some(run1));
        let (t, f) = tallies(&conn, NOW);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (2, 0, 1));
        assert_eq!((f.files, f.lost, f.unknown_gaps), (2, 0, 1));
    }

    // 2. Dropped batch via `forget()`: reader restores left.last_run to base.last_run.
    {
        let root = installed("run-gap-drop-forget");
        write_at(&root, &f0, &(plain(5) + &rename_line(1)), NOW - 300);
        let (_dir, _, mut conn) = fresh("run-gap-drop-forget-store");
        reading(&mut conn, &root, NOW - 250);
        let mut reader = Reader::load(&conn, &root).unwrap();
        write_at(&root, &f1, &(plain(6) + &rename_line(2)), NOW - 200);
        reader.relist(NOW - 150, BATCH_BUDGET, |_, _| {});
        assert_eq!(reader.left.last_run, Some(run1));
        reader.forget();
        assert_eq!(reader.left.last_run, Some(run0));
        assert_eq!(stored_run(&conn), Some(run0));
        reader.relist(NOW, BATCH_BUDGET, |_, _| {});
        let tx = conn.transaction().unwrap();
        reader
            .write(&tx, "events-after-forget", "machine:mac", NOW, true)
            .unwrap()
            .unwrap();
        tx.commit().unwrap();
        reader.wrote();
        assert_eq!(stored_run(&conn), Some(run1));
        let (t, f) = tallies(&conn, NOW);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (2, 0, 1));
        assert_eq!((f.files, f.lost, f.unknown_gaps), (2, 0, 1));
    }

    // 3. Frontier comparison includes `last_run`: if only `event_level.last_run` changed in the
    // store, `write` refuses the batch (`None`) and leaves the store untouched.
    {
        let root = installed("run-gap-drop-frontier");
        write_at(&root, &f0, &(plain(5) + &rename_line(1)), NOW - 300);
        let (_dir, _, mut conn) = fresh("run-gap-drop-frontier-store");
        reading(&mut conn, &root, NOW - 250);
        let mut reader = Reader::load(&conn, &root).unwrap();
        write_at(&root, &f1, &(plain(6) + &rename_line(2)), NOW - 200);
        reader.relist(NOW - 150, BATCH_BUDGET, |_, _| {});
        conn.execute(
            "UPDATE event_level SET last_run = ?1 WHERE id = 1",
            [run1 as i64],
        )
        .unwrap();
        let tx = conn.transaction().unwrap();
        let wrote = reader
            .write(&tx, "events-stale", "machine:mac", NOW - 100, true)
            .unwrap();
        assert!(wrote.is_none());
        tx.commit().unwrap();
        assert_eq!(stored_run(&conn), Some(run1));
    }

    // 4. Non-concluding write (`conclude = false`) writes `last_run` to `event_level` so a new
    // reader loaded afterwards continues the new run without counting the boundary again.
    {
        let root = installed("run-gap-non-concluding");
        write_at(&root, &f0, &(plain(5) + &rename_line(1)), NOW - 300);
        let (_dir, _, mut conn) = fresh("run-gap-non-concluding-store");
        reading(&mut conn, &root, NOW - 250);
        let mut reader = Reader::load(&conn, &root).unwrap();
        write_at(&root, &f1, &(plain(6) + &rename_line(2)), NOW - 200);
        reader.relist(NOW - 150, BATCH_BUDGET, |_, _| {});
        let tx = conn.transaction().unwrap();
        reader
            .write(&tx, "events-part", "machine:mac", NOW - 150, false)
            .unwrap()
            .unwrap();
        tx.commit().unwrap();
        reader.wrote();
        assert_eq!(stored_run(&conn), Some(run1));

        write_at(&root, &f1, &(plain(7) + &rename_line(3)), NOW - 100);
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (3, 0, 1));
        assert_eq!((f.files, f.lost, f.unknown_gaps), (3, 0, 1));
    }

    // 5. Fresh store multi-piece check whose later piece fails keeps the earlier piece's `last_run`
    // in `event_level`, so reading more of that same run after the failure clears counts no restart.
    {
        let root = installed("run-gap-fresh-fail-finish");
        let f0_next = run_file(0, 1);
        write_at(
            &root,
            &f0,
            &(plain(1) + &plain(2) + &rename_line(1)),
            NOW - 300,
        );
        write_at(
            &root,
            &f0_next,
            "{\"schema_version\":2,\"seq_num\":99}\n",
            NOW - 200,
        );
        let (_dir, _, mut conn) = fresh("run-gap-fresh-fail-finish-store");
        let mut pieces = 0usize;
        let tx = conn.transaction().unwrap();
        crate::store::put_entity(&tx, "machine:mac").unwrap();
        let out = read_with_budget(
            &tx,
            "events-1",
            "machine:mac",
            &root,
            NOW - 150,
            Rules::shipped(),
            1,
            |_| pieces += 1,
        )
        .unwrap();
        tx.commit().unwrap();
        assert_eq!(out.state, FAILED);
        assert!(pieces >= 3, "expected multiple pieces, got {pieces}");
        assert_eq!(stored_run(&conn), Some(run0));

        // Fix the second file with rising lines of the same run: no spurious restart.
        std::fs::remove_file(root.join(LOG).join(&f0_next)).unwrap();
        write_at(&root, &f0_next, &(plain(3) + &rename_line(2)), NOW - 50);
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (3, 0, 0));
        assert_eq!((f.files, f.lost, f.unknown_gaps), (2, 0, 0));
    }

    // 6. Uninstalling clears `last_run` along with held numbers, so reinstalling starts clean with
    // zero unknown gaps.
    {
        let root = installed("run-gap-not-installed");
        write_at(&root, &f0, &(plain(5) + &rename_line(1)), NOW - 300);
        let (_dir, _, mut conn) = fresh("run-gap-not-installed-store");
        reading(&mut conn, &root, NOW - 250);
        assert_eq!(stored_run(&conn), Some(run0));

        std::fs::remove_file(root.join(PLIST)).unwrap();

        let _ = std::fs::remove_file(
            root.join(PLIST)
                .with_file_name("ai.nuanu.immunity.core.event-filter.plist"),
        );
        reading(&mut conn, &root, NOW - 200);
        assert_eq!(stored_run(&conn), None);

        let root2 = installed("run-gap-reinstalled");
        write_at(&root2, &f1, &(plain(6) + &rename_line(2)), NOW - 100);
        reading(&mut conn, &root2, NOW);
        assert_eq!(stored_run(&conn), Some(run1));
        let (t, f) = tallies(&conn, NOW);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (2, 0, 0));
        assert_eq!((f.files, f.lost, f.unknown_gaps), (2, 0, 0));
    }

    // 7. Pausing with --keep-log (leaving `TIDY_PLIST` and removing `PLIST`) preserves `last_run`,
    // counts no loss while paused, and counts the new run after reinstall as a restart (one
    // unknown gap for program starts and one for file events).
    {
        let root = installed("run-gap-keep-log");
        write_at(&root, &f0, &(plain(5) + &rename_line(1)), NOW - 300);
        let (_dir, _, mut conn) = fresh("run-gap-keep-log-store");
        reading(&mut conn, &root, NOW - 250);
        assert_eq!(stored_run(&conn), Some(run0));

        pause(&root);
        reading(&mut conn, &root, NOW - 200);
        assert_eq!(level(&conn, NOW - 200).unwrap().unwrap().state, PAUSED);
        assert_eq!(stored_run(&conn), Some(run0));
        let (t, f) = tallies(&conn, NOW - 200);
        assert_eq!(
            (t.starts, t.lost, t.unknown_gaps, t.removed_unread),
            (1, 0, 0, 0)
        );
        assert_eq!((f.files, f.lost, f.unknown_gaps), (1, 0, 0));

        std::fs::write(root.join(PLIST), "<plist/>").unwrap();

        std::fs::write(
            root.join(PLIST)
                .with_file_name("ai.nuanu.immunity.core.event-filter.plist"),
            "<plist/>",
        )
        .unwrap();
        write_at(&root, &f1, &(plain(6) + &rename_line(2)), NOW - 100);
        reading(&mut conn, &root, NOW);
        assert_eq!(stored_run(&conn), Some(run1));
        let (t, f) = tallies(&conn, NOW);
        assert_eq!(
            (t.starts, t.lost, t.unknown_gaps, t.removed_unread),
            (2, 0, 1, 0)
        );
        assert_eq!((f.files, f.lost, f.unknown_gaps), (2, 0, 1));
    }
}

#[test]
fn the_evaluator_and_a_full_check_count_a_run_boundary_once_whichever_meets_it_first() {
    // 1. Live evaluator meets the boundary first, then a full check reads on.
    {
        let root = installed("run-gap-eval-first");
        let (f0, f1) = (run_file(0, 0), run_file(1, 1));
        let now = crate::figures::now_secs();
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
                assert_eq!(stored_run(&ro), Some(key_of(&f1).unwrap().run));
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "evaluator did not write the new run in time"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        eval.stop();
        // A full check reading further lines in the new run reads the run from the store and does
        // not count the boundary again.
        write_at(&root, &f1, &(plain(7) + &rename_line(3)), now);
        reading(&mut conn, &root, now);
        let (t, f) = tallies(&conn, now);
        assert_eq!((t.starts, t.lost, t.unknown_gaps), (3, 0, 1));
        assert_eq!((f.files, f.lost, f.unknown_gaps), (3, 0, 1));
        assert_eq!(stored_run(&conn), Some(key_of(&f1).unwrap().run));
    }

    // 2. Full check meets the boundary first while an evaluator's Reader already read the new run
    // unwritten: the evaluator sees the moved frontier, reloads the stored run, and never counts
    // the boundary twice.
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
        // Full check commits first, storing run 1.
        reading(&mut conn, &root, NOW - 60);
        assert_eq!(stored_run(&conn), Some(key_of(&f1).unwrap().run));
        // Evaluator's write sees the moved frontier and reloads.
        let tx = conn.transaction().unwrap();
        crate::store::put_entity(&tx, "machine:mac").unwrap();
        let wrote = eval_reader
            .write(&tx, "events-2", "machine:mac", NOW - 50, false)
            .unwrap();
        assert!(wrote.is_none());
        eval_reader.reload(&tx).unwrap();
        assert_eq!(eval_reader.left.last_run, Some(key_of(&f1).unwrap().run));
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
        assert_eq!(stored_run(&conn), Some(key_of(&f1).unwrap().run));
    }
}

#[test]
fn events_parents_and_sequences_cross_a_new_run_at_the_same_boundary() {
    // Same lines placed in one run join the parent (OwnStart), complete the sequence and count
    // zero unknown gaps; placed across two runs, events counts an unknown gap, parents clears its
    // table and resolves no OwnStart, and sequences drops pending state and shadows the new run.
    let rules = invented(&[rule_file("cross-run-seq", &["a", "b"], &["host.id"], "60s")]);
    // Monotonic timestamps (10s, 11s, 12s, 13s), rising sequence numbers (1 -> 2), and a child
    // whose parent token matches the first start's exact (pid, pidversion).
    let mut parent = seq_start(1, 10_000, &["a"], "k");
    parent.pid = 500;
    parent.version = 9_500;
    let first = parent.line() + "\n" + &rename_line_at(1, "2026-10-04T00:00:11.000000Z");

    let mut child = seq_start(2, 12_000, &["b"], "k");
    child.pid = 501;
    child.version = 9_502;
    child.parent = (500, 9_500);
    let second = child.line() + "\n" + &rename_line_at(2, "2026-10-04T00:00:13.000000Z");

    // Control: both files in the same run -> all three stay continuous.
    {
        let root = installed("run-gap-all-three-same");
        write_at(&root, &run_file(0, 0), &first, NOW - 200);
        write_at(&root, &run_file(0, 1), &second, NOW - 100);
        let (_dir, _, conn) = fresh("run-gap-all-three-same-store");
        let mut r = Reader::load(&conn, &root).unwrap().with_rules(rules);
        r.relist(NOW, u64::MAX, |_, _| {});
        assert_eq!(r.batch.matched.order.len(), 1);
        assert_eq!(
            (
                r.batch.tally.starts,
                r.batch.tally.lost,
                r.batch.tally.unknown_gaps
            ),
            (2, 0, 0)
        );
        assert_eq!(
            (
                r.batch.file_tally.files,
                r.batch.file_tally.lost,
                r.batch.file_tally.unknown_gaps
            ),
            (2, 0, 0)
        );
        assert_eq!(
            r.batch.parents.0[crate::parents::Found::OwnStart as usize],
            1
        );
        assert_eq!(
            r.batch.parents.0[crate::parents::Found::Nothing as usize],
            1
        );
    }

    // Across two runs: all three cross at the boundary.
    {
        let root = installed("run-gap-all-three-cross");
        write_at(&root, &run_file(0, 0), &first, NOW - 200);
        write_at(&root, &run_file(1, 1), &second, NOW - 100);
        let (_dir, _, conn) = fresh("run-gap-all-three-cross-store");
        let mut r = Reader::load(&conn, &root).unwrap().with_rules(rules);
        r.relist(NOW, u64::MAX, |_, _| {});
        assert!(r.batch.matched.order.is_empty());
        assert!(r.batch.shadowed > 0);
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
        assert_eq!(
            r.batch.parents.0[crate::parents::Found::OwnStart as usize],
            0
        );
        assert_eq!(
            r.batch.parents.0[crate::parents::Found::Nothing as usize],
            2
        );
    }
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

#[test]
fn a_check_that_fails_after_a_new_run_s_first_line_counts_the_boundary_once_when_it_is_read_again()
{
    // The new run's file holds one line and then a line of a schema this build does not read, so
    // the check fails after the crossing. With a small allowance the crossing is in a piece that
    // was written; with the whole allowance it is in the piece that was dropped. Either way the
    // store must count it once when the file can be read: never twice, and never not at all.
    for (tag, budget) in [("small", 1), ("whole", BATCH_BUDGET)] {
        let root = installed(&format!("run-gap-fail-after-crossing-{tag}"));
        let (f0, f1) = (run_file(0, 0), run_file(1, 1));
        write_at(&root, &f0, &(plain(1) + &rename_line(1)), NOW - 400);
        let (_dir, _, mut conn) = fresh(&format!("run-gap-fail-after-crossing-{tag}-store"));
        reading(&mut conn, &root, NOW - 300);
        write_at(
            &root,
            &f1,
            &(plain(2) + "{\"schema_version\":2,\"seq_num\":99}\n"),
            NOW - 200,
        );
        let tx = conn.transaction().unwrap();
        let out = read_with_budget(
            &tx,
            "events-2",
            "machine:mac",
            &root,
            NOW - 150,
            Rules::shipped(),
            budget,
            |_| {},
        )
        .unwrap();
        tx.commit().unwrap();
        assert_eq!(out.state, FAILED, "{tag}");

        // The file is replaced by one this build reads, of the same run, its numbers going on.
        std::fs::remove_file(root.join(LOG).join(&f1)).unwrap();
        write_at(&root, &f1, &(plain(3) + &rename_line(2)), NOW - 50);
        reading(&mut conn, &root, NOW);
        let (t, f) = tallies(&conn, NOW);
        assert_eq!(t.unknown_gaps, 1, "{tag}: program starts");
        assert_eq!(f.unknown_gaps, 1, "{tag}: file events");
        assert_eq!(stored_run(&conn), Some(key_of(&f1).unwrap().run), "{tag}");
        let _ = std::fs::remove_dir_all(root);
    }
}

/// What is counted lost of starts and of forks, and unreadable, when 7 and 8 of one numbering are read with an
/// unreadable line between them, and a later reading finds 10.
fn after_a_marker(tag: &str, line: impl Fn(u64) -> String) -> (i64, i64, i64) {
    let root = installed(tag);
    let (_dir, _, mut conn) = fresh(&format!("{tag}-store"));
    let name = run_file(0, 0);
    let first = create_line(1) + &line(7) + MARKER + &line(8);
    write_at(&root, &name, &first, NOW - 90);
    reading(&mut conn, &root, NOW - 80);
    write_at(&root, &name, &line(10), NOW - 50);
    reading(&mut conn, &root, NOW);
    let t = tallies(&conn, NOW).0;
    (t.lost, t.forks_lost, t.unreadable)
}

#[test]
fn a_lost_start_is_counted_when_an_unreadable_line_of_another_kind_was_read_before_it() {
    assert_eq!(after_a_marker("marker-passed-start", plain), (1, 0, 1));
}

#[test]
fn a_lost_fork_is_counted_when_an_unreadable_line_of_another_kind_was_read_before_it() {
    let fork = |seq: u64| {
        format!(
            r#"{{"schema_version":1,"seq_num":{seq},"time":"2026-10-04T00:00:02.000002Z","event":{{"fork":{{"child":{{"audit_token":{{"pid":402,"pidversion":{}}},"start_time":null,"executable":{{"path":"/bin/zsh"}}}}}}}},"process":{{"audit_token":{{"pid":401,"pidversion":9401}}}}}}"#,
            9401 + seq
        ) + "\n"
    };
    assert_eq!(after_a_marker("marker-passed-fork", fork), (0, 1, 1));
}

#[test]
fn a_replay_counts_a_file_cut_short_under_it_and_none_deleted_before_it() {
    // A file removed by age, and one of the log.
    let root = installed("batch-replay-cut");
    let note = format!("{} {} 500 age\n", NOW - 90_000, run_file(0, 1));
    let text: String = (1..=6).map(plain).collect();
    write_at(&root, &run_file(0, 2), &text, NOW - 100);
    std::fs::write(root.join(LOG).join(REMOVED), note).unwrap();
    let lost = |cut: bool| {
        let mut pieces = 0;
        let read = replay_with_budget(&root, NOW, Rules::shipped(), 1, |b| {
            pieces += 1;
            if cut && pieces == 1 {
                // Emptied in place and written again, with no gap in the numbering.
                let next = plain(b.tally.starts as u64 + 1);
                std::fs::write(root.join(LOG).join(run_file(0, 2)), next).unwrap();
            }
        });
        let Replay::Read {
            tally, file_tally, ..
        } = read
        else {
            panic!("expected Replay::Read");
        };
        assert!(pieces > 1);
        assert_eq!(file_tally, FileTally::default());
        let others = (tally.lost, tally.unknown_gaps, tally.unreadable);
        assert_eq!(others, (0, 0, 0));
        tally.removed_unread
    };
    assert_eq!((lost(false), lost(true)), (0, 1));
}

#[test]
fn a_file_cut_short_before_its_first_read_is_one_loss_and_one_that_grew_is_none() {
    // Two files, the second changed after the look listed it and before its first line is read,
    // with no gap in the numbering of what is left.
    let whole: String = (2..=6).map(plain).collect();
    let cut = plain(2);
    let grown = whole.clone() + &plain(7);
    let log = |tag: &str| {
        let root = installed(tag);
        write_at(&root, &run_file(0, 1), &plain(1), NOW - 200);
        write_at(&root, &run_file(0, 2), &whole, NOW - 100);
        root
    };
    let given = |t: &Tally| {
        assert_eq!((t.lost, t.unknown_gaps, t.unreadable), (0, 0, 0));
        (t.starts, t.removed_unread)
    };
    for (tag, after, expected) in [("cut", &cut, (2, 1)), ("grown", &grown, (7, 0))] {
        let change = |root: &Path, pieces: &mut u32| {
            *pieces += 1;
            if *pieces == 1 {
                std::fs::write(root.join(LOG).join(run_file(0, 2)), after).unwrap();
            }
        };
        let root = log(&format!("first-read-{tag}-replay"));
        let mut pieces = 0;
        let read = replay_with_budget(&root, NOW, Rules::shipped(), 1, |_| {
            change(&root, &mut pieces)
        });
        let Replay::Read { tally, .. } = read else {
            panic!("expected Replay::Read");
        };
        assert_eq!(given(&tally), expected, "{tag}: replay");

        let root = log(&format!("first-read-{tag}-check"));
        let (_dir, _, mut conn) = fresh(&format!("first-read-{tag}-store"));
        let mut pieces = 0;
        // The second check reads nothing new, and counts the loss no second time.
        for run in ["events-1", "events-2"] {
            let tx = conn.transaction().unwrap();
            crate::store::put_entity(&tx, "machine:mac").unwrap();
            let rules = Rules::shipped();
            read_with_budget(&tx, run, "machine:mac", &root, NOW, rules, 1, |_| {
                change(&root, &mut pieces)
            })
            .unwrap();
            tx.commit().unwrap();
            assert_eq!(given(&tallies(&conn, NOW).0), expected, "{tag}: {run}");
        }
    }
}

#[test]
fn a_file_cut_short_before_a_line_cut_at_the_end_of_the_one_before_it_is_joined_is_one_loss() {
    // The line cut at the end of the first file is joined with the start of the second, which
    // the look listed longer than it is by then.
    let line = plain(2);
    let (head, tail) = line.split_at(line.len() / 2);
    let root = installed("first-read-join");
    write_at(&root, &run_file(0, 1), &plain(1), NOW - 300);
    write_at(&root, &run_file(0, 2), head, NOW - 200);
    let listed: String = tail.to_string() + &(3..=6).map(plain).collect::<String>();
    write_at(&root, &run_file(0, 3), &listed, NOW - 100);
    let mut pieces = 0;
    let read = replay_with_budget(&root, NOW, Rules::shipped(), 1, |_| {
        pieces += 1;
        if pieces == 1 {
            std::fs::write(root.join(LOG).join(run_file(0, 3)), tail).unwrap();
        }
    });
    let Replay::Read { tally, .. } = read else {
        panic!("expected Replay::Read");
    };
    assert_eq!((tally.starts, tally.removed_unread), (2, 1));
    assert_eq!(
        (tally.lost, tally.unknown_gaps, tally.unreadable),
        (0, 0, 0)
    );
}

#[test]
fn a_file_held_with_no_whole_line_read_and_cut_short_before_one_is_a_loss() {
    // The first check finds only the beginning of the second file's first line.
    let root = installed("first-read-held");
    let (first, second) = (run_file(0, 1), run_file(0, 2));
    let line = plain(3);
    let (begun, rest) = line.split_at(20);
    write_at(&root, &first, &plain(1), NOW - 200);
    write_at(&root, &second, begun, NOW - 100);
    let (_dir, _, mut conn) = fresh("first-read-held-store");
    let mut check = |run: &str, cut: bool| {
        let tx = conn.transaction().unwrap();
        crate::store::put_entity(&tx, "machine:mac").unwrap();
        let mut pieces = 0;
        let rules = Rules::shipped();
        read_with_budget(&tx, run, "machine:mac", &root, NOW, rules, 1, |_| {
            pieces += 1;
            if cut && pieces == 1 {
                std::fs::write(root.join(LOG).join(&second), &line).unwrap();
            }
        })
        .unwrap();
        tx.commit().unwrap();
        let t = tallies(&conn, NOW).0;
        assert_eq!((t.lost, t.unknown_gaps, t.unreadable), (0, 0, 0));
        (t.starts, t.removed_unread)
    };
    assert_eq!(check("events-1", false), (1, 0));
    write_at(&root, &first, &plain(2), NOW - 90);
    let more = rest.to_string() + &plain(4);
    write_at(&root, &second, &more, NOW - 80);
    assert_eq!(check("events-2", true), (3, 1));
}
