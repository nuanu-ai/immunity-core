//! Promises of a full check's reading of the log ahead of the store (`Reader::read_ahead`).

use super::*;

/// A log of two files: a parent the starts of both files name, starts that match a rule that
/// raises, one of them in each file and in one folder, and one that does not, a file event, a line
/// that cannot be read, a gap in the numbering, and the steps of a sequence, one in each file.
fn write_log(root: &Path) {
    let [first, second] = two_files();
    write_at(root, &named(0), &first, NOW - 200);
    write_at(root, &named(1), &second, NOW - 100);
}

fn two_files() -> [String; 2] {
    let parent = (401, 9401);
    let tool = |seq, ms, pid: u64, image, args: &[&str]| {
        kept_exec(seq, ms, (pid, 9000 + pid), parent, image, args)
    };
    let launcher = "/Users/example/bin/launcher";
    let first = [
        kept_exec(1, 1_000, parent, (1, 1), launcher, &["launcher"]),
        high(2),
        tool(
            3,
            2_100,
            503,
            "/usr/bin/sw_vers",
            &["sw_vers", "-productVersion"],
        ),
        tool(4, 2_200, 504, "/usr/bin/tool", &["tool", "alpha", "x"]),
        created(1, "/Users/example/a") + "\n",
    ];
    let second = [
        "not-json\n".to_string(),
        tool(7, 3_000, 507, "/usr/bin/tool", &["tool", "beta", "x"]),
        plain(8),
        high(9),
    ];
    [first.concat(), second.concat()]
}

/// Where the starts of `high` ran, as a check that finds a checkout there names it.
const CHECKOUT: &str = "checkout:machine:mac//Users/example/dev/site";

/// A check's reading of the log, `ahead` read before it, once the check found `CHECKOUT`.
fn checked(conn: &mut Connection, root: &Path, ahead: Reader) -> Outcome {
    let tx = conn.transaction().unwrap();
    found_checkout(&tx);
    let (tidy, ahead) = (tidy_job(root), Some(ahead));
    let out = read_after(&tx, "events-1", "machine:mac", root, NOW, tidy, ahead).unwrap();
    tx.commit().unwrap();
    out
}

fn found_checkout(tx: &rusqlite::Transaction) {
    crate::store::put_entity(tx, "machine:mac").unwrap();
    crate::store::put_entity(tx, CHECKOUT).unwrap();
    tx.execute(
        "INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind,
                                source_ref, basis, observed_at, run_id)
         VALUES ('live', ?1, 'located_on', 'machine:mac', 'checkouts', 'machine:mac',
                 'checkouts under the home folder', 's', 'observed', 1, 'r1')",
        [CHECKOUT],
    )
    .unwrap();
}

/// Two checks of the log under `root` on two stores alike: one read it ahead with `rules` and
/// `budget`, one did not. `between` is done to each store after the reading ahead, and `then` to
/// the log before either check takes its store. Both leave the same store, table by table. Gives
/// the outcome of the first.
fn same_as_a_new_reader(
    tag: &str,
    (rules, budget): (&'static Rules, u64),
    [without, with]: [&mut Connection; 2],
    root: &Path,
    between: &dyn Fn(&mut Connection),
    then: &dyn Fn(),
) -> Outcome {
    let reader = Reader::load(with, root).unwrap().with_rules(rules);
    let ahead = reader.read_ahead(NOW, budget).unwrap();
    assert_eq!(ahead.more(), budget == 1, "{tag}");
    between(without);
    between(with);
    then();
    let expected = {
        let tx = without.transaction().unwrap();
        found_checkout(&tx);
        let run = ("events-1", "machine:mac");
        let out = read_with_budget(&tx, run.0, run.1, root, NOW, rules, BATCH_BUDGET, |_| {});
        tx.commit().unwrap();
        out.unwrap()
    };
    let out = checked(with, root, ahead);
    let told = |o: &Outcome| (o.state, o.starts, o.matches, o.opened, o.caught_up);
    assert_eq!(told(&out), told(&expected), "{tag}");
    let (t_with, t_without) = (every_table(with), every_table(without));
    for (table, rows) in &t_without {
        assert_eq!(&t_with[table], rows, "{tag}: table `{table}`");
    }
    out
}

#[test]
fn a_check_that_read_the_log_ahead_leaves_the_same_store_table_by_table_as_one_that_did_not() {
    // Whole or up to an allowance, on a new store and on one that holds a conclusion. What was read
    // ahead was read before the check found the checkout its matches ran in.
    let steps = steps();
    for (tag, rules, budget, concluded) in [
        ("shipped", Rules::shipped(), BATCH_BUDGET, false),
        ("shipped-concluded", Rules::shipped(), BATCH_BUDGET, true),
        ("shipped-part", Rules::shipped(), 1, false),
        ("steps", steps, BATCH_BUDGET, false),
        ("steps-concluded", steps, BATCH_BUDGET, true),
        ("steps-part", steps, 1, true),
    ] {
        let tag = &format!("ahead-{tag}");
        let root = installed(tag);
        write_log(&root);
        let (_d1, mut without, _d2, mut with) = paired_stores(tag, concluded);
        let stores = [&mut without, &mut with];
        let read = (rules, budget);
        let out = same_as_a_new_reader(tag, read, stores, &root, &|_| {}, &|| {});
        assert_eq!((out.starts, out.opened), (7, 1), "{tag}");
        if tag.starts_with("ahead-shipped") {
            // The two far apart are one finding about the checkout; another match raised none.
            let (raised, about, quiet): (i64, String, i64) = with
                .query_row(
                    "SELECT COUNT(l.finding), MIN(f.about), COUNT(*) - COUNT(l.finding)
                     FROM rule_line l LEFT JOIN finding f ON f.id = l.finding",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert!(raised == 2 && quiet > 0, "{tag}: {raised} {quiet}");
            assert!(about.contains(CHECKOUT), "{tag}: {about}");
        }
    }
}

#[test]
fn a_check_whose_store_was_read_on_since_it_read_ahead_leaves_what_a_check_with_a_new_reader_does()
{
    // The other reader stopped after the sequence's first step, before where the check had read to;
    // or it read all there was, and the last step came after it or nothing did.
    let steps = steps();
    for (tag, rules) in [("shipped", Rules::shipped()), ("steps", steps)] {
        for (files, lines) in [(2, 4), (1, 5), (2, 9)] {
            let tag = &format!("ahead-on-{tag}-{files}-{lines}");
            let root = installed(tag);
            let log = two_files();
            let write = |i: usize| write_at(&root, &named(i as u32), &log[i], NOW - 200 + i as i64);
            (0..files).for_each(write);
            let (_d1, mut without, _d2, mut with) = paired_stores(tag, true);
            let stores = [&mut without, &mut with];
            let other = |conn: &mut Connection| {
                another_reads(conn, &root, rules, lines);
                let read = Reader::load(conn, &root).unwrap().left.files;
                let read: u64 = read.values().map(|f| f.offset).sum();
                assert_eq!(read == log[..files].concat().len() as u64, lines != 4);
            };
            let then = || (files..2).for_each(write);
            let read = (rules, BATCH_BUDGET);
            let out = same_as_a_new_reader(tag, read, stores, &root, &other, &then);
            assert_eq!(out.matches > 0, lines != 9, "{tag}");
        }
    }
}

#[test]
fn a_check_whose_store_holds_another_frontier_than_it_read_ahead_from_reads_as_a_new_reader_does() {
    // A store that let this log's files go, for no log or for another one: the place is before
    // where the reader stands, so nothing it remembers of the log is joined to it.
    let steps = steps();
    let root = installed("ahead-other");
    write_log(&root);
    let another = installed("ahead-other-files");
    write_at(&another, &named(5), &(plain(1) + &high(2)), NOW - 300);
    let none = crate::common::Scratch::new("ahead-other-none");
    for (tag, rules) in [("shipped", Rules::shipped()), ("steps", steps)] {
        for (elsewhere, held) in [(&none, 0), (&another, 1)] {
            let tag = &format!("ahead-other-{tag}-{held}");
            let (_d1, mut without, _d2, mut with) = paired_stores(tag, true);
            another_reads(&mut without, &root, rules, 4);
            another_reads(&mut with, &root, rules, 4);
            let stores = [&mut without, &mut with];
            let other = |conn: &mut Connection| {
                // A file seen to go is let go of at the reading after.
                reading(conn, elsewhere, NOW - 60);
                reading(conn, elsewhere, NOW - 50);
                assert_eq!(Reader::load(conn, &root).unwrap().left.files.len(), held);
            };
            let read = (rules, BATCH_BUDGET);
            let out = same_as_a_new_reader(tag, read, stores, &root, &other, &|| {});
            assert_eq!(out.starts, 7, "{tag}");
        }
    }
}

#[test]
fn a_check_whose_log_was_written_again_and_read_on_since_it_read_ahead_reads_as_a_new_reader_does()
{
    // Emptied and written again on the same inode, then read by another reader to past where the
    // check had read to: the sequence's first step is before that place, its last one after it.
    let rules = steps();
    let root = installed("ahead-again-moved");
    let step = |seq: u64, step| {
        let (ids, args) = ((500 + seq, 9500 + seq), ["tool", step, "x"]);
        kept_exec(seq, 1_000, ids, (1, 1), "/usr/bin/tool", &args)
    };
    let log: String = (1..=3).map(plain).collect();
    write_at(&root, &named(0), &log, NOW - 100);
    let again = step(4, "alpha") + &plain(5) + &plain(6) + &plain(7);
    let (_d1, mut without, _d2, mut with) = paired_stores("ahead-again-moved", true);
    let other = |conn: &mut Connection| {
        write_again(&root, &named(0), &again);
        another_reads(conn, &root, rules, 4);
    };
    let then = || write_at(&root, &named(0), &step(8, "beta"), NOW - 40);
    let (read, stores) = ((rules, BATCH_BUDGET), [&mut without, &mut with]);
    let out = same_as_a_new_reader("again", read, stores, &root, &other, &then);
    assert_eq!((out.starts, out.opened), (1, 1));
}

/// Rules with one sequence, whose steps are in the two files of `write_log`.
fn steps() -> &'static Rules {
    use crate::sequences::tests::{invented, rule_file};
    invented(&[rule_file("sr", &["alpha", "beta"], &["host.id"], "30s")])
}

/// Another reader's writes to the store: `lines` of the log, each written by itself.
fn another_reads(conn: &mut Connection, root: &Path, rules: &'static Rules, lines: usize) {
    let mut other = Reader::load(conn, root).unwrap().with_rules(rules);
    for _ in 0..lines {
        other.relist(NOW, 1, |_, _| {});
        write_reader(conn, &mut other, NOW, false);
    }
}

#[test]
fn what_a_check_read_ahead_is_recorded_when_a_file_that_came_after_cannot_be_read() {
    use std::os::unix::fs::PermissionsExt;
    let root = installed("ahead-then-unread");
    write_at(&root, &named(0), &high(1), NOW - 100);
    let (_dir, mut conn) = store("ahead-then-unread-store");
    let reader = Reader::load(&conn, &root).unwrap();
    let ahead = reader.read_ahead(NOW, BATCH_BUDGET).unwrap();
    write_at(&root, &named(1), &high(2), NOW - 50);
    let path = root.join(LOG).join(named(1));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let out = checked(&mut conn, &root, ahead);
    assert_eq!((out.state, out.starts, out.opened), (FAILED, 1, 1));
    assert_eq!(record_rows(&conn).len(), 1);
}

#[test]
fn a_reading_ahead_takes_a_log_past_the_allowance_whole_and_stops_at_it_by_what_it_keeps() {
    // Lines that match nothing are not kept, so a log many times the allowance is read to its end,
    // marking its progress, or a slow one would look stalled. A match of a rule that raises keeps
    // its event, whose arguments here are many times its row: each about a folder of its own is
    // kept, and of many about one folder the first and the latest few.
    let (_dir, conn) = store("ahead-allowance-store");
    let ahead = |tag: &str, budget: u64, line: &dyn Fn(u64) -> String| {
        let root = installed(tag);
        for hour in 0..2 {
            let lines: String = (1..=100).map(|i| line(hour * 100 + i)).collect();
            assert!(lines.len() as u64 > budget);
            write_at(&root, &named(hour as u32), &lines, NOW - 200 + hour as i64);
        }
        let reader = Reader::load(&conn, &root).unwrap();
        reader.read_ahead(NOW, budget).unwrap()
    };
    let marks = crate::progress::Handle::new();
    crate::progress::set(&marks);
    let quiet = ahead("ahead-quiet", 32 << 10, &plain);
    crate::progress::clear(&marks);
    assert_eq!((quiet.more(), quiet.batch.tally.starts), (false, 200));
    // At the handle's own start and at the first line of each file.
    assert_eq!(marks.count(), 3);
    let long = installed("ahead-marks");
    let lines: String = (1..=MARK_EVERY + 1).map(plain).collect();
    write_at(&long, &named(0), &lines, NOW - 100);
    let reader = Reader::load(&conn, &long).unwrap();
    crate::progress::set(&marks);
    let quiet = reader.read_ahead(NOW, BATCH_BUDGET).unwrap();
    crate::progress::clear(&marks);
    assert_eq!(quiet.batch.tally.starts, MARK_EVERY as i64 + 1);
    assert_eq!(marks.count(), 5);

    let long = format!(r#""{}""#, "x".repeat(8 << 10));
    let one = |seq| high(seq).replace(r#"".""#, &long);
    let many = |seq| one(seq).replace("dev/site", &format!("dev/site{seq}"));
    let kept = ahead("ahead-many", 32 << 10, &many);
    assert!(kept.more());
    assert!((1..=4).contains(&kept.matched()), "{}", kept.matched());
    let kept = ahead("ahead-one", 256 << 10, &one);
    assert_eq!((kept.more(), kept.matched()), (false, 200));
}

/// Writes `text` over the log file `name` from its start, on the same inode.
fn write_again(root: &Path, name: &str, text: &str) {
    let path = root.join(LOG).join(name);
    let inode = std::fs::metadata(&path).unwrap().ino();
    let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.set_len(0).unwrap();
    write_at(root, name, text, NOW - 50);
    assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
}

#[test]
fn a_file_written_again_to_the_length_a_living_reader_read_is_read_from_its_start() {
    // Emptied and written again on the same inode between two looks of one reader, the check's
    // that read ahead or the watcher's: its line is as long as the one read, and raises.
    for watcher in [false, true] {
        let tag = format!("ahead-again-{watcher}");
        let root = installed(&tag);
        let quiet = plain(1).replace("--short", "--short...");
        assert_eq!(quiet.len(), high(2).len());
        write_at(&root, &named(0), &quiet, NOW - 100);
        let (_dir, mut conn) = store(&format!("{tag}-store"));
        let mut reader = Reader::load(&conn, &root).unwrap();
        if watcher {
            reader.relist(NOW, BATCH_BUDGET, |_, _| {});
            write_reader(&mut conn, &mut reader, NOW, true);
            write_again(&root, &named(0), &high(2));
            reader.relist(NOW, BATCH_BUDGET, |_, _| {});
            write_reader(&mut conn, &mut reader, NOW, true);
        } else {
            let ahead = reader.read_ahead(NOW, BATCH_BUDGET).unwrap();
            write_again(&root, &named(0), &high(2));
            checked(&mut conn, &root, ahead);
        }
        assert_eq!(record_rows(&conn).len(), 1, "{tag}");
        let findings: i64 = conn
            .query_row("SELECT COUNT(*) FROM finding", [], |r| r.get(0))
            .unwrap();
        assert_eq!(findings, 1, "{tag}");
    }
}
