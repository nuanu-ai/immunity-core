//! Promises of the sequences on the reader's path, on invented logs and invented rule files: the
//! same rows however the log is read, the shadow, a completion written with its steps, a step not
//! judged told, no finding and a verdict as for any match, and what it costs.

use super::*;
use crate::contract::v1;
use crate::sequences::tests::{L, created, invented, rule_file, start};

const NOW: i64 = 1_791_090_000;

/// A log file of the run of the collector started at `run`, of the hour `hour`.
fn file(run: u32, hour: u32) -> String {
    format!("exec-20261004T{run:02}0013-20261004T{hour:02}0000.jsonl")
}

/// A store of its own that holds this Mac, and a system root with the collector installed whose
/// log is empty, read once so that the store holds a conclusion and readings in parts write.
fn store(tag: &str) -> (crate::common::Scratch, crate::common::Scratch, Connection) {
    let dir = crate::common::Scratch::new(tag);
    let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    let mac =
        "INSERT INTO meta (key, value) VALUES ('machine', 'machine:mac'), ('machine_name', 'mac')";
    conn.execute_batch(mac).unwrap();
    let root = installed(&format!("seq-{tag}"));
    let mut r = Reader::load(&conn, &root).unwrap();
    r.relist(NOW, u64::MAX, |_, _| {});
    assert!(write(&mut conn, &mut r, true, true));
    (dir, root, conn)
}

/// One write of what `r` read since its last; false, with `r` reloaded, when another reader
/// wrote since `r` began, or when the write is not committed.
fn write(conn: &mut Connection, r: &mut Reader, conclude: bool, commit: bool) -> bool {
    let tx = conn.transaction().unwrap();
    crate::store::put_entity(&tx, "machine:mac").unwrap();
    let wrote = r
        .write(&tx, "events-1", "machine:mac", NOW, conclude)
        .unwrap();
    if wrote.is_some() && commit {
        tx.commit().unwrap();
        r.wrote();
        return true;
    }
    drop(tx);
    r.reload(conn).unwrap();
    false
}

/// A reader of the log under `root` from the store's frontier, with `rules`.
fn reader(conn: &Connection, root: &Path, rules: &'static Rules) -> Reader {
    Reader::load(conn, root).unwrap().with_rules(rules)
}

/// One reading of every whole line, written.
fn whole(conn: &mut Connection, root: &Path, rules: &'static Rules) {
    let mut r = reader(conn, root, rules);
    r.relist(NOW, u64::MAX, |_, _| {});
    assert!(write(conn, &mut r, true, true));
}

/// Every row of the record, each with its earlier events: the file and offset of its line, the
/// rule, whether it was not judged, and the steps' files and offsets.
fn recorded(conn: &Connection) -> Vec<String> {
    let mut q = conn
        .prepare(
            "SELECT f.name, r.offset, r.rule, r.not_judged IS NOT NULL,
                 (SELECT group_concat(s.file || ':' || s.offset, ' ' ORDER BY s.step)
                  FROM rule_step s WHERE s.seq = r.seq)
             FROM rule_line r JOIN event_file f ON f.id = r.file ORDER BY f.name, r.offset, r.rule",
        )
        .unwrap();
    q.query_map([], |r| {
        let steps: Option<String> = r.get(4)?;
        Ok(row(
            &r.get::<_, String>(0)?,
            r.get::<_, i64>(1)? as u64,
            &r.get::<_, String>(2)?,
            r.get(3)?,
            &steps.unwrap_or_default(),
        ))
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

fn row(file: &str, offset: u64, rule: &str, not_judged: bool, steps: &str) -> String {
    format!("{file}:{offset} {rule} not_judged={not_judged} [{steps}]")
}

/// The rows `immunity rules --over-log` would give, in the same words.
fn replayed(root: &Path, rules: &'static Rules) -> Vec<String> {
    let Replay::Read { matched, .. } = replay_with(root, NOW, rules) else {
        panic!("the log is read");
    };
    let mut rows: Vec<String> = (matched.order.iter())
        .map(|j| {
            let steps: Vec<String> = (j.steps.iter())
                .map(|p| format!("{}:{}", p.file, p.offset))
                .collect();
            row(
                &j.at.file,
                j.at.offset,
                &j.meta.name,
                j.not_judged,
                &steps.join(" "),
            )
        })
        .collect();
    rows.sort();
    rows
}

/// Writes these lines, each to its file, in order: where each line begins.
fn logged(root: &Path, lines: &[(String, String)]) -> Vec<u64> {
    let mut offsets = Vec::new();
    for (name, line) in lines {
        let path = root.join(LOG).join(name);
        offsets.push(std::fs::metadata(&path).map_or(0, |m| m.len()));
        write_at(root, name, &format!("{line}\n"), NOW - 60);
    }
    offsets
}

/// A seeded source of numbers for the random streams, so that a failure names its seed.
struct Random(u64);

impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// The sequence rules of the random streams: by name, steps, whether they are keyed by the
/// working directory (else by the one Mac), and the span in milliseconds.
const STREAM_RULES: [(&str, &[&str], bool, i64); 3] = [
    ("r1", &["a", "b"], true, 2_000),
    ("r2", &["a", "b", "c"], true, 3_000),
    ("r3", &["b", "b"], false, 1_000),
];

/// One event of a random stream: its file and offset, when it happened, its steps and its key.
struct Event {
    file: String,
    offset: u64,
    ms: i64,
    steps: Vec<&'static str>,
    key: &'static str,
}

/// What the rows of the sequence rules are, from the meaning alone: in the order of the log, an
/// event of a step takes, for its key, the newest sequence that reached the step before, and every
/// older one goes; a sequence spans from its first event's own time to its last's, at most the
/// rule's span; an event is taken for the later steps first; a time more
/// than τ before the latest is the clock set back, and nothing pending before it is joined. Every
/// pending sequence is kept in a list, none dropped.
fn naive(events: &[Event]) -> Vec<String> {
    let mut rows = Vec::new();
    for (name, steps, keyed, span) in STREAM_RULES {
        // By step reached and key, every pending sequence: its first time and its events.
        type Pending = (i64, Vec<usize>);
        let mut lists: BTreeMap<(usize, &str), Vec<Pending>> = BTreeMap::new();
        let mut clock = 0;
        for (i, e) in events.iter().enumerate() {
            if e.ms < clock - crate::sequences::TAU {
                (lists, clock) = (BTreeMap::new(), e.ms);
            }
            clock = clock.max(e.ms);
            let key = if keyed { e.key } else { "" };
            for k in (0..steps.len())
                .rev()
                .filter(|k| e.steps.contains(&steps[*k]))
            {
                let (first, mut seq) = match k {
                    0 => (e.ms, Vec::new()),
                    _ => match lists.get_mut(&(k - 1, key)).and_then(|l| {
                        let newest = l.pop();
                        l.clear();
                        newest
                    }) {
                        Some((first, seq)) if e.ms - first <= span => (first, seq),
                        _ => continue,
                    },
                };
                seq.push(i);
                if k + 1 == steps.len() {
                    let earlier: Vec<String> = (seq[..seq.len() - 1].iter())
                        .map(|j| format!("{}:{}", events[*j].file, events[*j].offset))
                        .collect();
                    let rule = format!("elastic:{name}");
                    rows.push(row(&e.file, e.offset, &rule, false, &earlier.join(" ")));
                } else {
                    lists.entry((k, key)).or_default().push((first, seq));
                }
            }
        }
    }
    // The rule whose first step reads the parent's arguments, never known here: a row marked
    // not judged at every event of that step.
    for e in events.iter().filter(|e| e.steps.contains(&"n")) {
        rows.push(row(&e.file, e.offset, "elastic:r4", true, ""));
    }
    rows.sort();
    rows
}

/// The rule of the random streams a step of which is never judged: `n, a` for the one Mac, where
/// `n` reads the arguments of a parent whose start is not in the log.
fn never_judged() -> String {
    rule_file("r4", &["n", "a"], &["host.id"], "2s").replace(
        "process.command_line|contains: ' n '",
        "process.command_line|contains: ' n '\n    process.parent.command_line: 'x'",
    )
}

/// A random stream of program starts over files of one run: times that go on, stand still, step
/// back, or now and then step back far, each start of some of the steps `a`, `b`, `c`, `n`, in one
/// of two folders.
fn stream(random: &mut Random) -> Vec<(String, String, i64, Vec<&'static str>, &'static str)> {
    let n = 30 + random.below(40);
    let (mut ms, mut hour) = (1_000, 0);
    let mut lines = Vec::new();
    for seq in 1..=n {
        ms = match random.below(30) {
            0..=2 => ms,
            3..=5 => (ms - 1 - random.below(900) as i64).max(0),
            6 => (ms - 2_000 - random.below(3_000) as i64).max(0),
            _ => ms + 1 + random.below(1_400) as i64,
        };
        hour += u32::from(random.below(15) == 0);
        let steps: Vec<&'static str> = (["a", "b", "c", "n"].into_iter())
            .filter(|_| random.below(3) == 0)
            .collect();
        let key = ["k", "j"][random.below(2) as usize];
        let line = start(seq, ms, &steps, key).line();
        lines.push((file(0, hour), line, ms, steps, key));
    }
    lines
}

#[test]
fn the_same_rows_however_the_log_is_read_and_as_the_meaning_gives_them() {
    // In one pass, in readings cut at random places, with the state built again at random places
    // by a restart or a reload, by two readers taking turns, and by `immunity rules --over-log`:
    // the same rows, the rows the meaning gives, and the same events counted in a shadow, steps
    // not judged among them. A failure names its seed.
    let files: Vec<String> = (STREAM_RULES.iter())
        .map(|(name, steps, keyed, span)| {
            let key = if *keyed {
                "process.working_directory"
            } else {
                "host.id"
            };
            rule_file(name, steps, &[key], &format!("{}s", span / 1000))
        })
        .chain([never_judged()])
        .collect();
    let rules = invented(&files);
    // Enough streams to meet every way of reading at many places, few enough to take seconds.
    const STREAMS: u64 = 40;
    for seed in 1..=STREAMS {
        let mut random = Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let lines = stream(&mut random);
        let (_d1, root, mut one) = store(&format!("rows-one-{seed}"));
        let pairs: Vec<(String, String)> = (lines.iter())
            .map(|(f, l, ..)| (f.clone(), l.clone()))
            .collect();
        let offsets = logged(&root, &pairs);
        let events: Vec<Event> = (lines.iter().zip(&offsets))
            .map(|((f, _, ms, steps, key), o)| Event {
                file: f.clone(),
                offset: *o,
                ms: *ms,
                steps: steps.clone(),
                key,
            })
            .collect();
        let meaning = naive(&events);
        whole(&mut one, &root, rules);
        let mut got = recorded(&one);
        got.sort();
        assert_eq!(got, meaning, "seed {seed}: one pass");
        assert_eq!(replayed(&root, rules), meaning, "seed {seed}: over the log");
        // The same log read again into a store of its own, in parts.
        let (_d2, _r2, mut parts) = store(&format!("rows-parts-{seed}"));
        let mut readers = [reader(&parts, &root, rules), reader(&parts, &root, rules)];
        let mut done = false;
        for _ in 0..10_000 {
            let i = random.below(2) as usize;
            match random.below(8) {
                0 => readers[i] = reader(&parts, &root, rules),
                1 => readers[i].reload(&parts).unwrap(),
                _ => {}
            }
            let r = &mut readers[i];
            r.relist(NOW, 1 + random.below(1_500), |_, _| {});
            let more = r.more();
            let commit = random.below(6) != 0;
            if write(&mut parts, r, !more, commit) && !more {
                done = true;
                break;
            }
        }
        assert!(
            done,
            "seed {seed}: a log of a few lines read in ten thousand steps"
        );
        let mut got = recorded(&parts);
        got.sort();
        assert_eq!(got, meaning, "seed {seed}: in parts");
        assert_eq!(
            shadowed(&parts),
            shadowed(&one),
            "seed {seed}: the shadow in parts"
        );
    }
}

/// The rule of the shadow's test: `a, b` for the one Mac, within 2 s, so the window and the shadow
/// are 3 s.
fn shadow_rules() -> &'static Rules {
    invented(&[rule_file("sh", &["a", "b"], &["host.id"], "2s")])
}

/// A log with every cause of a shadow, each line with whether it is judged in a shadow, by hand:
/// a shadow opens at the clock where its cause is read, or at the next time read when the cause
/// has no time of its own, and lasts 3 s.
fn shadowed_log(root: &Path) -> (usize, String) {
    let (a, b, c, d) = (file(0, 0), file(0, 1), file(0, 2), file(3, 3));
    let s = |seq, ms| start(seq, ms, &["a"], "k").line();
    let long = format!("{{\"x\":\"{}\"}}", "y".repeat(LINE));
    let lines: Vec<(&String, String, bool)> = vec![
        // The start of the log opens one at 0.
        (&a, s(1, 0), true),
        (&a, s(2, 2_000), true),
        (&a, s(3, 3_000), true),
        (&a, s(4, 3_001), false),
        (&a, created(1, 3_500, "x.txt", 904, 3_001), false),
        // A loss: the number 5 is missing.
        (&a, s(6, 10_000), true),
        (&a, s(7, 13_000), true),
        (&a, s(8, 13_001), false),
        // A line that cannot be read, with no time of its own: the shadow opens at the next time
        // read, 16,001, and every line is in it until then.
        (&a, "not a message".to_string(), false),
        (&a, s(9, 16_001), true),
        (&a, s(10, 16_002), true),
        // The clock set back by more than τ: what was pending goes, and one opens at 12,000.
        (&a, s(11, 12_000), true),
        (&a, s(12, 15_000), true),
        (&a, s(13, 15_001), false),
        // Back by less than τ: the clock stays at 15,001.
        (&a, s(14, 14_500), false),
        // A line too long to keep: the shadow opens at the next time read, 18,001.
        (&a, long, false),
        (&a, s(15, 18_001), true),
        (&a, s(16, 18_002), true),
        // The file of the next hour, deleted unread, held 17 and 18.
        (&b, s(17, 19_000), false),
        (&b, s(18, 19_500), false),
        (&c, s(19, 20_000), true),
        (&c, s(20, 23_001), false),
        // The filter's marker: the shadow opens at the next time read, 26,001.
        (&c, "{\"unreadable\":true}".to_string(), false),
        (&c, s(21, 26_001), true),
        (&c, s(22, 26_002), true),
        // A new run of the filter: the collector restarted, and one opens at 30,000.
        (&d, s(1, 30_000), true),
        (&d, created(5, 31_000, "y.txt", 901, 30_000), true),
        (&d, s(2, 33_001), false),
    ];
    let expected = lines.iter().filter(|(_, _, shadowed)| *shadowed).count();
    let pairs: Vec<(String, String)> = (lines.into_iter())
        .map(|(f, l, _)| (f.clone(), l))
        .collect();
    logged(root, &pairs);
    (expected, b)
}

/// The events judged in a shadow, as the store's totals hold them.
fn shadowed(conn: &Connection) -> i64 {
    totals(conn).unwrap()[COUNTS - 1]
}

#[test]
fn every_line_judged_in_a_shadow_counts_exactly_once_and_the_same_for_every_reader() {
    // After a loss, a restart, a line not read or too long, a file deleted unread, the clock set
    // back, and at the start of the log, a step of a sequence may be in what was lost: every event
    // judged for as long as the window counts, exactly those, whoever reads and however.
    let rules = shadow_rules();
    let (_d1, root, mut conn) = store("shadow-one");
    let (expected, deleted) = shadowed_log(&root);
    assert_eq!(expected, 16);
    std::fs::remove_file(root.join(LOG).join(&deleted)).unwrap();
    whole(&mut conn, &root, rules);
    assert_eq!(shadowed(&conn), 16);
    // Line by line, each by a reader that starts again, the file deleted once the readers listed
    // it.
    let (_d2, root, mut conn) = store("shadow-lines");
    let (_, deleted) = shadowed_log(&root);
    for n in 0..1_000 {
        let mut r = reader(&conn, &root, rules);
        r.relist(NOW, 1, |_, _| {});
        let more = r.more();
        assert!(write(&mut conn, &mut r, !more, true));
        if n == 3 {
            std::fs::remove_file(root.join(LOG).join(&deleted)).unwrap();
        }
        if !more {
            break;
        }
    }
    assert_eq!(shadowed(&conn), 16);
    // Without a sequence rule nothing is in a shadow.
    let (_d3, root, mut conn) = store("shadow-none");
    shadowed_log(&root);
    whole(&mut conn, &root, invented(&[]));
    assert_eq!(shadowed(&conn), 0);
}

/// `immunity matches --json` of the store at `store` under `root`, with `rules`, after `after`.
fn ask(rules: &Rules, store: &Path, root: &Path, after: Option<&str>) -> v1::Matches {
    let args = crate::matches::MatchesArgs {
        store: store.to_path_buf(),
        form: crate::answer::Form::Json,
        after: after.map(|p| (p.to_string(), crate::matches::Place::parse(p).unwrap())),
        limit: crate::matches::LIMIT,
        single: false,
        system_root: root.to_path_buf(),
    };
    crate::matches::read_with(rules, &args, NOW).ok().unwrap()
}

#[test]
fn an_answer_that_covers_a_line_judged_in_a_shadow_says_so_and_is_not_quiet_for_the_sequences() {
    let rules = shadow_rules();
    let (dir, root, mut conn) = store("shadow-answer");
    let (_, deleted) = shadowed_log(&root);
    std::fs::remove_file(root.join(LOG).join(deleted)).unwrap();
    whole(&mut conn, &root, rules);
    let answer = ask(rules, &dir.join("store.db"), &root, None);
    let evaluated = answer.evaluated.clone().unwrap();
    assert_eq!(evaluated.sequence_shadowed, 16);
    let text = crate::lists::matches(
        &answer,
        false,
        &crate::screen::Screen {
            terminal: false,
            colour: false,
            width: None,
        },
    );
    assert!(text.contains("16 events were judged where a step of a sequence may have been lost"));
    // The next answer covers no line in a shadow.
    let after = answer.continue_after.clone().unwrap();
    let next = ask(rules, &dir.join("store.db"), &root, Some(&after));
    assert_eq!(next.evaluated.unwrap().sequence_shadowed, 0);
}

#[test]
fn a_completion_and_its_steps_are_written_together_and_a_step_whose_file_left_is_gone() {
    // A completion's row and the rows of its earlier events are one write: none without the
    // other. They name a step's file by name and inode, so a step whose file left is read as
    // gone while the completion stays with its last event's file, and goes with it.
    let rules = invented(&[rule_file("tx", &["a", "b"], &["host.id"], "9s")]);
    let (dir, root, mut conn) = store("steps");
    let (f0, f1) = (file(0, 0), file(0, 1));
    logged(
        &root,
        &[
            (f0.clone(), start(1, 1_000, &["a"], "k").line()),
            (f1.clone(), start(2, 2_000, &["b"], "k").line()),
        ],
    );
    let mut r = reader(&conn, &root, rules);
    r.relist(NOW, u64::MAX, |_, _| {});
    assert!(!write(&mut conn, &mut r, true, false));
    let count = |conn: &Connection, table: &str| -> i64 {
        conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(
        (count(&conn, "rule_line"), count(&conn, "rule_step")),
        (0, 0)
    );
    whole(&mut conn, &root, rules);
    assert_eq!(
        recorded(&conn),
        [row(&f1, 0, "elastic:tx", false, &format!("{f0}:0"))]
    );
    let Replay::Read { matched, .. } = replay_with(&root, NOW, rules) else {
        panic!("the log is read");
    };
    assert_eq!(
        matched.rules["tx"].count, 1,
        "a completion is a match counted"
    );
    let store_db = dir.join("store.db");
    let given = ask(rules, &store_db, &root, None);
    let m = &given.matches[0];
    assert_eq!(m.rule.as_ref().unwrap().steps, 2);
    assert_eq!(m.steps.len(), 1);
    assert!(!m.steps[0].gone && m.steps[0].event.is_some());
    assert!(
        m.steps[0]
            .position
            .starts_with("20261004T000013-20261004T000000-")
    );
    std::fs::remove_file(root.join(LOG).join(&f0)).unwrap();
    whole(&mut conn, &root, rules);
    let given = ask(rules, &store_db, &root, None);
    let m = &given.matches[0];
    assert!(
        m.event.is_some(),
        "the completion stays with its last event"
    );
    assert!(m.steps[0].gone && m.steps[0].event.is_none());
    std::fs::remove_file(root.join(LOG).join(&f1)).unwrap();
    whole(&mut conn, &root, rules);
    assert_eq!(
        (count(&conn, "rule_line"), count(&conn, "rule_step")),
        (0, 0)
    );
}

#[test]
fn no_argument_reaches_the_record_of_a_step_or_the_state() {
    let rules = invented(&[rule_file("args", &["a", "b", "c"], &["host.id"], "9s")]);
    let (_dir, root, mut conn) = store("args");
    let secret = |l: L| {
        let mut l = l;
        l.args.push("--token=invented-secret".into());
        l.line()
    };
    logged(
        &root,
        &[
            (file(0, 0), secret(start(1, 1_000, &["a"], "k"))),
            (file(0, 0), secret(start(2, 2_000, &["b"], "k"))),
            (file(0, 0), secret(start(3, 3_000, &["c"], "k"))),
            (file(0, 0), secret(start(4, 4_000, &["a"], "k"))),
        ],
    );
    let mut r = reader(&conn, &root, rules);
    r.relist(NOW, u64::MAX, |_, _| {});
    assert_eq!(r.sequences.held().0, 1);
    assert!(!format!("{:?}", r.sequences).contains("invented-secret"));
    assert!(write(&mut conn, &mut r, true, true));
    let mut q = conn.prepare("SELECT * FROM rule_step").unwrap();
    let columns: Vec<String> = q.column_names().map(str::to_string).collect();
    assert_eq!(columns, ["seq", "step", "file", "inode", "offset", "line"]);
    let values: Vec<String> = q
        .query_map([], |r| {
            (0..6)
                .map(|i| {
                    r.get::<_, rusqlite::types::Value>(i)
                        .map(|v| format!("{v:?}"))
                })
                .collect::<rusqlite::Result<Vec<_>>>()
        })
        .unwrap()
        .map(|r| r.unwrap().join(" "))
        .collect();
    assert_eq!(values.len(), 2);
    assert!(
        values
            .iter()
            .all(|v| !v.contains("invented-secret") && !v.contains("run"))
    );
}

#[test]
fn a_step_not_judged_is_told_as_not_judged_and_never_a_silent_no_hit() {
    // The second step reads the parent's arguments, which are not known where the parent's own
    // start is not in the log: the start is not taken for the step, and the rule is told.
    let rule = rule_file("nj", &["a", "b"], &["host.id"], "9s").replace(
        "process.command_line|contains: ' b '",
        "process.command_line|contains: ' b '\n    process.parent.args: 'x'",
    );
    let rules = invented(&[rule]);
    let (dir, root, mut conn) = store("not-judged");
    logged(
        &root,
        &[
            (file(0, 0), start(1, 1_000, &["a"], "k").line()),
            (file(0, 0), start(2, 2_000, &["b"], "k").line()),
        ],
    );
    whole(&mut conn, &root, rules);
    let offset = start(1, 1_000, &["a"], "k").line().len() as u64 + 1;
    assert_eq!(
        recorded(&conn),
        [row(&file(0, 0), offset, "elastic:nj", true, "")]
    );
    let Replay::Read { matched, .. } = replay_with(&root, NOW, rules) else {
        panic!("the log is read");
    };
    assert!(
        !matched.rules.contains_key("nj"),
        "a start not judged is counted nowhere"
    );
    let answer = ask(rules, &dir.join("store.db"), &root, None);
    assert!(answer.matches.is_empty());
    assert_eq!(answer.not_judged.len(), 1);
    assert_eq!(answer.evaluated.unwrap().not_judged, 1);
    let why = v1::UnevaluatedReason::ParentNotKnown as i32;
    let told = answer.unevaluated.iter().find(|u| u.reason == why).unwrap();
    assert_eq!(told.name.as_deref(), Some("elastic:nj"));
}

#[test]
fn a_sequence_raises_no_finding_and_a_verdict_about_its_match_is_taken_as_for_any_match() {
    let rules = invented(&[rule_file("v", &["a", "b"], &["host.id"], "9s")]);
    let (dir, root, mut conn) = store("verdict");
    logged(
        &root,
        &[
            (file(0, 0), start(1, 1_000, &["a"], "k").line()),
            (file(0, 0), start(2, 2_000, &["b"], "k").line()),
        ],
    );
    whole(&mut conn, &root, rules);
    let findings = |conn: &Connection| -> i64 {
        conn.query_row("SELECT COUNT(*) FROM finding", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(findings(&conn), 0, "the rule is marked high");
    let store_db = dir.join("store.db");
    let answer = ask(rules, &store_db, &root, None);
    let m = &answer.matches[0];
    assert_eq!(m.raised, v1::Raised::NoFinding as i32);
    let store_id: String = conn
        .query_row("SELECT value FROM meta WHERE key = 'store_id'", [], |r| {
            r.get(0)
        })
        .unwrap();
    let verdict = serde_json::json!({
        "format": 1,
        "store_id": store_id,
        "match": { "position": m.position, "rule": "elastic:v" },
        "kind": "suspicious",
        "reason_text": "invented: the two steps are one attack",
        "case_text": "case-1",
        "severity": "high",
        "confidence": "medium",
    });
    let args = crate::verdict::VerdictArgs {
        store: store_db.clone(),
        form: crate::answer::Form::Json,
        system_root: root.to_path_buf(),
    };
    let bytes = verdict.to_string().into_bytes();
    let recorded = crate::verdict::taken(&args, &bytes, rules).ok().unwrap();
    assert!(!recorded.already_recorded);
    assert_eq!(findings(&conn), 1, "the verdict's own finding");
    let answer = ask(rules, &store_db, &root, None);
    assert_eq!(answer.matches[0].verdicts.as_ref().unwrap().suspicious, 1);
}

#[test]
fn an_answer_counts_the_earlier_events_of_a_sequence_toward_its_size() {
    // Two completions, each with an earlier event whose argument is `long` bytes: both in one
    // answer while their lines stay under `matches::BYTES`, one when its earlier event alone
    // reaches it.
    let rules = invented(&[rule_file("size", &["a", "b"], &["host.id"], "9s")]);
    let given = |tag: &str, long: usize| {
        let (dir, root, mut conn) = store(tag);
        let with = |l: L| {
            let mut l = l;
            l.args.push("x".repeat(long));
            l.line()
        };
        logged(
            &root,
            &[
                (file(0, 0), with(start(1, 1_000, &["a"], "k"))),
                (file(0, 0), start(2, 2_000, &["b"], "k").line()),
                (file(0, 0), with(start(3, 3_000, &["a"], "k"))),
                (file(0, 0), start(4, 4_000, &["b"], "k").line()),
            ],
        );
        whole(&mut conn, &root, rules);
        ask(rules, &dir.join("store.db"), &root, None).matches.len()
    };
    assert_eq!(given("size-small", 5_000), 2);
    assert_eq!(given("size-large", crate::matches::BYTES), 1);
}

#[test]
fn a_reader_placed_after_a_step_on_a_file_event_takes_it_up() {
    // The state a reader builds at its place holds a step on a file event before it, as the reader
    // that read the line made it.
    let rules = invented(&[rule_file("fs", &["f:a.txt", "b"], &["host.id"], "9s")]);
    let (_dir, root, mut conn) = store("file-step");
    let f = file(0, 0);
    let first = created(1, 1_000, "a.txt", 77, 500);
    logged(
        &root,
        &[
            (f.clone(), first.clone()),
            (f.clone(), start(1, 2_000, &["b"], "k").line()),
        ],
    );
    let mut r = reader(&conn, &root, rules);
    r.relist(NOW, 1, |_, _| {});
    assert!(write(&mut conn, &mut r, false, true));
    whole(&mut conn, &root, rules);
    let at = first.len() as u64 + 1;
    assert_eq!(
        recorded(&conn),
        [row(&f, at, "elastic:fs", false, &format!("{f}:0"))]
    );
}

#[test]
fn a_step_not_judged_when_the_state_is_built_again_opens_a_shadow_over_what_follows() {
    // The review's case: a live reader matched a step whose condition reads the parent's
    // arguments, the parent's file then left, and a reader that builds the state again cannot
    // judge the step. The completion it would have made is missing, and the line it would have
    // completed is judged in a shadow, not quiet.
    let rule = rule_file("rb", &["a", "b"], &["host.id"], "9s").replace(
        "process.command_line|contains: ' a '",
        "process.command_line|contains: ' a '\n    process.parent.command_line: 'x'",
    );
    let rules = invented(&[rule]);
    let (_dir, root, mut conn) = store("rebuilt");
    let (f0, f1) = (file(0, 0), file(0, 1));
    let mut parent = start(1, 500, &[], "k");
    parent.args = vec!["x".into()];
    let mut child = start(3, 20_000, &["a"], "k");
    child.parent = (parent.pid, parent.version);
    let lines = [
        (f0.clone(), parent.line()),
        (f1.clone(), start(2, 1_000, &[], "k").line()),
        (f1.clone(), child.line()),
        (f1.clone(), start(4, 21_000, &["b"], "k").line()),
    ];
    // One pass: the step is judged, and the sequence completes.
    let (_d, whole_root, mut one) = store("rebuilt-one");
    logged(&whole_root, &lines);
    whole(&mut one, &whole_root, rules);
    assert_eq!(recorded(&one).len(), 1);
    // A live reader that stops after the step, then the parent's file leaves.
    logged(&root, &lines);
    let mut r = reader(&conn, &root, rules);
    let upto = (lines[..3].iter())
        .map(|(_, l)| l.len() as u64 + 1)
        .sum::<u64>();
    r.relist(NOW, upto, |_, _| {});
    assert!(write(&mut conn, &mut r, false, true));
    let before = shadowed(&conn);
    std::fs::remove_file(root.join(LOG).join(&f0)).unwrap();
    whole(&mut conn, &root, rules);
    assert!(recorded(&conn).is_empty());
    assert_eq!(
        shadowed(&conn),
        before + 1,
        "the last line is judged in a shadow"
    );
}

#[test]
fn the_state_built_again_after_a_file_left_is_the_state_of_the_log_as_it_is() {
    // A memory of processes built again from the start of the log builds the state of the
    // sequences again with it: nothing pending from a line of a file that left stays.
    let steps = ["f:a.txt", "f:b.txt", "f:c.txt"];
    let rules = invented(&[rule_file("left", &steps, &["host.id"], "9s")]);
    let root = installed("seq-left");
    let (f0, f1) = (file(0, 0), file(0, 1));
    logged(
        &root,
        &[
            (f0.clone(), created(1, 1_000, "a.txt", 77, 500)),
            (f1.clone(), created(2, 1_100, "b.txt", 77, 500)),
        ],
    );
    let dir = root.join(LOG);
    let mut state = crate::sequences::State::default();
    let mut table = crate::parents::Table::default();
    let mut to_the_end = |state: &mut crate::sequences::State| {
        let (files, _) = list(&dir).unwrap();
        let k = files.len() - 1;
        let end = std::fs::metadata(dir.join(&files[k].name)).unwrap();
        let (window, from) = (rules.window(), None);
        let mut walk = Walk {
            state,
            rules,
            root: &root,
            window,
            from,
        };
        (table.place(&dir, &files, k, end.ino(), end.len(), &mut walk)).unwrap();
    };
    to_the_end(&mut state);
    assert_eq!(state.held().0, 1);
    std::fs::remove_file(dir.join(&f0)).unwrap();
    to_the_end(&mut state);
    assert_eq!(state.held().0, 0);
}

/// What one start costs to judge, the median over `lines`, in nanoseconds: its line parsed, the
/// rules asked, and with sequence rules the steps fed to the state.
fn median(rules: &'static Rules, lines: &[String]) -> u128 {
    let window = rules.window();
    let mut state = crate::sequences::State::default();
    let mut took: Vec<u128> = Vec::new();
    for (n, l) in lines.iter().enumerate() {
        let begun = std::time::Instant::now();
        let Ok(Line::Exec { start, .. }) = line(l.as_bytes()) else {
            panic!("a start");
        };
        let judged = rules.judge(&*start);
        if let Some(w) = window {
            state.begin(w, 1, &crate::sequences::facts(l.as_bytes()));
            let mut place = || crate::sequences::Place {
                file: "f".into(),
                inode: 1,
                offset: n as u64,
                line: line_hash(l.as_bytes()).into(),
            };
            let subject = Subject::Start(&start);
            state.steps(w, rules, &judged.steps, subject, None, &mut place);
        }
        took.push(begun.elapsed().as_nanos());
    }
    took.sort();
    took[took.len() / 2]
}

/// About twenty invented sequence rules, the longest spanning 60 s, one of which ends on a step
/// every start matches.
fn twenty() -> Vec<(&'static str, &'static str)> {
    let mut files = Vec::new();
    for i in 0..19 {
        let (a, b) = (format!("a{i}"), format!("b{i}"));
        let key = ["process.working_directory", "process.entity_id", "host.id"][i % 3];
        let span = format!("{}s", 5 + i * 3 % 56);
        files.push(rule_file(&format!("c{i}"), &[&a, &b], &[key], &span));
    }
    files.push(rule_file("every", &["a0", "*"], &["host.id"], "60s"));
    (files.into_iter().enumerate())
        .map(|(i, f)| {
            let name: &'static str = Box::leak(format!("cost-{i}.yml").into_boxed_str());
            (name, &*Box::leak(f.into_boxed_str()))
        })
        .collect()
}

#[test]
#[ignore = "a measure, run by hand in release: cargo test --release -- --ignored a_start_s_cost"]
fn a_start_s_cost_grows_by_less_than_a_third_and_the_walk_over_the_window_takes_under_1_s() {
    let with: &'static Rules = Box::leak(Box::new(Rules::shipped_and(
        crate::sequences::tests::SET,
        &twenty(),
    )));
    assert_eq!(with.window(), Some(61_000));
    // 20,000 starts at 300 a second, a few of steps, in five folders.
    let mut random = Random(0x5EED);
    let lines: Vec<String> = (1..=20_000u64)
        .map(|seq| {
            let step = format!("a{}", random.below(40));
            let steps: Vec<&str> = match random.below(4) {
                0 => vec![&step],
                _ => vec![],
            };
            let cwd = ["p", "q", "r", "s", "t"][random.below(5) as usize];
            start(seq, seq as i64 * 1_000 / 300, &steps, cwd).line()
        })
        .collect();
    let (before, after) = (median(Rules::shipped(), &lines), median(with, &lines));
    // The walk: 61 s of lines at 300 a second, every one in the window.
    let root = installed("seq-cost");
    let walked: Vec<(String, String)> = (lines[..61 * 300].iter())
        .map(|l| (file(0, 0), l.clone()))
        .collect();
    logged(&root, &walked);
    let dir = root.join(LOG);
    let (files, _) = list(&dir).unwrap();
    let end = std::fs::metadata(dir.join(&files[0].name)).unwrap();
    let mut state = crate::sequences::State::default();
    let mut walk = Walk {
        state: &mut state,
        rules: with,
        root: &root,
        window: with.window(),
        // A reader placed after the last line: every line walked is in the window before it.
        from: Some(0),
    };
    let begun = std::time::Instant::now();
    let mut table = crate::parents::Table::default();
    table
        .place(&dir, &files, 0, end.ino(), end.len(), &mut walk)
        .unwrap();
    let walk = begun.elapsed();
    println!(
        "a start's median: {before} ns without a sequence rule, {after} ns with twenty; \
         the walk over 61 s at 300 lines a second: {walk:?}"
    );
    assert!(after * 3 < before * 4, "{after} against {before}");
    // The design's threshold for the walk: an event reaches a finding in 1 to 2 s, and a reader
    // that builds the state again at its place must not take that time by itself.
    assert!(walk < std::time::Duration::from_secs(1), "{walk:?}");
}
