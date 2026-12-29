//! Promises of the sequences on the reader's path, on invented logs and invented rule files: the
//! same rows however the log is read, the shadow, a completion written with its steps, a step not
//! judged told, no finding and a verdict as for any match, and what it costs.

use super::*;
use crate::contract::v1;
use crate::sequences::tests::{L, created, invented, rule_file, start};

const NOW: i64 = 1_791_090_000;

/// A log file of the run of the collector started at `run`, of the hour `hour`.
pub(super) fn file(run: u32, hour: u32) -> String {
    format!("exec-20261004T{run:02}0013-20261004T{hour:02}0000.jsonl")
}

/// A store of its own that holds this Mac, and a system root with the collector installed whose
/// log is empty, read once so that the store holds a conclusion and readings in parts write.
pub(super) fn store(tag: &str) -> (crate::common::Scratch, crate::common::Scratch, Connection) {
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
pub(super) fn write(conn: &mut Connection, r: &mut Reader, conclude: bool, commit: bool) -> bool {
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
pub(super) fn reader(conn: &Connection, root: &Path, rules: &'static Rules) -> Reader {
    Reader::load(conn, root).unwrap().with_rules(rules)
}

/// One reading of every whole line, written.
pub(super) fn whole(conn: &mut Connection, root: &Path, rules: &'static Rules) {
    let mut r = reader(conn, root, rules);
    for _ in 0..32 {
        r.relist(NOW, u64::MAX, |_, _| {});
        let more = r.more();
        assert!(write(conn, &mut r, !more, true));
        if !more {
            return;
        }
    }
    panic!("reader did not finish within 32 passes");
}

/// Every row of the record, each with its earlier events: the file and offset of its line, the
/// rule, and the steps' files and offsets.
pub(super) fn recorded(conn: &Connection) -> Vec<String> {
    let mut q = conn
        .prepare(
            "SELECT f.name, r.offset, r.rule,
                 (SELECT group_concat(s.file || ':' || s.offset, ' ' ORDER BY s.step)
                  FROM rule_step s WHERE s.seq = r.seq)
             FROM rule_line r JOIN event_file f ON f.id = r.file ORDER BY f.name, r.offset, r.rule",
        )
        .unwrap();
    q.query_map([], |r| {
        let steps: Option<String> = r.get(3)?;
        Ok(row(
            &r.get::<_, String>(0)?,
            r.get::<_, i64>(1)? as u64,
            &r.get::<_, String>(2)?,
            &steps.unwrap_or_default(),
        ))
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

pub(super) fn row(file: &str, offset: u64, rule: &str, steps: &str) -> String {
    format!("{file}:{offset} {rule} [{steps}]")
}

/// How many events of the log each rule could not judge, as `immunity rules --over-log` counts
/// them.
pub(super) fn not_judged_by(root: &Path, rules: &'static Rules) -> BTreeMap<&'static str, u64> {
    let Replay::Read { not_judged, .. } = replay_with(root, NOW, rules) else {
        panic!("the log is read");
    };
    (not_judged.into_iter())
        .map(|(rule, (_, n))| (rule, n.rows()))
        .collect()
}

/// The rows `immunity rules --over-log` would give, in the same words.
fn replayed(root: &Path, rules: &'static Rules) -> Vec<String> {
    let mut rows: Vec<String> = (replay_rows(root, NOW, rules).iter())
        .map(|j| {
            let steps: Vec<String> = (j.steps.iter())
                .map(|p| format!("{}:{}", p.file, p.offset))
                .collect();
            row(&j.at.file, j.at.offset, &j.meta.name, &steps.join(" "))
        })
        .collect();
    rows.sort();
    rows
}

/// Writes these lines, each to its file, in order: where each line begins.
pub(super) fn logged(root: &Path, lines: &[(String, String)]) -> Vec<u64> {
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
/// working directory (else by the one Mac), and the span in milliseconds. Spans range from 1 s to
/// 12 s so short-span entries expire and are swept between pieces while long-span ones stay live.
const STREAM_RULES: [(&str, &[&str], bool, i64); 3] = [
    ("r1", &["a", "b"], true, 2_000),
    ("r2", &["a", "b", "c"], true, 12_000),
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
/// rule's span and no less than nothing; an event is taken for the later steps first; a time more
/// than τ before the latest is the clock set back, and nothing pending before it is joined. Every
/// pending sequence is kept in a list, none dropped. With the rows, each rule's completions in the
/// order of the log, each its events by their place in `events`, and how many events the rule whose
/// first step reads the parent's arguments, never known here, could not judge: every one of that
/// step.
fn naive(events: &[Event]) -> (Vec<String>, BTreeMap<String, Vec<Vec<usize>>>, usize) {
    let (mut rows, mut completed) = (Vec::new(), BTreeMap::new());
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
                    // One that began after this event is left to a later one.
                    _ => match (lists.get_mut(&(k - 1, key)))
                        .filter(|l| l.last().is_some_and(|(first, _)| *first <= e.ms))
                        .and_then(|l| {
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
                    rows.push(row(&e.file, e.offset, &rule, &earlier.join(" ")));
                    completed.entry(rule).or_insert_with(Vec::new).push(seq);
                } else {
                    lists.entry((k, key)).or_default().push((first, seq));
                }
            }
        }
    }
    let not_judged = events.iter().filter(|e| e.steps.contains(&"n")).count();
    rows.sort();
    (rows, completed, not_judged)
}

/// What a finding of each rule should keep of `completed` (`naive`): how many completions, and of
/// them the first and the latest `EVIDENCE`, oldest first, each its events' process ids in step
/// order, the stream's `n`-th line being the start of pid 900 + `n`.
fn kept_of(completed: &BTreeMap<String, Vec<Vec<usize>>>) -> BTreeMap<String, Kept> {
    let pid = |i: &usize| 901 + *i as i64;
    (completed.iter())
        .map(|(rule, all)| {
            let latest = all.len().saturating_sub(EVIDENCE);
            let kept = (all.iter().enumerate())
                .filter(|(n, _)| *n == 0 || *n >= latest)
                .map(|(_, events)| events.iter().map(pid).collect())
                .collect();
            (rule.clone(), (all.len() as i64, kept))
        })
        .collect()
}

/// A finding's count, and the process ids of the events of each occurrence it keeps.
type Kept = (i64, Vec<Vec<i64>>);

/// What each finding of a published rule keeps in the store, by its rule: its count, and its
/// occurrences oldest first, each its program starts' process ids by step.
fn kept(conn: &Connection) -> BTreeMap<String, Kept> {
    let mut q = conn
        .prepare(
            "SELECT f.rule, c.matches, e.occurrence, e.pid FROM finding f
             JOIN rule_finding c ON c.finding = f.id JOIN rule_evidence e ON e.finding = f.id
             ORDER BY f.rule, IFNULL(e.occurrence, e.rowid), e.step",
        )
        .unwrap();
    let mut out: BTreeMap<String, (Kept, Option<i64>)> = BTreeMap::new();
    let rows = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)));
    for r in rows.unwrap() {
        let (rule, count, occurrence, pid): (String, i64, Option<i64>, i64) = r.unwrap();
        let ((n, kept), last) = out.entry(rule).or_default();
        *n = count;
        if kept.is_empty() || *last != occurrence {
            kept.push(Vec::new());
        }
        kept.last_mut().unwrap().push(pid);
        *last = occurrence;
    }
    out.into_iter()
        .map(|(rule, (kept, _))| (rule, kept))
        .collect()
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
fn the_same_rows_and_findings_however_the_log_is_read_and_as_the_meaning_gives_them() {
    // In one pass, in readings cut at random places, with the state built again at random places
    // by a restart or a reload, by two readers taking turns, and by `immunity rules --over-log`:
    // the same rows, the rows the meaning gives, each step not judged counted once, a write that
    // failed and a reader another overtook adding none, and the same events counted in a shadow;
    // and in the store the same findings, each with its count and the events of its first and
    // latest completions. A failure names its seed.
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
        let (meaning, completed, not_judged) = naive(&events);
        let not_judged = [not_judged as i64, 0, 0, 0];
        let evidence = kept_of(&completed);
        whole(&mut one, &root, rules);
        let mut got = recorded(&one);
        got.sort();
        assert_eq!(got, meaning, "seed {seed}: one pass");
        assert_eq!(
            kept(&one),
            evidence,
            "seed {seed}: the findings in one pass"
        );
        assert_eq!(replayed(&root, rules), meaning, "seed {seed}: over the log");
        assert_eq!(crate::events::not_judged(&one), not_judged, "seed {seed}");
        let by_rule: u64 = not_judged_by(&root, rules).values().sum();
        assert_eq!(by_rule as i64, not_judged[0], "seed {seed}");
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
            crate::events::not_judged(&parts),
            not_judged,
            "seed {seed}: in parts"
        );
        assert_eq!(kept(&parts), evidence, "seed {seed}: the findings in parts");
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
pub(super) fn shadowed(conn: &Connection) -> i64 {
    totals(conn).unwrap()[SHADOWED]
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
pub(super) fn ask(rules: &Rules, store: &Path, root: &Path, after: Option<&str>) -> v1::Matches {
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
    assert!(text.contains("  Sequences    16 events were read and judged by every rule"));
    // The next answer covers no line in a shadow.
    let after = answer.continue_after.clone().unwrap();
    let next = ask(rules, &dir.join("store.db"), &root, Some(&after));
    assert_eq!(next.evaluated.unwrap().sequence_shadowed, 0);
}

#[test]
fn an_earlier_step_names_its_own_checkout_in_the_match_and_the_occurrence() {
    let rules = invented(&[rule_file("projects", &["a", "b"], &["host.id"], "9s")]);
    let (dir, root, mut conn) = store("step-projects");
    logged(
        &root,
        &[
            (file(0, 0), start(1, 1_000, &["a"], "shop/src").line()),
            (file(0, 0), start(2, 2_000, &["b"], "other").line()),
        ],
    );
    whole(&mut conn, &root, rules);
    let id = "checkout:machine:mac//Users/example/shop";
    let tx = conn.transaction().unwrap();
    crate::store::put_entity(&tx, id).unwrap();
    tx.execute(
        "INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind,
                                source_ref, basis, observed_at, run_id)
         VALUES ('live', ?1, 'located_on', 'machine:mac', 'checkouts', 'machine:mac',
                 'checkouts under the home folder', 's', 'observed', 1, 'r1')",
        [id],
    )
    .unwrap();
    tx.commit().unwrap();
    let project = |event: &v1::Event| match &event.body {
        Some(v1::event::Body::ProgramStart(s)) => s.working_directory_checkout_id_text.clone(),
        other => panic!("{other:?}"),
    };
    let given = ask(rules, &dir.join("store.db"), &root, None);
    let m = &given.matches[0];
    assert_eq!(
        project(m.steps[0].event.as_ref().unwrap()).as_deref(),
        Some(id)
    );
    assert_eq!(project(m.event.as_ref().unwrap()), None);
    let (_, evidence) = finding_of(&conn, rules, "elastic:projects").unwrap();
    let first = evidence.occurrences[0].steps[0].event.as_ref().unwrap();
    assert_eq!(project(first).as_deref(), Some(id));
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
        [row(&f1, 0, "elastic:tx", &format!("{f0}:0"))]
    );
    let Replay::Read { matched, .. } = replay_with(&root, NOW, rules) else {
        panic!("the log is read");
    };
    assert_eq!(matched["tx"].1, 1, "a completion is a match counted");
    let store_db = dir.join("store.db");
    let given = ask(rules, &store_db, &root, None);
    let m = &given.matches[0];
    assert_eq!(m.rule.as_ref().unwrap().steps, 2);
    assert_eq!(m.steps.len(), 1);
    assert!(!m.steps[0].gone && m.steps[0].event.is_some());
    let step_inst = match m.steps[0].event.as_ref().and_then(|e| e.body.as_ref()) {
        Some(v1::event::Body::ProgramStart(s)) => {
            s.process.as_ref().and_then(|p| p.instance.clone())
        }
        other => panic!("{other:?}"),
    };
    let match_inst = match m.event.as_ref().and_then(|e| e.body.as_ref()) {
        Some(v1::event::Body::ProgramStart(s)) => {
            s.process.as_ref().and_then(|p| p.instance.clone())
        }
        other => panic!("{other:?}"),
    };
    assert!(step_inst.is_some() && match_inst.is_some() && step_inst != match_inst);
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
    assert!(recorded(&conn).is_empty());
    assert_eq!(not_judged_by(&root, rules), [("elastic:nj", 1)].into());
    let Replay::Read { matched, .. } = replay_with(&root, NOW, rules) else {
        panic!("the log is read");
    };
    assert!(
        !matched.contains_key("nj"),
        "a start not judged is counted nowhere"
    );
    let answer = ask(rules, &dir.join("store.db"), &root, None);
    assert!(answer.matches.is_empty());
    let one = v1::NotJudgedCount {
        reason: v1::NotJudgedReason::ParentNotKnown as i32,
        count: 1,
    };
    assert_eq!(answer.evaluated.unwrap().not_judged_by_reason, [one]);
}

#[test]
fn a_rule_alone_and_a_sequence_that_could_not_judge_one_event_are_each_counted_once() {
    // Both steps of the sequence are the one start, and neither is judged.
    let parent = "    process.parent.args: 'x'";
    let seq = rule_file("both", &["a", "b"], &["host.id"], "9s");
    let seq = ["a", "b"].iter().fold(seq, |text, step| {
        let sel = format!("process.command_line|contains: ' {step} '");
        assert_eq!(text.matches(&sel).count(), 1);
        text.replace(&sel, &format!("{sel}\n{parent}"))
    });
    let alone = format!(
        "title: Invented alone\nid: alone\nstatus: test\nlevel: high\n\
         logsource: {{\"product\": \"macos\", \"category\": \"process_creation\"}}\n\
         detection:\n  sel:\n{parent}\n  condition: sel\n{}",
        crate::sigma::testing::record_of(&crate::sigma::ELASTIC, "\"high\"", "")
    );
    let rules = invented(&[seq, alone]);
    let (_dir, root, mut conn) = store("both-sources");
    logged(
        &root,
        &[(file(0, 0), start(1, 1_000, &["a", "b"], "k").line())],
    );
    whole(&mut conn, &root, rules);
    assert_eq!(crate::events::not_judged(&conn), [2, 0, 0, 0]);
    assert_eq!(
        not_judged_by(&root, rules),
        [("elastic:alone", 1), ("elastic:both", 1)].into()
    );
}

/// The finding of the rule `name` under `rules`, by its id, with what it rests on as
/// `immunity finding` gives it; `None` when there is none.
pub(super) fn finding_of(
    conn: &Connection,
    rules: &'static Rules,
    name: &str,
) -> Option<(String, v1::PublishedRuleMatched)> {
    let id: String = conn
        .query_row("SELECT id FROM finding WHERE rule = ?1", [name], |r| {
            r.get(0)
        })
        .optional()
        .unwrap()?;
    let l = rules.by_name(name).unwrap();
    let checkouts = crate::matches::checkouts(conn).unwrap();
    let found = crate::findings::all(conn, 0).unwrap();
    let one = found.iter().filter(|f| f.id == id);
    let rests = crate::finding_answer::Rests::of(conn, one, &checkouts).unwrap();
    let given = crate::finding_answer::published(conn, &id, l, rests.events(&id)).unwrap();
    Some((id, given.unwrap()))
}

/// The process id of a program start as an answer gives it.
fn pid(e: &v1::Event) -> i64 {
    match &e.body {
        Some(v1::event::Body::ProgramStart(s)) => s.process.as_ref().unwrap().pid.unwrap(),
        other => panic!("{other:?}"),
    }
}

/// The process ids of an occurrence's steps, a step that left as 0.
fn pids(o: &v1::Occurrence) -> Vec<i64> {
    (o.steps.iter())
        .map(|s| {
            assert_eq!(s.gone, s.event.is_none());
            s.event.as_ref().map_or(0, pid)
        })
        .collect()
}

/// A count of the rows of `table`.
fn rows_of(conn: &Connection, table: &str) -> i64 {
    conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

/// The rule file `rule_file` makes, at `level` in place of high.
fn at_level(file: String, level: &str) -> String {
    file.replace("level: \"high\"", &format!("level: \"{level}\""))
        .replace(
            "\"severity\": \"high\"",
            &format!("\"severity\": \"{level}\""),
        )
}

#[test]
fn a_high_sequence_raises_one_finding_at_its_first_completion_in_its_transaction_and_a_lower_one_or_one_with_no_level_none()
 {
    let lines = |from: u64| {
        [
            (
                file(0, 0),
                start(from, from as i64 * 1_000, &["a"], "k").line(),
            ),
            (
                file(0, 0),
                start(from + 1, from as i64 * 1_000 + 500, &["b"], "k").line(),
            ),
        ]
    };
    let rules = invented(&[rule_file("hi", &["a", "b"], &["host.id"], "9s")]);
    let (dir, root, mut conn) = store("raise-high");
    logged(&root, &lines(1));
    // A write not committed raised nothing.
    let mut r = reader(&conn, &root, rules);
    r.relist(NOW, u64::MAX, |_, _| {});
    assert!(!write(&mut conn, &mut r, true, false));
    assert_eq!(rows_of(&conn, "finding"), 0);
    whole(&mut conn, &root, rules);
    let (id, given) = finding_of(&conn, rules, "elastic:hi").unwrap();
    assert_eq!(given.matches, Some(1));
    let answer = ask(rules, &dir.join("store.db"), &root, None);
    let m = &answer.matches[0];
    assert_eq!(m.raised, v1::Raised::Finding as i32);
    assert_eq!(m.findings[0].id, id);
    assert!(
        !answer.evaluated.as_ref().unwrap().gone,
        "a completion recorded is never told as gone"
    );
    // A later completion adds to it.
    logged(&root, &lines(3));
    whole(&mut conn, &root, rules);
    assert_eq!(rows_of(&conn, "finding"), 1);
    assert_eq!(
        finding_of(&conn, rules, "elastic:hi").unwrap().1.matches,
        Some(2)
    );
    // Below high, and with no level stated, it is counted and handed over, and raises nothing.
    let medium = at_level(rule_file("lo", &["a", "b"], &["host.id"], "9s"), "medium");
    let mut none = Rules::load_as(
        crate::sequences::tests::SET,
        &[(
            "none.yml",
            &*Box::leak(rule_file("no", &["a", "b"], &["host.id"], "9s").into_boxed_str()),
        )],
    );
    none.rules[0].meta.as_mut().unwrap().level = None;
    let none: &'static Rules = Box::leak(Box::new(none));
    for (rules, raised) in [
        (invented(&[medium]), v1::Raised::BelowHigh),
        (none, v1::Raised::LevelNotStated),
    ] {
        let (dir, root, mut conn) = store(&format!("raise-{}", raised as i32));
        logged(&root, &lines(1));
        whole(&mut conn, &root, rules);
        assert_eq!(rows_of(&conn, "finding"), 0);
        assert_eq!(rows_of(&conn, "rule_evidence"), 0);
        let answer = ask(rules, &dir.join("store.db"), &root, None);
        assert_eq!(answer.matches.len(), 1);
        assert_eq!(answer.matches[0].raised, raised as i32);
    }
}

#[test]
fn a_finding_keeps_every_step_of_its_first_and_latest_five_completions_in_step_order_and_counts_completions()
 {
    let rules = invented(&[rule_file("ev", &["a", "b", "c"], &["host.id"], "9s")]);
    let (_dir, root, mut conn) = store("evidence");
    // Eight completions, each of three starts 1 s apart, ten seconds after the one before; the
    // first four read in one write and the rest in another.
    let completion = |i: u64| -> Vec<(String, String)> {
        (0..3)
            .map(|k| {
                let seq = 1 + 3 * i + k;
                let at = 10_000 * i as i64 + 1_000 * k as i64;
                (
                    file(0, 0),
                    start(seq, at, &[["a", "b", "c"][k as usize]], "k").line(),
                )
            })
            .collect()
    };
    for part in [0..4, 4..8] {
        logged(&root, &part.flat_map(completion).collect::<Vec<_>>());
        whole(&mut conn, &root, rules);
    }
    let (_, given) = finding_of(&conn, rules, "elastic:ev").unwrap();
    assert_eq!(given.matches, Some(8), "the count is of completions");
    let pids_of = |i: i64| vec![901 + 3 * i, 902 + 3 * i, 903 + 3 * i];
    let kept: Vec<Vec<i64>> = given.occurrences.iter().map(pids).collect();
    // The one that raised the finding, then the latest five, newest first.
    let wanted: Vec<Vec<i64>> = [0, 7, 6, 5, 4, 3].into_iter().map(pids_of).collect();
    assert_eq!(kept, wanted);
    let last: Vec<i64> = given.events.iter().map(pid).collect();
    assert_eq!(last, wanted.iter().map(|o| o[2]).collect::<Vec<_>>());
    assert_eq!(rows_of(&conn, "rule_evidence"), 18);
}

#[test]
fn a_sequence_of_a_file_event_then_a_start_keeps_each_completion_whole_and_in_step_order_across_both_kinds()
 {
    // Seven completions of "a file created, then a program started": the first and the latest
    // five are kept, each with its file event and its start, whichever table holds each.
    let rules = invented(&[rule_file("mix", &["f:a.txt", "b"], &["host.id"], "9s")]);
    let (_dir, root, mut conn) = store("mixed");
    let lines: Vec<(String, String)> = (0..7)
        .flat_map(|i: u64| {
            let at = 10_000 * i as i64 + 1_000;
            [
                (file(0, 0), created(1 + i, at, "a.txt", 77, 500)),
                (file(0, 0), start(1 + i, at + 1_000, &["b"], "k").line()),
            ]
        })
        .collect();
    logged(&root, &lines);
    whole(&mut conn, &root, rules);
    let (_, given) = finding_of(&conn, rules, "elastic:mix").unwrap();
    assert_eq!(given.matches, Some(7));
    let shape: Vec<(bool, i64)> = (given.occurrences.iter())
        .map(|o| {
            assert_eq!(o.steps.len(), 2);
            let file = matches!(
                o.steps[0].event.as_ref().and_then(|e| e.body.as_ref()),
                Some(v1::event::Body::FileEvent(_))
            );
            (file, pid(o.steps[1].event.as_ref().unwrap()))
        })
        .collect();
    let wanted: Vec<(bool, i64)> = [0, 6, 5, 4, 3, 2].map(|i| (true, 901 + i)).to_vec();
    assert_eq!(shape, wanted);
    let rows = ["rule_evidence", "rule_file_evidence"].map(|t| rows_of(&conn, t));
    assert_eq!(rows, [6, 6]);
}

#[test]
fn a_step_whose_line_left_or_holds_another_line_is_kept_as_gone_and_the_occurrence_and_finding_stand()
 {
    let rules = invented(&[rule_file("gone", &["a", "b"], &["host.id"], "9s")]);
    let (f0, f1) = (file(0, 0), file(0, 1));
    let a = start(1, 1_000, &["a"], "k").line();
    let left: fn(&Path, &str, &str) = |root, f0, _| {
        std::fs::remove_file(root.join(LOG).join(f0)).unwrap();
    };
    // The same length, another line, in the same file.
    let rewritten: fn(&Path, &str, &str) = |root, f0, a| {
        let other = a.replace("\"a\"", "\"z\"");
        assert!(other != a && other.len() == a.len());
        std::fs::write(root.join(LOG).join(f0), format!("{other}\n")).unwrap();
    };
    for (tag, between) in [("left", left), ("rewritten", rewritten)] {
        let (_dir, root, mut conn) = store(&format!("gone-{tag}"));
        logged(
            &root,
            &[
                (f0.clone(), a.clone()),
                (f1.clone(), start(2, 2_000, &["b"], "k").line()),
            ],
        );
        // The completion is read, then its earlier step's line goes before it is recorded.
        let mut r = reader(&conn, &root, rules);
        r.relist(NOW, u64::MAX, |_, _| {});
        assert!(write(&mut conn, &mut r, false, true), "{tag}");
        r.relist(NOW, u64::MAX, |_, _| {});
        between(&root, &f0, &a);
        assert!(write(&mut conn, &mut r, true, true), "{tag}");
        let (_, given) = finding_of(&conn, rules, "elastic:gone").unwrap();
        assert_eq!(given.matches, Some(1), "{tag}");
        assert_eq!(given.occurrences.len(), 1, "{tag}");
        assert_eq!(pids(&given.occurrences[0]), [0, 902], "{tag}");
        assert_eq!(rows_of(&conn, "rule_evidence"), 1, "{tag}");
    }
}

#[test]
fn a_completion_whose_file_left_before_its_write_keeps_its_occurrence_under_a_number_no_row_holds()
{
    // Matches read in a file that left before they were written are not recorded, and what they
    // raise stays: the occurrence is told by a number of the record that no row holds.
    let rules = invented(&[rule_file("drop", &["a", "b"], &["host.id"], "9s")]);
    let (_dir, root, mut conn) = store("dropped");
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
    assert!(write(&mut conn, &mut r, false, true));
    r.relist(NOW, u64::MAX, |_, _| {});
    std::fs::remove_file(root.join(LOG).join(&f1)).unwrap();
    r.relist(NOW, u64::MAX, |_, _| {});
    assert!(write(&mut conn, &mut r, true, true));
    assert_eq!(rows_of(&conn, "rule_line"), 0);
    let (_, given) = finding_of(&conn, rules, "elastic:drop").unwrap();
    assert_eq!(pids(&given.occurrences[0]), [901, 902]);
    let (occurrence, removed): (i64, i64) = conn
        .query_row(
            "SELECT MAX(e.occurrence), (SELECT removed_seq FROM event_level) FROM rule_evidence e",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(occurrence, removed, "a number given as gone");
}

#[test]
fn a_step_s_file_there_and_unreadable_when_the_completion_is_recorded_fails_the_write_with_why() {
    use std::os::unix::fs::PermissionsExt;
    let rules = invented(&[rule_file("unread", &["a", "b"], &["host.id"], "9s")]);
    let (_dir, root, mut conn) = store("unreadable-step");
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
    assert!(write(&mut conn, &mut r, false, true));
    r.relist(NOW, u64::MAX, |_, _| {});
    let path = root.join(LOG).join(&f0);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let tx = conn.transaction().unwrap();
    crate::store::put_entity(&tx, "machine:mac").unwrap();
    let failed = r.write(&tx, "events-1", "machine:mac", NOW, true);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let why = failed.err().map(|e| e.to_string()).unwrap_or_default();
    assert!(why.contains(&f0), "{why}");
}

/// Two raising sequences, `A, B` over files created and `E, F` over program starts, read by one
/// reader: `committed` is read and written, the parent in the first file and the reader standing in
/// the second, then `then` is logged after it, there or in a later file, and read while the first
/// file cannot be read, so the start `F` that may complete `E, F` stops the reading when its
/// parent's line is read again: the look fails, or leaves `F`'s file out when it read a file
/// before it. Once the file can be read the same reader reads again.
fn stopped_then_read_again(
    tag: &str,
    committed: &[(String, String)],
    then: &[(String, String)],
) -> (crate::common::Scratch, Connection, &'static Rules) {
    use std::os::unix::fs::PermissionsExt;
    let rules = invented(&[
        rule_file("ab", &["f:a.txt", "f:b.txt"], &["host.id"], "9s"),
        rule_file("ef", &["e", "f"], &["host.id"], "9s"),
    ]);
    let (dir, root, mut conn) = store(tag);
    logged(&root, committed);
    let mut r = reader(&conn, &root, rules);
    for step in 0..32 {
        r.relist(NOW, u64::MAX, |_, _| {});
        let more = r.more();
        assert!(write(&mut conn, &mut r, !more, true));
        if !more {
            break;
        }
        assert!(step < 31, "reader did not finish");
    }
    logged(&root, then);
    let path = root.join(LOG).join(file(0, 0));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let mut stopped = false;
    for step in 0..32 {
        r.relist(NOW, u64::MAX, |_, _| {});
        if matches!(r.found, Found::Failed(..)) {
            stopped = true;
            assert!(write(&mut conn, &mut r, true, true));
            break;
        }
        let more = r.more();
        assert!(write(&mut conn, &mut r, !more, true));
        if !more {
            break;
        }
        assert!(step < 31, "reader did not finish");
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(stopped, "{:?}", r.found);
    for step in 0..32 {
        r.relist(NOW, u64::MAX, |_, _| {});
        assert!(matches!(r.found, Found::Read), "{:?}", r.found);
        let more = r.more();
        assert!(write(&mut conn, &mut r, !more, true));
        if !more {
            break;
        }
        assert!(step < 31, "reader did not finish");
    }
    (dir, conn, rules)
}

/// The parent every start of `stopped_then_read_again` has, and a start `F` of it.
fn parent_and_f(seq: u64, ms: i64) -> (String, String) {
    let parent = start(1, 1_900, &[], "k");
    let mut f = start(seq, ms, &["f"], "k");
    f.parent = (parent.pid, parent.version);
    (parent.line(), f.line())
}

#[test]
fn after_a_look_that_stopped_part_way_the_retry_raises_no_finding_for_a_step_read_before_the_one_it_follows()
 {
    // B, A, F after the parent: what the look that stopped at F took in of A is not pending when
    // B is read again, so B completes nothing. Every line is within τ of the others, so no clock
    // is taken for set back, which would drop what is pending by itself.
    let (parent, f) = parent_and_f(3, 2_400);
    let (f0, f1) = (file(0, 0), file(0, 1));
    let other = start(2, 2_100, &["x"], "k").line();
    let (_dir, conn, rules) = stopped_then_read_again(
        "stopped-early",
        &[(f0, parent), (f1.clone(), other)],
        &[
            (f1.clone(), created(1, 2_200, "b.txt", 77, 500)),
            (f1.clone(), created(2, 2_300, "a.txt", 77, 500)),
            (f1, f),
        ],
    );
    assert_eq!(finding_of(&conn, rules, "elastic:ab"), None);
    assert_eq!(rows_of(&conn, "finding"), 0);
    assert_eq!(rows_of(&conn, "rule_line"), 0);
    // The same with no program start in the log, which the walk would take in again as a restart
    // of the collector and clear the state by itself, and the stop at a line of another schema,
    // written over before the retry.
    let (_dir, root, mut conn) = store("stopped-schema");
    let f0 = file(0, 0);
    let first = created(1, 2_000, "c.txt", 77, 500);
    logged(&root, &[(f0.clone(), first.clone())]);
    let mut r = reader(&conn, &root, rules);
    r.relist(NOW, u64::MAX, |_, _| {});
    assert!(write(&mut conn, &mut r, true, true));
    let b = created(2, 2_200, "b.txt", 77, 500);
    let a = created(3, 2_300, "a.txt", 77, 500);
    let last = created(4, 2_400, "c.txt", 77, 500);
    let other_schema = last.replace("\"schema_version\":1", "\"schema_version\":99");
    assert_ne!(other_schema, last);
    let then = [b.clone(), a.clone(), other_schema].map(|l| (f0.clone(), l));
    logged(&root, &then);
    r.relist(NOW, u64::MAX, |_, _| {});
    assert!(matches!(r.found, Found::Failed(..)), "{:?}", r.found);
    assert!(write(&mut conn, &mut r, true, true));
    let whole = format!("{first}\n{b}\n{a}\n{last}\n");
    std::fs::write(root.join(LOG).join(&f0), whole).unwrap();
    r.relist(NOW, u64::MAX, |_, _| {});
    assert!(matches!(r.found, Found::Read), "{:?}", r.found);
    assert!(write(&mut conn, &mut r, true, true));
    assert_eq!(finding_of(&conn, rules, "elastic:ab"), None);
}

#[test]
fn after_a_look_that_stopped_part_way_the_retry_records_the_completion_it_read_and_raises_its_finding()
 {
    // A after the parent, then B, F: the completion of A, B in the look that stopped at F was
    // never written, and A is still pending when B is read again. Once with A written before the
    // look, so the look fails; once with A read in the look, in the file before B and F, which is
    // written while their file is left out.
    let (f0, f1, f2) = (file(0, 0), file(0, 1), file(0, 2));
    let a = created(1, 2_000, "a.txt", 77, 500);
    let b = created(2, 3_000, "b.txt", 77, 500);
    let (parent, f) = parent_and_f(2, 4_000);
    let failed: [Vec<(String, String)>; 2] = [
        vec![(f0.clone(), parent), (f1.clone(), a.clone())],
        vec![(f1.clone(), b.clone()), (f1.clone(), f)],
    ];
    let (parent, f) = parent_and_f(3, 4_000);
    let other = start(2, 1_000, &["x"], "k").line();
    let left_out: [Vec<(String, String)>; 2] = [
        vec![(f0, parent), (f1.clone(), other)],
        vec![(f1, a), (f2.clone(), b), (f2, f)],
    ];
    for (tag, [committed, then]) in [("failed", failed), ("left-out", left_out)] {
        let (_dir, conn, rules) =
            stopped_then_read_again(&format!("stopped-completion-{tag}"), &committed, &then);
        let (_, given) = finding_of(&conn, rules, "elastic:ab").expect(tag);
        assert_eq!(given.matches, Some(1), "{tag}");
        assert_eq!(given.occurrences[0].steps.len(), 2, "{tag}");
        assert!(given.occurrences[0].steps.iter().all(|s| !s.gone), "{tag}");
    }
}

#[test]
fn after_a_look_that_stopped_part_way_a_start_read_again_is_never_taken_for_a_restart() {
    // The look that stopped took F into the memory of processes before its parent's line failed:
    // read again, its number is no higher than the last taken in, which a memory kept from that
    // look would take for a restart of the collector, losing F's parent and E pending. F
    // completes E, F on the retry, and its evidence keeps its parent as found by its own start.
    let (parent, f) = parent_and_f(3, 4_000);
    let (f0, f1) = (file(0, 0), file(0, 1));
    let e = start(2, 2_000, &["e"], "k").line();
    let (_dir, conn, rules) = stopped_then_read_again(
        "stopped-parent",
        &[(f0, parent), (f1.clone(), e)],
        &[(f1, f)],
    );
    assert!(finding_of(&conn, rules, "elastic:ef").is_some());
    let found: String = conn
        .query_row(
            "SELECT parent_found FROM rule_evidence WHERE parent_found IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(found, "own_start");
}

#[test]
fn a_pass_that_is_not_written_leaves_nothing_in_memory() {
    // Whatever the memory of processes and the state of the sequences took in of a pass that is
    // not written is let go: a write not committed, and a look that failed after it read a file.
    use std::os::unix::fs::PermissionsExt;
    let rules = invented(&[rule_file("mem", &["a", "b"], &["host.id"], "9s")]);
    let empty = |r: &Reader| {
        r.parents() == &crate::parents::Table::default()
            && r.sequences.held().0 == 0
            && r.sequences.clock().is_none()
    };
    let a = |seq: u64| start(seq, 1_000 * seq as i64, &["a"], "k").line();
    let (_dir, root, conn) = store("unwritten-forget");
    logged(&root, &[(file(0, 0), a(1))]);
    let mut r = reader(&conn, &root, rules);
    r.relist(NOW, u64::MAX, |_, _| {});
    assert!(!empty(&r));
    r.forget();
    assert!(empty(&r));
    // Before the store holds a conclusion, a file that cannot be read fails the look at once,
    // with the file before it read.
    let dir = crate::common::Scratch::new("unwritten-failed");
    let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    let mac =
        "INSERT INTO meta (key, value) VALUES ('machine', 'machine:mac'), ('machine_name', 'mac')";
    conn.execute_batch(mac).unwrap();
    let root = installed("seq-unwritten-failed");
    logged(&root, &[(file(0, 0), a(1)), (file(0, 1), a(2))]);
    let path = root.join(LOG).join(file(0, 1));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let mut r = reader(&conn, &root, rules);
    r.relist(NOW, u64::MAX, |_, _| {});
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(r.found, Found::Failed(..)), "{:?}", r.found);
    assert!(!empty(&r));
    assert!(write(&mut conn, &mut r, true, true));
    assert!(empty(&r));
}

/// A reading of the whole log by `r` in one look, where `between` runs after the look listed the
/// folder and before it reads a line, as the tidy job may unlink a file then.
fn listed_then(r: &mut Reader, between: impl FnOnce(&Path)) {
    r.relist(NOW, u64::MAX, |dir, _| between(dir));
}

#[test]
fn the_listing_passes_over_a_name_that_leads_to_no_file_and_fails_on_a_file_it_cannot_look_at() {
    // A name that leads nowhere, as a link to a file gone, is not a file of the log. A file there
    // that cannot be looked at is never passed over as not there: the listing fails with why.
    use std::os::unix::fs::PermissionsExt;
    let (_dir, root, _conn) = store("listed-names");
    let dir = root.join(LOG);
    std::os::unix::fs::symlink(dir.join("nowhere"), dir.join(file(0, 0))).unwrap();
    assert!(list(&dir).unwrap().0.is_empty());
    logged(&root, &[(file(0, 1), start(1, 1_000, &["x"], "k").line())]);
    let mode = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m));
    mode(0o555).unwrap();
    let readable = list(&dir).map(|(files, _)| files.len());
    mode(0o444).unwrap();
    let failed = list(&dir).is_err();
    mode(0o755).unwrap();
    assert_eq!(readable.unwrap(), 1);
    assert!(failed);
}

#[test]
fn raising_the_limit_of_open_files_never_lowers_it_and_a_second_raise_changes_nothing() {
    if !in_file_limit_child() {
        return;
    }
    // From where the process stands it never goes down; from one below what the system allows a
    // process it goes up to that, and a second raise leaves it there.
    let limit = || {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is a plain C structure that getrlimit fills, and it outlives the call.
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
            0
        );
        limit
    };
    let before = limit().rlim_cur;
    raise_open_files();
    assert!(limit().rlim_cur >= before);
    let allowed = limit().rlim_max.min(open_files_most().unwrap());
    let below = libc::rlimit {
        rlim_cur: allowed - 1,
        ..limit()
    };
    // SAFETY: as above; lowering the soft limit is always allowed.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &below) }, 0);
    raise_open_files();
    assert_eq!(limit().rlim_cur, allowed);
    raise_open_files();
    assert_eq!(limit().rlim_cur, allowed);
}

#[test]
fn a_file_unlinked_after_the_listing_is_read_whole_through_its_handle() {
    let rules = invented(&[rule_file("ul", &["a", "b"], &["host.id"], "9s")]);
    let (_dir, root, mut conn) = store("unlinked-read");
    let name = file(0, 0);
    let lines: Vec<(String, String)> = (1..=3)
        .map(|i| (name.clone(), start(i, 1_000 * i as i64, &["x"], "k").line()))
        .collect();
    logged(&root, &lines);
    let mut r = reader(&conn, &root, rules);
    listed_then(&mut r, |dir| std::fs::remove_file(dir.join(&name)).unwrap());
    assert!(matches!(r.found, Found::Read), "{:?}", r.found);
    assert_eq!(r.batch.tally.starts, 3);
    assert!(write(&mut conn, &mut r, true, true));
}

#[test]
fn reading_on_reads_the_file_being_written_through_the_look_s_handle_and_owes_no_look() {
    // Between looks the evaluator reads on in the file the collector writes, through the handle
    // its latest look opened: what the collector writes after the file was unlinked is read
    // there, and no look is owed for it.
    use std::io::Write;
    let rules = invented(&[rule_file("ro", &["a", "b"], &["host.id"], "9s")]);
    let (_dir, root, mut conn) = store("read-on-handle");
    let name = file(0, 0);
    logged(
        &root,
        &[(name.clone(), start(1, 1_000, &["x"], "k").line())],
    );
    let path = root.join(LOG).join(&name);
    let mut collector = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    let mut r = reader(&conn, &root, rules);
    r.relist(NOW, u64::MAX, |_, _| {});
    assert!(write(&mut conn, &mut r, true, true));
    std::fs::remove_file(&path).unwrap();
    let line = start(2, 2_000, &["x"], "k").line();
    collector.write_all(format!("{line}\n").as_bytes()).unwrap();
    assert!(!r.read_on(NOW, u64::MAX));
    assert_eq!(r.batch.tally.starts, 1);
}

#[test]
fn a_file_replaced_under_its_name_after_the_listing_is_read_as_listed_and_never_the_new_one() {
    use std::os::unix::fs::MetadataExt;
    let rules = invented(&[rule_file("rp", &["a", "b"], &["host.id"], "9s")]);
    let (_dir, root, conn) = store("replaced-read");
    let name = file(0, 0);
    logged(
        &root,
        &[
            (name.clone(), start(1, 1_000, &["x"], "k").line()),
            (name.clone(), start(2, 2_000, &["x"], "k").line()),
        ],
    );
    let listed = std::fs::metadata(root.join(LOG).join(&name)).unwrap().ino();
    let mut r = reader(&conn, &root, rules);
    listed_then(&mut r, |dir| {
        std::fs::remove_file(dir.join(&name)).unwrap();
        let other = start(7, 7_000, &["z"], "k").line();
        std::fs::write(dir.join(&name), format!("{other}\n")).unwrap();
        assert_ne!(std::fs::metadata(dir.join(&name)).unwrap().ino(), listed);
    });
    assert_eq!(r.batch.tally.starts, 2);
    assert_eq!(r.left.files[&name].inode, listed);
}

#[test]
fn a_completion_let_go_unwritten_is_raised_by_the_retry_though_its_file_was_unlinked_after_the_listing()
 {
    // A, B read and the completion fed; the write fails and what was read is let go. The retry's
    // look lists the file and it is unlinked before a line is read: the retry reads A, B through
    // the handle, and the finding is raised. A's line, read again for the evidence after the
    // look, is gone.
    let rules = invented(&[rule_file("ug", &["f:a.txt", "f:b.txt"], &["host.id"], "9s")]);
    let (_dir, root, mut conn) = store("unlinked-retry");
    let name = file(0, 0);
    logged(
        &root,
        &[
            (name.clone(), created(1, 1_000, "a.txt", 77, 500)),
            (name.clone(), created(2, 2_000, "b.txt", 77, 500)),
        ],
    );
    let mut r = reader(&conn, &root, rules);
    r.relist(NOW, u64::MAX, |_, _| {});
    assert_eq!(r.matched(), 1);
    r.forget();
    listed_then(&mut r, |dir| std::fs::remove_file(dir.join(&name)).unwrap());
    assert!(write(&mut conn, &mut r, true, true));
    let (_, given) = finding_of(&conn, rules, "elastic:ug").unwrap();
    assert_eq!(given.matches, Some(1));
    let gone: Vec<bool> = given.occurrences[0].steps.iter().map(|s| s.gone).collect();
    assert_eq!(gone, [true, false]);
}

#[test]
fn a_reader_that_builds_its_memory_walks_files_unlinked_after_the_listing_so_a_superseded_step_completes_nothing()
 {
    // A1, then A2 in the next file, which supersedes it and is too old to complete with B in the
    // third: B completes nothing. A1 alone would complete with B, as a log without A2 shows. A
    // reader that builds its memory lists the three files, and the first two are unlinked before
    // it reads: it walks them through their handles, so A2 still supersedes A1.
    let rules = invented(&[rule_file(
        "sup",
        &["f:a.txt", "f:b.txt"],
        &["host.id"],
        "9s",
    )]);
    let (f, h, g) = (file(0, 0), file(0, 1), file(0, 2));
    // A2 is 0.7 s before A1 on the clock, within τ, so the clock is not taken for set back.
    let a1 = (f.clone(), created(1, 10_500, "a.txt", 77, 500));
    let a2 = (h.clone(), created(2, 9_800, "a.txt", 77, 500));
    let b = (g.clone(), created(3, 19_300, "b.txt", 77, 500));
    let without_a2 = |tag: &str| {
        let (_dir, root, mut conn) = store(tag);
        logged(&root, std::slice::from_ref(&a1));
        whole(&mut conn, &root, rules);
        logged(&root, std::slice::from_ref(&b));
        whole(&mut conn, &root, rules);
        finding_of(&conn, rules, "elastic:sup").is_some()
    };
    assert!(without_a2("superseded-control"));
    for unlinked in [vec![h.clone()], vec![f.clone(), h.clone()]] {
        let tag = format!("superseded-{}", unlinked.len());
        let (_dir, root, mut conn) = store(&tag);
        logged(&root, &[a1.clone(), a2.clone()]);
        whole(&mut conn, &root, rules);
        logged(&root, std::slice::from_ref(&b));
        let mut r = reader(&conn, &root, rules);
        listed_then(&mut r, |dir| {
            for name in &unlinked {
                std::fs::remove_file(dir.join(name)).unwrap();
            }
        });
        assert!(matches!(r.found, Found::Read), "{tag} {:?}", r.found);
        assert!(write(&mut conn, &mut r, true, true), "{tag}");
        assert_eq!(finding_of(&conn, rules, "elastic:sup"), None, "{tag}");
        assert_eq!(rows_of(&conn, "rule_line"), 0, "{tag}");
    }
}

#[test]
fn a_parent_s_arguments_are_read_for_a_start_only_where_it_may_complete_a_sequence_that_raises() {
    // Reading a parent's line again costs a read of the log: a completion of a sequence marked
    // medium leaves the parent's file unread though one marked high is loaded, whose last step it
    // is not.
    use std::os::unix::fs::PermissionsExt;
    let rules = invented(&[
        rule_file("pr", &["a", "b"], &["host.id"], "9s"),
        at_level(rule_file("pm", &["c", "d"], &["host.id"], "9s"), "medium"),
    ]);
    let (_dir, root, mut conn) = store("parent-read");
    let mut parent = start(1, 500, &[], "k");
    parent.args = vec!["parent-tool".into()];
    let child = |seq: u64, step: &str| {
        let mut l = start(seq, 500 + seq as i64 * 100, &[step], "k");
        l.parent = (parent.pid, parent.version);
        (file(0, 1), l.line())
    };
    logged(&root, &[(file(0, 0), parent.line())]);
    let mut r = reader(&conn, &root, rules);
    r.relist(NOW, u64::MAX, |_, _| {});
    assert!(write(&mut conn, &mut r, true, true));
    // With the parent's file unreadable after listing and before reading, completing the medium
    // sequence succeeds only because its parent's arguments are never read.
    let p0 = root.join(LOG).join(file(0, 0));
    logged(&root, &[child(2, "c"), child(3, "d")]);
    r.relist(NOW, u64::MAX, |_, _| {
        std::fs::set_permissions(&p0, std::fs::Permissions::from_mode(0o000)).unwrap();
    });
    std::fs::set_permissions(&p0, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(r.found, Found::Read), "{:?}", r.found);
    assert!(r.batch.matched.rules.contains_key(&("pm", None)));
    assert!(write(&mut conn, &mut r, true, true));
    // Completing the raising sequence reads the parent's arguments for its evidence.
    logged(&root, &[child(4, "a"), child(5, "b")]);
    r.relist(NOW, u64::MAX, |_, _| {});
    assert!(matches!(r.found, Found::Read), "{:?}", r.found);
    let ev = r.batch.matched.rules[&("pr", None)].first.as_ref().unwrap();
    let Evidence::Start(s) = &ev.event else {
        panic!("expected start evidence");
    };
    assert_eq!(
        s.parent_seen.as_deref().unwrap().args,
        Some(vec!["parent-tool".to_string()])
    );
}

#[test]
fn the_last_event_of_a_completion_keeps_its_parent_and_an_earlier_step_only_what_its_line_gives() {
    // The last event is kept as a rule over one event's match is, with the parent the reader
    // found, its arguments read for the evidence though no rule reads them; an earlier step is
    // read again and holds what its line gives.
    let rules = invented(&[rule_file("pa", &["a", "b"], &["host.id"], "9s")]);
    let (_dir, root, mut conn) = store("parent-kept");
    let mut parent = start(1, 500, &[], "k");
    parent.args = vec!["parent-tool".into(), "--flag".into()];
    let mut a = start(2, 1_000, &["a"], "k");
    let mut b = start(3, 2_000, &["b"], "k");
    (a.parent, b.parent) = ((parent.pid, parent.version), (parent.pid, parent.version));
    logged(
        &root,
        &[
            (file(0, 0), parent.line()),
            (file(0, 0), a.line()),
            (file(0, 0), b.line()),
        ],
    );
    whole(&mut conn, &root, rules);
    let mut q = conn
        .prepare("SELECT step, parent_found, parent_args FROM rule_evidence ORDER BY step")
        .unwrap();
    let rows: Vec<(i64, Option<String>, Option<String>)> = q
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0], (0, None, None));
    assert_eq!(rows[1].1.as_deref(), Some("own_start"));
    assert!(
        rows[1]
            .2
            .as_deref()
            .is_some_and(|a| a.contains("parent-tool")),
        "{rows:?}"
    );
}

#[test]
fn a_step_alone_or_a_step_not_judged_raises_nothing_and_keeps_no_evidence() {
    let rules = invented(&[rule_file("lone", &["a", "b"], &["host.id"], "9s")]);
    let (_dir, root, mut conn) = store("lone");
    logged(
        &root,
        &[
            (file(0, 0), start(1, 1_000, &["a"], "k").line()),
            (file(0, 0), start(2, 2_000, &["a"], "k").line()),
        ],
    );
    whole(&mut conn, &root, rules);
    let nothing = |conn: &Connection| {
        ["finding", "rule_line", "rule_finding", "rule_evidence"].map(|t| rows_of(conn, t))
    };
    assert_eq!(nothing(&conn), [0; 4]);
    // The second step reads the parent's arguments, never known here: not judged, and nothing
    // raised by it.
    let rule = rule_file("nj2", &["a", "b"], &["host.id"], "9s").replace(
        "process.command_line|contains: ' b '",
        "process.command_line|contains: ' b '\n    process.parent.args: 'x'",
    );
    let rules = invented(&[rule]);
    let (_dir, root, mut conn) = store("lone-not-judged");
    logged(
        &root,
        &[
            (file(0, 0), start(1, 1_000, &["a"], "k").line()),
            (file(0, 0), start(2, 2_000, &["b"], "k").line()),
        ],
    );
    whole(&mut conn, &root, rules);
    assert_eq!(crate::events::not_judged(&conn), [1, 0, 0, 0]);
    assert_eq!(nothing(&conn), [0; 4]);
}

#[test]
fn a_completion_judged_in_a_shadow_raises_like_any_other_and_the_shadow_s_count_is_the_same() {
    // At the start of the log every event is judged in a shadow for as long as the window.
    let lines = [
        (file(0, 0), start(1, 1_000, &["a"], "k").line()),
        (file(0, 0), start(2, 2_000, &["b"], "k").line()),
    ];
    let mut counted = Vec::new();
    for level in ["high", "medium"] {
        let rules = invented(&[at_level(
            rule_file("sd", &["a", "b"], &["host.id"], "9s"),
            level,
        )]);
        let (_dir, root, mut conn) = store(&format!("shadow-raise-{level}"));
        logged(&root, &lines);
        whole(&mut conn, &root, rules);
        counted.push((rows_of(&conn, "finding"), shadowed(&conn)));
    }
    assert_eq!(counted, [(1, 2), (0, 2)]);
}

#[test]
fn a_verdict_about_a_completion_is_taken_as_for_any_match_and_never_writes_into_the_core_s_finding()
{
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
    let (core, before) = finding_of(&conn, rules, "elastic:v").unwrap();
    assert_eq!(rows_of(&conn, "finding"), 1, "the rule is marked high");
    let store_db = dir.join("store.db");
    let answer = ask(rules, &store_db, &root, None);
    let m = &answer.matches[0];
    assert_eq!(m.raised, v1::Raised::Finding as i32);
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
    let args = crate::verdict_command::VerdictArgs {
        store: store_db.clone(),
        form: crate::answer::Form::Json,
        system_root: root.to_path_buf(),
    };
    let bytes = verdict.to_string().into_bytes();
    let recorded = crate::verdict_command::taken(&args, &bytes, rules)
        .ok()
        .unwrap();
    assert!(!recorded.already_recorded);
    assert_eq!(rows_of(&conn, "finding"), 2, "the verdict's own finding");
    let answer = ask(rules, &store_db, &root, None);
    let verdicts = answer.matches[0].verdicts.as_ref().unwrap();
    assert_eq!(verdicts.suspicious, 1);
    assert_eq!(verdicts.listed, [recorded.recorded.unwrap()]);
    let (_, after) = finding_of(&conn, rules, "elastic:v").unwrap();
    assert_eq!(after, before, "the core's finding is as it was");
    let open: String = conn
        .query_row("SELECT state FROM finding WHERE id = ?1", [&core], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(open, "open");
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
        [row(&f, at, "elastic:fs", &format!("{f}:0"))]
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
    r.relist(NOW, u64::MAX, |_, _| {});
    assert!(write(&mut conn, &mut r, false, true));
    let upto = (lines[1..3].iter())
        .map(|(_, l)| l.len() as u64 + 1)
        .sum::<u64>();
    r.relist(NOW, upto, |_, _| {});
    assert!(write(&mut conn, &mut r, false, true));
    let before = shadowed(&conn);
    std::fs::remove_file(root.join(LOG).join(&f0)).unwrap();
    whole(&mut conn, &root, rules);
    assert!(recorded(&conn).is_empty());
    // The step was judged by the reading that evaluated its line: one that builds the state again
    // over it counts nothing.
    assert_eq!(crate::events::not_judged(&conn), [0; 4]);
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
        (table.place(&files, k, end.len(), &mut walk)).unwrap();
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
            state.begin(rules, 1, &crate::sequences::facts(l.as_bytes()));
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
    table.place(&files, 0, end.len(), &mut walk).unwrap();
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

#[test]
fn two_rules_of_different_spans_give_the_same_rows_findings_and_shadow_when_short_entries_expire_between_pieces()
 {
    // A 2 s rule beside a 15 s rule: a short entry started in piece 1 expires before piece 2,
    // while a long entry started on the same line stays pending across the piece boundary and
    // completes in piece 2, whether read in one pass, in pieces by fresh readers, or replayed.
    let rules = invented(&[
        rule_file("short", &["a", "b"], &["process.working_directory"], "2s"),
        rule_file("long", &["a", "c"], &["process.working_directory"], "15s"),
    ]);
    let f = file(0, 0);
    let lines = [
        (f.clone(), start(1, 1_000, &["a"], "k").line()),
        (f.clone(), start(2, 5_000, &[], "k").line()),
        (f.clone(), start(3, 10_000, &["b", "c"], "k").line()),
        (f.clone(), start(4, 12_000, &["a"], "j").line()),
        (f.clone(), start(5, 14_000, &["b"], "j").line()),
    ];
    let (_d1, root, mut one) = store("diff-span-one");
    logged(&root, &lines);
    whole(&mut one, &root, rules);
    let mut expected = recorded(&one);
    expected.sort();
    assert_eq!(expected.len(), 2, "one long completion and one short");
    assert_eq!(replayed(&root, rules), expected);

    // Read line by line, each piece by a brand-new reader that rebuilds the state via `Walk`.
    let (_d2, _r2, mut parts) = store("diff-span-parts");
    for _ in 0..32 {
        let mut r = reader(&parts, &root, rules);
        r.relist(NOW, 1, |_, _| {});
        let more = r.more();
        assert!(write(&mut parts, &mut r, !more, true));
        if !more {
            break;
        }
    }
    let mut got = recorded(&parts);
    got.sort();
    assert_eq!(got, expected);
    assert_eq!(kept(&parts), kept(&one));
    assert_eq!(shadowed(&parts), shadowed(&one));
}
