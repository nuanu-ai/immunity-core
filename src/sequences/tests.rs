//! The promises of the matcher, its keys and its state, each pinned by a test named by it, on
//! invented rule files and invented lines of the collector's format; and what the tests of the
//! reader and of the answers build them from.

use super::*;
use crate::events::Line;
use crate::sigma::{ELASTIC, Source};

/// The set the invented rule files are read as: Elastic's detection rules, translated, whose
/// files state a level, so that each document of a file is held to the shape the translator gives
/// a shipped one.
pub(crate) static SET: &Source = &ELASTIC;

/// The rules of these files, as the tests give the reader them: for the life of the process.
pub(crate) fn invented(files: &[String]) -> &'static Rules {
    let files: Vec<(&'static str, &'static str)> = (files.iter().enumerate())
        .map(|(i, f)| {
            let name: &'static str = Box::leak(format!("invented-{i}.yml").into_boxed_str());
            (name, &*Box::leak(f.clone().into_boxed_str()))
        })
        .collect();
    Box::leak(Box::new(Rules::load_as(SET, &files)))
}

/// A sequence rule file in the shape the translator writes: one Sigma document for each distinct
/// step, each with its record, then the correlation with the rule's own fields and its record. A
/// step named `f:<name>` is a file created or renamed under that name; `c:<address>`, a connection
/// to that address; `*`, every program start;
/// any other, a program start whose command line holds the step's name between spaces. A step
/// listed N times in a row is `with runs=N`. `keys` are the `group-by`, none for a sequence with no
/// key; `timespan` is whole seconds, as `9s`. The rule is marked high.
pub(crate) fn rule_file(id: &str, steps: &[&str], keys: &[&str], timespan: &str) -> String {
    let quoted = |items: &mut dyn Iterator<Item = String>| {
        let items: Vec<String> = items.map(|i| format!("\"{i}\"")).collect();
        format!("[{}]", items.join(", "))
    };
    let doc = |s: &str| format!("{id}-{}", s.replace(':', "-").replace('*', "any"));
    let mut step_keys: Vec<&str> = keys.to_vec();
    step_keys.sort();
    let step_keys = quoted(&mut step_keys.iter().map(|k| k.to_string()));
    let mut docs = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    for step in steps {
        if seen.contains(step) {
            continue;
        }
        seen.push(step);
        let (category, kinds, field) = match step.strip_prefix("f:") {
            Some(name) => (
                "file_event",
                "[\"create\", \"rename\"]",
                format!("file.name: '{name}'"),
            ),
            None if step.starts_with("c:") => (
                "network_connection",
                "[\"connection\"]",
                format!("destination.ip: '{}'", &step[2..]),
            ),
            None if *step == "*" => (
                "process_creation",
                "[\"start\"]",
                "process.executable: '/usr/local/bin/run'".to_string(),
            ),
            None => (
                "process_creation",
                "[\"start\"]",
                format!("process.command_line|contains: ' {step} '"),
            ),
        };
        let d = doc(step);
        docs.push(format!(
            "title: \"Step {step}\"\nid: \"{d}\"\nstatus: \"test\"\n\
             description: \"A step of an invented sequence.\"\n\
             references: [\"https://example.com/invented\"]\nlicense: \"Elastic License v2\"\n\
             logsource: {{\"product\": \"macos\", \"category\": \"{category}\"}}\n\
             detection:\n  sel:\n    {field}\n  condition: sel\n\
             elastic: {{\"rule_id\": \"{d}\", \"query_sha256\": \"{SHA}\", \"kinds\": {kinds}, \
             \"in_part_missing_fields\": [], \"also_asks_events\": [], \"null_sensitive\": [], \
             \"folded_fields\": [], \"step_keys\": {step_keys}}}\n"
        ));
    }
    let rules = quoted(&mut steps.iter().map(|s| doc(s)));
    let group_by = match keys.is_empty() {
        true => String::new(),
        false => format!(
            "  group-by: {}\n",
            quoted(&mut keys.iter().map(|k| k.to_string()))
        ),
    };
    let ms = timespan
        .strip_suffix('s')
        .map_or(0, |s| s.parse::<i64>().unwrap_or(0))
        * 1_000;
    docs.push(format!(
        "title: \"Invented sequence {id}\"\nid: \"{id}\"\nstatus: \"test\"\n\
         description: \"An invented sequence for the tests.\"\n\
         references: [\"https://example.com/invented\"]\nauthor: \"Immunity Core\"\n\
         license: \"Elastic License v2\"\ntags: [\"attack.t1059\"]\n\
         correlation:\n  type: temporal_ordered\n  rules: {rules}\n{group_by}  timespan: {timespan}\n\
         level: \"high\"\n\
         elastic: {{\"rule_id\": \"{id}\", \"severity\": \"high\", \"risk_score\": 73, \
         \"query_sha256\": \"{SHA}\", \"meaning\": \"elasticsearch-eql-sequence\", \
         \"maxspan_ms\": {ms}, \"in_part_missing_fields\": []}}\n"
    ));
    docs.join("---\n")
}

/// An invented hash of a query, where the translator writes the upstream query's.
const SHA: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// When an invented line happened, `ms` after the start of 4 October 2026, as eslogger writes it.
pub(crate) fn at(ms: i64) -> String {
    let (h, m, s, f) = (ms / 3_600_000, ms / 60_000 % 60, ms / 1000 % 60, ms % 1000);
    format!("2026-10-04T{h:02}:{m:02}:{s:02}.{f:03}000Z")
}

/// One program start as the collector's filter writes it, with invented content: who its process
/// is and its parent's token, its arguments, and its working directory, which the tests key on.
#[derive(Clone, Debug)]
pub(crate) struct L {
    pub seq: u64,
    pub ms: i64,
    pub args: Vec<String>,
    pub cwd: String,
    pub pid: i64,
    pub version: i64,
    pub started: Option<i64>,
    pub parent: (i64, i64),
}

/// A start at `ms`, numbered `seq`, of a program run as `run <steps> end` in the folder `cwd`.
pub(crate) fn start(seq: u64, ms: i64, steps: &[&str], cwd: &str) -> L {
    let mut args = vec!["run".to_string()];
    args.extend(steps.iter().map(|s| s.to_string()));
    args.push("end".into());
    L {
        seq,
        ms,
        args,
        cwd: format!("/Users/example/{cwd}"),
        pid: 900 + seq as i64,
        version: 20_000 + 2 * seq as i64,
        started: Some(ms),
        parent: (401, 9401),
    }
}

impl L {
    pub(crate) fn line(&self) -> String {
        let args = serde_json::to_string(&self.args).unwrap();
        let started = self
            .started
            .map_or("null".into(), |s| format!("\"{}\"", at(s)));
        let (seq, pid, version, before) = (self.seq, self.pid, self.version, self.version - 1);
        let (ppid, pv, cwd, time) = (self.parent.0, self.parent.1, &self.cwd, at(self.ms));
        format!(
            r#"{{"schema_version":1,"version":10,"seq_num":{seq},"global_seq_num":{seq},"time":"{time}","process":{{"executable":{{"path":"/bin/zsh"}},"audit_token":{{"pid":{pid},"pidversion":{before},"euid":501}},"start_time":{started}}},"event":{{"exec":{{"args":{args},"cwd":{{"path":"{cwd}"}},"script":null,"target":{{"executable":{{"path":"/usr/local/bin/run"}},"audit_token":{{"pid":{pid},"euid":501,"pidversion":{version}}},"start_time":{started},"parent_audit_token":{{"pid":{ppid},"pidversion":{pv}}},"ppid":{ppid},"signing_id":"com.example.run","team_id":null,"is_platform_binary":false,"codesigning_flags":570522304}}}}}}}}"#
        )
    }
}

/// A file created under `/Users/example/<name>` at `ms`, numbered `seq` among files created, by
/// the process `pid` that started at `started`.
pub(crate) fn created(seq: u64, ms: i64, name: &str, pid: i64, started: i64) -> String {
    let (time, started) = (at(ms), at(started));
    format!(
        r#"{{"schema_version":1,"seq_num":{seq},"time":"{time}","process":{{"executable":{{"path":"/usr/bin/touch"}},"audit_token":{{"pid":{pid},"pidversion":1,"euid":501}},"start_time":"{started}","signing_id":"com.apple.touch"}},"event":{{"create":{{"destination":"/Users/example/{name}"}}}}}}"#
    )
}

/// The state of the sequences fed line by line as a reading feeds it, places being the lines'
/// numbers.
struct Feed {
    rules: &'static Rules,
    state: State,
    window: i64,
    run: u64,
}

impl Feed {
    fn new(rules: &'static Rules) -> Feed {
        Feed {
            rules,
            state: State::default(),
            window: rules.window().expect("a sequence rule"),
            run: 1,
        }
    }

    /// Feeds the line at place `n`: the sequences it completed, each its events' places, oldest
    /// first and this one last, and the rules a step of which could not judge it. `named` is the
    /// start time of the process its parent token names, as the memory of processes gives it.
    fn line(&mut self, n: u64, line: &str, named: Option<&str>) -> (Vec<Vec<u64>>, Vec<usize>) {
        self.state
            .begin(self.rules, self.run, &facts(line.as_bytes()));
        let named = named.and_then(nanos);
        let mut place = || Place {
            file: "f".into(),
            inode: 1,
            offset: n,
            line: "h".into(),
        };
        let taken = match crate::events::line(line.as_bytes()).unwrap() {
            Line::Exec { start, .. } => {
                let steps = self.rules.judge(&*start).steps;
                let subject = Subject::Start(&start);
                self.state
                    .steps(self.window, self.rules, &steps, subject, named, &mut place)
            }
            Line::File { event: Some(e), .. } => {
                let steps = self.rules.judge(&*e).steps;
                let w = self.window;
                (self.state).steps(w, self.rules, &steps, Subject::File(&e), None, &mut place)
            }
            Line::File { event: None, .. } | Line::Unreadable => {
                self.state.unreadable(self.window);
                Taken::default()
            }
            _ => Taken::default(),
        };
        let completed = (taken.completed.into_iter())
            .map(|(_, places)| places.iter().map(|p| p.offset).chain([n]).collect())
            .collect();
        (completed, taken.not_judged)
    }

    /// Feeds the lines in order, each at its number: every sequence completed.
    fn all(&mut self, lines: &[String]) -> Vec<Vec<u64>> {
        let mut done = Vec::new();
        for (n, l) in lines.iter().enumerate() {
            done.extend(self.line(n as u64, l, None).0);
        }
        done
    }
}

/// Rows of tokens, each `[key|]<letter><time>`.
type Rows = Vec<Vec<String>>;

/// Elasticsearch's sample cases: a name, the events of each stage, and the sequences expected.
fn spec_cases(text: &str) -> Vec<(String, Rows, Rows)> {
    let lines: Vec<&str> = (text.lines())
        .filter(|l| !l.trim().starts_with("//"))
        .collect();
    let mut cases = Vec::new();
    let mut i = 0;
    let block = |i: &mut usize| {
        let mut rows = Vec::new();
        while lines[*i].trim() != ";" {
            if !lines[*i].trim().is_empty() {
                rows.push(lines[*i].split_whitespace().map(str::to_string).collect());
            }
            *i += 1;
        }
        *i += 1;
        rows
    };
    while i < lines.len() {
        if lines[i].trim().is_empty() {
            i += 1;
            continue;
        }
        let name = lines[i].trim().to_string();
        i += 1;
        let stages = block(&mut i);
        let expected = block(&mut i);
        cases.push((name, stages, expected));
    }
    cases
}

/// A token's key and time.
fn token(t: &str) -> (&str, i64) {
    let (key, rest) = t.split_once('|').unwrap_or(("", t));
    (
        key,
        rest.trim_start_matches(char::is_alphabetic)
            .parse()
            .unwrap(),
    )
}

#[test]
fn the_matcher_answers_elasticsearch_s_25_cases_as_elasticsearch_does() {
    // The meaning is Elasticsearch's: its own samples of its matcher are the reference, read
    // from the file copied unchanged (`tests/eql/NOTICE`).
    let cases = spec_cases(include_str!("../../tests/eql/sequences.series-spec"));
    assert_eq!(cases.len(), 25);
    for (name, stages, expected) in cases {
        let names: Vec<String> = (0..stages.len()).map(|k| format!("s{k}")).collect();
        let steps: Vec<&str> = names.iter().map(String::as_str).collect();
        let keys = ["process.working_directory"];
        let rules = invented(&[rule_file("es", &steps, &keys, "86400s")]);
        // One event at each time, of every stage whose line holds a token at that time.
        let mut events: BTreeMap<i64, (String, Vec<&str>)> = BTreeMap::new();
        for (k, row) in stages.iter().enumerate() {
            for t in row {
                let (key, time) = token(t);
                let e = events.entry(time).or_insert((key.to_string(), Vec::new()));
                assert_eq!(e.0, key, "{name}: one event at a time");
                e.1.push(steps[k]);
            }
        }
        let times: Vec<i64> = events.keys().copied().collect();
        let lines: Vec<String> = (events.iter().enumerate())
            .map(|(i, (t, (key, st)))| start(i as u64 + 1, t * 1000, st, key).line())
            .collect();
        let mut got: Vec<Vec<i64>> = (Feed::new(rules).all(&lines).into_iter())
            .map(|c| c.into_iter().map(|n| times[n as usize]).collect())
            .collect();
        let mut want: Vec<Vec<i64>> = (expected.iter())
            .map(|row| row.iter().map(|t| token(t).1).collect())
            .collect();
        got.sort();
        want.sort();
        assert_eq!(got, want, "{name}");
    }
}

/// The rule `a, b` keyed by the working directory with a span of 3 s, and lines of it: each
/// `(ms, step, key)`.
fn two(lines: &[(i64, &str, &str)]) -> Vec<Vec<u64>> {
    let rules = invented(&[rule_file(
        "two",
        &["a", "b"],
        &["process.working_directory"],
        "3s",
    )]);
    let lines: Vec<String> = (lines.iter().enumerate())
        .map(|(i, (ms, step, key))| start(i as u64 + 1, *ms, &[step], key).line())
        .collect();
    Feed::new(rules).all(&lines)
}

#[test]
fn a_completion_exactly_maxspan_after_the_first_event_counts_and_a_millisecond_later_does_not() {
    assert_eq!(two(&[(1_000, "a", "k"), (4_000, "b", "k")]), [vec![0, 1]]);
    assert!(two(&[(1_000, "a", "k"), (4_001, "b", "k")]).is_empty());
}

#[test]
fn with_equal_times_the_earlier_place_in_the_log_is_the_earlier_event() {
    // The log's order decides, not the time: `b` before `a` at the same time completes nothing.
    assert_eq!(two(&[(1_000, "a", "k"), (1_000, "b", "k")]), [vec![0, 1]]);
    assert!(two(&[(1_000, "b", "k"), (1_000, "a", "k")]).is_empty());
}

#[test]
fn one_event_that_matches_two_steps_does_not_complete_with_itself() {
    let rules = invented(&[rule_file("self", &["a", "b"], &["host.id"], "3s")]);
    let both = start(1, 1_000, &["a", "b"], "k").line();
    let mut feed = Feed::new(rules);
    assert!(feed.all(std::slice::from_ref(&both)).is_empty());
    // It began a sequence, which the next one completes, and began another.
    let again = start(2, 2_000, &["a", "b"], "k").line();
    assert_eq!(feed.line(1, &again, None).0, [vec![0, 1]]);
}

#[test]
fn a_newer_first_step_is_taken_over_an_older_one_and_the_older_goes_with_it() {
    let a = |ms| (ms, "a", "k");
    let b = |ms| (ms, "b", "k");
    assert_eq!(two(&[a(1_000), a(2_000), b(3_000)]), [vec![1, 2]]);
    // The older is gone with the newer, and the newer with its match: a second `b` finds nothing.
    assert_eq!(two(&[a(1_000), a(2_000), b(3_000), b(3_500)]), [vec![1, 2]]);
}

#[test]
fn other_keys_do_not_join() {
    assert!(two(&[(1_000, "a", "k"), (2_000, "b", "other")]).is_empty());
    let got = two(&[(1_000, "a", "k"), (1_500, "a", "j"), (2_000, "b", "k")]);
    assert_eq!(got, [vec![0, 2]]);
}

#[test]
fn with_runs_n_is_n_steps() {
    let rules = invented(&[rule_file("runs", &["a", "b", "b", "b"], &["host.id"], "9s")]);
    let lines: Vec<String> = [(1, "a"), (2, "b"), (3, "b"), (4, "b"), (5, "b")]
        .iter()
        .map(|(s, step)| start(*s, *s as i64 * 1_000, &[step], "k").line())
        .collect();
    assert_eq!(Feed::new(rules).all(&lines[..3]), Vec::<Vec<u64>>::new());
    assert_eq!(Feed::new(rules).all(&lines), [vec![0, 1, 2, 3]]);
    assert_eq!(rules.rules[0].meta.as_ref().unwrap().steps, 4);
}

#[test]
fn a_file_event_s_user_is_the_effective_user_of_the_process_that_did_it() {
    let rules = invented(&[rule_file("user", &["f:notes.txt", "a"], &["user.id"], "9s")]);
    let a = start(1, 2_000, &["a"], "k").line();
    let by = |euid: &str| {
        let made = created(1, 1_000, "notes.txt", 77, 500).replace("\"euid\":501", euid);
        Feed::new(rules).all(&[made, a.clone()])
    };
    assert_eq!(by("\"euid\":501"), [vec![0, 1]]);
    assert!(by("\"euid\":502").is_empty());
}

#[test]
fn a_pid_reused_with_another_start_time_is_another_process() {
    let rules = invented(&[rule_file("pid", &["a", "b"], &["process.entity_id"], "9s")]);
    let first = start(1, 1_000, &["a"], "k");
    let same = L {
        seq: 2,
        ms: 2_000,
        args: start(2, 0, &["b"], "k").args,
        ..first.clone()
    };
    let reused = L {
        seq: 2,
        started: Some(1_500),
        ..same.clone()
    };
    let feed = |l: &L| Feed::new(rules).all(&[first.line(), l.line()]);
    assert_eq!(feed(&same), [vec![0, 1]]);
    assert!(feed(&reused).is_empty());
    // A line that does not say when its process started gives no key, which never matches.
    let unsaid = L {
        started: None,
        ..same
    };
    assert!(feed(&unsaid).is_empty());
}

#[test]
fn the_two_sides_of_a_segment_cut_never_join() {
    let rules = invented(&[rule_file("cut", &["a", "b"], &["host.id"], "9s")]);
    let (a, b) = (start(5, 1_000, &["a"], "k"), start(6, 2_000, &["b"], "k"));
    assert_eq!(Feed::new(rules).all(&[a.line(), b.line()]), [vec![0, 1]]);
    let mut feed = Feed::new(rules);
    feed.line(0, &a.line(), None);
    feed.run = 2;
    assert!(
        feed.line(1, &b.line(), None).0.is_empty(),
        "a new run of the filter"
    );
    // A number at or below the last is a restart or a boot too.
    let mut feed = Feed::new(rules);
    feed.line(0, &a.line(), None);
    assert!(feed.line(1, &L { seq: 5, ..b }.line(), None).0.is_empty());
}

#[test]
fn a_parent_known_by_its_token_never_joins_another_process_s_start_time() {
    let keys = ["process.parent.entity_id"];
    let rules = invented(&[rule_file("parent", &["a", "b"], &keys, "9s")]);
    let a = start(1, 1_000, &["a"], "k").line();
    let b = start(2, 2_000, &["b"], "k").line();
    let mut feed = Feed::new(rules);
    feed.line(0, &a, Some(at(500).as_str()));
    assert!(
        feed.line(1, &b, None).0.is_empty(),
        "token against start time"
    );
    let mut feed = Feed::new(rules);
    feed.line(0, &a, Some(at(500).as_str()));
    assert!(
        feed.line(1, &b, Some(at(600).as_str())).0.is_empty(),
        "two processes"
    );
    let mut feed = Feed::new(rules);
    feed.line(0, &a, Some(at(500).as_str()));
    assert_eq!(feed.line(1, &b, Some(at(500).as_str())).0, [vec![0, 1]]);
    let mut feed = Feed::new(rules);
    feed.line(0, &a, None);
    assert_eq!(feed.line(1, &b, None).0, [vec![0, 1]], "one token");
}

#[test]
fn a_step_is_asked_through_the_prefilter_as_every_rule_is_and_never_matches_alone() {
    // The prefilter skips a rule only where it cannot match: the steps' answers are the ones
    // asking every rule gives, and a step's match is never a match of a rule.
    let rules = invented(&[
        rule_file("p1", &["a", "b"], &["host.id"], "9s"),
        rule_file("p2", &["f:report.txt", "c"], &["process.entity_id"], "9s"),
    ]);
    let mut asked = 0;
    for (n, steps) in [&["a"][..], &["b"], &["c"], &["a", "c"], &["x"], &[]]
        .iter()
        .enumerate()
    {
        let line = start(n as u64 + 1, 1_000, steps, "k").line();
        let Ok(Line::Exec { start, .. }) = crate::events::line(line.as_bytes()) else {
            panic!()
        };
        let (fast, each) = (rules.judge(&*start), rules.judge_each(&*start));
        assert_eq!(fast.steps, each.steps, "{steps:?}");
        assert!(fast.matched.is_empty() && fast.not_judged.is_empty());
        asked += fast.steps.iter().filter(|a| **a == Answer::Match).count();
    }
    assert_eq!(asked, 5);
    for name in ["report.txt", "other.txt"] {
        let line = created(1, 1_000, name, 900, 500);
        let Ok(Line::File { event: Some(e), .. }) = crate::events::line(line.as_bytes()) else {
            panic!()
        };
        assert_eq!(rules.judge(&*e).steps, rules.judge_each(&*e).steps);
    }
}

#[test]
fn a_cause_with_no_time_of_its_own_runs_its_shadow_to_the_next_time_read_and_the_window() {
    // The review's case: a time at 10 s, the filter's marker, the next line at 16 s, a window of
    // 4 s. What the marker stands for happened after 10 s, so the shadow runs to 20 s, and every
    // line until a time is read is in it.
    let rules = invented(&[rule_file("mark", &["a", "b"], &["host.id"], "3s")]);
    let mut feed = Feed::new(rules);
    let mut shadowed = |n: u64, line: &str| {
        feed.line(n, line, None);
        feed.state.shadowed()
    };
    shadowed(0, &start(1, 0, &[], "k").line());
    assert!(!shadowed(1, &start(2, 10_000, &[], "k").line()));
    assert!(shadowed(2, "{\"unreadable\":true}"));
    assert!(shadowed(3, &start(3, 16_000, &[], "k").line()));
    assert!(shadowed(4, &start(4, 20_000, &[], "k").line()));
    assert!(!shadowed(5, &start(5, 20_001, &[], "k").line()));
}

#[test]
fn a_line_with_a_time_that_cannot_be_read_opens_its_shadow_at_its_time() {
    let rules = invented(&[rule_file("ut", &["a", "b"], &["host.id"], "3s")]);
    let mut feed = Feed::new(rules);
    let mut shadowed = |n: u64, line: &str| {
        feed.line(n, line, None);
        feed.state.shadowed()
    };
    shadowed(0, &start(1, 0, &[], "k").line());
    assert!(!shadowed(1, &start(2, 10_000, &[], "k").line()));
    let cut = format!("{{\"time\":\"{}\",\"seq_num\":3,", at(12_000));
    assert!(shadowed(2, &cut));
    assert!(shadowed(3, &start(3, 16_000, &[], "k").line()));
    assert!(!shadowed(4, &start(4, 16_001, &[], "k").line()));
}

#[test]
fn a_key_of_a_process_or_a_pid_joins_the_events_that_give_the_same() {
    // The process that created a file and the start of the same process, by pid and start time;
    // a pid, on a file event and a start; a parent's pid, on two starts.
    let made = |pid: i64| created(1, 1_000, "a.txt", pid, 500);
    let mut same = start(2, 2_000, &["b"], "k");
    same.started = Some(500);
    let run = |key: &str, first: String, second: String| {
        let rules = invented(&[rule_file("kj", &["f:a.txt", "b"], &[key], "9s")]);
        Feed::new(rules).all(&[first, second])
    };
    assert_eq!(
        run("process.entity_id", made(same.pid), same.line()),
        [vec![0, 1]]
    );
    assert!(run("process.entity_id", made(same.pid + 1), same.line()).is_empty());
    assert_eq!(
        run("process.pid", made(same.pid), same.line()),
        [vec![0, 1]]
    );
    assert!(run("process.pid", made(same.pid + 1), same.line()).is_empty());
    let rules = invented(&[rule_file("kpp", &["a", "b"], &["process.parent.pid"], "9s")]);
    let (a, b) = (start(1, 1_000, &["a"], "k"), start(2, 2_000, &["b"], "k"));
    let mut other = b.clone();
    other.parent = (402, 9402);
    assert_eq!(Feed::new(rules).all(&[a.line(), b.line()]), [vec![0, 1]]);
    assert!(Feed::new(rules).all(&[a.line(), other.line()]).is_empty());
}

#[test]
fn a_step_not_judged_or_a_key_part_not_known_opens_a_shadow_and_tells_its_rule() {
    // A file event with a start time and no audit token: its process is not known, so a step
    // keyed by the process cannot judge it. A start whose parent token has no version, for a key
    // of the parent, the same. A field of the event's own that is absent never matches, as in
    // Elasticsearch, and tells nothing.
    let past = 20_000;
    let by_process = invented(&[rule_file(
        "kp",
        &["f:a.txt", "b"],
        &["process.entity_id"],
        "9s",
    )]);
    let mut feed = Feed::new(by_process);
    feed.line(0, &start(1, 0, &[], "k").line(), None);
    feed.line(1, &start(2, past, &[], "k").line(), None);
    assert!(!feed.state.shadowed());
    let tokenless = created(1, past + 1, "a.txt", 77, 500)
        .replace(r#""audit_token":{"pid":77,"pidversion":1,"euid":501},"#, "");
    assert!(!tokenless.contains("audit_token"));
    assert_eq!(feed.line(2, &tokenless, None), (vec![], vec![0]));
    assert!(feed.state.shadowed());
    let by_parent = invented(&[rule_file(
        "kq",
        &["a", "b"],
        &["process.parent.entity_id"],
        "9s",
    )]);
    let mut feed = Feed::new(by_parent);
    feed.line(0, &start(1, 0, &[], "k").line(), None);
    feed.line(1, &start(2, past, &[], "k").line(), None);
    let versionless = start(3, past + 1, &["a"], "k").line().replace(
        r#""parent_audit_token":{"pid":401,"pidversion":9401}"#,
        r#""parent_audit_token":{"pid":401}"#,
    );
    assert!(!versionless.contains("9401"));
    assert_eq!(feed.line(2, &versionless, None), (vec![], vec![0]));
    assert!(feed.state.shadowed());
    // A key that differs by step: the file's extension, absent on a file named without one.
    let by_extension = rule_file("kg", &["f:Makefile", "b"], &["key_1"], "9s")
        .replacen(
            "\"step_keys\": [\"key_1\"]",
            "\"step_keys\": [\"file.extension\"]",
            1,
        )
        .replace(
            "\"step_keys\": [\"key_1\"]",
            "\"step_keys\": [\"process.name\"]",
        )
        .replace(
            "  group-by: [\"key_1\"]\n",
            "  group-by: [\"key_1\"]\n  aliases: {\"key_1\": {\"kg-f-Makefile\": \
             \"file.extension\", \"kg-b\": \"process.name\"}}\n",
        );
    let mut feed = Feed::new(invented(&[by_extension]));
    feed.line(0, &start(1, 0, &[], "k").line(), None);
    feed.line(1, &start(2, past, &[], "k").line(), None);
    let made = created(1, past + 1, "Makefile", 77, 500);
    assert_eq!(feed.line(2, &made, None), (vec![], vec![]));
    assert!(!feed.state.shadowed());
}

#[test]
fn a_key_that_may_be_not_known_is_refused_with_its_name() {
    // A field of the parent that may be not known (`sigma::unknown`) would be absent wherever the
    // parent is not wholly known, and the step would never match there, silently.
    use crate::sigma::{Placement, Reason};
    for field in [
        "process.parent.command_line",
        "process.parent.executable",
        "process.Ext.effective_parent.executable",
        "process.Ext.effective_parent.name",
    ] {
        let rules = invented(&[rule_file("pk", &["a", "b"], &[field], "9s")]);
        assert_eq!(
            rules.rules[0].placement,
            Placement::NotEvaluated(Reason::NeedsFields(vec![field.to_string()]))
        );
    }
}

#[test]
fn a_pending_sequence_is_dropped_within_two_windows_of_its_first_event_and_never_while_it_can_complete()
 {
    // The window is the span and τ: 10 s here. The clock is set back from 100 s to 0.25 s, which
    // drops what was pending, and from there a first step every 250 ms, each of a key of its own.
    // The map is swept at the first line more than the window past the last sweep: at 0.25 s,
    // 10.5 s and 20.75 s.
    let rules = invented(&[rule_file(
        "sw",
        &["a", "b"],
        &["process.working_directory"],
        "9s",
    )]);
    let window = rules.window().unwrap();
    let mut feed = Feed::new(rules);
    feed.line(0, &start(1, 100_000, &[], "k").line(), None);
    let ms = |n: u64| n as i64 * 250;
    let mut oldest = 0;
    for n in 1..=100u64 {
        feed.line(
            n,
            &start(n + 1, ms(n), &["a"], &format!("k{n}")).line(),
            None,
        );
        let mut held: Vec<u64> = feed.state.held().1.iter().map(|p| p.offset).collect();
        held.sort();
        assert!(
            (1..=n)
                .filter(|m| ms(n) - ms(*m) <= window)
                .all(|m| held.contains(&m))
        );
        assert!(
            held.iter().all(|m| ms(n) - ms(*m) <= 2 * window),
            "{n}: {held:?}"
        );
        oldest = oldest.max(ms(n) - ms(held[0]));
        match ms(n) {
            10_250 => assert_eq!(held, (1..=41).collect::<Vec<_>>()),
            10_500 => assert_eq!(held, (2..=42).collect::<Vec<_>>()),
            _ => {}
        }
    }
    // Not swept on every line: a pending outlives its window until the next sweep.
    assert!(oldest > window, "{oldest}");
    let b = start(102, ms(100) + 9_000, &["b"], "k100").line();
    assert_eq!(feed.line(101, &b, None).0, [vec![100, 101]]);
}

#[test]
fn a_time_tau_before_the_latest_is_not_the_clock_set_back_and_a_millisecond_more_is() {
    let rules = invented(&[rule_file("tau", &["a", "b", "c"], &["host.id"], "9s")]);
    let mut feed = Feed::new(rules);
    feed.line(0, &start(1, 5_000, &["a"], "k").line(), None);
    feed.line(1, &start(2, 5_000 - TAU, &[], "k").line(), None);
    assert_eq!(feed.state.held().0, 1);
    feed.line(2, &start(3, 5_000 - TAU - 1, &[], "k").line(), None);
    assert_eq!(feed.state.held().0, 0);
    assert!(feed.state.shadowed(), "a clock set back opens a shadow");
}

#[test]
fn a_gap_in_the_numbering_of_file_events_opens_a_shadow_and_the_next_number_does_not() {
    // Past the shadow of the start of the log, which lasts the window, 10 s here.
    let rules = invented(&[rule_file("gap", &["f:a.txt", "b"], &["host.id"], "9s")]);
    let mut feed = Feed::new(rules);
    let mut shadowed = |n: u64, seq: u64, ms: i64| {
        feed.line(n, &created(seq, ms, "x.txt", 77, 500), None);
        feed.state.shadowed()
    };
    assert!(shadowed(0, 1, 1_000));
    assert!(!shadowed(1, 2, 20_000));
    assert!(shadowed(2, 4, 21_000));
    assert!(!shadowed(3, 5, 40_000));
}

#[test]
fn a_pending_sequence_keeps_its_first_time_and_places_and_does_not_print_arguments() {
    let rules = invented(&[rule_file("held", &["a", "b", "c"], &["host.id"], "9s")]);
    let mut feed = Feed::new(rules);
    let mut a = start(1, 1_000, &["a"], "k");
    a.args.push("--token=invented-secret".into());
    let mut b = start(2, 2_000, &["b"], "k");
    b.args.push("--token=invented-secret".into());
    assert!(feed.all(&[a.line(), b.line()]).is_empty());
    assert_eq!(feed.state.pending.len(), 1);
    let Pending { first, places } = feed.state.pending.values().next().unwrap();
    assert_eq!(*first, nanos(&at(a.ms)).unwrap() / 1_000_000);
    assert_eq!(
        places.as_slice(),
        [0, 1].map(|offset| Place {
            file: "f".into(),
            inode: 1,
            offset,
            line: "h".into(),
        })
    );
    assert!(!format!("{:?}", feed.state).contains("invented-secret"));
}

#[test]
fn a_step_not_judged_is_told_for_its_rule_and_a_completion_on_the_same_line_stands() {
    // A step that reads the parent's arguments, not known on a start whose parent's own start is
    // not in the log, cannot judge it where the rest of it could match: the event is not taken for
    // the step and its rule is told, unless the line completes the rule.
    let rule = rule_file("nj", &["n", "a"], &["host.id"], "9s").replace(
        "  sel:\n    process.command_line|contains: ' n '\n  condition: sel",
        "  sel:\n    process.command_line|contains: ' n '\n  \
         other:\n    process.command_line|contains: ' a '\n    process.parent.args: 'x'\n  \
         condition: sel or other",
    );
    let rules = invented(&[rule]);
    let (n, a) = (
        start(1, 1_000, &["n"], "k").line(),
        start(2, 2_000, &["a"], "k").line(),
    );
    assert_eq!(Feed::new(rules).line(0, &a, None), (vec![], vec![0]));
    let mut feed = Feed::new(rules);
    assert_eq!(feed.line(0, &n, None), (vec![], vec![]));
    assert_eq!(feed.line(1, &a, None), (vec![vec![0, 1]], vec![]));
}

#[test]
fn a_sequence_step_not_judged_for_effective_parent_opens_a_shadow_and_tells_its_rule() {
    // A step that excludes an effective parent leaves a start whose stand-in is in the excluded
    // list (or not found) not judged, which tells the sequence rule and opens a shadow; a stand-in
    // outside the excluded list matches the step and completes the sequence.
    let rule = rule_file("ep", &["a", "b"], &["host.id"], "9s").replace(
        "  sel:\n    process.command_line|contains: ' a '\n  condition: sel",
        "  sel:\n    process.command_line|contains: ' a '\n  \
         excl:\n    process.Ext.effective_parent.name: 'Terminal'\n  \
         condition: sel and not excl",
    );
    let rules = invented(&[rule]);
    let past = 20_000;
    let mut feed = Feed::new(rules);
    feed.line(0, &start(1, 0, &[], "k").line(), None);
    feed.line(1, &start(2, past, &[], "k").line(), None);
    assert!(!feed.state.shadowed());
    // Step 1 with responsible process not found: not judged, opens shadow.
    let a = start(3, past + 1, &["a"], "k").line();
    assert_eq!(feed.line(2, &a, None), (vec![], vec![0]));
    assert!(feed.state.shadowed());
    // Step 1 with responsible process inside the excluded list: also not judged, never no match.
    let mut feed = Feed::new(rules);
    feed.line(0, &start(1, 0, &[], "k").line(), None);
    feed.line(1, &start(2, past, &[], "k").line(), None);
    let Ok(crate::events::Line::Exec { mut start, .. }) = crate::events::line(a.as_bytes()) else {
        panic!("not a start");
    };
    start.responsible_program =
        Some("/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal".into());
    feed.state.begin(rules, 1, &facts(a.as_bytes()));
    let judged = rules.judge(&*start);
    let mut place = || Place {
        file: "f".into(),
        inode: 1,
        offset: 2,
        line: "h".into(),
    };
    let taken = feed.state.steps(
        rules.window().unwrap(),
        rules,
        &judged.steps,
        Subject::Start(&start),
        None,
        &mut place,
    );
    assert_eq!(taken.not_judged, vec![0]);
    assert!(feed.state.shadowed());
}

#[test]
fn a_correlation_the_core_cannot_evaluate_is_named_not_evaluated_with_why() {
    use crate::sigma::{Placement, Reason};
    let placed = |text: String| {
        let rules = invented(&[text]);
        let reason = match &rules.rules[0].placement {
            Placement::NotEvaluated(r) => Some(r.clone()),
            _ => None,
        };
        (rules.steps.len(), reason)
    };
    let ok = rule_file("c", &["a", "b"], &["host.id"], "9s");
    assert_eq!(placed(ok.clone()), (2, None));
    let unknown_key = ok.replace("\"host.id\"", "\"process.thread.id\"");
    let named = invented(std::slice::from_ref(&unknown_key)).rules[0]
        .meta
        .as_ref();
    assert_eq!(named.map(|m| m.name.as_str()), Some("elastic:c"));
    assert_eq!(
        placed(unknown_key),
        (
            0,
            Some(Reason::NeedsFields(vec!["process.thread.id".into()]))
        )
    );
    let not_read = |text: String| matches!(placed(text), (0, Some(Reason::NotParsed(_))));
    // An alias that names a step no step of the correlation is.
    let dangling = ok.replace(
        "  group-by: [\"host.id\"]\n",
        "  group-by: [\"host.id\"]\n  aliases: {\"host.id\": {\"c-a\": \"host.id\", \
         \"c-b\": \"host.id\", \"c-z\": \"host.id\"}}\n",
    );
    assert!(not_read(dangling.clone()));
    assert_eq!(
        placed(dangling.replace(", \"c-z\": \"host.id\"", "")),
        (2, None)
    );
    assert!(not_read(
        ok.replace("\"c-a\", \"c-b\"]", "\"c-a\", \"c-z\"]")
    ));
    let until = ok.replace(
        "  type: temporal_ordered",
        "  type: temporal_ordered\n  until: x",
    );
    assert!(not_read(until));
    let span = |s: &str, ms: &str| {
        (ok.replace("timespan: 9s", &format!("timespan: {s}")))
            .replace("\"maxspan_ms\": 9000", &format!("\"maxspan_ms\": {ms}"))
    };
    assert_eq!(placed(span("86400s", "86400000")), (2, None));
    assert!(not_read(span("86401s", "86401000")));
    assert!(not_read(span("0s", "0")));
    assert!(not_read(span("1m", "60000")));
    // A set that is not translated has no record to hold a correlation to its shape: one with a
    // detection or a log source of its own is refused all the same.
    let untranslated = |text: String| {
        let text: &'static str = Box::leak(text.into_boxed_str());
        let rules = Rules::load(&[("untranslated.yml", text)]);
        matches!(
            rules.rules[0].placement,
            Placement::NotEvaluated(Reason::NotParsed(_))
        )
    };
    let own = |extra: &str| ok.replace("correlation:\n", &format!("{extra}correlation:\n"));
    assert!(!untranslated(own("")));
    assert!(untranslated(own("logsource: {\"product\": \"macos\"}\n")));
    assert!(untranslated(own(
        "detection: {\"sel\": {\"x\": 1}, \"condition\": \"sel\"}\n"
    )));
}

#[test]
fn a_translated_file_whose_records_disagree_with_its_documents_is_not_evaluated() {
    use crate::sigma::{Placement, Reason};
    let ok = rule_file("r", &["a", "b"], &["host.id"], "9s");
    let not_read = |text: String| {
        let rules = invented(&[text]);
        matches!(
            &rules.rules[0].placement,
            Placement::NotEvaluated(Reason::NotParsed(_))
        ) && rules.steps.is_empty()
    };
    assert!(!not_read(ok.clone()));
    // The meaning, and the span in milliseconds, are the correlation's.
    assert!(not_read(ok.replace(
        "\"meaning\": \"elasticsearch-eql-sequence\"",
        "\"meaning\": \"sigma-temporal\""
    )));
    assert!(not_read(
        ok.replace("\"maxspan_ms\": 9000", "\"maxspan_ms\": 9001")
    ));
    // A step's key is the one the correlation gives it.
    assert!(not_read(ok.replacen(
        "\"step_keys\": [\"host.id\"]",
        "\"step_keys\": [\"process.entity_id\"]",
        1
    )));
    // A step states no level, and the correlation's record has its own keys.
    assert!(not_read(ok.replacen(
        "status: \"test\"\n",
        "status: \"test\"\nlevel: high\n",
        1
    )));
    assert!(not_read(ok.replace(
        "\"maxspan_ms\": 9000, ",
        "\"maxspan_ms\": 9000, \"kinds\": [\"start\"], "
    )));
    // What a step's record left out is the correlation's, by the step's place.
    let left = |step: &str, rule: &str| {
        (ok.replacen(
            "\"in_part_missing_fields\": []",
            &format!("\"in_part_missing_fields\": [{step}]"),
            2,
        ))
        .replacen(
            &format!("\"in_part_missing_fields\": [{step}]"),
            "\"in_part_missing_fields\": []",
            1,
        )
        .replace(
            "\"maxspan_ms\": 9000, \"in_part_missing_fields\": []",
            &format!("\"maxspan_ms\": 9000, \"in_part_missing_fields\": [{rule}]"),
        )
    };
    let item = "\"needs_fields file.Ext.header_bytes\"";
    let in_part = invented(&[left(item, "\"step 2 needs_fields file.Ext.header_bytes\"")]);
    match &in_part.rules[0].placement {
        Placement::InPart(b) => assert_eq!(
            (b.len(), b[0].fields.clone(), b[0].said.as_deref()),
            (
                1,
                vec!["file.Ext.header_bytes".to_string()],
                Some("step 2 needs_fields file.Ext.header_bytes")
            )
        ),
        other => panic!("{other:?}"),
    }
    assert!(not_read(left(
        item,
        "\"step 1 needs_fields file.Ext.header_bytes\""
    )));
    assert!(not_read(left(item, "")));
}

#[test]
fn a_sequence_with_no_key_joins_every_event_of_its_steps_and_an_alias_keys_each_step_by_its_field()
{
    // With no `group-by`, every event of the steps is of one sequence, as Elasticsearch's
    // `sequence with maxspan` without `by` is.
    let rules = invented(&[rule_file("nokey", &["a", "b"], &[], "9s")]);
    let mut feed = Feed::new(rules);
    let (a, b) = (
        start(1, 1_000, &["a"], "k"),
        start(2, 2_000, &["b"], "elsewhere"),
    );
    assert_eq!(feed.line(0, &a.line(), None), (vec![], vec![]));
    assert_eq!(feed.line(1, &b.line(), None), (vec![vec![0, 1]], vec![]));
    // A key that differs by step: a file created, then a start of the program it names.
    let aliased = rule_file("al", &["f:tool", "b"], &["key_1"], "9s")
        .replacen(
            "\"step_keys\": [\"key_1\"]",
            "\"step_keys\": [\"file.path\"]",
            1,
        )
        .replace(
            "\"step_keys\": [\"key_1\"]",
            "\"step_keys\": [\"process.executable\"]",
        )
        .replace(
            "  group-by: [\"key_1\"]\n",
            "  group-by: [\"key_1\"]\n  aliases: {\"key_1\": {\"al-f-tool\": \"file.path\", \
             \"al-b\": \"process.executable\"}}\n",
        );
    let rules = invented(&[aliased]);
    assert!(
        rules.rules[0].sequence.is_some(),
        "{:?}",
        rules.rules[0].placement
    );
    let ran = |rules: &'static Rules, program: &str| {
        let mut feed = Feed::new(rules);
        feed.line(0, &created(1, 1_000, "tool", 77, 500), None);
        let b = start(1, 2_000, &["b"], "k").line();
        feed.line(1, &b.replace("/usr/local/bin/run", program), None)
            .0
    };
    assert_eq!(ran(rules, "/Users/example/tool"), vec![vec![0, 1]]);
    assert_eq!(ran(rules, "/Users/example/other"), Vec::<Vec<u64>>::new());
    // A key of two parts, one aliased: each step states its fields in order of their names, and
    // the parts are joined in the order of `group-by`.
    let stated = |fields: &str| format!("\"step_keys\": [{fields}]");
    let two_parts = rule_file("a2", &["f:tool", "b"], &["key_1", "host.id"], "9s")
        .replacen(
            &stated("\"host.id\", \"key_1\""),
            &stated("\"file.path\", \"host.id\""),
            1,
        )
        .replace(
            &stated("\"host.id\", \"key_1\""),
            &stated("\"host.id\", \"process.executable\""),
        )
        .replace(
            "  group-by: [\"key_1\", \"host.id\"]\n",
            "  group-by: [\"key_1\", \"host.id\"]\n  aliases: {\"key_1\": {\"a2-f-tool\": \
             \"file.path\", \"a2-b\": \"process.executable\"}}\n",
        );
    let rules = invented(&[two_parts]);
    assert_eq!(ran(rules, "/Users/example/tool"), vec![vec![0, 1]]);
    assert_eq!(ran(rules, "/Users/example/other"), Vec::<Vec<u64>>::new());
}

#[test]
fn a_short_span_entry_is_dropped_after_its_own_span_and_tau_while_a_long_span_entry_stays() {
    let rules = invented(&[
        rule_file("short", &["a", "b"], &["process.working_directory"], "5s"),
        rule_file("long", &["a", "c"], &["process.working_directory"], "60s"),
    ]);
    assert_eq!(rules.window(), Some(61_000));
    assert_eq!(rules.shortest_window(), Some(6_000));
    let mut feed = Feed::new(rules);
    // Line 0 starts both rules at t = 1 s and sets the first sweep clock at 1 s.
    feed.line(0, &start(1, 1_000, &["a"], "k").line(), None);
    assert_eq!(feed.state.held().0, 2);
    // Exactly short maxspan + TAU later: still within the sweep interval and both rules' spans.
    feed.line(1, &start(2, 7_000, &[], "k").line(), None);
    assert_eq!(feed.state.held().0, 2);
    // One millisecond later: sweep runs, drops "short" (first 1_000 < 7_001 - 6_000) and keeps
    // "long" (first 1_000 >= 7_001 - 61_000).
    feed.line(2, &start(3, 7_001, &[], "k").line(), None);
    assert_eq!(feed.state.held().0, 1);
    // "long" still completes at its own maxspan (60 s after line 0).
    let done = feed.line(3, &start(4, 61_000, &["c"], "k").line(), None).0;
    assert_eq!(done, vec![vec![0, 3]]);
    assert_eq!(feed.state.held().0, 0);
    // Direct `evict` (as `parents::Table::expire` calls it) also drops by each rule's own span:
    // sweep at 76_001 ms leaves no automatic sweep at 78_001 ms, then `evict` drops "short" alone.
    feed.line(4, &start(5, 70_000, &[], "p").line(), None);
    feed.line(5, &start(6, 72_000, &["a"], "p").line(), None);
    feed.line(6, &start(7, 76_001, &[], "p").line(), None);
    feed.line(7, &start(8, 78_001, &[], "p").line(), None);
    assert_eq!(feed.state.held().0, 2);
    feed.state.evict(rules);
    assert_eq!(feed.state.held().0, 1);
}

#[test]
fn a_short_span_sequence_beside_a_long_span_one_completes_at_exact_maxspan_after_sweeps_and_not_a_millisecond_later()
 {
    // A 5 s rule beside a 60 s rule, with a sweep running between step 0 and step 1.
    let rules = invented(&[
        rule_file("short", &["a", "b"], &["process.working_directory"], "5s"),
        rule_file("long", &["c", "d"], &["process.working_directory"], "60s"),
    ]);
    let mut feed = Feed::new(rules);
    feed.line(0, &start(1, 0, &[], "n").line(), None);
    feed.line(1, &start(2, 4_000, &["a"], "k").line(), None);
    feed.line(2, &start(3, 4_000, &["a"], "j").line(), None);
    // Triggers a sweep at 6_001 ms (6_001 - 0 > 6_000); both entries at 4_000 ms must survive.
    feed.line(3, &start(4, 6_001, &[], "n").line(), None);
    assert_eq!(feed.state.held().0, 2);
    // Exactly 5_000 ms after step 0: completes.
    assert_eq!(
        feed.line(4, &start(5, 9_000, &["b"], "k").line(), None).0,
        vec![vec![1, 4]]
    );
    // One millisecond past maxspan: does not complete.
    assert!(
        feed.line(5, &start(6, 9_001, &["b"], "j").line(), None)
            .0
            .is_empty()
    );

    // A 10 s rule loaded beside a shorter 2 s rule (sweeping every 3 s) and a 60 s rule:
    // several sweeps run between step 0 and step 1, and exact maxspan still completes.
    let three = invented(&[
        rule_file("tiny", &["x", "y"], &["process.working_directory"], "2s"),
        rule_file("mid", &["a", "b"], &["process.working_directory"], "10s"),
        rule_file("long", &["c", "d"], &["process.working_directory"], "60s"),
    ]);
    let mut feed = Feed::new(three);
    feed.line(0, &start(1, 1_000, &["a"], "k").line(), None);
    feed.line(1, &start(2, 1_000, &["a"], "j").line(), None);
    feed.line(2, &start(3, 4_001, &[], "n").line(), None);
    feed.line(3, &start(4, 7_002, &[], "n").line(), None);
    feed.line(4, &start(5, 10_003, &[], "n").line(), None);
    assert_eq!(feed.state.held().0, 2);
    assert_eq!(
        feed.line(5, &start(6, 11_000, &["b"], "k").line(), None).0,
        vec![vec![0, 5]]
    );
    assert!(
        feed.line(6, &start(7, 11_001, &["b"], "j").line(), None)
            .0
            .is_empty()
    );
}

#[test]
fn an_event_tau_before_the_clock_still_completes_a_sequence_within_its_span_after_a_sweep() {
    let rules = invented(&[
        rule_file("short", &["a", "b"], &["process.working_directory"], "5s"),
        rule_file("long", &["c", "d"], &["process.working_directory"], "60s"),
    ]);
    // Line 0 sets swept = 0; line 1 begins "short" at 1_000 ms; line 2 at 7_000 ms sweeps right
    // at first + maxspan + TAU (7_000 - 0 > 6_000). The entry must stay because an event at
    // clock - TAU = 6_000 ms is still within maxspan (5_000 ms) by its own time.
    let mut feed = Feed::new(rules);
    feed.line(0, &start(1, 0, &[], "n").line(), None);
    feed.line(1, &start(2, 1_000, &["a"], "k").line(), None);
    feed.line(2, &start(3, 7_000, &[], "n").line(), None);
    assert_eq!(feed.state.held().0, 1);
    let done = feed
        .line(3, &start(4, 7_000 - TAU, &["b"], "k").line(), None)
        .0;
    assert_eq!(done, vec![vec![1, 3]]);

    // One millisecond past first + maxspan + TAU, no non-setback event can be within maxspan, so
    // the sweep drops the entry.
    let mut feed = Feed::new(rules);
    feed.line(0, &start(1, 0, &[], "n").line(), None);
    feed.line(1, &start(2, 1_000, &["a"], "k").line(), None);
    feed.line(2, &start(3, 7_001, &[], "n").line(), None);
    assert_eq!(feed.state.held().0, 0);
}

#[test]
fn a_stream_of_distinct_keys_stays_bounded_with_sweeps_spaced_by_the_shortest_window() {
    let short_span_seconds = 5;
    let rules = invented(&[
        rule_file(
            "short",
            &["a", "b"],
            &["process.working_directory"],
            &format!("{short_span_seconds}s"),
        ),
        rule_file("long", &["c", "d"], &["process.working_directory"], "60s"),
    ]);
    let mut feed = Feed::new(rules);
    let window = short_span_seconds * 1_000 + TAU;
    let event_interval = 250;
    // A key can wait one short window to expire and one more for the sweep to drop it.
    let max_pending = (2 * window / event_interval + 1) as usize;
    let mut previous_held = 0;
    let mut last_eviction = None;
    for n in 1..=1_200u64 {
        let ms = n as i64 * event_interval;
        feed.line(n, &start(n, ms, &["a"], &format!("k{n}")).line(), None);
        let held = feed.state.held().0;
        // Every key still within the inclusive window can complete its sequence.
        let live = (n as usize).min((window / event_interval + 1) as usize);
        assert!(
            (live..=max_pending).contains(&held),
            "at {ms} ms: held {held} entries, expected {live}..={max_pending}"
        );
        // Every line adds one key, so a steady or falling count means a sweep removed entries.
        if held <= previous_held {
            if let Some(previous) = last_eviction {
                assert!(
                    ms - previous > window,
                    "sweeps removed entries at {previous} ms and {ms} ms"
                );
            }
            last_eviction = Some(ms);
        }
        previous_held = held;
    }
}

#[test]
fn the_pending_map_gives_its_capacity_back_after_a_peak_is_swept() {
    let rules = invented(&[
        rule_file("short", &["a", "b"], &["process.working_directory"], "5s"),
        rule_file("long", &["c", "d"], &["process.working_directory"], "60s"),
    ]);
    let mut feed = Feed::new(rules);
    for n in 1..=1_000u64 {
        feed.line(
            n,
            &start(n, 1_000 + n as i64, &["a"], &format!("k{n}")).line(),
            None,
        );
    }
    feed.line(1_001, &start(1_001, 1_500, &["c"], "l1").line(), None);
    feed.line(1_002, &start(1_002, 1_500, &["c"], "l2").line(), None);
    let peak_cap = feed.state.capacity();
    assert_eq!(feed.state.held().0, 1_002);
    assert!(peak_cap >= 1_000);
    // Past "short"'s span + TAU and sweep interval: 1_000 short entries drop, 2 long entries
    // stay, and capacity shrinks well below a quarter of the peak.
    feed.line(1_003, &start(1_003, 9_000, &[], "n").line(), None);
    assert_eq!(feed.state.held().0, 2);
    let after_short = feed.state.capacity();
    assert!(
        after_short < peak_cap / 4,
        "capacity {after_short} should shrink below a quarter of peak {peak_cap}"
    );
    // Past "long"'s span + TAU: nothing remains and capacity returns to 0.
    feed.line(1_004, &start(1_004, 70_000, &[], "n").line(), None);
    assert_eq!(feed.state.held().0, 0);
    assert_eq!(feed.state.capacity(), 0);
}
