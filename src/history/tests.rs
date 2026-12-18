//! Promises of `immunity history` (`history.rs`), on invented log lines in a temporary folder.

use super::*;
use crate::common::Scratch;
use crate::event_log::types::instance;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

const T0: &str = "2026-10-04T00:00:01.000000Z";
const T0_MICROS: i64 = 1_791_072_001_000_000;
const T1: &str = "2026-10-04T00:00:02.000000Z";
const T1_MICROS: i64 = 1_791_072_002_000_000;
const T2: &str = "2026-10-04T00:00:03.000000Z";
const T3: &str = "2026-10-04T00:00:04.000000Z";
const NOW: i64 = 1_791_072_100;

const RUN1: u64 = 20_261_004_000_000;
const F1: &str = "exec-20261004T000000-20261004T000000.jsonl";
const F2: &str = "exec-20261004T000000-20261004T010000.jsonl";
const F3: &str = "exec-20261004T000000-20261004T020000.jsonl";
const RUN2_F1: &str = "exec-20261004T040000-20261004T040000.jsonl";

#[derive(Clone)]
struct S {
    seq: u64,
    pid: i64,
    version: Option<i64>,
    before: &'static str,
    before_pid: Option<i64>,
    before_version: Option<i64>,
    time: &'static str,
    started: &'static str,
    image: &'static str,
    args: Vec<String>,
    parent: Option<(i64, i64)>,
    ppid: i64,
}

fn exec(seq: u64, pid: i64, version: i64, image: &'static str) -> S {
    S {
        seq,
        pid,
        version: Some(version),
        before: "/bin/zsh",
        before_pid: Some(pid),
        before_version: Some(version.saturating_sub(1)),
        time: T1,
        started: T1,
        image,
        args: vec![image.rsplit('/').next().unwrap().to_string()],
        parent: Some((1, 1)),
        ppid: 1,
    }
}

impl S {
    fn by(mut self, pid: i64, version: i64) -> S {
        self.parent = Some((pid, version));
        self.ppid = pid;
        self
    }

    fn no_parent(mut self) -> S {
        self.parent = None;
        self
    }

    fn no_version(mut self) -> S {
        self.version = None;
        self
    }

    fn time(mut self, at: &'static str) -> S {
        self.time = at;
        self
    }

    fn started(mut self, at: &'static str) -> S {
        self.started = at;
        self
    }

    fn before(mut self, image: &'static str, version: i64) -> S {
        self.before = image;
        self.before_version = Some(version);
        self
    }

    fn args(mut self, args: &[&str]) -> S {
        self.args = args.iter().map(|s| (*s).to_string()).collect();
        self
    }

    fn line(&self) -> String {
        let args = serde_json::to_string(&self.args).unwrap();
        let target_token = match self.version {
            Some(v) => format!(r#"{{"pid":{},"euid":501,"pidversion":{v}}}"#, self.pid),
            None => format!(r#"{{"pid":{},"euid":501}}"#, self.pid),
        };
        let inst_token = match (self.before_pid, self.before_version) {
            (Some(p), Some(v)) => format!(r#"{{"pid":{p},"pidversion":{v},"euid":501}}"#),
            (Some(p), None) => format!(r#"{{"pid":{p},"euid":501}}"#),
            _ => r#"{"euid":501}"#.to_string(),
        };
        let parent = match self.parent {
            Some((pid, version)) => format!(r#"{{"pid":{pid},"pidversion":{version}}}"#),
            None => "null".to_string(),
        };
        format!(
            r#"{{"schema_version":1,"version":10,"seq_num":{seq},"global_seq_num":{seq},"time":"{time}","process":{{"executable":{{"path":"{before}"}},"audit_token":{inst_token},"start_time":"{st}"}},"event":{{"exec":{{"args":{args},"cwd":{{"path":"/Users/example/dev"}},"script":null,"target":{{"executable":{{"path":"{image}"}},"audit_token":{target_token},"start_time":"{st}","parent_audit_token":{parent},"responsible_audit_token":null,"ppid":{ppid},"signing_id":"com.example.tool","team_id":null,"is_platform_binary":false,"codesigning_flags":570522304}}}}}}}}"#,
            seq = self.seq,
            time = self.time,
            before = self.before,
            st = self.started,
            image = self.image,
            ppid = self.ppid,
        )
    }
}

fn file_create(seq: u64, pid: i64, version: Option<i64>, exe: &str, path: &str) -> String {
    let token = match version {
        Some(v) => format!(r#"{{"pid":{pid},"pidversion":{v},"euid":501}}"#),
        None => format!(r#"{{"pid":{pid},"euid":501}}"#),
    };
    format!(
        r#"{{"schema_version":1,"seq_num":{seq},"time":"{T2}","process":{{"executable":{{"path":"{exe}"}},"audit_token":{token},"start_time":"{T1}"}},"event":{{"create":{{"destination":"{path}"}}}}}}"#
    )
}

fn file_rename(seq: u64, pid: i64, version: i64, exe: &str, src: &str, dst: &str) -> String {
    format!(
        r#"{{"schema_version":1,"seq_num":{seq},"time":"{T2}","process":{{"executable":{{"path":"{exe}"}},"audit_token":{{"pid":{pid},"pidversion":{version},"euid":501}},"start_time":"{T1}"}},"event":{{"rename":{{"source":"{src}","destination":"{dst}"}}}}}}"#
    )
}

struct Log {
    _dir: Scratch,
    root: PathBuf,
}

impl Log {
    fn new(tag: &str) -> Self {
        let dir = Scratch::new(&format!("history-{tag}"));
        let root = dir.join("root");
        std::fs::create_dir_all(root.join(files::LOG)).unwrap();
        let plist = root.join(files::PLIST);
        std::fs::create_dir_all(plist.parent().unwrap()).unwrap();
        std::fs::write(&plist, "<plist/>").unwrap();
        std::fs::write(root.join(files::FILTER_PLIST), "<plist/>").unwrap();
        let collects = root.join(files::COLLECTS);
        std::fs::create_dir_all(collects.parent().unwrap()).unwrap();
        std::fs::write(
            &collects,
            r#"["/usr/bin/eslogger","exec","create","rename"]"#,
        )
        .unwrap();
        Self { _dir: dir, root }
    }

    fn write(&self, name: &str, lines: &[String]) {
        let mut text = lines.join("\n");
        if !text.is_empty() {
            text.push('\n');
        }
        std::fs::write(self.root.join(files::LOG).join(name), text).unwrap();
    }

    fn write_raw(&self, name: &str, text: &str) {
        std::fs::write(self.root.join(files::LOG).join(name), text).unwrap();
    }
}

fn args_pid(root: &Path, pid: i32, started: i64) -> HistoryArgs {
    HistoryArgs {
        target: Target::PidStarted { pid, started },
        after: None,
        system_root: root.to_path_buf(),
        form: answer::Form::Json,
    }
}

fn args_instance(root: &Path, run: u64, pid: i64, version: i64) -> HistoryArgs {
    HistoryArgs {
        target: Target::Instance(instance(Some(run), Some(pid), Some(version)).unwrap()),
        after: None,
        system_root: root.to_path_buf(),
        form: answer::Form::Json,
    }
}

fn as_json(h: &v1::History) -> Value {
    serde_json::to_value(h).unwrap()
}

fn event_tags(h: &v1::History) -> Vec<(&'static str, String)> {
    h.events
        .iter()
        .map(|e| match e.body.as_ref().unwrap() {
            v1::event::Body::ProgramStart(s) => {
                ("start", s.process.as_ref().unwrap().executable_text.clone())
            }
            v1::event::Body::FileEvent(f) => ("file", f.path_text.clone()),
        })
        .collect()
}

#[test]
fn three_generation_tree_with_file_events_is_whole_and_excludes_outsiders() {
    let log = Log::new("plain-three-gen");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node")
                .by(300, 100)
                .time(T1)
                .started(T1)
                .line(),
            file_create(1, 999, Some(50), "/usr/bin/touch", "/Users/example/out.txt"),
            exec(3, 500, 300, "/bin/sh")
                .by(400, 200)
                .time(T2)
                .started(T2)
                .line(),
            file_create(
                2,
                400,
                Some(200),
                "/opt/tools/bin/node",
                "/Users/example/a.txt",
            ),
            exec(4, 600, 400, "/usr/bin/curl")
                .by(500, 300)
                .time(T2)
                .started(T2)
                .line(),
            file_rename(
                1,
                600,
                400,
                "/usr/bin/curl",
                "/Users/example/a.txt",
                "/Users/example/b.txt",
            ),
            // Reused pid 500 with another version must not join.
            exec(5, 700, 500, "/usr/bin/true")
                .by(500, 999)
                .time(T3)
                .started(T3)
                .line(),
        ],
    );
    let by_inst = read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap();
    let by_pid = read(&args_pid(&log.root, 400, T1_MICROS), NOW).unwrap();
    assert_eq!(by_inst, by_pid);
    let j = as_json(&by_inst);
    assert_eq!(j["format"], 1);
    assert_eq!(j["not_whole"], json!([]));
    assert_eq!(j["empty_reason"], Value::Null);
    assert_eq!(j["cut"], Value::Null);
    assert_eq!(j["continue_after"], Value::Null);
    assert_eq!(j["ancestors_cause"], "reached_launchd");
    assert_eq!(j["ancestors"][0]["process"]["executable_text"], "/bin/zsh");
    assert_eq!(
        j["process"][0]["process"]["executable_text"],
        "/opt/tools/bin/node"
    );
    assert_eq!(
        event_tags(&by_inst),
        vec![
            ("start", "/bin/sh".into()),
            ("file", "/Users/example/a.txt".into()),
            ("start", "/usr/bin/curl".into()),
            ("file", "/Users/example/b.txt".into()),
        ]
    );
}

#[test]
fn gap_in_program_start_sequence_numbers_marks_program_starts_lost() {
    let log = Log::new("exec-gap");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            // seq 3 missing between first image (seq 2) and child (seq 4).
            exec(4, 500, 300, "/bin/sh").by(400, 200).line(),
        ],
    );
    let j = as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["not_whole"], json!(["program_starts_lost"]));
}

#[test]
fn gap_in_file_event_sequence_numbers_marks_file_events_lost() {
    let log = Log::new("file-gap");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            file_create(1, 400, Some(200), "/opt/tools/bin/node", "/Users/example/1"),
            // seq 2 missing.
            file_create(3, 400, Some(200), "/opt/tools/bin/node", "/Users/example/3"),
        ],
    );
    let j = as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["not_whole"], json!(["file_events_lost"]));
}

#[test]
fn file_event_without_actor_pid_version_marks_membership_not_known() {
    let log = Log::new("file-no-ver");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            file_create(1, 400, None, "/opt/tools/bin/node", "/Users/example/x"),
        ],
    );
    let j = as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["events"], json!([]));
    assert_eq!(j["not_whole"], json!(["membership_not_known"]));
}

#[test]
fn start_missing_parent_or_descendant_pid_version_marks_membership_not_known() {
    let log = Log::new("start-no-id");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            exec(3, 500, 300, "/usr/bin/true").no_parent().line(),
            exec(4, 600, 400, "/bin/sh")
                .by(400, 200)
                .no_version()
                .line(),
        ],
    );
    let j = as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["events"].as_array().unwrap().len(), 1);
    assert_eq!(j["not_whole"], json!(["membership_not_known"]));
}

#[test]
fn collector_recording_no_file_events_marks_file_events_not_collected() {
    let log = Log::new("starts-only");
    std::fs::write(
        log.root.join(files::COLLECTS),
        r#"["/usr/bin/eslogger","exec"]"#,
    )
    .unwrap();
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
        ],
    );
    let j = as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["not_whole"], json!(["file_events_not_collected"]));

    // Paused collector also cannot establish file-event collection.
    std::fs::remove_file(log.root.join(files::PLIST)).unwrap();
    std::fs::remove_file(log.root.join(files::FILTER_PLIST)).unwrap();
    std::fs::write(log.root.join(files::TIDY_PLIST), "<plist/>").unwrap();
    let j = as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["not_whole"], json!(["file_events_not_collected"]));
}

#[test]
fn log_beginning_after_process_started_marks_log_begins_after_start() {
    let log = Log::new("after-start");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T2).started(T2).line(),
            exec(2, 400, 200, "/opt/tools/bin/node")
                .by(300, 100)
                .time(T2)
                .started(T0)
                .line(),
        ],
    );
    let j = as_json(&read(&args_pid(&log.root, 400, T0_MICROS), NOW).unwrap());
    assert_eq!(j["not_whole"], json!(["log_begins_after_start"]));
}

#[test]
fn collector_restart_stops_joining_and_marks_collector_restarted() {
    let log = Log::new("restart");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            exec(3, 500, 300, "/bin/sh").by(400, 200).line(),
        ],
    );
    // New run with same (400, 200) must not be joined.
    log.write(
        RUN2_F1,
        &[exec(1, 600, 400, "/usr/bin/curl").by(400, 200).line()],
    );
    let h = read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap();
    assert_eq!(event_tags(&h), vec![("start", "/bin/sh".into())]);
    assert_eq!(as_json(&h)["not_whole"], json!(["collector_restarted"]));

    // Sequence fall within the same run also stops joining.
    let log2 = Log::new("seq-fall");
    log2.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            exec(3, 500, 300, "/bin/sh").by(400, 200).line(),
            exec(1, 600, 400, "/usr/bin/curl").by(400, 200).line(),
        ],
    );
    let h2 = read(&args_instance(&log2.root, RUN1, 400, 200), NOW).unwrap();
    assert_eq!(event_tags(&h2), vec![("start", "/bin/sh".into())]);
    assert_eq!(as_json(&h2)["not_whole"], json!(["collector_restarted"]));
}

#[test]
fn unreadable_lines_markers_and_trailing_fragments_mark_lines_not_read() {
    let log = Log::new("unreadable");
    log.write_raw(
        F1,
        &format!(
            "{}\n{}\n{{\"unreadable\":true}}\n{}\nnot-json\n",
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            // seq 3 was the filter marker above; next is seq 4 (no separate exec gap).
            exec(4, 500, 300, "/bin/sh").by(400, 200).line(),
        ),
    );
    let j = as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["not_whole"], json!(["lines_not_read"]));
}

#[test]
fn missing_predecessor_at_start_of_segment_marks_earlier_images_not_known() {
    let log = Log::new("earlier-images");
    // Target is the first exec of the segment, so instigator version 199 <= mark_at (200).
    log.write(
        F1,
        &[exec(1, 400, 200, "/opt/tools/bin/node")
            .time(T1)
            .started(T1)
            .line()],
    );
    let j = as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["not_whole"], json!(["earlier_images_not_known"]));
}

#[test]
fn removed_log_file_inside_read_span_marks_log_files_removed() {
    let log = Log::new("removed-files");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
        ],
    );
    log.write(F3, &[exec(3, 500, 300, "/bin/sh").by(400, 200).line()]);
    // F2 was deleted between F1 and F3.
    log.write_raw(
        files::REMOVED,
        &format!("1791072050 {F2} 4096 cap\n1791072050 {RUN2_F1} 4096 cap\n"),
    );
    let j = as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["not_whole"], json!(["log_files_removed"]));
}

#[test]
fn second_page_matches_uncut_events_without_duplicates_and_keeps_earlier_start_loss() {
    let log = Log::new("paging");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            // Start lost (seq 3) BEFORE page 2's events.
            exec(4, 500, 300, "/bin/sh").by(400, 200).line(),
            file_create(1, 500, Some(300), "/bin/sh", "/Users/example/f1"),
            exec(5, 400, 310, "/opt/tools/bin/node-v2")
                .before("/opt/tools/bin/node", 200)
                .by(300, 100)
                .line(),
            exec(6, 600, 400, "/usr/bin/curl").by(400, 310).line(),
            file_create(2, 600, Some(400), "/usr/bin/curl", "/Users/example/f2"),
        ],
    );
    let base = args_instance(&log.root, RUN1, 400, 200);
    let whole = read(&base, NOW).unwrap();
    assert_eq!(as_json(&whole)["not_whole"], json!(["program_starts_lost"]));

    // Walk page by page with limit = 2.
    let mut collected = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let mut a = args_instance(&log.root, RUN1, 400, 200);
        a.after = cursor
            .as_ref()
            .map(|s| (s.clone(), Place::parse(s).unwrap()));
        let page = read_with(&a, NOW, 2, matches::BYTES, None).unwrap();
        let j = as_json(&page);
        assert_eq!(
            j["not_whole"],
            json!(["program_starts_lost"]),
            "page {pages}"
        );
        collected.extend(event_tags(&page));
        pages += 1;
        match page.continue_after {
            Some(next) => {
                assert_eq!(j["cut"], "limit");
                cursor = Some(next);
            }
            None => {
                assert_eq!(j["cut"], Value::Null);
                break;
            }
        }
    }
    assert_eq!(pages, 2);
    assert_eq!(collected, event_tags(&whole));
}

#[test]
fn multiple_images_and_descendant_exec_in_place_after_parent_exit_stay_in_tree() {
    let log = Log::new("multi-image");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/launcher")
                .by(300, 100)
                .line(),
            exec(3, 400, 210, "/opt/tools/bin/worker")
                .before("/opt/tools/bin/launcher", 200)
                .by(300, 100)
                .line(),
            exec(4, 500, 300, "/bin/sh").by(400, 210).line(),
            // Descendant 500 reparented to pid 1, then execs in place.
            exec(5, 500, 310, "/usr/bin/python3")
                .before("/bin/sh", 300)
                .by(1, 1)
                .line(),
            file_create(1, 500, Some(310), "/usr/bin/python3", "/Users/example/out"),
        ],
    );
    // Asking by the SECOND image's instance walks back to the first image!
    let h = read(&args_instance(&log.root, RUN1, 400, 210), NOW).unwrap();
    let j = as_json(&h);
    assert_eq!(j["not_whole"], json!([]));
    assert_eq!(
        j["process"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["process"]["executable_text"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["/opt/tools/bin/launcher", "/opt/tools/bin/worker"]
    );
    assert_eq!(
        event_tags(&h),
        vec![
            ("start", "/bin/sh".into()),
            ("start", "/usr/bin/python3".into()),
            ("file", "/Users/example/out".into()),
        ]
    );
}

#[test]
fn split_line_across_files_is_joined_and_byte_limit_makes_progress() {
    let log = Log::new("split-bytes");
    let big_arg = "x".repeat(200);
    let l1 = exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line();
    let l2 = exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line();
    let l3 = exec(3, 500, 300, "/bin/sh")
        .by(400, 200)
        .args(&["sh", "-c", &big_arg])
        .line();
    let l4 = exec(4, 600, 400, "/usr/bin/true").by(500, 300).line();
    let cut_at = l3.len() / 2;
    log.write_raw(F1, &format!("{l1}\n{l2}\n{}", &l3[..cut_at]));
    log.write_raw(F2, &format!("{}\n{l4}\n", &l3[cut_at..]));

    // Byte limit smaller than l3 still emits l3 and cuts before l4.
    let p1 = read_with(
        &args_instance(&log.root, RUN1, 400, 200),
        NOW,
        100,
        64,
        None,
    )
    .unwrap();
    assert_eq!(event_tags(&p1), vec![("start", "/bin/sh".into())]);
    assert_eq!(as_json(&p1)["cut"], "limit");
    assert_eq!(as_json(&p1)["not_whole"], json!([]));

    let mut a2 = args_instance(&log.root, RUN1, 400, 200);
    let tok = p1.continue_after.unwrap();
    a2.after = Some((tok.clone(), Place::parse(&tok).unwrap()));
    let p2 = read_with(&a2, NOW, 100, 64, None).unwrap();
    assert_eq!(event_tags(&p2), vec![("start", "/usr/bin/true".into())]);
    assert_eq!(as_json(&p2)["cut"], Value::Null);
    assert_eq!(as_json(&p2)["not_whole"], json!([]));
}

#[test]
fn empty_reasons_and_invalid_place_are_reported() {
    // 1. No event log.
    let empty_dir = Scratch::new("history-no-log");
    let j = as_json(&read(&args_pid(&empty_dir, 400, T1_MICROS), NOW).unwrap());
    assert_eq!(j["empty_reason"], "no_event_log");
    assert_eq!(j["not_whole"], json!([]));

    // 2. Log begins after --started, and process_not_in_log.
    let log = Log::new("empty-reasons");
    log.write(
        F1,
        &[exec(1, 300, 100, "/bin/zsh").time(T2).started(T2).line()],
    );
    assert_eq!(
        as_json(&read(&args_pid(&log.root, 400, T0_MICROS), NOW).unwrap())["empty_reason"],
        "log_begins_after"
    );
    assert_eq!(
        as_json(&read(&args_pid(&log.root, 400, T1_MICROS + 5_000_000), NOW).unwrap())["empty_reason"],
        "process_not_in_log"
    );

    // 3. Ambiguous: two processes with same pid and started across runs.
    let amb = Log::new("ambiguous");
    amb.write(F1, &[exec(1, 400, 200, "/bin/sh").line()]);
    amb.write(RUN2_F1, &[exec(1, 400, 200, "/bin/sh").line()]);
    assert_eq!(
        as_json(&read(&args_pid(&amb.root, 400, T1_MICROS), NOW).unwrap())["empty_reason"],
        "process_ambiguous"
    );

    // 4. Time limit expired before locating returns not_read_in_time.
    let expired = read_with(
        &args_instance(&log.root, RUN1, 300, 100),
        NOW,
        100,
        matches::BYTES,
        Some(Duration::ZERO),
    )
    .unwrap();
    assert_eq!(as_json(&expired)["empty_reason"], "not_read_in_time");

    // 5. Invalid --after place returns Failure::Place.
    let mut bad = args_instance(&log.root, RUN1, 300, 100);
    let bogus = Place::example();
    bad.after = Some((bogus.clone(), Place::parse(&bogus).unwrap()));
    assert!(matches!(read(&bad, NOW), Err(Failure::Place)));
}

#[test]
fn secrets_are_cut_and_source_text_is_escaped_in_history() {
    let log = Log::new("secrets");
    let secret = ["invented", "-sec", "-ret"].concat();
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node")
                .by(300, 100)
                .args(&["node", "--password", &secret])
                .line(),
            exec(3, 500, 300, "/bin/sh")
                .by(400, 200)
                .args(&["sh", "-c", "echo hi\nfake"])
                .line(),
        ],
    );
    let j = as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap());
    assert!(!j.to_string().contains(&secret));
    assert_eq!(j["process"][0]["cuts"][0]["kind"], "immunity:flag-value");
    assert_eq!(
        j["events"][0]["program_start"]["args_text"][2],
        r"echo hi\u{a}fake"
    );
}

#[test]
fn unlinked_earlier_start_or_disagreeing_start_time_is_ambiguous() {
    let log = Log::new("unlinked-earlier");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/a").by(300, 100).line(),
            // Same pid & start_time, but instigator version 205 does not link to 200.
            exec(3, 400, 210, "/opt/tools/bin/b")
                .before("/opt/tools/bin/a", 205)
                .by(300, 100)
                .line(),
        ],
    );
    assert_eq!(
        as_json(&read(&args_instance(&log.root, RUN1, 400, 210), NOW).unwrap())["empty_reason"],
        "process_ambiguous"
    );

    let disagree = Log::new("disagree-started");
    disagree.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/a")
                .by(300, 100)
                .started(T1)
                .line(),
            exec(3, 400, 210, "/opt/tools/bin/b")
                .before("/opt/tools/bin/a", 200)
                .by(300, 100)
                .started(T2)
                .line(),
        ],
    );
    assert_eq!(
        as_json(&read(&args_instance(&disagree.root, RUN1, 400, 200), NOW).unwrap())["empty_reason"],
        "process_ambiguous"
    );
    assert_eq!(
        as_json(&read(&args_instance(&disagree.root, RUN1, 400, 210), NOW).unwrap())["empty_reason"],
        "process_ambiguous"
    );
}
